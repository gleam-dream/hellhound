//// Custody over the record store: idempotent installation, tombstones,
//// leases that quarantine, publication of an orphaned dispatch, lifetimes,
//// sealing and tampering.

import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/timestamp
import hellhound/internal/custody
import hellhound/internal/port
import hellhound/internal/quarantine
import hellhound/internal/redacted
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/store
import hellhound/testing
import hellhound_test_support as support

type Rig {
  Rig(custody: custody.Custody, store: store.Store, clock: support.Clock)
}

fn rig(absolute: Int, idle: Int) -> Rig {
  let clock = support.clock_new(10_000)
  let store = testing.memory_store()
  let custody =
    custody.Custody(
      port: port.Port(store:, timeout_ms: 5000),
      keys: sealed.keys(redacted.new(<<7:256>>), []),
      clock: fn() { support.clock_read(clock) },
      absolute:,
      idle:,
      retention: 600,
      epoch: None,
    )
  Rig(custody:, store:, clock:)
}

fn command(rig: Rig, id: String) -> custody.Install {
  custody.Install(
    reference: "ref-" <> id,
    command_id: id,
    issued_at: support.clock_read(rig.clock),
    provider: "provider",
    identity: custody.Identity(
      issuer: "https://idp",
      subject: "alice",
      claims: "{\"sub\":\"alice\"}",
    ),
    evidence: custody.Evidence(nonce: "n", auth_time: None),
    tokens: custody.fresh(
      access_token: "at-" <> id,
      token_type: "Bearer",
      expires_at: None,
      refresh_token: Some("rt-" <> id),
      id_token: None,
      scopes: [],
    ),
    requested_scopes: [],
  )
}

fn fresh() -> custody.Fresh {
  custody.fresh(
    access_token: "at-2",
    token_type: "Bearer",
    expires_at: None,
    refresh_token: Some("rt-2"),
    id_token: None,
    scopes: [],
  )
}

pub fn replay_after_removal_reports_the_session_ended_test() {
  let rig = rig(100_000, 100_000)
  let install = command(rig, "a")
  assert custody.install(rig.custody, install) == custody.Installed(1)
  // Replays before removal return the same receipt (idempotent).
  assert custody.install(rig.custody, install) == custody.Installed(1)
  assert custody.remove(
      rig.custody,
      "ref-a",
      "other-provider",
      custody.RevokeLateTokens,
    )
    == custody.RemovalMissing
  let assert custody.Removed(revocable: Some(token), ..) =
    custody.remove(rig.custody, "ref-a", "provider", custody.RevokeLateTokens)
  assert custody.revocation_form(token)
    == [#("token", "rt-a"), #("token_type_hint", "refresh_token")]
  assert custody.remove(
      rig.custody,
      "ref-a",
      "provider",
      custody.RevokeLateTokens,
    )
    == custody.RemovalMissing
  // The tombstone outlives the session: a replay cannot resurrect it.
  assert custody.install(rig.custody, install) == custody.InstallEnded
}

/// A read restarts the idle period with a write. When that write conflicts,
/// the read was old: the token comes from a new read.
pub fn a_conflicting_touch_reads_again_test() {
  let rig = rig(100_000, 100_000)
  assert custody.install(rig.custody, command(rig, "a")) == custody.Installed(1)
  support.clock_set(rig.clock, 10_100)
  let ask = fn(meanwhile) {
    let store =
      store.new(
        get: store.get(rig.store, _),
        put: fn(record, condition) {
          meanwhile()
          store.put(rig.store, record, condition)
        },
        delete_expired: store.delete_expired(rig.store, _),
      )
    custody.token(
      custody.Custody(..rig.custody, port: port.Port(store:, timeout_ms: 5000)),
      "ref-a",
      custody.NewerThan(0),
    )
  }
  let removed =
    ask(fn() {
      let assert custody.Removed(..) =
        custody.remove(
          rig.custody,
          "ref-a",
          "provider",
          custody.RevokeLateTokens,
        )
      Nil
    })
  assert removed == Error(custody.Gone(custody.Missing))
}

pub fn an_old_command_is_refused_not_reinstalled_test() {
  let rig = rig(100_000, 100_000)
  let install = command(rig, "old")
  support.clock_set(rig.clock, 10_000 + 601)
  assert custody.install(rig.custody, install) == custody.InstallExpired
  assert custody.get(rig.custody, "ref-old")
    == Error(custody.Gone(custody.Missing))
}

/// Reserve revision `revision` of `ref-a` for 10 s of work.
fn reserve(rig: Rig, revision: Int) -> custody.Reservation {
  custody.reserve(
    rig.custody,
    custody.Ticket(redacted.new("ref-a"), revision),
    "provider",
    custody.hold(rig.custody, 10_000),
  )
}

fn reserved(rig: Rig, revision: Int) -> custody.Dispatch {
  let assert custody.Reserved(dispatch) = reserve(rig, revision)
  dispatch
}

fn installed(rig: Rig) -> Nil {
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  Nil
}

/// The answer to `dispatch` brought this refresh token.
fn brought(dispatch: custody.Dispatch, token: String) -> custody.Brought {
  custody.brought(
    Some(token),
    sent: dispatch.refresh_token,
    lifetime_stated: True,
  )
}

/// The access token that the store has now.
fn token_of(rig: Rig) -> String {
  let assert Ok(custody.Usable(token)) =
    custody.token(rig.custody, "ref-a", custody.NewerThan(0))
  value(token)
}

fn value(token: custody.SessionToken) -> String {
  let assert Some(token) = custody.access_token(token)
  custody.reveal(token)
}

/// The store has lost the reservation, although it confirmed it. The refresh
/// token is spent all the same, and must never be sent again.
pub fn a_spent_refresh_token_is_recorded_without_its_reservation_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let assert Ok(Some(before)) = store.get(rig.store, record_key("ref-a"))
  let dispatch = reserved(rig, 1)
  let assert Ok(store.Written) =
    store.put(rig.store, before, store.AtVersion(before.version + 1))
  let assert custody.Recorded(_) =
    custody.report(
      rig.custody,
      dispatch,
      custody.Unusable(custody.Refused),
      may_repeat: always,
    )
  assert reserve(rig, 1)
    == custody.NotFree(custody.RefreshTokenSpent(custody.Refused))
}

/// The provider kept its refresh token, so an answer that was not saved costs
/// nothing: the stored token stays in use.
pub fn abandoning_without_a_new_refresh_token_keeps_the_stored_one_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let dispatch = reserved(rig, 1)
  // The provider sent the old one again.
  let same = brought(dispatch, "rt-a")
  assert same == custody.OnlyAccessToken(lifetime_stated: True)
  assert custody.abandon(rig.custody, dispatch, same, may_repeat: always)
    == custody.NotSaved
  let assert custody.Reserved(_) = reserve(rig, 1)
}

/// A reason is a name from a closed list: other text does not get through.
pub fn a_reason_holds_no_other_text_test() {
  let name = fn(text) { quarantine.name(quarantine.reason(text)) }
  assert name("at-2") == "provider_outcome_unknown"
  assert name("response:id_token:missing_claim:at-2")
    == "response:id_token:missing_claim:other"
  assert name("response:scope_change") == "response:scope_change"
}

/// While a reservation is held, others see the session as it is. Afterwards
/// the refresh token is never released, and a late save is still accepted.
pub fn a_reservation_ends_and_accepts_a_late_save_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let dispatch = reserved(rig, 1)
  // 10 s of work and 6 s for the difference between two clocks.
  support.clock_set(rig.clock, 10_015)
  let assert custody.NotFree(custody.Busy) = reserve(rig, 1)
  assert token_of(rig) == "at-a"
  support.clock_set(rig.clock, 10_016)
  assert reserve(rig, 1) == custody.NotFree(custody.HolderStopped)
  let save = fn() {
    let assert custody.Recorded(token) =
      custody.report(
        rig.custody,
        dispatch,
        custody.Refreshed(fresh()),
        may_repeat: always,
      )
    assert value(token) == "at-2"
    let next = reserved(rig, 2)
    assert custody.refresh_form(next.refresh_token)
      == [#("grant_type", "refresh_token"), #("refresh_token", "rt-2")]
    let assert custody.Recorded(_) =
      custody.report(
        rig.custody,
        next,
        custody.NotUsed(Nil),
        may_repeat: always,
      )
    Nil
  }
  save()
  // Repeating the report changes nothing.
  save()
}

pub fn a_report_releases_or_spends_the_refresh_token_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let first = reserved(rig, 1)
  let assert custody.Recorded(_) =
    custody.report(rig.custody, first, custody.NotUsed(Nil), may_repeat: always)
  let second = reserved(rig, 1)
  // Repeating the first report does not release the second reservation.
  let assert custody.Recorded(_) =
    custody.report(rig.custody, first, custody.NotUsed(Nil), may_repeat: always)
  let assert custody.NotFree(custody.Busy) = reserve(rig, 1)
  let assert custody.Recorded(_) =
    custody.report(
      rig.custody,
      second,
      custody.Unusable(custody.Refused),
      may_repeat: always,
    )
  assert reserve(rig, 1)
    == custody.NotFree(custody.RefreshTokenSpent(custody.Refused))
}

pub fn a_report_for_an_ended_session_says_so_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let dispatch = reserved(rig, 1)
  let assert custody.Removed(..) =
    custody.remove(rig.custody, "ref-a", "provider", custody.RevokeLateTokens)
  assert custody.report(
      rig.custody,
      dispatch,
      custody.Refreshed(fresh()),
      may_repeat: always,
    )
    == custody.SessionOver(custody.Missing)
  assert custody.abandon(
      rig.custody,
      dispatch,
      brought(dispatch, "rt-2"),
      may_repeat: always,
    )
    == custody.SessionEnded(custody.Missing)
}

/// The tombstone tells a refresh under way that the tokens stay valid, until
/// that refresh has ended, however short the retention is.
pub fn a_logout_that_keeps_tokens_tells_the_refresh_test() {
  let rig = rig(100_000, 100_000)
  let custody = custody.Custody(..rig.custody, retention: 1)
  installed(rig)
  let dispatch = reserved(rig, 1)
  let assert custody.Removed(..) =
    custody.remove(custody, "ref-a", "provider", custody.KeepLateTokens)
  let assert Ok(Some(tombstone)) = store.get(rig.store, record_key("ref-a"))
  // The hold of 10 s of work and 6 s of margin.
  assert timestamp.to_unix_seconds_and_nanoseconds(tombstone.expires_at)
    == #(10_016, 0)
  assert custody.report(
      custody,
      dispatch,
      custody.Refreshed(fresh()),
      may_repeat: always,
    )
    == custody.SessionOver(custody.TokensKept)
  assert custody.abandon(
      custody,
      dispatch,
      brought(dispatch, "rt-a"),
      may_repeat: always,
    )
    == custody.SessionEnded(custody.TokensKept)
}

/// Giving up settles whether the save landed. A save still on its way then
/// finds another version.
pub fn abandoning_settles_an_unconfirmed_save_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let dispatch = reserved(rig, 1)
  let assert Ok(Some(before)) = store.get(rig.store, record_key("ref-a"))
  assert custody.abandon(
      rig.custody,
      dispatch,
      brought(dispatch, "rt-2"),
      may_repeat: always,
    )
    == custody.NotSaved
  let late = store.Record(..before, version: before.version + 1)
  assert store.put(rig.store, late, store.AtVersion(before.version))
    == Ok(store.VersionConflict)
  let assert custody.NotFree(custody.RefreshTokenSpent(_)) = reserve(rig, 1)
}

pub fn abandoning_finds_a_save_that_landed_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  let dispatch = reserved(rig, 1)
  let assert custody.Recorded(_) =
    custody.report(
      rig.custody,
      dispatch,
      custody.Refreshed(fresh()),
      may_repeat: always,
    )
  assert custody.abandon(
      rig.custody,
      dispatch,
      brought(dispatch, "rt-2"),
      may_repeat: always,
    )
    == custody.WasSaved
  let assert custody.Reserved(_) = reserve(rig, 2)
}

/// During a rolling upgrade both releases refresh one record, and a 0.5.2
/// node still finds the receipt of its own publication.
pub fn both_releases_refresh_one_record_test() {
  let rig = rig(100_000, 100_000)
  installed(rig)
  list.each([1, 3, 5], fn(revision) {
    let old = reserved(rig, revision)
    let assert support.ReleasedWrote(_) = released_publish(rig, old)
    let new = reserved(rig, revision + 1)
    let assert custody.Recorded(_) =
      custody.report(
        rig.custody,
        new,
        custody.Refreshed(fresh()),
        may_repeat: always,
      )
    assert released_publish(rig, old) == support.ReleasedReceipt
    let assert Ok(alive) = custody.get(rig.custody, "ref-a")
    assert custody.revision(alive) == revision + 2
    assert token_of(rig) == "at-2"
  })
}

/// What a 0.5.2 node does to publish for this dispatch.
fn released_publish(rig: Rig, dispatch: custody.Dispatch) -> support.Released {
  let key = record_key("ref-a")
  let assert Ok(Some(record)) = store.get(rig.store, key)
  let kind = "hellhound.session.v1"
  let keys = rig.custody.keys
  let assert Ok(plaintext) =
    sealed.open(
      keys,
      kind:,
      key:,
      version: record.version,
      sealed: record.sealed,
    )
  let assert Ok(json) = bit_array.to_string(plaintext)
  let answer =
    support.released_publish(
      json,
      dispatch.dispatch_id,
      dispatch.dispatch_id,
      "at-old",
      "rt-old",
      support.clock_read(rig.clock),
    )
  case answer {
    support.ReleasedWrote(json) -> {
      let version = record.version + 1
      let plaintext = bit_array.from_string(json)
      let sealed = sealed.seal(keys, kind:, key:, version:, plaintext:)
      let assert Ok(store.Written) =
        store.put(
          rig.store,
          store.Record(..record, version:, sealed:),
          store.AtVersion(record.version),
        )
      Nil
    }
    _ -> Nil
  }
  answer
}

/// Sessions end after the absolute lifetime regardless of use.
pub fn sessions_expire_at_the_absolute_lifetime_test() {
  let rig = rig(100, 60)
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  support.clock_set(rig.clock, 10_050)
  let assert Ok(_) = custody.get(rig.custody, "ref-a")
  support.clock_set(rig.clock, 10_099)
  let assert Ok(_) = custody.get(rig.custody, "ref-a")
  support.clock_set(rig.clock, 10_100)
  assert custody.get(rig.custody, "ref-a")
    == Error(custody.Gone(custody.Missing))
}

/// Abandoned sessions leave the store with their tokens once their record
/// expires, even if never used again.
pub fn expired_sessions_leave_the_store_test() {
  let rig = rig(1000, 60)
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  // The record outlives the session by the retention horizon (600 s), so a
  // late recovery still finds it ended.
  let assert Ok(1) =
    store.delete_expired(rig.store, timestamp.from_unix_seconds(10_000 + 601))
  assert store.get(rig.store, record_key("ref-a")) == Ok(None)
}

fn record_key(reference: String) -> String {
  "session:" <> secure.sha256_hex(reference)
}

/// The store sees digests and sealed bytes only: no reference, token,
/// subject or claim.
pub fn records_are_sealed_and_keyed_by_digest_test() {
  let rig = rig(100_000, 100_000)
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  assert store.get(rig.store, "ref-a") == Ok(None)
  let assert Ok(Some(record)) = store.get(rig.store, record_key("ref-a"))
  let printed = string.inspect(record) <> bit_array.base16_encode(record.sealed)
  assert !string.contains(printed, "ref-a")
  let raw = bit_array_text(record.sealed)
  assert !string.contains(raw, "at-a")
  assert !string.contains(raw, "rt-a")
  assert !string.contains(raw, "alice")
}

fn bit_array_text(bytes: BitArray) -> String {
  case bit_array.to_string(bytes) {
    Ok(text) -> text
    Error(Nil) -> string.inspect(bytes)
  }
}

/// A database writer cannot forge, move or roll a record forward: a
/// changed byte, another key's record or a renumbered version does not
/// open.
pub fn tampered_records_do_not_open_test() {
  let rig = rig(100_000, 100_000)
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "b"))
  let key_a = record_key("ref-a")
  let key_b = record_key("ref-b")
  let assert Ok(Some(a)) = store.get(rig.store, key_a)
  let assert Ok(Some(b)) = store.get(rig.store, key_b)
  // b's sealed bytes under a's key.
  let assert Ok(store.Written) =
    store.put(
      rig.store,
      store.Record(..b, key: key_a, version: 2),
      store.AtVersion(1),
    )
  assert custody.get(rig.custody, "ref-a") == Error(custody.Unreadable)
  // a's own bytes with another version number.
  let assert Ok(store.Written) =
    store.put(rig.store, store.Record(..a, version: 3), store.AtVersion(2))
  assert custody.get(rig.custody, "ref-a") == Error(custody.Unreadable)
  // A flipped byte.
  let size = bit_array.byte_size(b.sealed)
  let assert Ok(head) = bit_array.slice(b.sealed, 0, size - 1)
  let assert Ok(store.Written) =
    store.put(
      rig.store,
      store.Record(..b, sealed: <<head:bits, 0>>, version: 2),
      store.AtVersion(1),
    )
  assert custody.get(rig.custody, "ref-b") == Error(custody.Unreadable)
}

/// Records sealed before a key rotation open with the retired key; new
/// records use the new one. Without the retired key they do not open.
pub fn sealing_keys_rotate_test() {
  let old = rig(100_000, 100_000)
  let assert custody.Installed(1) =
    custody.install(old.custody, command(old, "a"))
  let rotated =
    custody.Custody(
      ..old.custody,
      keys: sealed.keys(redacted.new(<<8:256>>), [redacted.new(<<7:256>>)]),
    )
  let assert Ok(_) = custody.get(rotated, "ref-a")
  let forgotten =
    custody.Custody(
      ..old.custody,
      keys: sealed.keys(redacted.new(<<8:256>>), []),
    )
  assert custody.get(forgotten, "ref-a") == Error(custody.Unreadable)
}

/// Concurrent reservations of one generation: exactly one dispatch.
pub fn concurrent_reservations_admit_one_dispatch_test() {
  let rig = rig(100_000, 100_000)
  let assert custody.Installed(1) =
    custody.install(rig.custody, command(rig, "a"))
  let attempt = fn() {
    case reserve(rig, 1) {
      custody.Reserved(_) -> "reserved"
      custody.NotFree(custody.Busy) -> "busy"
      other -> string.inspect(other)
    }
  }
  let results = support.spawn_collect(list.repeat(attempt, 12), 10_000)
  assert list.count(results, fn(r) { r == "reserved" }) == 1
  assert list.count(results, fn(r) { r == "busy" }) == 11
}

fn always() -> Bool {
  True
}
