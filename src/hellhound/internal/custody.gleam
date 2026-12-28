//// Session custody over a record store.
////
//// One sealed record per session, keyed by a digest of its reference. Every
//// transition is a compare-and-set on the record's version, so any number of
//// processes or nodes may share one store:
////
//// - `install` inserts the record a login command names; resubmitting the
////   same command returns the same receipt, and a command older than the
////   retention horizon is refused;
//// - `reserve` marks the refresh token as held by one refresh until a time.
////   Only a reservation authorises a provider call. When the time passes
////   without a report, the token is never released: the provider may have
////   replaced it;
//// - `report` records how that refresh ended, and may be repeated;
//// - `abandon` gives up a save that was never confirmed;
//// - `remove` replaces the session with a tombstone kept for the retention
////   horizon, so a late install recovery cannot bring it back.
////
//// Two facts have two types. `Fresh` is what the provider has issued, and
//// `SessionToken` is what the store has. Only this module turns the first into
//// the second, by saving it.
////
//// Lifetimes are wall-clock Unix seconds, because a durable store outlives
//// any one node's monotonic clock.

import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/timestamp
import hellhound/internal/port.{type Port}
import hellhound/internal/quarantine
import hellhound/internal/redacted.{type Redacted}
import hellhound/internal/sealed.{type Keys}
import hellhound/internal/secure
import hellhound/store.{type StoreError, Record}

const kind = "hellhound.session.v1"

/// How many compare-and-set conflicts a transition retries.
const attempts = 8

type Tokens {
  Tokens(
    access_token: String,
    token_type: String,
    expires_at: Option(Int),
    refresh_token: Option(String),
    id_token: Option(String),
    scopes: List(String),
  )
}

/// Tokens the provider has just issued. The store does not have them yet, and
/// nobody outside this module can open them: `install` and `report` turn them
/// into a session's tokens by saving them.
pub opaque type Fresh {
  Fresh(tokens: Redacted(Tokens))
}

/// A token for the provider only: to refresh with, or to revoke. It opens as
/// a part of the request to the provider.
pub opaque type ForProvider {
  ForProvider(token: Redacted(String), hint: String)
}

/// Seal a token answer as it arrives. An empty `scopes` means that the
/// provider stated none.
pub fn fresh(
  access_token access_token: String,
  token_type token_type: String,
  expires_at expires_at: Option(Int),
  refresh_token refresh_token: Option(String),
  id_token id_token: Option(String),
  scopes scopes: List(String),
) -> Fresh {
  Fresh(
    redacted.new(Tokens(
      access_token:,
      token_type:,
      expires_at:,
      refresh_token:,
      id_token:,
      scopes:,
    )),
  )
}

fn refresh_token_for_provider(token: String) -> ForProvider {
  ForProvider(token: redacted.new(token), hint: "refresh_token")
}

/// What a refresh leaves valid at the provider when it is not saved.
pub type Brought {
  NewRefreshToken(ForProvider)
  /// No refresh token, or the one that was sent. Without a stated lifetime,
  /// nobody knows when the access token ends.
  OnlyAccessToken(lifetime_stated: Bool)
}

pub fn brought(
  refresh_token: Option(String),
  sent sent: ForProvider,
  lifetime_stated lifetime_stated: Bool,
) -> Brought {
  case refresh_token {
    Some(token) ->
      case token == redacted.reveal(sent.token) {
        True -> OnlyAccessToken(lifetime_stated:)
        False -> NewRefreshToken(refresh_token_for_provider(token))
      }
    None -> OnlyAccessToken(lifetime_stated:)
  }
}

pub fn refresh_form(refresh_token: ForProvider) -> List(#(String, String)) {
  [
    #("grant_type", "refresh_token"),
    #("refresh_token", redacted.reveal(refresh_token.token)),
  ]
}

pub fn revocation_form(token: ForProvider) -> List(#(String, String)) {
  [
    #("token", redacted.reveal(token.token)),
    #("token_type_hint", token.hint),
  ]
}

/// The verified identity as sealed in custody: the login ID token's issuer,
/// subject and claims (JSON text).
pub type Identity {
  Identity(issuer: String, subject: String, claims: String)
}

pub type Evidence {
  Evidence(nonce: String, auth_time: Option(Int))
}

pub type RefreshState {
  Ready
  /// One refresh may be at the provider. Its process has stopped by `until`.
  Held(dispatch_id: String, until: Int)
  /// The refresh token must never be sent again.
  Spent(Why)
}

pub type Why {
  /// The provider says the refresh token is no longer valid.
  Refused
  /// It may have been used, and no usable answer came back.
  Uncertain(quarantine.Reason)
}

type Entry {
  Entry(
    provider: String,
    install: String,
    identity: Identity,
    evidence: Evidence,
    tokens: Tokens,
    revision: Int,
    refresh: RefreshState,
    created_at: Int,
    last_used_at: Int,
    /// The last eight publications: #(command_id, revision). The receipts of
    /// nodes that run Hellhound 0.6 or older on the same store; not read here.
    publications: List(#(String, Int)),
  )
}

type Stored {
  Live(Entry)
  /// `keep_until`: the logout asked to leave the tokens valid. The tombstone
  /// says so at least until this time, when a refresh under way has ended.
  Ended(provider: String, install: String, keep_until: Option(Int))
}

pub type Custody {
  Custody(
    port: Port,
    keys: Keys,
    clock: fn() -> Int,
    absolute: Int,
    idle: Int,
    /// How long tombstones and install receipts are kept, and how old an
    /// install command may be.
    retention: Int,
    /// The in-memory store's epoch, which prefixes its references.
    epoch: Option(fn() -> Result(String, StoreError)),
  )
}

/// A session as the store showed it. It may be of any age, so it gives facts
/// and no token that a caller could use.
pub opaque type Alive {
  Alive(reference: Redacted(String), entry: Redacted(Entry))
}

pub fn reference(alive: Alive) -> String {
  redacted.reveal(alive.reference)
}

pub fn provider(alive: Alive) -> String {
  redacted.reveal(alive.entry).provider
}

pub fn revision(alive: Alive) -> Int {
  redacted.reveal(alive.entry).revision
}

/// The identity of the login.
pub fn identity(alive: Alive) -> Identity {
  redacted.reveal(alive.entry).identity
}

/// The claims of the latest ID token, as JSON text.
pub fn current_claims(alive: Alive) -> Result(String, Nil) {
  option.to_result(redacted.reveal(alive.entry).tokens.id_token, Nil)
  |> result.try(payload_text)
}

/// The claims of a verified ID token exactly as signed.
pub fn payload_text(id_token: String) -> Result(String, Nil) {
  case string.split(id_token, ".") {
    [_, payload, _] ->
      bit_array.base64_url_decode(payload) |> result.try(bit_array.to_string)
    _ -> Error(Nil)
  }
}

/// What a refresh needs to know of an earlier read. It has no tokens.
pub type Ticket {
  Ticket(reference: Redacted(String), revision: Int)
}

pub fn ticket(alive: Alive) -> Ticket {
  Ticket(reference: alive.reference, revision: revision(alive))
}

/// The session's token. Only `alive_now` makes one, from what a completed read
/// or write of the store has just shown.
pub opaque type SessionToken {
  SessionToken(
    alive: Alive,
    access_token: AccessToken,
    expires_at: Option(Int),
    scopes: List(String),
  )
}

/// `string.inspect` shows no token value.
pub opaque type AccessToken {
  AccessToken(reveal: fn() -> String, token_type: String)
}

fn alive_now(reference: String, entry: Entry) -> SessionToken {
  let access_token = entry.tokens.access_token
  SessionToken(
    alive: Alive(reference: redacted.new(reference), entry: redacted.new(entry)),
    access_token: AccessToken(
      reveal: fn() { access_token },
      token_type: entry.tokens.token_type,
    ),
    expires_at: entry.tokens.expires_at,
    scopes: entry.tokens.scopes,
  )
}

pub fn session(token: SessionToken) -> Alive {
  token.alive
}

/// None when the session has no access token.
pub fn access_token(token: SessionToken) -> Option(AccessToken) {
  case token.access_token.reveal() {
    "" -> None
    _ -> Some(token.access_token)
  }
}

pub fn expires_at(token: SessionToken) -> Option(Int) {
  token.expires_at
}

pub fn scopes(token: SessionToken) -> List(String) {
  token.scopes
}

pub fn reveal(token: AccessToken) -> String {
  token.reveal()
}

pub fn token_type(token: AccessToken) -> String {
  token.token_type
}

pub type ReadError {
  /// Known to have ended, or never to have existed.
  Gone(Gone)
  /// The record did not open: tampered, or sealed with an unknown key.
  Unreadable
  Unavailable
}

pub type Gone {
  /// Unknown, logged out or expired.
  Missing
  /// Logged out, and the application asked to leave the tokens valid.
  TokensKept
  /// The in-memory store restarted since the reference was issued.
  Lost
}

// ---------------------------------------------------------------------------
// References and keys

/// A new session reference: 256 random bits, prefixed with the in-memory
/// store's epoch when it answers.
pub fn new_reference(custody: Custody) -> String {
  let random = secure.random_token(32)
  case option.map(custody.epoch, fn(epoch) { epoch() }) {
    Some(Ok(epoch)) -> epoch <> "." <> random
    _ -> random
  }
}

fn key(reference: String) -> String {
  "session:" <> secure.sha256_hex(reference)
}

fn record_expiry(custody: Custody, entry: Entry) -> Int {
  let lifetime =
    int.min(
      entry.created_at + custody.absolute,
      entry.last_used_at + custody.idle,
    )
  int.max(lifetime, entry.created_at + custody.retention)
}

fn expired(custody: Custody, entry: Entry, now: Int) -> Bool {
  now >= entry.created_at + custody.absolute
  || now >= entry.last_used_at + custody.idle
}

// ---------------------------------------------------------------------------
// Reading

fn read(
  custody: Custody,
  reference: String,
) -> Result(Option(#(Stored, Int)), ReadError) {
  use found <- result.try(
    port.get(custody.port, key(reference))
    |> result.replace_error(Unavailable),
  )
  case found {
    None -> Ok(None)
    Some(record) ->
      open(custody, key(reference), record.version, record.sealed)
      |> result.map(fn(stored) { Some(#(stored, record.version)) })
      |> result.replace_error(Unreadable)
  }
}

fn missing(custody: Custody, reference: String) -> ReadError {
  case custody.epoch, string.split_once(reference, ".") {
    Some(epoch), Ok(#(prefix, _)) ->
      case epoch() {
        Ok(current) if current != prefix -> Gone(Lost)
        _ -> Gone(Missing)
      }
    _, _ -> Gone(Missing)
  }
}

/// The live session for `reference`. A use restarts its idle period; the
/// write is coalesced (at most once per `granularity` seconds) and its
/// failure ignored.
pub fn get(custody: Custody, reference: String) -> Result(Alive, ReadError) {
  read_alive(custody, reference) |> result.map(session)
}

/// Which token the caller can use.
pub type Wanted {
  /// One that is valid for longer than this many seconds.
  ValidFor(seconds: Int)
  /// One of a later revision.
  NewerThan(revision: Int)
}

pub type Found {
  Usable(SessionToken)
  /// The session is alive, and its token is not the one that is wanted.
  NotUsable(Alive)
}

/// Read the session and choose in one step, so that a caller holds either a
/// token or a reason to refresh, and never both.
pub fn token(
  custody: Custody,
  reference: String,
  wanted: Wanted,
) -> Result(Found, ReadError) {
  use token <- result.map(read_alive(custody, reference))
  let usable = case wanted, token.expires_at {
    ValidFor(seconds), Some(at) -> at - custody.clock() > seconds
    ValidFor(_), None -> True
    NewerThan(known), _ -> revision(token.alive) > known
  }
  case usable {
    True -> Usable(token)
    False -> NotUsable(token.alive)
  }
}

fn read_alive(
  custody: Custody,
  reference: String,
) -> Result(SessionToken, ReadError) {
  use #(entry, version) <- result.try(live(
    custody,
    reference,
    None,
    read(custody, reference),
  ))
  touch(custody, reference, entry, version, custody.clock())
}

/// The one rule for a session that can still be used: present, not ended, of
/// this provider when one is given, and inside its lifetime.
fn live(
  custody: Custody,
  reference: String,
  provider: Option(String),
  found: Result(Option(#(Stored, Int)), ReadError),
) -> Result(#(Entry, Int), ReadError) {
  use found <- result.try(found)
  case found {
    None -> Error(missing(custody, reference))
    Some(#(Ended(keep_until: Some(_), ..), _)) -> Error(Gone(TokensKept))
    Some(#(Ended(keep_until: None, ..), _)) -> Error(Gone(Missing))
    Some(#(Live(entry), version)) ->
      case
        expired(custody, entry, custody.clock())
        || option.unwrap(provider, entry.provider) != entry.provider
      {
        True -> Error(Gone(Missing))
        False -> Ok(#(entry, version))
      }
  }
}

fn touch(
  custody: Custody,
  reference: String,
  entry: Entry,
  version: Int,
  now: Int,
) -> Result(SessionToken, ReadError) {
  let granularity = int.clamp(custody.idle / 10, 1, 60)
  case now - entry.last_used_at >= granularity {
    False -> Ok(alive_now(reference, entry))
    True -> {
      let touched = Entry(..entry, last_used_at: now)
      case write(custody, reference, Live(touched), version) {
        Ok(store.Written) -> Ok(alive_now(reference, touched))
        // The session has changed since it was read.
        Ok(store.VersionConflict) -> {
          use #(entry, _) <- result.map(live(
            custody,
            reference,
            None,
            read(custody, reference),
          ))
          alive_now(reference, entry)
        }
        Error(_) -> Ok(alive_now(reference, entry))
      }
    }
  }
}

fn write(
  custody: Custody,
  reference: String,
  stored: Stored,
  version: Int,
) -> Result(store.WriteOutcome, StoreError) {
  let next = version + 1
  let expires_at = case stored {
    Live(entry) -> record_expiry(custody, entry)
    Ended(keep_until:, ..) ->
      int.max(custody.clock() + custody.retention, option.unwrap(keep_until, 0))
  }
  port.put(
    custody.port,
    Record(
      key: key(reference),
      version: next,
      expires_at: timestamp.from_unix_seconds(expires_at),
      sealed: seal(custody, key(reference), next, stored),
    ),
    store.AtVersion(version),
  )
}

fn always() -> Bool {
  True
}

/// Apply `step` to the live session with compare-and-set, retrying on a
/// conflicting write while `may_repeat`.
fn transition(
  custody: Custody,
  reference: String,
  provider: String,
  remaining: Int,
  may_repeat: fn() -> Bool,
  failure: fn(ReadError) -> a,
  step: fn(Entry, Int) -> Step(a),
) -> a {
  case live(custody, reference, Some(provider), read(custody, reference)) {
    Error(error) -> failure(error)
    Ok(#(entry, version)) -> {
      let commit = fn(stored, answer: fn() -> a, unknown) {
        case write(custody, reference, stored, version) {
          Ok(store.Written) -> answer()
          Ok(store.VersionConflict) ->
            case remaining > 1 && may_repeat() {
              True ->
                transition(
                  custody,
                  reference,
                  provider,
                  remaining - 1,
                  may_repeat,
                  failure,
                  step,
                )
              False -> failure(Unavailable)
            }
          Error(store.StoreUnavailable) | Error(store.StoreFull) ->
            failure(Unavailable)
          Error(store.StoreOutcomeUnknown) -> unknown
        }
      }
      case step(entry, version) {
        Unchanged(answer) -> answer(alive_now(reference, entry))
        Save(entry:, answer:, unknown:) ->
          commit(
            Live(entry),
            fn() { answer(alive_now(reference, entry)) },
            unknown,
          )
        End(tombstone:, answer:, unknown:) ->
          commit(tombstone, fn() { answer }, unknown)
      }
    }
  }
}

/// `answer` gets the session's token only after the read or the write is
/// complete. `unknown`: the answer when the store may or may not have written.
type Step(a) {
  Unchanged(answer: fn(SessionToken) -> a)
  Save(entry: Entry, answer: fn(SessionToken) -> a, unknown: a)
  End(tombstone: Stored, answer: a, unknown: a)
}

// ---------------------------------------------------------------------------
// Install

pub type Install {
  Install(
    reference: String,
    command_id: String,
    /// Unix seconds when the command was created.
    issued_at: Int,
    provider: String,
    identity: Identity,
    evidence: Evidence,
    tokens: Fresh,
    /// The scopes when the answer stated none.
    requested_scopes: List(String),
  )
}

pub type InstallReply {
  /// Installed now, or the receipt of an earlier identical installation.
  Installed(revision: Int)
  /// The command was installed and its session has since ended.
  InstallEnded
  /// The command is older than the retention horizon.
  InstallExpired
  /// The store may or may not have installed it.
  InstallUnknown
}

pub fn install(custody: Custody, command: Install) -> InstallReply {
  let now = custody.clock()
  case now - command.issued_at > custody.retention {
    True -> InstallExpired
    False -> {
      let tokens = redacted.reveal(command.tokens.tokens)
      let entry =
        Entry(
          provider: command.provider,
          install: command.command_id,
          identity: command.identity,
          evidence: command.evidence,
          tokens: Tokens(..tokens, scopes: case tokens.scopes {
            [] -> command.requested_scopes
            stated -> stated
          }),
          revision: 1,
          refresh: Ready,
          created_at: command.issued_at,
          last_used_at: now,
          publications: [],
        )
      let record =
        Record(
          key: key(command.reference),
          version: 1,
          expires_at: timestamp.from_unix_seconds(record_expiry(custody, entry)),
          sealed: seal(custody, key(command.reference), 1, Live(entry)),
        )
      case port.put(custody.port, record, store.Absent) {
        Ok(store.Written) -> Installed(1)
        Ok(store.VersionConflict) ->
          case read(custody, command.reference) {
            Ok(Some(#(Live(existing), _)))
              if existing.install == command.command_id
            -> Installed(existing.revision)
            Ok(Some(_)) -> InstallEnded
            Ok(None) -> InstallUnknown
            Error(_) -> InstallUnknown
          }
        Error(_) -> InstallUnknown
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Refresh reservation

pub type Dispatch {
  Dispatch(
    reference: Redacted(String),
    provider: String,
    dispatch_id: String,
    /// The record's version and the tokens' revision when it was reserved.
    version: Int,
    revision: Int,
    refresh_token: ForProvider,
    identity: Redacted(Identity),
    evidence: Redacted(Evidence),
    scopes: List(String),
  )
}

/// Why no refresh can start.
pub type NotFree {
  /// Another refresh is under way.
  Busy
  /// The holder has stopped without a recorded outcome.
  HolderStopped
  RefreshTokenSpent(Why)
  /// The session was refreshed since the caller's revision: its token now.
  Stale(SessionToken)
  NoRefreshToken
}

pub type Reservation {
  Reserved(Dispatch)
  /// The store may or may not hold the reservation. Nothing was sent.
  ReservationUnknown(Dispatch)
  NotFree(NotFree)
  ReservationFailed(ReadError)
}

// How far the clocks of two nodes may differ, and one second because the
// clock counts whole seconds.
const margin_seconds = 6

/// How long one refresh may keep its reservation. The stored end and the end
/// of its process both come from this value: the process ends `margin_seconds`
/// before `until`, so a node whose clock runs up to 5 s ahead is right when it
/// says that the holder has stopped.
pub opaque type Hold {
  Hold(until: Int, stop_at: Int)
}

/// A hold that gives its process `work_ms` from now.
pub fn hold(custody: Custody, work_ms: Int) -> Hold {
  let seconds = { work_ms + 999 } / 1000
  Hold(
    until: custody.clock() + seconds + margin_seconds,
    stop_at: secure.monotonic_ms() + seconds * 1000,
  )
}

/// How long the process may still run. The wall clock counts too: it goes on
/// while the machine sleeps.
pub fn left_ms(custody: Custody, hold: Hold) -> Int {
  int.min(
    hold.stop_at - secure.monotonic_ms(),
    { hold.until - margin_seconds - custody.clock() } * 1000,
  )
}

/// Whether a refresh of this session could start when it was read.
pub fn free(custody: Custody, alive: Alive) -> Result(Nil, NotFree) {
  refresh_token(custody, redacted.reveal(alive.entry)) |> result.replace(Nil)
}

fn refresh_token(custody: Custody, entry: Entry) -> Result(String, NotFree) {
  case entry.refresh, entry.tokens.refresh_token {
    Held(until:, ..), _ ->
      Error(case custody.clock() >= until {
        True -> HolderStopped
        False -> Busy
      })
    Spent(why), _ -> Error(RefreshTokenSpent(why))
    Ready, None -> Error(NoRefreshToken)
    Ready, Some(refresh_token) -> Ok(refresh_token)
  }
}

pub fn reserve(
  custody: Custody,
  ticket: Ticket,
  provider: String,
  hold: Hold,
) -> Reservation {
  let Ticket(reference: hidden, revision:) = ticket
  let reference = redacted.reveal(hidden)
  use entry, version <- transition(
    custody,
    reference,
    provider,
    attempts,
    always,
    ReservationFailed,
  )
  case refresh_token(custody, entry) {
    _ if entry.revision != revision ->
      Unchanged(fn(token) { NotFree(Stale(token)) })
    Error(reason) -> Unchanged(fn(_) { NotFree(reason) })
    Ok(refresh_token) -> {
      let dispatch =
        Dispatch(
          reference: hidden,
          provider:,
          dispatch_id: secure.random_token(18),
          version:,
          revision: entry.revision,
          refresh_token: refresh_token_for_provider(refresh_token),
          identity: redacted.new(entry.identity),
          evidence: redacted.new(entry.evidence),
          scopes: entry.tokens.scopes,
        )
      let held = Held(dispatch_id: dispatch.dispatch_id, until: hold.until)
      Save(
        Entry(..entry, refresh: held),
        answer: fn(_) { Reserved(dispatch) },
        unknown: ReservationUnknown(dispatch),
      )
    }
  }
}

// ---------------------------------------------------------------------------
// Report

/// How the one provider call of a dispatch ended.
pub type Outcome(tokens, unused) {
  Refreshed(tokens)
  /// The refresh token was not used: not sent, or refused before the grant.
  NotUsed(unused)
  Unusable(Why)
}

pub type Reported {
  /// The store holds the outcome. The session's token as it is now.
  Recorded(SessionToken)
  /// The session is known to have ended.
  SessionOver(Gone)
  /// The store is silent, or the record does not open. This report wrote
  /// nothing. Report again.
  Unconfirmed
  /// The store may have written, and its answer was lost. Report again.
  PerhapsRecorded
}

/// Record how a dispatch ended. Repeating a report is safe. `may_repeat` says
/// whether there is time to write again after a conflict.
pub fn report(
  custody: Custody,
  dispatch: Dispatch,
  outcome: Outcome(Fresh, unused),
  may_repeat may_repeat: fn() -> Bool,
) -> Reported {
  let reference = redacted.reveal(dispatch.reference)
  use entry, version <- transition(
    custody,
    reference,
    dispatch.provider,
    attempts,
    may_repeat,
    fn(error) {
      case error {
        Gone(gone) -> SessionOver(gone)
        Unreadable | Unavailable -> Unconfirmed
      }
    },
  )
  let record = fn(entry) {
    Save(entry, answer: Recorded, unknown: PerhapsRecorded)
  }
  let held = case entry.refresh {
    Held(dispatch_id:, ..) -> dispatch_id == dispatch.dispatch_id
    _ -> False
  }
  case outcome {
    // The stored tokens are still the ones this dispatch replaced.
    Refreshed(fresh) if entry.revision == dispatch.revision ->
      record(
        Entry(
          ..entry,
          tokens: updated(entry.tokens, redacted.reveal(fresh.tokens)),
          revision: entry.revision + 1,
          refresh: Ready,
          last_used_at: custody.clock(),
        ),
      )
    // At the reserved version the reservation is not in the store yet. This
    // write makes a late one conflict.
    NotUsed(_) if held || version == dispatch.version ->
      record(Entry(..entry, refresh: Ready))
    Unusable(why) if entry.revision == dispatch.revision ->
      record(Entry(..entry, refresh: Spent(why)))
    // An earlier report saved them, and its answer was lost: only the holder
    // of a reservation can move the session to a new revision.
    Refreshed(_) -> Unchanged(Recorded)
    // The refresh token is free: an earlier report said so, or the reservation
    // never landed. It cannot land now, because the version has moved on.
    NotUsed(_) -> Unchanged(Recorded)
    // The spent refresh token is no longer the one of this session.
    Unusable(_) -> Unchanged(Recorded)
  }
}

/// What became of tokens whose save was never confirmed.
pub type Abandoned {
  /// The save had landed. The tokens are in use.
  WasSaved
  /// They are not in the store, and no late save can put them there.
  NotSaved
  /// The session has ended, so they are not in the store.
  SessionEnded(Gone)
  /// The store is silent.
  SaveUnknown
}

/// Stop trying to save. This is a write and not only a read: it takes the
/// version that a save still on its way would need. When the provider sent no
/// new refresh token, the stored one stays in use (RFC 6749 §6).
pub fn abandon(
  custody: Custody,
  dispatch: Dispatch,
  brought: Brought,
  may_repeat may_repeat: fn() -> Bool,
) -> Abandoned {
  use entry, _ <- transition(
    custody,
    redacted.reveal(dispatch.reference),
    dispatch.provider,
    attempts,
    may_repeat,
    fn(error) {
      case error {
        Gone(gone) -> SessionEnded(gone)
        Unreadable | Unavailable -> SaveUnknown
      }
    },
  )
  case entry.revision == dispatch.revision {
    False -> Unchanged(fn(_) { WasSaved })
    True ->
      Save(
        Entry(..entry, refresh: case brought {
          NewRefreshToken(_) -> Spent(Uncertain(quarantine.lost()))
          OnlyAccessToken(..) -> Ready
        }),
        answer: fn(_) { NotSaved },
        unknown: SaveUnknown,
      )
  }
}

/// What the answer does not state stays as it was.
fn updated(stored: Tokens, fresh: Tokens) -> Tokens {
  Tokens(
    ..fresh,
    refresh_token: option.or(fresh.refresh_token, stored.refresh_token),
    id_token: option.or(fresh.id_token, stored.id_token),
    scopes: case fresh.scopes {
      [] -> stored.scopes
      stated -> stated
    },
  )
}

// ---------------------------------------------------------------------------
// Removal

pub type Removal {
  /// `id_token` is the hint for the provider's logout. `revocable` is the
  /// refresh token, or the access token when there is no refresh token.
  Removed(id_token: Option(String), revocable: Option(ForProvider))
  RemovalMissing
  RemovalFailed
}

/// What a refresh under way does with the tokens it still brings.
pub type LateTokens {
  RevokeLateTokens
  KeepLateTokens
}

/// End a session by reference, whatever its revision, leaving a tombstone.
pub fn remove(
  custody: Custody,
  reference: String,
  provider: String,
  late: LateTokens,
) -> Removal {
  use entry, _ <- transition(
    custody,
    reference,
    provider,
    attempts,
    always,
    fn(error) {
      case error {
        Gone(_) -> RemovalMissing
        _ -> RemovalFailed
      }
    },
  )
  let keep_until = case late, entry.refresh {
    RevokeLateTokens, _ -> None
    KeepLateTokens, Held(until:, ..) -> Some(until)
    KeepLateTokens, _ -> Some(0)
  }
  let revocable = case entry.tokens.refresh_token, entry.tokens.access_token {
    Some(token), _ -> Some(refresh_token_for_provider(token))
    None, "" -> None
    None, token ->
      Some(ForProvider(token: redacted.new(token), hint: "access_token"))
  }
  End(
    Ended(provider: entry.provider, install: entry.install, keep_until:),
    answer: Removed(id_token: entry.tokens.id_token, revocable:),
    unknown: RemovalFailed,
  )
}

// ---------------------------------------------------------------------------
// Sealed encoding

fn seal(
  custody: Custody,
  key: String,
  version: Int,
  stored: Stored,
) -> BitArray {
  sealed.seal(
    custody.keys,
    kind:,
    key:,
    version:,
    plaintext: bit_array.from_string(json.to_string(encode(stored))),
  )
}

fn open(
  custody: Custody,
  key: String,
  version: Int,
  value: BitArray,
) -> Result(Stored, Nil) {
  use plain <- result.try(sealed.open(
    custody.keys,
    kind:,
    key:,
    version:,
    sealed: value,
  ))
  use text <- result.try(bit_array.to_string(plain))
  json.parse(text, stored_decoder()) |> result.replace_error(Nil)
}

fn encode(stored: Stored) -> json.Json {
  case stored {
    Ended(provider:, install:, keep_until:) ->
      json.object([
        #("ended", json.bool(True)),
        #("provider", json.string(provider)),
        #("install", json.string(install)),
        #("keep_until", json.nullable(keep_until, json.int)),
      ])
    Live(entry) ->
      json.object([
        #("provider", json.string(entry.provider)),
        #("install", json.string(entry.install)),
        #("issuer", json.string(entry.identity.issuer)),
        #("subject", json.string(entry.identity.subject)),
        #("claims", json.string(entry.identity.claims)),
        #("nonce", json.string(entry.evidence.nonce)),
        #("auth_time", json.nullable(entry.evidence.auth_time, json.int)),
        #("access_token", json.string(entry.tokens.access_token)),
        #("token_type", json.string(entry.tokens.token_type)),
        #("expires_at", json.nullable(entry.tokens.expires_at, json.int)),
        #(
          "refresh_token",
          json.nullable(entry.tokens.refresh_token, json.string),
        ),
        #("id_token", json.nullable(entry.tokens.id_token, json.string)),
        #("scopes", json.array(entry.tokens.scopes, json.string)),
        #("revision", json.int(entry.revision)),
        #("refresh", encode_refresh(entry.refresh)),
        #("created_at", json.int(entry.created_at)),
        #("last_used_at", json.int(entry.last_used_at)),
        #(
          "publications",
          json.array(entry.publications, fn(p) {
            json.preprocessed_array([json.string(p.0), json.int(p.1)])
          }),
        ),
      ])
  }
}

fn encode_refresh(state: RefreshState) -> json.Json {
  case state {
    Ready -> json.object([#("state", json.string("idle"))])
    // Nodes on 0.6 or older require `command` and do not compare it.
    Held(dispatch_id:, until:) ->
      json.object([
        #("state", json.string("outstanding")),
        #("dispatch", json.string(dispatch_id)),
        #("command", json.string(dispatch_id)),
        #("lease_until", json.int(until)),
      ])
    Spent(Uncertain(reason)) ->
      json.object([
        #("state", json.string("quarantined")),
        #("command", json.string("")),
        #("reason", json.string(quarantine.name(reason))),
      ])
    Spent(Refused) -> json.object([#("state", json.string("revoked"))])
  }
}

fn stored_decoder() -> decode.Decoder(Stored) {
  let ended = {
    use _ <- decode.field("ended", decode.bool)
    use provider <- decode.field("provider", decode.string)
    use install <- decode.field("install", decode.string)
    // Nodes on 0.6 or older do not write it, and ignore it.
    use keep_until <- decode.optional_field(
      "keep_until",
      None,
      decode.optional(decode.int),
    )
    decode.success(Ended(provider:, install:, keep_until:))
  }
  let live = {
    use provider <- decode.field("provider", decode.string)
    use install <- decode.field("install", decode.string)
    use issuer <- decode.field("issuer", decode.string)
    use subject <- decode.field("subject", decode.string)
    use claims <- decode.field("claims", decode.string)
    use nonce <- decode.field("nonce", decode.string)
    use auth_time <- decode.field("auth_time", decode.optional(decode.int))
    use access_token <- decode.field("access_token", decode.string)
    use token_type <- decode.field("token_type", decode.string)
    use expires_at <- decode.field("expires_at", decode.optional(decode.int))
    use refresh_token <- decode.field(
      "refresh_token",
      decode.optional(decode.string),
    )
    use id_token <- decode.field("id_token", decode.optional(decode.string))
    use scopes <- decode.field("scopes", decode.list(decode.string))
    use revision <- decode.field("revision", decode.int)
    use refresh <- decode.field("refresh", refresh_decoder())
    use created_at <- decode.field("created_at", decode.int)
    use last_used_at <- decode.field("last_used_at", decode.int)
    use publications <- decode.field(
      "publications",
      decode.list({
        use command <- decode.field(0, decode.string)
        use revision <- decode.field(1, decode.int)
        decode.success(#(command, revision))
      }),
    )
    decode.success(
      Live(Entry(
        provider:,
        install:,
        identity: Identity(issuer:, subject:, claims:),
        evidence: Evidence(nonce:, auth_time:),
        tokens: Tokens(
          access_token:,
          token_type:,
          expires_at:,
          refresh_token:,
          id_token:,
          scopes:,
        ),
        revision:,
        refresh:,
        created_at:,
        last_used_at:,
        publications:,
      )),
    )
  }
  decode.one_of(ended, [live])
}

fn refresh_decoder() -> decode.Decoder(RefreshState) {
  use state <- decode.field("state", decode.string)
  case state {
    "idle" -> decode.success(Ready)
    "revoked" -> decode.success(Spent(Refused))
    "outstanding" -> {
      use dispatch_id <- decode.field("dispatch", decode.string)
      use until <- decode.field("lease_until", decode.int)
      decode.success(Held(dispatch_id:, until:))
    }
    // Written by nodes on 0.6 or older when a lease has run out.
    "orphaned" -> {
      use dispatch_id <- decode.field("dispatch", decode.string)
      decode.success(Held(dispatch_id:, until: 0))
    }
    "quarantined" -> {
      use reason <- decode.field("reason", decode.string)
      decode.success(Spent(Uncertain(quarantine.reason(reason))))
    }
    _ -> decode.failure(Ready, "refresh state")
  }
}
