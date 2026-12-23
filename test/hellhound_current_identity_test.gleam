//// Current claims and the bounded claims read, against the scripted
//// provider: replacement on every refresh path, the zero-call read, one
//// shared renewal, the two not-renewed reasons, the renewal circuit, and
//// the login-pinned authentication accessors.

import gleam/dict
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/list
import gleam/option.{Some}
import gleam/result
import gleam/time/duration
import gleam/time/timestamp
import hellhound
import hellhound/config
import hellhound/telemetry
import hellhound_login_test.{authorize, logged_in, settings, start, with_clock}
import hellhound_store_support as faults
import hellhound_test_support as support
import sinal

const quarter_hour = 900

fn bound(client: hellhound.Client) -> hellhound.ClaimsAge {
  let assert Ok(age) =
    hellhound.claims_age(client, duration.seconds(quarter_hour))
  age
}

fn roles(identity: hellhound.VerifiedIdentity) -> List(String) {
  hellhound.decode_claims(
    identity,
    decode.at(["roles"], decode.list(decode.string)),
  )
  // A missing roles claim means no roles.
  |> option.from_result
  |> option.unwrap([])
}

fn role_claims(names: List(String)) -> List(#(String, Dynamic)) {
  [#("roles", dynamic.list(list.map(names, dynamic.string)))]
}

/// Script the claims of every ID token issued from now on.
fn claims(
  provider: support.Provider,
  entries: List(#(String, Dynamic)),
) -> Nil {
  support.set_json_claims(provider, dict.from_list(entries))
}

/// An `iat` claim `seconds` in the past: past the quarter-hour bound when
/// `seconds` is above it.
fn issued_ago(seconds: Int) -> #(String, Dynamic) {
  #("iat", dynamic.int(support.now_seconds() - seconds))
}

fn script_refreshes(
  provider: support.Provider,
  behaviour: support.Behaviour,
) -> Nil {
  list.each(support.refresh_tokens(provider), fn(token) {
    support.script(provider, support.Refresh(token), behaviour)
  })
}

fn current_roles(
  client: hellhound.Client,
  session: hellhound.Session,
) -> List(String) {
  let assert Ok(current) =
    hellhound.current_identity(client, session, bound(client))
  roles(hellhound.current_claims(current))
}

// --- claims_age ------------------------------------------------------------

pub fn claims_age_refuses_less_than_a_minute_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let age = fn(seconds) {
    hellhound.claims_age(client, duration.seconds(seconds))
  }
  assert age(59) == Error(Nil)
  // The default clock tolerance.
  assert age(5) == Error(Nil)
  assert age(0) == Error(Nil)
  assert age(-900) == Error(Nil)
  let assert Ok(_) = age(60)
  let assert Ok(_) = age(900)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// The bound must be greater than the clock tolerance of the client it is
/// built from.
pub fn claims_age_refuses_a_bound_within_the_clock_tolerance_test() {
  let provider = support.provider_start(support.Standard)
  let client =
    start(
      settings(provider) |> config.with_clock_tolerance(duration.seconds(120)),
    )
  let age = fn(seconds) {
    hellhound.claims_age(client, duration.seconds(seconds))
  }
  assert age(59) == Error(Nil)
  assert age(60) == Error(Nil)
  assert age(120) == Error(Nil)
  let assert Ok(_) = age(121)
  hellhound.stop(client)
  support.provider_stop(provider)
}

// --- Current claims follow every refresh path --------------------------------

/// A role change is shown by `session_identity` and `current_identity` on a
/// session read after `refresh`, `access_token` and `restore_session`.
pub fn a_role_change_is_read_after_each_refresh_path_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, role_claims(["admin", "operator"]))
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  assert roles(hellhound.session_identity(session)) == ["admin", "operator"]
  assert current_roles(client, session) == ["admin", "operator"]

  // refresh: the next token lives 10 s, inside the refresh margin.
  claims(provider, role_claims(["operator"]))
  script_refreshes(provider, support.TokenIntField("expires_in", 10))
  let assert Ok(refreshed) = hellhound.refresh(client, session)
  assert roles(hellhound.session_identity(refreshed.session)) == ["operator"]
  assert current_roles(client, refreshed.session) == ["operator"]
  // The earlier value is a view of what custody held when it was read; the
  // bounded read goes to custody.
  assert roles(hellhound.session_identity(session)) == ["admin", "operator"]
  assert current_roles(client, session) == ["operator"]

  // restore_session reads the replaced claims.
  let assert Ok(restored) =
    hellhound.restore_session(client, hellhound.session_reference(session))
  assert roles(hellhound.session_identity(restored)) == ["operator"]

  // access_token: the margin refresh returns a token without a roles claim.
  // Replacement is whole, so no role survives.
  claims(provider, [])
  let requests = support.token_requests(provider)
  let assert Ok(access) = hellhound.access_token(client, restored)
  assert support.token_requests(provider) == requests + 1
  assert roles(hellhound.session_identity(access.session)) == []
  assert current_roles(client, access.session) == []
  let assert Ok(restored) =
    hellhound.restore_session(client, hellhound.session_reference(session))
  assert roles(hellhound.session_identity(restored)) == []
  hellhound.stop(client)
  support.provider_stop(provider)
}

fn durable_client(
  provider: support.Provider,
) -> #(hellhound.Client, faults.Control) {
  let #(custody, control) = faults.memory()
  let client =
    start(
      settings(provider)
      |> config.with_store_timeout(duration.milliseconds(200))
      |> config.with_custody_store(custody)
      |> config.with_sealing_key(faults.sealing_key()),
    )
  #(client, control)
}

/// An unconfirmed publication is returned as it is; after `recover_refresh`
/// the role change is read and no second provider call is made.
pub fn an_unconfirmed_renewal_recovers_without_a_second_call_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000), ..role_claims(["admin"])])
  let #(client, control) = durable_client(provider)
  let session = logged_in(provider, client)
  claims(provider, role_claims(["operator"]))
  // Writes during the renewal: the reservation, then the publication.
  faults.lose_ack_of(control, 2)
  let assert Error(hellhound.RefreshUnconfirmed(recovery) as error) =
    hellhound.current_identity(client, session, bound(client))
  assert hellhound.session_error_action(error) == hellhound.Recover
  let requests = support.token_requests(provider)
  let assert Ok(recovered) = hellhound.recover_refresh(client, recovery)
  assert roles(hellhound.session_identity(recovered.session)) == ["operator"]
  assert current_roles(client, session) == ["operator"]
  assert current_roles(client, recovered.session) == ["operator"]
  assert support.token_requests(provider) == requests
  hellhound.stop(client)
  support.provider_stop(provider)
}

// --- The bounded read ----------------------------------------------------------

pub fn claims_within_the_bound_make_no_provider_call_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let requests = support.token_requests(provider)
  let before = support.now_seconds()
  let assert Ok(current) =
    hellhound.current_identity(client, session, bound(client))
  let assert Ok(_) = hellhound.current_identity(client, session, bound(client))
  assert support.token_requests(provider) == requests
  assert hellhound.subject(hellhound.current_claims(current)) == "subject-1"
  assert hellhound.session_reference(hellhound.current_session(current))
    == hellhound.session_reference(session)
  let #(issued_at, _) =
    hellhound.current_issued_at(current)
    |> timestamp.to_unix_seconds_and_nanoseconds
  assert issued_at >= before - 5 && issued_at <= support.now_seconds()
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn concurrent_reads_past_the_bound_share_one_renewal_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000), ..role_claims(["admin"])])
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  claims(provider, role_claims(["operator"]))
  script_refreshes(provider, support.Delay(300))
  let requests = support.token_requests(provider)
  let attempt = fn() { current_roles(client, session) }
  let results = support.spawn_collect(list.repeat(attempt, 3), 30_000)
  assert results == [["operator"], ["operator"], ["operator"]]
  assert support.token_requests(provider) == requests + 1
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A session value older than custody, whose custody record is newer but
/// also past the bound, renews from the current revision with one call.
pub fn an_old_session_value_renews_from_the_current_revision_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(2000), ..role_claims(["admin"])])
  let client = start(settings(provider))
  let old = logged_in(provider, client)
  claims(provider, [issued_ago(1000), ..role_claims(["admin", "operator"])])
  let assert Ok(_) = hellhound.refresh(client, old)
  claims(provider, role_claims(["operator"]))
  let requests = support.token_requests(provider)
  assert current_roles(client, old) == ["operator"]
  assert support.token_requests(provider) == requests + 1
  // Now within the bound: the old value costs nothing more.
  assert current_roles(client, old) == ["operator"]
  assert support.token_requests(provider) == requests + 1
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn an_omitted_id_token_is_not_returned_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000), ..role_claims(["admin"])])
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  script_refreshes(provider, support.OmitIdToken)
  let requests = support.token_requests(provider)
  let error = hellhound.ClaimsNotRenewed(hellhound.NotReturned)
  assert hellhound.current_identity(client, session, bound(client))
    == Error(error)
  // A new login would not make the provider return an ID token on refresh:
  // an operator must act, and the session is kept.
  assert hellhound.session_error_action(error) == hellhound.FixConfiguration
  assert support.token_requests(provider) == requests + 1
  // The refresh itself succeeded; the unchecked read still shows the old
  // claims, which is why it decides no permission.
  let assert Ok(restored) =
    hellhound.restore_session(client, hellhound.session_reference(session))
  assert roles(hellhound.session_identity(restored)) == ["admin"]
  // The next refresh would end the same way, so the node pauses renewals:
  // further reads send nothing.
  list.each([session, restored, session], fn(held) {
    assert hellhound.current_identity(client, held, bound(client))
      == Error(hellhound.RefreshNotSent(hellhound.RenewalPaused))
  })
  assert support.token_requests(provider) == requests + 1
  // The access token still works, and the application may end the session.
  let assert Ok(_) = hellhound.access_token(client, restored)
  let assert Ok(_) =
    hellhound.logout(client, session, hellhound.default_logout())
  assert hellhound.current_identity(client, session, bound(client))
    == Error(hellhound.SessionNotFound)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A provider clock behind by more than the bound: the token just issued
/// is already too old. An operator must act. The next token would be too
/// old as well, so the node pauses renewals: the fault costs one refresh per
/// window, not one per request.
pub fn a_provider_clock_behind_the_bound_is_issued_too_long_ago_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let monotonic = support.clock_new(0)
  let client =
    start(settings(provider) |> support.with_monotonic_clock(monotonic))
  let session = logged_in(provider, client)
  let other = logged_in(provider, client)
  claims(provider, [issued_ago(950)])
  let requests = support.token_requests(provider)
  let error = hellhound.ClaimsNotRenewed(hellhound.IssuedTooLongAgo)
  assert hellhound.current_identity(client, session, bound(client))
    == Error(error)
  assert hellhound.session_error_action(error) == hellhound.FixConfiguration
  assert support.token_requests(provider) == requests + 1
  let paused = Error(hellhound.RefreshNotSent(hellhound.RenewalPaused))
  assert hellhound.current_identity(client, session, bound(client)) == paused
  assert hellhound.current_identity(client, other, bound(client)) == paused
  assert support.token_requests(provider) == requests + 1
  // After the window one renewal is sent again.
  support.clock_set(monotonic, 60_000)
  assert hellhound.current_identity(client, other, bound(client))
    == Error(error)
  assert support.token_requests(provider) == requests + 2
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A stored `iat` later than now plus the clock tolerance is not within any
/// bound: the read renews.
pub fn a_stored_issue_time_in_the_future_renews_test() {
  let provider = support.provider_start(support.Standard)
  let now = support.now_seconds()
  let clock = support.clock_new(now)
  let client = start(settings(provider) |> with_clock(clock))
  let session = logged_in(provider, client)
  // This node's clock steps back: the stored token now reads 100 s ahead.
  support.clock_set(clock, now - 100)
  claims(provider, [#("iat", dynamic.int(now - 100))])
  let requests = support.token_requests(provider)
  let assert Ok(current) =
    hellhound.current_identity(client, session, bound(client))
  assert support.token_requests(provider) == requests + 1
  assert hellhound.current_issued_at(current)
    == timestamp.from_unix_seconds(now - 100)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// Past the bound, a session that was never given a refresh token cannot
/// renew: the person signs in again, and nothing is sent.
/// An empty one in the login's answer is none.
pub fn a_session_without_a_refresh_token_must_reauthenticate_test() {
  use behaviour <- list.each([
    support.DropRefreshToken,
    support.TokenField("refresh_token", ""),
  ])
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  support.script(provider, support.Code("code-1"), behaviour)
  let assert Ok(session) =
    hellhound.complete_login(client, authorize(provider, redirect, "code-1"))
  let requests = support.token_requests(provider)
  let error = hellhound.RefreshTokenUnavailable
  assert hellhound.current_identity(client, session, bound(client))
    == Error(error)
  assert hellhound.session_error_action(error) == hellhound.Reauthenticate
  assert support.token_requests(provider) == requests
  hellhound.stop(client)
  support.provider_stop(provider)
}

// --- Login-pinned accessors ------------------------------------------------------

/// A refreshed ID token with another `acr` and `amr` replaces the current
/// claims; the accessors keep the login's values.
pub fn a_refreshed_acr_does_not_change_the_login_acr_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [
    #("acr", dynamic.string("urn:example:mfa")),
    #("amr", dynamic.list([dynamic.string("pwd"), dynamic.string("otp")])),
  ])
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let login_time =
    hellhound.authentication_time(hellhound.session_identity(session))
  claims(provider, [
    #("acr", dynamic.string("urn:example:password")),
    #("amr", dynamic.list([dynamic.string("pwd")])),
    #("department", dynamic.string("finance")),
  ])
  let assert Ok(access) = hellhound.refresh(client, session)
  let identity = hellhound.session_identity(access.session)
  assert hellhound.acr(identity) == Some("urn:example:mfa")
  assert hellhound.amr(identity) == ["pwd", "otp"]
  assert hellhound.authentication_time(identity) == login_time
  assert option.is_some(login_time)
  // Every other read is the current claims, raw `acr` included.
  let text = fn(name) {
    hellhound.decode_claims(identity, decode.at([name], decode.string))
  }
  assert text("department") == Ok("finance")
  assert text("acr") == Ok("urn:example:password")
  let assert Ok(current) =
    hellhound.current_identity(client, access.session, bound(client))
  assert hellhound.acr(hellhound.current_claims(current))
    == Some("urn:example:mfa")
  hellhound.stop(client)
  support.provider_stop(provider)
}

// --- The renewal circuit -----------------------------------------------------------

/// A 503 leaves the outcome unknown: that session is quarantined, and the
/// node pauses renewals so the others keep theirs.
pub fn a_503_quarantines_one_session_and_pauses_the_rest_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let monotonic = support.clock_new(0)
  let client =
    start(settings(provider) |> support.with_monotonic_clock(monotonic))
  let sessions = list.map([1, 2, 3, 4], fn(_) { logged_in(provider, client) })
  let assert [first, second, third, fourth] = sessions
  claims(provider, [])
  let within = logged_in(provider, client)
  script_refreshes(provider, support.Status(503, "temporarily_unavailable"))
  let requests = support.token_requests(provider)
  // The first renewal reaches the provider, which answers with the error:
  // the outcome is unknown, so that session is quarantined.
  let quarantined =
    Error(hellhound.RefreshQuarantined(hellhound.ProviderOutcomeUnknown))
  assert hellhound.current_identity(client, first, bound(client)) == quarantined
  assert support.token_requests(provider) == requests + 1
  // For 60 s this node starts no renewal: the others keep their sessions.
  let paused = hellhound.RefreshNotSent(hellhound.RenewalPaused)
  list.each([second, third, second], fn(session) {
    assert hellhound.current_identity(client, session, bound(client))
      == Error(paused)
  })
  assert hellhound.session_error_action(paused) == hellhound.RetryLater
  // A session within the bound needs no renewal and is still served.
  let assert Ok(_) = hellhound.current_identity(client, within, bound(client))
  assert support.token_requests(provider) == requests + 1
  support.clock_set(monotonic, 59_999)
  assert hellhound.current_identity(client, third, bound(client))
    == Error(paused)
  // After the window, a session found already quarantined is reported as
  // such, sends nothing and learns nothing: the probe is still to come.
  support.clock_set(monotonic, 60_000)
  assert hellhound.current_identity(client, first, bound(client)) == quarantined
  assert support.token_requests(provider) == requests + 1
  // One renewal is the probe. The provider still answers the error, so one
  // more session is quarantined and the circuit opens again.
  assert hellhound.current_identity(client, second, bound(client))
    == quarantined
  assert support.token_requests(provider) == requests + 2
  assert hellhound.current_identity(client, third, bound(client))
    == Error(paused)
  // The circuit guards only the bounded read: a forced refresh still goes
  // to the provider while it is open.
  let assert Error(hellhound.RefreshQuarantined(_)) =
    hellhound.refresh(client, fourth)
  assert support.token_requests(provider) == requests + 3
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A 429 refuses the request before the grant is processed: no session is
/// lost. The node pauses renewals, and every session renews once the
/// provider answers again.
pub fn a_429_keeps_every_session_and_pauses_renewals_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let monotonic = support.clock_new(0)
  let client =
    start(settings(provider) |> support.with_monotonic_clock(monotonic))
  let first = logged_in(provider, client)
  let second = logged_in(provider, client)
  claims(provider, [])
  script_refreshes(provider, support.Status(429, "slow_down"))
  let requests = support.token_requests(provider)
  let limited = hellhound.RefreshRateLimited
  assert hellhound.current_identity(client, first, bound(client))
    == Error(limited)
  assert hellhound.session_error_action(limited) == hellhound.RetryLater
  assert support.token_requests(provider) == requests + 1
  let paused = Error(hellhound.RefreshNotSent(hellhound.RenewalPaused))
  assert hellhound.current_identity(client, first, bound(client)) == paused
  assert hellhound.current_identity(client, second, bound(client)) == paused
  assert support.token_requests(provider) == requests + 1
  // The access token of the rate-limited session is still served.
  let assert Ok(_) = hellhound.access_token(client, first)
  // The provider answers again. After the window both sessions renew,
  // the rate-limited one with the same refresh token.
  script_refreshes(provider, support.Delay(0))
  support.clock_set(monotonic, 60_000)
  let assert Ok(_) = hellhound.current_identity(client, first, bound(client))
  let assert Ok(_) = hellhound.current_identity(client, second, bound(client))
  assert support.token_requests(provider) == requests + 3
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// After the window one renewal is the probe. While it is in flight the
/// others stay paused, so a provider that is still slow or failing is asked
/// once per window and not by every session that reads. The probe's answer
/// closes the circuit.
pub fn one_probe_is_sent_after_the_window_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let monotonic = support.clock_new(0)
  let client =
    start(settings(provider) |> support.with_monotonic_clock(monotonic))
  let first = logged_in(provider, client)
  script_refreshes(provider, support.Status(503, "temporarily_unavailable"))
  let assert Error(hellhound.RefreshQuarantined(_)) =
    hellhound.current_identity(client, first, bound(client))
  // The provider answers again, slowly.
  let rest = list.map([1, 2, 3, 4], fn(_) { logged_in(provider, client) })
  claims(provider, [])
  script_refreshes(provider, support.Delay(300))
  support.clock_set(monotonic, 60_000)
  let requests = support.token_requests(provider)
  let results =
    support.spawn_collect(
      list.map(rest, fn(session) {
        fn() {
          hellhound.current_identity(client, session, bound(client))
          |> result.replace(Nil)
        }
      }),
      30_000,
    )
  let paused = Error(hellhound.RefreshNotSent(hellhound.RenewalPaused))
  assert list.count(results, fn(result) { result == paused }) == 3
  assert list.count(results, fn(result) { result == Ok(Nil) }) == 1
  assert support.token_requests(provider) == requests + 1
  // The probe was answered: the paused sessions now renew.
  list.each(rest, fn(session) {
    let assert Ok(_) =
      hellhound.current_identity(client, session, bound(client))
  })
  assert support.token_requests(provider) == requests + 4
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A probe whose session is logged out before custody records the answer
/// leaves the circuit as it was: the next renewal is again a single probe.
pub fn a_probe_of_a_logged_out_session_does_not_close_the_circuit_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let monotonic = support.clock_new(0)
  let client =
    start(settings(provider) |> support.with_monotonic_clock(monotonic))
  let first = logged_in(provider, client)
  script_refreshes(provider, support.Status(503, "temporarily_unavailable"))
  let assert Error(hellhound.RefreshQuarantined(_)) =
    hellhound.current_identity(client, first, bound(client))
  let probe = logged_in(provider, client)
  let rest = list.map([1, 2, 3], fn(_) { logged_in(provider, client) })
  claims(provider, [])
  let logout = fn() {
    let _ = hellhound.logout(client, probe, hellhound.default_logout())
    Nil
  }
  script_refreshes(
    provider,
    support.During(logout, support.Status(400, "invalid_request")),
  )
  support.clock_set(monotonic, 60_000)
  assert hellhound.current_identity(client, probe, bound(client))
    == Error(hellhound.SessionNotFound)
  script_refreshes(provider, support.Delay(600))
  support.clock_set(monotonic, 120_000)
  let results =
    support.spawn_collect(
      list.map(rest, fn(session) {
        fn() {
          hellhound.current_identity(client, session, bound(client))
          |> result.replace(Nil)
        }
      }),
      30_000,
    )
  let paused = Error(hellhound.RefreshNotSent(hellhound.RenewalPaused))
  assert list.count(results, fn(result) { result == paused }) == 2
  assert list.count(results, fn(result) { result == Ok(Nil) }) == 1
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A response rejected for one session says nothing about the provider: that
/// session is quarantined, and the others still renew.
pub fn a_rejected_response_does_not_pause_other_sessions_test() {
  let provider = support.provider_start(support.Standard)
  claims(provider, [issued_ago(1000)])
  let client = start(settings(provider))
  let first = logged_in(provider, client)
  script_refreshes(provider, support.MalformedJson)
  let second = logged_in(provider, client)
  claims(provider, [])
  assert hellhound.current_identity(client, first, bound(client))
    == Error(
      hellhound.RefreshQuarantined(hellhound.ResponseRejected(
        hellhound.RefreshResponseMalformed,
      )),
    )
  let assert Ok(_) = hellhound.current_identity(client, second, bound(client))
  hellhound.stop(client)
  support.provider_stop(provider)
}

// --- Telemetry ---------------------------------------------------------------------

/// Every bounded read emits one event that names how it ended, including
/// the reads that send nothing; a quarantined refresh names its reason.
pub fn the_bounded_read_reports_how_it_ended_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let within = logged_in(provider, client)
  claims(provider, [issued_ago(1000)])
  let stale = logged_in(provider, client)
  let others = support.refresh_tokens(provider)
  let failing = logged_in(provider, client)
  let assert [failing_token] =
    list.filter(support.refresh_tokens(provider), fn(token) {
      !list.contains(others, token)
    })
  let waiting = logged_in(provider, client)
  claims(provider, [])
  support.script(
    provider,
    support.Refresh(failing_token),
    support.Status(503, "temporarily_unavailable"),
  )
  let reads = process.new_subject()
  let quarantines = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.current_identity(), fn(_, read) {
        process.send(reads, read.outcome)
      }),
      sinal.subscription(telemetry.refresh(), fn(_, refresh) {
        process.send(quarantines, refresh.quarantine)
      }),
    ])
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      let assert Ok(_) =
        hellhound.current_identity(client, within, bound(client))
      let assert Ok(_) =
        hellhound.current_identity(client, stale, bound(client))
      let assert Error(hellhound.RefreshQuarantined(_)) =
        hellhound.current_identity(client, failing, bound(client))
      let assert Error(hellhound.RefreshNotSent(hellhound.RenewalPaused)) =
        hellhound.current_identity(client, waiting, bound(client))
      Nil
    })
  assert process.receive(reads, 1000) == Ok(telemetry.ClaimsWithinBound)
  assert process.receive(reads, 1000) == Ok(telemetry.ClaimsRenewed)
  assert process.receive(reads, 1000) == Ok(telemetry.ClaimsReadFailed)
  assert process.receive(reads, 1000) == Ok(telemetry.ClaimsRenewalPaused)
  assert process.receive(reads, 0) == Error(Nil)
  assert process.receive(quarantines, 1000) == Ok(telemetry.NotQuarantined)
  assert process.receive(quarantines, 1000)
    == Ok(telemetry.QuarantinedOutcomeUnknown)
  assert process.receive(quarantines, 0) == Error(Nil)
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn the_refresh_event_reports_whether_claims_were_replaced_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let events = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.refresh(), fn(_, refresh) {
        process.send(events, #(refresh.outcome, refresh.claims))
      }),
    ])
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      let assert Ok(access) = hellhound.refresh(client, session)
      script_refreshes(provider, support.OmitIdToken)
      let assert Ok(access) = hellhound.refresh(client, access.session)
      script_refreshes(provider, support.Status(503, "temporarily_unavailable"))
      let assert Error(_) = hellhound.refresh(client, access.session)
      Nil
    })
  assert process.receive(events, 1000)
    == Ok(#(telemetry.Refreshed, telemetry.Replaced))
  assert process.receive(events, 1000)
    == Ok(#(telemetry.Refreshed, telemetry.NotReturned))
  assert process.receive(events, 1000)
    == Ok(#(telemetry.RefreshQuarantined, telemetry.NotReturned))
  assert process.receive(events, 0) == Error(Nil)
  hellhound.stop(client)
  support.provider_stop(provider)
}
