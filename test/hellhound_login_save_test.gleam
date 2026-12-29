//// A login owns the tokens of its code exchange until the store has them. It
//// repeats a save that was not confirmed, and revokes the refresh token when
//// the login ends without a session.

import gleam/erlang/atom
import gleam/erlang/process
import gleam/http/request.{type Request}
import gleam/list
import gleam/option.{Some}
import gleam/time/duration
import hellhound
import hellhound/config
import hellhound/internal/secure
import hellhound/store
import hellhound/telemetry
import hellhound_login_test.{authorize, settings, start}
import hellhound_store_support as faults
import hellhound_test_support as support
import sinal
import sinal/correlation

type Login {
  Login(
    provider: support.Provider,
    client: hellhound.Client,
    control: faults.Control,
    callback: Request(String),
  )
}

/// A login whose callback has arrived.
fn login(
  variant: support.ProviderVariant,
  timeout: duration.Duration,
) -> Login {
  let provider = support.provider_start(variant)
  let #(store, control) = faults.memory()
  let client =
    settings(provider)
    |> config.with_store_timeout(duration.milliseconds(200))
    |> config.with_login_timeout(timeout)
    |> config.with_custody_store(store)
    |> config.with_sealing_key(faults.sealing_key())
    |> start
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let callback = authorize(provider, redirect, "save-code")
  Login(provider:, client:, control:, callback:)
}

/// Stop the client, which waits for its logins. Return the tokens that the
/// provider was asked to revoke.
fn end(login: Login) -> List(String) {
  hellhound.stop(login.client)
  let revoked = support.revoked_tokens(login.provider)
  support.provider_stop(login.provider)
  revoked
}

/// What became of the tokens that logins could not save while `run` ran.
/// Each event comes with its duration in milliseconds.
fn unsaved(run: fn() -> Nil) -> List(#(Int, telemetry.UnsavedTokens)) {
  let events = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.unsaved_tokens(), fn(measured, event) {
        process.send(events, #(measured.duration_ms, event))
      }),
    ])
  let assert Ok(_) = sinal.with_subscriptions(plan, run)
  received(events)
}

fn received(events: process.Subject(a)) -> List(a) {
  case process.receive(events, 0) {
    Ok(event) -> [event, ..received(events)]
    Error(Nil) -> []
  }
}

/// The store saved the session and its reply was lost. The save is repeated
/// under the same reference, so there is one session and one exchange.
pub fn a_lost_reply_still_gives_the_session_test() {
  let login = login(support.WithRevocation, duration.seconds(10))
  faults.lose_ack_of(login.control, 1)
  let assert Ok(session) =
    hellhound.complete_login(login.client, login.callback)
  let assert Ok(_) = hellhound.access_token(login.client, session)
  assert support.token_requests(login.provider) == 1
  assert end(login) == []
}

pub fn a_short_outage_does_not_fail_the_login_test() {
  use outage <- list.each([faults.WritesFail, faults.WritesRefused])
  let login = login(support.WithRevocation, duration.seconds(10))
  faults.outage_after(login.control, 0, outage)
  process.spawn(fn() {
    process.sleep(1000)
    faults.end_outage(login.control)
  })
  let assert Ok(session) =
    hellhound.complete_login(login.client, login.callback)
  let assert Ok(_) = hellhound.access_token(login.client, session)
  assert support.token_requests(login.provider) == 1
  assert end(login) == []
}

/// The answer comes when the login timeout is over, and the provider is asked
/// to revoke the refresh token. The event carries the login's correlation.
pub fn a_login_that_cannot_be_saved_revokes_its_token_test() {
  let login = login(support.WithRevocation, duration.milliseconds(1500))
  let correlation = correlation.from_key("login-7")
  faults.outage_after(login.control, 0, faults.WritesFail)
  let reported =
    unsaved(fn() {
      let started = secure.monotonic_ms()
      assert hellhound.complete_login(
          hellhound.with_correlation(login.client, correlation),
          login.callback,
        )
        == Error(hellhound.LoginNotSaved)
      assert secure.monotonic_ms() - started < 2500
      // `stop` waits for the revocation.
      hellhound.stop(login.client)
    })
  let assert [#(duration_ms, event)] = reported
  assert event
    == telemetry.UnsavedTokens(
      outcome: telemetry.UnsavedTokensRevoked,
      correlation: Some(correlation),
    )
  // It counts from the start of the exchange, with the repeated saves.
  assert duration_ms >= 1000
  let issued = support.refresh_tokens(login.provider)
  assert list.length(issued) == 1
  assert end(login) == issued
}

/// Every reply is lost, so a session may be in the store. Nobody has its
/// reference, so its refresh token is revoked too.
pub fn a_save_that_may_have_landed_is_revoked_too_test() {
  let login = login(support.WithRevocation, duration.milliseconds(1500))
  faults.lose_ack_of(login.control, 1)
  faults.outage_after(login.control, 1, faults.ReadsFail)
  assert hellhound.complete_login(login.client, login.callback)
    == Error(hellhound.LoginNotSaved)
  assert list.length(end(login)) == 1
}

/// The web request is cancelled during the exchange. Nobody can receive the
/// session, so the new refresh token is not left at the provider.
pub fn a_cancelled_request_does_not_leave_its_token_test() {
  let login = login(support.WithRevocation, duration.seconds(10))
  let calling = process.new_subject()
  support.script(
    login.provider,
    support.Code("save-code"),
    support.During(fn() { process.send(calling, Nil) }, support.Delay(500)),
  )
  let caller =
    process.spawn_unlinked(fn() {
      hellhound.complete_login(login.client, login.callback)
    })
  let assert Ok(Nil) = process.receive(calling, 5000)
  process.kill(caller)
  assert list.length(end(login)) == 1
}

/// The request is cancelled while the store saves. The session is in the store,
/// and nobody has its reference.
pub fn a_request_cancelled_during_the_save_does_not_leave_its_token_test() {
  let provider = support.provider_start(support.WithRevocation)
  let #(inner, _) = faults.memory()
  let saved = process.new_subject()
  let store =
    store.new(
      get: store.get(inner, _),
      put: fn(record, condition) {
        // The test ends the caller before the store answers.
        process.send(saved, Nil)
        process.sleep(300)
        store.put(inner, record, condition)
      },
      delete_expired: store.delete_expired(inner, _),
    )
  let client =
    settings(provider)
    |> config.with_custody_store(store)
    |> config.with_sealing_key(faults.sealing_key())
    |> start
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let callback = authorize(provider, redirect, "save-code")
  let caller =
    process.spawn_unlinked(fn() { hellhound.complete_login(client, callback) })
  let assert Ok(Nil) = process.receive(saved, 5000)
  process.kill(caller)
  hellhound.stop(client)
  assert list.length(support.revoked_tokens(provider)) == 1
  support.provider_stop(provider)
}

@external(erlang, "sys", "suspend")
fn suspend(pid: process.Pid) -> atom.Atom

@external(erlang, "sys", "resume")
fn resume(pid: process.Pid) -> atom.Atom

/// The process of the login starts late. The code is not sent when the login
/// timeout is already over.
pub fn a_late_start_does_not_send_the_code_test() {
  let login = login(support.WithRevocation, duration.milliseconds(200))
  let assert Ok(owners) = process.named(login.client.names.token_owners)
  suspend(owners)
  process.spawn(fn() {
    process.sleep(500)
    resume(owners)
  })
  assert hellhound.complete_login(login.client, login.callback)
    == Error(hellhound.LoginTimedOut)
  assert support.token_requests(login.provider) == 0
  assert end(login) == []
}

/// The client's processes do not answer, so nothing was sent: the user can try
/// again. Nothing is sent later either.
pub fn a_login_that_cannot_start_sends_nothing_test() {
  let login = login(support.WithRevocation, duration.seconds(10))
  let assert Ok(owners) = process.named(login.client.names.token_owners)
  suspend(owners)
  assert hellhound.complete_login(login.client, login.callback)
    == Error(hellhound.ProviderUnavailableBeforeExchange(
      hellhound.ProviderNotReady,
    ))
  resume(owners)
  process.sleep(300)
  assert support.token_requests(login.provider) == 0
  assert end(login) == []
}

/// The process ends during the exchange. The code may be used, and the caller
/// hears that.
pub fn a_lost_process_is_an_unknown_outcome_test() {
  let login = login(support.WithRevocation, duration.seconds(10))
  let assert Ok(owners) = process.named(login.client.names.token_owners)
  support.script(
    login.provider,
    support.Code("save-code"),
    support.During(
      fn() {
        list.each(which_children(owners), fn(child) { process.kill(child.1) })
      },
      support.Delay(500),
    ),
  )
  assert hellhound.complete_login(login.client, login.callback)
    == Error(hellhound.ExchangeOutcomeUnknown)
  let _ = end(login)
}

@external(erlang, "supervisor", "which_children")
fn which_children(
  of: process.Pid,
) -> List(#(atom.Atom, process.Pid, atom.Atom, atom.Atom))

/// Stopping the client does not wait for the store: one more save, then the
/// token is revoked and the caller hears that the login failed.
pub fn a_stop_ends_the_repeated_saves_test() {
  let login = login(support.WithRevocation, duration.seconds(60))
  faults.outage_after(login.control, 0, faults.WritesFail)
  let answers = process.new_subject()
  process.spawn_unlinked(fn() {
    hellhound.complete_login(login.client, login.callback)
    |> process.send(answers, _)
  })
  process.sleep(1000)
  let stopping = secure.monotonic_ms()
  hellhound.stop(login.client)
  assert secure.monotonic_ms() - stopping < 4000
  assert process.receive(answers, 1000) == Ok(Error(hellhound.LoginNotSaved))
  assert list.length(end(login)) == 1
}
