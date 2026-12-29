//// What callers hear when a refresh meets a silent store, a node that dies or
//// a client that stops. Everything goes through the public functions.

import gleam/dynamic.{type Dynamic}
import gleam/erlang/atom
import gleam/erlang/process
import gleam/list
import gleam/option.{Some}
import gleam/string
import gleam/time/duration
import hellhound
import hellhound/config
import hellhound/internal/secure
import hellhound/telemetry
import hellhound_login_test.{logged_in, settings, start, with_clock}
import hellhound_store_support as faults
import hellhound_test_support as support
import sinal
import sinal/correlation

fn refresh_token_of(provider: support.Provider) -> String {
  let assert [token] = support.refresh_tokens(provider)
  token
}

/// A clock that stands still falls behind the provider, whose ID tokens would
/// then be from the future. So it starts a little ahead.
fn frozen_now() -> Int {
  support.now_seconds() + 5
}

fn token(access: hellhound.Access) -> String {
  hellhound.access_token_value(access.token)
}

fn shared_store(
  provider: support.Provider,
  clock: support.Clock,
) -> #(config.Config, faults.Control) {
  let #(store, control) = faults.memory()
  let settings =
    settings(provider)
    |> config.with_custody_store(store)
    |> config.with_sealing_key(faults.sealing_key())
    |> with_clock(clock)
  #(settings, control)
}

/// The provider has issued new tokens and the store does not answer. No
/// function hands out a token, and the refresh is saved when the store is
/// back.
pub fn no_function_gives_a_token_that_was_not_saved_test() {
  use ask <- list.each([
    fn(client, session) {
      hellhound.access_token(client, session) |> string.inspect
    },
    fn(client, session) { hellhound.refresh(client, session) |> string.inspect },
    fn(client, session) {
      let assert Ok(age) = hellhound.claims_age(client, duration.seconds(60))
      hellhound.current_identity(client, session, age) |> string.inspect
    },
    fn(client, session) {
      case hellhound.userinfo(client, session) {
        Error(hellhound.UserinfoSession(error)) -> string.inspect(Error(error))
        other -> string.inspect(other)
      }
    },
  ])
  let provider = support.provider_start(support.Standard)
  let base = frozen_now()
  let clock = support.clock_new(base)
  let #(settings, control) = shared_store(provider, clock)
  let client =
    start(settings |> config.with_store_timeout(duration.milliseconds(200)))
  let session = logged_in(provider, client)
  let assert Ok(before) = hellhound.access_token(client, session)
  // Ten seconds before the token expires.
  support.clock_set(clock, base + 290)
  support.script(
    provider,
    support.Refresh(refresh_token_of(provider)),
    support.During(
      fn() { faults.outage_after(control, 0, faults.ReadsFail) },
      support.Delay(0),
    ),
  )
  let refreshed = Error(hellhound.RefreshInProgress)
  assert ask(client, session) == string.inspect(refreshed)
  assert support.token_requests(provider) == 2
  faults.end_outage(control)
  let saved = eventually(fn() { hellhound.refresh(client, session) }, 100)
  assert token(saved) != token(before)
  assert support.token_requests(provider) == 2
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A telemetry handler runs in the process of the refresh. A process that it
/// links and that ends is no stop: the refresh keeps trying to save.
pub fn a_process_linked_by_a_handler_is_not_a_stop_test() {
  let provider = support.provider_start(support.WithRevocation)
  let #(settings, control) =
    shared_store(provider, support.clock_new(frozen_now()))
  let client = start(settings)
  let session = logged_in(provider, client)
  let before = refresh_token_of(provider)
  support.script(
    provider,
    support.Refresh(before),
    support.During(
      fn() { faults.outage_after(control, 0, faults.ReadsFail) },
      support.Delay(0),
    ),
  )
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.http_request(), fn(_, _) {
        process.spawn(fn() { Nil })
        Nil
      }),
    ])
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      assert hellhound.refresh(client, session)
        == Error(hellhound.RefreshInProgress)
    })
  faults.end_outage(control)
  let _ = eventually(fn() { hellhound.refresh(client, session) }, 100)
  assert support.revoked_tokens(provider) == []
  hellhound.stop(client)
  support.provider_stop(provider)
}

fn eventually(ask: fn() -> Result(a, b), tries: Int) -> a {
  case ask() {
    Ok(answer) -> answer
    Error(_) if tries > 0 -> {
      process.sleep(100)
      eventually(ask, tries - 1)
    }
    Error(error) -> panic as { "still refused: " <> string.inspect(error) }
  }
}

/// A node dies while the provider holds its refresh. Another node says "try
/// later" until the hold has ended, and then "sign in again". `held` and
/// `ended` are seconds after the start.
fn node_death(
  configure: fn(config.Config) -> config.Config,
  held held: Int,
  ended ended: Int,
) -> Nil {
  let provider = support.provider_start(support.Standard)
  let base = frozen_now()
  let clock = support.clock_new(base)
  let #(settings, _) = shared_store(provider, clock)
  let settings =
    configure(settings) |> config.with_refresh_wait(duration.milliseconds(50))
  let dying = start(settings)
  // The test process must outlive this client.
  let assert Ok(tree) = process.named(dying.names.supervisor)
  process.unlink(tree)
  let other = start(settings)
  let session = logged_in(provider, dying)
  support.script(
    provider,
    support.Refresh(refresh_token_of(provider)),
    support.During(fn() { kill(dying) }, support.Delay(0)),
  )
  let caller =
    process.spawn_unlinked(fn() { hellhound.refresh(dying, session) })
  wait_for_exit(caller)
  assert support.token_requests(provider) == 2
  support.clock_set(clock, base + held)
  assert hellhound.refresh(other, session) == Error(hellhound.RefreshInProgress)
  support.clock_set(clock, base + ended)
  assert hellhound.refresh(other, session)
    == Error(hellhound.RefreshQuarantined(hellhound.RefresherLost))
  // The refresh token was never sent again.
  assert support.token_requests(provider) == 2
  hellhound.stop(other)
  support.provider_stop(provider)
}

/// With the default timeouts the hold is 97 s.
pub fn another_node_hears_of_a_dead_node_test() {
  node_death(fn(settings) { settings }, held: 90, ended: 98)
}

/// With the longest timeouts a crash blocks the session for about two minutes.
pub fn the_longest_timeouts_bound_the_hold_test() {
  node_death(
    fn(settings) {
      settings
      |> config.with_request_timeout(duration.seconds(30))
      |> config.with_store_timeout(duration.seconds(5))
    },
    held: 110,
    ended: 118,
  )
}

/// The provider has a new signing key, and the answer about it comes a little
/// later than the request timeout. The wait for the keys has a second more than
/// the request for them, so the user is not signed out.
pub fn a_late_answer_about_a_new_key_does_not_end_the_session_test() {
  let provider = support.provider_start(support.Standard)
  let client =
    start(
      settings(provider)
      |> config.with_request_timeout(duration.milliseconds(500)),
    )
  let session = logged_in(provider, client)
  let assert Ok(cache) = process.named(client.names.provider)
  support.rotate_key(provider)
  support.script(
    provider,
    support.Refresh(refresh_token_of(provider)),
    support.During(
      fn() {
        suspend(cache)
        process.spawn_unlinked(fn() {
          process.sleep(800)
          resume(cache)
        })
        Nil
      },
      support.Delay(0),
    ),
  )
  let assert Ok(_) = hellhound.refresh(client, session)
  hellhound.stop(client)
  support.provider_stop(provider)
}

@external(erlang, "sys", "suspend")
fn suspend(pid: process.Pid) -> atom.Atom

@external(erlang, "sys", "resume")
fn resume(pid: process.Pid) -> atom.Atom

/// End every process of the client at once.
fn kill(client: hellhound.Client) -> Nil {
  let assert Ok(refreshes) = process.named(client.names.token_owners)
  let assert Ok(tree) = process.named(client.names.supervisor)
  let running = supervised_children(refreshes)
  process.kill(tree)
  list.each(running, fn(child) { process.kill(child.1) })
}

fn wait_for_exit(pid: process.Pid) -> Nil {
  let monitor = process.monitor(pid)
  let assert Ok(Nil) =
    process.new_selector()
    |> process.select_specific_monitor(monitor, fn(_) { Nil })
    |> process.selector_receive(10_000)
  Nil
}

@external(erlang, "supervisor", "which_children")
fn supervised_children(
  supervisor: process.Pid,
) -> List(#(Dynamic, process.Pid, Dynamic, Dynamic))

/// The client stops while the provider holds a refresh. The caller of that
/// refresh still gets the saved token. A request that arrives meanwhile hears
/// at once that nothing was sent.
pub fn a_stop_during_the_provider_call_test() {
  let provider = support.provider_start(support.Standard)
  let clock = support.clock_new(frozen_now())
  let #(settings, _) = shared_store(provider, clock)
  let client = start(settings)
  let first = logged_in(provider, client)
  let held = refresh_token_of(provider)
  let second = logged_in(provider, client)
  let requests = support.token_requests(provider)
  let calling = process.new_subject()
  support.script(
    provider,
    support.Refresh(held),
    support.During(fn() { process.send(calling, Nil) }, support.Delay(4000)),
  )
  let answers = process.new_subject()
  process.spawn_unlinked(fn() {
    process.send(answers, #("first", hellhound.refresh(client, first)))
  })
  let assert Ok(Nil) = process.receive(calling, 5000)
  let stopped = process.new_subject()
  process.spawn_unlinked(fn() {
    hellhound.stop(client)
    process.send(stopped, Nil)
  })
  process.sleep(300)
  let asked = secure.monotonic_ms()
  process.spawn_unlinked(fn() {
    process.send(answers, #("second", hellhound.refresh(client, second)))
  })
  assert process.receive(answers, 2500)
    == Ok(#(
      "second",
      Error(hellhound.RefreshNotSent(hellhound.ProviderNotReady)),
    ))
  assert secure.monotonic_ms() - asked < 2500
  let assert Ok(#("first", Ok(access))) = process.receive(answers, 6000)
  assert token(access) != ""
  let assert Some(_) = access.expires_at
  let assert Ok(Nil) = process.receive(stopped, 6000)
  // Nothing was started for the second request, not even later.
  assert support.token_requests(provider) == requests + 1
  support.provider_stop(provider)
}

/// An answer that Hellhound refuses brought a new refresh token. What became
/// of it is an event, with the correlation of the request.
pub fn tokens_that_were_not_saved_are_reported_test() {
  let revoked = telemetry.UnsavedTokensRevoked
  let answers = fn(status) {
    support.script(_, support.Revocation, support.Status(status, "x"))
  }
  use #(variant, prepare, outcome) <- list.each([
    #(support.WithRevocation, fn(_) { Nil }, revoked),
    #(
      support.Standard,
      fn(_) { Nil },
      telemetry.RefreshTokenLeftWithoutEndpoint,
    ),
    // The provider can answer later, so the request is repeated.
    #(support.WithRevocation, answers(503), revoked),
    #(support.WithRevocation, answers(429), revoked),
    // It refuses this request, and would refuse it again.
    #(
      support.WithRevocation,
      answers(400),
      telemetry.RefreshTokenLeftAfterFailure,
    ),
    // Hellhound itself refuses to send this request, now and later.
    #(
      support.WithInsecureRevocation,
      fn(_) { Nil },
      telemetry.RefreshTokenLeftAfterFailure,
    ),
  ])
  let provider = support.provider_start(variant)
  prepare(provider)
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let correlation = correlation.from_key("refresh-7")
  let events = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.unsaved_tokens(), fn(_, event) {
        process.send(events, event)
      }),
    ])
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      support.script(
        provider,
        support.Refresh(refresh_token_of(provider)),
        support.IdToken("changed_nonce"),
      )
      let assert Error(hellhound.RefreshQuarantined(_)) =
        hellhound.refresh(
          hellhound.with_correlation(client, correlation),
          session,
        )
      assert process.receive(events, 5000)
        == Ok(telemetry.UnsavedTokens(outcome:, correlation: Some(correlation)))
    })
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// The reply of the reservation was lost and the store went silent, so the
/// provider was never asked. The event does not say that it was.
pub fn an_unconfirmed_reservation_is_reported_as_an_unavailable_store_test() {
  let provider = support.provider_start(support.Standard)
  let clock = support.clock_new(frozen_now())
  let #(settings, control) = shared_store(provider, clock)
  let client = start(settings)
  let session = logged_in(provider, client)
  let events = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.refresh(), fn(_, event) {
        process.send(events, event.outcome)
      }),
    ])
  faults.lose_ack_of(control, 1)
  faults.outage_after(control, 1, faults.ReadsFail)
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      assert hellhound.refresh(client, session)
        == Error(hellhound.RefreshInProgress)
      assert process.receive(events, 1000) == Ok(telemetry.RefreshUnavailable)
    })
  faults.end_outage(control)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// The store has no room for the new tokens. The caller hears that they were
/// not saved, and the provider is asked to revoke them.
pub fn tokens_that_the_store_refuses_are_revoked_test() {
  let provider = support.provider_start(support.WithRevocation)
  let clock = support.clock_new(frozen_now())
  let #(settings, control) = shared_store(provider, clock)
  let client = start(settings)
  let session = logged_in(provider, client)
  support.script(
    provider,
    support.Refresh(refresh_token_of(provider)),
    support.During(
      fn() { faults.outage_after(control, 0, faults.WritesRefused) },
      support.Delay(0),
    ),
  )
  let events = process.new_subject()
  let plan =
    sinal.subscriptions([
      sinal.subscription(telemetry.unsaved_tokens(), fn(_, event) {
        process.send(events, event.outcome)
      }),
    ])
  let assert Ok(_) =
    sinal.with_subscriptions(plan, fn() {
      let assert Error(_) = hellhound.refresh(client, session)
      // `stop` waits for the refresh to end.
      hellhound.stop(client)
    })
  assert process.receive(events, 0) == Ok(telemetry.UnsavedTokensRevoked)
  assert list.length(support.revoked_tokens(provider)) == 1
  support.provider_stop(provider)
}
