//// The process that owns one code exchange: when it stops saving, when it
//// answers, and what it does with tokens that the store does not have.

import gleam/erlang/process
import gleam/option.{type Option, None, Some}
import gleam/otp/static_supervisor as supervisor
import hellhound/internal/custody
import hellhound/internal/login_exchange
import hellhound/internal/port
import hellhound/internal/redacted
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/internal/token_owner
import hellhound/store.{type Store}
import hellhound_store_support as faults
import hellhound_test_support as support

type Event {
  Revoked(String)
  Ended(token_owner.End)
}

type Answer =
  Result(login_exchange.Answer(Nil, Nil), token_owner.NoAnswer)

type Run {
  Run(
    answer: process.Subject(Answer),
    events: process.Subject(Event),
    caller: process.Pid,
    supervisor: process.Pid,
    /// When the login started, on the monotonic clock.
    started: Int,
  )
}

type Login {
  Login(
    store: Store,
    steps: token_owner.Steps,
    login_ms: Int,
    /// How long the provider takes to answer the exchange.
    call_ms: Int,
    refresh_token: Option(String),
    /// Answers the n-th revocation request, counted from 1.
    revoke: fn(Int) -> Result(Nil, token_owner.NotRevoked),
  )
}

/// A login into a store that fails every write.
fn unsaved(login_ms: Int) -> Login {
  let #(store, control) = faults.memory()
  faults.outage_after(control, 0, faults.WritesFail)
  Login(
    store:,
    steps: token_owner.Steps(
      store_ms: 200,
      call_ms: 200,
      revoke_ms: 100,
      retry_ms: 10_000,
    ),
    login_ms:,
    call_ms: 0,
    refresh_token: Some("rt-1"),
    revoke: fn(_) { Ok(Nil) },
  )
}

fn start(login: Login) -> Run {
  let Login(store:, steps:, ..) = login
  let requests = support.clock_new(0)
  let events = process.new_subject()
  let answer = process.new_subject()
  let name = process.new_name("login_exchange_test")
  let assert Ok(tree) =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.add(token_owner.supervised(name, steps))
    |> supervisor.start
  let started = secure.monotonic_ms()
  let job =
    login_exchange.Job(
      custody: custody.Custody(
        port: port.Port(store:, timeout_ms: steps.store_ms),
        keys: sealed.keys(redacted.new(<<7:256>>), []),
        clock: fn() { 1000 },
        absolute: 1000,
        idle: 1000,
        retention: 600,
        epoch: None,
      ),
      steps:,
      deadline: started + login.login_ms,
      call: fn() {
        process.sleep(login.call_ms)
        login_exchange.Accepted(login: Nil, install: install(login))
      },
      not_sent: Nil,
      revoke: fn(token) {
        let assert [#("token", token), ..] = custody.revocation_form(token)
        support.clock_set(requests, support.clock_read(requests) + 1)
        let result = login.revoke(support.clock_read(requests))
        process.send(events, Revoked(token))
        result
      },
      ended: fn(end) { process.send(events, Ended(end)) },
    )
  let caller =
    process.spawn_unlinked(fn() {
      process.send(answer, login_exchange.run(name, job))
    })
  Run(answer:, events:, caller:, supervisor: tree.pid, started:)
}

fn install(login: Login) -> custody.Install {
  custody.Install(
    reference: "ref",
    command_id: "login",
    issued_at: 1000,
    provider: "provider",
    identity: custody.Identity("https://idp", "alice", "{}"),
    evidence: custody.Evidence(nonce: "n", auth_time: None),
    tokens: custody.fresh("at-1", "Bearer", None, login.refresh_token, None, []),
    requested_scopes: [],
  )
}

/// How the process ended, after any number of revocation requests.
fn end_of(run: Run) -> token_owner.End {
  case process.receive(run.events, 20_000) {
    Ok(Ended(end)) -> end
    Ok(Revoked(_)) -> end_of(run)
    Error(Nil) -> panic as "the login did not end"
  }
}

/// Nobody can receive the session any more, so the saves are not repeated
/// until the login timeout.
pub fn an_ended_caller_ends_the_repeated_saves_test() {
  let #(inner, _) = faults.memory()
  let failed = process.new_subject()
  let store =
    store.new(
      get: store.get(inner, _),
      put: fn(_, _) {
        process.send(failed, Nil)
        Error(store.StoreUnavailable)
      },
      delete_expired: store.delete_expired(inner, _),
    )
  let run = start(Login(..unsaved(60_000), store:))
  // The second save: they are being repeated.
  let assert Ok(Nil) = process.receive(failed, 5000)
  let assert Ok(Nil) = process.receive(failed, 5000)
  process.kill(run.caller)
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-1"))
  assert end_of(run) == token_owner.RefreshTokenRevoked
}

/// A store call that hangs is given up when the login timeout is over, also
/// when the store timeout is longer.
pub fn a_hanging_save_ends_with_the_login_timeout_test() {
  let #(inner, _) = faults.memory()
  let store =
    store.new(
      get: store.get(inner, _),
      put: fn(record, condition) {
        process.sleep(10_000)
        store.put(inner, record, condition)
      },
      delete_expired: store.delete_expired(inner, _),
    )
  let login = unsaved(500)
  let steps = token_owner.Steps(..login.steps, store_ms: 8000)
  let run = start(Login(..login, store:, steps:))
  assert process.receive(run.answer, 9000) == Ok(Ok(login_exchange.NotSaved))
  assert secure.monotonic_ms() - run.started < 4000
}

/// The user does not wait for the revocation.
pub fn the_answer_comes_before_the_revocation_test() {
  let go = process.new_subject()
  let run =
    start(
      Login(..unsaved(300), revoke: fn(_) {
        // Only this process may receive on its own subject.
        let released = process.new_subject()
        process.send(go, released)
        let assert Ok(Nil) = process.receive(released, 5000)
        Ok(Nil)
      }),
    )
  assert process.receive(run.answer, 3000) == Ok(Ok(login_exchange.NotSaved))
  let assert Ok(released) = process.receive(go, 3000)
  process.send(released, Nil)
  assert end_of(run) == token_owner.RefreshTokenRevoked
}

/// A provider call that ignores every timeout does not keep the process.
pub fn a_hanging_exchange_is_ended_test() {
  let login = unsaved(300)
  let steps = token_owner.Steps(..login.steps, retry_ms: 0)
  let run = start(Login(..login, steps:, call_ms: 20_000))
  assert process.receive(run.answer, 5000) == Ok(Error(token_owner.Died))
}

pub fn a_failed_revocation_is_repeated_test() {
  let run =
    start(
      Login(..unsaved(300), revoke: fn(request) {
        case request {
          1 -> Error(token_owner.RevocationFailed)
          _ -> Ok(Nil)
        }
      }),
    )
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-1"))
  assert process.receive(run.events, 4000) == Ok(Revoked("rt-1"))
  assert end_of(run) == token_owner.RefreshTokenRevoked
}

/// The repeats end in time, and the end says that the token is still valid.
pub fn a_revocation_is_not_repeated_for_ever_test() {
  let login = unsaved(300)
  let steps = token_owner.Steps(..login.steps, retry_ms: 3000)
  let run =
    start(
      Login(..login, steps:, revoke: fn(_) {
        Error(token_owner.RevocationFailed)
      }),
    )
  assert end_of(run)
    == token_owner.RefreshTokenLeft(token_owner.RevocationFailed)
  assert secure.monotonic_ms() - run.started < 5000
}

/// A client that stops does not wait for more revocation requests.
pub fn a_stop_ends_the_repeats_of_a_revocation_test() {
  let run =
    start(
      Login(..unsaved(300), revoke: fn(_) {
        Error(token_owner.RevocationFailed)
      }),
    )
  let assert Ok(Revoked(_)) = process.receive(run.events, 3000)
  let stopping = secure.monotonic_ms()
  process.unlink(run.supervisor)
  process.send_exit(run.supervisor)
  assert end_of(run)
    == token_owner.RefreshTokenLeft(token_owner.RevocationFailed)
  assert secure.monotonic_ms() - stopping < 900
}

/// At some providers, revoking an access token ends every login of the user.
pub fn a_lone_access_token_is_left_to_expire_test() {
  let run = start(Login(..unsaved(300), refresh_token: None))
  assert process.receive(run.answer, 3000) == Ok(Ok(login_exchange.NotSaved))
  assert process.receive(run.events, 3000)
    == Ok(Ended(token_owner.AccessTokenLeft(lifetime_stated: False)))
}
