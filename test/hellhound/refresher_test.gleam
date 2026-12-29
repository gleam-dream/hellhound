//// The process that owns one refresh: it stops by the end of its reservation,
//// and tokens that were not stored are revoked.

import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/static_supervisor as supervisor
import gleam/string
import gleam/time/timestamp
import hellhound/internal/custody
import hellhound/internal/port
import hellhound/internal/quarantine
import hellhound/internal/redacted
import hellhound/internal/refresher
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/internal/token_owner
import hellhound_store_support as faults
import hellhound_test_support as support

type Event {
  Revoked(String)
  Ended(token_owner.End)
}

type Run {
  Run(
    answer: Result(refresher.Answer(Nil), token_owner.NoAnswer),
    events: process.Subject(Event),
    control: faults.Control,
    custody: custody.Custody,
    supervisor: process.Pid,
    /// When the refresh started, on the monotonic clock.
    started: Int,
  )
}

/// The store stops answering while the provider is asked.
fn refresh_into_an_outage(work_ms: Int, call_ms: Int) -> Run {
  refresh(work_ms, call_ms, faults.outage_after(_, 0, faults.ReadsFail))
}

/// `during` changes the store while the provider is asked.
fn refresh(
  work_ms: Int,
  call_ms: Int,
  during: fn(faults.Control) -> Nil,
) -> Run {
  refresh_answered(work_ms, call_ms, accepted(Some("rt-2")), during)
}

const steps =
  token_owner.Steps(store_ms: 200, call_ms: 1200, revoke_ms: 100, retry_ms: 0)

/// Steps whose longest life is `work_ms`.
fn lasting(work_ms: Int) -> token_owner.Steps {
  token_owner.Steps(..steps, retry_ms: work_ms - refresher.work_ms(steps))
}

fn accepted(
  refresh_token: option.Option(String),
) -> fn(custody.Dispatch) -> refresher.Called(Nil) {
  fn(dispatch: custody.Dispatch) {
    refresher.Accepted(
      tokens: custody.fresh(
        access_token: "at-2",
        token_type: "Bearer",
        expires_at: None,
        refresh_token:,
        id_token: None,
        scopes: [],
      ),
      claims: refresher.ClaimsKept,
      brought: custody.brought(
        refresh_token,
        sent: dispatch.refresh_token,
        lifetime_stated: False,
      ),
    )
  }
}

fn refused(
  refresh_token: option.Option(String),
) -> fn(custody.Dispatch) -> refresher.Called(Nil) {
  fn(dispatch: custody.Dispatch) {
    refresher.Refused(
      brought: custody.brought(
        refresh_token,
        sent: dispatch.refresh_token,
        lifetime_stated: False,
      ),
      reason: scope_change(),
    )
  }
}

fn scope_change() -> quarantine.Reason {
  quarantine.reason("response:scope_change")
}

fn ticket() -> custody.Ticket {
  custody.Ticket(reference: redacted.new("ref"), revision: 1)
}

/// The access token that the store has now.
fn stored_token(custody: custody.Custody) -> String {
  let assert Ok(custody.Usable(token)) =
    custody.token(custody, "ref", custody.NewerThan(0))
  let assert Some(token) = custody.access_token(token)
  custody.reveal(token)
}

fn refresh_answered(
  work_ms: Int,
  call_ms: Int,
  answer: fn(custody.Dispatch) -> refresher.Called(Nil),
  during: fn(faults.Control) -> Nil,
) -> Run {
  refresh_revoking(lasting(work_ms), call_ms, answer, during, fn(_) { Ok(Nil) })
}

/// `revoke` answers the n-th revocation request, counted from 1.
fn refresh_revoking(
  steps: token_owner.Steps,
  call_ms: Int,
  answer: fn(custody.Dispatch) -> refresher.Called(Nil),
  during: fn(faults.Control) -> Nil,
  revoke: fn(Int) -> Result(Nil, token_owner.NotRevoked),
) -> Run {
  let #(answer, run) = start_refresh(steps, call_ms, answer, during, revoke)
  run(process.receive_forever(answer))
}

/// Does not wait for the answer.
fn start_refresh(
  steps: token_owner.Steps,
  call_ms: Int,
  answer: fn(custody.Dispatch) -> refresher.Called(Nil),
  during: fn(faults.Control) -> Nil,
  revoke: fn(Int) -> Result(Nil, token_owner.NotRevoked),
) -> #(
  process.Subject(Result(refresher.Answer(Nil), token_owner.NoAnswer)),
  fn(Result(refresher.Answer(Nil), token_owner.NoAnswer)) -> Run,
) {
  let requests = support.clock_new(0)
  let #(store, control) = faults.memory()
  let now = fn() {
    let #(seconds, _) =
      timestamp.to_unix_seconds_and_nanoseconds(timestamp.system_time())
    seconds
  }
  let custody =
    custody.Custody(
      port: port.Port(store:, timeout_ms: steps.store_ms),
      keys: sealed.keys(redacted.new(<<7:256>>), []),
      clock: now,
      absolute: 1000,
      idle: 1000,
      retention: 600,
      epoch: None,
    )
  let assert custody.Installed(1) =
    custody.install(
      custody,
      custody.Install(
        reference: "ref",
        command_id: "login",
        issued_at: now(),
        provider: "provider",
        identity: custody.Identity("https://idp", "alice", "{}"),
        evidence: custody.Evidence(nonce: "n", auth_time: None),
        tokens: custody.fresh("at-1", "Bearer", None, Some("rt-1"), None, []),
        requested_scopes: [],
      ),
    )
  let events = process.new_subject()
  let name = process.new_name("refresher_test")
  let assert Ok(tree) =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.add(token_owner.supervised(name, steps))
    |> supervisor.start
  let started = secure.monotonic_ms()
  let heard = process.new_subject()
  process.spawn(fn() {
    refresher.run(
      name,
      refresher.Job(
        custody:,
        ticket: ticket(),
        provider: "provider",
        steps:,
        call: fn(dispatch) {
          during(control)
          process.sleep(call_ms)
          answer(dispatch)
        },
        not_sent: Nil,
        revoke: fn(token) {
          let assert [#("token", token), ..] = custody.revocation_form(token)
          process.send(events, Revoked(token))
          support.clock_set(requests, support.clock_read(requests) + 1)
          revoke(support.clock_read(requests))
        },
        ended: fn(end) { process.send(events, Ended(end)) },
      ),
    )
    |> process.send(heard, _)
  })
  #(heard, Run(
    answer: _,
    events:,
    control:,
    custody:,
    supervisor: tree.pid,
    started:,
  ))
}

/// The retry ends before the reservation does, and gives the tokens back.
pub fn a_retry_does_not_outlive_its_reservation_test() {
  let run = refresh_into_an_outage(5000, 0)
  let assert Ok(refresher.Reported(reported: custody.Unconfirmed, ..)) =
    run.answer
  assert process.receive(run.events, 6000) == Ok(Revoked("rt-2"))
  assert process.receive(run.events, 100)
    == Ok(Ended(token_owner.RefreshTokenRevoked))
  assert secure.monotonic_ms() - run.started <= 5000
  // The answer for other callers is final now, and it is true.
  faults.end_outage(run.control)
  assert reserve(later(run.custody, 12))
    == custody.NotFree(custody.HolderStopped)
}

/// The store answers again within the reservation: the tokens are saved.
pub fn a_retry_saves_the_tokens_after_a_short_outage_test() {
  let run = refresh_into_an_outage(20_000, 0)
  faults.end_outage(run.control)
  assert process.receive(run.events, 6000) == Ok(Ended(token_owner.Settled))
  assert stored_token(run.custody) == "at-2"
}

/// A provider call that hangs past the reservation is ended with it.
pub fn a_hanging_call_ends_with_the_reservation_test() {
  let run = refresh_into_an_outage(2000, 10_000)
  assert run.answer == Error(token_owner.Died)
  assert secure.monotonic_ms() - run.started < 3000
}

/// Other writers come first each time, and the store is slow. The repeated
/// saves leave the time to give the tokens back.
pub fn repeated_conflicts_leave_time_to_revoke_test() {
  let run =
    refresh(2000, 600, faults.outage_after(_, 0, faults.WritesConflict(150)))
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-2"))
  assert process.receive(run.events, 100)
    == Ok(Ended(token_owner.RefreshTokenRevoked))
  assert secure.monotonic_ms() - run.started <= 2000
}

/// A stop during the provider call also leaves the time to revoke when other
/// writers come first each time.
pub fn a_stop_ends_repeated_conflicts_test() {
  let calling = process.new_subject()
  let #(_, run) =
    start_refresh(
      lasting(60_000),
      1000,
      accepted(Some("rt-2")),
      fn(control) {
        faults.outage_after(control, 0, faults.WritesConflict(150))
        process.send(calling, Nil)
      },
      fn(_) { Ok(Nil) },
    )
  let run = run(Error(token_owner.NotRunning))
  let assert Ok(Nil) = process.receive(calling, 5000)
  process.unlink(run.supervisor)
  process.send_exit(run.supervisor)
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-2"))
}

/// A store without room says that it wrote nothing, so the token is not in use.
pub fn a_refused_save_is_revoked_test() {
  let run = refresh(2000, 600, faults.outage_after(_, 0, faults.WritesRefused))
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-2"))
}

/// Stopping the client does not wait for the store: one more try, then the
/// tokens are revoked.
pub fn stopping_revokes_unsaved_tokens_test() {
  let run = refresh_into_an_outage(60_000, 0)
  let stopping = secure.monotonic_ms()
  let monitor = process.monitor(run.supervisor)
  process.unlink(run.supervisor)
  process.send_exit(run.supervisor)
  assert process.receive(run.events, 3000) == Ok(Revoked("rt-2"))
  let selector =
    process.new_selector()
    |> process.select_specific_monitor(monitor, fn(_) { Nil })
  let _ = process.selector_receive(selector, 3000)
  assert secure.monotonic_ms() - stopping < 3000
}

/// A store call can take longer than the provider call. A stop still leaves the
/// time to give the tokens back, also when it comes during a repeated save.
pub fn a_stop_during_a_slow_save_revokes_test() {
  let began = process.new_subject()
  let steps =
    token_owner.Steps(
      store_ms: 1000,
      call_ms: 10,
      revoke_ms: 100,
      retry_ms: 60_000,
    )
  let run =
    refresh_revoking(
      steps,
      0,
      accepted(Some("rt-2")),
      faults.outage_after(_, 0, faults.ReadsHang(began)),
      fn(_) { Ok(Nil) },
    )
  let assert Ok(Nil) = process.receive(began, 0)
  let assert Ok(Nil) = process.receive(began, 5000)
  process.sleep(400)
  process.unlink(run.supervisor)
  process.send_exit(run.supervisor)
  assert process.receive(run.events, 5000) == Ok(Revoked("rt-2"))
}

/// The caller hears how the refresh went. Tokens that the store has not
/// confirmed stay with the process that must revoke them.
pub fn the_caller_gets_no_unsaved_token_test() {
  let run = refresh_into_an_outage(3000, 0)
  let assert Ok(refresher.Reported(reported: custody.Unconfirmed, ..)) =
    run.answer
  let heard = string.inspect(run.answer)
  assert !string.contains(heard, "at-2")
  assert !string.contains(heard, "rt-2")
}

/// Another node, whose clock is up to 5 s ahead, says that the holder has
/// stopped only when it really has.
pub fn a_reader_with_a_fast_clock_does_not_see_the_end_too_early_test() {
  let run = refresh_into_an_outage(3000, 0)
  faults.end_outage(run.control)
  faults.outage_after(run.control, 0, faults.WritesFail)
  let ended = fn() { process.receive(run.events, 0) }
  let answer = reserve(later(run.custody, 5))
  assert ended() != Error(Nil)
    || answer != custody.NotFree(custody.HolderStopped)
}

/// The last save reached the store and only its reply was lost. The tokens are
/// in use, so they are not revoked.
pub fn a_save_that_landed_is_not_revoked_test() {
  let run = refresh(2000, 600, fn(control) { faults.lose_ack_of(control, 1) })
  let assert Ok(refresher.Reported(reported: custody.PerhapsRecorded, ..)) =
    run.answer
  assert process.receive(run.events, 3000) == Ok(Ended(token_owner.Settled))
  assert stored_token(run.custody) == "at-2"
}

/// The save landed, its reply was lost, and the store is silent to the end. The
/// session uses the new tokens, which the process cannot know.
pub fn a_token_that_may_be_in_use_is_left_test() {
  // Long enough for a second report, which does not write.
  let run =
    refresh(4000, 0, fn(control) {
      faults.lose_ack_of(control, 1)
      faults.outage_after(control, 1, faults.ReadsFail)
    })
  assert process.receive(run.events, 4500)
    == Ok(Ended(token_owner.RefreshTokenLeft(token_owner.PerhapsInUse)))
  assert process.receive(run.events, 100) == Error(Nil)
  faults.end_outage(run.control)
  assert stored_token(run.custody) == "at-2"
}

/// Only a client that is not running proves that nothing was sent.
pub fn not_running_and_died_are_two_answers_test() {
  assert { refresh_into_an_outage(2000, 10_000) }.answer
    == Error(token_owner.Died)
  let name = process.new_name("no_refresher")
  let job =
    refresher.Job(
      custody: { refresh_into_an_outage(2000, 0) }.custody,
      ticket: ticket(),
      provider: "provider",
      steps:,
      call: fn(_) { panic as "not running" },
      not_sent: Nil,
      revoke: fn(_) { panic as "not running" },
      ended: fn(_) { Nil },
    )
  assert refresher.run(name, job) == Error(token_owner.NotRunning)
}

/// The same custody, read by a node whose clock runs ahead.
fn later(custody: custody.Custody, seconds: Int) -> custody.Custody {
  custody.Custody(..custody, clock: fn() { custody.clock() + seconds })
}

fn reserve(custody: custody.Custody) -> custody.Reservation {
  let hold = custody.hold(custody, 1000)
  custody.reserve(custody, ticket(), "provider", hold)
}

/// An access token without a new refresh token expires by itself. Revoking it
/// would end the stored refresh token at some providers.
pub fn a_lone_access_token_is_not_revoked_test() {
  use refresh_token <- list.each([
    None,
    // The provider sent the old refresh token again.
    Some("rt-1"),
  ])
  let run =
    refresh_answered(2000, 0, accepted(refresh_token), faults.outage_after(
      _,
      0,
      faults.ReadsFail,
    ))
  assert process.receive(run.events, 3000)
    == Ok(Ended(token_owner.AccessTokenLeft(lifetime_stated: False)))
}

/// A refused answer is recorded, and its new refresh token is revoked.
pub fn a_refused_answer_revokes_its_new_refresh_token_test() {
  let run = refresh_answered(2000, 0, refused(Some("rt-2")), fn(_) { Nil })
  assert process.receive(run.events, 1000) == Ok(Revoked("rt-2"))
  assert reserve(run.custody)
    == custody.NotFree(
      custody.RefreshTokenSpent(custody.Uncertain(scope_change())),
    )
}

/// Without the time to deal with an answer, the provider is not asked.
pub fn a_late_reservation_does_not_ask_the_provider_test() {
  let run = refresh_answered(1000, 0, refused(None), fn(_) { Nil })
  let assert Ok(refresher.Reported(outcome: custody.NotUsed(Nil), ..)) =
    run.answer
}

/// The supervisor does not answer in time, and the caller hears that nothing
/// was sent. That stays true when the supervisor starts the process later.
pub fn a_process_that_starts_too_late_does_nothing_test() {
  let run = refresh_answered(2000, 0, refused(None), fn(_) { Nil })
  let name = process.new_name("slow_refresher")
  let assert Ok(tree) =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.add(token_owner.supervised(name, steps))
    |> supervisor.start
  let assert Ok(pid) = process.named(name)
  suspend(pid)
  let reserved = process.new_subject()
  let job =
    refresher.Job(
      custody: custody.Custody(..run.custody, clock: fn() {
        process.send(reserved, Nil)
        0
      }),
      ticket: ticket(),
      provider: "provider",
      steps:,
      call: fn(_) { panic as "asked too late" },
      not_sent: Nil,
      revoke: fn(_) { panic as "nothing to revoke" },
      ended: fn(_) { Nil },
    )
  assert refresher.run(name, job) == Error(token_owner.NotRunning)
  resume(pid)
  // The first thing a refresh does is read the clock for its hold.
  assert process.receive(reserved, 500) == Error(Nil)
  process.unlink(tree.pid)
  process.send_exit(tree.pid)
}

@external(erlang, "sys", "suspend")
fn suspend(pid: process.Pid) -> process.Pid

@external(erlang, "sys", "resume")
fn resume(pid: process.Pid) -> process.Pid

/// The provider does not answer the first revocation request. The token is
/// still held, so the request is repeated.
pub fn a_failed_revocation_is_repeated_test() {
  let run =
    refresh_revoking(
      lasting(10_000),
      0,
      refused(Some("rt-2")),
      fn(_) { Nil },
      fn(request) {
        case request {
          1 -> Error(token_owner.RevocationFailed)
          _ -> Ok(Nil)
        }
      },
    )
  assert process.receive(run.events, 1000) == Ok(Revoked("rt-2"))
  assert process.receive(run.events, 4000) == Ok(Revoked("rt-2"))
  assert process.receive(run.events, 1000)
    == Ok(Ended(token_owner.RefreshTokenRevoked))
}

/// A provider that refuses the request will refuse it again.
pub fn a_refused_revocation_is_not_repeated_test() {
  let run =
    refresh_revoking(
      lasting(10_000),
      0,
      refused(Some("rt-2")),
      fn(_) { Nil },
      fn(_) { Error(token_owner.RevocationRefused) },
    )
  assert process.receive(run.events, 1000) == Ok(Revoked("rt-2"))
  assert process.receive(run.events, 1000)
    == Ok(Ended(token_owner.RefreshTokenLeft(token_owner.RevocationRefused)))
}

/// The repeats end in time, and the end says that the token is still valid.
pub fn a_revocation_is_not_repeated_past_the_hold_test() {
  let run =
    refresh_revoking(
      lasting(3000),
      0,
      refused(Some("rt-2")),
      fn(_) { Nil },
      fn(_) { Error(token_owner.RevocationFailed) },
    )
  assert end_of(run)
    == token_owner.RefreshTokenLeft(token_owner.RevocationFailed)
  assert secure.monotonic_ms() - run.started <= 3000
}

/// A client that stops does not wait for more revocation requests.
pub fn a_stop_ends_the_repeats_of_a_revocation_test() {
  let run =
    refresh_revoking(
      lasting(60_000),
      0,
      refused(Some("rt-2")),
      fn(_) { Nil },
      fn(_) { Error(token_owner.RevocationFailed) },
    )
  let assert Ok(Revoked(_)) = process.receive(run.events, 1000)
  let stopping = secure.monotonic_ms()
  process.unlink(run.supervisor)
  process.send_exit(run.supervisor)
  assert end_of(run)
    == token_owner.RefreshTokenLeft(token_owner.RevocationFailed)
  assert secure.monotonic_ms() - stopping < 1000
}

fn end_of(run: Run) -> token_owner.End {
  case process.receive(run.events, 10_000) {
    Ok(Ended(end)) -> end
    Ok(Revoked(_)) -> end_of(run)
    Error(Nil) -> panic as "the refresh did not end"
  }
}
