//// One process per refresh. It owns the provider call and every token that the
//// call returns, until the store has them or they are given up.

import exception
import gleam/erlang/process.{type Name, type Pid, type Subject}
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/factory_supervisor as factory
import gleam/otp/supervision
import gleam/result
import hellhound/internal/custody.{
  type Brought, type Custody, type Dispatch, type ForProvider, type Hold,
}
import hellhound/internal/quarantine
import hellhound/internal/secure

/// The longest time each step can take. Every other time here is a sum of
/// these.
pub type Steps {
  Steps(
    /// One read and one write of the store.
    store_ms: Int,
    /// The provider call and the checks on its answer.
    call_ms: Int,
    revoke_ms: Int,
    /// How long a silent store is asked again, when every other step took its
    /// longest.
    retry_ms: Int,
  )
}

/// How long the supervisor may take to start a process.
const start_ms = 1000

/// Settle a save that was not confirmed, then revoke.
fn give_up_ms(steps: Steps) -> Int {
  steps.store_ms + steps.revoke_ms
}

/// From the provider call to the end, without a retry. `stop` waits this long
/// for a refresh under way. A stop that comes later finds less to do: at most
/// one more save, then giving up.
pub fn finish_ms(steps: Steps) -> Int {
  steps.call_ms + steps.store_ms + give_up_ms(steps)
}

/// The longest life of a refresh.
pub fn work_ms(steps: Steps) -> Int {
  steps.store_ms + finish_ms(steps) + steps.retry_ms
}

/// The longest that `run` waits.
pub fn longest_wait_ms(steps: Steps) -> Int {
  start_ms + work_ms(steps)
}

/// The provider's answer to one refresh.
pub type Called(unused) {
  Accepted(tokens: custody.Fresh, claims: Claims, brought: Brought)
  /// It issued tokens, and a check refused them.
  Refused(brought: Brought, reason: quarantine.Reason)
  Unusable(custody.Why)
  NotUsed(unused)
}

pub type Claims {
  ClaimsReplaced
  ClaimsKept
}

/// The first news for the caller. Its only token is the one of `Recorded`,
/// which the store has.
pub type Answer(unused) {
  NotFree(custody.NotFree)
  ReservationFailed(custody.ReadError)
  Reported(outcome: custody.Outcome(Claims, unused), reported: custody.Reported)
}

pub type NoAnswer {
  /// The client's processes are stopped or stopping. Nothing was sent, and
  /// nothing will be.
  NotRunning
  /// The process ended without an answer; its reservation runs out.
  Died
}

/// How a process ended, for telemetry.
pub type End {
  /// The store has the tokens, or there were none.
  Settled
  /// An access token without a new refresh token was not saved. It expires by
  /// itself.
  AccessTokenLeft(lifetime_stated: Bool)
  RefreshTokenRevoked
  /// The new refresh token stays valid at the provider until it expires there.
  RefreshTokenLeft(NotRevoked)
}

pub type NotRevoked {
  /// The logout asked to leave the tokens valid.
  SkippedAtLogout
  /// The store may have saved the token, so the session may be using it.
  PerhapsInUse
  NoRevocationEndpoint
  /// The provider refuses the request, or Hellhound may not send it. It would
  /// be refused again, so it is not repeated.
  RevocationRefused
  /// The provider did not answer, or could not act.
  RevocationFailed
}

pub type Job(unused) {
  Job(
    custody: Custody,
    ticket: custody.Ticket,
    provider: String,
    steps: Steps,
    call: fn(Dispatch) -> Called(unused),
    /// The answer when the provider was not asked.
    not_sent: unused,
    revoke: fn(ForProvider) -> Result(Nil, NotRevoked),
    ended: fn(End) -> Nil,
  )
}

pub type Message =
  factory.Message(fn(Stop) -> Nil, Nil)

/// How a refresh learns that the client stops: its supervisor, and nobody
/// else, asks it to exit. Once asked, it stays asked.
pub opaque type Stop {
  Stop(supervisor: Pid, asked: Subject(Nil))
}

/// Whether the client stops, waiting for it no longer than `pause`.
fn asked_to_stop(stop: Stop, within pause: Int) -> Bool {
  let until = secure.monotonic_ms() + pause
  let heard =
    process.new_selector()
    |> process.select_map(stop.asked, fn(_) { True })
    |> process.select_trapped_exits(fn(exit) { exit.pid == stop.supervisor })
    |> process.selector_receive(pause)
  case heard {
    Ok(True) -> {
      process.send(stop.asked, Nil)
      True
    }
    // Another linked process has ended.
    Ok(False) ->
      asked_to_stop(stop, within: int.max(0, until - secure.monotonic_ms()))
    Error(Nil) -> False
  }
}

pub fn supervised(
  name: Name(Message),
  steps: Steps,
) -> supervision.ChildSpecification(factory.Supervisor(fn(Stop) -> Nil, Nil)) {
  factory.worker_child(fn(run: fn(Stop) -> Nil) {
    // This function runs in the supervisor.
    let supervisor = process.self()
    let pid =
      process.spawn(fn() {
        process.trap_exits(True)
        run(Stop(supervisor:, asked: process.new_subject()))
      })
    Ok(actor.Started(pid:, data: Nil))
  })
  |> factory.named(name)
  |> factory.timeout(finish_ms(steps))
  |> factory.restart_strategy(supervision.Temporary)
  |> factory.supervised
}

/// Run the job in its own process and wait for its first news.
pub fn run(
  name: Name(Message),
  job: Job(unused),
) -> Result(Answer(unused), NoAnswer) {
  let answer = process.new_subject()
  use pid <- result.try(start(name, work(job, answer, _)))
  let monitor = process.monitor(pid)
  let received =
    process.new_selector()
    |> process.select_map(answer, Ok)
    |> process.select_specific_monitor(monitor, fn(_) { Error(Died) })
    |> process.selector_receive_forever
  process.demonitor_process(monitor)
  received
}

/// Start `work` in its own process. A supervisor that is stopping keeps its
/// name and answers nobody, so a helper asks it and can be given up. The new
/// process works only when the helper says so, which it does after its message
/// to the caller: without that message, nothing runs later either.
fn start(name: Name(Message), work: fn(Stop) -> Nil) -> Result(Pid, NoAnswer) {
  let started = process.new_subject()
  let helper =
    process.spawn_unlinked(fn() {
      let ready = process.new_subject()
      let helper = process.self()
      let child = fn(stop) {
        work_when_told(helper, ready, fn() { work(stop) })
      }
      // `start_child` panics when the supervisor is gone.
      case
        exception.rescue(fn() {
          factory.start_child(factory.get_by_name(name), child)
        })
      {
        Ok(Ok(child)) -> {
          process.send(started, child.pid)
          let _ =
            process.receive(ready, start_ms)
            |> result.map(process.send(_, Nil))
          Nil
        }
        _ -> Nil
      }
    })
  let monitor = process.monitor(helper)
  let heard =
    process.new_selector()
    |> process.select_map(started, Ok)
    |> process.select_specific_monitor(monitor, fn(_) { Error(NotRunning) })
    |> process.selector_receive(start_ms)
  case heard {
    Ok(heard) -> {
      process.demonitor_process(monitor)
      heard
    }
    Error(Nil) -> {
      process.kill(helper)
      let _ =
        process.new_selector()
        |> process.select_specific_monitor(monitor, fn(_) { Nil })
        |> process.selector_receive_forever
      // Signals arrive in order: a message sent before the kill is here.
      process.receive(started, 0) |> result.replace_error(NotRunning)
    }
  }
}

fn work_when_told(
  helper: Pid,
  ready: Subject(Subject(Nil)),
  work: fn() -> Nil,
) -> Nil {
  let go = process.new_subject()
  let monitor = process.monitor(helper)
  process.send(ready, go)
  let told =
    process.new_selector()
    |> process.select_map(go, fn(_) { True })
    |> process.select_specific_monitor(monitor, fn(_) { False })
    |> process.selector_receive_forever
  process.demonitor_process(monitor)
  case told {
    True -> work()
    False -> Nil
  }
}

/// A refresh under way.
type Running(unused) {
  Running(job: Job(unused), hold: Hold, stop: Stop)
}

fn left_ms(running: Running(unused)) -> Int {
  custody.left_ms(running.job.custody, running.hold)
}

fn work(job: Job(unused), answer: Subject(Answer(unused)), stop: Stop) -> Nil {
  let hold = custody.hold(job.custody, work_ms(job.steps))
  let running = Running(job:, hold:, stop:)
  // The last guard, whatever a call does.
  let assert Ok(_) = kill_after(left_ms(running), process.self())
  let settle = fn(dispatch: Dispatch, called: Called(unused)) {
    let reported = report(running, dispatch, called)
    process.send(answer, Reported(outcome: news(called), reported:))
    settle(running, dispatch, called, reported, perhaps_saved: False)
  }
  case custody.reserve(job.custody, job.ticket, job.provider, hold) {
    custody.Reserved(dispatch) -> {
      // Asked only when there is time to deal with the answer.
      let time = left_ms(running) >= finish_ms(job.steps)
      case time && !asked_to_stop(stop, within: 0) {
        True -> settle(dispatch, job.call(dispatch))
        False -> settle(dispatch, NotUsed(job.not_sent))
      }
    }
    custody.ReservationUnknown(dispatch) ->
      settle(dispatch, NotUsed(job.not_sent))
    custody.NotFree(reason) -> process.send(answer, NotFree(reason))
    custody.ReservationFailed(error) ->
      process.send(answer, ReservationFailed(error))
  }
}

/// Whether a save that met a conflict may be sent again. A stop leaves time for
/// one save only.
fn may_repeat(running: Running(unused), needed: Int) -> fn() -> Bool {
  fn() { left_ms(running) >= needed && !asked_to_stop(running.stop, within: 0) }
}

/// Report once, and again after a conflict while there is time to give up later.
fn report(
  running: Running(unused),
  dispatch: Dispatch,
  called: Called(unused),
) -> custody.Reported {
  let steps = running.job.steps
  let outcome = case called {
    Accepted(tokens:, ..) -> custody.Refreshed(tokens)
    Refused(reason:, ..) -> custody.Unusable(custody.Uncertain(reason))
    Unusable(why) -> custody.Unusable(why)
    NotUsed(unused) -> custody.NotUsed(unused)
  }
  let may_repeat = may_repeat(running, steps.store_ms + give_up_ms(steps))
  custody.report(running.job.custody, dispatch, outcome, may_repeat:)
}

/// The outcome without its tokens.
fn news(called: Called(unused)) -> custody.Outcome(Claims, unused) {
  case called {
    Accepted(claims:, ..) -> custody.Refreshed(claims)
    Refused(reason:, ..) -> custody.Unusable(custody.Uncertain(reason))
    Unusable(why) -> custody.Unusable(why)
    NotUsed(unused) -> custody.NotUsed(unused)
  }
}

/// Report until the outcome is recorded, the session is over, or it is time to
/// stop. A new refresh token is revoked, unless the store may have it.
fn settle(
  running: Running(unused),
  dispatch: Dispatch,
  called: Called(unused),
  reported: custody.Reported,
  perhaps_saved perhaps_saved: Bool,
) -> Nil {
  let Running(job:, stop:, ..) = running
  let perhaps_saved = perhaps_saved || reported == custody.PerhapsRecorded
  case reported, called {
    custody.Recorded(_), Accepted(..) -> job.ended(Settled)
    custody.Recorded(_), _ -> drop_tokens(running, called)
    custody.SessionOver(gone), _ -> session_over(running, called, gone)
    custody.Unconfirmed, _ | custody.PerhapsRecorded, _ -> {
      let pause = 1000 + int.random(2000)
      let needed = pause + job.steps.store_ms + give_up_ms(job.steps)
      case left_ms(running) < needed || asked_to_stop(stop, within: 0) {
        True -> give_up(running, dispatch, called, perhaps_saved)
        False -> {
          // A stop ends the pause. There is time for one more save.
          let _ = asked_to_stop(stop, within: pause)
          report(running, dispatch, called)
          |> settle(running, dispatch, called, _, perhaps_saved:)
        }
      }
    }
  }
}

/// A save may have landed with its reply lost: ask before revoking. When the
/// store does not say either, the session may be using the new refresh token.
/// Then it is left.
fn give_up(
  running: Running(unused),
  dispatch: Dispatch,
  called: Called(unused),
  perhaps_saved: Bool,
) -> Nil {
  let job = running.job
  let may_repeat = may_repeat(running, give_up_ms(job.steps))
  case called {
    Accepted(brought:, ..) ->
      case
        custody.abandon(job.custody, dispatch, brought, may_repeat:),
        brought
      {
        custody.WasSaved, _ -> job.ended(Settled)
        custody.SessionEnded(gone), _ -> session_over(running, called, gone)
        custody.SaveUnknown, custody.NewRefreshToken(_) if perhaps_saved ->
          job.ended(RefreshTokenLeft(PerhapsInUse))
        custody.NotSaved, _ | custody.SaveUnknown, _ ->
          drop_tokens(running, called)
      }
    _ -> drop_tokens(running, called)
  }
}

/// The application's choice at logout also covers these tokens.
fn session_over(
  running: Running(unused),
  called: Called(unused),
  gone: custody.Gone,
) -> Nil {
  case gone, brought(called) {
    custody.TokensKept, Some(custody.NewRefreshToken(_)) ->
      running.job.ended(RefreshTokenLeft(SkippedAtLogout))
    _, _ -> drop_tokens(running, called)
  }
}

/// Revoke the new refresh token that this answer brought. A lone access token
/// is left to expire: at some providers, revoking it would end every login of
/// the user.
fn drop_tokens(running: Running(unused), called: Called(unused)) -> Nil {
  running.job.ended(case brought(called) {
    None -> Settled
    Some(custody.OnlyAccessToken(lifetime_stated:)) ->
      AccessTokenLeft(lifetime_stated:)
    Some(custody.NewRefreshToken(token)) -> revoke(running, token, 1000)
  })
}

fn brought(called: Called(unused)) -> Option(Brought) {
  case called {
    Accepted(brought:, ..) | Refused(brought:, ..) -> Some(brought)
    Unusable(_) | NotUsed(_) -> None
  }
}

/// Repeat a revocation that failed while the hold lasts, with longer and
/// longer pauses.
fn revoke(running: Running(unused), token: ForProvider, pause: Int) -> End {
  let Running(job:, stop:, ..) = running
  case job.revoke(token) {
    Ok(Nil) -> RefreshTokenRevoked
    Error(RevocationFailed) -> {
      let wait = pause + int.random(pause)
      let needed = wait + job.steps.revoke_ms
      case left_ms(running) < needed || asked_to_stop(stop, within: wait) {
        True -> RefreshTokenLeft(RevocationFailed)
        False -> revoke(running, token, pause * 2)
      }
    }
    Error(why) -> RefreshTokenLeft(why)
  }
}

@external(erlang, "timer", "kill_after")
fn kill_after(ms: Int, pid: process.Pid) -> Result(Timer, Timer)

type Timer
