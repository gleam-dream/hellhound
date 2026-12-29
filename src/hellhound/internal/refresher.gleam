//// One process per refresh. It owns the provider call and every token that the
//// call returns, until the store has them or they are given up.

import gleam/erlang/process.{type Name, type Subject}
import gleam/int
import gleam/option.{type Option, None, Some}
import hellhound/internal/custody.{
  type Brought, type Custody, type Dispatch, type ForProvider, type Hold,
}
import hellhound/internal/quarantine
import hellhound/internal/token_owner.{
  type End, type Message, type NoAnswer, type NotRevoked, type Steps, type Stop,
  PerhapsInUse, RefreshTokenLeft, Settled, SkippedAtLogout, asked_to_stop,
  finish_ms, give_up_ms,
}

/// The longest life of a refresh.
pub fn work_ms(steps: Steps) -> Int {
  steps.store_ms + finish_ms(steps) + steps.retry_ms
}

/// The longest that `run` waits.
pub fn longest_wait_ms(steps: Steps) -> Int {
  token_owner.start_ms + work_ms(steps)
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

/// Run the job in its own process and wait for its first news.
pub fn run(
  name: Name(Message),
  job: Job(unused),
) -> Result(Answer(unused), NoAnswer) {
  token_owner.run(name, fn(answer, stop) { work(job, answer, stop) })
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
  token_owner.end_within(left_ms(running))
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

/// Give up what this answer brought, while the hold lasts.
fn drop_tokens(running: Running(unused), called: Called(unused)) -> Nil {
  let Running(job:, stop:, ..) = running
  job.ended(case brought(called) {
    None -> Settled
    Some(brought) ->
      token_owner.give_up(brought, job.revoke, fn(pause) {
        left_ms(running) >= pause + job.steps.revoke_ms
        && !asked_to_stop(stop, within: pause)
      })
  })
}

fn brought(called: Called(unused)) -> Option(Brought) {
  case called {
    Accepted(brought:, ..) | Refused(brought:, ..) -> Some(brought)
    Unusable(_) | NotUsed(_) -> None
  }
}
