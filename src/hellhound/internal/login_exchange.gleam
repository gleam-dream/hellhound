//// One process per code exchange of a login. It repeats a save that the store
//// did not confirm until the login must be answered.
////
//// Only the caller learns the reference of the new session, and only when the
//// store has it. So a save that may have landed without a confirmation is a
//// session that nobody can use, and its refresh token is always revoked.

import gleam/erlang/process.{type Name, type Pid, type Subject}
import gleam/int
import hellhound/internal/custody.{type Custody, type ForProvider}
import hellhound/internal/port
import hellhound/internal/secure
import hellhound/internal/token_owner.{
  type End, type Message, type NoAnswer, type NotRevoked, type Steps, type Stop,
  asked_to_stop,
}

/// The provider's answer to the exchange.
pub type Called(login, refused) {
  Accepted(login: login, install: custody.Install)
  Refused(refused)
}

pub type Answer(login, refused) {
  Saved(login: login, revision: Int)
  NotSaved
  NotAccepted(refused)
}

pub type Job(login, refused) {
  Job(
    custody: Custody,
    steps: Steps,
    /// When the caller must have its answer, on the monotonic clock.
    deadline: Int,
    call: fn() -> Called(login, refused),
    /// The answer when the client stops before the exchange.
    not_sent: refused,
    revoke: fn(ForProvider) -> Result(Nil, NotRevoked),
    ended: fn(End) -> Nil,
  )
}

/// Run the job in its own process and wait for the answer.
pub fn run(
  name: Name(Message),
  job: Job(login, refused),
) -> Result(Answer(login, refused), NoAnswer) {
  let caller = process.self()
  token_owner.run(name, fn(answer, stop) { work(job, caller, answer, stop) })
}

fn left_ms(job: Job(login, refused)) -> Int {
  int.max(0, job.deadline - secure.monotonic_ms())
}

fn work(
  job: Job(login, refused),
  caller: Pid,
  answer: Subject(Answer(login, refused)),
  stop: Stop,
) -> Nil {
  token_owner.end_within(
    left_ms(job) + token_owner.finish_ms(job.steps) + job.steps.retry_ms,
  )
  let called = case asked_to_stop(stop, within: 0) {
    True -> Refused(job.not_sent)
    False -> job.call()
  }
  case called {
    Refused(refused) -> process.send(answer, NotAccepted(refused))
    Accepted(login:, install:) -> {
      let saved = save(job, caller, install, stop)
      // Asked before the answer: a caller may end as soon as it has the
      // session.
      case saved, process.is_alive(caller) {
        Ok(revision), True -> {
          process.send(answer, Saved(login:, revision:))
          job.ended(token_owner.Settled)
        }
        _, _ -> {
          process.send(answer, NotSaved)
          give_up(job, install, stop)
        }
      }
    }
  }
}

/// Save until the store confirms it, the time is over, the client stops, or
/// the caller has ended and nobody can receive the session.
fn save(
  job: Job(login, refused),
  caller: Pid,
  install: custody.Install,
  stop: Stop,
) -> Result(Int, Nil) {
  case left_ms(job) > 0 && process.is_alive(caller) {
    False -> Error(Nil)
    True -> {
      let custody =
        custody.Custody(
          ..job.custody,
          port: port.within(job.custody.port, left_ms(job)),
        )
      case custody.install(custody, install) {
        custody.Installed(revision:) -> Ok(revision)
        custody.InstallUnconfirmed ->
          case asked_to_stop(stop, within: 0) {
            True -> Error(Nil)
            False -> {
              // A stop ends the pause. There is time for one more save.
              let pause = int.min(left_ms(job), 250 + int.random(500))
              let _ = asked_to_stop(stop, within: pause)
              save(job, caller, install, stop)
            }
          }
      }
    }
  }
}

fn give_up(
  job: Job(login, refused),
  install: custody.Install,
  stop: Stop,
) -> Nil {
  let until = secure.monotonic_ms() + job.steps.revoke_ms + job.steps.retry_ms
  token_owner.give_up(custody.issued(install.tokens), job.revoke, fn(pause) {
    until - secure.monotonic_ms() >= pause + job.steps.revoke_ms
    && !asked_to_stop(stop, within: pause)
  })
  |> job.ended
}
