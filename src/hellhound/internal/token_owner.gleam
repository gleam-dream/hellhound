//// One process per provider call that issues a user's tokens. It makes the
//// call and holds every token that the call returns, until the store has them
//// or they are given up. The process of the caller never has them, so ending
//// it loses nothing.
////
//// `refresher` and `login_exchange` say what such a process does. This module
//// starts it, tells it that the client stops, and revokes what it gives up.

import exception
import gleam/erlang/process.{type Name, type Pid, type Subject}
import gleam/int
import gleam/otp/actor
import gleam/otp/factory_supervisor as factory
import gleam/otp/supervision
import gleam/result
import hellhound/internal/custody.{type Brought, type ForProvider}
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
pub const start_ms = 1000

/// Settle a save that was not confirmed, then revoke.
pub fn give_up_ms(steps: Steps) -> Int {
  steps.store_ms + steps.revoke_ms
}

/// From the provider call to the end, without a retry. `stop` waits this long
/// for a process under way. A stop that comes later finds less to do: at most
/// one more save, then giving up.
pub fn finish_ms(steps: Steps) -> Int {
  steps.call_ms + steps.store_ms + give_up_ms(steps)
}

pub type NoAnswer {
  /// The client's processes are stopped or stopping. Nothing was sent, and
  /// nothing will be.
  NotRunning
  /// The process ended without an answer.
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

pub type Message =
  factory.Message(fn(Stop) -> Nil, Nil)

/// How a process learns that the client stops: its supervisor, and nobody
/// else, asks it to exit. Once asked, it stays asked.
pub opaque type Stop {
  Stop(supervisor: Pid, asked: Subject(Nil))
}

/// Whether the client stops, waiting for it no longer than `pause`.
pub fn asked_to_stop(stop: Stop, within pause: Int) -> Bool {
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

/// Do `work` in its own process and wait for its first message.
pub fn run(
  name: Name(Message),
  work: fn(Subject(answer), Stop) -> Nil,
) -> Result(answer, NoAnswer) {
  let answer = process.new_subject()
  use pid <- result.try(start(name, work(answer, _)))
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

/// The last guard of a process, whatever its calls do.
pub fn end_within(ms: Int) -> Nil {
  let assert Ok(_) = kill_after(ms, process.self())
  Nil
}

/// Give up what the provider has issued and the store does not have. A refresh
/// token is revoked. An access token alone is left to expire: at some
/// providers, revoking it would end every login of the user.
///
/// A revocation that failed is repeated, with longer and longer pauses.
/// `paused` waits, and says whether there is time for one more.
pub fn give_up(
  brought: Brought,
  revoke: fn(ForProvider) -> Result(Nil, NotRevoked),
  paused: fn(Int) -> Bool,
) -> End {
  case brought {
    custody.OnlyAccessToken(lifetime_stated:) ->
      AccessTokenLeft(lifetime_stated:)
    custody.NewRefreshToken(token) -> revoke_for(token, revoke, paused, 1000)
  }
}

fn revoke_for(
  token: ForProvider,
  revoke: fn(ForProvider) -> Result(Nil, NotRevoked),
  paused: fn(Int) -> Bool,
  pause: Int,
) -> End {
  case revoke(token) {
    Ok(Nil) -> RefreshTokenRevoked
    Error(RevocationFailed) ->
      case paused(pause + int.random(pause)) {
        True -> revoke_for(token, revoke, paused, pause * 2)
        False -> RefreshTokenLeft(RevocationFailed)
      }
    Error(why) -> RefreshTokenLeft(why)
  }
}

@external(erlang, "timer", "kill_after")
fn kill_after(ms: Int, pid: process.Pid) -> Result(Timer, Timer)

type Timer
