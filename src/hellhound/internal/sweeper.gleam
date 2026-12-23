//// Deletes expired session records every minute, so abandoned sessions
//// leave the store with their tokens. Each sweep is one bounded
//// `delete_expired` call; a failure waits for the next tick.

import gleam/erlang/process.{type Subject}
import gleam/otp/actor
import gleam/time/timestamp
import hellhound/internal/port.{type Port}

pub const interval_ms = 60_000

pub opaque type Message {
  Tick
}

type State {
  State(self: Subject(Message), port: Port, clock: fn() -> Int)
}

pub fn start(
  name: process.Name(Message),
  port: Port,
  clock: fn() -> Int,
) -> actor.StartResult(Subject(Message)) {
  actor.new_with_initialiser(1000, fn(self) {
    process.send_after(self, interval_ms, Tick)
    actor.initialised(State(self:, port:, clock:))
    |> actor.returning(self)
    |> Ok
  })
  |> actor.named(name)
  |> actor.on_message(handle)
  |> actor.start
}

fn handle(state: State, message: Message) -> actor.Next(State, Message) {
  case message {
    Tick -> {
      sweep(state)
      process.send_after(state.self, interval_ms, Tick)
      actor.continue(state)
    }
  }
}

fn sweep(state: State) -> Nil {
  let now = timestamp.from_unix_seconds(state.clock())
  let _ = port.delete_expired(state.port, now)
  Nil
}
