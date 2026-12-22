//// Fault injection around a `hellhound/store.Store`: slow reads, lost write
//// acknowledgements (the write happens, the reply is lost), outages (the store
//// does not act), and a hook run after each read. Faults are set through a small control actor.

import gleam/crypto
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import hellhound/config
import hellhound/store.{type Store}
import hellhound/testing

/// Which calls answer `StoreUnavailable` without acting.
pub type Outage {
  ReadsFail
  WritesFail
}

pub type Faults {
  Faults(
    /// Delay every `get` by this many milliseconds.
    get_delay_ms: Int,
    /// Lose the acknowledgement of the n-th `put` from now (1 = the next):
    /// the write is applied, then the call sleeps `ack_delay_ms` and reports
    /// `StoreOutcomeUnknown`.
    lose_ack_of: Option(Int),
    ack_delay_ms: Int,
    /// An outage that begins once this many more writes were admitted, and
    /// lasts until `end_outage`.
    outage: Option(#(Int, Outage)),
    /// Run after each successful `get`.
    after_get: fn() -> Nil,
    puts: Int,
  )
}

pub type Control =
  Subject(Message)

pub opaque type Message {
  Read(reply: Subject(Faults))
  Change(fn(Faults) -> Faults)
  CountPut(reply: Subject(PutFault))
}

type PutFault {
  NoFault
  LoseAck
  Refuse
}

pub fn faulty(inner: Store) -> #(Store, Control) {
  let assert Ok(started) =
    actor.new(Faults(
      get_delay_ms: 0,
      lose_ack_of: None,
      ack_delay_ms: 0,
      outage: None,
      after_get: fn() { Nil },
      puts: 0,
    ))
    |> actor.on_message(fn(faults, message) {
      case message {
        Read(reply) -> {
          process.send(reply, faults)
          actor.continue(faults)
        }
        Change(change) -> actor.continue(change(faults))
        CountPut(reply) if faults.outage == Some(#(0, WritesFail)) -> {
          process.send(reply, Refuse)
          actor.continue(faults)
        }
        CountPut(reply) -> {
          let puts = faults.puts + 1
          let lose = faults.lose_ack_of == Some(puts)
          process.send(reply, case lose {
            True -> LoseAck
            False -> NoFault
          })
          let outage =
            option.map(faults.outage, fn(outage) {
              #(int.max(outage.0 - 1, 0), outage.1)
            })
          let faults = Faults(..faults, outage:)
          let faults = case lose {
            True -> Faults(..faults, lose_ack_of: None, puts: 0)
            False -> Faults(..faults, puts:)
          }
          actor.continue(faults)
        }
      }
    })
    |> actor.start
  let control = started.data
  let store =
    store.new(
      get: fn(key) {
        let faults = process.call(control, 1000, Read)
        process.sleep(faults.get_delay_ms)
        case faults.outage {
          Some(#(0, ReadsFail)) -> Error(store.StoreUnavailable)
          _ -> {
            let found = store.get(inner, key)
            faults.after_get()
            found
          }
        }
      },
      put: fn(record, condition) {
        case process.call(control, 1000, CountPut) {
          Refuse -> Error(store.StoreUnavailable)
          NoFault -> store.put(inner, record, condition)
          LoseAck -> {
            let _ = store.put(inner, record, condition)
            let faults = process.call(control, 1000, Read)
            process.sleep(faults.ack_delay_ms)
            Error(store.StoreOutcomeUnknown)
          }
        }
      },
      delete_expired: fn(now) { store.delete_expired(inner, now) },
    )
  #(store, control)
}

pub fn set(control: Control, change: fn(Faults) -> Faults) -> Nil {
  process.send(control, Change(change))
  // Make the change visible before the caller goes on.
  let _ = process.call(control, 1000, Read)
  Nil
}

/// Lose the acknowledgement of the n-th write from now.
pub fn lose_ack_of(control: Control, n: Int) -> Nil {
  set(control, fn(f) { Faults(..f, lose_ack_of: Some(n), puts: 0) })
}

/// Begin an outage once `n` more writes were admitted.
pub fn outage_after(control: Control, n: Int, outage: Outage) -> Nil {
  set(control, fn(f) { Faults(..f, outage: Some(#(n, outage))) })
}

pub fn end_outage(control: Control) -> Nil {
  set(control, fn(f) { Faults(..f, outage: None) })
}

pub fn sealing_key() -> config.SealingKey {
  let assert Ok(key) = config.sealing_key(crypto.strong_random_bytes(32))
  key
}

/// A faulty in-memory store for a configuration.
pub fn memory() -> #(Store, Control) {
  faulty(testing.memory_store())
}
