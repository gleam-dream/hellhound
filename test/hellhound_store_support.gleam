//// Fault injection around a `hellhound/store.Store`: lost write
//// acknowledgements (the write happens, the reply is lost) and outages (the
//// store does not act). Faults are set through a small control actor.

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
  /// Say that a read has begun, and never answer it.
  ReadsHang(began: Subject(Nil))
  WritesFail
  /// The store has no room: `StoreFull`.
  WritesRefused
  /// Another writer always comes first. Each write takes this long.
  WritesConflict(after_ms: Int)
}

type Faults {
  Faults(
    /// Lose the acknowledgement of the n-th `put` from now (1 = the next):
    /// the write is applied, then the call reports `StoreOutcomeUnknown`.
    lose_ack_of: Option(Int),
    /// An outage that begins once this many more writes were admitted, and
    /// lasts until `end_outage`.
    outage: Option(#(Int, Outage)),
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
  Conflict(after_ms: Int)
  LoseAck
  Refuse(store.StoreError)
}

fn faulty(inner: Store) -> #(Store, Control) {
  let assert Ok(started) =
    actor.new(Faults(lose_ack_of: None, outage: None, puts: 0))
    |> actor.on_message(fn(faults, message) {
      case message {
        Read(reply) -> {
          process.send(reply, faults)
          actor.continue(faults)
        }
        Change(change) -> actor.continue(change(faults))
        CountPut(reply) if faults.outage == Some(#(0, WritesFail)) -> {
          process.send(reply, Refuse(store.StoreUnavailable))
          actor.continue(faults)
        }
        CountPut(reply) if faults.outage == Some(#(0, WritesRefused)) -> {
          process.send(reply, Refuse(store.StoreFull))
          actor.continue(faults)
        }
        CountPut(reply) -> {
          let conflict = case faults.outage {
            Some(#(0, WritesConflict(after_ms:))) -> Some(after_ms)
            _ -> None
          }
          let puts = faults.puts + 1
          let lose = faults.lose_ack_of == Some(puts)
          process.send(reply, case conflict, lose {
            Some(after_ms), _ -> Conflict(after_ms:)
            None, True -> LoseAck
            None, False -> NoFault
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
        case process.call(control, 1000, Read).outage {
          Some(#(0, ReadsFail)) -> Error(store.StoreUnavailable)
          Some(#(0, ReadsHang(began))) -> {
            process.send(began, Nil)
            process.sleep_forever()
            Error(store.StoreUnavailable)
          }
          _ -> store.get(inner, key)
        }
      },
      put: fn(record, condition) {
        case process.call(control, 1000, CountPut) {
          Refuse(error) -> Error(error)
          Conflict(after_ms:) -> {
            process.sleep(after_ms)
            Ok(store.VersionConflict)
          }
          NoFault -> store.put(inner, record, condition)
          LoseAck -> {
            let _ = store.put(inner, record, condition)
            Error(store.StoreOutcomeUnknown)
          }
        }
      },
      delete_expired: fn(now) { store.delete_expired(inner, now) },
    )
  #(store, control)
}

fn set(control: Control, change: fn(Faults) -> Faults) -> Nil {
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
