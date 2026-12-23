//// The record store port: the in-memory store meets the contract, a
//// broken adapter is caught by `testing.check_store`, and a slow store fails one call without leaking its reply.

import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/timestamp
import hellhound/internal/port
import hellhound/store
import hellhound/testing
import hellhound_test_support as support

pub fn the_memory_store_meets_the_contract_test() {
  assert testing.check_store(testing.memory_store()) == Ok(Nil)
}

/// An adapter without compare-and-set fails the conformance check.
pub fn a_store_without_compare_and_set_fails_the_check_test() {
  let inner = testing.memory_store()
  let careless =
    store.new(
      get: fn(key) { store.get(inner, key) },
      // Ignores the condition: last write wins.
      put: fn(record, _expected) {
        let current = store.get(inner, record.key)
        let expected = case current {
          Ok(Some(existing)) -> store.AtVersion(existing.version)
          _ -> store.Absent
        }
        store.put(inner, record, expected)
      },
      delete_expired: fn(now) { store.delete_expired(inner, now) },
    )
  let assert Error(failures) = testing.check_store(careless)
  assert list.contains(failures, "insert of a present key is refused")
  assert list.contains(failures, "replace at a stale version is refused")
  assert list.all(failures, fn(f) { !string.is_empty(f) })
}

fn record(key: String, expires: Int) -> store.Record {
  store.Record(
    key:,
    version: 1,
    expires_at: timestamp.from_unix_seconds(expires),
    sealed: <<1>>,
  )
}

/// A store call that outlives the store timeout fails typed, and its late
/// reply never reaches the caller's mailbox.
pub fn slow_store_calls_fail_typed_without_late_replies_test() {
  let slow =
    store.new(
      get: fn(_) {
        process.sleep(200)
        Ok(None)
      },
      put: fn(_, _) {
        process.sleep(200)
        Ok(store.Written)
      },
      delete_expired: fn(_) { Ok(0) },
    )
  let impatient = port.Port(store: slow, timeout_ms: 50)
  let before = support.mailbox_size()
  assert port.get(impatient, "k") == Error(store.StoreUnavailable)
  assert port.put(impatient, record("k", 1), store.Absent)
    == Error(store.StoreOutcomeUnknown)
  process.sleep(300)
  assert support.mailbox_size() == before
}

/// An adapter that raises fails typed instead of crashing the caller.
pub fn a_crashing_adapter_fails_typed_test() {
  let crashing =
    store.new(
      get: fn(_) { panic as "adapter bug" },
      put: fn(_, _) { panic as "adapter bug" },
      delete_expired: fn(_) { Ok(0) },
    )
  let p = port.Port(store: crashing, timeout_ms: 1000)
  assert port.get(p, "k") == Error(store.StoreUnavailable)
  assert port.put(p, record("k", 1), store.Absent)
    == Error(store.StoreOutcomeUnknown)
}

/// Losing a race is a conflict, not a store failure: an adapter that reports
/// it as one fails the check.
pub fn a_lost_race_reported_as_a_failure_fails_the_check_test() {
  let inner = testing.memory_store()
  let racy =
    store.new(
      get: store.get(inner, _),
      put: fn(record, condition) {
        case store.put(inner, record, condition), condition {
          // The record that the check replaces concurrently.
          Ok(store.VersionConflict), store.AtVersion(_) ->
            case string.ends_with(record.key, ":f") {
              True -> Error(store.StoreUnavailable)
              False -> Ok(store.VersionConflict)
            }
          outcome, _ -> outcome
        }
      },
      delete_expired: store.delete_expired(inner, _),
    )
  assert testing.check_store(racy)
    == Error(["concurrent replaces at one version: exactly one writes"])
}
