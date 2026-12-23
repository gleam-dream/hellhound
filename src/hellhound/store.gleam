//// A storage port for Hellhound's opaque custody records.
////
//// Stores provide three operations: `get`, conditional `put`, and
//// `delete_expired`. Hellhound owns protocol transitions and seals every record;
//// adapters own atomic write admission and report effect knowledge honestly.
//// Captured database pools remain application-owned. Hellhound bounds adapter
//// calls in isolated workers; timing out a write cannot prove it did not act.
////
//// `Absent` inserts only a missing key. `AtVersion` replaces only the expected
//// version. Check the version and write as one atomic step. A missing row and a
//// stale version both answer `VersionConflict`, and a refusal changes no record.
////
//// `Written` requires confirmation that the write succeeded. A lost
//// acknowledgement is `StoreOutcomeUnknown`. `Record.expires_at` says when
//// `delete_expired` may delete the record; a write never checks it.
////
//// ```gleam
//// let records = store.new(
////   get: fn(key) { db.get(pool, key) },
////   put: fn(record, condition) { db.put(pool, record, condition) },
////   delete_expired: fn(now) { db.delete_expired(pool, now) },
//// )
//// config.new(issuer:, client_id:, redirect_uri:, authentication:)
//// |> config.with_custody_store(records)
//// |> config.with_sealing_key(sealing_key)
//// ```
////
//// `hellhound/testing.check_store` checks observable contract outcomes. Adapters
//// also need uncertain-commit tests for their own runtime.

import gleam/option.{type Option}
import gleam/time/timestamp.{type Timestamp}

/// One stored record. `sealed` is opaque to the store.
pub type Record {
  Record(key: String, version: Int, expires_at: Timestamp, sealed: BitArray)
}

/// The complete set of supported atomic write conditions.
pub type WriteCondition {
  Absent
  AtVersion(version: Int)
}

/// A confirmed write or a confirmed refusal. A refusal changes no record.
pub type WriteOutcome {
  Written
  /// The key already exists for Absent, or the expected version is absent.
  VersionConflict
}

pub type StoreError {
  /// The store did not act: nothing was read or written.
  StoreUnavailable
  /// The store may or may not have written (a timeout or a lost reply).
  StoreOutcomeUnknown
  /// The store refuses new records because it is at capacity. Nothing was
  /// written.
  StoreFull
}

/// A record store. Build one with `new`.
pub opaque type Store {
  Store(
    get: fn(String) -> Result(Option(Record), StoreError),
    put: fn(Record, WriteCondition) -> Result(WriteOutcome, StoreError),
    delete_expired: fn(Timestamp) -> Result(Int, StoreError),
  )
}

/// A store from its three operations (see the module documentation).
pub fn new(
  get get: fn(String) -> Result(Option(Record), StoreError),
  put put: fn(Record, WriteCondition) -> Result(WriteOutcome, StoreError),
  delete_expired delete_expired: fn(Timestamp) -> Result(Int, StoreError),
) -> Store {
  Store(get:, put:, delete_expired:)
}

/// Read the record with this key.
pub fn get(store: Store, key: String) -> Result(Option(Record), StoreError) {
  store.get(key)
}

/// Atomically write if the condition holds. The module documentation states
/// the contract.
pub fn put(
  store: Store,
  record: Record,
  condition: WriteCondition,
) -> Result(WriteOutcome, StoreError) {
  store.put(record, condition)
}

/// Delete the records that expired at or before `now`.
pub fn delete_expired(store: Store, now: Timestamp) -> Result(Int, StoreError) {
  store.delete_expired(now)
}

/// Describe a store error for logs.
pub fn describe_error(error: StoreError) -> String {
  case error {
    StoreUnavailable -> "the store did not act"
    StoreOutcomeUnknown -> "the store may or may not have written"
    StoreFull -> "the store is at capacity"
  }
}
