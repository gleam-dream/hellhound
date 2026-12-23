# The store has two write conditions

<a id="adr-0034"></a>

- **Decision:** a store write is conditional on `Absent` or `AtVersion(version)`, and answers `Written` or `VersionConflict`. `AtVersionBefore(version, deadline)` and `DeadlineElapsed` are removed. A store has no validity clock.
- **Need:** only login used the timed write. Since [ADR 0026](0026-pending-logins-live-in-sealed-browser-cookies.md) a pending login lives in a browser cookie, and Hellhound issues no timed write. Every adapter still had to implement one: lock the row, check the version, sample a clock after the lock, and test real lock waits.
- **Supersedes:** in [ADR 0013](0013-conditional-store-writes.md), the third condition, the third outcome and the clock authority of adapters. The explicit conditions and outcomes, atomic decisions, unchanged records after a refusal and `StoreOutcomeUnknown` for a lost acknowledgement stand. It also supersedes ADR 0026's sentence that the store contract keeps the timed write.
- **Consequences:** a breaking change for every custom store and for code that matches on a condition or an outcome. The session lifetime is unaffected: Hellhound checks it when it reads a record. Stored records keep their format. The PostgreSQL adapter drops its timed branch in the release that requires Hellhound 0.6; until then it is built against released Hellhound 0.5.
- **Rejected alternatives:** keeping the condition for a possible later need makes every adapter author write and test code that nothing calls. Ignoring the deadline in adapters would leave a condition that does not do what it says.
