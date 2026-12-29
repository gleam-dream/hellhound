# A login owns its tokens until the store has them

<a id="adr-0036"></a>

- **Decision:** one process per code exchange calls the token endpoint, checks the identity and saves the session. It repeats a save that the store did not confirm until the login timeout is over. Then the caller hears `LoginNotSaved`, and the process asks the provider to revoke the refresh token. The event `[hellhound, unsaved_tokens]` reports whether that worked: a provider can refuse, stay silent, or have no revocation endpoint, and the token is then left. `CustodyRecovery`, `recover_custody`, `CustodyUnconfirmed`, `RecoveryForeign`, `RecoveryEnded`, `RecoveryExpired` and the action `Recover` are removed.
- **Need:** the store was asked once. After a save without a confirmation, the error value held the only copy of the tokens, and each application had to know that it must submit that value again. An application that treated the error like any other lost the tokens and left a valid refresh token at the provider. So did a web request that was cancelled between the exchange and the save.
- **Simpler than a refresh:** nobody has the session before the login ends, so there is no reservation and no other caller. Only the caller learns the reference, and only after the store has confirmed the save. A save that landed without a confirmation is therefore a session that nobody can use, and the provider is always asked to revoke its refresh token. A refresh must leave such a token, because the session may be using it ([ADR 0035](0035-one-process-owns-each-refresh.md)).
- **Caller:** when the process of the caller has ended before it has its answer, nobody can receive the session. The provider is then asked to revoke the refresh token, also when the store has the session. The process looks at the caller before it answers, because a caller may end as soon as it has the session.
- **Shares:** the process has the same longest times for each step as a refresh: 30 s for the token request, 11 s for a fetch of the provider's keys and 5 s for a store call. The login timeout is the time in which the code may be sent and a save may start. The answer can come later than that: by the rest of one save, which is a write and a read of at most 5 s each, by the cleanup that the limits table of the design states, and by the telemetry handlers of the application, which run before `complete_login` returns and which Hellhound does not limit. A session that the store confirms in this last save is delivered. The revocation comes after the answer and ends at most 40 s later.
- **Stop:** the process belongs to the supervisor of the refresh processes and stops with them, within the same time. It finishes its provider call, saves once, and otherwise revokes.
- **Shared code:** `internal/token_owner.gleam` starts such a process, tells it that the client stops, and revokes what it gives up. `internal/refresher.gleam` and `internal/login_exchange.gleam` say what each process does.
- **Supersedes:** in [ADR 0004](0004-sealed-cas-custody.md), the recovery of an install by the caller. An install can still be repeated, by its own process only.
- **Stored format:** unchanged, so nodes on older releases can share the store.
- **Limits:**
  - At some providers, a revocation ends every login of the user with this application. A login that cannot be saved then also ends that user's other sessions. A logout with its default options does the same.
  - The end of a node loses the tokens it holds, and nobody revokes them.
  - A caller that ends after it has the session, and before the browser has the application's cookie, leaves a session that nobody uses until it expires.
  - Tokens whose identity was refused are not revoked, as before. At the providers named above, a failed `max_age` check would otherwise end the session that the user already has.
- **Rejected alternatives:**
  - Repeat the save in the process of the caller: a cancelled request then loses the tokens and nobody revokes them.
  - Repeat the save and never revoke: a valid refresh token that nobody holds stays at the provider until it expires.
  - Keep `recover_custody`: each application must remember a step that Hellhound can do itself.
- **Provenance:** `test/hellhound_login_save_test.gleam`, and `test/hellhound_crash_test.gleam` for secrets in crash reports.
