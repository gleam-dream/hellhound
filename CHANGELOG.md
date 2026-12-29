# Changelog

Notable changes to Hellhound. Versions follow semantic versioning; before 1.0 a
minor version may break compatibility.

## Unreleased

### Breaking

- **Hellhound saves the tokens of a refresh itself.** `RefreshUnconfirmed`,
  `RefreshRecovery`, `recover_refresh`, `RefreshRecoveryForeign` and
  `RefreshWaitTimedOut` are removed, and `RefreshInProgress` (`RetryLater`) is
  added. Delete the code that keeps and repeats a recovery. See the
  [migration guide](docs/MIGRATION.md#hellhound-saves-the-tokens-of-a-refresh).
- **Hellhound saves the tokens of a login itself.** `complete_login` repeats a
  save that the store did not confirm until the login timeout is over. Then it
  returns the new error `LoginNotSaved` (`Reauthenticate`) and asks the provider
  to revoke the refresh token. `CustodyUnconfirmed`, `CustodyRecovery`,
  `recover_custody`, `RecoveryForeign`, `RecoveryEnded`, `RecoveryExpired` and
  the action `Recover` are removed. Delete the code that calls `recover_custody`.
  See the [migration guide](docs/MIGRATION.md#hellhound-saves-the-tokens-of-a-login).
- The telemetry outcome `custody_unconfirmed` (`LoginCustodyUnconfirmed`) of a
  login is now `not_saved` (`LoginNotSaved`).
- After a crash during a refresh, the session answers `RefreshInProgress`, or an
  access token that is still valid, for about two minutes. Then the user signs
  in again. Before, this happened after about 26 seconds, also when the refresh
  was only slow.
- `config.with_request_timeout` accepts at most 30 seconds (before: 5 minutes),
  and `config.with_store_timeout` at most 5 seconds (before: 10 minutes).
  `hellhound.new` answers `InvalidLimit` for more. A refresh holds its session
  for these times, and `stop` waits for them. With a provider that needs longer
  for a token request, a refresh makes the user sign in again, and a login fails.
- `stop` waits for a refresh or a login under way: up to 56 seconds with the default
  timeouts, and at most 76. Before, it waited at most 5 seconds.
- Requires `gleam_otp` 1.2.0 or later.
- Requires `http_gun >= 0.6.0 and < 0.7.0` (was `>= 0.4.0 and < 0.6.0`).
  Hellhound's own functions and limits are the same. An application that uses
  HTTP Gun itself moves to 0.6 with it. See the
  [migration guide](docs/MIGRATION.md#hellhound-needs-http-gun-06).

### Added

- The telemetry event `[hellhound, unsaved_tokens]` reports what became of new
  tokens that could not be saved.

### Fixed

- **New tokens of a refresh are no longer left at the provider.** When the
  store does not have them, because it was silent, the session had ended, or
  the answer was refused, Hellhound asks the provider to revoke the new refresh
  token. `unsaved_tokens` reports whether that worked. An access token that came
  alone expires by itself. When a save may have worked, and the store then stays
  silent, the refresh token is left, because the session may be using it.
- A request that is killed during a refresh no longer loses the new tokens.
- A short outage of the store no longer fails a login. When a login is not saved,
  or its web request was killed, Hellhound asks the provider to revoke the new
  refresh token. `unsaved_tokens` reports whether that worked.
- `logout` with `SkipRevocation` also covers a refresh that is under way: its new
  refresh token is not revoked.
- PostgreSQL adapter: a write that PostgreSQL rolled back, for example after a
  lock timeout, returns `StoreUnavailable`, because nothing was written. It
  returned `StoreOutcomeUnknown`. `initialize` answers `DatabaseUnavailable` for
  the same reason. A commit that was not confirmed is still unknown.

## 0.6.0

### Breaking

- `config.with_sealing_keys(current:, previous:)` replaces
  `config.with_previous_sealing_keys`, so previous keys cannot be given without
  the key that seals new values. `config.with_sealing_key` now also clears any
  previous keys. The documentation gives the order for rotating a key while
  nodes restart one at a time. See the
  [migration guide](docs/MIGRATION.md#one-setting-for-the-sealing-keys).
- `store.AtVersionBefore` and `store.DeadlineElapsed` are removed, because
  Hellhound no longer writes with a deadline. Every custom store that names them
  must delete that code. See the
  [migration guide](docs/MIGRATION.md#stores-have-two-write-conditions).
- `hellhound.SubjectMismatch` and `hellhound.EncryptedUnsignedIdToken` are
  removed. No login could answer them. See the
  [migration guide](docs/MIGRATION.md#two-login-errors-that-never-occurred).

### Fixed

- `access_token` no longer returns the old token when a logout ends the session
  while the provider is refusing its refresh. It answers `SessionNotFound`, and
  so do `refresh`, `current_identity` and `userinfo`, which answered
  `SessionStoreUnavailable`.
- `new` names an entry of `config.with_allowed_hosts` that is no host, such as
  `idp.example?b`, as `InvalidAllowedHost`. Before, `start` failed with
  `ProcessStartFailed`, which did not say why.
- `config.with_allowed_hosts` and `exchange.Options.allowed_hosts` accept
  `host:port`, for one port, and IPv6 addresses, as HTTP Gun does.
- `testing.with_trust_anchor`: several starts that share a directory on a busy
  machine no longer fail with `AnchorLocked` because another start is still
  creating or checking its keys. The lock now covers only the file reads and
  writes.
- A token response without an access token, or with an empty one, is reported like
  any other unusable response: `ExchangeOutcomeUnknown` for a login, and
  `RefreshQuarantined` for a refresh. A login without one was reported as
  `IdentityRejected(MalformedIdToken)`, although the ID token was fine, and an
  empty one was stored. `[hellhound, login]` telemetry reports these logins as
  `exchange_failed` instead of `identity_rejected`, so **an alert on either count
  will move**.
- **A store outage during a refresh no longer loses the sign-in.** When the
  custody store failed after the provider had returned new tokens, Hellhound
  answered `SessionStoreUnavailable` and dropped them, and the user had to sign
  in again. It now answers `RefreshUnconfirmed`, and `recover_refresh` saves the
  tokens once the store answers. No type or function changed, but **applications
  must handle `RefreshUnconfirmed` during a store outage**: `access_token` and
  `userinfo` can return it where they used the old, still valid access token
  before. `[hellhound, refresh]` telemetry reports these refreshes as
  `unconfirmed` instead of `unavailable`.
- An empty `refresh_token` in a token response counts as absent. Before, it
  replaced the stored refresh token, and the next refresh signed the user out.
- Token times with a fraction, which RFC 7519 allows, are accepted and count as
  their whole second. A fractional `iat` failed every login and access-token
  check with `MissingClaim("iat")`, a fractional `auth_time` failed a login with
  `max_age`, and a fractional `exp`, `iat` or `nbf` failed an introspection.
- `recover_refresh` no longer returns tokens for a session past its absolute or
  idle lifetime, and no longer revives an idle one. It answers
  `SessionNotFound`, as every other use of the session does.
- `recover_refresh` with an old recovery returns the session's current tokens
  however many refreshes followed. After eight, it answered
  `RefreshQuarantined` for a session that still worked.

## 0.5.2

### Changed

- Depends on `http_gun >= 0.4.0 and < 0.6.0`, admitting HTTP Gun 0.5. HTTP
  Gun 0.5 breaks only `http_gun/testing`, which Hellhound does not use; the
  public API is unchanged. The lock moves to HTTP Gun 0.5.0 and Sinal 0.3.1.

## 0.5.1

### Fixed

- Hellhound no longer calls `string.byte_size`, which `gleam_stdlib` deprecates.
  No behavior changes.

## 0.5.0

Access tokens are checked under a named profile instead of an optional type
check. This release breaks the `hellhound/resource` API; the
[migration guide](docs/MIGRATION.md) has before and after code for each change.
Applications that do not validate access tokens change only the dependency.

### Changed

- **Access tokens are checked under a profile.** `resource.with_profile`
  chooses one of `rfc9068()` (the default), `auth0()`, `okta()`,
  `entra_id_v1()`, `entra_id_v2()` or a `custom` profile, each with its
  accepted `typ` values and its client and token-id claims. Under RFC 9068,
  `client_id` and `jti` are required and `azp` no longer stands in for
  `client_id`.
- **`Validator` and `AccessClaims` take a type parameter**, the type of the
  token id the profile promises: `Validator(String)` and
  `AccessClaims(String)` under `rfc9068()` and `okta()`,
  `Validator(Option(String))` under `auth0()`, `entra_id_v1()` and
  `entra_id_v2()`. `resource.new` returns `Validator(String)`.
- `resource.client_id` returns a `String`, not an `Option(String)`: every
  profile requires its client claim.
- `TokenTypeInvalid` means the `typ` is not one the profile accepts, and
  `MissingClaim` also names a missing client or token-id claim.
- Depends on `sinal >= 0.2.0 and < 0.4.0`. Sinal 0.3 breaks only native
  Erlang `:telemetry` callers; Hellhound's telemetry API is unchanged.

### Added

- `hellhound/resource`: `Profile`, `with_profile` and the profiles above;
  `TokenType` (`Typed`, `Untyped`) for the `typ` values a `custom` profile
  accepts; `TokenId` with `required_token_id` and `optional_token_id`; and
  `token_id`, which returns the token id as the profile types it.
- `hellhound/testing`: `with_client_claim`, `with_token_id_claim`,
  `with_scope_claim` and `issue_id_token`, to mint each provider's token shape
  and an ID token.
- `hellhound/testing`: access tokens carry scripted claims.
  `access_claim(name, value)` builds an `AccessClaim`, refusing `client_id`,
  `scope` and the other claims the provider computes with `ReservedClaim`.
  `with_access_token_claims` and `set_access_token_claims` add them to one
  subject's access tokens at the token endpoint, from `issue_access_token`
  and in introspection; ID tokens and userinfo are unchanged. On a
  `TokenSpec`, `with_claims` adds claims to one minted token and
  `with_client_id` names the client it is issued to, for a resource server
  that serves several OAuth clients.

### Removed

- `resource.allow_any_token_type`: name the issuer's profile with
  `with_profile` instead.
- `resource.jwt_id`: read `resource.token_id`.

### Fixed

- **Entra ID scopes are read.** A space-separated `scp` claim, as Entra ID
  issues it, now yields its scopes; only a `scp` list was read before.

## 0.4.0

Pending logins move from a server-side store into sealed per-login browser
cookies. This release breaks the login API; the
[migration guide](docs/MIGRATION.md) has before and after code for each change.
Custody records keep their format, so installed sessions survive the upgrade;
logins in flight during it must start again.

### Changed

- **`begin_login(client, options)` stores nothing on the server.** It seals
  the pending login with the client's sealing key into a
  `__Host-hellhound_login_<digest>` cookie that `login_response` sets. The
  request argument is removed. A flood of login starts holds no server capacity.
- **`config.with_sealing_key` seals login cookies too.** Give every node that
  serves callbacks the same key. Without one, a callback must reach the node
  that started the login, before a restart.
- `SealingKeyRequired` is raised only for a custody store without a sealing
  key.
- `hellhound/testing.browser_request(redirect)` carries that login's cookie.
- Depends on `sinal >= 0.2.0 and < 0.3.0` and `http_gun >= 0.4.0 and < 0.5.0`.
  Telemetry handlers now belong to the process that attaches them (Sinal 0.2).

### Added

- `hellhound.callback_response(response, client, request)` expires the login
  cookie on the callback response.
- `BindingProblem` variants `LoginCookieMissing`, `LoginCookieInvalid` and
  `ForeignLogin`, all mapped to `RejectRequest`.
- `ConfigError.LoginCookieTooLarge`: the issuer, client id, longest
  redirect URI and configured scopes must fit in 2 KiB together.
- `LoginOptionProblem.LoginCookieTooLarge`: `begin_login` refuses a login
  whose sealed cookie, with its per-login scopes, would exceed 4 KiB.

### Removed

- `config.with_transaction_store`, `config.with_max_pending_logins` and the
  `config.MaxPendingLogins` limit.
- `LoginError` variants `LoginStoreUnavailable`, `TooManyPendingLogins`,
  `LoginReplayed`, `LoginChanged`, `TransactionStoreUnavailable` and
  `LoginRecordUnreadable`; `BindingProblem` variants `UnknownState`,
  `BrowserBindingMissing` and `BrowserBindingMismatch`.
- The `__Host-hellhound_binding` cookie.

### Fixed

- `hellhound.stop` stops a client started by another process. It used to wait
  five seconds and leave the client running.
- A code-exchange response without `scope` records the requested scopes, so
  the first refresh that states the scope is no longer refused as a scope
  change.
- JWT validation and metadata reads take the provider snapshot without a
  message to the cache process, so a busy cache no longer delays them. A
  restarted cache answers `ProviderNotReady` until its own discovery is
  accepted.

- The renewal circuit takes a probe as lost only after the renewal can no
  longer be running. Its lease left out the store calls, including a
  reservation's retries after conflicts, so a slow store let a second probe
  start beside the first.
- A renewal report applies only to the provider-cache incarnation that
  admitted it. A report sent across a cache restart could open the new
  circuit, or close it while its probe was in flight.

## 0.3.0

Sessions now read the claims of the latest verified ID token, and one new call
bounds how old the claims of a permission check may be. The stored record
format is unchanged: 0.2.x and 0.3.0 read the same records, in both directions.

### Changed

- **`session_identity` returns the current claims.** After a refresh that
  returned an ID token, a session read (`restore_session`, and the session in
  the `Access` that `access_token`, `refresh` and `recover_refresh` return)
  shows that token's claims. In 0.2.x it always showed the login's claims.
  Replacement is whole: a claim missing from the refreshed token is gone, so a
  missing roles claim means no roles, and profile claims can be thinner after a
  refresh. A refresh that returns no ID token leaves the claims as they were.
- **`authentication_time`, `acr` and `amr` read the login claims.** They keep
  the values of the login whatever a refreshed ID token says. `decode_claims`
  reads the current claims, including raw `acr`, `amr` and `auth_time` members.
- A `Session` value is a view of custody when it was read. Read the session
  again to see claims a later refresh replaced.

### Added

- `hellhound.current_identity(client, session, claims_age)`, the authorization
  read. It returns an opaque `Current` only when the session's current claims
  were issued within the bound, with no provider call when they already were,
  and renews them with one refresh shared by concurrent callers when they were
  not. Accessors: `current_claims`, `current_session`, `current_issued_at`.
- `hellhound.claims_age(client, duration) -> Result(ClaimsAge, Nil)`, the
  checked bound, built from the client it is used with. It refuses less than
  60 s, and a bound not greater than that client's clock tolerance. There is no
  default and no configuration key.
- A renewal circuit. That node starts no renewal from `current_identity` for
  60 s, and returns `RefreshNotSent(RenewalPaused)`, after a renewal started by
  `current_identity` ends with the provider's outcome unknown (a 5xx, or a
  timeout after the request was sent), with a 429, or with `ClaimsNotRenewed`.
  After the window one renewal is sent as a probe and the others stay paused
  until it reports. A response rejected for one session does not open the
  circuit. `access_token` and `refresh` do not consult it.
- `telemetry.current_identity()`, the event `[hellhound, current_identity]`.
  It is emitted once for every bounded read, including the reads that send
  nothing, with `outcome`: `within_bound`, `renewed`, `paused`, `not_returned`,
  `issued_too_long_ago` or `failed`. Alert on `not_returned` and
  `issued_too_long_ago`; count `paused` to see the circuit.
- `hellhound/testing`: `RefreshAnswer`, `with_refresh_answer` and
  `set_refresh_answer` script the refresh grant: with or without an ID token,
  or a 503 or 429 that leaves the grant untouched. The default is unchanged
  (no ID token on refresh).

### Breaking

- `SessionError` gains `ClaimsNotRenewed(NotRenewedReason)`, with
  `NotReturned` and `IssuedTooLongAgo`, both FixConfiguration: a new login
  would end the same way, so the session is kept. Only `current_identity`
  returns it.
- **A 429 from the token endpoint no longer quarantines the session.** A rate
  limiter refuses the request before the grant is processed, so the refresh
  token is kept and may be sent again. `SessionError` gains
  `RefreshRateLimited` (RetryLater), returned by `access_token`, `refresh` and
  `current_identity`; in 0.2.x the same answer was
  `RefreshQuarantined(ProviderOutcomeUnknown)` (Reauthenticate). A 5xx and a
  timeout after the request was sent still quarantine.
- `session_error_action(SessionRecordUnreadable)` is `FixConfiguration`; it
  was `Reauthenticate`. A stored session that does not open is most often an
  unknown sealing key, which affects every session at once, and `logout` on
  `Reauthenticate` would delete records that the right key still opens. Deny
  the request, keep the session and alert an operator.
- `ProviderFailure` gains `RenewalPaused` (RetryLater). Only `current_identity`
  returns it, inside `RefreshNotSent`.
- `telemetry.Refresh` gains the field `claims: RefreshClaims`, `Replaced` or
  `NotReturned`, and the `[hellhound, refresh]` metadata gains `claims`
  (`<<"replaced">>` or `<<"not_returned">>`).
- `telemetry.Refresh` gains the field `quarantine: RefreshQuarantine`, and the
  metadata gains `quarantine`: `<<"none">>`, `<<"outcome_unknown">>`,
  `<<"response_rejected">>` or `<<"refresher_lost">>`. It tells one session's
  rejected response from a provider that stopped answering.
- `telemetry.RefreshOutcome` gains `RefreshRateLimited` (`<<"rate_limited">>`).
- The behaviour changes under "Changed" above.

### Migrating from 0.2.x

1. **Exhaustive matches.** Add the new variants where you match every
   `SessionError` or `ProviderFailure`, or branch on `session_error_action`,
   which already covers them. Code that constructs `telemetry.Refresh` adds
   `claims:`; handlers that only read fields need no change.
2. **Reads of claims.** Nothing to change for display. If you relied on
   `session_identity` returning the login's claims for the whole session, note
   that it now follows refreshes; the login's `authentication_time`, `acr` and
   `amr` are still available through their accessors.
3. **Permission checks.** Move every decision drawn from claims (roles, groups,
   tenant) from `session_identity` to `current_identity`, with a bound you
   choose, and make your authorization helpers take `Current`. Then:
   - on `Reauthenticate`, call `logout` before redirecting to sign-in. Do not
     treat `FixConfiguration` the same way: it keeps the session;
   - on `RetryLater`, deny the request and keep the session;
   - on `Recover`, call `recover_refresh`, then `current_identity` again;
   - on `FixConfiguration`, deny the request, keep the session and alert an
     operator.
4. **Provider and deployment.** The bound limits the age of the last ID token.
   A removed role is denied within it only if your provider evaluates claims
   again on refresh and returns an ID token, so verify both. A provider that
   returns no ID token on refresh denies every permission check once the
   claims pass the bound (`ClaimsNotRenewed(NotReturned)`), until an operator
   fixes it. Your application may match that one error and send the person to
   sign in instead; the `authorization` usage example marks where. To catch it
   before anyone is denied, alert when `[hellhound, refresh]` reports
   `outcome` `refreshed` with `claims` `not_returned`: every refresh carries
   it, including the ones `access_token` makes, so it fires on the first
   refresh after a provider change. Request a refresh
   token, and keep node clocks within the clock tolerance
   (`config.with_clock_tolerance`, default 5 s). Past the bound each permission
   check costs one refresh per session, so size that load against your
   provider's limits. A long-lived connection calls `current_identity` on each
   incoming message and closes on a timer when the claims pass the bound; it
   does not poll while idle.
5. **Claims that restrict.** Replacement is whole, so it fails closed for a
   claim that grants (a removed role is gone) and open for a claim that
   restricts. A claim such as `restricted` or `mfa_required` that your provider
   adds only at interactive login is absent from the first refreshed ID token,
   and the restriction disappears with it. Make the provider emit such a claim
   on refresh as well, or read it from the login's values and not from the
   current claims.
6. **Rolling back.** Pinning 0.2.x again is safe for stored records. Do it only
   before you rely on claim replacement to remove permissions, because 0.2.x
   reads the login's claims and would give removed roles back.

The reasons, and the alternatives that were rejected, are in
[ADR 0025](docs/adr/0025-current-claims-and-a-bounded-claims-read.md).
