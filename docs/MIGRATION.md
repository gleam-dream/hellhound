# Migrating from Hellhound 0.6 to 0.7

Hellhound 0.7 is not released yet. This section describes what `main` changes.

| Change                                                                              | Who must act                                                                                               |
| ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| [Hellhound saves the tokens of a refresh](#hellhound-saves-the-tokens-of-a-refresh) | Applications that match on `SessionError` or call `recover_refresh`, and everyone who sets a shutdown time |
| [Hellhound saves the tokens of a login](#hellhound-saves-the-tokens-of-a-login)     | Applications that match on `LoginError` or `Action`, or call `recover_custody`                             |
| [Hellhound needs HTTP Gun 0.6](#hellhound-needs-http-gun-06)                        | Applications that use HTTP Gun themselves                                                                  |

## Hellhound saves the tokens of a refresh

**What changed.** When the store does not confirm the new tokens of a refresh, Hellhound keeps them, tries again, and gives them up when its time is over. The application no longer receives them.

| 0.6                                                            | 0.7                                                                                |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `RefreshUnconfirmed(recovery)` (`Recover`)                     | `RefreshInProgress` (`RetryLater`)                                                 |
| `RefreshWaitTimedOut` (`RetryLater`)                           | `RefreshInProgress` (`RetryLater`)                                                 |
| `RefreshRecovery`, `recover_refresh`, `RefreshRecoveryForeign` | removed                                                                            |
| the telemetry outcome `unconfirmed`: a recovery was returned   | the same outcome; `[hellhound, unsaved_tokens]` follows if the tokens are given up |

**Why.** The error value held the only copy of the tokens. A request that was killed, or an application that dropped the value, signed the user out and left valid tokens at the provider.

**What to do.** Delete the recovery of a refresh, and any place that keeps a recovery value:

```gleam
// 0.6
case hellhound.access_token(client, session) {
  Ok(access) -> use_token(access)
  Error(hellhound.RefreshUnconfirmed(recovery)) -> keep_and_retry(recovery)
  Error(error) -> handle(hellhound.session_error_action(error))
}
// 0.7
case hellhound.access_token(client, session) {
  Ok(access) -> use_token(access)
  Error(error) -> handle(hellhound.session_error_action(error))
}
```

The action `Recover` no longer exists, because a login [saves its own tokens](#hellhound-saves-the-tokens-of-a-login) too.

**What users can notice**

- **After a crash during a refresh**, the session answers `RefreshInProgress`, or an access token that is still valid, for about two minutes: 97 s with the default timeouts, at most 117 s, if the clocks of your nodes agree. Then the user signs in again. The same happens after an exception in the refresh once the provider has answered. In 0.6 that came after about 26 s, also when the refresh was only slow.
- **When the store is silent for about a minute after the provider answered**, Hellhound asks the provider to revoke the new refresh token, and the user signs in again. At some providers a revocation also signs the user out on other devices. If one of the saves may have worked, the token is left instead, because the session may be using it. `[hellhound, unsaved_tokens]` reports this as `refresh_token_left_perhaps_in_use`. If no save had worked, the user signs in again, and the token stays valid at the provider until it expires.
- **With a provider that needs more than 30 s** for a token request, every refresh makes the user sign in again.

**Lower long timeouts.** `config.with_request_timeout` accepts at most 30 s, and `config.with_store_timeout` at most 5 s. `hellhound.new` answers `InvalidLimit(RequestTimeout)` or `InvalidLimit(StoreTimeout)` for more, so a longer value stops your application at its start. The limits hold for every request and store call of the client, not only for a refresh or a login. If your application reads these timeouts from its environment, give its own check the same limits.

**Give a shutdown enough time.** `stop` now lets a refresh under way finish. That takes up to 56 s with the default timeouts, and at most 76 s; without a refresh it ends as before. Many platforms kill a program 30 s after they ask it to stop. Then the new tokens of a refresh can still be lost, and that user signs in again after the two minutes. To avoid it, allow 60 s with the default timeouts, or 80 s with any others.

**If you turned revocation off** with `SkipRevocation` at logout, that now also covers a refresh under way. Its new refresh token is then neither saved nor revoked, and stays valid at the provider until it expires. One exception: when the store is silent until the refresh gives up, Hellhound cannot read of the logout and can ask the provider to revoke the token. The application does not receive it. `[hellhound, unsaved_tokens]` reports this as `refresh_token_left_at_logout`, and a revoked token as `revoked`.

**Upgrade.** Nodes on 0.5, 0.6 and 0.7 can share a store. While nodes on 0.6 or older still run, they report a refresh of a 0.7 node as lost only after its longer time. A logout on a 0.6 node does not record `SkipRevocation`, so a refresh under way on a 0.7 node revokes.

## Hellhound saves the tokens of a login

**What changed.** When the store does not confirm the session of a new login, `complete_login` repeats the save until the login timeout is over. The application no longer receives a value to submit again.

| 0.6                                                   | 0.7                                                         |
| ----------------------------------------------------- | ----------------------------------------------------------- |
| `CustodyUnconfirmed(recovery)` (`Recover`)            | `LoginNotSaved` (`Reauthenticate`), after the login timeout |
| `CustodyRecovery`, `recover_custody`                  | removed                                                     |
| `RecoveryForeign`, `RecoveryEnded`, `RecoveryExpired` | removed                                                     |
| `Recover`                                             | removed                                                     |
| the telemetry outcome `custody_unconfirmed`           | `not_saved`; `[hellhound, unsaved_tokens]` follows          |

**Why.** Every application had to know about the second step. One that treated the error like any other failed the login and left a valid refresh token at the provider. So did a web request that was cancelled between the code exchange and the save.

**What to do.** Delete the call to `recover_custody`, and the branch for `Recover` in each `case` on an `Action`:

```gleam
// 0.6
let completed = case hellhound.complete_login(client, request) {
  Error(hellhound.CustodyUnconfirmed(recovery)) ->
    hellhound.recover_custody(client, recovery)
  other -> other
}
// 0.7
let completed = hellhound.complete_login(client, request)
```

If you handle `LoginError` through `login_error_action`, you need no new branch. The user signs in again.

**What users can notice**

- **When the store is down**, a login waits until it answers, for about the login timeout (`config.with_login_timeout`, 30 s by default). A save that has started may end after it, and your telemetry handlers run before the login returns, so do not use this timeout as an exact deadline of the request. Before, it failed after the store timeout (5 s by default), unless the application called `recover_custody`. Set a shorter login timeout if your users should hear sooner.
- **When the store stays down**, Hellhound asks the provider to revoke the refresh token of that login. At some providers a revocation also signs the user out on other devices. `[hellhound, unsaved_tokens]` reports what became of the token.
- **With a provider that needs more than 30 s** for a token request, a login fails, also if `config.with_login_timeout` allows more.

**Upgrade.** Stored sessions are unchanged, and nodes on 0.6 and 0.7 can share a store. `stop` waits for a login under way within the time given above for a refresh.

## Hellhound needs HTTP Gun 0.6

**What changed.** Hellhound needs `http_gun >= 0.6.0 and < 0.7.0`. No Hellhound function exposes an HTTP Gun type, and the limits on provider replies are the same.

**What to do.** If your application uses HTTP Gun itself, move your own requirement to the same range. In HTTP Gun 0.6, `http_gun.with_body_limit` takes no overflow argument and bounds every response, also a streamed one. The [HTTP Gun changelog](https://github.com/gleam-dream/http_gun/blob/main/CHANGELOG.md) shows what to change.

# Migrating from Hellhound 0.5 to 0.6

| Change                                                                        | Who must act                                               |
| ----------------------------------------------------------------------------- | ---------------------------------------------------------- |
| [One setting for the sealing keys](#one-setting-for-the-sealing-keys)         | Applications that call `config.with_previous_sealing_keys` |
| [Stores have two write conditions](#stores-have-two-write-conditions)         | Applications with their own store adapter                  |
| [Two login errors that never occurred](#two-login-errors-that-never-occurred) | Applications that match on every `IdentityProblem`         |
| [PostgreSQL adapter 0.3.0](#postgresql-adapter-030)                           | Applications that use `hellhound_postgres`                 |

## One setting for the sealing keys

**What changed.** `config.with_sealing_keys(current:, previous:)` replaces `config.with_previous_sealing_keys`. `config.with_sealing_key` still sets one key, and now also clears any previous keys, so do not call it after `with_sealing_keys`.

**Why.** Without a custody store, a configuration with previous keys and no current key was accepted and its keys were ignored. The client then sealed login cookies with a random key in memory, so a callback that reached another node, or came after a restart, failed.

**What to do.** Give both kinds of key in one call:

```gleam
// 0.5
config
|> config.with_sealing_key(new_key)
|> config.with_previous_sealing_keys([old_key])
// 0.6
config
|> config.with_sealing_keys(current: new_key, previous: [old_key])
```

If your configuration called `with_previous_sealing_keys` alone, those keys had no effect. Choose the current key and pass it as `current`.

Stored sessions and login cookies keep their format, so nodes on 0.5 and 0.6 that hold the same keys can run together. Upgrade first and rotate a key in a later deployment.

### Rotate a key across several nodes

A node refuses every session and login sealed with a key it does not have. When nodes restart one at a time, rotate in three deployments, and finish each on every node before you start the next:

| Step | Keys on every node                                         | Effect                            |
| ---- | ---------------------------------------------------------- | --------------------------------- |
| 1    | `with_sealing_keys(current: old_key, previous: [new_key])` | Every node can read the new key   |
| 2    | `with_sealing_keys(current: new_key, previous: [old_key])` | Every node seals with the new key |
| 3    | `with_sealing_key(new_key)`                                | The old key is gone               |

**Before step 3**, wait after the last node has finished step 2 for the longer of the idle period (`with_session_lifetime`, 1 hour by default) and the login lifetime (`with_login_lifetime`, 10 minutes by default). By then every session still in use has been sealed again with the new key, and every login cookie sealed with the old one has expired.

**If sessions answer `SessionRecordUnreadable`, or logins `LoginCookieInvalid`, after a deployment**, a node lacks a key. Give every node the missing key again at once, as a `previous` key. An unreadable session stays in the store but its use cannot be recorded, so it passes its idle limit, within the hour by default. After that its user must sign in again.

**To roll back**, go back one step at a time, on every node. Do not go from step 2 straight to the old key alone: sessions and logins already sealed with the new key become unreadable. From step 1, return to the old key alone at any time if no node ever reached step 2. If one did, first wait as before step 3, counted from the last node's return to step 1.

## Stores have two write conditions

**What changed.** `store.AtVersionBefore(version, deadline)` and the outcome `store.DeadlineElapsed` are removed. A store receives `Absent` or `AtVersion(version)`, and answers `Written` or `VersionConflict`.

**Why.** Only pending logins used the write with a deadline, and they have lived in browser cookies since 0.4. Each adapter still had to lock, read a clock and test lock waits for a write that Hellhound never sent (ADR 0034).

**What to do.** Delete the branch from your adapter's `put`, with the clock query and the tests that serve only it:

```gleam
// 0.5
case condition {
  store.Absent -> insert(db, record)
  store.AtVersion(version) -> replace(db, record, version)
  store.AtVersionBefore(version, deadline) ->
    replace_before(db, record, version, deadline)
}
// 0.6
case condition {
  store.Absent -> insert(db, record)
  store.AtVersion(version) -> replace(db, record, version)
}
```

If a wrapper around another store, or a fake store in a test, returns `DeadlineElapsed`, delete that too. The compiler finds every place. Then run `testing.check_store` again.

Before you delete a test of the timed write, check what else it proves. **Move a test that loses the connection during the commit to `AtVersion`**; it still matters. An adapter answers `StoreOutcomeUnknown` for any failure after the write may have reached the database, including a lost commit reply, and `StoreUnavailable` only when it knows that nothing was written. If only the timed write ran in an explicit transaction, the ordinary write has its own error handling, so check that one too.

Stored records keep their format, so there is no data to migrate, and nodes on 0.5 and 0.6 can share a store.

If your own code used the timed write for records of its own, keep that query in your application. The store port is for Hellhound's records only.

## Two login errors that never occurred

**What changed.** `SubjectMismatch` and `EncryptedUnsignedIdToken` are removed from `hellhound.IdentityProblem`.

**Why.** Nothing produced them. A login has no earlier subject to compare with, and every encrypted ID token is refused as `EncryptedIdTokenUnsupported`.

**What to do.** Delete their branches. `RefreshedSubjectMismatch` and `UserinfoSubjectMismatch`, which do occur, are unchanged.

## PostgreSQL adapter 0.3.0

`hellhound_postgres` 0.2.3 requires Hellhound below 0.6.0, so it cannot be resolved with Hellhound 0.6. Release 0.3.0 is the first that accepts it, and it accepts nothing older. Move to both together. The adapter's API, schema and record format are unchanged.

# Migrating from Hellhound 0.4 to 0.5

Hellhound 0.5.0 breaks the resource-server API. Change the dependency to `hellhound >= 0.5.0 and < 0.6.0` in `gleam.toml`. Applications that do not use `hellhound/resource` change nothing else.

| Change                                                                                  | Who must act                                                              |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| [Access tokens are checked under a profile](#access-tokens-are-checked-under-a-profile) | Every resource server that calls `resource.verify` or `resource.verifier` |
| [Sinal 0.3 is accepted](#sinal-03-is-accepted)                                          | Applications that state their own Sinal requirement                       |
| [PostgreSQL adapter 0.2.3](#postgresql-adapter-023)                                     | Applications that use `hellhound_postgres`                                |

## Access tokens are checked under a profile

**What changed.** A `Validator` checks every token under one access-token profile: the `typ` values it accepts, the claim that names the client, and the claim that holds the token id. The default, `resource.rfc9068()`, follows RFC 9068 exactly. `allow_any_token_type` is removed.

- An RFC 9068 token must carry `client_id` and `jti`. A token without them, or with `azp` in place of `client_id`, is refused as `MissingClaim`.
- `resource.client_id` returns a `String`, not an `Option(String)`.
- `resource.jwt_id` is renamed `resource.token_id`. It returns what the profile promises: a `String` under `rfc9068()` and `okta()`, an `Option(String)` under `auth0()`, `entra_id_v1()` and `entra_id_v2()`.
- `Validator` and `AccessClaims` take that token-id type as a parameter: `Validator(String)` for the default.
- `TokenTypeInvalid` now means the `typ` is not one the profile accepts.

**Why.** `allow_any_token_type` switched the type check off, so an ID token from the same issuer passed wherever its claims fit, and the default path accepted tokens RFC 9068 refuses (ADR 0027).

**What to do.**

1. Replace `allow_any_token_type` with your issuer's profile:

   ```gleam
   // 0.4
   resource.new(client, audience:) |> resource.allow_any_token_type
   // 0.5
   resource.new(client, audience:) |> resource.with_profile(resource.entra_id_v2())
   ```

   The profiles are `auth0()` (Auth0's default token profile; an API set to the RFC 9068 profile uses the default), `okta()` (custom authorization servers), `entra_id_v1()` and `entra_id_v2()`. For another issuer, build one from its token documentation with `resource.custom(accept:, or:, client_id:, token_id:)`; it accepts at least one `typ`.

2. Add the type parameter to annotations. It is the type `token_id` returns under the validator's profile:

   ```gleam
   // 0.4
   fn authorize(validator: resource.Validator, bearer: String) -> Result(resource.AccessClaims, resource.TokenError) {
     resource.verify(validator, bearer)
   }
   // 0.5, under rfc9068() or okta()
   fn authorize(validator: resource.Validator(String), bearer: String) -> Result(resource.AccessClaims(String), resource.TokenError) {
     resource.verify(validator, bearer)
   }
   // 0.5, under auth0(), entra_id_v1() or entra_id_v2()
   fn authorize(validator: resource.Validator(Option(String)), bearer: String) -> Result(resource.AccessClaims(Option(String)), resource.TokenError) {
     resource.verify(validator, bearer)
   }
   ```

   A function that works under any profile takes `Validator(id)` and returns `AccessClaims(id)`.

3. Read `client_id` as a `String`. Every profile requires its client claim, so the `None` branch is gone:

   ```gleam
   // 0.4
   case resource.client_id(claims) {
     Some(client) -> allowed(client)
     None -> False
   }
   // 0.5
   allowed(resource.client_id(claims))
   ```

   A `Principal` that keeps an optional client id for introspection wraps it: `Some(resource.client_id(claims))`.

4. Replace `jwt_id` with `token_id`. Its type follows the profile:

   ```gleam
   // 0.4: always an Option
   let id: Option(String) = resource.jwt_id(claims)
   // 0.5, under rfc9068() or okta(): the token id is required
   let id: String = resource.token_id(claims)
   // 0.5, under auth0(), entra_id_v1() or entra_id_v2(): the issuer does not promise one
   let id: Option(String) = resource.token_id(claims)
   ```

   The id is read from `jti` under `rfc9068()`, `okta()` and `auth0()`, and from `uti` under the Entra ID profiles.

5. If your issuer's RFC 9068 tokens lack `client_id` or `jti`, they are not RFC 9068 tokens: choose or build the profile they follow.

**Also visible.** A space-separated `scp` claim, as Entra ID issues it, now yields its scopes. In 0.4 only a `scp` list was read, so such a token had no scopes and failed `with_required_scopes` as `InsufficientScope`.

The testing provider can mint each shape: `testing.with_client_claim`, `testing.with_token_id_claim` and `testing.with_token_type` on an access-token spec, and `testing.issue_id_token` for the refusal of an ID token.

## Sinal 0.3 is accepted

Hellhound 0.5 depends on `sinal >= 0.2.0 and < 0.4.0`; 0.4 required `sinal` below 0.3.0. An application that states its own Sinal requirement may keep 0.2 or move to 0.3. Sinal 0.3 breaks only native Erlang `:telemetry` callers; Hellhound's telemetry API is unchanged.

## PostgreSQL adapter 0.2.3

`hellhound_postgres` 0.2.3 (Git tag `hellhound_postgres-v0.2.3`) accepts `hellhound >= 0.4.0 and < 0.6.0`, `sinal >= 0.2.0 and < 0.4.0` and `http_gun >= 0.4.0 and < 0.6.0`. Release 0.2.1 requires Hellhound below 0.5.0 and Sinal below 0.3.0, so it cannot be resolved with Hellhound 0.5. Release 0.2.2 requires HTTP Gun below 0.5.0, so it cannot be resolved with HTTP Gun 0.5.

- Move to `ref = "hellhound_postgres-v0.2.3"` before or together with `hellhound >= 0.5.0 and < 0.6.0`. The adapter's API, schema and record format are unchanged.

# Migrating from Hellhound 0.3 to 0.4

Hellhound 0.4.0 is a breaking release. Change the dependency to `hellhound >= 0.4.0 and < 0.5.0` in `gleam.toml`, then work through the sections below in order. The first ones affect every application that signs users in.

| Change                                                                                          | Who must act                                                                 |
| ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| [Pending logins live in sealed browser cookies](#pending-logins-live-in-sealed-browser-cookies) | Every application that calls `begin_login`                                   |
| [Logins in flight during the upgrade](#logins-in-flight-during-the-upgrade)                     | Every application that signs users in                                        |
| [The sealing key also seals login cookies](#the-sealing-key-also-seals-login-cookies)           | Applications that serve callbacks on more than one node, or rotate the key   |
| [Login errors changed](#login-errors-changed)                                                   | Code that matches `LoginError` or `BindingProblem` variants                  |
| [A new configuration error](#a-new-configuration-error)                                         | Applications with a long issuer, client id or redirect URI                   |
| [Sinal 0.2 and HTTP Gun 0.4](#sinal-02-and-http-gun-04)                                         | Applications that observe Hellhound telemetry or depend on Sinal or HTTP Gun |
| [PostgreSQL adapter](#postgresql-adapter)                                                       | Applications that use `hellhound_postgres`                                   |

Not breaking, but visible:

- `hellhound.stop` now stops a client started by another process. In 0.3 it waited five seconds and left the client running, so the next `start` answered `AlreadyStarted`.
- A code-exchange response without `scope` records the requested scopes. In 0.3 the session held no scopes, `Access.scopes` was `[]`, and the first refresh that stated a scope was refused as `RefreshedScopeChangeUnsupported`. Sessions installed by 0.3 with an empty scope set are not repaired.
- JWT validation and metadata reads no longer pass through the provider-cache process, so a busy cache does not delay `resource.verify`. Each cache process publishes the provider snapshot it has accepted. A cache that supervision restarts publishes nothing until its own discovery is accepted, so in that window `begin_login`, `resource.verify` and refresh answer `ProviderNotReady` (`RetryLater`) instead of using the previous process's snapshot. Handle `ProviderNotReady` as `RetryLater`, as you already do while a supervised client starts.
- A custom `hellhound/store` implementation receives custody records only. Hellhound writes no pending-login records, so a store that served `with_transaction_store` has nothing to keep for logins.

## Pending logins live in sealed browser cookies

**What changed.** The server keeps no state between `begin_login` and the callback. `begin_login` seals the pending login (state, nonce, PKCE verifier, redirect URI, `max_age`, issuer, client id and expiry) with the client's sealing key into a cookie, and `login_response` sets it. `complete_login` opens the cookie that the callback's `state` names. The cookie is named `__Host-hellhound_login_` plus a digest of the state, so logins in several tabs keep separate cookies.

**Why.** Every login start held a slot in a bounded server-side store. About 84 anonymous `GET /login` requests per second filled the default store, and every user's login then failed with `TooManyPendingLogins`. A durable transaction store had no bound, so the same requests grew a table without limit.

**What to do.**

1. Drop the request argument of `begin_login`:

   ```gleam
   // 0.3
   hellhound.begin_login(client, request, hellhound.default_login())
   // 0.4
   hellhound.begin_login(client, hellhound.default_login())
   ```

2. Pipe the callback route's response through the new `callback_response`, whatever `complete_login` returned. It expires the login's cookie:

   ```gleam
   case hellhound.complete_login(client, request) {
     Ok(session) -> signed_in(hellhound.session_reference(session))
     Error(error) -> failed(hellhound.login_error_action(error))
   }
   |> hellhound.callback_response(client, request)
   ```

   `request` is the callback as a `Request(String)`: the query, or the form body read once.

3. Delete every call to `config.with_transaction_store` and `config.with_max_pending_logins`. Both are removed, and so is the `config.MaxPendingLogins` limit: remove it from matches on `config.Limit` (it appears in `ConfigError.InvalidLimit`). A store passed only to `with_transaction_store` is no longer used.

4. Serve the application over HTTPS on a host name. The `__Host-` prefix makes the browser keep the cookie only when it is `Secure`, `Path=/` and without `Domain`. The cookie is `HttpOnly` and `SameSite=Lax`, or `SameSite=None` with form-post callbacks.

**Cookie size.** A login cookie is about 470 characters for a typical configuration. Configuration validation and `begin_login` keep it within the 4 KiB a browser keeps per cookie (see [A new configuration error](#a-new-configuration-error)). With `Path=/`, the browser sends every pending login's cookie on every request to the host until the callback clears it or its `Max-Age`, the login lifetime (`config.with_login_lifetime`), ends. Ten abandoned logins of a typical configuration add about 5 KiB to each request in that window. Check that the request-header limit of your server and proxies allows this.

**Other effects.**

- Hellhound no longer sets the `__Host-hellhound_binding` cookie and ignores it. Browsers drop the old cookie when its `Max-Age` ends.
- A callback is no longer refused as a replay. A reload after `callback_response` is refused locally (`LoginCookieMissing`). Truly concurrent duplicate callbacks each send a token request, and the provider accepts the code once. RFC 6749 §4.1.2 asks a provider to revoke tokens already issued for a reused code, so a duplicated callback can end the first session.
- `hellhound/testing.browser_request(redirect)` now carries that login's cookie, and `testing.authorize` sends it on the callback.

## Logins in flight during the upgrade

A login that 0.3 started has no 0.4 login cookie, and its server-side record is no longer read. When its callback reaches 0.4, `complete_login` returns `CallbackRejected(LoginCookieMissing)` and sends no token request. `login_error_action` maps it to `RejectRequest`.

- Show a page that starts the login again on `RejectRequest` from the callback, rather than a bare error. The user signs in once more.
- Only logins started within one login lifetime (`config.with_login_lifetime`) before the upgrade are affected. Sessions already installed are unaffected: custody records keep their format.
- During a rolling deployment, a login started on a 0.4 node fails on a 0.3 node and the reverse. Route callbacks to one version, or accept failed callbacks for one login lifetime.

## The sealing key also seals login cookies

**What changed.** `config.with_sealing_key` now seals login cookies as well as durable custody records. `SealingKeyRequired` is now raised only for a custody store without a sealing key.

**What to do.**

- Without `with_sealing_key`, each client seals with a random key held in memory. A callback must then reach the node that started the login, before a restart; this matches the 0.3 in-memory store.
- To complete logins on any node, give every node that serves callbacks the same 32-byte sealing key (`config.sealing_key`). This replaces a durable transaction store.
- Keep the key secret and stable across restarts. A cookie sealed with a key the client no longer holds is refused as `LoginCookieInvalid`.
- Rotate with `config.with_previous_sealing_keys`, which 0.6 replaces. When nodes restart one at a time, first give every node the new key as a previous key, then seal with the new key and keep the old one as previous, and only then remove the old key. [Rotate a key across several nodes](#rotate-a-key-across-several-nodes) gives the waiting time and the way back.

## Login errors changed

`login_error_action` is unchanged for the cases that remain, so code that branches only on it needs no change. Code that matches variants must change:

| 0.3                                                                         | 0.4                                                                                                     |
| --------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `LoginStoreUnavailable`, `TooManyPendingLogins`                             | removed: `begin_login` uses no store                                                                    |
| `LoginReplayed`, `LoginChanged`                                             | removed: the provider enforces single use of the code                                                   |
| `TransactionStoreUnavailable`, `LoginRecordUnreadable`                      | removed                                                                                                 |
| `CallbackRejected(UnknownState)`, `CallbackRejected(BrowserBindingMissing)` | nearest case: `CallbackRejected(LoginCookieMissing)`                                                    |
| `CallbackRejected(BrowserBindingMismatch)`                                  | nearest case: `CallbackRejected(LoginCookieInvalid)`                                                    |
| —                                                                           | `CallbackRejected(ForeignLogin)`: a client with another issuer or client id sealed it with the same key |

All three new `BindingProblem` variants map to `RejectRequest`. The `telemetry.LoginCallbackRefused` and `LoginUnavailable` outcomes keep their names; only their documented causes changed.

## A new configuration error

`config.validate` and `hellhound.new` return `ConfigError.LoginCookieTooLarge` when the issuer, the client id, the longest redirect URI (the configured one or one passed to `with_allowed_redirect_uris`) and the configured scopes exceed 2 KiB together, so that the login cookie fits in 4 KiB. Add the variant to exhaustive matches on `ConfigError`. Shorten the longest redirect URI or the scope list if a configuration is refused.

`begin_login` also measures the sealed cookie, which includes the per-login scopes of `LoginOptions`. It returns `InvalidLoginOption(LoginCookieTooLarge)` (`FixConfiguration`) when the cookie would exceed 4 KiB, instead of a redirect whose callback could only fail. Add the variant to exhaustive matches on `LoginOptionProblem`.

## Sinal 0.2 and HTTP Gun 0.4

Hellhound 0.4 depends on `sinal >= 0.2.0 and < 0.3.0` and `http_gun >= 0.4.0 and < 0.5.0`. Move your own requirements on these packages to the same ranges. No Hellhound function exposes an HTTP Gun type, and every provider call keeps its own deadline (`config.with_request_timeout`).

Hellhound telemetry handlers attached with `sinal.observe` now belong to the process that attaches them and are detached when it exits. Attach them from a long-lived supervised process. See the [Sinal 0.2 migration guide](https://github.com/gleam-dream/sinal/blob/main/docs/MIGRATION.md) and the [HTTP Gun 0.4 migration guide](https://github.com/gleam-dream/http_gun/blob/main/docs/MIGRATION.md).

## PostgreSQL adapter

`hellhound_postgres` 0.2.1 (Git tag `hellhound_postgres-v0.2.1`) is the adapter release that accepts Hellhound 0.4. It serves custody only. Release 0.2.0 requires Hellhound 0.3. The adapter [README](https://github.com/gleam-dream/hellhound/blob/main/integrations/hellhound_postgres/README.md) shows the installation.

- Move to `ref = "hellhound_postgres-v0.2.1"` and to `hellhound >= 0.4.0 and < 0.5.0` together.
- Delete `config.with_transaction_store(records)`. Keep `config.with_custody_store(records)` and `config.with_sealing_key(key)`.
- Rows that 0.3 wrote as pending logins are no longer read. When the transaction store was the same store as custody, the session sweeper deletes them once they expire. When it was a separate table or schema, nothing deletes its rows: drop it after one login lifetime has passed since the upgrade.
- The adapter's schema and the custody record format are unchanged.
