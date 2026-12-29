//// Hellhound configuration: an opaque `Config` built from one constructor and
//// `with_*` setters. Nothing here opens a connection or starts a process;
//// `hellhound.new` validates the configuration and `hellhound.start` discovers the
//// provider.
////
//// ```gleam
//// let config =
////   config.new(
////     issuer: "https://login.example.com",
////     client_id: "app",
////     redirect_uri: "https://app.example.com/auth/callback",
////     authentication: config.ClientSecretBasic(config.secret(client_secret)),
////   )
////   |> config.with_scopes(["profile", "email"])
//// let assert Ok(client) = hellhound.new(config)
//// ```
////
//// Three constructors cover the three roles:
////
//// - `new`: a relying party that signs users in (and may do everything
////   else);
//// - `service_client`: a confidential client with no login: client
////   credentials, introspection and access-token validation;
//// - `resource_server`: access-token validation only (`hellhound/resource`),
////   with no client identity.
////
//// ## Defaults
////
//// | Setting | Default | Setter |
//// | --- | --- | --- |
//// | redirect URI | the one given to `new` | `with_allowed_redirect_uris` (exact match) |
//// | scopes | `openid` | `with_scopes` |
//// | ID-token algorithms | RS256, PS256, ES256, EdDSA (`none` and HMAC unrepresentable) | `with_signing_algorithms` |
//// | response mode | query | `with_response_mode` |
//// | RFC 9207 `iss` | required when advertised | `with_issuer_parameter` |
//// | PKCE | advertised S256 required | `with_pkce_advertisement` |
//// | TLS trust | system CA store | `with_trust` |
//// | destinations | public addresses only | `with_destinations`, `with_allowed_hosts` |
//// | provider request | 10 s | `with_request_timeout` |
//// | provider response body | 1 MiB | `with_max_response_bytes` |
//// | startup discovery, keys and previous-process cleanup | 15 s | `with_startup_timeout` |
//// | store call | 5 s | `with_store_timeout` |
//// | `complete_login`: send the code and start the last save | 30 s | `with_login_timeout` |
//// | pending login | 10 min | `with_login_lifetime` |
//// | session | 12 h absolute, 1 h idle | `with_session_lifetime` |
//// | clock tolerance (`iat`, `nbf`, `auth_time`; never `exp`) | 5 s | `with_clock_tolerance` |
//// | refresh before expiry | 30 s | `with_refresh_margin` |
//// | wait for another request's refresh | 5 s | `with_refresh_wait` |
//// | session storage | in memory | `with_custody_store` |
//// | pending logins | sealed in a browser cookie, never on the server | none |
////
//// Secrets (`Secret`, `SigningKey`, `SealingKey`) are held in closures, so
//// `string.inspect` of a configuration prints no credential.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/duration.{type Duration}
import gleam/uri
import hellhound/internal/redacted
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/internal/settings.{type Settings, Settings}
import hellhound/internal/signing_key
import hellhound/internal/trust
import hellhound/store.{type Store}
import http_gun/destination

/// A Hellhound configuration. Build it with `new`, `service_client` or
/// `resource_server` and the `with_*` setters.
pub type Config =
  Settings

// ---------------------------------------------------------------------------
// Secret material

/// A client secret, held in a closure: `string.inspect` and logs of a
/// configuration show no secret. This does not protect against VM inspection
/// or crash dumps.
pub opaque type Secret {
  Secret(reveal: fn() -> String)
}

/// Wrap a client secret.
pub fn secret(value: String) -> Secret {
  Secret(reveal: fn() { value })
}

/// A private signing key for `private_key_jwt`, held like `Secret`.
pub type SigningKey =
  signing_key.Key

pub type SigningKeyError {
  NotAPrivateSigningJwk
  NotAPrivateSigningPem
  WeakRsaKey
  NotForSigning
}

/// Admit a private JWK, including key strength, use, key_ops and alg policy.
pub fn signing_key_from_jwk(
  json: String,
) -> Result(SigningKey, SigningKeyError) {
  signing_key.from_jwk(json) |> result.map_error(signing_key_error)
}

/// Admit a supported private PEM key through the same key policy as JWK input.
pub fn signing_key_from_pem(
  pem: String,
) -> Result(SigningKey, SigningKeyError) {
  signing_key.from_pem(pem) |> result.map_error(signing_key_error)
}

fn signing_key_error(error: signing_key.KeyError) -> SigningKeyError {
  case error {
    signing_key.NotAPrivateSigningJwk -> NotAPrivateSigningJwk
    signing_key.NotAPrivateSigningPem -> NotAPrivateSigningPem
    signing_key.WeakRsaKey -> WeakRsaKey
    signing_key.NotForSigning -> NotForSigning
  }
}

/// The key that seals records in a durable store (`with_sealing_key`): 32
/// random bytes, held in a closure. Generate one with
/// `crypto.strong_random_bytes(32)` and keep it in a secret manager.
pub opaque type SealingKey {
  SealingKey(reveal: fn() -> BitArray)
}

pub type SealingKeyError {
  /// A sealing key must be exactly 32 bytes (AES-256).
  SealingKeyNot32Bytes
}

/// A sealing key from 32 bytes.
pub fn sealing_key(bytes: BitArray) -> Result(SealingKey, SealingKeyError) {
  case bit_array.byte_size(bytes) {
    32 -> Ok(SealingKey(reveal: fn() { bytes }))
    _ -> Error(SealingKeyNot32Bytes)
  }
}

// ---------------------------------------------------------------------------
// Public option types

/// How the client authenticates at the token, introspection and revocation
/// endpoints. Hellhound uses exactly this method; it never falls back to
/// another method the provider advertises. May gain variants (mTLS).
pub type ClientAuthentication {
  /// A public client. PKCE still applies; no client secret is sent.
  PublicClient
  ClientSecretBasic(Secret)
  ClientSecretPost(Secret)
  /// HMAC-signed client assertion (RFC 7523) using the client secret.
  ClientSecretJwt(Secret)
  /// Client assertion signed with the client's private key.
  PrivateKeyJwt(SigningKey)
}

/// ID-token and access-token signing algorithms Hellhound accepts. `none` and
/// HMAC algorithms are not representable; the provider's advertised list is
/// intersected with this allowlist.
pub type SigningAlgorithm {
  Rs256
  Rs384
  Rs512
  Ps256
  Ps384
  Ps512
  Es256
  Es384
  Es512
  EdDsa
}

/// How the provider returns the authorization response. May gain JARM.
pub type ResponseMode {
  /// Redirect with a query string (the OAuth default).
  Query
  /// Cross-site POST of an HTML form (OAuth 2.0 Form Post Response Mode).
  FormPost
}

/// RFC 9207 `iss` authorization-response parameter policy. A present `iss`
/// must always equal the configured issuer.
pub type IssuerParameterPolicy {
  /// Require `iss` when the provider advertises
  /// `authorization_response_iss_parameter_supported`.
  RequireIssuerWhenAdvertised
  /// Always require `iss`.
  AlwaysRequireIssuer
}

/// How Hellhound establishes that the provider supports PKCE `S256`
/// (RFC 9700 §2.1.1). Hellhound always sends an `S256` challenge and its
/// verifier; this policy only decides which providers it accepts.
pub type PkceAdvertisementPolicy {
  /// The provider must list `S256` in `code_challenge_methods_supported`.
  RequireAdvertisedS256
  /// Also accept a provider whose metadata omits
  /// `code_challenge_methods_supported` entirely. A provider that lists the
  /// field without `S256` is still refused. Refused for public clients.
  AssumeS256WhenUnadvertised
}

/// Trust anchors for provider TLS.
pub type Trust {
  /// The operating system's trust store.
  SystemTrust
  /// Only the certificates in this PEM text.
  TrustAnchorsPem(String)
}

/// Which network destinations provider requests may reach. Every resolved
/// address must satisfy the policy.
pub type DestinationPolicy {
  /// Public unicast addresses only.
  PublicInternetOnly
  /// Also loopback addresses. For local test providers only.
  AllowLoopbackForTesting
  /// Also private (RFC 1918, unique-local, shared) addresses, for providers
  /// inside a private network. Loopback stays rejected.
  AllowPrivateNetwork
}

// ---------------------------------------------------------------------------
// Constructors

/// A relying party that signs users in, with Hellhound's defaults (see the
/// module documentation).
pub fn new(
  issuer issuer: String,
  client_id client_id: String,
  redirect_uri redirect_uri: String,
  authentication authentication: ClientAuthentication,
) -> Config {
  base(settings.RelyingParty, issuer, client_id, authentication)
  |> fn(s) { Settings(..s, redirect_uri:) }
}

/// A confidential client without login: client credentials, introspection
/// and access-token validation. It needs no redirect URI, and `hellhound.start`
/// does not require the provider to support the authorization code flow.
/// `begin_login` and `complete_login` answer `LoginNotConfigured`. A
/// `PublicClient` is refused by validation.
pub fn service_client(
  issuer issuer: String,
  client_id client_id: String,
  authentication authentication: ClientAuthentication,
) -> Config {
  base(settings.ServiceClient, issuer, client_id, authentication)
}

/// A resource server that only validates access tokens locally
/// (`hellhound/resource`) against the issuer's published keys. It has no
/// client identity: login, client credentials and introspection are not
/// available.
pub fn resource_server(issuer issuer: String) -> Config {
  base(settings.ResourceServer, issuer, "", PublicClient)
}

fn base(
  mode: settings.Mode,
  issuer: String,
  client_id: String,
  authentication: ClientAuthentication,
) -> Settings {
  Settings(
    mode:,
    issuer:,
    client_id:,
    redirect_uri: "",
    allowed_redirect_uris: [],
    authentication: to_authentication(authentication),
    scopes: [],
    signing_algorithms: ["RS256", "PS256", "ES256", "EdDSA"],
    response_mode: settings.Query,
    always_require_issuer: False,
    assume_s256: False,
    trust: settings.SystemTrust,
    destinations: settings.PublicOnly,
    allowed_hosts: None,
    request_timeout_ms: 10_000,
    max_response_bytes: 1_048_576,
    startup_timeout_ms: 15_000,
    store_timeout_ms: 5000,
    login_timeout_ms: 30_000,
    login_lifetime_seconds: 600,
    session_absolute_seconds: 43_200,
    session_idle_seconds: 3600,
    clock_tolerance_seconds: 5,
    refresh_margin_seconds: 30,
    refresh_wait_ms: 5000,
    custody_store: None,
    sealing_keys: None,
    clock: secure.now_seconds,
    monotonic_clock: secure.monotonic_ms,
  )
}

fn to_authentication(
  authentication: ClientAuthentication,
) -> settings.Authentication {
  case authentication {
    PublicClient -> settings.NoClientAuthentication
    ClientSecretBasic(s) ->
      settings.SharedSecret("client_secret_basic", redacted.new(s.reveal()))
    ClientSecretPost(s) ->
      settings.SharedSecret("client_secret_post", redacted.new(s.reveal()))
    ClientSecretJwt(s) ->
      settings.SharedSecret("client_secret_jwt", redacted.new(s.reveal()))
    PrivateKeyJwt(key) ->
      settings.PrivateKey(
        jwk: signing_key.credential(key),
        key_id: signing_key.key_id(key),
        algorithms: signing_key.algorithms(key),
      )
  }
}

// ---------------------------------------------------------------------------
// Setters

/// Further redirect URIs a login may choose with
/// `hellhound.LoginOptions(redirect_uri: Some(uri), ..)`, for an application
/// served under several registered callback addresses. The URI given to
/// `new` stays the default and is always allowed.
///
/// A login's URI must equal one of these strings exactly: no prefix,
/// wildcard, port, case or percent-encoding normalisation. Anything else
/// fails the login with `InvalidLoginOption(RedirectUriNotAllowed)`. Each
/// URI must also be registered at the provider. Only a relying party
/// (`new`) takes them.
pub fn with_allowed_redirect_uris(
  config: Config,
  uris: List(String),
) -> Config {
  Settings(..config, allowed_redirect_uris: list.unique(uris))
}

/// Scopes requested at every login, in addition to `openid`.
pub fn with_scopes(config: Config, scopes: List(String)) -> Config {
  Settings(
    ..config,
    scopes: list.filter(scopes, fn(s) { s != "openid" }) |> list.unique,
  )
}

pub fn with_response_mode(config: Config, mode: ResponseMode) -> Config {
  Settings(..config, response_mode: case mode {
    Query -> settings.Query
    FormPost -> settings.FormPost
  })
}

/// The ID-token and access-token algorithms Hellhound accepts.
pub fn with_signing_algorithms(
  config: Config,
  algorithms: List(SigningAlgorithm),
) -> Config {
  Settings(
    ..config,
    signing_algorithms: list.map(algorithms, algorithm_name) |> list.unique,
  )
}

pub fn with_trust(config: Config, trust: Trust) -> Config {
  Settings(..config, trust: case trust {
    SystemTrust -> settings.SystemTrust
    TrustAnchorsPem(pem) ->
      case trust.pem_certificates(pem) {
        Ok(ders) -> settings.Anchors(ders)
        Error(Nil) -> settings.UnreadableAnchors
      }
  })
}

pub fn with_destinations(config: Config, policy: DestinationPolicy) -> Config {
  Settings(..config, destinations: case policy {
    PublicInternetOnly -> settings.PublicOnly
    AllowLoopbackForTesting -> settings.AllowLoopback
    AllowPrivateNetwork -> settings.AllowPrivate
  })
}

/// Provider requests may reach only these hosts (case-insensitive). An entry
/// is `"host"`, for every port, or `"host:port"`, for one; write an IPv6
/// address with a port as `"[::1]:8443"`. Wildcards are not supported. HTTP
/// Gun's `destination.only_hosts` owns the rule; `hellhound.new` reports an
/// entry it does not accept as `InvalidAllowedHost`.
pub fn with_allowed_hosts(config: Config, hosts: List(String)) -> Config {
  Settings(..config, allowed_hosts: Some(list.map(hosts, string.lowercase)))
}

/// Deadline for one provider request, including connection setup. Between 1 ms
/// and 30 s; default 10 s. A longer one is refused: a refresh holds its session
/// for this long, and `stop` waits for it. Inside a refresh or a login, a key
/// fetch or a revocation has at most 10 s. If the provider takes longer, the
/// user must sign in again.
pub fn with_request_timeout(config: Config, timeout: Duration) -> Config {
  Settings(..config, request_timeout_ms: duration.to_milliseconds(timeout))
}

/// Largest provider response body. Between 1 KiB and 64 MiB; default 1 MiB.
pub fn with_max_response_bytes(config: Config, bytes: Int) -> Config {
  Settings(..config, max_response_bytes: bytes)
}

/// One deadline for `hellhound.start` discovery, first keys and joining any
/// previous client processes. Supervised startup uses the same bound when
/// joining a previous tree; its background discovery retries independently.
/// Between 1 ms and 10 minutes; default 15 s.
pub fn with_startup_timeout(config: Config, timeout: Duration) -> Config {
  Settings(..config, startup_timeout_ms: duration.to_milliseconds(timeout))
}

/// Bound on one store call. Between 1 ms and 5 s; default 5 s. A longer one is
/// refused: a refresh holds its session for this long, and `stop` waits for it.
pub fn with_store_timeout(config: Config, timeout: Duration) -> Config {
  Settings(..config, store_timeout_ms: duration.to_milliseconds(timeout))
}

/// The time in which `complete_login` may send the code and start a save of the
/// session. A save that the store did not confirm is repeated until then, so
/// this is also about how long a user waits when the store is down; a save
/// already under way can end later. Between 1 ms and 10 minutes; default 30 s.
pub fn with_login_timeout(config: Config, timeout: Duration) -> Config {
  Settings(..config, login_timeout_ms: duration.to_milliseconds(timeout))
}

/// How long a pending login waits for its callback. Between 1 s and 1 day;
/// default 10 minutes.
pub fn with_login_lifetime(config: Config, lifetime: Duration) -> Config {
  Settings(..config, login_lifetime_seconds: secure.whole_seconds(lifetime))
}

/// How long a session lasts in custody: `absolute` after login at most, and
/// `idle` without use (restore, access token, userinfo, refresh). Expired
/// sessions are removed with their tokens. Defaults: 12 hours absolute, 1
/// hour idle; idle must not exceed absolute, and absolute is at most a year.
/// The number of sessions per identity is not bounded.
pub fn with_session_lifetime(
  config: Config,
  absolute absolute: Duration,
  idle idle: Duration,
) -> Config {
  Settings(
    ..config,
    session_absolute_seconds: secure.whole_seconds(absolute),
    session_idle_seconds: secure.whole_seconds(idle),
  )
}

/// How far a provider's clock may run ahead of this node for `iat`, `nbf`
/// and `auth_time`; `exp` never gets tolerance. Default 5 s, at most 300 s.
pub fn with_clock_tolerance(config: Config, tolerance: Duration) -> Config {
  Settings(..config, clock_tolerance_seconds: secure.whole_seconds(tolerance))
}

/// `hellhound.access_token` refreshes a token that expires within this margin.
/// Between 0 and 1 hour; default 30 s.
pub fn with_refresh_margin(config: Config, margin: Duration) -> Config {
  Settings(..config, refresh_margin_seconds: secure.whole_seconds(margin))
}

/// How long a request waits for another request's refresh of the same
/// session before answering `RefreshInProgress`. Between 0 and 1 minute;
/// default 5 s.
pub fn with_refresh_wait(config: Config, wait: Duration) -> Config {
  Settings(..config, refresh_wait_ms: duration.to_milliseconds(wait))
}

pub fn with_pkce_advertisement(
  config: Config,
  policy: PkceAdvertisementPolicy,
) -> Config {
  Settings(..config, assume_s256: policy == AssumeS256WhenUnadvertised)
}

pub fn with_issuer_parameter(
  config: Config,
  policy: IssuerParameterPolicy,
) -> Config {
  Settings(..config, always_require_issuer: policy == AlwaysRequireIssuer)
}

/// Keep sessions in this store instead of memory. Needs `with_sealing_key`.
pub fn with_custody_store(config: Config, store: Store) -> Config {
  Settings(..config, custody_store: Some(store))
}

/// The key that seals records in durable stores and pending logins in login
/// cookies. To rotate it without signing users out, use `with_sealing_keys`.
///
/// Without a key each client seals with a random one held in memory: a login
/// callback must then reach the same node, before a restart. Give every node
/// that serves callbacks the same key.
pub fn with_sealing_key(config: Config, key: SealingKey) -> Config {
  with_sealing_keys(config, current: key, previous: [])
}

/// `with_sealing_key` during a rotation. New values are sealed with `current`;
/// values sealed with a `previous` key are only read.
///
/// A node must be able to read what the others already seal. When nodes
/// restart one at a time, rotate in three deployments:
///
/// 1. `current: old, previous: [new]`: every node learns to read the new key.
/// 2. `current: new, previous: [old]`: every node starts sealing with it.
/// 3. `with_sealing_key(new)`, after the longer of the session's idle period
///    and the login lifetime has passed since the last node finished step 2.
///
/// If records or login cookies stop opening, give every node the missing key
/// again as a `previous` key. Go back one step at a time: from step 2, a
/// return to the old key alone makes newly sealed sessions unreadable.
///
/// Each call of this function or `with_sealing_key` replaces all the keys.
pub fn with_sealing_keys(
  config: Config,
  current current: SealingKey,
  previous previous: List(SealingKey),
) -> Config {
  let secret = fn(key: SealingKey) { redacted.new(key.reveal()) }
  let keys = sealed.keys(secret(current), list.map(previous, secret))
  Settings(..config, sealing_keys: Some(keys))
}

// ---------------------------------------------------------------------------
// Validation

/// A bounded setting, as `InvalidLimit` names it.
pub type Limit {
  RequestTimeout
  MaxResponseBytes
  StartupTimeout
  StoreTimeout
  LoginTimeout
  LoginLifetime
  SessionLifetime
  ClockTolerance
  RefreshMargin
  RefreshWait
}

/// Why a configuration is invalid. May gain variants.
pub type ConfigError {
  /// The issuer must be an absolute `https` URI without query or fragment.
  InvalidIssuer
  InvalidClientId
  /// The redirect URI must be absolute, without fragment, and `https` unless
  /// its host is a loopback address or `localhost`.
  InvalidRedirectUri
  /// A URI given to `with_allowed_redirect_uris` breaks the redirect URI
  /// rule above.
  InvalidAllowedRedirectUri(String)
  /// `with_allowed_redirect_uris` on a `service_client` or
  /// `resource_server`, which have no login.
  AllowedRedirectUrisNeedLogin
  /// A scope token contains a byte outside RFC 6749 §3.3 or is empty.
  InvalidScope(String)
  NoSigningAlgorithms
  /// The signing key cannot produce any assertion algorithm.
  SigningKeyUnusable
  InvalidTrustAnchors
  InvalidAllowedHost(String)
  /// A numeric setting is out of range; `describe_config_error` names the
  /// range and the setter.
  InvalidLimit(Limit)
  /// `AssumeS256WhenUnadvertised` with `PublicClient`.
  UnadvertisedPkceRequiresConfidentialClient
  /// A client secret is empty.
  EmptyClientSecret
  /// A `client_secret_jwt` secret is shorter than 32 bytes, the minimum HMAC
  /// key for HS256 (RFC 7518 §3.2).
  ClientSecretTooShort
  /// `service_client` with `PublicClient`: a service authenticates itself.
  ServiceClientNeedsCredentials
  /// A durable store is configured without `with_sealing_key`.
  SealingKeyRequired
  /// The issuer, client id, longest redirect URI and configured scopes
  /// together exceed 2 KiB, so the login cookie would exceed the 4 KiB a
  /// browser keeps.
  LoginCookieTooLarge
}

/// Check a configuration without starting anything. Returns every problem
/// found; `hellhound.new` runs the same check.
pub fn validate(config: Config) -> Result(Nil, List(ConfigError)) {
  let relying_party = config.mode == settings.RelyingParty
  let checks = [
    check(valid_issuer(config.issuer), InvalidIssuer),
    check(
      config.mode == settings.ResourceServer
        || config.client_id != ""
        && string.length(config.client_id) <= 512,
      InvalidClientId,
    ),
    check(
      !relying_party || secure.valid_redirect_uri(config.redirect_uri),
      InvalidRedirectUri,
    ),
    check(
      relying_party || config.allowed_redirect_uris == [],
      AllowedRedirectUrisNeedLogin,
    ),
    check(config.signing_algorithms != [], NoSigningAlgorithms),
    check(
      case config.authentication {
        settings.PrivateKey(algorithms:, ..) -> algorithms != []
        _ -> True
      },
      SigningKeyUnusable,
    ),
    check(config.trust != settings.UnreadableAnchors, InvalidTrustAnchors),
    limit(config.request_timeout_ms, 1, 30_000, RequestTimeout),
    limit(config.max_response_bytes, 1024, 67_108_864, MaxResponseBytes),
    limit(config.startup_timeout_ms, 1, 600_000, StartupTimeout),
    limit(config.store_timeout_ms, 1, 5000, StoreTimeout),
    limit(config.login_timeout_ms, 1, 600_000, LoginTimeout),
    limit(config.login_lifetime_seconds, 1, 86_400, LoginLifetime),
    limit(config.clock_tolerance_seconds, 0, 300, ClockTolerance),
    limit(config.refresh_margin_seconds, 0, 3600, RefreshMargin),
    limit(config.refresh_wait_ms, 0, 60_000, RefreshWait),
    check(
      config.session_idle_seconds > 0
        && config.session_idle_seconds <= config.session_absolute_seconds
        && config.session_absolute_seconds <= 31_536_000,
      InvalidLimit(SessionLifetime),
    ),
    check(
      !config.assume_s256 || settings.confidential(config),
      UnadvertisedPkceRequiresConfidentialClient,
    ),
    check(
      config.mode != settings.ServiceClient || settings.confidential(config),
      ServiceClientNeedsCredentials,
    ),
    check(
      case config.authentication {
        settings.SharedSecret(secret:, ..) -> redacted.reveal(secret) != ""
        _ -> True
      },
      EmptyClientSecret,
    ),
    check(
      case config.authentication {
        settings.SharedSecret(method: "client_secret_jwt", secret:) -> {
          let size =
            bit_array.byte_size(bit_array.from_string(redacted.reveal(secret)))
          size == 0 || size >= settings.hmac_key_bytes("HS256")
        }
        _ -> True
      },
      ClientSecretTooShort,
    ),
    check(
      config.sealing_keys != None || config.custody_store == None,
      SealingKeyRequired,
    ),
    check(!relying_party || login_cookie_fits(config), LoginCookieTooLarge),
  ]
  let scope_errors =
    config.scopes
    |> list.filter(fn(scope) { !secure.valid_scope(scope) })
    |> list.map(InvalidScope)
  let redirect_errors =
    config.allowed_redirect_uris
    |> list.filter(fn(uri) { !secure.valid_redirect_uri(uri) })
    |> list.map(InvalidAllowedRedirectUri)
  let host_errors = case config.allowed_hosts {
    None -> []
    Some(hosts) ->
      hosts
      |> list.filter(fn(host) {
        destination.only_hosts(destination.default(), [host])
        |> destination.validate
        |> result.is_error
      })
      |> list.map(InvalidAllowedHost)
  }
  case
    list.flatten([
      option.values(checks),
      redirect_errors,
      scope_errors,
      host_errors,
    ])
  {
    [] -> Ok(Nil)
    errors -> Error(errors)
  }
}

/// The login cookie seals the issuer, client id, redirect URI and requested
/// scopes with about 250 bytes of fixed material and grows by a third in
/// base64url; 2 KiB of variable text keeps it under the 4 KiB a browser
/// keeps per cookie. Each configured scope costs its bytes plus 3 for its
/// JSON quotes and separator. `begin_login` checks the sealed cookie itself,
/// which also counts the per-login scopes.
fn login_cookie_fits(config: Config) -> Bool {
  let longest =
    [config.redirect_uri, ..config.allowed_redirect_uris]
    |> list.map(fn(value) { bit_array.byte_size(bit_array.from_string(value)) })
    |> list.fold(0, int.max)
  let scopes =
    config.scopes
    |> list.map(fn(scope) {
      bit_array.byte_size(bit_array.from_string(scope)) + 3
    })
    |> int.sum
  bit_array.byte_size(bit_array.from_string(config.issuer))
  + bit_array.byte_size(bit_array.from_string(config.client_id))
  + longest
  + scopes
  <= 2048
}

fn check(condition: Bool, error: ConfigError) -> Option(ConfigError) {
  case condition {
    True -> None
    False -> Some(error)
  }
}

fn limit(value: Int, low: Int, high: Int, which: Limit) -> Option(ConfigError) {
  check(value >= low && value <= high, InvalidLimit(which))
}

/// Describe a configuration error for logs, naming the setter to change.
pub fn describe_config_error(error: ConfigError) -> String {
  case error {
    InvalidIssuer ->
      "the issuer must be an absolute https URI without query or fragment"
    InvalidClientId -> "the client id must be 1 to 512 characters"
    InvalidRedirectUri ->
      "the redirect URI must be absolute, without fragment, and https unless its host is loopback"
    InvalidAllowedRedirectUri(uri) ->
      "the allowed redirect URI "
      <> string.inspect(uri)
      <> " must be absolute, without fragment, and https unless its host is loopback"
    AllowedRedirectUrisNeedLogin ->
      "with_allowed_redirect_uris needs a relying party (config.new)"
    InvalidScope(scope) ->
      "the scope " <> string.inspect(scope) <> " is not an RFC 6749 scope token"
    NoSigningAlgorithms ->
      "with_signing_algorithms needs at least one algorithm"
    SigningKeyUnusable ->
      "the private key supports no client-assertion algorithm"
    InvalidTrustAnchors ->
      "the PEM text given to with_trust holds no readable certificate, or another block"
    InvalidAllowedHost(host) ->
      "the allowed host " <> string.inspect(host) <> " is not a host name"
    InvalidLimit(which) -> describe_limit(which)
    UnadvertisedPkceRequiresConfidentialClient ->
      "AssumeS256WhenUnadvertised needs a confidential client"
    EmptyClientSecret -> "the client secret is empty"
    ClientSecretTooShort ->
      "a client_secret_jwt secret must be at least 32 bytes"
    ServiceClientNeedsCredentials ->
      "service_client needs client authentication, not PublicClient"
    SealingKeyRequired -> "a durable store needs with_sealing_key"
    LoginCookieTooLarge ->
      "the issuer, client id, longest redirect URI and scopes must fit in 2 KiB together, so the login cookie fits in 4 KiB"
  }
}

fn describe_limit(which: Limit) -> String {
  case which {
    RequestTimeout -> "with_request_timeout must be between 1 ms and 30 s"
    MaxResponseBytes ->
      "with_max_response_bytes must be between 1 KiB and 64 MiB"
    StartupTimeout -> "with_startup_timeout must be between 1 ms and 10 minutes"
    StoreTimeout -> "with_store_timeout must be between 1 ms and 5 s"
    LoginTimeout -> "with_login_timeout must be between 1 ms and 10 minutes"
    LoginLifetime -> "with_login_lifetime must be between 1 s and 1 day"
    SessionLifetime ->
      "with_session_lifetime needs 0 < idle <= absolute <= 1 year (whole seconds)"
    ClockTolerance -> "with_clock_tolerance must be between 0 and 300 s"
    RefreshMargin -> "with_refresh_margin must be between 0 and 1 hour"
    RefreshWait -> "with_refresh_wait must be between 0 and 1 minute"
  }
}

fn valid_issuer(issuer: String) -> Bool {
  case uri.parse(issuer) {
    Ok(uri.Uri(
      scheme: Some("https"),
      userinfo: None,
      host: Some(host),
      query: None,
      fragment: None,
      ..,
    )) ->
      host != ""
      && !string.contains(issuer, "#")
      && !string.contains(issuer, "?")
    _ -> False
  }
}

@internal
pub fn algorithm_name(algorithm: SigningAlgorithm) -> String {
  case algorithm {
    Rs256 -> "RS256"
    Rs384 -> "RS384"
    Rs512 -> "RS512"
    Ps256 -> "PS256"
    Ps384 -> "PS384"
    Ps512 -> "PS512"
    Es256 -> "ES256"
    Es384 -> "ES384"
    Es512 -> "ES512"
    EdDsa -> "EdDSA"
  }
}
