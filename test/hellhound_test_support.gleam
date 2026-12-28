//// Gleam wrappers over the Erlang test support.

import gleam/dict.{type Dict}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/http
import gleam/http/request
import gleam/json
import gleam/option
import gleam/result
import hellhound
import hellhound/config
import hellhound/internal/secure
import hellhound/internal/settings
import hellhound/internal/transport
import hellhound/testing
import oidcc_transport

pub type BrowserResult {
  Query(String)
  FormPost(String)
}

/// What Hellhound 0.5.2 answers to a publication, and the record it writes.
pub type Released {
  ReleasedReceipt
  ReleasedWrote(String)
  ReleasedRejected
}

@external(erlang, "hellhound_test_support_ffi", "released_publish")
pub fn released_publish(
  record: String,
  dispatch: String,
  command: String,
  access_token: String,
  refresh_token: String,
  now: Int,
) -> Released

@external(erlang, "hellhound_test_support_ffi", "ca_pem")
pub fn ca_pem() -> String

@external(erlang, "hellhound_test_support_ffi", "pki_file")
pub fn pki_file(name: String) -> String

@external(erlang, "hellhound_test_support_ffi", "keycloak_login")
pub fn keycloak_login(
  url: String,
  user: String,
  password: String,
) -> Result(BrowserResult, Nil)

@external(erlang, "hellhound_test_support_ffi", "authorize")
pub fn authorize(
  url: String,
  provider_prefix: String,
) -> Result(BrowserResult, Nil)

@external(erlang, "hellhound_test_support_ffi", "visit")
pub fn visit(url: String) -> Result(BrowserResult, Nil)

@external(erlang, "hellhound_test_support_ffi", "count_reset")
pub fn count_reset() -> Nil

/// Transport requests observed for URL paths ending with `suffix`.
@external(erlang, "hellhound_test_support_ffi", "count")
pub fn count(suffix: String) -> Int

/// Run functions concurrently after a common release; results in order.
@external(erlang, "hellhound_test_support_ffi", "spawn_collect")
pub fn spawn_collect(functions: List(fn() -> a), timeout_ms: Int) -> List(a)

pub type Clock

@external(erlang, "hellhound_test_support_ffi", "clock_new")
pub fn clock_new(start: Int) -> Clock

@external(erlang, "hellhound_test_support_ffi", "clock_set")
pub fn clock_set(clock: Clock, value: Int) -> Nil

@external(erlang, "hellhound_test_support_ffi", "clock_read")
pub fn clock_read(clock: Clock) -> Int

/// The configuration reading the key-refetch cooldown's monotonic
/// milliseconds from a test clock.
pub fn with_monotonic_clock(
  config: config.Config,
  clock: Clock,
) -> config.Config {
  settings.Settings(..config, monotonic_clock: fn() { clock_read(clock) })
}

pub type Provider

pub type ProviderVariant {
  Standard
  NoS256
  UnadvertisedPkce
  EmptyPkceMethods
  QueryInAuthorizationEndpoint
  InsecureEndSession
  RequiresPar
  NoEndSession
  WithRevocation
  /// Its revocation endpoint is not HTTPS, which Hellhound never uses.
  WithInsecureRevocation
  WrongIssuer
  NoIssParameter
  Hs256Only
  /// Fails every metadata check at once.
  IncompatibleThroughout
}

@external(erlang, "hellhound_test_support_ffi", "provider_start")
pub fn provider_start(variant: ProviderVariant) -> Provider

@external(erlang, "hellhound_test_provider", "stop")
pub fn provider_stop(provider: Provider) -> Nil

@external(erlang, "hellhound_test_provider", "issuer")
pub fn provider_issuer(provider: Provider) -> String

@external(erlang, "hellhound_test_provider", "issue_code")
pub fn issue_code(provider: Provider, code: String, nonce: String) -> Nil

/// Every token that a revocation request named.
@external(erlang, "hellhound_test_provider", "revoked_tokens")
pub fn revoked_tokens(provider: Provider) -> List(String)

@external(erlang, "hellhound_test_provider", "token_requests")
pub fn token_requests(provider: Provider) -> Int

/// Fix the introspection response's expiry for exact clock-boundary tests.
@external(erlang, "hellhound_test_provider", "set_introspection_expiry")
pub fn set_introspection_expiry(provider: Provider, expires_at: Int) -> Nil

@external(erlang, "hellhound_test_provider", "set_introspection_expiry")
pub fn set_fractional_introspection_expiry(
  provider: Provider,
  expires_at: Float,
) -> Nil

@external(erlang, "hellhound_test_provider", "set_claims")
pub fn set_claims(provider: Provider, claims: Dict(String, String)) -> Nil

pub type ScriptKey {
  Code(String)
  Refresh(String)
  Userinfo
  /// The next revocation request.
  Revocation
}

pub type Behaviour {
  Delay(Int)
  /// Run this while the provider holds the request, then answer as the
  /// second value says. The caller is waiting, so the order is certain.
  During(fn() -> Nil, Behaviour)
  Status(Int, String)
  /// The status and error, answered after this many milliseconds.
  DelayStatus(Int, Int, String)
  Close
  MalformedJson
  IdToken(String)
  OmitAccessToken
  OmitIdToken
  DropRefreshToken
  /// Leave `scope` out of the token response (RFC 6749 §5.1 allows it when
  /// the granted scope is the requested one).
  OmitScope
  Sub(String)
  /// Replace a string member of the token response.
  TokenField(String, String)
  /// Replace an integer member of the token response.
  TokenIntField(String, Int)
}

@external(erlang, "hellhound_test_provider", "script")
pub fn script(provider: Provider, key: ScriptKey, behaviour: Behaviour) -> Nil

@external(erlang, "hellhound_test_provider", "refresh_tokens")
pub fn refresh_tokens(provider: Provider) -> List(String)

pub type RoleChange {
  Grant
  Revoke
}

pub type FixtureMethod {
  Get
  Post
  Delete
}

/// One HTTPS request to a local fixture signed by the test CA: the status
/// and the body. A request without a body passes `""` for the content type
/// and the body.
@external(erlang, "hellhound_test_support_ffi", "fixture_http")
fn fixture_http(
  method: FixtureMethod,
  url: String,
  headers: List(#(String, String)),
  content_type: String,
  body: String,
) -> #(Int, String)

/// Grant or revoke a realm role of a user in the pinned Keycloak, through
/// its admin REST API, as an administrator would. Idempotent in both
/// directions.
pub fn keycloak_realm_role(
  user: String,
  role: String,
  change: RoleChange,
) -> Nil {
  let base = "https://localhost:18443"
  let assert #(200, token_body) =
    fixture_http(
      Post,
      base <> "/realms/master/protocol/openid-connect/token",
      [],
      "application/x-www-form-urlencoded",
      "grant_type=password&client_id=admin-cli&username=admin&password=admin-disposable",
    )
  let assert Ok(token) =
    json.parse(token_body, decode.at(["access_token"], decode.string))
  let admin = base <> "/admin/realms/hellhound"
  let auth = [#("authorization", "Bearer " <> token)]
  let assert #(200, users) =
    fixture_http(
      Get,
      admin <> "/users?exact=true&username=" <> user,
      auth,
      "",
      "",
    )
  let assert Ok([user_id]) =
    json.parse(users, decode.list(decode.at(["id"], decode.string)))
  // The mapping takes the role's own representation, sent back as it came.
  let assert #(200, representation) =
    fixture_http(Get, admin <> "/roles/" <> role, auth, "", "")
  let assert #(204, _) =
    fixture_http(
      case change {
        Grant -> Post
        Revoke -> Delete
      },
      admin <> "/users/" <> user_id <> "/role-mappings/realm",
      auth,
      "application/json",
      "[" <> representation <> "]",
    )
  Nil
}

pub type NodeAction {
  NodeIdToken(String)
  NodeOmitIdToken
  NodeDropRefreshToken
  NodeDelayMs(Int)
}

@external(erlang, "hellhound_test_support_ffi", "node_reset")
pub fn node_reset() -> Nil

@external(erlang, "hellhound_test_support_ffi", "node_next")
pub fn node_next(grant: String, actions: List(NodeAction)) -> Nil

/// Token-endpoint requests seen by the node provider:
/// `#(grant_type, client_id, assertion)` where assertion is `none`,
/// `verified:<alg>` (checked by panva/jose) or `rejected`.
@external(erlang, "hellhound_test_support_ffi", "node_log")
pub fn node_log() -> List(#(String, String, String))

@external(erlang, "hellhound_test_support_ffi", "print")
pub fn print(line: String) -> Nil

/// Interactive provider login: follow redirects and submit HTML forms with
/// the given fields until the provider redirects to the client.
@external(erlang, "hellhound_test_support_ffi", "form_login")
pub fn form_login(
  url: String,
  provider_prefix: String,
  fields: List(#(String, String)),
) -> Result(BrowserResult, Nil)

@external(erlang, "hellhound_test_provider", "rotate_key")
pub fn rotate_key(provider: Provider) -> Nil

pub type WorkerName

/// Kill the process registered under `name` and return once it has exited,
/// so the next observation of `name` sees its replacement, never the
/// killed process.
@external(erlang, "hellhound_test_support_ffi", "worker_kill")
pub fn worker_kill(name: a) -> Nil

@external(erlang, "hellhound_test_support_ffi", "worker_alive")
pub fn worker_alive(name: a) -> Bool

@external(erlang, "hellhound_test_support_ffi", "atom_count")
pub fn atom_count() -> Int

@external(erlang, "hellhound_test_support_ffi", "process_count")
pub fn process_count() -> Int

pub type TestServer

pub type Canned {
  OkJson
  Redirect
  DeclaredOversize
  EndlessChunked
  CloseDelimitedOversize
  ChunkedOk
  Interim
  Slow
  ManyHeaders
  BigHeaderLine
  HeaderOvershoot
  BareLfHead
  SignedContentLength
  ControlInHeader
  SignedChunkSize
  Gzip
  Truncated
  BadStatus
}

@external(erlang, "hellhound_test_support_ffi", "server_start")
pub fn server_start(cert: String, kind: Canned) -> TestServer

@external(erlang, "hellhound_test_support_ffi", "server_url")
pub fn server_url(server: TestServer, path: String) -> String

/// Requests the server has received so far.
@external(erlang, "hellhound_test_support_ffi", "server_requests")
pub fn server_requests(server: TestServer) -> Int

@external(erlang, "hellhound_test_support_ffi", "server_stop")
pub fn server_stop(server: TestServer) -> Nil

@external(erlang, "hellhound_test_support_ffi", "ca_der")
pub fn ca_der() -> BitArray

/// The oidcc adapter term trusting the test CA and allowing loopback, for
/// the raw oidcc side of the differential.
pub fn test_adapter(timeout_ms: Int) -> Dynamic {
  oidcc_transport.adapter(
    transport.Policy(
      ..transport.policy(transport.Anchors([ca_der()])),
      allow_loopback: True,
      timeout_ms:,
    ),
  )
}

pub fn now_seconds() -> Int {
  secure.now_seconds()
}

/// A disposable P-256 private JWK (JSON) for `private_key_jwt` tests.
@external(erlang, "hellhound_test_support_ffi", "client_private_jwk")
pub fn client_private_jwk() -> String

/// The private member `d` of a JWK JSON document.
pub fn jwk_private_member(jwk: String) -> Result(String, Nil) {
  json.parse(jwk, decode.at(["d"], decode.string)) |> result.replace_error(Nil)
}

/// Messages waiting in the calling process's mailbox.
@external(erlang, "hellhound_test_support_ffi", "mailbox_size")
pub fn mailbox_size() -> Int

/// A disposable RSA JWK (JSON) of `bits` bits; private or public only.
@external(erlang, "hellhound_test_support_ffi", "rsa_jwk")
pub fn rsa_jwk(bits: Int, private: Bool) -> String

/// The JWK JSON with member `name` set to the JSON value `value_json`.
@external(erlang, "hellhound_test_support_ffi", "jwk_with")
pub fn jwk_with(jwk: String, name: String, value_json: String) -> String

/// Sign `claims_json` with a fresh key of `kind` ("RS256", "Ed25519",
/// "Ed448"), adding `header_json` members to the protected header.
/// Returns the compact token and the public key set (JSON).
@external(erlang, "hellhound_test_support_ffi", "mint")
pub fn mint(
  kind: String,
  header_json: String,
  claims_json: String,
) -> #(String, String)

/// Extra or replacement integer ID-token claims for every issued ID token.
@external(erlang, "hellhound_test_provider", "set_claims")
pub fn set_int_claims(provider: Provider, claims: Dict(String, Int)) -> Nil

/// Extra or replacement ID-token claims of any JSON type for every issued
/// ID token, replacing the earlier set.
@external(erlang, "hellhound_test_provider", "set_claims")
pub fn set_json_claims(provider: Provider, claims: Dict(String, Dynamic)) -> Nil

/// A GET callback with this raw query and the login cookie of `redirect`.
pub fn query_callback(
  redirect: hellhound.LoginRedirect,
  query: String,
) -> request.Request(String) {
  request.Request(
    ..testing.browser_request(redirect),
    query: option.Some(query),
  )
}

/// A form-post callback with this body and the login cookie of `redirect`.
pub fn form_callback(
  redirect: hellhound.LoginRedirect,
  body: String,
) -> request.Request(String) {
  testing.browser_request(redirect)
  |> request.set_method(http.Post)
  |> request.set_header("content-type", "application/x-www-form-urlencoded")
  |> request.set_body(body)
}

/// The same request without any cookie (no login cookie).
pub fn without_binding(
  callback: request.Request(String),
) -> request.Request(String) {
  request.Request(..callback, headers: [])
}

/// A validated client from a configuration, started.
pub fn start_client(config: config.Config) -> hellhound.Client {
  let assert Ok(client) = hellhound.new(config)
  let assert Ok(Nil) = hellhound.start(client)
  client
}
