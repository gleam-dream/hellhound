//// Native (gose) backend operations: authorization and logout URLs, code
//// exchange, refresh, userinfo, introspection and client credentials.
////
//// Every response is decoded totally into the shared `protocol` types; only
//// the OAuth `error` code of an error response is kept. Client
//// authentication uses exactly the configured method.

import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/timestamp
import gleam/uri
import hellhound/internal/custody
import hellhound/internal/native/jose
import hellhound/internal/native/provider.{type Provider}
import hellhound/internal/protocol.{
  type AuthorizationParams, type Failure, type Introspected, type Metadata,
  type TokenResponse,
}
import hellhound/internal/redacted.{type Redacted}
import hellhound/internal/secure
import hellhound/internal/settings.{type Settings}
import hellhound/internal/transport

pub type Client {
  Client(
    provider: Provider,
    policy: transport.Policy,
    issuer: String,
    client_id: String,
    method: String,
    credential: Redacted(Option(String)),
    id_token_algorithms: List(String),
    assertion_algorithms: List(String),
    clock: fn() -> Int,
    clock_tolerance: Int,
  )
}

pub fn new(
  settings: Settings,
  provider: Provider,
  policy: transport.Policy,
) -> Client {
  Client(
    provider:,
    policy:,
    issuer: settings.issuer,
    client_id: settings.client_id,
    method: settings.authentication_method(settings),
    credential: redacted.new(settings.credential(settings)),
    id_token_algorithms: settings.signing_algorithms,
    assertion_algorithms: settings.assertion_algorithms(settings),
    clock: settings.clock,
    clock_tolerance: int.max(0, settings.clock_tolerance_seconds),
  )
}

/// The same client with every provider request and provider-cache call
/// bounded by `remaining_ms` (a caller's deadline).
pub fn within(client: Client, remaining_ms: Int) -> Client {
  let remaining = int.max(1, remaining_ms)
  Client(
    ..client,
    policy: transport.Policy(
      ..client.policy,
      timeout_ms: int.min(client.policy.timeout_ms, remaining),
    ),
    provider: provider.within(client.provider, remaining),
  )
}

/// The same client for one refresh: the token request and the fetch of the
/// provider's keys have a limit each.
pub fn within_steps(
  client: Client,
  request_ms request_ms: Int,
  key_fetch_ms key_fetch_ms: Int,
) -> Client {
  Client(
    ..within(client, request_ms),
    provider: provider.within(client.provider, key_fetch_ms),
  )
}

/// The same client carrying a correlation into its requests.
pub fn with_policy(client: Client, policy: transport.Policy) -> Client {
  Client(..client, policy:)
}

pub fn metadata(client: Client) -> Result(Metadata, Failure) {
  provider.snapshot_of(client.provider) |> result.map(fn(s) { s.metadata })
}

// ---------------------------------------------------------------------------
// URLs

pub fn authorization_url(
  client: Client,
  params: AuthorizationParams,
) -> Result(String, Failure) {
  use metadata <- result.try(metadata(client))
  let query =
    [
      #("response_type", "code"),
      #("client_id", client.client_id),
      #("redirect_uri", params.redirect_uri),
      #("scope", string.join(params.scopes, " ")),
      #("state", params.state),
      #("nonce", params.nonce),
      #("code_challenge", secure.s256(params.verifier)),
      #("code_challenge_method", "S256"),
    ]
    |> list.append(case params.response_mode {
      "query" -> []
      mode -> [#("response_mode", mode)]
    })
    |> list.append(params.extension)
  Ok(with_query(metadata.authorization_endpoint, query))
}

pub fn logout_url(
  client: Client,
  id_token_hint id_token_hint: Option(String),
  post_logout_redirect_uri post_logout_redirect_uri: Option(String),
  state state: Option(String),
) -> Result(String, Failure) {
  use metadata <- result.try(metadata(client))
  // The browser carries the ID-token hint there: HTTPS only. Checked at
  // startup too; metadata may change on reload.
  let endpoint =
    metadata.end_session_endpoint
    |> option.map(fn(endpoint) { #(endpoint, secure.https_uri(endpoint)) })
  case endpoint {
    None -> Error(protocol.Policy("endpoint_missing"))
    Some(#(_, False)) -> Error(protocol.Policy("endpoint_insecure"))
    Some(#(endpoint, True)) ->
      [
        option.map(id_token_hint, fn(v) { #("id_token_hint", v) }),
        Some(#("client_id", client.client_id)),
        option.map(post_logout_redirect_uri, fn(v) {
          #("post_logout_redirect_uri", v)
        }),
        option.map(state, fn(v) { #("state", v) }),
      ]
      |> option.values
      |> with_query(endpoint, _)
      |> Ok
  }
}

fn with_query(endpoint: String, query: List(#(String, String))) -> String {
  let separator = case string.contains(endpoint, "?") {
    True -> "&"
    False -> "?"
  }
  endpoint <> separator <> uri.query_to_string(query)
}

// ---------------------------------------------------------------------------
// Token endpoint

pub fn exchange_code(
  client: Client,
  code code: String,
  redirect_uri redirect_uri: String,
  nonce nonce: String,
  verifier verifier: String,
) -> Result(TokenResponse, Failure) {
  use #(snapshot, body) <- result.try(
    token_request(client, [
      #("grant_type", "authorization_code"),
      #("code", code),
      #("redirect_uri", redirect_uri),
      #("code_verifier", verifier),
    ]),
  )
  token_response(client, snapshot, body, Some(nonce))
  |> result.map(sealed_response(client, _))
}

pub fn refresh(
  client: Client,
  refresh_token refresh_token: custody.ForProvider,
) -> protocol.RefreshAnswer {
  // The subject and other continuity rules are checked by Hellhound's custody
  // owner; an absent refreshed ID token is permitted (OIDC Core §12.2).
  case token_request(client, custody.refresh_form(refresh_token)) {
    Error(failure) -> protocol.NothingIssued(failure)
    Ok(#(snapshot, body)) ->
      protocol.Issued(
        brought: custody.brought(
          decode.run(
            body,
            decode.at(["refresh_token"], refresh_token_decoder()),
          )
            |> result.unwrap(None),
          sent: refresh_token,
          lifetime_stated: decode.run(
            body,
            decode.at(["expires_in"], lifetime_decoder()),
          )
            |> result.is_ok,
        ),
        answer: token_response(client, snapshot, body, None)
          |> result.map(sealed_response(client, _)),
      )
  }
}

pub fn client_credentials(
  client: Client,
  scopes: List(String),
) -> Result(protocol.ClientGrant, Failure) {
  let scope = case scopes {
    [] -> []
    scopes -> [#("scope", string.join(scopes, " "))]
  }
  use #(snapshot, body) <- result.try(
    token_request(client, [#("grant_type", "client_credentials"), ..scope]),
  )
  use #(raw, _) <- result.map(token_response(client, snapshot, body, None))
  protocol.ClientGrant(
    access_token: raw.access_token,
    token_type: raw.token_type,
    expires_in: raw.expires_in,
    scopes: raw.scopes,
  )
}

fn token_request(
  client: Client,
  form: List(#(String, String)),
) -> Result(#(provider.Snapshot, Dynamic), Failure) {
  use snapshot <- result.try(provider.snapshot_of(client.provider))
  use endpoint <- result.try(case snapshot.metadata.token_endpoint {
    Some(endpoint) -> Ok(endpoint)
    None -> Error(protocol.Policy("endpoint_missing"))
  })
  use body <- result.try(
    authenticated_post(client, snapshot.metadata, endpoint, form)
    |> provider.json_response
    |> result.map(fn(pair) { pair.0 }),
  )
  Ok(#(snapshot, body))
}

/// POST a form with exactly the configured client authentication.
fn authenticated_post(
  client: Client,
  metadata: Metadata,
  endpoint: String,
  form: List(#(String, String)),
) -> Result(transport.Response, transport.Failure) {
  case client_authentication(client, metadata) {
    Error(Nil) ->
      Error(transport.Failure(transport.NotSent, transport.InvalidRequest))
    Ok(#(extra_form, extra_headers)) ->
      transport.send(
        client.policy,
        transport.Request(
          method: transport.Post,
          url: endpoint,
          headers: [
            #("content-type", "application/x-www-form-urlencoded"),
            #("accept", "application/json"),
            ..extra_headers
          ],
          body: Some(<<uri.query_to_string(list.append(form, extra_form)):utf8>>),
        ),
      )
  }
}

fn client_authentication(
  client: Client,
  metadata: Metadata,
) -> Result(#(List(#(String, String)), List(#(String, String))), Nil) {
  let secret = option.to_result(redacted.reveal(client.credential), Nil)
  case client.method {
    "none" -> Ok(#([#("client_id", client.client_id)], []))
    "client_secret_basic" -> {
      use secret <- result.map(secret)
      // RFC 6749 §2.3.1: form-encode both parts before Base64.
      let credentials =
        uri.percent_encode(client.client_id)
        <> ":"
        <> uri.percent_encode(secret)
      #([], [
        #(
          "authorization",
          "Basic " <> bit_array.base64_encode(<<credentials:utf8>>, True),
        ),
      ])
    }
    "client_secret_post" -> {
      use secret <- result.map(secret)
      #([#("client_id", client.client_id), #("client_secret", secret)], [])
    }
    "client_secret_jwt" | "private_key_jwt" -> {
      use credential <- result.try(secret)
      let key = case client.method {
        "client_secret_jwt" -> jose.SecretKey(credential)
        _ -> jose.PrivateJwk(credential)
      }
      use assertion <- result.map(jose.client_assertion(
        key,
        client.client_id,
        client.issuer,
        client.assertion_algorithms,
        metadata.auth_signing_algorithms,
        secure.random_token(24),
        timestamp.from_unix_seconds(client.clock()),
      ))
      #(
        [
          #("client_id", client.client_id),
          #(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          ),
          #("client_assertion", assertion),
        ],
        [],
      )
    }
    _ -> Error(Nil)
  }
}

fn token_response(
  client: Client,
  snapshot: provider.Snapshot,
  body: Dynamic,
  nonce: Option(String),
) -> Result(#(RawToken, Option(protocol.IdToken)), Failure) {
  use raw <- result.try(
    decode.run(body, raw_token_decoder())
    |> result.replace_error(protocol.Malformed),
  )
  use id_token <- result.try(case raw.id_token {
    None -> Ok(None)
    Some(token) ->
      verify_with_refresh(client, snapshot, fn(keys) {
        jose.verify_id_token(
          token,
          keys,
          expectations(client, nonce, Some(raw.access_token)),
        )
      })
      |> result.map(fn(claims) {
        Some(protocol.IdToken(claims:, payload: custody.payload_text(token)))
      })
  })
  Ok(#(raw, id_token))
}

/// From here on, only custody can open the tokens.
fn sealed_response(
  client: Client,
  response: #(RawToken, Option(protocol.IdToken)),
) -> TokenResponse {
  let #(raw, id_token) = response
  let now = client.clock()
  protocol.TokenResponse(
    tokens: custody.fresh(
      access_token: raw.access_token,
      token_type: raw.token_type,
      expires_at: option.map(raw.expires_in, fn(s) { now + s }),
      refresh_token: raw.refresh_token,
      id_token: raw.id_token,
      scopes: raw.scopes,
    ),
    id_token:,
    scopes: raw.scopes,
  )
}

fn expectations(
  client: Client,
  nonce: Option(String),
  access_token: Option(String),
) -> jose.Expectations {
  jose.Expectations(
    issuer: client.issuer,
    client_id: client.client_id,
    algorithms: client.id_token_algorithms,
    nonce:,
    access_token:,
    now: timestamp.from_unix_seconds(client.clock()),
    tolerance: client.clock_tolerance,
  )
}

/// Verify; on an unknown key, refresh the provider's keys once and retry.
fn verify_with_refresh(
  client: Client,
  snapshot: provider.Snapshot,
  verify: fn(_) -> Result(Dynamic, jose.Rejection),
) -> Result(Dynamic, Failure) {
  let rejected = fn(r: jose.Rejection) {
    protocol.IdTokenInvalid(reason: r.reason, claim: r.claim)
  }
  case verify(snapshot.keys) {
    Ok(claims) -> Ok(claims)
    Error(jose.Rejection(reason: "unknown_key", ..)) ->
      case provider.refresh_keys(client.provider) {
        Ok(refreshed) -> verify(refreshed.keys) |> result.map_error(rejected)
        Error(_) ->
          Error(protocol.IdTokenInvalid(reason: "unknown_key", claim: None))
      }
    Error(rejection) -> Error(rejected(rejection))
  }
}

type RawToken {
  RawToken(
    access_token: String,
    token_type: String,
    expires_in: Option(Int),
    refresh_token: Option(String),
    id_token: Option(String),
    scopes: List(String),
  )
}

/// A lifetime is a non-negative integer (some providers send a string).
fn lifetime_decoder() -> decode.Decoder(Option(Int)) {
  decode.one_of(decode.int, [
    decode.then(decode.string, fn(s) {
      case int.parse(s) {
        Ok(n) -> decode.success(n)
        Error(Nil) -> decode.failure(0, "expires_in")
      }
    }),
  ])
  |> decode.then(fn(n) {
    case n >= 0 {
      True -> decode.success(Some(n))
      False -> decode.failure(None, "expires_in")
    }
  })
}

/// An empty refresh token is none: it must not replace the one in use.
fn refresh_token_decoder() -> decode.Decoder(Option(String)) {
  use token <- decode.map(decode.optional(decode.string))
  case token {
    Some("") -> None
    _ -> token
  }
}

fn raw_token_decoder() -> decode.Decoder(RawToken) {
  let opt_string = decode.optional(decode.string)
  // Hellhound sends access tokens as Bearer tokens only (RFC 6750); a
  // sender-constrained type such as DPoP would be misused.
  let bearer =
    decode.then(decode.string, fn(t) {
      case string.lowercase(t) {
        "bearer" -> decode.success("Bearer")
        _ -> decode.failure("Bearer", "token_type")
      }
    })
  let present =
    decode.then(decode.string, fn(token) {
      case token {
        "" -> decode.failure("", "access_token")
        _ -> decode.success(token)
      }
    })
  use access_token <- decode.field("access_token", present)
  use token_type <- decode.optional_field("token_type", "Bearer", bearer)
  use expires_in <- decode.optional_field(
    "expires_in",
    None,
    lifetime_decoder(),
  )
  use refresh_token <- decode.optional_field(
    "refresh_token",
    None,
    refresh_token_decoder(),
  )
  use id_token <- decode.optional_field("id_token", None, opt_string)
  use scopes <- decode.optional_field("scope", [], scopes_decoder())
  decode.success(RawToken(
    access_token:,
    token_type:,
    expires_in:,
    refresh_token:,
    id_token:,
    scopes:,
  ))
}

// ---------------------------------------------------------------------------
// Userinfo and introspection

pub fn userinfo(
  client: Client,
  access_token access_token: String,
  expected_subject expected_subject: String,
) -> Result(Dynamic, Failure) {
  use snapshot <- result.try(provider.snapshot_of(client.provider))
  use endpoint <- result.try(option.to_result(
    snapshot.metadata.userinfo_endpoint,
    protocol.Policy("endpoint_missing"),
  ))
  let response =
    transport.send(
      client.policy,
      transport.Request(
        method: transport.Get,
        url: endpoint,
        headers: [
          #("authorization", "Bearer " <> access_token),
          #("accept", "application/json, application/jwt"),
        ],
        body: None,
      ),
    )
  use claims <- result.try(case response {
    Ok(r) if r.status == 200 ->
      case list.key_find(r.headers, "content-type") {
        Ok("application/jwt" <> _) ->
          bit_array.to_string(r.body)
          |> result.replace_error(protocol.Malformed)
          |> result.try(fn(token) {
            verify_with_refresh(client, snapshot, fn(keys) {
              jose.verify_userinfo(
                token,
                keys,
                expectations(client, None, None),
              )
            })
          })
        _ -> provider.json_response(Ok(r)) |> result.map(fn(pair) { pair.0 })
      }
    other -> provider.json_response(other) |> result.map(fn(pair) { pair.0 })
  })
  case protocol.string_claim(claims, "sub") {
    Some(sub) if sub == expected_subject -> Ok(claims)
    _ -> Error(protocol.UserinfoSubjectMismatch)
  }
}

pub fn introspect(
  client: Client,
  token: String,
) -> Result(Introspected, Failure) {
  use snapshot <- result.try(provider.snapshot_of(client.provider))
  use endpoint <- result.try(option.to_result(
    snapshot.metadata.introspection_endpoint,
    protocol.Policy("endpoint_missing"),
  ))
  use #(body, _) <- result.try(
    authenticated_post(client, snapshot.metadata, endpoint, [#("token", token)])
    |> provider.json_response,
  )
  decode.run(body, introspection_decoder(body))
  |> result.replace_error(protocol.Malformed)
}

fn introspection_decoder(body: Dynamic) -> decode.Decoder(Introspected) {
  use active <- decode.field("active", decode.bool)
  case active {
    False -> decode.success(protocol.Inactive)
    True -> {
      let opt_string = decode.optional(decode.string)
      let time = decode.optional(protocol.numeric_date())
      let audiences =
        decode.one_of(decode.map(decode.string, list.wrap), [
          decode.list(decode.string),
        ])
      use client_id <- decode.optional_field("client_id", None, opt_string)
      use subject <- decode.optional_field("sub", None, opt_string)
      use username <- decode.optional_field("username", None, opt_string)
      use scopes <- decode.optional_field("scope", [], scopes_decoder())
      use audiences <- decode.optional_field("aud", [], audiences)
      use expires_at <- decode.optional_field("exp", None, time)
      use issued_at <- decode.optional_field("iat", None, time)
      use not_before <- decode.optional_field("nbf", None, time)
      use token_type <- decode.optional_field("token_type", None, opt_string)
      use issuer <- decode.optional_field("iss", None, opt_string)
      decode.success(protocol.Active(
        client_id:,
        subject:,
        username:,
        scopes:,
        audiences:,
        expires_at:,
        issued_at:,
        not_before:,
        token_type:,
        issuer:,
        extra: body,
      ))
    }
  }
}

// ---------------------------------------------------------------------------
// Revocation (RFC 7009)

/// Revoke a token at the provider's revocation endpoint with the
/// configured client authentication. RFC 7009 §2.2: the endpoint answers
/// 200 whether or not the token was valid.
pub fn revoke(
  client: Client,
  token: custody.ForProvider,
) -> Result(Nil, Failure) {
  use snapshot <- result.try(provider.snapshot_of(client.provider))
  use endpoint <- result.try(option.to_result(
    snapshot.metadata.revocation_endpoint,
    protocol.Policy("endpoint_missing"),
  ))
  case
    authenticated_post(
      client,
      snapshot.metadata,
      endpoint,
      custody.revocation_form(token),
    )
  {
    Ok(response) if response.status == 200 -> Ok(Nil)
    Ok(response) ->
      Error(protocol.Endpoint(
        status: response.status,
        error: provider.error_code(response.body),
      ))
    Error(failure) -> Error(provider.transport_failure(failure))
  }
}

// ---------------------------------------------------------------------------
// Access tokens (RFC 9068)

/// Verify a JWT access token against the provider's keys, refreshing them
/// once for an unknown key.
pub fn verify_access_token(
  client: Client,
  token: String,
  expect: jose.AccessExpectations,
) -> Result(Dynamic, Result(jose.Rejection, Failure)) {
  use snapshot <- result.try(
    provider.snapshot_of(client.provider) |> result.map_error(Error),
  )
  case jose.verify_access_token(token, snapshot.keys, expect) {
    Ok(claims) -> Ok(claims)
    Error(jose.Rejection(reason: "unknown_key", ..)) ->
      case provider.refresh_keys(client.provider) {
        Ok(refreshed) ->
          jose.verify_access_token(token, refreshed.keys, expect)
          |> result.map_error(Ok)
        Error(failure) -> Error(Error(failure))
      }
    Error(rejection) -> Error(Ok(rejection))
  }
}

/// `scope` as a space-separated string or a list.
fn scopes_decoder() -> decode.Decoder(List(String)) {
  decode.one_of(
    decode.map(decode.string, fn(s) {
      string.split(s, " ") |> list.filter(fn(x) { x != "" })
    }),
    [decode.list(decode.string)],
  )
}
