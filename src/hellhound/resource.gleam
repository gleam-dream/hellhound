//// Local validation of JWT access tokens (RFC 9068 and issuer profiles), for
//// resource servers.
////
//// A `Validator` checks a bearer token against the issuer's published keys,
//// using the started Hellhound client's key cache (an unknown `kid` refreshes
//// the keys at most once per cooldown, whatever the `kid`), so validation
//// sends no request per token:
////
//// ```gleam
//// let assert Ok(client) = hellhound.new(config.resource_server(issuer:))
//// let assert Ok(Nil) = hellhound.start(client)
//// let validator = resource.new(client, audience: "https://api.example.com")
////
//// case resource.verify(validator, bearer_token) {
////   Ok(claims) -> resource.subject(claims)
////   Error(error) ->
////     case resource.error_kind(error) {
////       resource.Rejected -> todo    // 401, error="invalid_token"
////       resource.WrongAudience -> todo // 401, a valid token for another resource
////       resource.Forbidden -> todo   // 403, error="insufficient_scope"
////       resource.Unavailable -> todo // 503
////     }
//// }
//// ```
////
//// Every check fails closed:
////
//// | Check | Rule | Setter |
//// | --- | --- | --- |
//// | size | at most 8 KiB | |
//// | `alg` | in the configured allowlist; `none` and HMAC are never accepted | `with_algorithms` |
//// | `typ` | one the profile accepts: `at+jwt` (or `application/at+jwt`) under RFC 9068 | `with_profile` |
//// | signature | a key of the issuer's JWKS; the token's `kid` selects it | |
//// | `iss` | exactly the configured issuer | |
//// | `aud` | exactly `[audience]` | `with_audience_policy` |
//// | `exp` | required, strictly in the future | |
//// | `nbf`, `iat` | not later than now plus the clock tolerance; `iat` required | `config.with_clock_tolerance` |
//// | `sub` | required | |
//// | client id | required in the profile's claim: `client_id` under RFC 9068 | `with_profile` |
//// | token id | in the profile's claim, required where the profile says: `jti`, required, under RFC 9068 | `with_profile` |
//// | scopes | every required scope present | `with_required_scopes` |
////
//// The profile says how the issuer shapes its access tokens. The default,
//// `rfc9068()`, follows RFC 9068 §2.2 and §4 exactly; an issuer that does
//// not issue RFC 9068 tokens is named by its own profile:
////
//// | Profile | `typ` | Client id | Token id |
//// | --- | --- | --- | --- |
//// | `rfc9068()` | `at+jwt` | `client_id` | `jti`, required |
//// | `auth0()` (Auth0 token profile) | `JWT` | `azp` | none (`jti` if present) |
//// | `okta()` (custom authorization server) | absent | `cid` | `jti`, required |
//// | `entra_id_v1()` | `JWT` | `appid` | `uti`, optional |
//// | `entra_id_v2()` | `JWT` | `azp` | `uti`, optional |
//// | `custom(..)` | at least one, possibly absent | named | required or optional |
////
//// No profile accepts every `typ` (RFC 8725 §3.11). Where an issuer types
//// its ID tokens as it types its access tokens (`JWT`, or none), the
//// required client claim, which its ID tokens lack, keeps an ID token from
//// passing as an access token (RFC 8725 §3.12).
////
//// ```gleam
//// let validator =
////   resource.new(client, audience: "api://reports")
////   |> resource.with_profile(resource.entra_id_v2())
//// ```
////
//// Local validation cannot see revocation: a JWT access token stays valid
//// until `exp` even after the provider revoked it. A resource server that
//// must refuse a revoked token at once uses introspection
//// (`hellhound.introspect`, the second recipe below); otherwise keep access
//// tokens short-lived. `hellhound/testing.revoke_access_token` shows both
//// sides in a test.
////
//// ## With Relay
////
//// Relay's verifier takes a function from its `BearerToken` and the
//// request's correlation to an attestation. `verifier` builds the
//// validation half; its `on_error` maps a wrong-audience token to Relay's
//// `IssuedForAnotherResource`. Relay's `admit` checks the endpoint scopes
//// itself, so leave `with_required_scopes` unset. The recipe below, and the introspection
//// variant for opaque tokens or immediate revocation, is compiled against
//// Relay by `scripts/relay-recipe` on every gate run:
////
//// ```gleam
//// import gleam/option.{type Option, None, Some}
//// import relay/authorization.{type Attestation, type Verifier}
//// import hellhound
//// import hellhound/resource
////
//// pub type Principal {
////   Principal(subject: String, client_id: Option(String), scopes: List(String))
//// }
////
//// /// Local RFC 9068 validation: no provider request per token. A token for
//// /// another resource gets Relay's "issued for another resource" challenge.
//// pub fn jwt_verifier(validator: resource.Validator(id)) -> Verifier(Principal) {
////   let verify =
////     resource.verifier(
////       validator,
////       authorization.token_value,
////       attest,
////       on_error: refuse,
////     )
////   use token, _correlation <- authorization.verifier("hellhound-jwt")
////   verify(token)
//// }
////
//// fn refuse(kind: resource.ErrorKind) -> authorization.VerificationError {
////   case kind {
////     resource.Rejected | resource.Forbidden -> authorization.BearerRejected
////     resource.WrongAudience -> authorization.IssuedForAnotherResource
////     resource.Unavailable -> authorization.VerifierUnavailable
////   }
//// }
////
//// fn attest(claims: resource.AccessClaims(id)) -> Attestation(Principal) {
////   let scopes = resource.scopes(claims)
////   authorization.attestation(
////     Principal(resource.subject(claims), Some(resource.client_id(claims)), scopes),
////     resource.audiences(claims),
////     scopes,
////   )
//// }
////
//// /// RFC 7662 introspection: one provider request per token, so a revoked
//// /// token is refused at once. The request's correlation tags the provider
//// /// call, so it joins the MCP request in telemetry.
//// pub fn introspection_verifier(client: hellhound.Client) -> Verifier(Principal) {
////   use token, correlation <- authorization.verifier("hellhound-introspection")
////   let client = hellhound.with_correlation(client, correlation)
////   case hellhound.introspect(client, authorization.token_value(token)) {
////     Ok(hellhound.ActiveToken(hellhound.TokenInfo(subject: Some(subject), ..) as info)) ->
////       Ok(authorization.attestation(
////         Principal(subject, info.client_id, info.scopes),
////         info.audiences,
////         info.scopes,
////       ))
////     Ok(hellhound.ActiveToken(hellhound.TokenInfo(subject: None, ..))) ->
////       Error(authorization.VerifierUnmapped)
////     Ok(hellhound.InactiveToken) | Error(hellhound.IntrospectionTokenTooLarge) ->
////       Error(authorization.BearerRejected)
////     Error(hellhound.IntrospectionNotSupported)
////     | Error(hellhound.IntrospectionFailed(_)) ->
////       Error(authorization.VerifierUnavailable)
////   }
//// }
//// ```

import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/time/timestamp.{type Timestamp}
import hellhound.{type Client, type ProviderFailure}
import hellhound/config.{type SigningAlgorithm}
import hellhound/internal/native/client as native
import hellhound/internal/native/jose
import hellhound/internal/protocol
import hellhound/internal/redacted.{type Redacted}

/// The largest token `verify` accepts.
pub const max_token_bytes = 8192

/// How `aud` must name this resource server.
pub type AudiencePolicy {
  /// `aud` is exactly the configured audience: a token issued for several
  /// resource servers is refused, so one of them cannot replay it at
  /// another. The default.
  ExactAudience
  /// `aud` contains the configured audience among others.
  AudienceIncluded
}

/// A header `typ` a profile accepts.
pub type TokenType {
  /// This media type. It is compared as RFC 7515 §4.1.9 says: without
  /// case, with `application/` implied, so `Typed("at+jwt")` also accepts
  /// `application/at+jwt`.
  Typed(String)
  /// A header without `typ`, for an issuer that does not type its access
  /// tokens.
  Untyped
}

/// Where an access token carries its unique id, and whether it must.
/// `id` is what `token_id` returns: `String` when required,
/// `Option(String)` when not. Build it with `required_token_id` or
/// `optional_token_id`.
pub opaque type TokenId(id) {
  TokenId(claim: String, required: Bool, read: fn(Option(String)) -> Option(id))
}

/// A token id every accepted token carries in `claim`.
pub fn required_token_id(claim: String) -> TokenId(String) {
  TokenId(claim:, required: True, read: fn(found) { found })
}

/// A token id in `claim` that an accepted token may lack.
pub fn optional_token_id(claim: String) -> TokenId(Option(String)) {
  TokenId(claim:, required: False, read: Some)
}

/// How an issuer shapes its access tokens: the header `typ` values it
/// sets, the claim that names the client, and the claim that holds the
/// token id. `id` is what `token_id` returns. A profile accepts at least
/// one `typ`, so "any type" cannot be expressed (RFC 8725 §3.11).
pub opaque type Profile(id) {
  Profile(
    types: List(Option(String)),
    client_id_claim: String,
    token_id: TokenId(id),
  )
}

/// RFC 9068, the default: `typ` `at+jwt` (or `application/at+jwt`), and
/// the required `client_id` and `jti` (§2.2). `azp` does not stand in for
/// `client_id`.
pub fn rfc9068() -> Profile(String) {
  custom(
    accept: Typed("at+jwt"),
    or: [],
    client_id: "client_id",
    token_id: required_token_id("jti"),
  )
}

/// Auth0's default access-token profile ("Auth0 token profile"): `typ`
/// `JWT`, the client in `azp`, and no `jti`, so `token_id` is `None`. An
/// API set to Auth0's "RFC 9068 token profile" uses `rfc9068()` instead.
/// An Auth0 access token that also names the userinfo endpoint has two
/// audiences; accept it with `AudienceIncluded`.
pub fn auth0() -> Profile(Option(String)) {
  custom(
    accept: Typed("JWT"),
    or: [],
    client_id: "azp",
    token_id: optional_token_id("jti"),
  )
}

/// Okta custom authorization servers: no `typ` header, the client in
/// `cid`, and the required `jti`. Okta's org authorization server sets a
/// `typ` and documents its access tokens as subject to change and not for
/// local validation; use introspection for those.
pub fn okta() -> Profile(String) {
  custom(
    accept: Untyped,
    or: [],
    client_id: "cid",
    token_id: required_token_id("jti"),
  )
}

/// Microsoft Entra ID v1.0 access tokens: `typ` `JWT`, the client in
/// `appid`, and the token id in `uti`, which Entra does not promise in
/// every token.
pub fn entra_id_v1() -> Profile(Option(String)) {
  custom(
    accept: Typed("JWT"),
    or: [],
    client_id: "appid",
    token_id: optional_token_id("uti"),
  )
}

/// Microsoft Entra ID v2.0 access tokens: `typ` `JWT`, the client in
/// `azp`, and the token id in `uti`, which Entra does not promise in every
/// token.
pub fn entra_id_v2() -> Profile(Option(String)) {
  custom(
    accept: Typed("JWT"),
    or: [],
    client_id: "azp",
    token_id: optional_token_id("uti"),
  )
}

/// A profile for another issuer: the `typ` values it accepts (at least
/// `accept`), the claim naming the client, which every accepted token
/// must carry, and where the token id is. Check the issuer's own token
/// documentation for each. When the issuer types its ID tokens as it types
/// its access tokens, choose a client claim its ID tokens lack, so an ID
/// token cannot pass as an access token (RFC 8725 §3.12).
pub fn custom(
  accept first: TokenType,
  or more: List(TokenType),
  client_id client_id_claim: String,
  token_id token_id: TokenId(id),
) -> Profile(id) {
  Profile(
    types: list.map([first, ..more], fn(typ) {
      case typ {
        Typed(typ) -> Some(jose.media_type(typ))
        Untyped -> None
      }
    }),
    client_id_claim:,
    token_id:,
  )
}

/// A validator for one audience under one profile. Build it with `new`
/// and the setters. `id` is what `token_id` returns for its claims.
pub opaque type Validator(id) {
  Validator(
    client: Client,
    audience: String,
    audience_policy: AudiencePolicy,
    algorithms: List(String),
    profile: Profile(id),
    required_scopes: List(String),
  )
}

/// A validator for tokens issued by the client's issuer for `audience`,
/// under the `rfc9068()` profile. The algorithm allowlist starts from the
/// client's configured signing algorithms (default RS256, PS256, ES256,
/// EdDSA).
pub fn new(client: Client, audience audience: String) -> Validator(String) {
  Validator(
    client:,
    audience:,
    audience_policy: ExactAudience,
    algorithms: client.settings.signing_algorithms,
    profile: rfc9068(),
    required_scopes: [],
  )
}

pub fn with_audience_policy(
  validator: Validator(id),
  policy: AudiencePolicy,
) -> Validator(id) {
  Validator(..validator, audience_policy: policy)
}

/// The signing algorithms accepted. `none` and HMAC algorithms are not
/// representable, so a token cannot switch a public key into a shared
/// secret.
pub fn with_algorithms(
  validator: Validator(id),
  algorithms: List(SigningAlgorithm),
) -> Validator(id) {
  Validator(..validator, algorithms: list.map(algorithms, algorithm_name))
}

/// Scopes every accepted token must carry (`scope` or `scp`, each either
/// space-separated or a list).
pub fn with_required_scopes(
  validator: Validator(id),
  scopes: List(String),
) -> Validator(id) {
  Validator(..validator, required_scopes: scopes)
}

/// The issuer's access-token profile, in place of `rfc9068()`. Choose the
/// issuer's own profile, or the RFC 9068 one where the issuer offers it.
pub fn with_profile(
  validator: Validator(a),
  profile: Profile(id),
) -> Validator(id) {
  let Validator(
    client:,
    audience:,
    audience_policy:,
    algorithms:,
    required_scopes:,
    profile: _,
  ) = validator
  Validator(
    client:,
    audience:,
    audience_policy:,
    algorithms:,
    profile:,
    required_scopes:,
  )
}

/// Verified access-token claims. Built only by `verify`. `id` is the
/// profile's token-id type.
pub opaque type AccessClaims(id) {
  AccessClaims(
    issuer: String,
    subject: String,
    client_id: String,
    audiences: List(String),
    scopes: List(String),
    expires_at: Timestamp,
    issued_at: Timestamp,
    token_id: id,
    claims: Redacted(Dynamic),
  )
}

pub fn issuer(claims: AccessClaims(id)) -> String {
  claims.issuer
}

pub fn subject(claims: AccessClaims(id)) -> String {
  claims.subject
}

/// The client the token was issued to, from the profile's client claim
/// (`client_id` under RFC 9068).
pub fn client_id(claims: AccessClaims(id)) -> String {
  claims.client_id
}

pub fn audiences(claims: AccessClaims(id)) -> List(String) {
  claims.audiences
}

pub fn scopes(claims: AccessClaims(id)) -> List(String) {
  claims.scopes
}

pub fn expires_at(claims: AccessClaims(id)) -> Timestamp {
  claims.expires_at
}

pub fn issued_at(claims: AccessClaims(id)) -> Timestamp {
  claims.issued_at
}

/// The token's unique id, from the profile's token-id claim (`jti` under
/// RFC 9068): a `String` where the profile requires one, an `Option`
/// where the issuer does not promise one.
pub fn token_id(claims: AccessClaims(id)) -> id {
  claims.token_id
}

/// Decode the verified claims into a caller-owned type.
pub fn decode_claims(
  claims: AccessClaims(id),
  decoder: decode.Decoder(a),
) -> Result(a, List(decode.DecodeError)) {
  decode.run(redacted.reveal(claims.claims), decoder)
}

/// Why a token was not accepted. May gain variants; branch on
/// `error_kind`.
pub type TokenError {
  /// Empty, or longer than `max_token_bytes`.
  TokenTooLarge
  /// Not a compact JWS (an encrypted token is refused too).
  TokenMalformed
  /// The header `typ` is not one the profile accepts.
  TokenTypeInvalid
  /// `alg: none`.
  UnsignedToken
  /// `alg` is outside the allowlist (including any HMAC algorithm).
  AlgorithmNotAllowed
  /// No key of the issuer verifies this `kid`, even after refreshing keys.
  UnknownSigningKey
  BadSignature
  IssuerMismatch
  AudienceMismatch
  TokenExpired
  /// `nbf` or `iat` is in the future beyond the clock tolerance.
  TokenNotYetValid
  MissingClaim(String)
  /// The token is valid but lacks these required scopes.
  InsufficientScope(missing: List(String))
  /// The issuer's keys are not loaded or could not be fetched.
  KeysUnavailable(ProviderFailure)
}

/// How a resource server answers a token error (RFC 6750 §3.1).
pub type ErrorKind {
  /// 401 with `error="invalid_token"`.
  Rejected
  /// 401 with `error="invalid_token"`, for a token that passed every other
  /// check but names another resource (`AudienceMismatch`). Distinct so a
  /// framework can say so (Relay's `IssuedForAnotherResource`); answer it
  /// as `Rejected` where it cannot.
  WrongAudience
  /// 403 with `error="insufficient_scope"`.
  Forbidden
  /// 503: the keys are unavailable; nothing about the token was decided.
  Unavailable
}

pub fn error_kind(error: TokenError) -> ErrorKind {
  case error {
    AudienceMismatch -> WrongAudience
    InsufficientScope(_) -> Forbidden
    KeysUnavailable(_) -> Unavailable
    _ -> Rejected
  }
}

pub fn describe_error(error: TokenError) -> String {
  case error {
    TokenTooLarge -> "the token is empty or larger than 8 KiB"
    TokenMalformed -> "the token is not a signed JWT"
    TokenTypeInvalid -> "the token type is not one the profile accepts"
    UnsignedToken -> "the token is unsigned (alg none)"
    AlgorithmNotAllowed -> "the token's algorithm is not allowed"
    UnknownSigningKey -> "no issuer key matches the token"
    BadSignature -> "the token's signature does not verify"
    IssuerMismatch -> "the token was issued by another issuer"
    AudienceMismatch -> "the token was issued for another audience"
    TokenExpired -> "the token expired"
    TokenNotYetValid -> "the token is not valid yet"
    MissingClaim(claim) -> "the token has no " <> claim <> " claim"
    InsufficientScope(missing) ->
      "the token lacks the scopes " <> string.join(missing, " ")
    KeysUnavailable(_) -> "the issuer's keys are unavailable"
  }
}

/// Verify a bearer token (the value after `Bearer `).
pub fn verify(
  validator: Validator(id),
  token: String,
) -> Result(AccessClaims(id), TokenError) {
  let size = bit_array.byte_size(bit_array.from_string(token))
  use _ <- result.try(case size == 0 || size > max_token_bytes {
    True -> Error(TokenTooLarge)
    False -> Ok(Nil)
  })
  let settings = validator.client.settings
  let profile = validator.profile
  let expect =
    jose.AccessExpectations(
      issuer: settings.issuer,
      audience: validator.audience,
      exact_audience: validator.audience_policy == ExactAudience,
      algorithms: validator.algorithms,
      token_types: profile.types,
      required_claims: case profile.token_id.required {
        True -> [profile.client_id_claim, profile.token_id.claim]
        False -> [profile.client_id_claim]
      },
      now: timestamp.from_unix_seconds(settings.clock()),
      tolerance: settings.clock_tolerance_seconds,
    )
  use claims <- result.try(
    native.verify_access_token(validator.client.backend, token, expect)
    |> result.map_error(fn(error) {
      case error {
        Ok(rejection) -> token_error(rejection)
        Error(failure) -> KeysUnavailable(hellhound_failure(failure))
      }
    }),
  )
  let scopes = token_scopes(claims)
  use _ <- result.try(
    case
      list.filter(validator.required_scopes, fn(s) { !list.contains(scopes, s) })
    {
      [] -> Ok(Nil)
      missing -> Error(InsufficientScope(missing))
    },
  )
  let string_claim = fn(name) { protocol.string_claim(claims, name) }
  let time = fn(name) {
    protocol.int_claim(claims, name)
    |> option.map(timestamp.from_unix_seconds)
  }
  use expires_at <- result.try(option.to_result(
    time("exp"),
    MissingClaim("exp"),
  ))
  use issued_at <- result.try(option.to_result(time("iat"), MissingClaim("iat")))
  use subject <- result.try(option.to_result(
    string_claim("sub"),
    MissingClaim("sub"),
  ))
  use client_id <- result.try(option.to_result(
    string_claim(profile.client_id_claim),
    MissingClaim(profile.client_id_claim),
  ))
  use token_id <- result.try(option.to_result(
    profile.token_id.read(string_claim(profile.token_id.claim)),
    MissingClaim(profile.token_id.claim),
  ))
  Ok(AccessClaims(
    issuer: settings.issuer,
    subject:,
    client_id:,
    audiences: protocol.audiences(claims),
    scopes:,
    expires_at:,
    issued_at:,
    token_id:,
    claims: redacted.new(claims),
  ))
}

/// A verification function for a framework that hands its own token type
/// to a verifier (such as Relay's `authorization.verifier`): `token_value`
/// reads the raw token, `accept` builds the framework's result from the
/// claims, and `on_error` maps the answer for a refused token to the
/// framework's error. Matching on `ErrorKind` is exhaustive, so a 503 cannot
/// be swapped with a 401 by position, and a framework that has a variant for
/// a token issued for another resource (`WrongAudience`) or for a missing
/// scope (`Forbidden`) can use it:
///
/// ```gleam
/// fn refuse(kind: resource.ErrorKind) -> authorization.VerificationError {
///   case kind {
///     resource.Rejected | resource.Forbidden -> authorization.BearerRejected
///     resource.WrongAudience -> authorization.IssuedForAnotherResource
///     resource.Unavailable -> authorization.VerifierUnavailable
///   }
/// }
/// ```
///
/// Relay has no 403 variant for a verifier, so leave `with_required_scopes`
/// unset and let its `admit` check scopes (403).
pub fn verifier(
  validator: Validator(id),
  token_value: fn(token) -> String,
  accept: fn(AccessClaims(id)) -> a,
  on_error on_error: fn(ErrorKind) -> e,
) -> fn(token) -> Result(a, e) {
  fn(token) {
    case verify(validator, token_value(token)) {
      Ok(claims) -> Ok(accept(claims))
      Error(error) -> Error(on_error(error_kind(error)))
    }
  }
}

fn token_scopes(claims: Dynamic) -> List(String) {
  let spaced = fn(claim) {
    decode.at([claim], decode.string)
    |> decode.map(fn(s) {
      string.split(s, " ") |> list.filter(fn(x) { x != "" })
    })
  }
  let listed = fn(claim) { decode.at([claim], decode.list(decode.string)) }
  decode.run(
    claims,
    decode.one_of(spaced("scope"), [
      listed("scope"),
      spaced("scp"),
      listed("scp"),
    ]),
  )
  |> result.unwrap([])
}

fn token_error(rejection: jose.Rejection) -> TokenError {
  case rejection.reason {
    "alg_none" -> UnsignedToken
    "unsupported_algorithm" -> AlgorithmNotAllowed
    "token_type" -> TokenTypeInvalid
    "unknown_key" -> UnknownSigningKey
    "bad_signature" -> BadSignature
    "issuer_mismatch" -> IssuerMismatch
    "audience_mismatch" -> AudienceMismatch
    "expired" -> TokenExpired
    "not_yet_valid" -> TokenNotYetValid
    "missing_claim" -> MissingClaim(option.unwrap(rejection.claim, "other"))
    _ -> TokenMalformed
  }
}

fn hellhound_failure(failure: protocol.Failure) -> ProviderFailure {
  case failure {
    protocol.NotReady -> hellhound.ProviderNotReady
    _ -> hellhound.UnclassifiedBackendFailure
  }
}

fn algorithm_name(algorithm: SigningAlgorithm) -> String {
  case algorithm {
    config.Rs256 -> "RS256"
    config.Rs384 -> "RS384"
    config.Rs512 -> "RS512"
    config.Ps256 -> "PS256"
    config.Ps384 -> "PS384"
    config.Ps512 -> "PS512"
    config.Es256 -> "ES256"
    config.Es384 -> "ES384"
    config.Es512 -> "ES512"
    config.EdDsa -> "EdDSA"
  }
}
