//// Local access-token validation (RFC 9068) against the public test
//// provider: every check fails closed.

import exception
import gleam/dynamic/decode
import gleam/erlang/atom
import gleam/erlang/process
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor as supervisor
import gleam/result
import gleam/time/duration
import hellhound
import hellhound/config
import hellhound/resource
import hellhound/telemetry
import hellhound/testing
import sinal

const audience = "https://api.example.test"

fn started() -> #(
  testing.Provider,
  hellhound.Client,
  resource.Validator(String),
) {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  let assert Ok(client) =
    hellhound.new(
      config.resource_server(issuer: testing.issuer(provider))
      |> testing.trusting(provider),
    )
  let assert Ok(Nil) = hellhound.start(client)
  #(provider, client, resource.new(client, audience:))
}

fn token(provider: testing.Provider) -> testing.TokenSpec {
  let _ = provider
  testing.access_token("ada")
  |> testing.with_audiences([audience])
  |> testing.with_scopes(["read", "write"])
}

fn stop(provider: testing.Provider, client: hellhound.Client) -> Nil {
  hellhound.stop(client)
  testing.stop_provider(provider)
}

pub fn valid_token_yields_typed_claims_test() {
  let #(provider, client, validator) = started()
  let raw = testing.issue_access_token(provider, token(provider))
  let assert Ok(claims) = resource.verify(validator, raw)
  assert resource.subject(claims) == "ada"
  assert resource.issuer(claims) == testing.issuer(provider)
  assert resource.audiences(claims) == [audience]
  assert resource.scopes(claims) == ["read", "write"]
  assert resource.client_id(claims) == testing.client_id(provider)
  assert resource.token_id(claims) != ""
  let assert Ok("ada") =
    resource.decode_claims(claims, decode.at(["sub"], decode.string))
  stop(provider, client)
}

pub fn every_rejection_is_typed_test() {
  let #(provider, client, validator) = started()
  let verify = fn(spec) {
    resource.verify(validator, testing.issue_access_token(provider, spec))
  }
  assert verify(token(provider) |> testing.with_ttl(duration.seconds(-10)))
    == Error(resource.TokenExpired)
  assert verify(token(provider) |> testing.with_audiences(["https://other"]))
    == Error(resource.AudienceMismatch)
  // Exact audience by default: a token for two resource servers is refused.
  assert verify(
      token(provider) |> testing.with_audiences([audience, "https://other"]),
    )
    == Error(resource.AudienceMismatch)
  assert verify(token(provider) |> testing.with_issuer("https://evil.test"))
    == Error(resource.IssuerMismatch)
  assert verify(token(provider) |> testing.forged(testing.UnsignedToken))
    == Error(resource.UnsignedToken)
  assert verify(token(provider) |> testing.forged(testing.HmacWithPublicKey))
    == Error(resource.AlgorithmNotAllowed)
  assert verify(token(provider) |> testing.forged(testing.UnknownKey))
    == Error(resource.UnknownSigningKey)
  assert verify(token(provider) |> testing.with_token_type(Some("JWT")))
    == Error(resource.TokenTypeInvalid)
  assert verify(token(provider) |> testing.with_token_type(None))
    == Error(resource.TokenTypeInvalid)
  assert resource.verify(validator, "") == Error(resource.TokenTooLarge)
  assert resource.verify(validator, "not.a.jwt")
    == Error(resource.TokenMalformed)
  assert resource.error_kind(resource.TokenExpired) == resource.Rejected
  stop(provider, client)
}

pub fn audience_policy_can_be_relaxed_explicitly_test() {
  let #(provider, client, validator) = started()
  let two =
    testing.issue_access_token(
      provider,
      token(provider) |> testing.with_audiences([audience, "https://other"]),
    )
  let assert Ok(_) =
    resource.verify(
      resource.with_audience_policy(validator, resource.AudienceIncluded),
      two,
    )
  stop(provider, client)
}

/// RFC 9068 §4 accepts `at+jwt` and `application/at+jwt`, compared as media
/// types (RFC 7515 §4.1.9): case-insensitively, `application/` implied.
pub fn rfc9068_type_is_compared_as_a_media_type_test() {
  let #(provider, client, validator) = started()
  let verify = fn(typ) {
    resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        token(provider) |> testing.with_token_type(Some(typ)),
      ),
    )
  }
  let assert Ok(_) = verify("at+jwt")
  let assert Ok(_) = verify("application/at+jwt")
  let assert Ok(_) = verify("AT+JWT")
  assert verify("jwt") == Error(resource.TokenTypeInvalid)
  assert verify("application/jwt+at") == Error(resource.TokenTypeInvalid)
  stop(provider, client)
}

/// RFC 9068 §2.2 requires `client_id` and `jti`; `azp` does not stand in
/// for `client_id`.
pub fn rfc9068_requires_client_id_and_jti_test() {
  let #(provider, client, validator) = started()
  let verify = fn(spec) {
    resource.verify(validator, testing.issue_access_token(provider, spec))
  }
  assert verify(token(provider) |> testing.with_client_claim(None))
    == Error(resource.MissingClaim("client_id"))
  assert verify(token(provider) |> testing.with_client_claim(Some("azp")))
    == Error(resource.MissingClaim("client_id"))
  assert verify(token(provider) |> testing.with_token_id_claim(None))
    == Error(resource.MissingClaim("jti"))
  // A missing claim is a fault of the token: it outranks the audience.
  assert verify(
      token(provider)
      |> testing.with_client_claim(None)
      |> testing.with_audiences(["https://other"]),
    )
    == Error(resource.MissingClaim("client_id"))
  stop(provider, client)
}

/// An ID token of the same issuer, verified by a resource server whose
/// audience is the client id (one registration serving as both client and
/// API), is refused under every profile.
pub fn every_profile_refuses_an_id_token_test() {
  let #(provider, client, _) = started()
  let typed = testing.issue_id_token(provider, "ada", token_type: Some("JWT"))
  let untyped = testing.issue_id_token(provider, "ada", token_type: None)
  assert own_audience(provider, client, resource.rfc9068(), typed)
    == Error(resource.TokenTypeInvalid)
  assert own_audience(provider, client, resource.auth0(), typed)
    == Error(resource.MissingClaim("azp"))
  assert own_audience(provider, client, resource.entra_id_v1(), typed)
    == Error(resource.MissingClaim("appid"))
  assert own_audience(provider, client, resource.entra_id_v2(), typed)
    == Error(resource.MissingClaim("azp"))
  assert own_audience(provider, client, resource.okta(), untyped)
    == Error(resource.MissingClaim("cid"))
  stop(provider, client)
}

/// Verify under `profile` with the client id as the audience.
fn own_audience(
  provider: testing.Provider,
  client: hellhound.Client,
  profile: resource.Profile(id),
  token: String,
) -> Result(Nil, resource.TokenError) {
  resource.new(client, audience: testing.client_id(provider))
  |> resource.with_profile(profile)
  |> resource.verify(token)
  |> result.replace(Nil)
}

/// Auth0's default token profile: `typ` `JWT`, the client in `azp`, no
/// `jti`.
pub fn auth0_profile_accepts_auth0_tokens_test() {
  let #(provider, client, validator) = started()
  let validator = resource.with_profile(validator, resource.auth0())
  let shaped =
    token(provider)
    |> testing.with_token_type(Some("JWT"))
    |> testing.with_client_claim(Some("azp"))
    |> testing.with_token_id_claim(None)
  let assert Ok(claims) =
    resource.verify(validator, testing.issue_access_token(provider, shaped))
  assert resource.client_id(claims) == testing.client_id(provider)
  assert resource.token_id(claims) == None
  // An RFC 9068 token is another profile's: Auth0 issues one or the other.
  assert resource.verify(
      validator,
      testing.issue_access_token(provider, token(provider)),
    )
    == Error(resource.TokenTypeInvalid)
  stop(provider, client)
}

/// Okta custom authorization servers: no `typ`, the client in `cid`, a
/// required `jti`.
pub fn okta_profile_accepts_okta_tokens_test() {
  let #(provider, client, validator) = started()
  let validator = resource.with_profile(validator, resource.okta())
  let shaped =
    token(provider)
    |> testing.with_token_type(None)
    |> testing.with_client_claim(Some("cid"))
  let assert Ok(claims) =
    resource.verify(validator, testing.issue_access_token(provider, shaped))
  assert resource.client_id(claims) == testing.client_id(provider)
  assert resource.token_id(claims) != ""
  assert resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        shaped |> testing.with_token_id_claim(None),
      ),
    )
    == Error(resource.MissingClaim("jti"))
  assert resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        shaped |> testing.with_token_type(Some("JWT")),
      ),
    )
    == Error(resource.TokenTypeInvalid)
  stop(provider, client)
}

/// Microsoft Entra ID: `typ` `JWT`, the client in `appid` (v1.0) or `azp`
/// (v2.0), the token id in `uti`.
pub fn entra_id_profiles_accept_entra_tokens_test() {
  let #(provider, client, validator) = started()
  let shaped = fn(client_claim) {
    token(provider)
    |> testing.with_token_type(Some("JWT"))
    |> testing.with_client_claim(Some(client_claim))
    |> testing.with_token_id_claim(Some("uti"))
  }
  let v1 = resource.with_profile(validator, resource.entra_id_v1())
  let v2 = resource.with_profile(validator, resource.entra_id_v2())
  let assert Ok(claims) =
    resource.verify(v1, testing.issue_access_token(provider, shaped("appid")))
  assert resource.client_id(claims) == testing.client_id(provider)
  let assert Some(_) = resource.token_id(claims)
  let assert Ok(claims) =
    resource.verify(v2, testing.issue_access_token(provider, shaped("azp")))
  assert resource.client_id(claims) == testing.client_id(provider)
  let assert Some(_) = resource.token_id(claims)
  // v1.0 and v2.0 name the client differently.
  assert resource.verify(
      v1,
      testing.issue_access_token(provider, shaped("azp")),
    )
    == Error(resource.MissingClaim("appid"))
  // `uti` may be absent.
  let assert Ok(claims) =
    resource.verify(
      v2,
      testing.issue_access_token(
        provider,
        shaped("azp") |> testing.with_token_id_claim(None),
      ),
    )
  assert resource.token_id(claims) == None
  stop(provider, client)
}

/// Entra ID puts delegated scopes in `scp` as one space-separated string.
pub fn entra_id_scopes_are_read_from_a_spaced_scp_test() {
  let #(provider, client, validator) = started()
  let validator =
    resource.with_profile(validator, resource.entra_id_v2())
    |> resource.with_required_scopes(["read"])
  let raw =
    testing.issue_access_token(
      provider,
      token(provider)
        |> testing.with_token_type(Some("JWT"))
        |> testing.with_client_claim(Some("azp"))
        |> testing.with_token_id_claim(Some("uti"))
        |> testing.with_scope_claim("scp"),
    )
  let assert Ok(claims) = resource.verify(validator, raw)
  assert resource.scopes(claims) == ["read", "write"]
  stop(provider, client)
}

/// A custom profile names at least one accepted type, which may be an
/// absent header.
pub fn custom_profile_accepts_only_its_types_test() {
  let #(provider, client, validator) = started()
  let profile =
    resource.custom(
      accept: resource.Typed("JWT"),
      or: [resource.Untyped],
      client_id: "client_id",
      token_id: resource.required_token_id("jti"),
    )
  let validator = resource.with_profile(validator, profile)
  let verify = fn(typ) {
    resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        token(provider) |> testing.with_token_type(typ),
      ),
    )
  }
  let assert Ok(claims) = verify(Some("JWT"))
  assert resource.token_id(claims) != ""
  let assert Ok(_) = verify(Some("application/jwt"))
  let assert Ok(_) = verify(None)
  assert verify(Some("at+jwt")) == Error(resource.TokenTypeInvalid)
  let optional =
    resource.custom(
      accept: resource.Typed("at+jwt"),
      or: [],
      client_id: "client_id",
      token_id: resource.optional_token_id("jti"),
    )
  let assert Ok(claims) =
    resource.verify(
      resource.with_profile(validator, optional),
      testing.issue_access_token(
        provider,
        token(provider) |> testing.with_token_id_claim(None),
      ),
    )
  assert resource.token_id(claims) == None
  stop(provider, client)
}

pub fn required_scopes_are_forbidden_not_rejected_test() {
  let #(provider, client, validator) = started()
  let raw = testing.issue_access_token(provider, token(provider))
  let strict = resource.with_required_scopes(validator, ["read", "admin"])
  let assert Error(resource.InsufficientScope(missing: ["admin"]) as error) =
    resource.verify(strict, raw)
  assert resource.error_kind(error) == resource.Forbidden
  stop(provider, client)
}

pub fn rotated_key_is_fetched_once_test() {
  let #(provider, client, validator) = started()
  let before = testing.requests(provider).keys
  testing.rotate_signing_key(provider)
  let raw = testing.issue_access_token(provider, token(provider))
  let assert Ok(_) = resource.verify(validator, raw)
  let assert Ok(_) = resource.verify(validator, raw)
  assert testing.requests(provider).keys == before + 1
  stop(provider, client)
}

pub fn algorithm_allowlist_is_enforced_test() {
  let #(provider, client, validator) = started()
  let raw = testing.issue_access_token(provider, token(provider))
  let rsa_only = resource.with_algorithms(validator, [config.Rs256])
  assert resource.verify(rsa_only, raw) == Error(resource.AlgorithmNotAllowed)
  stop(provider, client)
}

pub fn relay_style_verifier_maps_every_kind_test() {
  let #(provider, client, validator) = started()
  let verify =
    resource.verifier(
      resource.with_required_scopes(validator, ["admin"]),
      fn(wrapped: #(String)) { wrapped.0 },
      resource.subject,
      on_error: fn(kind) {
        case kind {
          resource.Rejected -> "rejected"
          resource.WrongAudience -> "wrong audience"
          resource.Forbidden -> "forbidden"
          resource.Unavailable -> "unavailable"
        }
      },
    )
  let issue = fn(spec) { #(testing.issue_access_token(provider, spec)) }
  let admin = token(provider) |> testing.with_scopes(["admin"])
  assert verify(issue(admin)) == Ok("ada")
  assert verify(#("garbage")) == Error("rejected")
  assert verify(issue(token(provider))) == Error("forbidden")
  assert verify(issue(testing.with_audiences(admin, ["https://other"])))
    == Error("wrong audience")
  stop(provider, client)
}

/// Without loaded keys nothing about the token is decided: the error is
/// `Unavailable` (503), not a rejection.
pub fn keys_unavailable_is_not_a_rejection_test() {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  let token =
    testing.issue_access_token(
      provider,
      testing.access_token("ada") |> testing.with_audiences([audience]),
    )
  // A client whose issuer is not reachable: supervised, it never discovers.
  let assert Ok(client) =
    hellhound.new(
      config.resource_server(issuer: "https://localhost:1")
      |> config.with_destinations(config.AllowLoopbackForTesting),
    )
  let discovery = process.new_subject()
  let observer =
    sinal.observe(telemetry.http_request(), fn(_, event) {
      case event.path, event.outcome {
        "/.well-known/openid-configuration",
          telemetry.Failed(telemetry.NotSent, telemetry.ConnectionRefused)
        -> process.send(discovery, process.self())
        _, _ -> Nil
      }
    })
  use <- exception.defer(fn() {
    let assert Ok(Nil) = sinal.detach(observer)
  })
  let assert Ok(actor.Started(pid: supervisor, ..)) =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.add(hellhound.supervised(client))
    |> supervisor.start
  // Stop the owning supervisor; stopping only its client would restart it.
  use <- exception.defer(fn() {
    let monitor = process.monitor(supervisor)
    process.unlink(supervisor)
    process.send_abnormal_exit(supervisor, atom.create("shutdown"))
    let assert Ok(_) =
      process.new_selector()
      |> process.select_specific_monitor(monitor, fn(down) { down })
      |> process.selector_receive(5000)
    assert process.named(client.names.supervisor) == Error(Nil)
  })
  // Settle the observed discovery attempt before stopping its owning tree.
  let assert Ok(worker) = process.receive(discovery, 5000)
  let monitor = process.monitor(worker)
  let assert Ok(_) =
    process.new_selector()
    |> process.select_specific_monitor(monitor, fn(down) { down })
    |> process.selector_receive(5000)
  let validator = resource.new(client, audience:)
  let assert Error(error) = resource.verify(validator, token)
  assert error == resource.KeysUnavailable(hellhound.ProviderNotReady)
  assert resource.error_kind(error) == resource.Unavailable
  testing.stop_provider(provider)
}

/// `AudienceMismatch` means everything else passed: the token is valid but
/// names another resource. Any other fault comes first.
pub fn a_wrong_audience_is_reported_only_for_an_otherwise_valid_token_test() {
  let #(provider, client, validator) = started()
  let verify = fn(spec) {
    resource.verify(validator, testing.issue_access_token(provider, spec))
  }
  let wrong = testing.with_audiences(token(provider), ["https://other"])
  assert verify(wrong) == Error(resource.AudienceMismatch)
  assert resource.error_kind(resource.AudienceMismatch)
    == resource.WrongAudience
  assert verify(wrong |> testing.with_ttl(duration.seconds(-10)))
    == Error(resource.TokenExpired)
  assert verify(wrong |> testing.with_issuer("https://evil.test"))
    == Error(resource.IssuerMismatch)
  assert verify(wrong |> testing.forged(testing.UnsignedToken))
    == Error(resource.UnsignedToken)
  assert verify(wrong |> testing.forged(testing.HmacWithPublicKey))
    == Error(resource.AlgorithmNotAllowed)
  assert verify(wrong |> testing.forged(testing.UnknownKey))
    == Error(resource.UnknownSigningKey)
  assert verify(wrong |> testing.with_token_type(None))
    == Error(resource.TokenTypeInvalid)
  stop(provider, client)
}
