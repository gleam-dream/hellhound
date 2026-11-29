//// Usage: validate bearer tokens in a resource server.
////
//// `hellhound/resource` validates JWT access tokens locally with the
//// issuer's cached keys: algorithm allowlist (`none` and HMAC cannot be
//// represented), the profile's `typ` and claims (RFC 9068 by default: `typ`
//// `at+jwt`, required `client_id` and `jti`), exact `iss`, exact audience,
//// strict `exp`, `nbf` and `iat` within the clock tolerance, and required
//// scopes. An issuer that does not issue RFC 9068 tokens is named by its
//// profile.
//// `hellhound.introspect` (RFC 7662) is the alternative for opaque tokens or
//// immediate revocation. The Relay admission recipes for both are in the
//// README and compiled by `scripts/relay-recipe`.

import gleam/option.{type Option, None, Some}
import gleam/result
import hellhound
import hellhound/config
import hellhound/resource
import hellhound/testing

// snips-start: resource-server
pub fn start(
  issuer: String,
) -> Result(
  #(hellhound.Client, resource.Validator(String)),
  hellhound.StartError,
) {
  let assert Ok(client) = hellhound.new(config.resource_server(issuer:))
  use Nil <- result.map(hellhound.start(client))
  #(client, resource.new(client, audience: "https://api.example.com"))
}

/// Microsoft Entra ID v2.0 types its access tokens `JWT`, names the client in
/// `azp` and does not promise a token id, so `token_id` is an `Option`.
pub fn entra_validator(
  client: hellhound.Client,
) -> resource.Validator(Option(String)) {
  resource.new(client, audience: "https://api.example.com")
  |> resource.with_profile(resource.entra_id_v2())
}

/// The HTTP status a failed token earns: 401, 403 or 503. A token issued for
/// another resource is answered as a rejected one here.
pub fn status(validator: resource.Validator(id), bearer: String) -> Int {
  case resource.verify(validator, bearer) {
    Ok(_claims) -> 200
    Error(error) ->
      case resource.error_kind(error) {
        resource.Rejected | resource.WrongAudience -> 401
        resource.Forbidden -> 403
        resource.Unavailable -> 503
      }
  }
}

// snips-end: resource-server

/// Local validation accepts and refuses by audience and scope; introspection
/// refuses a revoked access token at once, while a local validator accepts it
/// until it expires.
pub fn run() -> Nil {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  let audience = "https://api.example.com"
  let assert Ok(client) =
    hellhound.new(
      config.resource_server(issuer: testing.issuer(provider))
      |> testing.trusting(provider),
    )
  let assert Ok(Nil) = hellhound.start(client)
  let validator = resource.new(client, audience:)
  let token =
    testing.issue_access_token(
      provider,
      testing.access_token("ada")
        |> testing.with_audiences([audience])
        |> testing.with_scopes(["reports"]),
    )
  let assert Ok(claims) = resource.verify(validator, token)
  assert resource.subject(claims) == "ada"
  assert resource.scopes(claims) == ["reports"]
  assert resource.client_id(claims) == testing.client_id(provider)
  assert status(validator, token) == 200
  // An Entra ID v2.0 token: `typ` `JWT`, the client in `azp`, no `uti` here.
  let entra =
    testing.issue_access_token(
      provider,
      testing.access_token("ada")
        |> testing.with_audiences([audience])
        |> testing.with_token_type(Some("JWT"))
        |> testing.with_client_claim(Some("azp"))
        |> testing.with_token_id_claim(None),
    )
  let assert Ok(claims) = resource.verify(entra_validator(client), entra)
  assert resource.token_id(claims) == None
  // Each profile refuses the other's tokens.
  assert status(validator, entra) == 401
  assert status(entra_validator(client), token) == 401
  // Another resource's token: a distinct kind, answered 401 above.
  let foreign =
    testing.issue_access_token(
      provider,
      testing.access_token("ada")
        |> testing.with_audiences(["https://other.example.com"]),
    )
  assert resource.verify(validator, foreign)
    |> result.map_error(resource.error_kind)
    == Error(resource.WrongAudience)
  assert status(validator, foreign) == 401
  // Required scopes: a valid token without them is a 403.
  let scoped = resource.with_required_scopes(validator, ["admin"])
  assert status(scoped, token) == 403
  // Introspection reflects revocation at once; local validation does not.
  let assert Ok(service) = hellhound.new(testing.service_config(provider))
  let assert Ok(Nil) = hellhound.start(service)
  let assert Ok(hellhound.ActiveToken(info)) =
    hellhound.introspect(service, token)
  assert info.subject == Some("ada")
  assert info.audiences == [audience]
  testing.revoke_access_token(provider, token)
  assert hellhound.introspect(service, token) == Ok(hellhound.InactiveToken)
  assert status(validator, token) == 200
  hellhound.stop(service)
  hellhound.stop(client)
  testing.stop_provider(provider)
}
