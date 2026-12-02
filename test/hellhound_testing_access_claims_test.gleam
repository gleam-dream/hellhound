//// Public fixture behavior: access claims for one subject, and a chosen
//// client id, reach the access tokens the provider issues, where a resource
//// server verifies them as in production. Reserved names are refused and
//// computed claims keep their values.

import exception
import gleam/dict
import gleam/dynamic/decode
import gleam/json
import gleam/list
import gleam/string
import hellhound
import hellhound/config
import hellhound/resource
import hellhound/testing

const roles = "https://example.test/roles"

const permission = "https://example.test/permission"

pub fn scripted_claims_reach_a_verified_token_from_the_token_endpoint_test() -> Nil {
  use provider, client, validator <- with_provider(
    testing.provider_options()
    |> testing.with_access_token_claims("ada", [
      access(roles, json.array(["operator"], json.string)),
      access(permission, json.string("crm:write")),
      access("name", json.string("Ada Lovelace")),
    ]),
  )
  let session = login(provider, client, "ada")
  let assert Ok(access) = hellhound.access_token(client, session)
  let assert Ok(claims) =
    resource.verify(validator, hellhound.access_token_value(access.token))
  resource.subject(claims) |> should_be("ada")
  resource.client_id(claims) |> should_be(testing.client_id(provider))
  string_list(claims, roles) |> should_be(Ok(["operator"]))
  string_claim(claims, permission) |> should_be(Ok("crm:write"))
  string_claim(claims, "name") |> should_be(Ok("Ada Lovelace"))
}

pub fn access_claims_stay_out_of_identity_evidence_test() -> Nil {
  let assert Ok(id_roles) =
    testing.extra_claim(roles, json.array(["viewer"], json.string))
  use provider, client, validator <- with_provider(
    testing.provider_options()
    |> testing.with_extra_claims("ada", [id_roles])
    |> testing.with_access_token_claims("ada", [
      access(permission, json.string("crm:write")),
    ]),
  )
  let session = login(provider, client, "ada")
  let identity = hellhound.session_identity(session)
  hellhound.decode_claims(identity, decode.at([permission], decode.string))
  |> should_fail
  let assert Ok(access) = hellhound.access_token(client, session)
  let assert Ok(claims) =
    resource.verify(validator, hellhound.access_token_value(access.token))
  // ID-token extra claims do not reach the access token either.
  string_list(claims, roles) |> should_fail
  string_claim(claims, permission) |> should_be(Ok("crm:write"))
}

pub fn subject_without_access_claims_gets_the_rfc9068_claims_only_test() -> Nil {
  use provider, client, validator <- with_provider(
    testing.provider_options()
    |> testing.with_access_token_claims("ada", [
      access(permission, json.string("crm:write")),
    ]),
  )
  let assert Ok(access) =
    hellhound.access_token(client, login(provider, client, "bob"))
  let assert Ok(claims) =
    resource.verify(validator, hellhound.access_token_value(access.token))
  claim_names(claims)
  |> should_be(["aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub"])
}

pub fn a_run_time_change_reaches_later_tokens_only_test() -> Nil {
  use provider, client, validator <- with_provider(
    testing.provider_options()
    |> testing.with_access_token_claims("ada", [
      access(permission, json.string("crm:write")),
    ]),
  )
  let session = login(provider, client, "ada")
  let assert Ok(before) = hellhound.access_token(client, session)
  testing.set_access_token_claims(provider, "ada", [
    access(permission, json.string("crm:read")),
  ])
  let assert Ok(after) = hellhound.refresh(client, before.session)
  let verified = fn(access: hellhound.Access) {
    let assert Ok(claims) =
      resource.verify(validator, hellhound.access_token_value(access.token))
    claims
  }
  // The token issued earlier keeps the claims it was signed with.
  string_claim(verified(before), permission) |> should_be(Ok("crm:write"))
  string_claim(verified(after), permission) |> should_be(Ok("crm:read"))
  // An empty list removes the subject's access claims for later tokens.
  testing.set_access_token_claims(provider, "ada", [])
  let assert Ok(cleared) = hellhound.refresh(client, after.session)
  string_claim(verified(cleared), permission) |> should_fail
}

pub fn a_service_token_carries_the_claims_scripted_for_its_client_test() -> Nil {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  testing.set_access_token_claims(provider, testing.client_id(provider), [
    access(permission, json.string("reports:read")),
  ])
  let assert Ok(service) = hellhound.new(testing.service_config(provider))
  use <- exception.defer(fn() { hellhound.stop(service) })
  let assert Ok(Nil) = hellhound.start(service)
  let assert Ok(token) = hellhound.client_credentials(service, ["reports"])
  let value = hellhound.access_token_value(token.access_token)
  // Introspection answers the same access claims as the signed token.
  let assert Ok(hellhound.ActiveToken(info)) =
    hellhound.introspect(service, value)
  hellhound.decode_token_claims(info, decode.at([permission], decode.string))
  |> should_be(Ok("reports:read"))
  use validator <- with_validator(provider)
  let assert Ok(claims) = resource.verify(validator, value)
  resource.subject(claims) |> should_be(testing.client_id(provider))
  string_claim(claims, permission) |> should_be(Ok("reports:read"))
}

pub fn a_minted_token_names_the_client_it_is_issued_to_test() -> Nil {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  use validator <- with_validator(provider)
  let verify = fn(spec) {
    resource.verify(validator, testing.issue_access_token(provider, spec))
  }
  let assert Ok(first) =
    verify(testing.access_token("ada") |> testing.with_client_id("mcp-a"))
  let assert Ok(second) =
    verify(testing.access_token("ada") |> testing.with_client_id("mcp-b"))
  let assert Ok(registered) = verify(testing.access_token("ada"))
  resource.client_id(first) |> should_be("mcp-a")
  resource.client_id(second) |> should_be("mcp-b")
  resource.client_id(registered) |> should_be(testing.client_id(provider))
  // The default audience stays the registered client id.
  resource.audiences(second) |> should_be([testing.client_id(provider)])
}

pub fn a_minted_token_carries_scripted_and_spec_claims_test() -> Nil {
  let assert Ok(provider) =
    testing.start_provider(
      testing.provider_options()
      |> testing.with_access_token_claims("ada", [
        access(roles, json.array(["operator"], json.string)),
        access(permission, json.string("crm:read")),
      ]),
    )
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  use validator <- with_validator(provider)
  let assert Ok(claims) =
    resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        testing.access_token("ada")
          |> testing.with_client_id("mcp-b")
          |> testing.with_claims([
            access(permission, json.string("crm:write")),
            access("name", json.string("Ada")),
          ]),
      ),
    )
  resource.client_id(claims) |> should_be("mcp-b")
  string_list(claims, roles) |> should_be(Ok(["operator"]))
  // A spec claim replaces a scripted claim of the same name.
  string_claim(claims, permission) |> should_be(Ok("crm:write"))
  string_claim(claims, "name") |> should_be(Ok("Ada"))
}

pub fn a_claim_the_shape_computes_keeps_its_value_test() -> Nil {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  use validator <- with_validator(provider)
  let assert Ok(claims) =
    resource.verify(
      validator,
      testing.issue_access_token(
        provider,
        testing.access_token("ada")
          |> testing.with_scopes(["read"])
          |> testing.with_scope_claim("permissions")
          |> testing.with_claims([access("permissions", json.string("forged"))]),
      ),
    )
  string_claim(claims, "permissions") |> should_be(Ok("read"))
}

pub fn introspection_does_not_answer_a_claim_the_shape_replaced_test() -> Nil {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  let assert Ok(service) = hellhound.new(testing.service_config(provider))
  use <- exception.defer(fn() { hellhound.stop(service) })
  let assert Ok(Nil) = hellhound.start(service)
  let token =
    testing.issue_access_token(
      provider,
      testing.access_token("ada")
        |> testing.with_scopes(["read"])
        |> testing.with_scope_claim("permissions")
        |> testing.with_claims([
          access("permissions", json.string("forged")),
          access(permission, json.string("crm:write")),
        ]),
    )
  let assert Ok(hellhound.ActiveToken(info)) =
    hellhound.introspect(service, token)
  let answered = fn(name) {
    hellhound.decode_token_claims(info, decode.at([name], decode.string))
    |> nil_error
  }
  // The signed token carries the scope under `permissions`; the scripted
  // value it replaced is in neither the token nor the introspection answer.
  answered("permissions") |> should_fail
  answered("scope") |> should_be(Ok("read"))
  answered(permission) |> should_be(Ok("crm:write"))
}

pub fn reserved_access_claims_are_refused_test() -> Nil {
  [
    "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "scope", "scp",
    "azp", "appid", "cid", "uti", "cnf", "active", "token_type",
  ]
  |> list.each(fn(name) {
    testing.access_claim(name, json.string("forged"))
    |> should_be(Error(testing.ReservedClaim(name)))
  })
}

fn access(name: String, value: json.Json) -> testing.AccessClaim {
  let assert Ok(claim) = testing.access_claim(name, value)
  claim
}

fn string_claim(
  claims: resource.AccessClaims(id),
  name: String,
) -> Result(String, Nil) {
  resource.decode_claims(claims, decode.at([name], decode.string))
  |> nil_error
}

fn string_list(
  claims: resource.AccessClaims(id),
  name: String,
) -> Result(List(String), Nil) {
  resource.decode_claims(claims, decode.at([name], decode.list(decode.string)))
  |> nil_error
}

fn claim_names(claims: resource.AccessClaims(id)) -> List(String) {
  let assert Ok(fields) =
    resource.decode_claims(claims, decode.dict(decode.string, decode.dynamic))
  dict.keys(fields) |> list.sort(by: string.compare)
}

fn nil_error(result: Result(a, b)) -> Result(a, Nil) {
  case result {
    Ok(value) -> Ok(value)
    Error(_) -> Error(Nil)
  }
}

fn should_be(actual: a, expected: a) -> Nil {
  assert actual == expected
}

fn should_fail(actual: Result(a, b)) -> Nil {
  assert result_is_error(actual)
}

fn result_is_error(result: Result(a, b)) -> Bool {
  case result {
    Ok(_) -> False
    Error(_) -> True
  }
}

fn login(
  provider: testing.Provider,
  client: hellhound.Client,
  subject: String,
) -> hellhound.Session {
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let assert Ok(callback) = testing.authorize(provider, redirect, subject:)
  let assert Ok(session) = hellhound.complete_login(client, callback)
  session
}

/// A resource server for the provider whose audience is the registered
/// client id, the default `aud` of the provider's access tokens.
fn with_validator(
  provider: testing.Provider,
  run: fn(resource.Validator(String)) -> Nil,
) -> Nil {
  let assert Ok(server) =
    hellhound.new(
      config.resource_server(issuer: testing.issuer(provider))
      |> testing.trusting(provider),
    )
  use <- exception.defer(fn() { hellhound.stop(server) })
  let assert Ok(Nil) = hellhound.start(server)
  run(resource.new(server, audience: testing.client_id(provider)))
}

fn with_provider(
  options: testing.ProviderOptions,
  run: fn(testing.Provider, hellhound.Client, resource.Validator(String)) -> Nil,
) -> Nil {
  let assert Ok(provider) = testing.start_provider(options)
  use <- exception.defer(fn() { testing.stop_provider(provider) })
  let assert Ok(client) =
    hellhound.new(testing.config(provider, "https://app.test/callback"))
  use <- exception.defer(fn() { hellhound.stop(client) })
  let assert Ok(Nil) = hellhound.start(client)
  use validator <- with_validator(provider)
  run(provider, client, validator)
}
