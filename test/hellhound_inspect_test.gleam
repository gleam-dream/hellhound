//// Public values never reveal secrets through `string.inspect`, `echo` or
//// crash reports: client credentials, sealing keys, login cookies,
//// session references, raw claims, tokens and redirect URLs carrying an ID
//// token.

import gleam/dict
import gleam/http/response
import gleam/list
import gleam/option
import gleam/string
import gleam/time/duration
import hellhound
import hellhound/config
import hellhound/internal/custody
import hellhound/internal/refresher
import hellhound/testing
import hellhound_login_test.{authorize, logged_in, settings, start}
import hellhound_store_support as faults
import hellhound_stored_tokens
import hellhound_test_support as support

fn tokens_of(
  client: hellhound.Client,
  session: hellhound.Session,
) -> List(String) {
  let tokens = hellhound_stored_tokens.of(client, session)
  [
    tokens.access_token,
    ..option.values([tokens.refresh_token, tokens.id_token])
  ]
}

fn binding_of(redirect: hellhound.LoginRedirect) -> String {
  let assert Ok(cookie) =
    response.get_header(
      hellhound.login_response(response.new(200), redirect),
      "set-cookie",
    )
  let assert Ok(#(pair, _)) = string.split_once(cookie, ";")
  let assert Ok(#(_, value)) = string.split_once(pair, "=")
  value
}

fn assert_hidden(value: a, secrets: List(String)) -> Nil {
  let printed = string.inspect(value)
  list.each(secrets, fn(secret) {
    assert #(secret, string.contains(printed, secret)) == #(secret, False)
  })
}

pub fn client_session_and_redirect_do_not_inspect_secrets_test() {
  let provider = support.provider_start(support.Standard)
  support.set_claims(provider, dict.from_list([#("name", "SENTINEL-CLAIM")]))
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let binding = binding_of(redirect)
  let assert Ok(session) =
    hellhound.complete_login(
      client,
      authorize(provider, redirect, "inspect-code"),
    )
  let secrets = [
    "sentinel-secret",
    "SENTINEL-CLAIM",
    binding,
    hellhound.login_url(redirect),
    hellhound.session_reference(session),
    ..tokens_of(client, session)
  ]
  assert_hidden(
    #(client, redirect, session, hellhound.session_identity(session)),
    secrets,
  )
  hellhound.stop(client)
  support.provider_stop(provider)
}

fn durable(provider: support.Provider) -> #(hellhound.Client, faults.Control) {
  let #(custody_store, control) = faults.memory()
  let client =
    start(
      settings(provider)
      |> config.with_store_timeout(duration.milliseconds(200))
      |> config.with_custody_store(custody_store)
      |> config.with_sealing_key(faults.sealing_key()),
    )
  #(client, control)
}

pub fn installation_recovery_does_not_inspect_tokens_test() {
  let provider = support.provider_start(support.Standard)
  let #(client, control) = durable(provider)
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let request = authorize(provider, redirect, "inspect-recovery-code")
  faults.lose_ack_of(control, 1)
  let assert Error(hellhound.CustodyUnconfirmed(recovery)) =
    hellhound.complete_login(client, request)
  let assert Ok(session) = hellhound.recover_custody(client, recovery)
  assert_hidden(recovery, [
    hellhound.session_reference(session),
    ..tokens_of(client, session)
  ])
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn configuration_and_credentials_do_not_inspect_test() {
  let provider = support.provider_start(support.Standard)
  let jwk = support.client_private_jwk()
  let assert Ok(d) = support.jwk_private_member(jwk)
  let assert Ok(key) = config.signing_key_from_jwk(jwk)
  let jwt_secret = "SENTINEL-JWT-SECRET-0123456789-abcdefghijklmnop"
  let secrets = ["sentinel-secret", jwt_secret, d]
  let with = fn(authentication) {
    config.new(
      issuer: support.provider_issuer(provider),
      client_id: "hellhound-rp",
      redirect_uri: "https://app.example/callback",
      authentication:,
    )
  }
  let configured = [
    settings(provider),
    with(config.ClientSecretPost(config.secret("sentinel-secret"))),
    with(config.ClientSecretJwt(config.secret(jwt_secret))),
    with(config.PrivateKeyJwt(key)),
  ]
  list.each(configured, fn(configuration) {
    assert_hidden(configuration, secrets)
    let assert Ok(client) = hellhound.new(configuration)
    assert_hidden(client, secrets)
  })
  assert_hidden(#(config.secret("sentinel-secret"), key), secrets)
  support.provider_stop(provider)
}

pub fn tokens_and_introspection_do_not_inspect_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let session_tokens = tokens_of(client, session)
  let assert Ok(access) = hellhound.access_token(client, session)
  let assert Ok(refreshed) = hellhound.refresh(client, session)
  let assert Ok(client_token) = hellhound.client_credentials(client, ["api"])
  let introspected = hellhound.introspect(client, "active-token")
  let assert Ok(hellhound.ActiveToken(_)) = introspected
  let inactive = hellhound.introspect(client, "SENTINEL-INACTIVE-TOKEN")
  let assert Ok(hellhound.InactiveToken) = inactive
  let secrets =
    list.flatten([
      ["sentinel-secret", "active-token", "SENTINEL-INACTIVE-TOKEN"],
      [
        hellhound.access_token_value(access.token),
        hellhound.access_token_value(client_token.access_token),
      ],
      session_tokens,
      tokens_of(client, refreshed.session),
    ])
  assert_hidden(
    #(access, refreshed, client_token, introspected, inactive),
    secrets,
  )
  support.provider_stop(provider)
  let failed = hellhound.introspect(client, "active-token")
  let assert Error(hellhound.IntrospectionFailed(_)) = failed
  let denied = hellhound.client_credentials(client, ["api"])
  let assert Error(_) = denied
  assert_hidden(#(failed, denied), secrets)
  hellhound.stop(client)
}

/// The provider logout redirect embeds the ID
/// token as `id_token_hint`, so the outcome holds it in a closure.
pub fn logout_redirect_does_not_inspect_the_id_token_test() {
  let assert Ok(provider) = testing.start_provider(testing.provider_options())
  let assert Ok(client) =
    hellhound.new(testing.config(provider, "https://app.test/callback"))
  let assert Ok(Nil) = hellhound.start(client)
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let assert Ok(callback) =
    testing.authorize(provider, redirect, subject: "ada")
  let assert Ok(session) = hellhound.complete_login(client, callback)
  let assert option.Some(id_token) =
    hellhound_stored_tokens.of(client, session).id_token
  let assert Ok(
    hellhound.LoggedOut(
      provider_logout: hellhound.RedirectToProvider(logout),
      ..,
    ) as outcome,
  ) = hellhound.logout(client, session, hellhound.default_logout())
  assert string.contains(hellhound.logout_url(logout), id_token)
  assert_hidden(outcome, [id_token, hellhound.logout_url(logout)])
  let reply = hellhound.logout_response(response.new(200), logout)
  assert reply.status == 303
  assert response.get_header(reply, "location")
    == Ok(hellhound.logout_url(logout))
  hellhound.stop(client)
  testing.stop_provider(provider)
}

/// The values that go between custody, the refresh process and the client.
pub fn custody_values_do_not_inspect_secrets_test() {
  let provider = support.provider_start(support.Standard)
  support.set_claims(provider, dict.from_list([#("name", "SENTINEL-CLAIM")]))
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let reference = hellhound.session_reference(session)
  let assert Ok(alive) = custody.get(client.custody, reference)
  let found = custody.token(client.custody, reference, custody.NewerThan(0))
  let assert Ok(custody.Usable(_)) = found
  let replaced = tokens_of(client, session)
  let ticket = custody.ticket(alive)
  let reserved =
    custody.reserve(
      client.custody,
      ticket,
      client.provider,
      custody.hold(client.custody, 1000),
    )
  let assert custody.Reserved(dispatch) = reserved
  let fresh =
    custody.fresh(
      access_token: "SENTINEL-ACCESS",
      token_type: "Bearer",
      expires_at: option.None,
      refresh_token: option.Some("SENTINEL-REFRESH"),
      id_token: option.Some("SENTINEL-ID"),
      scopes: [],
    )
  let brought =
    custody.brought(
      option.Some("SENTINEL-REFRESH"),
      sent: dispatch.refresh_token,
      lifetime_stated: True,
    )
  let called =
    refresher.Accepted(tokens: fresh, claims: refresher.ClaimsKept, brought:)
  let reported =
    custody.report(
      client.custody,
      dispatch,
      custody.Refreshed(fresh),
      may_repeat: fn() { False },
    )
  let assert custody.Recorded(_) = reported
  let secrets = [
    "SENTINEL-ACCESS",
    "SENTINEL-REFRESH",
    "SENTINEL-ID",
    "SENTINEL-CLAIM",
    reference,
    ..list.append(replaced, tokens_of(client, session))
  ]
  assert_hidden(alive, secrets)
  assert_hidden(found, secrets)
  assert_hidden(ticket, secrets)
  assert_hidden(reserved, secrets)
  assert_hidden(called, secrets)
  assert_hidden(reported, secrets)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// What the other session functions return.
pub fn identity_reads_do_not_inspect_secrets_test() {
  let provider = support.provider_start(support.Standard)
  support.set_claims(provider, dict.from_list([#("name", "SENTINEL-CLAIM")]))
  let #(client, _) = durable(provider)
  let session = logged_in(provider, client)
  let assert Ok(info) = hellhound.userinfo(client, session)
  let assert Ok(age) = hellhound.claims_age(client, duration.minutes(30))
  let assert Ok(current) = hellhound.current_identity(client, session, age)
  let secrets = [
    "SENTINEL-CLAIM",
    hellhound.session_reference(session),
    ..tokens_of(client, session)
  ]
  assert_hidden(info, secrets)
  assert_hidden(current, secrets)
  let assert Ok(key) =
    config.sealing_key(<<"SENTINEL-SEALING-KEY-0123456789A":utf8>>)
  assert_hidden(#(key, config.with_sealing_key(settings(provider), key)), [
    "SENTINEL-SEALING-KEY",
  ])
  hellhound.stop(client)
  support.provider_stop(provider)
}
