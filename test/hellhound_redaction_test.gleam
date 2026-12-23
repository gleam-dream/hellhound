//// Secret sentinels: errors, logs and telemetry never contain authorization
//// codes, state, nonce, PKCE verifiers, client secrets, tokens, raw claims
//// or provider error descriptions.

import gleam/dict
import gleam/http/response
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/duration
import hellhound
import hellhound/config
import hellhound/internal/login
import hellhound_login_test.{callback, param, start}
import hellhound_stored_tokens
import hellhound_test_support as support

/// Capture while the function runs; the capture ends with it, even when an
/// assertion fails.
@external(erlang, "hellhound_capture_ffi", "during")
fn capture(run: fn() -> a) -> a

@external(erlang, "hellhound_capture_ffi", "events")
fn captured_events() -> List(String)

@external(erlang, "hellhound_capture_ffi", "defined_events")
fn defined_events() -> List(String)

@external(erlang, "hellhound_capture_ffi", "contains")
fn captured(needle: String) -> Bool

fn cookie_of(redirect: hellhound.LoginRedirect) -> String {
  let assert Ok(cookie) =
    response.get_header(
      hellhound.login_response(response.new(200), redirect),
      "set-cookie",
    )
  let assert Ok(#(pair, _)) = string.split_once(cookie, ";")
  let assert Ok(#(_, value)) = string.split_once(pair, "=")
  value
}

pub fn no_secret_reaches_errors_logs_or_telemetry_test() {
  use <- capture
  let provider = support.provider_start(support.Standard)
  support.set_claims(
    provider,
    dict.from_list([
      #("name", "SENTINEL-CLAIM-NAME"),
      #("preferred_username", "SENTINEL-CLAIM-USER"),
    ]),
  )
  let client =
    start(
      config.new(
        issuer: support.provider_issuer(provider),
        client_id: "hellhound-rp",
        redirect_uri: "https://app.example/callback",
        authentication: config.ClientSecretBasic(config.secret(
          "SENTINEL-CLIENT-SECRET",
        )),
      )
      |> config.with_trust(config.TrustAnchorsPem(support.ca_pem()))
      |> config.with_destinations(config.AllowLoopbackForTesting)
      |> config.with_signing_algorithms([config.Rs256]),
    )
  let issuer = support.provider_issuer(provider)

  // Collect every secret a flow creates, then run it to an error.
  let run = fn(code: String, behaviour: option.Option(support.Behaviour)) {
    let assert Ok(redirect) =
      hellhound.begin_login(client, hellhound.default_login())
    let state = param(hellhound.login_url(redirect), "state")
    let nonce = param(hellhound.login_url(redirect), "nonce")
    let assert Ok(material) =
      login.open(client.custody.keys, state, cookie_of(redirect))
    support.issue_code(provider, code, nonce)
    case behaviour {
      Some(b) -> support.script(provider, support.Code(code), b)
      None -> Nil
    }
    let result =
      hellhound.complete_login(
        client,
        callback(redirect, [
          #("code", code),
          #("state", state),
          #("iss", issuer),
        ]),
      )
    #(result, [code, state, nonce, material.verifier, cookie_of(redirect)])
  }

  let #(r1, s1) =
    run("SENTINEL-CODE-NONCE", Some(support.IdToken("wrong_nonce")))
  let assert Error(hellhound.IdentityRejected(hellhound.NonceMismatch)) = r1
  let #(r2, s2) =
    run("SENTINEL-CODE-REJECT", Some(support.Status(400, "invalid_grant")))
  let assert Error(hellhound.ExchangeRejected(hellhound.InvalidGrant)) = r2
  let #(r3, s3) = run("SENTINEL-CODE-AUD", Some(support.IdToken("wrong_aud")))
  let assert Error(hellhound.IdentityRejected(_)) = r3
  let #(r4, s4) = run("SENTINEL-CODE-UNKNOWN", Some(support.Status(502, "x")))
  let assert Error(hellhound.ExchangeOutcomeUnknown) = r4
  let #(r5, s5) = run("SENTINEL-CODE-OK", None)
  let assert Ok(session) = r5

  // A denial with a secret-looking description.
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let denial =
    hellhound.complete_login(
      client,
      callback(redirect, [
        #("error", "access_denied"),
        #("error_description", "SENTINEL-DESCRIPTION"),
        #("state", param(hellhound.login_url(redirect), "state")),
        #("iss", issuer),
      ]),
    )

  // Refresh and userinfo errors.
  let assert Ok(access) = hellhound.access_token(client, session)
  let access = access.token
  let issued_refresh_tokens = support.refresh_tokens(provider)
  let stored = hellhound_stored_tokens.of(client, session)
  let assert Some(refresh_token) = stored.refresh_token
  let assert Some(id_token) = stored.id_token
  support.script(
    provider,
    support.Refresh(refresh_token),
    support.IdToken("changed_nonce"),
  )
  let refreshed = hellhound.refresh(client, session)
  support.script(provider, support.Userinfo, support.Sub("SENTINEL-OTHER-SUB"))
  let info = hellhound.userinfo(client, session)

  // The other two operations that emit an event. Every defined event must
  // occur, so a new one extends this flow.
  let #(r6, s6) = run("SENTINEL-CODE-CURRENT", None)
  let assert Ok(other) = r6
  let assert Ok(other_access) = hellhound.access_token(client, other)
  let other_refresh_tokens = support.refresh_tokens(provider)
  let assert Ok(bound) = hellhound.claims_age(client, duration.minutes(30))
  let assert Ok(_) = hellhound.current_identity(client, other, bound)
  let assert Ok(_) = hellhound.logout(client, other, hellhound.default_logout())
  // The refused refresh gives its tokens up in its own process. A stop waits
  // for it.
  hellhound.stop(client)
  assert list.length(defined_events()) >= 6
  assert captured_events() == defined_events()

  let errors =
    [
      string.inspect(r1),
      string.inspect(r2),
      string.inspect(r3),
      string.inspect(r4),
      string.inspect(denial),
      string.inspect(refreshed),
      string.inspect(info),
    ]
    |> string.join("\n")
  let secrets =
    list.flatten([s1, s2, s3, s4, s5, s6])
    |> list.append([
      "SENTINEL-CLIENT-SECRET",
      "SENTINEL-CLAIM-NAME",
      "SENTINEL-CLAIM-USER",
      "SENTINEL-DESCRIPTION",
      "SENTINEL-PROVIDER-DESC",
      "SENTINEL-OTHER-SUB",
      hellhound.access_token_value(access),
      hellhound.access_token_value(other_access.token),
      refresh_token,
      id_token,
      hellhound.session_reference(session),
      hellhound.session_reference(other),
    ])
    |> list.append(issued_refresh_tokens)
    |> list.append(other_refresh_tokens)
  list.each(secrets, fn(secret) {
    assert #(secret, string.contains(errors, secret)) == #(secret, False)
    assert #(secret, captured(secret)) == #(secret, False)
  })
  support.provider_stop(provider)
}
