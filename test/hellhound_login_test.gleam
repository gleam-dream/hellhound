//// Login orchestration against the scripted in-process provider: duplicate
//// callbacks, expiry, exchange outcomes, identity rejection, custody
//// recovery and the login bound. Every provider request crosses Hellhound's real TLS transport.

import gleam/dict
import gleam/dynamic
import gleam/dynamic/decode
import gleam/http
import gleam/http/request.{type Request}
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import gleam/time/duration
import gleam/time/timestamp
import gleam/uri
import hellhound
import hellhound/config
import hellhound/internal/secure
import hellhound/internal/settings
import hellhound/testing
import hellhound_store_support as faults
import hellhound_test_support as support

pub fn settings(provider: support.Provider) -> config.Config {
  config.new(
    issuer: support.provider_issuer(provider),
    client_id: "hellhound-rp",
    redirect_uri: "https://app.example/callback",
    authentication: config.ClientSecretBasic(config.secret("sentinel-secret")),
  )
  |> config.with_scopes(["email"])
  |> config.with_trust(config.TrustAnchorsPem(support.ca_pem()))
  |> config.with_destinations(config.AllowLoopbackForTesting)
  |> config.with_signing_algorithms([config.Rs256])
}

pub fn start(config: config.Config) -> hellhound.Client {
  let assert Ok(client) = hellhound.new(config)
  let assert Ok(Nil) = hellhound.start(client)
  client
}

/// The configuration reading Unix time from a test clock.
pub fn with_clock(
  config: config.Config,
  clock: support.Clock,
) -> config.Config {
  settings.Settings(..config, clock: fn() { support.clock_read(clock) })
}

pub fn param(url: String, name: String) -> String {
  let assert Ok(#(_, query)) = string.split_once(url, "?")
  let assert Ok(params) = uri.parse_query(query)
  let assert Ok(value) = list.key_find(params, name)
  value
}

/// Act as the browser and provider front channel: register a code for the
/// login's nonce and build the callback request with the login cookie.
pub fn authorize(
  provider: support.Provider,
  redirect: hellhound.LoginRedirect,
  code: String,
) -> Request(String) {
  let url = hellhound.login_url(redirect)
  support.issue_code(provider, code, param(url, "nonce"))
  callback(redirect, [
    #("code", code),
    #("state", param(url, "state")),
    #("iss", support.provider_issuer(provider)),
  ])
}

/// A GET callback with these parameters and the redirect's login cookie.
pub fn callback(
  redirect: hellhound.LoginRedirect,
  params: List(#(String, String)),
) -> Request(String) {
  request.Request(
    ..testing.browser_request(redirect),
    query: Some(uri.query_to_string(params)),
  )
}

pub fn logged_in(
  provider: support.Provider,
  client: hellhound.Client,
) -> hellhound.Session {
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let code = "code-" <> param(hellhound.login_url(redirect), "state")
  let assert Ok(session) =
    hellhound.complete_login(client, authorize(provider, redirect, code))
  session
}

type Department {
  Department(name: String)
}

pub fn login_issues_identity_with_custom_claims_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let session = logged_in(provider, client)
  let identity = hellhound.session_identity(session)
  assert hellhound.subject(identity) == "subject-1"
  assert hellhound.issuer(identity) == support.provider_issuer(provider)
  let decoder = {
    use name <- decode.field("department", decode.string)
    decode.success(Department(name))
  }
  assert hellhound.decode_claims(identity, decoder)
    == Ok(Department("platform"))
  assert option.is_some(hellhound.authentication_time(identity))
  assert support.token_requests(provider) == 1
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn authorization_url_carries_s256_and_fresh_material_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let assert Ok(a) = hellhound.begin_login(client, hellhound.default_login())
  let assert Ok(b) = hellhound.begin_login(client, hellhound.default_login())
  let a_url = hellhound.login_url(a)
  let b_url = hellhound.login_url(b)
  assert param(a_url, "code_challenge_method") == "S256"
  assert string.length(param(a_url, "code_challenge")) == 43
  assert string.length(param(a_url, "state")) == 43
  assert string.length(param(a_url, "nonce")) == 43
  assert param(a_url, "state") != param(b_url, "state")
  assert param(a_url, "nonce") != param(b_url, "nonce")
  assert param(a_url, "code_challenge") != param(b_url, "code_challenge")
  assert param(a_url, "scope") == "openid email"
  // Two browsers, two bindings.
  assert testing.browser_request(a).headers
    != testing.browser_request(b).headers
  // The verifier never appears in the URL.
  assert !string.contains(a_url, "code_verifier")
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// One callback sent many times at once yields one session. The provider's
/// single-use authorization code refuses the duplicates.
pub fn racing_callbacks_complete_once_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let request = authorize(provider, redirect, "race-code")
  let attempt = fn() { hellhound.complete_login(client, request) }
  let results = support.spawn_collect(list.repeat(attempt, 16), 30_000)
  let completed = list.count(results, fn(r) { result_is_ok(r) })
  assert completed == 1
  // No server state refuses the duplicates: each reaches the token
  // endpoint, which accepts the authorization code once.
  assert list.count(results, fn(r) {
      r == Error(hellhound.ExchangeRejected(hellhound.InvalidGrant))
    })
    == 15
  assert support.token_requests(provider) == 16
  hellhound.stop(client)
  support.provider_stop(provider)
}

fn result_is_ok(r: Result(a, b)) -> Bool {
  case r {
    Ok(_) -> True
    Error(_) -> False
  }
}

fn exchange_outcome(
  behaviour: support.Behaviour,
  configure: fn(config.Config) -> config.Config,
) -> #(Result(hellhound.Session, hellhound.LoginError), Int) {
  let provider = support.provider_start(support.Standard)
  let client = start(configure(settings(provider)))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let code = "code-" <> param(hellhound.login_url(redirect), "state")
  let request = authorize(provider, redirect, code)
  support.script(provider, support.Code(code), behaviour)
  let result = hellhound.complete_login(client, request)
  // The callback response expires the login cookie, so the browser's retry
  // of the same callback carries none and sends nothing.
  let retry = request.Request(..request, headers: [])
  let assert Error(hellhound.CallbackRejected(hellhound.LoginCookieMissing)) =
    hellhound.complete_login(client, retry)
  let requests = support.token_requests(provider)
  hellhound.stop(client)
  support.provider_stop(provider)
  #(result, requests)
}

fn same(config: config.Config) -> config.Config {
  config
}

pub fn exchange_outcomes_are_classified_test() {
  let short = fn(c) {
    config.with_request_timeout(c, duration.milliseconds(400))
  }
  let cases = [
    #(
      support.Status(400, "invalid_grant"),
      same,
      Error(hellhound.ExchangeRejected(hellhound.InvalidGrant)),
    ),
    #(
      support.Status(401, "invalid_client"),
      same,
      Error(hellhound.ExchangeRejected(hellhound.InvalidClient)),
    ),
    #(
      support.Status(500, "server_error"),
      same,
      Error(hellhound.ExchangeOutcomeUnknown),
    ),
    #(
      support.Status(400, "not-a-known-code"),
      same,
      Error(hellhound.ExchangeRejected(hellhound.OtherOAuthError)),
    ),
    #(support.Delay(1500), short, Error(hellhound.ExchangeOutcomeUnknown)),
    #(support.Close, same, Error(hellhound.ExchangeOutcomeUnknown)),
    #(support.MalformedJson, same, Error(hellhound.ExchangeOutcomeUnknown)),
    #(support.OmitAccessToken, same, Error(hellhound.ExchangeOutcomeUnknown)),
    #(
      support.TokenField("access_token", ""),
      same,
      Error(hellhound.ExchangeOutcomeUnknown),
    ),
    #(
      support.OmitIdToken,
      same,
      Error(hellhound.IdentityRejected(hellhound.MissingIdToken)),
    ),
    #(
      support.IdToken("wrong_aud"),
      same,
      Error(hellhound.IdentityRejected(hellhound.IdTokenAudienceMismatch)),
    ),
    #(
      support.IdToken("extra_aud"),
      same,
      Error(hellhound.IdentityRejected(hellhound.IdTokenAudienceMismatch)),
    ),
    #(
      support.IdToken("wrong_azp"),
      same,
      Error(hellhound.IdentityRejected(hellhound.AuthorizedPartyMismatch)),
    ),
    #(
      support.IdToken("wrong_nonce"),
      same,
      Error(hellhound.IdentityRejected(hellhound.NonceMismatch)),
    ),
    #(
      support.IdToken("expired"),
      same,
      Error(hellhound.IdentityRejected(hellhound.IdTokenExpired)),
    ),
    #(
      support.IdToken("unknown_kid"),
      same,
      Error(hellhound.IdentityRejected(hellhound.UnknownSigningKey)),
    ),
  ]
  list.each(cases, fn(c) {
    let #(result, requests) = exchange_outcome(c.0, c.1)
    assert #(c.0, result) == #(c.0, c.2)
    assert requests == 1
  })
}

/// `complete_login` has one bound (default 30 s): a slow token endpoint is
/// cut at what the bound leaves, not at the full request timeout.
pub fn complete_login_has_one_bound_test() {
  let configure = fn(c) {
    c
    |> config.with_request_timeout(duration.seconds(10))
    |> config.with_login_timeout(duration.milliseconds(500))
  }
  let started = secure.monotonic_ms()
  let #(result, _) = exchange_outcome(support.Delay(3000), configure)
  assert result == Error(hellhound.ExchangeOutcomeUnknown)
  assert secure.monotonic_ms() - started < 2500
}

pub fn provider_down_before_exchange_is_proven_not_sent_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let request = authorize(provider, redirect, "down-code")
  support.provider_stop(provider)
  let assert Error(hellhound.ProviderUnavailableBeforeExchange(hellhound.TransportFailure(
    evidence: hellhound.NotSent,
    reason: hellhound.ConnectionRefused,
  ))) = hellhound.complete_login(client, request)
  hellhound.stop(client)
}

pub fn lost_custody_acknowledgement_recovers_without_exchange_test() {
  let provider = support.provider_start(support.Standard)
  let #(custody, control) = faults.memory()
  let client =
    start(
      settings(provider)
      |> config.with_store_timeout(duration.milliseconds(200))
      |> config.with_custody_store(custody)
      |> config.with_sealing_key(faults.sealing_key()),
    )
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let request = authorize(provider, redirect, "custody-code")
  faults.lose_ack_of(control, 1)
  let assert Error(hellhound.CustodyUnconfirmed(recovery) as error) =
    hellhound.complete_login(client, request)
  assert hellhound.login_error_action(error) == hellhound.Recover
  let assert Ok(session) = hellhound.recover_custody(client, recovery)
  // Idempotent: the same command yields the same installed session.
  let assert Ok(again) = hellhound.recover_custody(client, recovery)
  assert hellhound.session_reference(session)
    == hellhound.session_reference(again)
  assert support.token_requests(provider) == 1
  // After logout the recovery cannot resurrect the session.
  let assert Ok(_) =
    hellhound.logout(client, session, hellhound.default_logout())
  assert hellhound.recover_custody(client, recovery)
    == Error(hellhound.RecoveryEnded)
  // A different client configuration cannot use the recovery.
  let other_provider = support.provider_start(support.Standard)
  let other = start(settings(other_provider))
  assert hellhound.recover_custody(other, recovery)
    == Error(hellhound.RecoveryForeign)
  hellhound.stop(other)
  support.provider_stop(other_provider)
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A recovery older than the login lifetime is refused, so a stale value
/// cannot re-install a session whose record has expired.
pub fn old_custody_recovery_expires_test() {
  let provider = support.provider_start(support.Standard)
  let base = support.now_seconds()
  let clock = support.clock_new(base)
  let #(custody, control) = faults.memory()
  let client =
    start(
      settings(provider)
      |> config.with_store_timeout(duration.milliseconds(200))
      |> config.with_custody_store(custody)
      |> config.with_sealing_key(faults.sealing_key())
      |> with_clock(clock),
    )
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let request = authorize(provider, redirect, "old-code")
  faults.lose_ack_of(control, 1)
  let assert Error(hellhound.CustodyUnconfirmed(recovery)) =
    hellhound.complete_login(client, request)
  support.clock_set(clock, base + 601)
  assert hellhound.recover_custody(client, recovery)
    == Error(hellhound.RecoveryExpired)
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn max_age_requires_recent_authentication_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let options = fn(age) {
    hellhound.LoginOptions(
      ..hellhound.default_login(),
      max_age: Some(duration.seconds(age)),
    )
  }
  let assert Ok(strict) = hellhound.begin_login(client, options(1))
  assert param(hellhound.login_url(strict), "max_age") == "1"
  let assert Error(hellhound.IdentityRejected(hellhound.AuthenticationTooOld)) =
    hellhound.complete_login(client, authorize(provider, strict, "strict-code"))
  let assert Ok(relaxed) = hellhound.begin_login(client, options(300))
  let assert Ok(_) =
    hellhound.complete_login(
      client,
      authorize(provider, relaxed, "relaxed-code"),
    )
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A provider may send its times with a fraction (RFC 7519 §2).
pub fn fractional_token_times_complete_a_login_test() {
  let provider = support.provider_start(support.Standard)
  let now = support.now_seconds()
  let half_past = fn(second) { dynamic.float(int.to_float(second) +. 0.5) }
  support.set_json_claims(
    provider,
    dict.from_list([
      #("iat", half_past(now - 1)),
      #("exp", half_past(now + 300)),
      #("auth_time", half_past(now - 10)),
    ]),
  )
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(
        ..hellhound.default_login(),
        max_age: Some(duration.minutes(5)),
      ),
    )
  let assert Ok(session) =
    hellhound.complete_login(client, authorize(provider, redirect, "a-code"))
  assert hellhound.authentication_time(hellhound.session_identity(session))
    == Some(timestamp.from_unix_seconds(now - 10))
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// An `auth_time` in the future is not a recent authentication.
pub fn future_authentication_time_fails_max_age_test() {
  let provider = support.provider_start(support.Standard)
  support.set_int_claims(
    provider,
    dict.from_list([#("auth_time", support.now_seconds() + 3600)]),
  )
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(
        ..hellhound.default_login(),
        max_age: Some(duration.seconds(300)),
      ),
    )
  let assert Error(hellhound.IdentityRejected(hellhound.AuthenticationTooOld)) =
    hellhound.complete_login(
      client,
      authorize(provider, redirect, "future-code"),
    )
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// An `auth_time` a few seconds ahead (provider clock) is within the clock
/// tolerance.
pub fn slightly_future_authentication_time_is_tolerated_test() {
  let provider = support.provider_start(support.Standard)
  support.set_int_claims(
    provider,
    dict.from_list([#("auth_time", support.now_seconds() + 3)]),
  )
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(
        ..hellhound.default_login(),
        max_age: Some(duration.seconds(300)),
      ),
    )
  let assert Ok(_) =
    hellhound.complete_login(
      client,
      authorize(provider, redirect, "tolerated-code"),
    )
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn login_options_are_validated_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let with = fn(extra) {
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(
        ..hellhound.default_login(),
        extra_parameters: extra,
      ),
    )
  }
  let assert Error(hellhound.InvalidLoginOption(hellhound.ReservedParameter(
    "state",
  ))) = with([#("state", "x")])
  let assert Error(hellhound.InvalidLoginOption(hellhound.ReservedParameter(
    "Redirect_URI",
  ))) = with([#("Redirect_URI", "https://evil.example")])
  let assert Error(hellhound.InvalidLoginOption(hellhound.InvalidParameterValue(
    _,
  ))) = with([#("x", "a\nb")])
  // Login option values are bounded (2 KiB each).
  let assert Error(hellhound.InvalidLoginOption(hellhound.OptionTooLong("big"))) =
    with([#("big", string.repeat("a", 2049))])
  let assert Error(hellhound.InvalidLoginOption(hellhound.OptionTooLong(
    "login_hint",
  ))) =
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(
        ..hellhound.default_login(),
        login_hint: Some(string.repeat("h", 2049)),
      ),
    )
  let assert Ok(redirect) = with([#("resource", "https://api.example")])
  assert param(hellhound.login_url(redirect), "resource")
    == "https://api.example"
  let assert Error(hellhound.InvalidLoginOption(hellhound.InvalidOptionScope(_))) =
    hellhound.begin_login(
      client,
      hellhound.LoginOptions(..hellhound.default_login(), scopes: ["bad scope"]),
    )
  hellhound.stop(client)
  support.provider_stop(provider)
}

fn start_result(config: config.Config) -> Result(Nil, hellhound.StartError) {
  let assert Ok(client) = hellhound.new(config)
  case hellhound.start(client) {
    Ok(Nil) -> {
      hellhound.stop(client)
      Ok(Nil)
    }
    Error(error) -> Error(error)
  }
}

pub fn incompatible_providers_are_rejected_at_startup_test() {
  let cases = [
    #(support.NoS256, Error(hellhound.ProviderIncompatible([hellhound.NoS256]))),
    #(
      support.RequiresPar,
      Error(
        hellhound.ProviderIncompatible([hellhound.RequiresPushedAuthorization]),
      ),
    ),
    #(
      support.Hs256Only,
      Error(
        hellhound.ProviderIncompatible([hellhound.NoCommonSigningAlgorithm]),
      ),
    ),
    #(
      support.WrongIssuer,
      Error(hellhound.DiscoveryFailed(hellhound.IssuerMismatch)),
    ),
  ]
  list.each(cases, fn(c) {
    let provider = support.provider_start(c.0)
    assert start_result(settings(provider)) == c.1
    support.provider_stop(provider)
  })
}

/// Every incompatibility at once, in the order they are reported.
pub fn provider_problems_are_reported_in_order_test() {
  let provider = support.provider_start(support.IncompatibleThroughout)
  let secret = config.secret(string.repeat("s", 32))
  let incompatible =
    config.new(
      issuer: support.provider_issuer(provider),
      client_id: "hellhound-rp",
      redirect_uri: "https://app.example/callback",
      authentication: config.ClientSecretJwt(secret),
    )
    |> config.with_trust(config.TrustAnchorsPem(support.ca_pem()))
    |> config.with_destinations(config.AllowLoopbackForTesting)
  assert start_result(incompatible)
    == Error(
      hellhound.ProviderIncompatible([
        hellhound.NoS256,
        hellhound.AuthorizationCodeGrantUnsupported,
        hellhound.ResponseModeUnsupported,
        hellhound.AuthenticationMethodUnsupported,
        hellhound.NoCommonSigningAlgorithm,
        hellhound.NoCommonAssertionAlgorithm,
        hellhound.RequiresPushedAuthorization,
        hellhound.RequiresRequestObjects,
        hellhound.InsecureAuthorizationEndpoint,
        hellhound.InsecureEndSessionEndpoint,
        hellhound.MissingTokenEndpoint,
      ]),
    )
  support.provider_stop(provider)
}

/// `AssumeS256WhenUnadvertised` accepts only a provider that omits
/// `code_challenge_methods_supported`; Hellhound still sends its S256 challenge.
pub fn unadvertised_pkce_is_accepted_only_by_explicit_policy_test() {
  let assume = fn(provider) {
    settings(provider)
    |> config.with_pkce_advertisement(config.AssumeS256WhenUnadvertised)
  }
  let provider = support.provider_start(support.UnadvertisedPkce)
  assert start_result(settings(provider))
    == Error(hellhound.ProviderIncompatible([hellhound.NoS256]))
  let client = start(assume(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  assert param(hellhound.login_url(redirect), "code_challenge_method") == "S256"
  assert string.length(param(hellhound.login_url(redirect), "code_challenge"))
    == 43
  hellhound.stop(client)
  support.provider_stop(provider)

  // Advertising methods without S256 is refused under either policy, and
  // so is an explicit empty list: only an omitted field is "unadvertised".
  list.each([support.NoS256, support.EmptyPkceMethods], fn(variant) {
    let provider = support.provider_start(variant)
    assert start_result(assume(provider))
      == Error(hellhound.ProviderIncompatible([hellhound.NoS256]))
    support.provider_stop(provider)
  })
}

/// An authorization endpoint may carry its own query, as Azure AD B2C's
/// policy parameter does.
pub fn authorization_endpoint_query_is_preserved_test() {
  let provider = support.provider_start(support.QueryInAuthorizationEndpoint)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  assert param(hellhound.login_url(redirect), "p") == "b2c_1_signin"
  assert string.length(param(hellhound.login_url(redirect), "code_challenge"))
    == 43
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// The browser is sent to the end-session endpoint with an ID-token hint,
/// so it must be HTTPS like the authorization endpoint.
pub fn insecure_end_session_endpoint_is_refused_test() {
  let provider = support.provider_start(support.InsecureEndSession)
  assert start_result(settings(provider))
    == Error(
      hellhound.ProviderIncompatible([hellhound.InsecureEndSessionEndpoint]),
    )
  support.provider_stop(provider)
}

/// The startup timeout bounds discovery and the first key load together.
pub fn startup_is_bounded_by_startup_timeout_test() {
  // Answers every request after 3 s.
  let server = support.server_start("localhost", support.Slow)
  let config =
    config.new(
      issuer: support.server_url(server, ""),
      client_id: "hellhound-rp",
      redirect_uri: "https://app.example/callback",
      authentication: config.ClientSecretBasic(config.secret("sentinel-secret")),
    )
    |> config.with_trust(config.TrustAnchorsPem(support.ca_pem()))
    |> config.with_destinations(config.AllowLoopbackForTesting)
    |> config.with_startup_timeout(duration.milliseconds(300))
  let started = secure.monotonic_ms()
  assert start_result(config) == Error(hellhound.StartupTimedOut)
  assert secure.monotonic_ms() - started < 2000
  support.server_stop(server)
}

pub fn loopback_provider_is_rejected_by_default_policy_test() {
  let provider = support.provider_start(support.Standard)
  assert start_result(
      settings(provider) |> config.with_destinations(config.PublicInternetOnly),
    )
    == Error(
      hellhound.DiscoveryFailed(hellhound.TransportFailure(
        evidence: hellhound.NotSent,
        reason: hellhound.DestinationRejected,
      )),
    )
  support.provider_stop(provider)
}

pub fn missing_issuer_parameter_follows_policy_test() {
  // The provider does not advertise RFC 9207: absence is accepted by the
  // default policy and rejected by AlwaysRequireIssuer.
  let provider = support.provider_start(support.NoIssParameter)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let url = hellhound.login_url(redirect)
  support.issue_code(provider, "no-iss", param(url, "nonce"))
  let assert Ok(_) =
    hellhound.complete_login(
      client,
      callback(redirect, [#("code", "no-iss"), #("state", param(url, "state"))]),
    )
  hellhound.stop(client)
  let strict =
    start(
      settings(provider)
      |> config.with_issuer_parameter(config.AlwaysRequireIssuer),
    )
  let assert Ok(redirect) =
    hellhound.begin_login(strict, hellhound.default_login())
  let url = hellhound.login_url(redirect)
  let assert Error(hellhound.CallbackRejected(hellhound.CallbackIssuerMissing)) =
    hellhound.complete_login(
      strict,
      callback(redirect, [#("code", "x"), #("state", param(url, "state"))]),
    )
  hellhound.stop(strict)
  support.provider_stop(provider)
}

pub fn denial_codes_are_closed_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let deny = fn(code) {
    let assert Ok(redirect) =
      hellhound.begin_login(client, hellhound.default_login())
    hellhound.complete_login(
      client,
      callback(redirect, [
        #("error", code),
        #("error_description", "secret-looking description"),
        #("state", param(hellhound.login_url(redirect), "state")),
        #("iss", support.provider_issuer(provider)),
      ]),
    )
  }
  assert deny("access_denied")
    == Error(hellhound.ProviderDenied(hellhound.AccessDenied))
  assert deny("consent_required")
    == Error(hellhound.ProviderDenied(hellhound.ConsentRequired))
  assert deny("made_up")
    == Error(hellhound.ProviderDenied(hellhound.OtherDenial))
  assert support.token_requests(provider) == 0
  hellhound.stop(client)
  support.provider_stop(provider)
}

/// A response that names another issuer is a mix-up (RFC 9207): the code is not
/// sent anywhere, and the login stays usable.
pub fn a_callback_from_another_issuer_is_refused_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let genuine = authorize(provider, redirect, "mix-up-code")
  let from = fn(issuer) {
    callback(redirect, [
      #("code", "mix-up-code"),
      #("state", param(hellhound.login_url(redirect), "state")),
      #("iss", issuer),
    ])
  }
  let refused =
    Error(hellhound.CallbackRejected(hellhound.CallbackIssuerMismatch))
  assert hellhound.complete_login(client, from("https://evil.example"))
    == refused
  // Compared as text: a trailing slash names another issuer.
  assert hellhound.complete_login(
      client,
      from(support.provider_issuer(provider) <> "/"),
    )
    == refused
  assert support.token_requests(provider) == 0
  let assert Ok(_) = hellhound.complete_login(client, genuine)
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn malformed_callbacks_are_refused_before_the_exchange_test() {
  let provider = support.provider_start(support.Standard)
  let client = start(settings(provider))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  let genuine = authorize(provider, redirect, "a-code")
  let query = option.unwrap(genuine.query, "")
  let state = "state=" <> param(hellhound.login_url(redirect), "state")
  let cases = [
    #(query <> "&code=a-code", hellhound.DuplicateCallbackParameter),
    #(query <> "&error=access_denied", hellhound.AmbiguousCallback),
    #("code=&" <> state, hellhound.EmptyCode),
    #(state, hellhound.MissingCode),
    #("code=abc", hellhound.MissingState),
    #("state=%zz&code=1", hellhound.CallbackEncodingInvalid),
    #(string.repeat("a", 20_000), hellhound.CallbackTooLarge),
  ]
  list.each(cases, fn(c) {
    assert hellhound.complete_login(
        client,
        support.query_callback(redirect, c.0),
      )
      == Error(hellhound.CallbackMalformed(c.1))
  })
  // A form-post body is refused while query mode is configured.
  assert hellhound.complete_login(
      client,
      support.form_callback(redirect, query),
    )
    == Error(hellhound.CallbackMalformed(hellhound.UnexpectedResponseMode))
  assert support.token_requests(provider) == 0
  let assert Ok(_) = hellhound.complete_login(client, genuine)
  hellhound.stop(client)
  support.provider_stop(provider)
}

pub fn form_post_mode_rejects_query_callbacks_test() {
  let provider = support.provider_start(support.Standard)
  let client =
    start(settings(provider) |> config.with_response_mode(config.FormPost))
  let assert Ok(redirect) =
    hellhound.begin_login(client, hellhound.default_login())
  assert param(hellhound.login_url(redirect), "response_mode") == "form_post"
  let query = authorize(provider, redirect, "form-code")
  let assert Error(hellhound.CallbackMalformed(hellhound.UnexpectedResponseMode)) =
    hellhound.complete_login(client, query)
  let body = option.unwrap(query.query, "") |> string.replace("%20", "+")
  let post = request.Request(..query, method: http.Post, query: None, body:)
  // A form post must declare its content type.
  let assert Error(hellhound.CallbackMalformed(
    hellhound.CallbackEncodingInvalid,
  )) = hellhound.complete_login(client, post)
  let assert Ok(_) =
    hellhound.complete_login(
      client,
      request.set_header(
        post,
        "content-type",
        "application/x-www-form-urlencoded",
      ),
    )
  hellhound.stop(client)
  support.provider_stop(provider)
}
