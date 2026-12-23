//// Hellhound: a typed OpenID Connect relying party and OAuth client.
////
//// This module is the canonical owner of verified identity and sessions. A
//// `VerifiedIdentity` exists only after Hellhound verified an ID token for a
//// login transaction sealed into the browser's login cookie, and compared
//// the verified issuer, audience, authorized party, subject and nonce with
//// that transaction. A `Session` exists only after custody confirmed the
//// installation of that identity and its tokens.
////
//// ```gleam
//// let assert Ok(client) = hellhound.new(config)
//// let assert Ok(Nil) = hellhound.start(client)   // or hellhound.supervised(client)
////
//// // GET /login
//// let assert Ok(redirect) = hellhound.begin_login(client, hellhound.default_login())
//// hellhound.login_response(response.new(303), redirect)   // Location, login cookie
////
//// // GET or POST /auth/callback
//// let response = case hellhound.complete_login(client, request) {
////   Ok(session) -> ...   // keep hellhound.session_reference(session) in the app's session
////   Error(error) -> ...  // hellhound.login_error_action(error): Reauthenticate, RejectRequest, ...
//// }
//// hellhound.callback_response(response, client, request)   // drops the login cookie
////
//// // Any later request
//// use session <- result.try(hellhound.restore_session(client, reference))
//// use access <- result.map(hellhound.access_token(client, session))
//// hellhound.authorize(api_request, access.token)
////
//// // A permission check: claims no older than the application's bound
//// let assert Ok(age) = hellhound.claims_age(client, duration.minutes(15))   // once, at startup
//// use current <- result.try(hellhound.current_identity(client, session, age))
//// hellhound.decode_claims(hellhound.current_claims(current), roles_decoder)
//// ```
////
//// A session read returns the claims of the latest verified ID token.
//// `session_identity` is that read without any check and is not for
//// authorization; `current_identity` bounds the age of the claims.
////
//// Error unions may gain variants. Branch on the `Action` that
//// `login_error_action` and `session_error_action` return, and log with the
//// `describe_*` functions.

import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/http
import gleam/http/cookie
import gleam/http/request.{type Request}
import gleam/http/response.{type Response}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/static_supervisor as supervisor
import gleam/otp/supervision
import gleam/result
import gleam/set
import gleam/string
import gleam/time/duration.{type Duration}
import gleam/time/timestamp.{type Timestamp}
import gleam/uri
import hellhound/config.{type Config, type ConfigError}
import hellhound/internal/callback
import hellhound/internal/custody
import hellhound/internal/login
import hellhound/internal/memory_store
import hellhound/internal/native/client as native
import hellhound/internal/native/provider
import hellhound/internal/port
import hellhound/internal/protocol
import hellhound/internal/redacted.{type Redacted}
import hellhound/internal/runtime
import hellhound/internal/sealed
import hellhound/internal/secure
import hellhound/internal/settings.{type Settings}
import hellhound/internal/sweeper
import hellhound/internal/transport
import hellhound/telemetry
import sinal
import sinal/correlation.{type Correlation}

// ===========================================================================
// Client lifecycle

/// A Hellhound client. `new` validates the configuration and allocates the
/// names of the client's processes once, so the value stays valid when a
/// supervisor restarts them.
pub type Client =
  runtime.Client

/// Why a client did not start. May gain variants.
pub type StartError {
  /// The configuration is invalid (`config.describe_config_error`).
  InvalidConfig(List(ConfigError))
  /// Discovery through Hellhound's transport failed.
  DiscoveryFailed(ProviderFailure)
  /// The provider's metadata is incompatible with Hellhound's policy.
  ProviderIncompatible(List(Incompatibility))
  /// Discovery or previous-process cleanup exceeded the startup timeout.
  StartupTimedOut
  /// The client's processes are already running.
  AlreadyStarted
  /// A Hellhound process failed to start.
  ProcessStartFailed
}

/// A provider capability Hellhound's policy requires. May gain variants (PAR,
/// JAR support).
pub type Incompatibility {
  /// The provider does not advertise PKCE `S256` (with
  /// `AssumeS256WhenUnadvertised`: it lists other methods only).
  NoS256
  AuthorizationCodeGrantUnsupported
  /// The configured response mode is not advertised.
  ResponseModeUnsupported
  /// The configured client authentication method is not advertised.
  AuthenticationMethodUnsupported
  /// No configured ID-token algorithm is advertised.
  NoCommonSigningAlgorithm
  /// No configured client-assertion algorithm is advertised.
  NoCommonAssertionAlgorithm
  /// The provider requires pushed authorization requests.
  RequiresPushedAuthorization
  /// The provider requires signed request objects.
  RequiresRequestObjects
  /// The authorization endpoint is not an absolute `https` URI.
  InsecureAuthorizationEndpoint
  /// The end-session endpoint is not an absolute `https` URI.
  InsecureEndSessionEndpoint
  MissingTokenEndpoint
}

/// Validate a configuration and prepare a client. Starts nothing.
pub fn new(config: Config) -> Result(Client, StartError) {
  use _ <- result.try(
    config.validate(config) |> result.map_error(InvalidConfig),
  )
  let names =
    runtime.Names(
      supervisor: process.new_name("hellhound"),
      provider: process.new_name("hellhound_provider"),
      sweeper: process.new_name("hellhound_sweeper"),
      memory_custody: case config.custody_store {
        Some(_) -> None
        None -> Some(process.new_name("hellhound_custody"))
      },
      pool: transport.new_pool(),
    )
  let keys = case config.sealing_key {
    Some(key) -> sealed.keys(key, config.previous_sealing_keys)
    None -> sealed.ephemeral()
  }
  let timeout = config.store_timeout_ms
  let custody_port = case config.custody_store, names.memory_custody {
    Some(store), _ -> port.Port(store:, timeout_ms: timeout)
    None, Some(name) ->
      port.Port(
        store: memory_store.store(process.named_subject(name), timeout),
        timeout_ms: timeout,
      )
    None, None -> panic as "hellhound.new: no custody store"
  }
  let http =
    transport.Policy(..transport_policy(config), pool: Some(names.pool))
  let provider_handle =
    provider.Provider(
      process.named_subject(names.provider),
      // A key refetch takes up to one request timeout.
      config.request_timeout_ms + 1000,
    )
  Ok(runtime.Client(
    settings: config,
    provider: config.issuer <> " " <> config.client_id,
    names:,
    backend: native.new(config, provider_handle, http),
    custody: custody.Custody(
      port: custody_port,
      keys:,
      clock: config.clock,
      absolute: config.session_absolute_seconds,
      idle: config.session_idle_seconds,
      retention: config.login_lifetime_seconds,
      epoch: option.map(names.memory_custody, fn(name) {
        fn() { memory_store.epoch(process.named_subject(name), timeout) }
      }),
    ),
    http:,
    correlation: None,
  ))
}

/// Start the client's processes under a supervisor linked to the caller,
/// and wait for its first discovery and metadata compatibility check. Waits at most
/// the startup timeout (default 15 s).
pub fn start(client: Client) -> Result(Nil, StartError) {
  use _ <- result.try(ensure_applications())
  use _ <- result.try(case process.named(client.names.supervisor) {
    Ok(_) -> Error(AlreadyStarted)
    Error(Nil) -> Ok(Nil)
  })
  let settings = client.settings
  let deadline = secure.monotonic_ms() + settings.startup_timeout_ms
  use pid <- result.try(start_tree(client, deadline))
  let handle =
    provider.Provider(
      process.named_subject(client.names.provider),
      settings.startup_timeout_ms,
    )
  let outcome = case
    provider.await_initial(handle, int.max(0, deadline - secure.monotonic_ms()))
  {
    Ok(Ok(metadata)) ->
      case compatibility(settings, metadata) {
        [] -> Ok(Nil)
        problems -> Error(ProviderIncompatible(problems))
      }
    Ok(Error(failure)) ->
      case secure.monotonic_ms() >= deadline {
        True -> Error(StartupTimedOut)
        False -> Error(DiscoveryFailed(provider_failure(failure)))
      }
    Error(_) ->
      case secure.monotonic_ms() >= deadline {
        True -> Error(StartupTimedOut)
        False -> Error(ProcessStartFailed)
      }
  }
  case outcome {
    Ok(Nil) -> Ok(Nil)
    Error(_) -> {
      // This PID is the tree this call created, never a later name owner.
      // Cleanup cannot extend the startup deadline by stop's five seconds.
      let monitor = process.monitor(pid)
      // When this process started the tree, it also stops being told of the exit.
      process.unlink(pid)
      request_shutdown(pid, int.max(0, deadline - secure.monotonic_ms()))
      let _ =
        process.new_selector()
        |> process.select_specific_monitor(monitor, fn(_) { Nil })
        |> process.selector_receive(int.max(0, deadline - secure.monotonic_ms()))
      process.demonitor_process(monitor)
      outcome
    }
  }
}

/// A child specification for an application supervision tree. The child
/// starts at once and discovers the provider in the background, retrying
/// with backoff from 1 s to 60 s; until discovery succeeds and the metadata
/// is compatible, operations fail with `ProviderNotReady`. A restart keeps
/// the same names, so `client` stays valid. Before reusing those names,
/// startup joins previous child processes within the configured startup
/// timeout. Background provider discovery then retries independently.
pub fn supervised(client: Client) -> supervision.ChildSpecification(Client) {
  supervision.supervisor(fn() {
    case
      ensure_applications()
      |> result.try(fn(_) {
        start_tree(
          client,
          secure.monotonic_ms() + client.settings.startup_timeout_ms,
        )
      })
    {
      Ok(pid) -> Ok(actor.Started(pid:, data: client))
      Error(error) -> Error(actor.InitFailed(describe_start_error(error)))
    }
  })
}

/// Request shutdown of the client's processes and wait up to five seconds
/// for supervisor exit. Any process that holds the client may call it, not
/// only the one that called `start`; the starting process keeps running.
/// Returning does not prove shutdown if that wait expires.
/// Cache exit triggers cancellation of its background fetch independently
/// of the provider timeout or a blocked telemetry handler; this call does
/// not synchronously join the worker.
/// A client started with `supervised` belongs to its parent supervisor:
/// stop it there, or the parent restarts it.
pub fn stop(client: Client) -> Nil {
  case process.named(client.names.supervisor) {
    Error(Nil) -> Nil
    Ok(pid) -> {
      let monitor = process.monitor(pid)
      // When this process started the tree, it also stops being told of the exit.
      process.unlink(pid)
      request_shutdown(pid, 5000)
      let _ =
        process.new_selector()
        |> process.select_specific_monitor(monitor, fn(_) { Nil })
        |> process.selector_receive(5000)
      process.demonitor_process(monitor)
      Nil
    }
  }
}

/// Ask the client supervisor `pid` to shut its children down and exit.
///
/// A supervisor obeys an exit signal only from its parent, so a signal from
/// any other process would be ignored. The system `terminate` request is
/// honoured from every caller. Reason `normal` still shuts every child down,
/// and it leaves the process that started the tree, which is linked to it,
/// running.
///
/// `sys:terminate` exits its caller when the supervisor is already gone or
/// does not answer within `timeout_ms`, so an unlinked helper makes the
/// request and the caller observes the supervisor through its own monitor.
fn request_shutdown(pid: process.Pid, timeout_ms: Int) -> Nil {
  process.spawn_unlinked(fn() { sys_terminate(pid, Normal, timeout_ms) })
  Nil
}

type ExitReason {
  Normal
}

@external(erlang, "sys", "terminate")
fn sys_terminate(pid: process.Pid, reason: ExitReason, timeout_ms: Int) -> Nil

/// A view of the client whose events and provider requests carry
/// `correlation` (`hellhound/telemetry`, HTTP Gun's events). Pure: the
/// underlying processes are shared.
pub fn with_correlation(client: Client, correlation: Correlation) -> Client {
  let http = transport.Policy(..client.http, correlation: Some(correlation))
  runtime.Client(
    ..client,
    correlation: Some(correlation),
    http:,
    backend: native.with_policy(client.backend, http),
  )
}

fn ensure_applications() -> Result(Nil, StartError) {
  case secure.ensure_applications() {
    True -> Ok(Nil)
    False -> Error(ProcessStartFailed)
  }
}

fn start_tree(
  client: Client,
  deadline: Int,
) -> Result(process.Pid, StartError) {
  let settings = client.settings
  let names = client.names
  use _ <- result.try(case process.named(names.supervisor) {
    Ok(_) -> Error(AlreadyStarted)
    Error(Nil) -> Ok(Nil)
  })
  use _ <- result.try(
    runtime.await_previous_children(names, deadline)
    |> result.replace_error(StartupTimedOut),
  )
  let accept = fn(metadata) { compatibility(settings, metadata) == [] }
  let memory = fn(builder, name) {
    case name {
      None -> builder
      Some(name) ->
        supervisor.add(
          builder,
          supervision.worker(fn() { memory_store.start(name, settings.clock) }),
        )
    }
  }
  let builder =
    supervisor.new(supervisor.OneForOne)
    |> supervisor.restart_tolerance(intensity: 10, period: 60)
    |> supervisor.add(transport.pool_child(client.http, names.pool))
    |> supervisor.add(
      supervision.worker(fn() {
        provider.start(
          names.provider,
          settings.issuer,
          client.http,
          accept,
          settings.monotonic_clock,
        )
      }),
    )
  let builder =
    builder
    |> memory(names.memory_custody)
    |> supervisor.add(
      supervision.worker(fn() {
        sweeper.start(names.sweeper, [client.custody.port], settings.clock)
      }),
    )
  case supervisor.start(builder) {
    Error(_) -> Error(ProcessStartFailed)
    Ok(actor.Started(pid:, ..)) ->
      case process.register(pid, names.supervisor) {
        Ok(Nil) -> Ok(pid)
        Error(Nil) -> {
          process.unlink(pid)
          process.kill(pid)
          Error(AlreadyStarted)
        }
      }
  }
}

fn transport_policy(settings: Settings) -> transport.Policy {
  let #(allow_loopback, allow_private) = case settings.destinations {
    settings.PublicOnly -> #(False, False)
    settings.AllowLoopback -> #(True, False)
    settings.AllowPrivate -> #(False, True)
  }
  transport.Policy(
    ..transport.policy(case settings.trust {
      settings.Anchors(ders) -> transport.Anchors(ders)
      _ -> transport.SystemTrust
    }),
    allow_loopback:,
    allow_private:,
    allowed_hosts: settings.allowed_hosts,
    timeout_ms: settings.request_timeout_ms,
    max_body: settings.max_response_bytes,
  )
}

fn compatibility(
  settings: Settings,
  metadata: protocol.Metadata,
) -> List(Incompatibility) {
  let method = settings.authentication_method(settings)
  let assertion_algorithms = settings.assertion_algorithms(settings)
  let client_checks = [
    #(
      list.contains(metadata.auth_methods, method),
      AuthenticationMethodUnsupported,
    ),
    #(
      assertion_algorithms == []
        || list.any(assertion_algorithms, list.contains(
        metadata.auth_signing_algorithms,
        _,
      )),
      NoCommonAssertionAlgorithm,
    ),
    #(option.is_some(metadata.token_endpoint), MissingTokenEndpoint),
  ]
  let login_checks = [
    #(
      case metadata.code_challenge_methods {
        Some(methods) -> list.contains(methods, "S256")
        // Omitted entirely: acceptable only under the explicit opt-in.
        None -> settings.assume_s256
      },
      NoS256,
    ),
    #(
      list.contains(metadata.grant_types, "authorization_code"),
      AuthorizationCodeGrantUnsupported,
    ),
    #(
      list.contains(
        metadata.response_modes,
        response_mode_name(settings.response_mode),
      ),
      ResponseModeUnsupported,
    ),
    #(
      list.any(settings.signing_algorithms, list.contains(
        metadata.id_token_algorithms,
        _,
      )),
      NoCommonSigningAlgorithm,
    ),
    #(!metadata.requires_par, RequiresPushedAuthorization),
    #(!metadata.requires_signed_request_object, RequiresRequestObjects),
    #(https_uri(metadata.authorization_endpoint), InsecureAuthorizationEndpoint),
    #(
      option.map(metadata.end_session_endpoint, https_uri)
        |> option.unwrap(True),
      InsecureEndSessionEndpoint,
    ),
  ]
  let checks = case settings.mode {
    settings.RelyingParty ->
      list.append(login_checks, client_checks)
      |> list.sort(fn(a, b) { int.compare(check_order(a.1), check_order(b.1)) })
    settings.ServiceClient -> client_checks
    settings.ResourceServer -> []
  }
  list.filter_map(checks, fn(check) {
    case check.0 {
      True -> Error(Nil)
      False -> Ok(check.1)
    }
  })
}

fn check_order(problem: Incompatibility) -> Int {
  case problem {
    NoS256 -> 0
    AuthorizationCodeGrantUnsupported -> 1
    ResponseModeUnsupported -> 2
    AuthenticationMethodUnsupported -> 3
    NoCommonSigningAlgorithm -> 4
    NoCommonAssertionAlgorithm -> 5
    RequiresPushedAuthorization -> 6
    RequiresRequestObjects -> 7
    InsecureAuthorizationEndpoint -> 8
    InsecureEndSessionEndpoint -> 9
    MissingTokenEndpoint -> 10
  }
}

fn https_uri(value: String) -> Bool {
  case uri.parse(value) {
    Ok(uri.Uri(scheme: Some("https"), host: Some(host), fragment: None, ..)) ->
      host != ""
    _ -> False
  }
}

fn response_mode_name(mode: settings.ResponseMode) -> String {
  case mode {
    settings.Query -> "query"
    settings.FormPost -> "form_post"
  }
}

pub fn describe_start_error(error: StartError) -> String {
  case error {
    InvalidConfig(errors) ->
      "invalid configuration: "
      <> string.join(list.map(errors, config.describe_config_error), "; ")
    DiscoveryFailed(failure) ->
      "provider discovery failed: " <> describe_provider_failure(failure)
    ProviderIncompatible(problems) ->
      "the provider is incompatible with Hellhound's policy: "
      <> string.join(list.map(problems, describe_incompatibility), "; ")
    StartupTimedOut ->
      "discovery or previous-process cleanup exceeded the startup timeout (with_startup_timeout)"
    AlreadyStarted -> "the client is already started"
    ProcessStartFailed -> "a Hellhound process failed to start"
  }
}

fn describe_incompatibility(problem: Incompatibility) -> String {
  case problem {
    NoS256 -> "PKCE S256 is not advertised"
    AuthorizationCodeGrantUnsupported ->
      "the authorization code grant is not advertised"
    ResponseModeUnsupported -> "the configured response mode is not advertised"
    AuthenticationMethodUnsupported ->
      "the configured client authentication method is not advertised"
    NoCommonSigningAlgorithm -> "no configured ID-token algorithm is advertised"
    NoCommonAssertionAlgorithm ->
      "no configured client-assertion algorithm is advertised"
    RequiresPushedAuthorization ->
      "the provider requires pushed authorization requests"
    RequiresRequestObjects -> "the provider requires signed request objects"
    InsecureAuthorizationEndpoint -> "the authorization endpoint is not https"
    InsecureEndSessionEndpoint -> "the end-session endpoint is not https"
    MissingTokenEndpoint -> "the provider has no token endpoint"
  }
}

// ===========================================================================
// Failure vocabulary

/// A provider interaction failure, without provider content. May gain
/// variants.
pub type ProviderFailure {
  /// Metadata or keys are not loaded (startup in progress, or the provider
  /// is unreachable); nothing was sent.
  ProviderNotReady
  /// Transport failure, with evidence of whether the request may have
  /// reached the provider.
  TransportFailure(evidence: Evidence, reason: TransportReason)
  /// The provider answered with an error status.
  ProviderStatus(status: Int, error: OAuthError)
  /// The provider's response could not be used.
  MalformedProviderResponse
  /// The provider's metadata issuer differs from the configured issuer.
  IssuerMismatch
  /// A backend failure Hellhound does not classify further.
  UnclassifiedBackendFailure
  /// `current_identity` did not start a claims renewal: an earlier renewal on
  /// this node met a provider fault less than 60 s ago, or the one probe
  /// after that window has not reported yet. Nothing was sent.
  RenewalPaused
}

/// Whether a failed request may have reached the provider.
pub type Evidence {
  /// Proven not sent.
  NotSent
  /// May have been sent.
  MaybeSent
}

/// Closed transport failure reasons. May gain variants as HTTP Gun does.
pub type TransportReason {
  DestinationRejected
  InsecureScheme
  InvalidDestination
  ResolutionFailed
  ConnectionRefused
  ConnectionFailed
  TlsRejected
  Timeout
  ResponseTooLarge
  ResponseHeadersTooLarge
  MalformedHttp
  /// The response failed or ended early after the request may have been
  /// sent.
  ReceiveFailed
  UnsupportedContentEncoding
  OtherTransportFailure
}

/// OAuth error codes from provider error responses (IANA registry; may gain
/// variants). Descriptions and URIs are discarded.
pub type OAuthError {
  InvalidRequest
  InvalidClient
  InvalidGrant
  UnauthorizedClient
  UnsupportedGrantType
  InvalidScope
  InvalidToken
  InsufficientScope
  OtherOAuthError
  NoOAuthError
}

/// What a caller should do about an error. Closed.
pub type Action {
  /// Send the user through login again.
  Reauthenticate
  /// Nothing was decided; the same operation may be tried again later.
  RetryLater
  /// Pass the carried recovery value to `recover_custody` or
  /// `recover_refresh`; neither contacts the provider again.
  Recover
  /// A configuration or provider-compatibility problem an operator must fix.
  FixConfiguration
  /// The incoming request is invalid (answer 400); do not retry it.
  RejectRequest
}

pub fn describe_provider_failure(failure: ProviderFailure) -> String {
  case failure {
    ProviderNotReady -> "the provider's metadata or keys are not loaded"
    TransportFailure(evidence:, reason:) ->
      telemetry.transport_reason_name(to_telemetry_reason(reason))
      <> case evidence {
        NotSent -> " (not sent)"
        MaybeSent -> " (may have been sent)"
      }
    ProviderStatus(status:, error:) ->
      "the provider answered "
      <> int.to_string(status)
      <> " "
      <> oauth_error_name(error)
    MalformedProviderResponse -> "the provider's response could not be used"
    IssuerMismatch -> "the provider's metadata names another issuer"
    UnclassifiedBackendFailure -> "an unclassified provider failure"
    RenewalPaused ->
      "claims renewal is paused after a renewal on this node was quarantined"
  }
}

fn failure_action(failure: ProviderFailure) -> Action {
  case failure {
    ProviderNotReady | TransportFailure(..) | MalformedProviderResponse ->
      RetryLater
    ProviderStatus(status:, ..) if status >= 500 -> RetryLater
    ProviderStatus(..) | IssuerMismatch -> FixConfiguration
    UnclassifiedBackendFailure | RenewalPaused -> RetryLater
  }
}

fn oauth_error_name(error: OAuthError) -> String {
  case error {
    InvalidRequest -> "invalid_request"
    InvalidClient -> "invalid_client"
    InvalidGrant -> "invalid_grant"
    UnauthorizedClient -> "unauthorized_client"
    UnsupportedGrantType -> "unsupported_grant_type"
    InvalidScope -> "invalid_scope"
    InvalidToken -> "invalid_token"
    InsufficientScope -> "insufficient_scope"
    OtherOAuthError -> "another OAuth error"
    NoOAuthError -> "without an OAuth error"
  }
}

fn to_telemetry_reason(reason: TransportReason) -> telemetry.TransportReason {
  case reason {
    DestinationRejected -> telemetry.DestinationRejected
    InsecureScheme -> telemetry.InsecureScheme
    InvalidDestination -> telemetry.InvalidDestination
    ResolutionFailed -> telemetry.ResolutionFailed
    ConnectionRefused -> telemetry.ConnectionRefused
    ConnectionFailed -> telemetry.ConnectionFailed
    TlsRejected -> telemetry.TlsRejected
    Timeout -> telemetry.Timeout
    ResponseTooLarge -> telemetry.ResponseTooLarge
    ResponseHeadersTooLarge -> telemetry.ResponseHeadersTooLarge
    MalformedHttp -> telemetry.MalformedHttp
    ReceiveFailed -> telemetry.ReceiveFailed
    UnsupportedContentEncoding -> telemetry.UnsupportedContentEncoding
    OtherTransportFailure -> telemetry.OtherTransportFailure
  }
}

// ===========================================================================
// Login start

pub type Prompt {
  PromptNone
  PromptLogin
  PromptConsent
  PromptSelectAccount
}

/// Per-login options. Build from `default_login()` with record update, so
/// a new option never breaks the call.
pub type LoginOptions {
  LoginOptions(
    /// Scopes added to the configured scopes for this login.
    scopes: List(String),
    prompt: List(Prompt),
    /// Maximum authentication age. When set, the ID token must carry
    /// `auth_time` within this age.
    max_age: Option(Duration),
    login_hint: Option(String),
    acr_values: List(String),
    ui_locales: List(String),
    /// Extension parameters, such as RFC 8707 `resource`. Reserved
    /// OAuth/OIDC parameter names are rejected.
    extra_parameters: List(#(String, String)),
    /// The redirect URI for this login. `None` uses the one configured with
    /// `config.new`; `Some(uri)` must equal that URI or one given to
    /// `config.with_allowed_redirect_uris` exactly, or the login fails with
    /// `InvalidLoginOption(RedirectUriNotAllowed)`. The callback is
    /// exchanged with the same URI.
    redirect_uri: Option(String),
  )
}

pub fn default_login() -> LoginOptions {
  LoginOptions(
    scopes: [],
    prompt: [],
    max_age: None,
    login_hint: None,
    acr_values: [],
    ui_locales: [],
    extra_parameters: [],
    redirect_uri: None,
  )
}

/// A started login: the provider URL and the sealed login cookie to set.
/// `string.inspect` shows neither.
pub opaque type LoginRedirect {
  LoginRedirect(
    url: Redacted(String),
    cookie_name: String,
    cookie_value: Redacted(String),
    same_site: cookie.SameSitePolicy,
    max_age: Int,
  )
}

/// The provider authorization URL to send the browser to.
pub fn login_url(redirect: LoginRedirect) -> String {
  redacted.reveal(redirect.url)
}

/// Turn `response` into the login redirect: `303 See Other` to the provider,
/// the login cookie and `Cache-Control: no-store`.
///
/// The login cookie holds the pending login (state, nonce, PKCE verifier,
/// redirect URI, issuer, client id and expiry) sealed with the client's
/// sealing key. It is named `__Host-hellhound_login_` followed by a digest
/// of the state, so each login has its own cookie. The `__Host-` prefix makes
/// the browser accept it only as `Secure`, `Path=/` and without `Domain`, so
/// a sibling subdomain cannot plant one. It is also `HttpOnly`,
/// `SameSite=Lax` (`None` for form-post callbacks) and kept for the login
/// lifetime.
pub fn login_response(
  response: Response(b),
  redirect: LoginRedirect,
) -> Response(b) {
  response
  |> response.set_header("location", redacted.reveal(redirect.url))
  |> response.set_header("cache-control", "no-store")
  |> response.set_cookie(
    redirect.cookie_name,
    redacted.reveal(redirect.cookie_value),
    login_cookie_attributes(redirect.same_site, redirect.max_age),
  )
  |> fn(r) { response.Response(..r, status: 303) }
}

/// `__Host-` cookie attributes: `Secure`, `Path=/` and no `Domain`.
fn login_cookie_attributes(
  same_site: cookie.SameSitePolicy,
  max_age: Int,
) -> cookie.Attributes {
  cookie.Attributes(
    max_age: Some(max_age),
    domain: None,
    path: Some("/"),
    secure: True,
    http_only: True,
    same_site: Some(same_site),
  )
}

fn same_site(settings: Settings) -> cookie.SameSitePolicy {
  case settings.response_mode {
    settings.Query -> cookie.Lax
    // The provider posts the callback from its own site.
    settings.FormPost -> cookie.None
  }
}

pub type LoginOptionProblem {
  InvalidOptionScope(String)
  ReservedParameter(String)
  InvalidParameterValue(String)
  /// A login option value longer than 2 KiB.
  OptionTooLong(String)
  InvalidMaxAge
  /// `redirect_uri` is neither the configured redirect URI nor one of
  /// `config.with_allowed_redirect_uris`, compared exactly.
  RedirectUriNotAllowed
  /// The sealed login cookie, with this login's scopes, would exceed the
  /// 4 KiB a browser keeps per cookie, so its callback could never complete.
  LoginCookieTooLarge
}

const max_option_bytes = 2048

/// The bytes a browser keeps for one cookie's name and value.
const max_cookie_bytes = 4096

const reserved_parameters = [
  "response_type", "client_id", "redirect_uri", "state", "nonce", "scope",
  "code_challenge", "code_challenge_method", "response_mode", "request",
  "request_uri", "prompt", "max_age", "login_hint", "acr_values", "ui_locales",
  "claims", "dpop_jkt", "iss", "code_verifier", "client_secret",
  "client_assertion", "client_assertion_type", "registration", "id_token_hint",
]

/// Begin a login: generate state, nonce and PKCE verifier from the OS
/// CSPRNG and return the redirect, which carries the pending login sealed
/// for the browser's login cookie. Send it with `login_response`.
///
/// The server stores nothing, so login starts need no capacity and cannot
/// fill one. Each login has its own cookie, so logins started in several
/// tabs of one browser complete independently.
pub fn begin_login(
  client: Client,
  options: LoginOptions,
) -> Result(LoginRedirect, LoginError) {
  use _ <- result.try(case client.settings.mode {
    settings.RelyingParty -> Ok(Nil)
    _ -> Error(LoginNotConfigured)
  })
  use extension <- result.try(
    login_extension(options) |> result.map_error(InvalidLoginOption),
  )
  use redirect_uri <- result.try(
    login_redirect_uri(client.settings, options.redirect_uri)
    |> result.map_error(InvalidLoginOption),
  )
  use metadata <- result.try(
    native.metadata(client.backend)
    |> result.map_error(fn(f) { LoginProviderUnavailable(provider_failure(f)) }),
  )
  use _ <- result.try(case compatibility(client.settings, metadata) {
    [] -> Ok(Nil)
    problems -> Error(LoginProviderIncompatible(problems))
  })
  let state = secure.random_token(32)
  let nonce = secure.random_token(32)
  let verifier = secure.random_token(32)
  let scopes =
    ["openid", ..client.settings.scopes]
    |> list.append(options.scopes)
    |> list.unique
  let mode = response_mode_name(client.settings.response_mode)
  use url <- result.try(
    native.authorization_url(
      client.backend,
      protocol.AuthorizationParams(
        redirect_uri:,
        state:,
        nonce:,
        verifier:,
        scopes:,
        response_mode: mode,
        extension:,
      ),
    )
    |> result.map_error(fn(f) { LoginProviderUnavailable(provider_failure(f)) }),
  )
  use _ <- result.try(check_authorization_url(
    url,
    metadata.authorization_endpoint,
    state:,
    nonce:,
    challenge: secure.s256(verifier),
    redirect_uri:,
    client_id: client.settings.client_id,
  ))
  let lifetime = client.settings.login_lifetime_seconds
  let material =
    login.Material(
      state:,
      nonce:,
      verifier:,
      redirect_uri:,
      scopes:,
      max_age: option.map(options.max_age, whole_seconds),
      issuer: client.settings.issuer,
      client_id: client.settings.client_id,
      expires_at: client.settings.clock() + lifetime,
    )
  let cookie_name = login.cookie_name(state)
  let cookie_value = login.seal(client.custody.keys, material)
  use _ <- result.try(
    case
      bit_array.byte_size(bit_array.from_string(cookie_name))
      + 1
      + bit_array.byte_size(bit_array.from_string(cookie_value))
      <= max_cookie_bytes
    {
      True -> Ok(Nil)
      False -> Error(InvalidLoginOption(LoginCookieTooLarge))
    },
  )
  Ok(LoginRedirect(
    url: redacted.new(url),
    cookie_name:,
    cookie_value: redacted.new(cookie_value),
    same_site: same_site(client.settings),
    max_age: lifetime,
  ))
}

/// The configured redirect URI, or the login's choice when it is exactly
/// one the configuration allows. No normalisation: a URI that differs in
/// any byte (case, port, trailing slash, encoding) is refused.
fn login_redirect_uri(
  settings: Settings,
  chosen: Option(String),
) -> Result(String, LoginOptionProblem) {
  case chosen {
    None -> Ok(settings.redirect_uri)
    Some(uri) ->
      case
        uri == settings.redirect_uri
        || list.contains(settings.allowed_redirect_uris, uri)
      {
        True -> Ok(uri)
        False -> Error(RedirectUriNotAllowed)
      }
  }
}

fn whole_seconds(value: Duration) -> Int {
  let #(seconds, _) = duration.to_seconds_and_nanoseconds(value)
  seconds
}

fn login_extension(
  options: LoginOptions,
) -> Result(List(#(String, String)), LoginOptionProblem) {
  let long = fn(value) {
    bit_array.byte_size(bit_array.from_string(value)) > max_option_bytes
  }
  use _ <- result.try(
    list.try_each(options.scopes, fn(scope) {
      case secure.valid_scope(scope) && !long(scope) {
        True -> Ok(Nil)
        False -> Error(InvalidOptionScope(scope))
      }
    }),
  )
  use _ <- result.try(
    list.try_each(options.extra_parameters, fn(param) {
      case list.contains(reserved_parameters, string.lowercase(param.0)) {
        True -> Error(ReservedParameter(param.0))
        False ->
          case
            param.0 != ""
            && secure.printable(param.0)
            && secure.printable(param.1)
          {
            False -> Error(InvalidParameterValue(param.0))
            True ->
              case long(param.0) || long(param.1) {
                True -> Error(OptionTooLong(param.0))
                False -> Ok(Nil)
              }
          }
      }
    }),
  )
  use _ <- result.try(case options.max_age {
    Some(age) ->
      case duration.to_milliseconds(age) < 0 {
        True -> Error(InvalidMaxAge)
        False -> Ok(Nil)
      }
    None -> Ok(Nil)
  })
  use values <- result.try(
    list.try_map(
      [
        #("login_hint", option.unwrap(options.login_hint, "")),
        #("acr_values", string.join(options.acr_values, " ")),
        #("ui_locales", string.join(options.ui_locales, " ")),
      ],
      fn(pair) {
        case secure.printable(pair.1), long(pair.1) {
          False, _ -> Error(InvalidParameterValue(pair.0))
          True, True -> Error(OptionTooLong(pair.0))
          True, False -> Ok(pair)
        }
      },
    ),
  )
  let prompt =
    options.prompt
    |> list.map(fn(p) {
      case p {
        PromptNone -> "none"
        PromptLogin -> "login"
        PromptConsent -> "consent"
        PromptSelectAccount -> "select_account"
      }
    })
    |> list.unique
    |> string.join(" ")
  let max_age = case options.max_age {
    Some(age) -> int.to_string(whole_seconds(age))
    None -> ""
  }
  [#("prompt", prompt), #("max_age", max_age), ..values]
  |> list.filter(fn(pair) { pair.1 != "" })
  |> list.append(options.extra_parameters)
  |> Ok
}

/// Defence in depth: the authorization URL must target the discovered
/// authorization endpoint and carry exactly Hellhound's state, nonce, redirect
/// URI and S256 challenge, with no request object or request URI.
fn check_authorization_url(
  url: String,
  endpoint: String,
  state state: String,
  nonce nonce: String,
  challenge challenge: String,
  redirect_uri redirect_uri: String,
  client_id client_id: String,
) -> Result(Nil, LoginError) {
  let incompatible = Error(LoginProviderIncompatible([NoS256]))
  // The endpoint may carry its own query; Hellhound's parameters follow it.
  let prefix = case string.contains(endpoint, "?") {
    True -> endpoint <> "&"
    False -> endpoint <> "?"
  }
  case string.starts_with(url, prefix) {
    False -> incompatible
    True ->
      case uri.parse_query(string.drop_start(url, string.length(prefix))) {
        Ok(params) -> {
          let expect = fn(key, value) {
            list.filter(params, fn(p) { p.0 == key }) == [#(key, value)]
          }
          case
            expect("state", state)
            && expect("nonce", nonce)
            && expect("code_challenge", challenge)
            && expect("code_challenge_method", "S256")
            && expect("redirect_uri", redirect_uri)
            && expect("client_id", client_id)
            && expect("response_type", "code")
            && !list.any(params, fn(p) {
              p.0 == "request" || p.0 == "request_uri"
            })
          {
            True -> Ok(Nil)
            False -> incompatible
          }
        }
        Error(Nil) -> incompatible
      }
  }
}

// ===========================================================================
// Login completion

/// Why a login did not start, complete or recover. May gain variants;
/// branch on `login_error_action`.
pub type LoginError {
  /// A login option is invalid.
  InvalidLoginOption(LoginOptionProblem)
  /// The client was built with `service_client` or `resource_server`.
  LoginNotConfigured
  /// Provider metadata is unavailable.
  LoginProviderUnavailable(ProviderFailure)
  /// Provider metadata is no longer compatible with Hellhound's policy.
  LoginProviderIncompatible(List(Incompatibility))
  /// The callback is not a well-formed authorization response. Nothing was
  /// sent to the provider.
  CallbackMalformed(CallbackProblem)
  /// The callback does not match a login cookie this browser holds for this
  /// client. Nothing was sent to the provider.
  CallbackRejected(BindingProblem)
  /// The login lifetime ran out before the callback. Nothing was sent to
  /// the provider.
  LoginExpired
  /// The provider returned an error response. Nothing was sent to the
  /// token endpoint.
  ProviderDenied(Denial)
  /// The token request was proven not to have been sent. Start a new login.
  ProviderUnavailableBeforeExchange(ProviderFailure)
  /// The token endpoint rejected the exchange.
  ExchangeRejected(OAuthError)
  /// The exchange may have reached the provider but its outcome is unknown.
  /// The code is never retried; start a new login.
  ExchangeOutcomeUnknown
  /// Tokens were returned but the identity was not accepted.
  IdentityRejected(IdentityProblem)
  /// The login timeout ran out before the code was exchanged; nothing was
  /// sent. Start a new login.
  LoginTimedOut
  /// Identity was verified and custody installation was submitted, but its
  /// outcome is unknown. Call `recover_custody`; the authorization code is
  /// never exchanged again.
  CustodyUnconfirmed(CustodyRecovery)
  /// The recovery belongs to a different client configuration.
  RecoveryForeign
  /// The session this recovery installed has since ended; the recovery
  /// cannot bring it back.
  RecoveryEnded
  /// The recovery is older than the login lifetime; it is neither confirmed
  /// nor installed again. Start a new login.
  RecoveryExpired
}

pub type CallbackProblem {
  CallbackTooLarge
  CallbackEncodingInvalid
  DuplicateCallbackParameter
  MissingState
  MissingCode
  EmptyCode
  /// Both `code` and `error` are present.
  AmbiguousCallback
  InvalidCallbackValue
  /// A query callback arrived while form-post is configured, the reverse,
  /// or another HTTP method.
  UnexpectedResponseMode
}

pub type BindingProblem {
  /// The request carries no login cookie for the callback's state: the
  /// callback comes from a browser that did not start this login, the
  /// browser already sent this login's callback and its cookie was cleared,
  /// or the cookie outlived its `Max-Age`.
  LoginCookieMissing
  /// The login cookie did not open: it was altered, sealed for another
  /// state, or sealed under a key this client does not hold (for example an
  /// ephemeral key from before a restart).
  LoginCookieInvalid
  /// The login was started by a client with another issuer or client id
  /// that shares this client's sealing key.
  ForeignLogin
  /// `iss` differs from the configured issuer (RFC 9207).
  CallbackIssuerMismatch
  /// `iss` is required by policy but absent.
  CallbackIssuerMissing
}

/// Provider error codes (RFC 6749 §4.1.2.1, OIDC Core §3.1.2.6). May gain
/// variants. Descriptions are discarded.
pub type Denial {
  AccessDenied
  LoginRequired
  ConsentRequired
  InteractionRequired
  AccountSelectionRequired
  TemporarilyUnavailable
  ServerError
  InvalidRequestDenial
  UnauthorizedClientDenial
  UnsupportedResponseType
  InvalidScopeDenial
  OtherDenial
}

/// Why a verified-looking ID token was not accepted. May gain variants.
pub type IdentityProblem {
  /// The token response had no ID token.
  MissingIdToken
  BadSignature
  /// The ID token uses an algorithm outside the configured allowlist.
  AlgorithmNotAllowed
  /// `alg: none`.
  UnsignedIdToken
  /// An encrypted ID token without a nested signature.
  EncryptedUnsignedIdToken
  /// Encrypted ID tokens are not supported.
  EncryptedIdTokenUnsupported
  /// The signing key is unknown even after refreshing the provider keys.
  UnknownSigningKey
  IdTokenIssuerMismatch
  IdTokenAudienceMismatch
  AuthorizedPartyMismatch
  IdTokenExpired
  IdTokenNotYetValid
  NonceMismatch
  AccessTokenHashMismatch
  MissingClaim(String)
  SubjectMismatch
  /// `max_age` was requested and `auth_time` is absent, in the future, or
  /// too old.
  AuthenticationTooOld
  MalformedIdToken
  UnclassifiedIdentityFailure
}

/// Complete a login from the callback request (a `GET` with the query, or
/// a form `POST`, per the configured response mode) and the login cookie it
/// carries. Answer the request with `callback_response`, whatever the
/// result, so the browser drops the login cookie.
///
/// Order: parse strictly; open the login cookie named by the callback's
/// state; check its issuer, client id and expiry and the callback's `iss`;
/// exchange the code with the sealed PKCE verifier; verify the identity;
/// install custody. The whole operation is bounded by the login timeout
/// (default 30 s).
///
/// The server keeps no record of the login, so it cannot refuse a second
/// callback that carries the same cookie and code. The provider refuses the
/// second exchange of an authorization code, and a browser that received
/// `callback_response` no longer holds the cookie.
pub fn complete_login(
  client: Client,
  request: Request(String),
) -> Result(Session, LoginError) {
  let started = secure.monotonic_ms()
  let result = case client.settings.mode {
    settings.RelyingParty -> complete(client, request, started)
    _ -> Error(LoginNotConfigured)
  }
  emit_login(client, result, started)
  result
}

fn complete(
  client: Client,
  request: Request(String),
  started: Int,
) -> Result(Session, LoginError) {
  let deadline = started + client.settings.login_timeout_ms
  let remaining = fn() { deadline - secure.monotonic_ms() }
  use parsed <- result.try(parse_callback(client, request))
  use material <- result.try(open_login(client, parsed, request))
  use _ <- result.try(check_issuer_parameter(client, parsed))
  case parsed {
    callback.ErrorResponse(error:, ..) -> Error(ProviderDenied(denial(error)))
    callback.CodeResponse(code:, ..) ->
      case remaining() > 0 {
        False -> Error(LoginTimedOut)
        True -> exchange(client, material, code, remaining)
      }
  }
}

fn parse_callback(
  client: Client,
  request: Request(String),
) -> Result(callback.Parsed, LoginError) {
  let mode = client.settings.response_mode
  use raw <- result.try(case request.method, mode {
    http.Get, settings.Query -> Ok(option.unwrap(request.query, ""))
    http.Post, settings.FormPost ->
      case request.get_header(request, "content-type") {
        Ok(content_type) ->
          case
            string.starts_with(
              string.lowercase(string.trim(content_type)),
              "application/x-www-form-urlencoded",
            )
          {
            True -> Ok(request.body)
            False -> Error(CallbackMalformed(CallbackEncodingInvalid))
          }
        Error(Nil) -> Error(CallbackMalformed(CallbackEncodingInvalid))
      }
    _, _ -> Error(CallbackMalformed(UnexpectedResponseMode))
  })
  callback.parse(raw, mode == settings.FormPost)
  |> result.map_error(fn(problem) {
    CallbackMalformed(case problem {
      callback.InputTooLarge -> CallbackTooLarge
      callback.InvalidEncoding -> CallbackEncodingInvalid
      callback.DuplicateParameter -> DuplicateCallbackParameter
      callback.MissingState -> MissingState
      callback.MissingCode -> MissingCode
      callback.EmptyCode -> EmptyCode
      callback.AmbiguousResponse -> AmbiguousCallback
      callback.InvalidParameterValue -> InvalidCallbackValue
    })
  })
}

/// The login this browser holds for the callback's state, sealed by this
/// client and not expired.
fn open_login(
  client: Client,
  parsed: callback.Parsed,
  request: Request(String),
) -> Result(login.Material, LoginError) {
  let state = callback_state(parsed)
  let name = login.cookie_name(state)
  use value <- result.try(
    request.get_cookies(request)
    |> list.key_find(name)
    |> result.replace_error(CallbackRejected(LoginCookieMissing)),
  )
  use material <- result.try(
    login.open(client.custody.keys, state, value)
    |> result.replace_error(CallbackRejected(LoginCookieInvalid)),
  )
  use _ <- result.try(
    case
      material.issuer == client.settings.issuer
      && material.client_id == client.settings.client_id
    {
      True -> Ok(Nil)
      False -> Error(CallbackRejected(ForeignLogin))
    },
  )
  case client.settings.clock() < material.expires_at {
    True -> Ok(material)
    False -> Error(LoginExpired)
  }
}

fn callback_state(parsed: callback.Parsed) -> String {
  case parsed {
    callback.CodeResponse(state:, ..) | callback.ErrorResponse(state:, ..) ->
      state
  }
}

/// RFC 9207: the callback's `iss`, when present, is the configured issuer,
/// and it is present when policy or the provider requires it.
fn check_issuer_parameter(
  client: Client,
  parsed: callback.Parsed,
) -> Result(Nil, LoginError) {
  let issuer = case parsed {
    callback.CodeResponse(issuer:, ..) | callback.ErrorResponse(issuer:, ..) ->
      issuer
  }
  let configured_issuer = client.settings.issuer
  case issuer {
    Some(value) ->
      case value == configured_issuer {
        True -> Ok(Nil)
        False -> Error(CallbackRejected(CallbackIssuerMismatch))
      }
    None -> {
      let required = case client.settings.always_require_issuer {
        True -> True
        False ->
          case native.metadata(client.backend) {
            Ok(metadata) -> metadata.issuer_parameter_supported
            // Without current metadata, require the parameter.
            Error(_) -> True
          }
      }
      case required {
        True -> Error(CallbackRejected(CallbackIssuerMissing))
        False -> Ok(Nil)
      }
    }
  }
}

/// Turn `response` into the answer to a login callback: expire the login
/// cookie the callback names, so the browser holds it no longer. Call it
/// with the request given to `complete_login`, whatever that returned. A
/// request without a parseable state leaves `response` unchanged.
pub fn callback_response(
  response: Response(b),
  client: Client,
  request: Request(String),
) -> Response(b) {
  case parse_callback(client, request) {
    Error(_) -> response
    Ok(parsed) ->
      response.expire_cookie(
        response,
        login.cookie_name(callback_state(parsed)),
        login_cookie_attributes(same_site(client.settings), 0),
      )
  }
}

fn denial(code: String) -> Denial {
  case code {
    "access_denied" -> AccessDenied
    "login_required" -> LoginRequired
    "consent_required" -> ConsentRequired
    "interaction_required" -> InteractionRequired
    "account_selection_required" -> AccountSelectionRequired
    "temporarily_unavailable" -> TemporarilyUnavailable
    "server_error" -> ServerError
    "invalid_request" -> InvalidRequestDenial
    "unauthorized_client" -> UnauthorizedClientDenial
    "unsupported_response_type" -> UnsupportedResponseType
    "invalid_scope" -> InvalidScopeDenial
    _ -> OtherDenial
  }
}

fn exchange(
  client: Client,
  material: login.Material,
  code: String,
  remaining: fn() -> Int,
) -> Result(Session, LoginError) {
  let exchanged =
    native.exchange_code(
      native.within(client.backend, remaining()),
      code:,
      redirect_uri: material.redirect_uri,
      nonce: material.nonce,
      verifier: material.verifier,
    )
  use response <- result.try(exchanged |> result.map_error(exchange_failure))
  use #(identity, sealed_identity) <- result.try(
    accept_identity(client, material, response)
    |> result.map_error(IdentityRejected),
  )
  install(client, identity, sealed_identity, material, response, remaining)
}

fn exchange_failure(failure: protocol.Failure) -> LoginError {
  case failure {
    protocol.NotReady | protocol.Policy(_) ->
      ProviderUnavailableBeforeExchange(provider_failure(failure))
    protocol.Transport(sent: False, ..) ->
      ProviderUnavailableBeforeExchange(provider_failure(failure))
    protocol.Transport(sent: True, ..) -> ExchangeOutcomeUnknown
    protocol.Endpoint(status:, error:) if status == 400 || status == 401 ->
      case oauth_error(error) {
        NoOAuthError -> ExchangeOutcomeUnknown
        known -> ExchangeRejected(known)
      }
    protocol.Endpoint(..) -> ExchangeOutcomeUnknown
    protocol.Malformed -> ExchangeOutcomeUnknown
    protocol.IdTokenInvalid(reason:, claim:) ->
      IdentityRejected(identity_problem(reason, claim))
    protocol.UserinfoSubjectMismatch | protocol.Unmapped ->
      ExchangeOutcomeUnknown
  }
}

fn identity_problem(reason: String, claim: Option(String)) -> IdentityProblem {
  case reason {
    "subject_mismatch" -> SubjectMismatch
    "access_token_hash" -> AccessTokenHashMismatch
    "expired" -> IdTokenExpired
    "not_yet_valid" -> IdTokenNotYetValid
    "encrypted_unsigned" -> EncryptedUnsignedIdToken
    "encrypted_unsupported" -> EncryptedIdTokenUnsupported
    "alg_none" -> UnsignedIdToken
    "bad_signature" -> BadSignature
    "unknown_key" -> UnknownSigningKey
    "unsupported_algorithm" -> AlgorithmNotAllowed
    "malformed" -> MalformedIdToken
    "issuer_mismatch" -> IdTokenIssuerMismatch
    "audience_mismatch" -> IdTokenAudienceMismatch
    "authorized_party_mismatch" -> AuthorizedPartyMismatch
    "nonce_mismatch" -> NonceMismatch
    "missing_claim" -> MissingClaim(option.unwrap(claim, "other"))
    _ -> UnclassifiedIdentityFailure
  }
}

/// Hellhound's own binding checks on verified claims. The backend already
/// verified signature, issuer, audience, time, nonce and authorized party;
/// these checks bind the result to the consumed login and fail closed if a
/// backend did not.
fn accept_identity(
  client: Client,
  material: login.Material,
  response: protocol.TokenResponse,
) -> Result(#(VerifiedIdentity, custody.Identity), IdentityProblem) {
  use id_token <- result.try(
    case response.id_token, response.id_token_malformed {
      Some(id_token), False -> Ok(id_token)
      _, True -> Error(MalformedIdToken)
      None, False -> Error(MissingIdToken)
    },
  )
  let claims = id_token.claims
  let issuer = client.settings.issuer
  let client_id = client.settings.client_id
  use _ <- result.try(case protocol.string_claim(claims, "iss") {
    Some(value) if value == issuer -> Ok(Nil)
    _ -> Error(IdTokenIssuerMismatch)
  })
  use _ <- result.try(case protocol.audiences(claims) {
    [audience] if audience == client_id -> Ok(Nil)
    _ -> Error(IdTokenAudienceMismatch)
  })
  use _ <- result.try(case protocol.string_claim(claims, "azp") {
    None -> Ok(Nil)
    Some(value) if value == client_id -> Ok(Nil)
    Some(_) -> Error(AuthorizedPartyMismatch)
  })
  use subject <- result.try(case protocol.string_claim(claims, "sub") {
    Some(subject) if subject != "" -> Ok(subject)
    _ -> Error(MissingClaim("sub"))
  })
  use _ <- result.try(case protocol.string_claim(claims, "nonce") {
    Some(nonce) ->
      case secure.constant_time_equal(nonce, material.nonce) {
        True -> Ok(Nil)
        False -> Error(NonceMismatch)
      }
    None -> Error(NonceMismatch)
  })
  use _ <- result.try(case material.max_age {
    None -> Ok(Nil)
    Some(max_age) ->
      case protocol.int_claim(claims, "auth_time") {
        Some(auth_time) -> {
          let age = client.settings.clock() - auth_time
          // A future authentication time is not a recent authentication,
          // beyond the provider clock tolerance.
          let tolerance = client.settings.clock_tolerance_seconds
          case age >= 0 - tolerance && age <= max_age {
            True -> Ok(Nil)
            False -> Error(AuthenticationTooOld)
          }
        }
        None -> Error(AuthenticationTooOld)
      }
  })
  use _ <- result.try(case response.access_token {
    Some(_) -> Ok(Nil)
    None -> Error(MalformedIdToken)
  })
  // The verified payload, exactly as signed, is what custody seals.
  use claims_json <- result.try(
    payload_text(id_token.token) |> result.replace_error(MalformedIdToken),
  )
  Ok(#(
    VerifiedIdentity(
      issuer:,
      subject:,
      claims: redacted.new(claims),
      login: redacted.new(claims),
    ),
    custody.Identity(issuer:, subject:, claims: claims_json),
  ))
}

fn payload_text(token: String) -> Result(String, Nil) {
  case string.split(token, ".") {
    [_, payload, _] ->
      bit_array.base64_url_decode(payload) |> result.try(bit_array.to_string)
    _ -> Error(Nil)
  }
}

// ===========================================================================
// Identity

/// A verified identity. Constructed only by this module after verification
/// and Hellhound's binding checks. The stable key is `(issuer, subject)`;
/// email is an optional claim, never a key.
///
/// It holds two sets of verified claims:
///
/// - the **login claims**, from the ID token of the login. They never
///   change. Exactly three accessors read them: `authentication_time`, `acr`
///   and `amr`.
/// - the **current claims**, from the latest verified ID token: the login's,
///   until a refresh returns an ID token, which replaces them whole. Every
///   other accessor and `decode_claims` read them. A claim missing from the
///   latest token is gone, so a missing roles claim means no roles.
pub opaque type VerifiedIdentity {
  VerifiedIdentity(
    issuer: String,
    subject: String,
    /// The current claims.
    claims: Redacted(Dynamic),
    /// The login claims.
    login: Redacted(Dynamic),
  )
}

pub type IdentityKey {
  IdentityKey(issuer: String, subject: String)
}

pub fn identity_key(identity: VerifiedIdentity) -> IdentityKey {
  IdentityKey(issuer: identity.issuer, subject: identity.subject)
}

pub fn issuer(identity: VerifiedIdentity) -> String {
  identity.issuer
}

pub fn subject(identity: VerifiedIdentity) -> String {
  identity.subject
}

pub fn email(identity: VerifiedIdentity) -> Option(String) {
  protocol.string_claim(redacted.reveal(identity.claims), "email")
}

pub fn email_verified(identity: VerifiedIdentity) -> Option(Bool) {
  decode.run(
    redacted.reveal(identity.claims),
    decode.at(["email_verified"], decode.bool),
  )
  |> option.from_result
}

pub fn name(identity: VerifiedIdentity) -> Option(String) {
  protocol.string_claim(redacted.reveal(identity.claims), "name")
}

pub fn preferred_username(identity: VerifiedIdentity) -> Option(String) {
  protocol.string_claim(redacted.reveal(identity.claims), "preferred_username")
}

/// `auth_time` of the login, when the provider included it. Read from the
/// login claims: a refresh never changes it.
pub fn authentication_time(identity: VerifiedIdentity) -> Option(Timestamp) {
  protocol.int_claim(redacted.reveal(identity.login), "auth_time")
  |> option.map(timestamp.from_unix_seconds)
}

/// `acr` of the login. Read from the login claims: a refreshed ID token
/// with another `acr` does not change it. Use this for step-up checks.
pub fn acr(identity: VerifiedIdentity) -> Option(String) {
  protocol.string_claim(redacted.reveal(identity.login), "acr")
}

/// `amr` of the login. Read from the login claims, as `acr` is.
pub fn amr(identity: VerifiedIdentity) -> List(String) {
  decode.run(
    redacted.reveal(identity.login),
    decode.at(["amr"], decode.list(decode.string)),
  )
  |> result.unwrap([])
}

/// Decode the current claims into a caller-owned type. This reads the latest
/// verified ID token, including its `acr`, `amr` and `auth_time` members; the
/// accessors of those names read the login claims instead.
pub fn decode_claims(
  identity: VerifiedIdentity,
  decoder: decode.Decoder(a),
) -> Result(a, List(decode.DecodeError)) {
  decode.run(redacted.reveal(identity.claims), decoder)
}

/// The identity of a stored login, before any refresh: both claim sets are
/// the login claims.
fn identity_from(
  sealed: custody.Identity,
) -> Result(VerifiedIdentity, SessionError) {
  json.parse(sealed.claims, decode.dynamic)
  |> result.map(fn(claims) {
    VerifiedIdentity(
      issuer: sealed.issuer,
      subject: sealed.subject,
      claims: redacted.new(claims),
      login: redacted.new(claims),
    )
  })
  |> result.replace_error(SessionRecordUnreadable)
}

/// The identity of a custody record. The current claims are the payload of
/// the stored ID token, which publication replaces only with a verified
/// token of the same issuer and subject. A record without a readable stored
/// ID token reads the login claims.
fn identity_of(entry: custody.Entry) -> Result(VerifiedIdentity, SessionError) {
  use login <- result.map(identity_from(entry.identity))
  let current =
    option.to_result(entry.tokens.id_token, Nil)
    |> result.try(payload_text)
    |> result.try(fn(text) {
      json.parse(text, decode.dynamic) |> result.replace_error(Nil)
    })
  case current {
    Ok(claims) -> VerifiedIdentity(..login, claims: redacted.new(claims))
    Error(Nil) -> login
  }
}

/// `iat` of the current claims, in Unix seconds. Verification requires the
/// claim; a record without it reads as issued at the epoch, which is past
/// every bound.
fn claims_issued_at(identity: VerifiedIdentity) -> Int {
  protocol.int_claim(redacted.reveal(identity.claims), "iat")
  |> option.unwrap(0)
}

// ===========================================================================
// Sessions and custody

/// A session whose installation custody confirmed. It carries the verified
/// identity and a custody reference and revision; tokens stay in custody.
/// The value is a view of custody at the moment it was read: read the
/// session again (`restore_session`, or the session an operation returns) to
/// see claims a later refresh replaced.
pub opaque type Session {
  Session(
    identity: VerifiedIdentity,
    reference: Redacted(String),
    revision: Int,
    provider: String,
  )
}

/// The session's identity as custody held it when this session value was
/// read: the current claims, with the login's `authentication_time`, `acr`
/// and `amr`.
///
/// This read is unchecked: the claims may be as old as the session. Do not
/// decide permissions from it. For authorization use `current_identity`,
/// which bounds the age of the claims.
pub fn session_identity(session: Session) -> VerifiedIdentity {
  session.identity
}

/// The custody reference, for the application's own session cookie or
/// store. It is a random bearer value: keep it server-side or in an
/// encrypted, `HttpOnly` cookie. Custody stores only its digest.
pub fn session_reference(session: Session) -> String {
  redacted.reveal(session.reference)
}

/// Recovery for an installation whose outcome is unknown. It retains the
/// exact installation command, including token material; recovering never
/// exchanges the authorization code again.
pub opaque type CustodyRecovery {
  CustodyRecovery(provider: String, command: Redacted(custody.Install))
}

fn install(
  client: Client,
  identity: VerifiedIdentity,
  sealed_identity: custody.Identity,
  material: login.Material,
  response: protocol.TokenResponse,
  remaining: fn() -> Int,
) -> Result(Session, LoginError) {
  let now = client.settings.clock()
  let tokens =
    custody.Tokens(
      access_token: option.unwrap(response.access_token, ""),
      token_type: response.token_type,
      expires_at: option.map(response.expires_in, fn(s) { now + s }),
      refresh_token: response.refresh_token,
      id_token: option.map(response.id_token, fn(t) { t.token }),
      // RFC 6749 §5.1: `scope` is optional in the response "if identical to
      // the scope requested by the client", so an absent scope means the
      // requested one, not no scope.
      scopes: case response.scopes {
        [] -> material.scopes
        stated -> stated
      },
    )
  let command =
    custody.Install(
      reference: custody.new_reference(client.custody),
      command_id: secure.random_token(24),
      issued_at: now,
      provider: client.provider,
      identity: sealed_identity,
      evidence: custody.Evidence(
        nonce: material.nonce,
        auth_time: protocol.int_claim(
          redacted.reveal(identity.claims),
          "auth_time",
        ),
      ),
      tokens:,
    )
  let recovery =
    CustodyRecovery(provider: client.provider, command: redacted.new(command))
  case remaining() > 0 {
    False -> Error(CustodyUnconfirmed(recovery))
    True ->
      submit_install(
        client,
        custody.Custody(
          ..client.custody,
          port: port.within(client.custody.port, remaining()),
        ),
        recovery,
        identity,
      )
  }
}

fn submit_install(
  client: Client,
  owner: custody.Custody,
  recovery: CustodyRecovery,
  identity: VerifiedIdentity,
) -> Result(Session, LoginError) {
  let command = redacted.reveal(recovery.command)
  case custody.install(owner, command) {
    custody.Installed(revision:) ->
      Ok(Session(
        identity:,
        reference: redacted.new(command.reference),
        revision:,
        provider: client.provider,
      ))
    custody.InstallEnded -> Error(RecoveryEnded)
    custody.InstallExpired -> Error(RecoveryExpired)
    custody.InstallUnknown -> Error(CustodyUnconfirmed(recovery))
  }
}

/// Resubmit an installation whose outcome was unknown. Custody returns the
/// original session if it already accepted the command.
pub fn recover_custody(
  client: Client,
  recovery: CustodyRecovery,
) -> Result(Session, LoginError) {
  let started = secure.monotonic_ms()
  let result = case recovery.provider == client.provider {
    False -> Error(RecoveryForeign)
    True -> {
      let command = redacted.reveal(recovery.command)
      case identity_from(command.identity) {
        Ok(identity) ->
          submit_install(client, client.custody, recovery, identity)
        Error(_) -> Error(RecoveryEnded)
      }
    }
  }
  emit_login(client, result, started)
  result
}

/// What to do about a login error.
pub fn login_error_action(error: LoginError) -> Action {
  case error {
    InvalidLoginOption(_) | LoginNotConfigured -> FixConfiguration
    LoginProviderIncompatible(_) -> FixConfiguration
    LoginProviderUnavailable(failure) -> failure_action(failure)
    CallbackMalformed(_) | CallbackRejected(_) -> RejectRequest
    LoginExpired -> Reauthenticate
    ProviderDenied(TemporarilyUnavailable) | ProviderDenied(ServerError) ->
      Reauthenticate
    ProviderDenied(_) -> Reauthenticate
    ProviderUnavailableBeforeExchange(_) -> Reauthenticate
    ExchangeRejected(InvalidClient) | ExchangeRejected(UnauthorizedClient) ->
      FixConfiguration
    ExchangeRejected(_) | ExchangeOutcomeUnknown | LoginTimedOut ->
      Reauthenticate
    IdentityRejected(_) -> Reauthenticate
    CustodyUnconfirmed(_) -> Recover
    RecoveryForeign -> FixConfiguration
    RecoveryEnded | RecoveryExpired -> Reauthenticate
  }
}

pub fn describe_login_error(error: LoginError) -> String {
  case error {
    InvalidLoginOption(problem) ->
      "invalid login option: "
      <> case problem {
        InvalidOptionScope(scope) -> "scope " <> string.inspect(scope)
        ReservedParameter(name) -> "reserved parameter " <> string.inspect(name)
        InvalidParameterValue(name) ->
          "invalid value for " <> string.inspect(name)
        OptionTooLong(name) -> string.inspect(name) <> " is longer than 2 KiB"
        InvalidMaxAge -> "max_age is negative"
        RedirectUriNotAllowed ->
          "the redirect URI is not the configured one or in config.with_allowed_redirect_uris (exact match)"
        LoginCookieTooLarge ->
          "the login cookie with these scopes would exceed the 4 KiB a browser keeps"
      }
    LoginNotConfigured -> "this client is not configured for login"
    LoginProviderUnavailable(failure) ->
      "provider unavailable: " <> describe_provider_failure(failure)
    LoginProviderIncompatible(problems) ->
      "the provider is incompatible: "
      <> string.join(list.map(problems, describe_incompatibility), "; ")
    CallbackMalformed(problem) ->
      "malformed callback: " <> callback_problem_name(problem)
    CallbackRejected(problem) ->
      "callback rejected: " <> binding_problem_name(problem)
    LoginExpired -> "the login expired"
    ProviderDenied(_) -> "the provider denied the login"
    ProviderUnavailableBeforeExchange(failure) ->
      "the code was not exchanged: " <> describe_provider_failure(failure)
    ExchangeRejected(error) ->
      "the token endpoint rejected the code: " <> oauth_error_name(error)
    ExchangeOutcomeUnknown -> "the code exchange outcome is unknown"
    IdentityRejected(problem) ->
      "the identity was not accepted: " <> identity_problem_name(problem)
    LoginTimedOut ->
      "the login timeout ran out before the code exchange (with_login_timeout)"
    CustodyUnconfirmed(_) ->
      "session installation was not confirmed; call recover_custody"
    RecoveryForeign -> "the recovery belongs to another client"
    RecoveryEnded -> "the recovered session has ended"
    RecoveryExpired -> "the recovery is too old"
  }
}

fn callback_problem_name(problem: CallbackProblem) -> String {
  case problem {
    CallbackTooLarge -> "too large"
    CallbackEncodingInvalid -> "invalid encoding"
    DuplicateCallbackParameter -> "duplicate parameter"
    MissingState -> "missing state"
    MissingCode -> "missing code"
    EmptyCode -> "empty code"
    AmbiguousCallback -> "both code and error"
    InvalidCallbackValue -> "invalid value"
    UnexpectedResponseMode -> "unexpected response mode or method"
  }
}

fn binding_problem_name(problem: BindingProblem) -> String {
  case problem {
    LoginCookieMissing -> "no login cookie for this state"
    LoginCookieInvalid -> "the login cookie did not open"
    ForeignLogin -> "the login belongs to another issuer or client"
    CallbackIssuerMismatch -> "iss mismatch"
    CallbackIssuerMissing -> "iss missing"
  }
}

fn identity_problem_name(problem: IdentityProblem) -> String {
  case problem {
    MissingIdToken -> "missing_id_token"
    BadSignature -> "bad_signature"
    AlgorithmNotAllowed -> "algorithm_not_allowed"
    UnsignedIdToken -> "unsigned"
    EncryptedUnsignedIdToken -> "encrypted_unsigned"
    EncryptedIdTokenUnsupported -> "encrypted_unsupported"
    UnknownSigningKey -> "unknown_signing_key"
    IdTokenIssuerMismatch -> "issuer_mismatch"
    IdTokenAudienceMismatch -> "audience_mismatch"
    AuthorizedPartyMismatch -> "authorized_party_mismatch"
    IdTokenExpired -> "expired"
    IdTokenNotYetValid -> "not_yet_valid"
    NonceMismatch -> "nonce_mismatch"
    AccessTokenHashMismatch -> "access_token_hash_mismatch"
    MissingClaim(claim) -> "missing_claim:" <> claim
    SubjectMismatch -> "subject_mismatch"
    AuthenticationTooOld -> "authentication_too_old"
    MalformedIdToken -> "malformed"
    UnclassifiedIdentityFailure -> "unclassified"
  }
}

fn identity_problem_from_name(name: String) -> IdentityProblem {
  case name {
    "missing_id_token" -> MissingIdToken
    "bad_signature" -> BadSignature
    "algorithm_not_allowed" -> AlgorithmNotAllowed
    "unsigned" -> UnsignedIdToken
    "encrypted_unsigned" -> EncryptedUnsignedIdToken
    "encrypted_unsupported" -> EncryptedIdTokenUnsupported
    "unknown_signing_key" -> UnknownSigningKey
    "issuer_mismatch" -> IdTokenIssuerMismatch
    "audience_mismatch" -> IdTokenAudienceMismatch
    "authorized_party_mismatch" -> AuthorizedPartyMismatch
    "expired" -> IdTokenExpired
    "not_yet_valid" -> IdTokenNotYetValid
    "nonce_mismatch" -> NonceMismatch
    "access_token_hash_mismatch" -> AccessTokenHashMismatch
    "missing_claim:" <> claim -> MissingClaim(claim)
    "subject_mismatch" -> SubjectMismatch
    "authentication_too_old" -> AuthenticationTooOld
    "malformed" -> MalformedIdToken
    _ -> UnclassifiedIdentityFailure
  }
}

fn emit_login(
  client: Client,
  result: Result(Session, LoginError),
  started: Int,
) -> Nil {
  let outcome = case result {
    Ok(_) -> telemetry.LoginSucceeded
    Error(error) ->
      case error {
        CallbackMalformed(_) | CallbackRejected(_) | LoginExpired ->
          telemetry.LoginCallbackRefused
        ProviderDenied(_) -> telemetry.LoginDenied
        ProviderUnavailableBeforeExchange(_)
        | ExchangeRejected(_)
        | ExchangeOutcomeUnknown -> telemetry.LoginExchangeFailed
        IdentityRejected(_) -> telemetry.LoginIdentityRejected
        CustodyUnconfirmed(_) -> telemetry.LoginCustodyUnconfirmed
        RecoveryEnded | RecoveryExpired | RecoveryForeign ->
          telemetry.LoginCallbackRefused
        _ -> telemetry.LoginUnavailable
      }
  }
  sinal.emit(
    telemetry.login(),
    telemetry.SessionMeasurements(duration_ms: secure.monotonic_ms() - started),
    telemetry.Login(outcome:, correlation: client.correlation),
  )
}

// ===========================================================================
// Session access

/// Why a session operation failed. May gain variants; branch on
/// `session_error_action`.
pub type SessionError {
  /// No live session has this reference: unknown, logged out, or past its
  /// absolute or idle lifetime.
  SessionNotFound
  /// The session was held by the in-memory custody, which restarted since.
  SessionLost
  /// The session belongs to another client configuration.
  SessionForeign
  /// The custody store did not answer. When it fails after the provider
  /// returned new tokens, the error is `RefreshUnconfirmed` instead.
  SessionStoreUnavailable
  /// The stored session did not open (tampering, or an unknown sealing
  /// key). An operator must act: the record is kept, and `logout` would
  /// delete it.
  SessionRecordUnreadable
  /// The session has no access token.
  SessionHasNoAccessToken
  /// A refresh was needed (the access token expired, or the claims were past
  /// the `current_identity` bound) and the session has no refresh token.
  RefreshTokenUnavailable
  /// The refresh token was rejected (`invalid_grant`): revoked or expired.
  RefreshRevoked
  /// The token endpoint refused the refresh before processing the grant
  /// (RFC 6749 §5.2); the refresh token may be sent again later.
  RefreshRejected(OAuthError)
  /// The token endpoint answered 429: it refused the refresh without
  /// processing the grant, so the refresh token may be sent again later.
  RefreshRateLimited
  /// The refresh request was proven not sent; it may be tried again.
  RefreshNotSent(ProviderFailure)
  /// The provider may have rotated the refresh token, so it is never sent
  /// again. Reauthenticate.
  RefreshQuarantined(QuarantineReason)
  /// Another request's refresh of this session did not settle within the
  /// refresh wait (default 5 s).
  RefreshWaitTimedOut
  /// New tokens were received but custody did not confirm publishing them,
  /// for example because the store failed. The value may hold the only copy
  /// of those tokens: keep it and call `recover_refresh` until the store
  /// answers. The provider is not called again. Dropping the value can
  /// require a new sign-in, when custody did not store the tokens.
  RefreshUnconfirmed(RefreshRecovery)
  /// The refresh recovery belongs to another client configuration.
  RefreshRecoveryForeign
  /// `current_identity` refreshed the session, and the claims are still not
  /// within the bound. No claims are returned.
  ClaimsNotRenewed(NotRenewedReason)
}

/// Why a refresh left the claims past the `current_identity` bound.
pub type NotRenewedReason {
  /// The refresh response carried no ID token, so the claims are the ones
  /// held before. The provider or the client registration does not return
  /// an ID token on refresh (OIDC Core §12.2 makes it optional), which
  /// signing in again does not change. An operator must act.
  NotReturned
  /// An ID token was just issued, and its `iat` is already past the bound:
  /// the provider's clock is behind by more than the bound, or the provider
  /// reissues old claims. An operator must act.
  IssuedTooLongAgo
}

pub type QuarantineReason {
  /// The refresh request may have reached the provider; its outcome is
  /// unknown.
  ProviderOutcomeUnknown
  /// The provider answered, but the response was not acceptable.
  ResponseRejected(RefreshValidationError)
  /// The refreshing request's lease ran out before it settled.
  RefresherLost
}

/// Why a refresh response was not accepted. May gain variants.
pub type RefreshValidationError {
  /// The refreshed ID token names a different subject.
  RefreshedSubjectMismatch
  RefreshedIssuerMismatch
  RefreshedAudienceMismatch
  RefreshedAuthorizedPartyMismatch
  RefreshedNonceMismatch
  RefreshedAuthenticationTimeMismatch
  RefreshedScopeChangeUnsupported
  RefreshedIdTokenInvalid(IdentityProblem)
  RefreshResponseMalformed
}

/// Publication-phase recovery: the exact publication command, with the new
/// tokens. It cannot authorise another provider call.
pub opaque type RefreshRecovery {
  RefreshRecovery(
    provider: String,
    command: Redacted(custody.Publish),
    identity: VerifiedIdentity,
  )
}

/// An access token. `string.inspect` shows no token value.
pub opaque type AccessToken {
  AccessToken(reveal: fn() -> String, token_type: String)
}

/// A usable access token for the session, with the session at its current
/// revision.
pub type Access {
  Access(
    session: Session,
    token: AccessToken,
    /// When the provider stated a lifetime.
    expires_at: Option(Timestamp),
    /// The granted scopes: those the provider stated, or the scopes the
    /// login requested when its token response stated none (RFC 6749 §5.1).
    scopes: List(String),
  )
}

/// The token value, for a client that does not take a gleam_http request.
/// Treat it as a secret: do not log or persist it.
pub fn access_token_value(token: AccessToken) -> String {
  token.reveal()
}

pub fn access_token_type(token: AccessToken) -> String {
  token.token_type
}

/// Set `Authorization: Bearer <token>` on a resource request.
pub fn authorize(request: Request(a), token: AccessToken) -> Request(a) {
  request.set_header(request, "authorization", "Bearer " <> token.reveal())
}

fn new_access_token(value: String, token_type: String) -> AccessToken {
  AccessToken(reveal: fn() { value }, token_type:)
}

/// Load a session from its custody reference (the application's session
/// cookie).
pub fn restore_session(
  client: Client,
  reference: String,
) -> Result(Session, SessionError) {
  use snapshot <- result.try(load(client, reference))
  session_of(client, snapshot)
}

fn load(
  client: Client,
  reference: String,
) -> Result(custody.Snapshot, SessionError) {
  case custody.get(client.custody, reference) {
    Error(error) -> Error(read_error(error))
    Ok(snapshot) if snapshot.entry.provider != client.provider ->
      Error(SessionForeign)
    Ok(snapshot) -> Ok(snapshot)
  }
}

fn read_error(error: custody.ReadError) -> SessionError {
  case error {
    custody.Missing -> SessionNotFound
    custody.Lost -> SessionLost
    custody.Unreadable -> SessionRecordUnreadable
    custody.Unavailable -> SessionStoreUnavailable
  }
}

fn session_of(
  client: Client,
  snapshot: custody.Snapshot,
) -> Result(Session, SessionError) {
  use identity <- result.map(identity_of(snapshot.entry))
  Session(
    identity:,
    reference: redacted.new(snapshot.reference),
    revision: snapshot.entry.revision,
    provider: client.provider,
  )
}

fn access_of(
  client: Client,
  snapshot: custody.Snapshot,
) -> Result(Access, SessionError) {
  use session <- result.try(session_of(client, snapshot))
  let tokens = snapshot.entry.tokens
  case tokens.access_token {
    "" -> Error(SessionHasNoAccessToken)
    value ->
      Ok(Access(
        session:,
        token: new_access_token(value, tokens.token_type),
        expires_at: option.map(tokens.expires_at, timestamp.from_unix_seconds),
        scopes: tokens.scopes,
      ))
  }
}

/// A usable access token for the session. When the current token expires
/// within the refresh margin (default 30 s) it refreshes first; when
/// another request is already refreshing this session it waits for that
/// refresh (default at most 5 s) instead of sending a second one; when the
/// session value is older than custody's, it uses the current revision. If
/// a refresh decides nothing (`RetryLater`) while the current token has not
/// expired, the current token is returned.
///
/// Handle `RefreshUnconfirmed` here, and from every function that refreshes
/// (`refresh`, `current_identity`, `userinfo`): when the store fails after
/// the provider returned new tokens, it is returned even while the current
/// token has not expired, because the new tokens could otherwise be lost.
pub fn access_token(
  client: Client,
  session: Session,
) -> Result(Access, SessionError) {
  use _ <- result.try(same_provider(client, session))
  use snapshot <- result.try(load(client, redacted.reveal(session.reference)))
  let now = client.settings.clock()
  case snapshot.entry.tokens.expires_at {
    Some(expires_at)
      if expires_at - now <= client.settings.refresh_margin_seconds
    -> {
      let usable = expires_at > now
      case renew(client, snapshot, usable).result {
        // A refresh that decided nothing (not sent, store or wait timeout)
        // leaves the current token in use while it has not expired.
        Error(error) ->
          // Checked again with the clock as it is now: the token may have
          // expired while the refresh ran.
          case
            usable
            && expires_at > client.settings.clock()
            && session_error_action(error) == RetryLater
          {
            True -> access_of(client, snapshot)
            False -> Error(error)
          }
        ok -> ok
      }
    }
    _ -> access_of(client, snapshot)
  }
}

/// Refresh the session now, for example after a resource server answered
/// 401. If the session was already refreshed since this value was read, the
/// current token is returned without another refresh. Concurrent callers
/// share one refresh as in `access_token`.
pub fn refresh(
  client: Client,
  session: Session,
) -> Result(Access, SessionError) {
  use _ <- result.try(same_provider(client, session))
  use snapshot <- result.try(load(client, redacted.reveal(session.reference)))
  case snapshot.entry.revision > session.revision {
    True -> access_of(client, snapshot)
    False -> renew(client, snapshot, False).result
  }
}

/// How old the claims of an authorization read may be: the longest time
/// since the `iat` of the session's current ID token. Build it once at
/// startup with `claims_age`, from the client it is used with.
///
/// This is unrelated to the OIDC `max_age` request parameter
/// (`LoginOptions.max_age`), which bounds the age of the authentication.
pub opaque type ClaimsAge {
  ClaimsAge(seconds: Int)
}

/// The shortest claims age `claims_age` accepts. The design's defaults
/// table owns this value.
const min_claims_age_seconds = 60

/// A claims age bound for `current_identity`, built from the client it is
/// used with. Refuses less than 60 s, and a bound not greater than that
/// client's clock tolerance (`config.with_clock_tolerance`, default 5 s): a
/// shorter bound would renew on almost every request. Whole seconds; a
/// fraction is dropped.
///
/// The bound is application policy, so it has no default and no
/// configuration key: the application states it on every authorization
/// read, and may use different bounds for different routes.
pub fn claims_age(client: Client, bound: Duration) -> Result(ClaimsAge, Nil) {
  let seconds = whole_seconds(bound)
  case
    seconds >= min_claims_age_seconds
    && seconds > client.settings.clock_tolerance_seconds
  {
    True -> Ok(ClaimsAge(seconds:))
    False -> Error(Nil)
  }
}

/// A session whose current claims were issued within the bound given to
/// `current_identity`. Constructed only by that function.
///
/// It is valid for the request that obtained it: do not store it or pass it
/// to a later request. Authorization helpers should take a `Current`, never
/// a `VerifiedIdentity`, so the type shows that the age was checked.
pub opaque type Current {
  Current(session: Session, issued_at: Int)
}

/// The claims that were checked: the current claims, with the login's
/// `authentication_time`, `acr` and `amr`.
pub fn current_claims(current: Current) -> VerifiedIdentity {
  current.session.identity
}

/// The session at the revision whose claims were checked.
pub fn current_session(current: Current) -> Session {
  current.session
}

/// `iat` of the ID token the claims come from.
pub fn current_issued_at(current: Current) -> Timestamp {
  timestamp.from_unix_seconds(current.issued_at)
}

/// The authorization read: the session's current claims, only when they were
/// issued at most `claims_age` ago.
///
/// 1. It reads custody, so a logged-out, expired or foreign session fails as
///    in `access_token`.
/// 2. When the `iat` of the stored ID token is within `claims_age` of now,
///    and not later than now plus the clock tolerance, it returns without
///    calling the provider.
/// 3. Otherwise it refreshes from custody's current revision, whatever
///    revision `session` holds. Concurrent callers share one provider call,
///    as in `access_token`.
/// 4. It checks the result again and returns it, or `ClaimsNotRenewed`.
///
/// Act on `session_error_action`:
///
/// | Action | Meaning | Errors |
/// | --- | --- | --- |
/// | `RetryLater` | Deny this request; keep the session. | not-sent failures, `RefreshRateLimited`, `RefreshNotSent(RenewalPaused)`, store and wait timeouts |
/// | `Reauthenticate` | Call `logout`, then send the user to sign in. | a quarantined or revoked refresh token, no refresh token, no live session |
/// | `FixConfiguration` | An operator must act; keep the session. | `ClaimsNotRenewed`, a stored session that did not open, a foreign session |
/// | `Recover` | Call `recover_refresh`, then `current_identity` again, which renews once more if the recovered refresh carried no ID token. | `RefreshUnconfirmed` |
///
/// Calling `logout` on `Reauthenticate` ends a session that cannot be used
/// again. On `FixConfiguration` the session is kept: `ClaimsNotRenewed`
/// would return after a new login too, so signing in again cures nothing.
///
/// Renewal circuit: this node starts no renewal from `current_identity` for
/// 60 s, and returns `RefreshNotSent(RenewalPaused)`, after a renewal this
/// function dispatched ends in one of these ways:
///
/// - the provider's outcome is unknown (a 5xx, or a timeout after the
///   request was sent), which also quarantines that session;
/// - the provider answered 429, which keeps the session;
/// - the refresh worked and `ClaimsNotRenewed` was returned.
///
/// After the window one renewal is sent as a probe, and the others stay
/// paused until it reports: an answer closes the circuit, a fault opens it
/// for another 60 s. A response rejected for one session does not open it.
/// `access_token` and `refresh` do not consult the circuit.
///
/// The bound limits the age of the last ID token the provider issued. A
/// role removed at the provider is denied within the bound only if the
/// provider evaluates claims again on refresh; check that for your provider.
/// The session needs a refresh token. The call has no single time limit:
/// each step has its own, which are the refresh wait, the request timeout,
/// and the store timeout on every custody call (the reservation makes
/// several when it retries a conflict). To renew regardless of age, call
/// `refresh` with a session read in this request.
pub fn current_identity(
  client: Client,
  session: Session,
  claims_age: ClaimsAge,
) -> Result(Current, SessionError) {
  let started = secure.monotonic_ms()
  let #(result, outcome) = read_current(client, session, claims_age)
  sinal.emit(
    telemetry.current_identity(),
    telemetry.SessionMeasurements(duration_ms: secure.monotonic_ms() - started),
    telemetry.CurrentIdentity(outcome:, correlation: client.correlation),
  )
  result
}

fn read_current(
  client: Client,
  session: Session,
  claims_age: ClaimsAge,
) -> #(Result(Current, SessionError), telemetry.ClaimsReadOutcome) {
  let read = {
    use _ <- result.try(same_provider(client, session))
    use snapshot <- result.try(load(client, redacted.reveal(session.reference)))
    use held <- result.map(session_of(client, snapshot))
    #(snapshot, held)
  }
  case read {
    Error(error) -> #(Error(error), telemetry.ClaimsReadFailed)
    Ok(#(snapshot, held)) ->
      case within_claims_age(client, held, claims_age) {
        Ok(current) -> #(Ok(current), telemetry.ClaimsWithinBound)
        Error(Nil) -> renew_claims(client, snapshot, held, claims_age)
      }
  }
}

/// Past the bound: one refresh, when the renewal circuit admits it, and its
/// report to the circuit.
fn renew_claims(
  client: Client,
  snapshot: custody.Snapshot,
  held: Session,
  claims_age: ClaimsAge,
) -> #(Result(Current, SessionError), telemetry.ClaimsReadOutcome) {
  let cache = client.backend.provider
  // A probe that never reports is taken as lost once the read could no
  // longer be running.
  // The renewal waits at most the refresh wait for a reservation, takes it
  // in at most one transition's store calls (each conflict is read and
  // written again), and then holds custody's dispatch lease, after which
  // custody takes the dispatch as lost; a probe still running past that can
  // only end as RefresherLost.
  let lease_ms =
    client.settings.refresh_wait_ms
    + custody.transition_store_calls()
    * client.settings.store_timeout_ms
    + lease_seconds(client.settings)
    * 1000
  case provider.admit_renewal(cache, lease_ms) {
    provider.Paused -> #(
      Error(RefreshNotSent(RenewalPaused)),
      telemetry.ClaimsRenewalPaused,
    )
    admission -> {
      let renewal = renew(client, snapshot, False)
      let #(result, outcome) = case renewal.result {
        Error(error) -> #(Error(error), telemetry.ClaimsReadFailed)
        Ok(access) ->
          case within_claims_age(client, access.session, claims_age) {
            Ok(current) -> #(Ok(current), telemetry.ClaimsRenewed)
            Error(Nil) ->
              case replaced_claims(renewal, access.session, held) {
                True -> #(
                  Error(ClaimsNotRenewed(IssuedTooLongAgo)),
                  telemetry.ClaimsIssuedTooLongAgo,
                )
                False -> #(
                  Error(ClaimsNotRenewed(NotReturned)),
                  telemetry.ClaimsNotReturned,
                )
              }
          }
      }
      provider.renewal_reported(cache, admission, verdict(renewal, result))
      #(result, outcome)
    }
  }
}

/// Whether the refresh replaced the claims that `held` shows. The attempt
/// that called the provider knows whether it published an ID token, so a
/// token reissued with identical claims still counts as replaced. One that
/// used another request's refresh can only compare.
fn replaced_claims(renewal: Renewal, now: Session, held: Session) -> Bool {
  case renewal.dispatched {
    True -> renewal.claims == telemetry.Replaced
    False ->
      redacted.reveal(now.identity.claims)
      != redacted.reveal(held.identity.claims)
  }
}

/// What a claims renewal learned about the provider, for the renewal
/// circuit. Only the attempt that called the provider learned anything: a
/// session found already quarantined, or a refresh that was joined, says
/// nothing new.
fn verdict(
  renewal: Renewal,
  result: Result(Current, SessionError),
) -> provider.Verdict {
  case renewal.dispatched, result {
    // The store did not confirm the settlement, and the provider's fault
    // is still the provider's.
    _, _ if renewal.unsettled_fault -> provider.Faulted
    False, _ -> provider.NothingLearned
    // The outcome is unknown, or the provider asked this node to slow down.
    True, Error(RefreshQuarantined(ProviderOutcomeUnknown))
    | True, Error(RefreshRateLimited)
    -> provider.Faulted
    // The refresh worked and can never satisfy the bound: the next one
    // would end the same way, so it costs one refresh per window and not
    // one per request.
    True, Error(ClaimsNotRenewed(_)) -> provider.Faulted
    // The provider was not reached, or this node could not record what it
    // said.
    True, Error(RefreshNotSent(_))
    | True, Error(SessionStoreUnavailable)
    | True, Error(SessionNotFound)
    | True, Error(RefreshQuarantined(RefresherLost))
    -> provider.NothingLearned
    // The provider answered: tokens, a refusal, or a response rejected for
    // this one session.
    True, _ -> provider.Answered
  }
}

/// The session as a `Current` when its current claims were issued within
/// the bound. An `iat` later than now plus the clock tolerance is not within
/// any bound.
fn within_claims_age(
  client: Client,
  session: Session,
  claims_age: ClaimsAge,
) -> Result(Current, Nil) {
  let now = client.settings.clock()
  let issued_at = claims_issued_at(session.identity)
  case
    now - issued_at <= claims_age.seconds
    && issued_at <= now + client.settings.clock_tolerance_seconds
  {
    True -> Ok(Current(session:, issued_at:))
    False -> Error(Nil)
  }
}

fn same_provider(
  client: Client,
  session: Session,
) -> Result(Nil, SessionError) {
  case session.provider == client.provider {
    True -> Ok(Nil)
    False -> Error(SessionForeign)
  }
}

/// How one refresh attempt ended.
type Renewal {
  Renewal(
    result: Result(Access, SessionError),
    /// The telemetry outcome, when the attempt is reported.
    outcome: Option(telemetry.RefreshOutcome),
    /// Whether this attempt published a verified ID token.
    claims: telemetry.RefreshClaims,
    /// Whether this attempt held the reservation and called the provider
    /// client, as opposed to waiting, joining or being refused a reservation.
    dispatched: Bool,
    /// The provider's outcome was unknown, or it rate-limited, and custody
    /// did not confirm the settlement, so `result` reports the store. The
    /// renewal circuit still has to hear of the provider.
    unsettled_fault: Bool,
  )
}

/// An attempt that held no reservation.
fn undispatched(
  result: Result(Access, SessionError),
  outcome: Option(telemetry.RefreshOutcome),
) -> Renewal {
  Renewal(
    result:,
    outcome:,
    claims: telemetry.NotReturned,
    dispatched: False,
    unsettled_fault: False,
  )
}

/// Refresh from `snapshot`. `usable`: the current token has not expired, so
/// it may be returned when no refresh is possible.
fn renew(client: Client, snapshot: custody.Snapshot, usable: Bool) -> Renewal {
  let started = secure.monotonic_ms()
  let deadline = started + client.settings.refresh_wait_ms
  let renewal = attempt_refresh(client, snapshot, usable, deadline, 20, False)
  case renewal.outcome {
    Some(outcome) ->
      sinal.emit(
        telemetry.refresh(),
        telemetry.SessionMeasurements(
          duration_ms: secure.monotonic_ms() - started,
        ),
        telemetry.Refresh(
          outcome:,
          claims: renewal.claims,
          quarantine: case renewal.result {
            Error(RefreshQuarantined(ProviderOutcomeUnknown)) ->
              telemetry.QuarantinedOutcomeUnknown
            Error(RefreshQuarantined(ResponseRejected(_))) ->
              telemetry.QuarantinedResponseRejected
            Error(RefreshQuarantined(RefresherLost)) ->
              telemetry.QuarantinedRefresherLost
            _ -> telemetry.NotQuarantined
          },
          correlation: client.correlation,
        ),
      )
    None -> Nil
  }
  renewal
}

fn lease_seconds(settings: Settings) -> Int {
  { settings.request_timeout_ms + 2 * settings.store_timeout_ms } / 1000 + 1
}

/// One reservation attempt; waits and tries again while another request
/// holds the reservation. Returns the result and the telemetry outcome.
fn attempt_refresh(
  client: Client,
  snapshot: custody.Snapshot,
  usable: Bool,
  deadline: Int,
  pause: Int,
  waited: Bool,
) -> Renewal {
  let reference = snapshot.reference
  let command_id = secure.random_token(24)
  case
    custody.reserve(
      client.custody,
      reference,
      client.provider,
      snapshot.entry.revision,
      command_id,
      lease_seconds(client.settings),
    )
  {
    custody.Reserved(dispatch) -> dispatch_refresh(client, dispatch)
    custody.Busy ->
      case secure.monotonic_ms() + pause < deadline {
        False ->
          undispatched(
            Error(RefreshWaitTimedOut),
            Some(telemetry.RefreshWaitTimedOut),
          )
        True -> {
          process.sleep(pause)
          // Re-read: the winner may have published a new revision.
          case load(client, reference) {
            Error(error) -> undispatched(Error(error), None)
            Ok(current) ->
              case current.entry.revision > snapshot.entry.revision {
                True ->
                  undispatched(
                    access_of(client, current),
                    Some(telemetry.RefreshJoined),
                  )
                False ->
                  attempt_refresh(
                    client,
                    current,
                    usable,
                    deadline,
                    int.min(pause * 2, 250),
                    True,
                  )
              }
          }
        }
      }
    custody.Stale(current) ->
      undispatched(access_of(client, current), case waited {
        True -> Some(telemetry.RefreshJoined)
        False -> None
      })
    custody.ReservationQuarantined(reason) ->
      undispatched(
        Error(RefreshQuarantined(quarantine_from(reason))),
        Some(telemetry.RefreshQuarantined),
      )
    custody.ReservationRevoked ->
      undispatched(Error(RefreshRevoked), Some(telemetry.RefreshRevoked))
    custody.NoRefreshToken(current) ->
      case usable {
        True -> undispatched(access_of(client, current), None)
        False -> undispatched(Error(RefreshTokenUnavailable), None)
      }
    custody.ReservationFailed(error) ->
      undispatched(Error(read_error(error)), Some(telemetry.RefreshUnavailable))
    custody.ReservationUnknown ->
      undispatched(
        Error(SessionStoreUnavailable),
        Some(telemetry.RefreshUnavailable),
      )
  }
}

fn dispatch_refresh(client: Client, dispatch: custody.Dispatch) -> Renewal {
  let outcome =
    native.refresh(client.backend, refresh_token: dispatch.refresh_token)
  let dispatched = fn(result, outcome, claims) {
    Renewal(
      result:,
      outcome:,
      claims:,
      dispatched: True,
      unsettled_fault: False,
    )
  }
  let settle = fn(settlement, error, event) {
    // Custody did not record what the provider client reported.
    let unrecorded = fn(result) {
      Renewal(
        result: Error(result),
        outcome: Some(telemetry.RefreshUnavailable),
        claims: telemetry.NotReturned,
        dispatched: True,
        unsettled_fault: case error {
          RefreshQuarantined(ProviderOutcomeUnknown) | RefreshRateLimited ->
            True
          _ -> False
        },
      )
    }
    case
      custody.settle(
        client.custody,
        dispatch.reference,
        dispatch.dispatch_id,
        settlement,
      )
    {
      custody.Settled ->
        dispatched(Error(error), Some(event), telemetry.NotReturned)
      // The lease will run out and quarantine the generation.
      custody.Unsettled -> unrecorded(SessionStoreUnavailable)
      custody.SessionEnded -> unrecorded(SessionNotFound)
    }
  }
  let quarantine = fn(reason) {
    settle(
      custody.SettleQuarantine(quarantine_name(reason)),
      RefreshQuarantined(reason),
      telemetry.RefreshQuarantined,
    )
  }
  case outcome {
    Error(failure) ->
      case failure {
        protocol.NotReady
        | protocol.Policy(_)
        | protocol.Transport(sent: False, ..) ->
          settle(
            custody.SettleNotSent,
            RefreshNotSent(provider_failure(failure)),
            telemetry.RefreshNotSent,
          )
        // A rate limiter refuses the request before the grant is processed,
        // so the refresh token was not consumed: release the generation.
        protocol.Endpoint(status: 429, ..) ->
          settle(
            custody.SettleNotSent,
            RefreshRateLimited,
            telemetry.RefreshRateLimited,
          )
        protocol.Endpoint(status:, error:) if status == 400 || status == 401 ->
          case oauth_error(error) {
            InvalidGrant ->
              settle(
                custody.SettleRejected,
                RefreshRevoked,
                telemetry.RefreshRevoked,
              )
            code ->
              case code {
                // These codes say the request was refused before the grant
                // was processed (RFC 6749 §5.2): release the generation.
                InvalidRequest
                | InvalidClient
                | UnauthorizedClient
                | UnsupportedGrantType
                | InvalidScope ->
                  settle(
                    custody.SettleNotSent,
                    RefreshRejected(code),
                    telemetry.RefreshRejected,
                  )
                // Anything else may follow processing: never send it again.
                _ -> quarantine(ProviderOutcomeUnknown)
              }
          }
        protocol.IdTokenInvalid(reason:, claim:) ->
          quarantine(
            ResponseRejected(
              RefreshedIdTokenInvalid(identity_problem(reason, claim)),
            ),
          )
        protocol.Malformed ->
          quarantine(ResponseRejected(RefreshResponseMalformed))
        protocol.Transport(sent: True, ..)
        | protocol.Endpoint(..)
        | protocol.UserinfoSubjectMismatch
        | protocol.Unmapped -> quarantine(ProviderOutcomeUnknown)
      }
    Ok(response) ->
      case refreshed_update(client, dispatch, response) {
        Error(problem) -> quarantine(ResponseRejected(problem))
        Ok(update) -> {
          let command =
            custody.Publish(
              reference: dispatch.reference,
              provider: client.provider,
              dispatch_id: dispatch.dispatch_id,
              command_id: dispatch.command_id,
              revision: dispatch.revision,
              update:,
            )
          case identity_from(dispatch.identity) {
            Error(error) ->
              dispatched(Error(error), None, telemetry.NotReturned)
            Ok(identity) -> {
              let result =
                publish(
                  client,
                  RefreshRecovery(
                    provider: client.provider,
                    command: redacted.new(command),
                    identity:,
                  ),
                )
              dispatched(
                result,
                Some(case result {
                  Ok(_) -> telemetry.Refreshed
                  Error(RefreshUnconfirmed(_)) -> telemetry.RefreshUnconfirmed
                  Error(RefreshQuarantined(_)) -> telemetry.RefreshQuarantined
                  Error(_) -> telemetry.RefreshUnavailable
                }),
                case result, update.id_token {
                  Ok(_), custody.ReplaceWith(_) -> telemetry.Replaced
                  _, _ -> telemetry.NotReturned
                },
              )
            }
          }
        }
      }
  }
}

/// Continuity of the refreshed ID token with the original authentication
/// (OIDC Core §12.2) and the unchanged-scope profile.
fn refreshed_update(
  client: Client,
  dispatch: custody.Dispatch,
  response: protocol.TokenResponse,
) -> Result(custody.Update, RefreshValidationError) {
  use access <- result.try(case response.access_token {
    Some(token) -> Ok(token)
    None -> Error(RefreshResponseMalformed)
  })
  use _ <- result.try(case response.id_token_malformed {
    True -> Error(RefreshResponseMalformed)
    False -> Ok(Nil)
  })
  let client_id = client.settings.client_id
  use id_token <- result.try(case response.id_token {
    Some(id_token) -> {
      let claims = id_token.claims
      let original = dispatch.identity
      use _ <- result.try(case protocol.string_claim(claims, "iss") {
        Some(value) if value == original.issuer -> Ok(Nil)
        _ -> Error(RefreshedIssuerMismatch)
      })
      use _ <- result.try(case protocol.string_claim(claims, "sub") {
        Some(value) if value == original.subject -> Ok(Nil)
        _ -> Error(RefreshedSubjectMismatch)
      })
      use _ <- result.try(case protocol.audiences(claims) == [client_id] {
        True -> Ok(Nil)
        False -> Error(RefreshedAudienceMismatch)
      })
      use _ <- result.try(case protocol.string_claim(claims, "azp") {
        None -> Ok(Nil)
        Some(value) if value == client_id -> Ok(Nil)
        Some(_) -> Error(RefreshedAuthorizedPartyMismatch)
      })
      use _ <- result.try(case protocol.string_claim(claims, "nonce") {
        None -> Ok(Nil)
        Some(nonce) ->
          case secure.constant_time_equal(nonce, dispatch.evidence.nonce) {
            True -> Ok(Nil)
            False -> Error(RefreshedNonceMismatch)
          }
      })
      use _ <- result.try(
        case
          protocol.int_claim(claims, "auth_time"),
          dispatch.evidence.auth_time
        {
          Some(new), Some(old) if new != old ->
            Error(RefreshedAuthenticationTimeMismatch)
          _, _ -> Ok(Nil)
        },
      )
      Ok(custody.ReplaceWith(id_token.token))
    }
    // OIDC Core §12.2: a refresh response may omit the ID token; the
    // stored ID token, and with it the current claims and the logout hint,
    // is retained.
    None -> Ok(custody.Retain)
  })
  use scopes <- result.try(case response.scopes {
    [] -> Ok(custody.Retain)
    scopes ->
      case set.from_list(scopes) == set.from_list(dispatch.scopes) {
        True -> Ok(custody.ReplaceWith(scopes))
        False -> Error(RefreshedScopeChangeUnsupported)
      }
  })
  let now = client.settings.clock()
  Ok(custody.Update(
    access_token: access,
    token_type: response.token_type,
    expires_at: option.map(response.expires_in, fn(s) { now + s }),
    refresh_token: case response.refresh_token {
      Some(token) -> custody.ReplaceWith(token)
      None -> custody.Retain
    },
    id_token:,
    scopes:,
  ))
}

fn publish(
  client: Client,
  recovery: RefreshRecovery,
) -> Result(Access, SessionError) {
  let command = redacted.reveal(recovery.command)
  case custody.publish(client.custody, command) {
    custody.Published(snapshot) -> access_of(client, snapshot)
    custody.PublishRejected -> Error(RefreshQuarantined(RefresherLost))
    // Custody did not confirm the write, and the provider may have rotated
    // the refresh token: the recovery may hold the only copy of the new
    // tokens.
    custody.PublishFailed(custody.Unavailable) | custody.PublishUnknown ->
      Error(RefreshUnconfirmed(recovery))
    // The session has ended, or its record does not open.
    custody.PublishFailed(error) -> Error(read_error(error))
  }
}

/// Resubmit an unconfirmed publication. The provider is not called; custody
/// returns the published session if it already accepted it, so repeating the
/// call is safe. While the store still fails it returns `RefreshUnconfirmed`
/// again. Once the session has ended, by logout or by its absolute or idle
/// lifetime, it returns `SessionNotFound`: a refresh counts as a use when it
/// starts, and recovering it does not. Repeating an old recovery returns the
/// session's current tokens.
pub fn recover_refresh(
  client: Client,
  recovery: RefreshRecovery,
) -> Result(Access, SessionError) {
  case recovery.provider == client.provider {
    False -> Error(RefreshRecoveryForeign)
    True -> publish(client, recovery)
  }
}

fn quarantine_name(reason: QuarantineReason) -> String {
  case reason {
    ProviderOutcomeUnknown -> "provider_outcome_unknown"
    RefresherLost -> "refresher_lost"
    ResponseRejected(problem) ->
      "response:"
      <> case problem {
        RefreshedSubjectMismatch -> "subject_mismatch"
        RefreshedIssuerMismatch -> "issuer_mismatch"
        RefreshedAudienceMismatch -> "audience_mismatch"
        RefreshedAuthorizedPartyMismatch -> "authorized_party_mismatch"
        RefreshedNonceMismatch -> "nonce_mismatch"
        RefreshedAuthenticationTimeMismatch -> "authentication_time_mismatch"
        RefreshedScopeChangeUnsupported -> "scope_change"
        RefreshResponseMalformed -> "malformed"
        RefreshedIdTokenInvalid(problem) ->
          "id_token:" <> identity_problem_name(problem)
      }
  }
}

fn quarantine_from(name: String) -> QuarantineReason {
  case name {
    "refresher_lost" -> RefresherLost
    "response:subject_mismatch" -> ResponseRejected(RefreshedSubjectMismatch)
    "response:issuer_mismatch" -> ResponseRejected(RefreshedIssuerMismatch)
    "response:audience_mismatch" -> ResponseRejected(RefreshedAudienceMismatch)
    "response:authorized_party_mismatch" ->
      ResponseRejected(RefreshedAuthorizedPartyMismatch)
    "response:nonce_mismatch" -> ResponseRejected(RefreshedNonceMismatch)
    "response:authentication_time_mismatch" ->
      ResponseRejected(RefreshedAuthenticationTimeMismatch)
    "response:scope_change" -> ResponseRejected(RefreshedScopeChangeUnsupported)
    "response:malformed" -> ResponseRejected(RefreshResponseMalformed)
    "response:id_token:" <> problem ->
      ResponseRejected(
        RefreshedIdTokenInvalid(identity_problem_from_name(problem)),
      )
    _ -> ProviderOutcomeUnknown
  }
}

/// What to do about a session error. An uncertain refresh never maps to a
/// retry of the same request.
pub fn session_error_action(error: SessionError) -> Action {
  case error {
    SessionNotFound | SessionLost -> Reauthenticate
    // The record is there and this node cannot open it, which an unknown
    // sealing key causes for every session at once. Signing in again would
    // delete records that the right key still opens.
    SessionRecordUnreadable -> FixConfiguration
    SessionHasNoAccessToken | RefreshTokenUnavailable | RefreshRevoked ->
      Reauthenticate
    RefreshQuarantined(_) -> Reauthenticate
    SessionForeign | RefreshRecoveryForeign -> FixConfiguration
    RefreshRejected(InvalidClient) | RefreshRejected(UnauthorizedClient) ->
      FixConfiguration
    RefreshRejected(UnsupportedGrantType) -> FixConfiguration
    RefreshRejected(_) | RefreshRateLimited -> RetryLater
    SessionStoreUnavailable | RefreshWaitTimedOut -> RetryLater
    RefreshNotSent(_) -> RetryLater
    RefreshUnconfirmed(_) -> Recover
    // Neither is cured by signing in again: the next refresh would end the
    // same way.
    ClaimsNotRenewed(NotReturned) | ClaimsNotRenewed(IssuedTooLongAgo) ->
      FixConfiguration
  }
}

pub fn describe_session_error(error: SessionError) -> String {
  case error {
    SessionNotFound -> "no live session has this reference"
    SessionLost -> "the session was lost when in-memory custody restarted"
    SessionForeign -> "the session belongs to another client"
    SessionStoreUnavailable -> "the custody store did not answer"
    SessionRecordUnreadable -> "the stored session did not open"
    SessionHasNoAccessToken -> "the session has no access token"
    RefreshTokenUnavailable ->
      "a refresh was needed and the session has no refresh token"
    RefreshRevoked -> "the refresh token was rejected (invalid_grant)"
    RefreshRejected(error) ->
      "the token endpoint refused the refresh: " <> oauth_error_name(error)
    RefreshNotSent(failure) ->
      "the refresh was not sent: " <> describe_provider_failure(failure)
    RefreshQuarantined(reason) ->
      "the refresh token is quarantined: " <> quarantine_name(reason)
    RefreshRateLimited ->
      "the token endpoint answered 429; the refresh may be tried again later"
    RefreshWaitTimedOut ->
      "another request's refresh did not settle in time (with_refresh_wait)"
    RefreshUnconfirmed(_) ->
      "refreshed tokens were not confirmed in custody; call recover_refresh"
    RefreshRecoveryForeign -> "the refresh recovery belongs to another client"
    ClaimsNotRenewed(NotReturned) ->
      "the refresh returned no ID token, so the claims were not renewed"
    ClaimsNotRenewed(IssuedTooLongAgo) ->
      "the refreshed ID token was issued longer ago than the claims age bound"
  }
}

// ===========================================================================
// Userinfo

/// Userinfo claims whose `sub` equals the session's subject.
pub opaque type UserInfo {
  UserInfo(subject: String, claims: Redacted(Dynamic))
}

pub fn userinfo_subject(info: UserInfo) -> String {
  info.subject
}

pub fn decode_userinfo(
  info: UserInfo,
  decoder: decode.Decoder(a),
) -> Result(a, List(decode.DecodeError)) {
  decode.run(redacted.reveal(info.claims), decoder)
}

/// May gain variants.
pub type UserinfoError {
  UserinfoSession(SessionError)
  UserinfoNotSupported
  /// The response `sub` differs from the session's subject.
  UserinfoSubjectMismatch
  UserinfoFailed(ProviderFailure)
}

/// The session's userinfo claims, with the access token `access_token`
/// would return (refreshed when near expiry).
pub fn userinfo(
  client: Client,
  session: Session,
) -> Result(UserInfo, UserinfoError) {
  use access <- result.try(
    access_token(client, session) |> result.map_error(UserinfoSession),
  )
  use metadata <- result.try(
    native.metadata(client.backend)
    |> result.map_error(fn(f) { UserinfoFailed(provider_failure(f)) }),
  )
  use _ <- result.try(case metadata.userinfo_endpoint {
    Some(_) -> Ok(Nil)
    None -> Error(UserinfoNotSupported)
  })
  let subject = session.identity.subject
  case
    native.userinfo(
      client.backend,
      access_token: access.token.reveal(),
      expected_subject: subject,
    )
  {
    Ok(claims) ->
      case protocol.string_claim(claims, "sub") {
        Some(value) if value == subject ->
          Ok(UserInfo(subject:, claims: redacted.new(claims)))
        _ -> Error(UserinfoSubjectMismatch)
      }
    Error(protocol.UserinfoSubjectMismatch) -> Error(UserinfoSubjectMismatch)
    Error(failure) -> Error(UserinfoFailed(provider_failure(failure)))
  }
}

pub fn describe_userinfo_error(error: UserinfoError) -> String {
  case error {
    UserinfoSession(error) -> describe_session_error(error)
    UserinfoNotSupported -> "the provider has no userinfo endpoint"
    UserinfoSubjectMismatch -> "the userinfo subject differs from the session's"
    UserinfoFailed(failure) ->
      "userinfo failed: " <> describe_provider_failure(failure)
  }
}

// ===========================================================================
// Client credentials

/// A token for the client itself. Hellhound does not cache it; call
/// `client_credentials` again near `expires_at`.
pub type ClientToken {
  ClientToken(
    access_token: AccessToken,
    /// When the provider stated a lifetime.
    expires_at: Option(Timestamp),
    scopes: List(String),
  )
}

/// May gain variants.
pub type ClientCredentialsError {
  /// Public clients and resource servers cannot use the grant.
  ClientCredentialsNeedConfidentialClient
  ClientCredentialsInvalidScope(String)
  ClientCredentialsNotSent(ProviderFailure)
  ClientCredentialsRejected(OAuthError)
  /// The request may have reached the provider; its outcome is unknown.
  ClientCredentialsOutcomeUnknown
}

/// Obtain an access token for the client itself (RFC 6749 §4.4).
pub fn client_credentials(
  client: Client,
  scopes: List(String),
) -> Result(ClientToken, ClientCredentialsError) {
  use _ <- result.try(case settings.confidential(client.settings) {
    False -> Error(ClientCredentialsNeedConfidentialClient)
    True -> Ok(Nil)
  })
  use _ <- result.try(
    list.try_each(scopes, fn(scope) {
      case secure.valid_scope(scope) {
        True -> Ok(Nil)
        False -> Error(ClientCredentialsInvalidScope(scope))
      }
    }),
  )
  let now = client.settings.clock()
  case native.client_credentials(client.backend, scopes) {
    Ok(protocol.TokenResponse(access_token: Some(token), ..) as response) ->
      Ok(ClientToken(
        access_token: new_access_token(token, response.token_type),
        expires_at: option.map(response.expires_in, fn(s) {
          timestamp.from_unix_seconds(now + s)
        }),
        scopes: response.scopes,
      ))
    Ok(_) -> Error(ClientCredentialsOutcomeUnknown)
    Error(failure) ->
      Error(case failure {
        protocol.NotReady
        | protocol.Policy(_)
        | protocol.Transport(sent: False, ..) ->
          ClientCredentialsNotSent(provider_failure(failure))
        protocol.Endpoint(status:, error:) if status == 400 || status == 401 ->
          case oauth_error(error) {
            NoOAuthError -> ClientCredentialsOutcomeUnknown
            known -> ClientCredentialsRejected(known)
          }
        _ -> ClientCredentialsOutcomeUnknown
      })
  }
}

pub fn describe_client_credentials_error(
  error: ClientCredentialsError,
) -> String {
  case error {
    ClientCredentialsNeedConfidentialClient ->
      "client credentials need a confidential client"
    ClientCredentialsInvalidScope(scope) ->
      "the scope " <> string.inspect(scope) <> " is invalid"
    ClientCredentialsNotSent(failure) ->
      "the request was not sent: " <> describe_provider_failure(failure)
    ClientCredentialsRejected(error) ->
      "the token endpoint refused: " <> oauth_error_name(error)
    ClientCredentialsOutcomeUnknown -> "the outcome is unknown"
  }
}

// ===========================================================================
// Introspection

/// The largest token `introspect` sends; a larger one is refused without a
/// request.
pub const max_token_bytes = 8192

pub type Introspection {
  /// The provider reports the token active, and Hellhound checked `exp`
  /// (strictly) and `nbf` (with the clock tolerance). Introspection does not
  /// itself authorise a resource request: check `audiences` and `scopes`.
  ActiveToken(TokenInfo)
  InactiveToken
}

/// An active token's introspection response (RFC 7662). Read fields by
/// label; decode other claims with `decode_token_claims`.
pub type TokenInfo {
  TokenInfo(
    client_id: Option(String),
    subject: Option(String),
    username: Option(String),
    scopes: List(String),
    /// `aud`, whether the provider sent a string or a list.
    audiences: List(String),
    expires_at: Option(Timestamp),
    issued_at: Option(Timestamp),
    not_before: Option(Timestamp),
    token_type: Option(String),
    issuer: Option(String),
    claims: TokenClaims,
  )
}

/// The full introspection response, held in a closure.
pub opaque type TokenClaims {
  TokenClaims(Redacted(Dynamic))
}

/// Decode the introspection response into a caller-owned type.
pub fn decode_token_claims(
  info: TokenInfo,
  decoder: decode.Decoder(a),
) -> Result(a, List(decode.DecodeError)) {
  let TokenClaims(claims) = info.claims
  decode.run(redacted.reveal(claims), decoder)
}

/// May gain variants.
pub type IntrospectionError {
  /// The provider has no introspection endpoint, or this client has no
  /// credentials to call it with.
  IntrospectionNotSupported
  /// The token is longer than `max_token_bytes`; nothing was sent.
  IntrospectionTokenTooLarge
  IntrospectionFailed(ProviderFailure)
}

/// Ask the provider whether `token` is active (RFC 7662).
pub fn introspect(
  client: Client,
  token: String,
) -> Result(Introspection, IntrospectionError) {
  use _ <- result.try(case client.settings.mode {
    settings.ResourceServer -> Error(IntrospectionNotSupported)
    _ -> Ok(Nil)
  })
  use _ <- result.try(
    case bit_array.byte_size(bit_array.from_string(token)) > max_token_bytes {
      True -> Error(IntrospectionTokenTooLarge)
      False -> Ok(Nil)
    },
  )
  case token {
    "" -> Ok(InactiveToken)
    _ ->
      case native.introspect(client.backend, token) {
        Ok(protocol.Inactive) -> Ok(InactiveToken)
        Ok(protocol.Active(..) as a) -> {
          let now = client.settings.clock()
          let tolerance = client.settings.clock_tolerance_seconds
          let expired = case a.expires_at {
            Some(exp) -> now >= exp
            None -> False
          }
          let early = case a.not_before {
            Some(nbf) -> nbf > now + tolerance
            None -> False
          }
          case expired || early {
            True -> Ok(InactiveToken)
            False ->
              Ok(
                ActiveToken(TokenInfo(
                  client_id: a.client_id,
                  subject: a.subject,
                  username: a.username,
                  scopes: a.scopes,
                  audiences: a.audiences,
                  expires_at: option.map(
                    a.expires_at,
                    timestamp.from_unix_seconds,
                  ),
                  issued_at: option.map(
                    a.issued_at,
                    timestamp.from_unix_seconds,
                  ),
                  not_before: option.map(
                    a.not_before,
                    timestamp.from_unix_seconds,
                  ),
                  token_type: a.token_type,
                  issuer: a.issuer,
                  claims: TokenClaims(redacted.new(a.extra)),
                )),
              )
          }
        }
        Error(protocol.Policy("endpoint_missing")) ->
          Error(IntrospectionNotSupported)
        Error(failure) -> Error(IntrospectionFailed(provider_failure(failure)))
      }
  }
}

pub fn describe_introspection_error(error: IntrospectionError) -> String {
  case error {
    IntrospectionNotSupported -> "introspection is not available"
    IntrospectionTokenTooLarge -> "the token is larger than 8 KiB"
    IntrospectionFailed(failure) ->
      "introspection failed: " <> describe_provider_failure(failure)
  }
}

// ===========================================================================
// Logout

/// Whether `logout` revokes the session's tokens at the provider (RFC 7009).
pub type RevocationPolicy {
  /// Revoke the refresh token, or the access token when the session has no
  /// refresh token. The default.
  RevokeRefreshToken
  SkipRevocation
}

/// Per-logout options. Build from `default_logout()` with record update.
pub type LogoutOptions {
  LogoutOptions(
    /// Must be registered with the provider; validated like redirect URIs.
    post_logout_redirect_uri: Option(String),
    state: Option(String),
    revocation: RevocationPolicy,
  )
}

pub fn default_logout() -> LogoutOptions {
  LogoutOptions(
    post_logout_redirect_uri: None,
    state: None,
    revocation: RevokeRefreshToken,
  )
}

/// The browser redirect to the provider's end-session endpoint. Its URL
/// carries the ID token as `id_token_hint`, so `string.inspect` shows no
/// URL.
pub opaque type LogoutRedirect {
  LogoutRedirect(url: Redacted(String))
}

pub fn logout_url(redirect: LogoutRedirect) -> String {
  redacted.reveal(redirect.url)
}

/// Turn `response` into the redirect: `303 See Other` with `Location` and
/// `Cache-Control: no-store`.
pub fn logout_response(
  response: Response(b),
  redirect: LogoutRedirect,
) -> Response(b) {
  response
  |> response.set_header("location", redacted.reveal(redirect.url))
  |> response.set_header("cache-control", "no-store")
  |> fn(r) { response.Response(..r, status: 303) }
}

/// The session is ended in custody; these report what happened at the
/// provider.
pub type LogoutOutcome {
  LoggedOut(provider_logout: ProviderLogout, revocation: RevocationOutcome)
}

pub type ProviderLogout {
  /// Redirect the browser here to end the provider session (RP-Initiated
  /// Logout).
  RedirectToProvider(LogoutRedirect)
  /// The provider has no end-session endpoint.
  NoEndSessionEndpoint
  /// Provider metadata is unavailable, so no redirect could be built.
  ProviderLogoutUnavailable(ProviderFailure)
}

pub type RevocationOutcome {
  Revoked
  /// The provider has no revocation endpoint.
  RevocationUnsupported
  /// The revocation request failed; custody stays removed.
  RevocationFailed(ProviderFailure)
  RevocationSkipped
}

/// May gain variants.
pub type LogoutError {
  /// `SessionNotFound` (no live session with that reference) or
  /// `SessionForeign`.
  LogoutSession(SessionError)
  InvalidPostLogoutRedirect
  InvalidLogoutState
  /// Custody removal was not confirmed; the session may still exist.
  LogoutStoreUnavailable
}

/// End the session: remove its custody first (by reference, whatever its
/// revision), then revoke its token at the provider (RFC 7009, unless
/// skipped), then build the provider logout redirect with the logout-only
/// ID-token hint. A failed revocation never restores the session.
/// `LogoutSession(SessionNotFound)` reports that no live session had that
/// reference, which callers may treat as signed out.
pub fn logout(
  client: Client,
  session: Session,
  options: LogoutOptions,
) -> Result(LogoutOutcome, LogoutError) {
  let started = secure.monotonic_ms()
  use _ <- result.try(case options.post_logout_redirect_uri {
    Some(uri) ->
      case secure.valid_redirect_uri(uri) {
        True -> Ok(Nil)
        False -> Error(InvalidPostLogoutRedirect)
      }
    None -> Ok(Nil)
  })
  use _ <- result.try(case options.state {
    Some(state) ->
      case state != "" && secure.printable(state) {
        True -> Ok(Nil)
        False -> Error(InvalidLogoutState)
      }
    None -> Ok(Nil)
  })
  use _ <- result.try(case session.provider == client.provider {
    True -> Ok(Nil)
    False -> Error(LogoutSession(SessionForeign))
  })
  // Removal is by reference, not revision: a refresh that raced this logout
  // must not keep the session alive. The removed snapshot carries the
  // latest tokens for revocation and the hint.
  use snapshot <- result.try(
    case
      custody.remove(
        client.custody,
        redacted.reveal(session.reference),
        client.provider,
      )
    {
      custody.RemovalFailed -> Error(LogoutStoreUnavailable)
      custody.RemovalMissing -> Error(LogoutSession(SessionNotFound))
      custody.RemovalForeign -> Error(LogoutSession(SessionForeign))
      custody.Removed(snapshot) -> Ok(snapshot)
    },
  )
  let tokens = snapshot.entry.tokens
  let revocation = case options.revocation {
    SkipRevocation -> RevocationSkipped
    RevokeRefreshToken ->
      case tokens.refresh_token, tokens.access_token {
        None, "" -> RevocationSkipped
        refresh_token, access_token -> {
          let #(token, hint) = case refresh_token {
            Some(token) -> #(token, "refresh_token")
            None -> #(access_token, "access_token")
          }
          case native.revoke(client.backend, token:, hint:) {
            Ok(Nil) -> Revoked
            Error(protocol.Policy("endpoint_missing")) -> RevocationUnsupported
            Error(failure) -> RevocationFailed(provider_failure(failure))
          }
        }
      }
  }
  let provider_logout = case native.metadata(client.backend) {
    Error(failure) -> ProviderLogoutUnavailable(provider_failure(failure))
    Ok(metadata) ->
      case metadata.end_session_endpoint {
        None -> NoEndSessionEndpoint
        Some(_) ->
          case
            native.logout_url(
              client.backend,
              id_token_hint: tokens.id_token,
              post_logout_redirect_uri: options.post_logout_redirect_uri,
              state: options.state,
            )
          {
            Ok(url) -> RedirectToProvider(LogoutRedirect(redacted.new(url)))
            Error(failure) ->
              ProviderLogoutUnavailable(provider_failure(failure))
          }
      }
  }
  sinal.emit(
    telemetry.logout(),
    telemetry.SessionMeasurements(duration_ms: secure.monotonic_ms() - started),
    telemetry.Logout(
      revocation: case revocation {
        Revoked -> telemetry.Revoked
        RevocationUnsupported -> telemetry.RevocationUnsupported
        RevocationFailed(_) -> telemetry.RevocationFailed
        RevocationSkipped -> telemetry.RevocationSkipped
      },
      correlation: client.correlation,
    ),
  )
  Ok(LoggedOut(provider_logout:, revocation:))
}

pub fn describe_logout_error(error: LogoutError) -> String {
  case error {
    LogoutSession(error) -> describe_session_error(error)
    InvalidPostLogoutRedirect -> "the post-logout redirect URI is invalid"
    InvalidLogoutState -> "the logout state is empty or not printable"
    LogoutStoreUnavailable ->
      "custody did not confirm the removal; the session may still exist"
  }
}

// ===========================================================================
// Shared helpers

fn provider_failure(failure: protocol.Failure) -> ProviderFailure {
  case failure {
    protocol.NotReady -> ProviderNotReady
    protocol.Transport(sent:, class:) ->
      TransportFailure(
        evidence: case sent {
          True -> MaybeSent
          False -> NotSent
        },
        reason: transport_reason(class),
      )
    protocol.Endpoint(status:, error:) ->
      ProviderStatus(status:, error: oauth_error(error))
    protocol.Malformed -> MalformedProviderResponse
    protocol.Policy("issuer_mismatch") -> IssuerMismatch
    protocol.Policy(_)
    | protocol.IdTokenInvalid(..)
    | protocol.UserinfoSubjectMismatch
    | protocol.Unmapped -> UnclassifiedBackendFailure
  }
}

fn transport_reason(class: String) -> TransportReason {
  case class {
    "destination_rejected" -> DestinationRejected
    "insecure_scheme" -> InsecureScheme
    "invalid_destination" -> InvalidDestination
    "resolution_failed" -> ResolutionFailed
    "connection_refused" -> ConnectionRefused
    "connection_failed" -> ConnectionFailed
    "tls_rejected" -> TlsRejected
    "timeout" -> Timeout
    "body_too_large" -> ResponseTooLarge
    "headers_too_large" -> ResponseHeadersTooLarge
    "malformed_response" -> MalformedHttp
    "receive_failed" -> ReceiveFailed
    "unsupported_content_encoding" -> UnsupportedContentEncoding
    _ -> OtherTransportFailure
  }
}

fn oauth_error(code: String) -> OAuthError {
  case code {
    "invalid_request" -> InvalidRequest
    "invalid_client" -> InvalidClient
    "invalid_grant" -> InvalidGrant
    "unauthorized_client" -> UnauthorizedClient
    "unsupported_grant_type" -> UnsupportedGrantType
    "invalid_scope" -> InvalidScope
    "invalid_token" -> InvalidToken
    "insufficient_scope" -> InsufficientScope
    "none" -> NoOAuthError
    _ -> OtherOAuthError
  }
}
