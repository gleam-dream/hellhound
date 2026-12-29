//// Typed Hellhound events, as `sinal` descriptors over `:telemetry`.
////
//// Every event carries closed, non-secret values only: no token, code,
//// state, nonce, verifier, secret, claim, identity, query string, header or
//// body ever reaches an event. Each carries the `correlation` that the
//// caller set with `hellhound.with_correlation`, which Hellhound also passes to
//// its HTTP Gun requests.
////
//// | Event | When |
//// | --- | --- |
//// | `[hellhound, http, request]` (`http_request`) | an outbound provider request completes or fails |
//// | `[hellhound, login]` (`login`) | `complete_login` returns |
//// | `[hellhound, refresh]` (`refresh`) | a refresh completes, joins another, or fails |
//// | `[hellhound, unsaved_tokens]` (`unsaved_tokens`) | a refresh or a login ends with new tokens that the store does not have, or may not have |
//// | `[hellhound, current_identity]` (`current_identity`) | a bounded claims read returns, with or without a refresh |
//// | `[hellhound, logout]` (`logout`) | `logout` ends a session |
////
//// ```gleam
//// sinal.observe(telemetry.http_request(), fn(measurements, request) {
////   // measurements.duration_ms, request.host, request.outcome, ...
////   Nil
//// })
//// ```

import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/atom
import gleam/list
import gleam/option.{type Option}
import sinal
import sinal/correlation.{type Correlation}
import sinal/fields

// ---------------------------------------------------------------------------
// HTTP requests

pub type HttpMeasurements {
  HttpMeasurements(duration_ms: Int)
}

/// `[hellhound, http, request]` metadata: discovery, keys, token, userinfo,
/// introspection and revocation requests. Queries are never recorded.
pub type HttpRequest {
  HttpRequest(
    method: HttpMethod,
    host: String,
    path: String,
    outcome: Outcome,
    correlation: Option(Correlation),
  )
}

pub type HttpMethod {
  Get
  Post
}

/// A response status, or a failure with its submission evidence.
pub type Outcome {
  Status(code: Int)
  Failed(evidence: Evidence, reason: TransportReason)
}

/// Whether a failed request may have reached the provider.
pub type Evidence {
  /// Proven not sent.
  NotSent
  /// May have been sent.
  MaybeSent
}

/// The closed transport failure reasons, as `hellhound.TransportReason` names
/// them. May gain variants as HTTP Gun does.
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
  ReceiveFailed
  UnsupportedContentEncoding
  OtherTransportFailure
}

/// The descriptor for `[hellhound, http, request]`. On the wire the metadata is
/// `#{method => <<"get">> | <<"post">>, host => Binary, path => Binary,
/// outcome => {status, Code} | {failure, not_sent | maybe_sent, Reason},
/// correlation => Binary}` (correlation omitted when unset) and the
/// measurements are `#{duration_ms => Integer}`.
pub fn http_request() -> sinal.Event(HttpMeasurements, HttpRequest) {
  let metadata = {
    use method <- fields.include(
      fields.enum("method", [Get, Post], fn(m) {
        case m {
          Get -> "get"
          Post -> "post"
        }
      }),
      get: fn(r) { r.method },
    )
    use host <- fields.include(fields.string("host"), get: fn(r) { r.host })
    use path <- fields.include(fields.string("path"), get: fn(r) { r.path })
    use outcome <- fields.include(outcome_field(), get: fn(r) { r.outcome })
    use correlation <- fields.include(correlation.field(), get: fn(r) {
      r.correlation
    })
    fields.success(HttpRequest(method:, host:, path:, outcome:, correlation:))
  }
  sinal.event(["hellhound", "http", "request"], duration(), metadata)
}

fn duration() -> fields.Fields(HttpMeasurements) {
  use duration_ms <- fields.include(fields.int("duration_ms"), get: fn(m) {
    m.duration_ms
  })
  fields.success(HttpMeasurements(duration_ms:))
}

/// Every transport reason, for codecs and tests.
pub const transport_reasons = [
  DestinationRejected,
  InsecureScheme,
  InvalidDestination,
  ResolutionFailed,
  ConnectionRefused,
  ConnectionFailed,
  TlsRejected,
  Timeout,
  ResponseTooLarge,
  ResponseHeadersTooLarge,
  MalformedHttp,
  ReceiveFailed,
  UnsupportedContentEncoding,
  OtherTransportFailure,
]

/// The snake_case wire name of a transport reason.
pub fn transport_reason_name(reason: TransportReason) -> String {
  case reason {
    DestinationRejected -> "destination_rejected"
    InsecureScheme -> "insecure_scheme"
    InvalidDestination -> "invalid_destination"
    ResolutionFailed -> "resolution_failed"
    ConnectionRefused -> "connection_refused"
    ConnectionFailed -> "connection_failed"
    TlsRejected -> "tls_rejected"
    Timeout -> "timeout"
    ResponseTooLarge -> "response_too_large"
    ResponseHeadersTooLarge -> "response_headers_too_large"
    MalformedHttp -> "malformed_http"
    ReceiveFailed -> "receive_failed"
    UnsupportedContentEncoding -> "unsupported_content_encoding"
    OtherTransportFailure -> "other_transport_failure"
  }
}

fn outcome_field() -> fields.Fields(Outcome) {
  let status = {
    use tag <- decode.field(0, atom.decoder())
    use code <- decode.field(1, decode.int)
    case atom.to_string(tag) {
      "status" -> decode.success(Status(code))
      _ -> decode.failure(Status(0), "outcome")
    }
  }
  let failure = {
    use tag <- decode.field(0, atom.decoder())
    use evidence <- decode.field(1, atom.decoder())
    use reason <- decode.field(2, atom.decoder())
    let reason = atom.to_string(reason)
    let found =
      list.find(transport_reasons, fn(known) {
        transport_reason_name(known) == reason
      })
    case atom.to_string(tag), atom.to_string(evidence), found {
      "failure", "not_sent", Ok(reason) ->
        decode.success(Failed(NotSent, reason))
      "failure", "maybe_sent", Ok(reason) ->
        decode.success(Failed(MaybeSent, reason))
      _, _, _ -> decode.failure(Status(0), "outcome")
    }
  }
  fields.field("outcome", encode_outcome, decode.one_of(status, [failure]))
}

fn encode_outcome(outcome: Outcome) -> Dynamic {
  case outcome {
    Status(code) -> to_dynamic(#(atom.create("status"), code))
    Failed(evidence:, reason:) ->
      to_dynamic(#(
        atom.create("failure"),
        atom.create(case evidence {
          NotSent -> "not_sent"
          MaybeSent -> "maybe_sent"
        }),
        atom.create(transport_reason_name(reason)),
      ))
  }
}

@external(erlang, "gleam_stdlib", "identity")
fn to_dynamic(value: a) -> Dynamic

// ---------------------------------------------------------------------------
// Session events

pub type SessionMeasurements {
  SessionMeasurements(duration_ms: Int)
}

/// `[hellhound, login]` metadata.
pub type Login {
  Login(outcome: LoginOutcome, correlation: Option(Correlation))
}

pub type LoginOutcome {
  /// A session was installed.
  LoginSucceeded
  /// The callback was malformed, carried no login cookie of this client
  /// that opens, or expired; nothing was sent.
  LoginCallbackRefused
  /// The provider denied the authorization.
  LoginDenied
  /// The code exchange failed or its outcome is unknown.
  LoginExchangeFailed
  /// Tokens arrived but the identity was not accepted.
  LoginIdentityRejected
  /// The store did not confirm the session in time. `unsaved_tokens` follows
  /// when its tokens are given up.
  LoginNotSaved
  /// Login was not configured, provider metadata was unavailable, or the
  /// login timed out before the exchange.
  LoginUnavailable
}

pub const login_outcomes = [
  LoginSucceeded,
  LoginCallbackRefused,
  LoginDenied,
  LoginExchangeFailed,
  LoginIdentityRejected,
  LoginNotSaved,
  LoginUnavailable,
]

/// The descriptor for `[hellhound, login]`; `outcome` is a snake_case binary.
pub fn login() -> sinal.Event(SessionMeasurements, Login) {
  let metadata = {
    use outcome <- fields.include(
      fields.enum("outcome", login_outcomes, fn(o) {
        case o {
          LoginSucceeded -> "succeeded"
          LoginCallbackRefused -> "callback_refused"
          LoginDenied -> "denied"
          LoginExchangeFailed -> "exchange_failed"
          LoginIdentityRejected -> "identity_rejected"
          LoginNotSaved -> "not_saved"
          LoginUnavailable -> "unavailable"
        }
      }),
      get: fn(m) { m.outcome },
    )
    use correlation <- fields.include(correlation.field(), get: fn(m) {
      m.correlation
    })
    fields.success(Login(outcome:, correlation:))
  }
  sinal.event(["hellhound", "login"], session_duration(), metadata)
}

/// `[hellhound, refresh]` metadata.
pub type Refresh {
  Refresh(
    outcome: RefreshOutcome,
    /// What this refresh did to the session's current claims.
    claims: RefreshClaims,
    /// Why the generation was quarantined; `NotQuarantined` for every other
    /// outcome.
    quarantine: RefreshQuarantine,
    correlation: Option(Correlation),
  )
}

/// Why a refresh ended in quarantine. One session's rejected response and a
/// provider that stopped answering need different responses from an
/// operator.
pub type RefreshQuarantine {
  NotQuarantined
  /// The request may have reached the provider; its outcome is unknown.
  QuarantinedOutcomeUnknown
  /// The provider answered, and the response was not acceptable.
  QuarantinedResponseRejected
  /// The hold of a refresh ended without a recorded outcome.
  QuarantinedRefresherLost
}

pub const refresh_quarantines = [
  NotQuarantined,
  QuarantinedOutcomeUnknown,
  QuarantinedResponseRejected,
  QuarantinedRefresherLost,
]

/// What a refresh did to the session's current claims. No claim value is
/// ever recorded.
pub type RefreshClaims {
  /// This refresh published a verified ID token; its claims are now the
  /// session's current claims.
  Replaced
  /// Every other case: the response carried no ID token, or this refresh
  /// published nothing (it failed, was not confirmed, or joined another).
  NotReturned
}

pub type RefreshOutcome {
  /// This request refreshed the session.
  Refreshed
  /// Another request's refresh was waited for and used.
  RefreshJoined
  /// Proven not sent; the generation was released.
  RefreshNotSent
  /// Rejected before grant processing; the generation was released.
  RefreshRejected
  /// The token endpoint answered 429; the generation was released.
  RefreshRateLimited
  /// The refresh token is revoked (`invalid_grant`).
  RefreshRevoked
  /// The generation is quarantined after an uncertain outcome.
  RefreshQuarantined
  /// Another request's refresh did not settle within the wait.
  RefreshWaitTimedOut
  /// The provider was asked, and the store did not confirm the outcome yet.
  /// `unsaved_tokens` follows when the tokens are given up.
  RefreshUnconfirmed
  /// The custody store did not answer.
  RefreshUnavailable
}

pub const refresh_outcomes = [
  Refreshed,
  RefreshJoined,
  RefreshNotSent,
  RefreshRejected,
  RefreshRateLimited,
  RefreshRevoked,
  RefreshQuarantined,
  RefreshWaitTimedOut,
  RefreshUnconfirmed,
  RefreshUnavailable,
]

/// The descriptor for `[hellhound, refresh]`; `outcome` is a snake_case
/// binary, `claims` is `<<"replaced">>` or `<<"not_returned">>`, and
/// `quarantine` is `<<"none">>`, `<<"outcome_unknown">>`,
/// `<<"response_rejected">>` or `<<"refresher_lost">>`.
pub fn refresh() -> sinal.Event(SessionMeasurements, Refresh) {
  let metadata = {
    use outcome <- fields.include(
      fields.enum("outcome", refresh_outcomes, fn(o) {
        case o {
          Refreshed -> "refreshed"
          RefreshJoined -> "joined"
          RefreshNotSent -> "not_sent"
          RefreshRejected -> "rejected"
          RefreshRateLimited -> "rate_limited"
          RefreshRevoked -> "revoked"
          RefreshQuarantined -> "quarantined"
          RefreshWaitTimedOut -> "wait_timed_out"
          RefreshUnconfirmed -> "unconfirmed"
          RefreshUnavailable -> "unavailable"
        }
      }),
      get: fn(m) { m.outcome },
    )
    use claims <- fields.include(
      fields.enum("claims", [Replaced, NotReturned], fn(c) {
        case c {
          Replaced -> "replaced"
          NotReturned -> "not_returned"
        }
      }),
      get: fn(m) { m.claims },
    )
    use quarantine <- fields.include(
      fields.enum("quarantine", refresh_quarantines, fn(q) {
        case q {
          NotQuarantined -> "none"
          QuarantinedOutcomeUnknown -> "outcome_unknown"
          QuarantinedResponseRejected -> "response_rejected"
          QuarantinedRefresherLost -> "refresher_lost"
        }
      }),
      get: fn(m) { m.quarantine },
    )
    use correlation <- fields.include(correlation.field(), get: fn(m) {
      m.correlation
    })
    fields.success(Refresh(outcome:, claims:, quarantine:, correlation:))
  }
  sinal.event(["hellhound", "refresh"], session_duration(), metadata)
}

/// `[hellhound, unsaved_tokens]` metadata. Emitted at most once for a refresh
/// or a login, from its own process, after its caller had an answer.
pub type UnsavedTokens {
  UnsavedTokens(outcome: UnsavedOutcome, correlation: Option(Correlation))
}

/// What became of the new tokens of a refresh or a login that were not saved.
/// The tokens of a login whose caller ended before the answer count too.
pub type UnsavedOutcome {
  /// The provider revoked the new refresh token.
  UnsavedTokensRevoked
  /// There was no new refresh token. The access token expires by itself.
  AccessTokenLeft
  /// As `AccessTokenLeft`, and the provider did not say when it expires.
  AccessTokenLeftWithoutLifetime
  /// The session was logged out with `SkipRevocation`, so the new refresh token
  /// was not revoked. It stays valid until it expires at the provider.
  RefreshTokenLeftAtLogout
  /// The provider has no revocation endpoint. The new refresh token stays
  /// valid until it expires there.
  RefreshTokenLeftWithoutEndpoint
  /// The revocation was refused, or failed until the process had to end. The
  /// new refresh token can stay valid until it expires at the provider.
  RefreshTokenLeftAfterFailure
  /// The store may have saved the new refresh token, and then stayed silent.
  /// The session may be using the token, so it was not revoked. If the store
  /// does not have it, it stays valid until it expires at the provider.
  RefreshTokenLeftPerhapsInUse
}

pub const unsaved_outcomes = [
  UnsavedTokensRevoked,
  AccessTokenLeft,
  AccessTokenLeftWithoutLifetime,
  RefreshTokenLeftAtLogout,
  RefreshTokenLeftWithoutEndpoint,
  RefreshTokenLeftAfterFailure,
  RefreshTokenLeftPerhapsInUse,
]

/// The descriptor for `[hellhound, unsaved_tokens]`; `outcome` is a snake_case
/// binary and `duration_ms` counts from the start of the refresh or
/// of the code exchange.
pub fn unsaved_tokens() -> sinal.Event(SessionMeasurements, UnsavedTokens) {
  let metadata = {
    use outcome <- fields.include(
      fields.enum("outcome", unsaved_outcomes, fn(o) {
        case o {
          UnsavedTokensRevoked -> "revoked"
          AccessTokenLeft -> "access_token_left"
          AccessTokenLeftWithoutLifetime -> "access_token_left_without_lifetime"
          RefreshTokenLeftAtLogout -> "refresh_token_left_at_logout"
          RefreshTokenLeftWithoutEndpoint ->
            "refresh_token_left_without_endpoint"
          RefreshTokenLeftAfterFailure -> "refresh_token_left_after_failure"
          RefreshTokenLeftPerhapsInUse -> "refresh_token_left_perhaps_in_use"
        }
      }),
      get: fn(m) { m.outcome },
    )
    use correlation <- fields.include(correlation.field(), get: fn(m) {
      m.correlation
    })
    fields.success(UnsavedTokens(outcome:, correlation:))
  }
  sinal.event(["hellhound", "unsaved_tokens"], session_duration(), metadata)
}

/// `[hellhound, current_identity]` metadata: emitted once for every bounded
/// claims read that reached custody.
pub type CurrentIdentity {
  CurrentIdentity(outcome: ClaimsReadOutcome, correlation: Option(Correlation))
}

pub type ClaimsReadOutcome {
  /// The claims were within the bound; the provider was not called.
  ClaimsWithinBound
  /// The claims were past the bound and a refresh brought them within it.
  ClaimsRenewed
  /// The renewal circuit was open; nothing was sent.
  ClaimsRenewalPaused
  /// The refresh returned no ID token. An operator must act.
  ClaimsNotReturned
  /// The refreshed ID token was already past the bound. An operator must
  /// act.
  ClaimsIssuedTooLongAgo
  /// The read or its refresh failed; the refresh event has the outcome.
  ClaimsReadFailed
}

pub const claims_read_outcomes = [
  ClaimsWithinBound,
  ClaimsRenewed,
  ClaimsRenewalPaused,
  ClaimsNotReturned,
  ClaimsIssuedTooLongAgo,
  ClaimsReadFailed,
]

/// The descriptor for `[hellhound, current_identity]`; `outcome` is a
/// snake_case binary.
pub fn current_identity() -> sinal.Event(SessionMeasurements, CurrentIdentity) {
  let metadata = {
    use outcome <- fields.include(
      fields.enum("outcome", claims_read_outcomes, fn(o) {
        case o {
          ClaimsWithinBound -> "within_bound"
          ClaimsRenewed -> "renewed"
          ClaimsRenewalPaused -> "paused"
          ClaimsNotReturned -> "not_returned"
          ClaimsIssuedTooLongAgo -> "issued_too_long_ago"
          ClaimsReadFailed -> "failed"
        }
      }),
      get: fn(m) { m.outcome },
    )
    use correlation <- fields.include(correlation.field(), get: fn(m) {
      m.correlation
    })
    fields.success(CurrentIdentity(outcome:, correlation:))
  }
  sinal.event(["hellhound", "current_identity"], session_duration(), metadata)
}

/// `[hellhound, logout]` metadata: emitted once custody is removed.
pub type Logout {
  Logout(revocation: Revocation, correlation: Option(Correlation))
}

pub type Revocation {
  Revoked
  RevocationUnsupported
  RevocationFailed
  RevocationSkipped
}

pub const revocations = [
  Revoked,
  RevocationUnsupported,
  RevocationFailed,
  RevocationSkipped,
]

/// The descriptor for `[hellhound, logout]`; `revocation` is a snake_case
/// binary.
pub fn logout() -> sinal.Event(SessionMeasurements, Logout) {
  let metadata = {
    use revocation <- fields.include(
      fields.enum("revocation", revocations, fn(r) {
        case r {
          Revoked -> "revoked"
          RevocationUnsupported -> "unsupported"
          RevocationFailed -> "failed"
          RevocationSkipped -> "skipped"
        }
      }),
      get: fn(m) { m.revocation },
    )
    use correlation <- fields.include(correlation.field(), get: fn(m) {
      m.correlation
    })
    fields.success(Logout(revocation:, correlation:))
  }
  sinal.event(["hellhound", "logout"], session_duration(), metadata)
}

fn session_duration() -> fields.Fields(SessionMeasurements) {
  use duration_ms <- fields.include(fields.int("duration_ms"), get: fn(m) {
    m.duration_ms
  })
  fields.success(SessionMeasurements(duration_ms:))
}
