//// Why a refresh token must not be sent again, as a name from a closed list.
//// The name is stored and shown, so it can never hold a part of an answer.

import gleam/list

pub opaque type Reason {
  Reason(name: String)
}

const outcome_unknown = "provider_outcome_unknown"

const refresher_lost = "refresher_lost"

const other_claim = "response:id_token:missing_claim:other"

const names = [
  outcome_unknown,
  refresher_lost,
  "response:subject_mismatch",
  "response:issuer_mismatch",
  "response:audience_mismatch",
  "response:authorized_party_mismatch",
  "response:nonce_mismatch",
  "response:authentication_time_mismatch",
  "response:scope_change",
  "response:malformed",
  "response:id_token:missing_id_token",
  "response:id_token:bad_signature",
  "response:id_token:algorithm_not_allowed",
  "response:id_token:unsigned",
  "response:id_token:encrypted_unsupported",
  "response:id_token:unknown_signing_key",
  "response:id_token:issuer_mismatch",
  "response:id_token:audience_mismatch",
  "response:id_token:authorized_party_mismatch",
  "response:id_token:expired",
  "response:id_token:not_yet_valid",
  "response:id_token:nonce_mismatch",
  "response:id_token:access_token_hash_mismatch",
  "response:id_token:missing_claim:iss",
  "response:id_token:missing_claim:sub",
  "response:id_token:missing_claim:aud",
  "response:id_token:missing_claim:exp",
  "response:id_token:missing_claim:iat",
  "response:id_token:missing_claim:nonce",
  other_claim,
  "response:id_token:authentication_too_old",
  "response:id_token:malformed",
  "response:id_token:unclassified",
]

/// The reason with this name. A name outside the list becomes a listed one.
pub fn reason(name: String) -> Reason {
  case list.contains(names, name), name {
    True, _ -> Reason(name)
    False, "response:id_token:missing_claim:" <> _ -> Reason(other_claim)
    False, _ -> Reason(outcome_unknown)
  }
}

pub fn lost() -> Reason {
  Reason(refresher_lost)
}

pub fn name(reason: Reason) -> String {
  reason.name
}
