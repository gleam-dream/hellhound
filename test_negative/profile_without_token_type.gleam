// expect: Incorrect arity
import hellhound/resource

/// A profile names at least one accepted `typ`: "accept any type" has no
/// spelling (ADR 0027).
pub fn main() {
  resource.custom(
    or: [],
    client_id: "client_id",
    token_id: resource.required_token_id("jti"),
  )
}
