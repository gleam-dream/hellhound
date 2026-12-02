// expect: Unknown module value
import hellhound/testing
pub fn main(value) {
  testing.AccessClaim("client_id", value)
}
