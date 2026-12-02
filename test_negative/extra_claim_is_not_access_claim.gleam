// expect: Type mismatch
import hellhound/testing
pub fn main(claim: testing.ExtraClaim) -> testing.TokenSpec {
  testing.access_token("ada") |> testing.with_claims([claim])
}
