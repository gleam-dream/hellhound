# Refuse timeouts that a refresh or a login cannot keep

<a id="adr-0037"></a>

- **Decision:** `hellhound.new` answers `InvalidLimit` for a request timeout or a store timeout that is longer than the longest step inside a refresh or a login. The limits table of the design has the values. A refresh and a login use the configured values as they are.
- **Need:** the settings accepted minutes, and a refresh or a login cut them to its longest steps. Only the documentation said so. An application that raised the request timeout for a slow provider still lost each slow refresh, and its user signed in again.
- **Why not keep longer times:** a refresh holds its session for the sum of its steps, and `stop` waits for them. The refusal changes neither maximum.
- **Supersedes:** in [ADR 0035](0035-one-process-owns-each-refresh.md), "No configuration is refused". Its longest times are unchanged.
- **Limits:**
  - The settings also hold for requests outside a refresh or a login, such as an introspection. Longer times are no longer possible there.
  - A key fetch and a revocation inside a refresh or a login have their own, shorter limit also when the request timeout is longer. The documentation of the setting says so.
- **Rejected alternatives:**
  - Only document the shorter times: nothing tells the application that its setting has no effect.
  - A second setting for requests outside a refresh or a login: no known application needs it.
- **Verification:** each setting is checked with its longest accepted value and one millisecond more (`test/hellhound/unit_test.gleam`). With the longest accepted values, a crash holds the session no longer than before, and an answer about a new signing key that comes after the request timeout still saves the refresh (`test/hellhound_refresh_test.gleam`).
