# Refuse timeouts that a refresh or a login cannot keep

<a id="adr-0037"></a>

- **Decision:** `config.with_request_timeout` accepts at most 30 s and `config.with_store_timeout` at most 5 s. `hellhound.new` answers `InvalidLimit` for more. A refresh and a login use the configured values as they are.
- **Need:** the settings accepted 5 minutes and 10 minutes, and a refresh or a login cut them to 30 s and 5 s. Only the documentation said so. An application that set 45 s for a slow provider still lost each refresh after 30 s, and its user signed in again.
- **Why not keep longer times:** a refresh holds its session for the sum of its steps, and `stop` waits for them. With the limits the hold is at most 117 s and the wait at most 76 s, as before.
- **Supersedes:** in [ADR 0035](0035-one-process-owns-each-refresh.md), "No configuration is refused". Its longest times are unchanged.
- **Limits:**
  - The settings also hold for requests outside a refresh or a login, such as an introspection. Longer times are no longer possible there.
  - A key fetch and a revocation inside a refresh or a login have 10 s also when the request timeout is longer. The documentation of the setting says so.
- **Rejected alternatives:**
  - Only document the shorter times: nothing tells the application that its setting has no effect.
  - A second setting for requests outside a refresh or a login: no known application needs it.
- **Provenance:** `test/hellhound/unit_test.gleam` and `test/hellhound_refresh_test.gleam`.
