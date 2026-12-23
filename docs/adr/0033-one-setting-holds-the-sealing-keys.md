# One setting holds the sealing keys

<a id="adr-0033"></a>

- **Decision:** `config.with_sealing_keys(current:, previous:)` sets the key that seals and the keys that are only read, in one call. `config.with_sealing_key` is the same setting with no previous key. The configuration holds one optional key ring.
- **Need:** with two setters, previous keys without a current key were accepted and ignored when no custody store was configured. The client then sealed login cookies with a random key in memory, and nothing at startup said so.
- **Supersedes:** the name `config.with_previous_sealing_keys` in [ADR 0026](0026-pending-logins-live-in-sealed-browser-cookies.md). Its decision, and the sealed format of [ADR 0004](0004-sealed-cas-custody.md), stand.
- **Consequences:** a breaking change for applications that rotate keys. Nodes that restart one at a time must learn to read a new key before any node seals with it, so such a rotation takes three deployments.
- **Rejected alternatives:** a startup error for previous keys without a current key is smaller, but keeps a configuration that has no meaning.
