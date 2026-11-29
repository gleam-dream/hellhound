# A replaced default keeps no predecessor release

<a id="adr-0029"></a>

- **Decision:** when a default, such as the protocol backend, is replaced after published use, the predecessor is not retained for a further release. The replacement lands as a breaking change with its migration steps, under the same operation contracts and independent corpus.
- **Need:** [ADR 0009](0009-retained-protocol-scope.md) carried the original full design's requirement that a predecessor remain for at least one release. The owner removed that promise from the design in `7bf21b1`: before 1.0 a minor version may break compatibility, and a retained predecessor is a second implementation to keep correct.
- **Supersedes:** the predecessor-retention sentence of ADR 0009's replaceability clause. The rest of that clause stands: the architecture stays replaceable through internal typed operation contracts, custom trusted adapters cannot create identity, and single-use authorization and rotating refresh are never shadowed through two implementations.
- **Consequences:** a caller upgrading across a replaced default follows the migration guide in the same release; there is no release in which both run.
- **Verification:** none. This is a release policy; no test or check enforces it, and review of a replacement's pull request applies it.
- **Rejected alternatives:** keeping the one-release overlap: it doubles the code that must keep the operation contracts for a compatibility window the version policy does not promise.
