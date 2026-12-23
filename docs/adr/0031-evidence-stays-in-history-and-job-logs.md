# Evidence stays in repository history and job logs

<a id="adr-0031"></a>

- **Decision:** the current tree holds no captured output of a past run. Checked-in receipts, including the 0.2.0 release evidence, are read from repository history at a named commit. The four workflows write no separate revision list, and the local gate uploads no copy of its log.
- **Need:** the 0.2.0 archive was 1.3 MB that no script, test, workflow or later release used, and it described dependencies long since replaced. A run's commit already fixes the four `manifest.toml` files, the workflow and the fixture image pins that the revision lists and container listings repeated.
- **Supersedes:** the part of [ADR 0008](0008-oracles-and-evidence-limits.md) that retains raw receipts and keeps `docs/evidence/` intact in the tree, the sentence of [ADR 0010](0010-native-documentation-ownership.md) that places raw receipts there, and the `build/ci/revisions.txt` consequence of [ADR 0015](0015-ci-runs-the-local-gate-on-locked-dependencies.md). The oracles, their pins, the interpretation of past results and the release conditions of ADR 0008 stand, including the dependency review, the release SBOM and the independent security review.
- **Consequences:** [ORACLE.md](../ORACLE.md) names the commit that holds each receipt. Provider, OpenID and benchmark jobs still upload their logs and results. GitHub's log retention, rather than a 14-day artifact, decides how long a local gate's output can be read.
- **Rejected alternatives:** one shared revision step in the dependency action keeps the duplicate facts in fewer lines. A separate evidence repository adds a place to maintain for files nobody reads.
