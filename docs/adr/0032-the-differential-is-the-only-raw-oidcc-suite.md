# The differential is the only raw oidcc suite

<a id="adr-0032"></a>

- **Decision:** oidcc runs in the tests only as the other side of `test/integration/node/node_differential_test.gleam`, which sends one corpus through oidcc and through Hellhound. The two probes that called oidcc alone, `keycloak_oidcc_probe_test.erl` and `node_refresh_probe_test.erl`, are deleted, with the vendored oidcc record header.
- **Need:** the probes date from the time Hellhound wrapped oidcc. With the native backend of [ADR 0001](0001-native-protocol-backend.md) they check no Hellhound behavior: a failure says that oidcc or a pinned provider changed, not that Hellhound is wrong. Every project that depends on Hellhound by path compiled them, which is why the header was copied into the repository.
- **Supersedes:** the part of ADR 0001's provenance that retains the two probes and the record declarations, and the sentence of [ADR 0010](0010-native-documentation-ownership.md) that keeps the record declarations committed. ADR 0001's decision, the exact oidcc pin and the differential stand.
- **Consequences:** Hellhound's own Keycloak and node-oidc-provider suites remain the evidence for provider behavior. [ORACLE.md](../ORACLE.md) keeps the few recorded oidcc and Keycloak facts that explain a Hellhound rule; no test renews them. The test adapter hands oidcc each response unchanged, since the differential prints only a short reason tag.
- **Rejected alternatives:** keeping the probes as a record of upstream behavior spends provider time on every run for facts that change only with a pin. Rewriting them against Hellhound would repeat its existing provider suites.
