# Agent Instructions

## About this repo

`hellhound` — a typed Gleam OIDC / OAuth 2.0 relying party on gose (JOSE), with HTTPS on HTTP Gun. oidcc 3.9.0 is a test-only oracle.

- Read `docs/design/design.typ`, `docs/design/CONTEXT.typ` and `docs/COVERAGE.md` before changing a public boundary.
- Preserve intended protocol capabilities and unresolved authority and evidence obligations. Recording a gap does not resolve it.

## Tooling

- When updating dependency pins, reconcile affected `manifest.toml` files in examples, consumers and nested packages through Gleam, then run the full repository gate; updating the root lock alone is insufficient.

- `nix develop` (or direnv): dev shell with `gleam`, Erlang/OTP 29, `rebar3`, `lefthook`.
- `nix fmt`: formats the whole repo via treefmt (`gleam format`, `nixfmt`, `prettier`).
- `lefthook`: pre-commit hook formats staged files and re-stages them.
- `nix flake check`: fails iff the tree is not formatted (plus any existing checks).
- Published sibling packages (Sinal, HTTP Gun, Relay, JSON Blueprint) use Hex version requirements, and each `manifest.toml` is the lock. The PostgreSQL adapter also consumes released Hellhound from Hex, with one exception: until 0.6.0 is released, it builds against the core in this repository by path (ADR 0034). Update one with `gleam deps update <package>`; no workflow or script moves a dependency (ADRs 0015 and 0020).
- Oracle inputs are fetched at run time into `build/oracle-inputs/` and checked against a recorded digest; the one committed exception is `test/integration/oidcc_records.hrl` (`docs/ORACLE.md`).

## Gates and tests

- `nix develop -c scripts/check`: canonical fast gate (build warnings, local tests, negative compiler fixtures, both consumers, Relay recipe, PostgreSQL adapter). It needs no provider container or external issuer.
- `nix develop -c scripts/check full`: adds the node, keycloak, interop and browser provider suites. It needs Docker Compose and Google Chrome.
- Standalone assertion vectors: run `scripts/prepare-assertion-oracles` before a direct root `gleam test`; `scripts/check` prepares them and runs the independent Node verifier automatically. The compiled exchange recipes also require disposable PKI from `scripts/test-pki`, prepared by the fast gate.
- Fresh root build on OTP 29: run `gleam build --warnings-as-errors`, then `scripts/erlang-check`, then `HELLHOUND_SUITE=fast gleam test`. The test-only JOSE 1.11.13 pin compiles without a deprecated-catch exception (ADR 0022).
- Provider suites: `scripts/keycloak up`, `scripts/node-provider up`, `scripts/interop up` or `scripts/conformance-suite up`, then `HELLHOUND_SUITE=keycloak|node|interop gleam test`, `scripts/browser-journey` or `scripts/conformance`. Stop each fixture with its `down` command. A stale `build/node-provider.owner` or `build/hydra-consent.owner` directory is removed by hand only after inspection.
- OpenID plans: `HELLHOUND_CONFORMANCE_POLICY=regression scripts/conformance-check basic,formpost,config,refresh,logout`.
- `scripts/postgres-check` and `scripts/postgres-negative` run the PostgreSQL adapter against a temporary cluster. `scripts/relay-recipe` builds and runs the separate Relay integration consumer.
- `scripts/benchmark` produces observations only (ADR 0017).
- Usage lives as compiled examples in `consumer/src/hellhound_reference/usage/`, run by `consumer/test/usage_test.gleam` inside `scripts/check`. README code excerpts are synchronized from tested sources with Snips.
- After design changes, render and run the imported design check.

## Releasing

- `nix run github:gleam-dream/.github#release -- <version>` opens the version-bump pull request from a clean, current `main`. It never tags and never publishes. Nix supplies every tool it calls.
- After the merge, tag the merge commit `v<version>` and push the tag. The `Release` workflow uploads the package to Hex, where it stays staged.
- Staged publishing is on for this package on hex.pm, so a release becomes public only when a Hex maintainer approves it there with a second factor. If that setting is ever turned off, a pushed tag publishes at once; never push a release tag while it is off. An agent stops after pushing the tag and reports whether the release waits for approval or is public.
- The PostgreSQL adapter is released after the core, with its own tag `hellhound_postgres-v<version>`, because applications install it from Git. Before that tag, publish the core, set the adapter's `hellhound` requirement to the Hex range and update its manifest. Never tag a commit whose adapter requires `hellhound` by path: an application that installs it gets the core of that commit in place of the release, and no error says so.
- Push a release tag only on an explicit request that names the version. The steps and the way to undo a release are in the [shared workflow's README](https://github.com/gleam-dream/.github#publishing-a-package-to-hex).

## References

- [`docs/ORACLE.md`](docs/ORACLE.md) pins the independent references Hellhound is compared with (OpenID Foundation RP suite `release-v5.3.1`, Keycloak, node-oidc-provider, Dex, Hydra, test-only oidcc and erlang-jose), what each comparison establishes and how to rerun it. Update it when a pin, fixture or result changes.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) retains the local measurements of provider cache cost, their method and limits. It links back to `docs/ORACLE.md`; a benchmark never gates a change.

<!-- agent-skills:begin -->
<!-- framework-commit: cab7c0590036edaa66d8430cc5016399a9fd2c71 origin: git@github.com:lostbean/skills.git -->

(Validation policy updated by the owner on 2026-10-20.)

## Agent skills

**Design layer** — `docs/design/design.typ` describes the design,
`docs/design/CONTEXT.typ` defines its vocabulary, and `docs/adr/` records
decision rationale. The rendered document is `docs/design/design-layer.pdf`.
`docs/COVERAGE.md` maps repository parts to their design owners.

**Tracker** — local markdown under `issues/`: one directory per feature
(`issues/<feature-slug>/`), the PRD at `issues/<feature-slug>/PRD.md`, issue
files at `issues/<feature-slug>/issues/<NN>-<slug>.md` numbered from 01. Each
issue file carries two header lines near the top — `Status: <state>`,
`Category: <category>`. Conversation appends to the bottom
of the file under a `## Comments` heading. Labels (canonical strings, adopted
verbatim): states `needs-triage`, `needs-info`, `ready-for-agent`,
`ready-for-human`, `in-progress`, `done`, `wontfix`; categories `bug`,
`enhancement`.

**AI disclaimer** — AI-authored tracker comments start with
`AI-assisted contribution.`

**Shared validation** — `nix fmt` owns formatting; `nix flake check` checks it.
`nix run .#design-gate-check -- docs/design .` runs the imported design check.
CI invokes these checks directly. `nix run .#design-gate-render -- docs/design docs/design/design-layer.pdf`
renders the layer; `nix run .#design-gate-context -- docs/design --estimate`
estimates context. Review documentation and conventions manually.

**Staleness** — source changes since the design last changed require a
conformance review before the layer is treated as current.

<!-- agent-skills:end -->

## README snippets

Keep README Gleam examples in compiled example or consumer source. Use named
`snips-start` / `snips-end` regions (or include a whole example module), and retain
Prettier ignore ranges around generated README blocks. Format the source first,
then run `nix run .#snips -- --commands deny README.md integrations/hellhound_postgres/README.md`. CI runs
`nix run .#snips -- --check --commands deny README.md integrations/hellhound_postgres/README.md` using the shared pinned
package. Snips checks synchronization; existing example tests check behavior.

## Commit messages

Use a concise subject and an optional explanatory body. Do not add any commit
footers or trailers, including `Co-authored-by`, `Signed-off-by`, `Reviewed-by`,
`Acked-by`, or tool/AI attribution. Do not use `git commit --signoff` or let an
automated tool append a footer. Tracker-comment attribution rules apply only to
tracker comments, never to commit messages.
