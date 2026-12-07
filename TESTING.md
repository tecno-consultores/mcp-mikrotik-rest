# Testing & Quality Assurance Guide

`@sinfallas/mcp-mikrotik-rest` enforces **QA-11X Enterprise** quality gates. Every verification stage runs inside **ephemeral, non-root Docker containers** (Rule Zero) with `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, running offline (`--network none`) for all unit, integration, lint, build, mutation, and packaging checks.

---

## Quality Gates & Thresholds

| Gate                               | Tool                                                                    | Threshold                                                                                                                    | Mode           |
| ---------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Type Safety                        | `tsc -p tsconfig.typecheck.json --noEmit`                               | `0` errors (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                              | Offline Docker |
| Static Analysis & Complexity       | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`)       | `0` errors, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3`        | Offline Docker |
| Code Formatting                    | `prettier --check`                                                      | `100%` formatted                                                                                                             | Offline Docker |
| Unit, Security & Integration Tests | `vitest run --coverage` (`v8`)                                          | `>= 95%` statements, `>= 95%` branches, `>= 95%` functions, `>= 95%` lines                                                   | Offline Docker |
| Mutation Testing                   | `stryker run` (`@stryker-mutator/vitest-runner`) — **22 core modules**  | `MSI >= 80%` (`break: 80`, `perTest`, `ignoreStatic: true`, `concurrency: 4`)                                                | Offline Docker |
| Shell & Packaging Scripts          | `shellcheck scripts/*.sh` + `bats test/*.bats`                          | `0` ShellCheck warnings + BATS script suite passing                                                                          | Offline Docker |
| Black-Box BDD Contracts            | Karate `2.1.4` (`test/api_test.feature` against live HTTP SUT)          | All HTTP contract scenarios passing (`200`/`401`/`403`/`405`/`415`/`429` + RFC 9728 `/.well-known/oauth-protected-resource`) | Offline Docker |
| Load & Stress Resilience           | `node test/load-test.mjs`                                               | `100/100` concurrent requests OK, `0` 5xx, `p95 <= 500ms`, `429 Retry-After`                                                 | Offline Docker |
| Active OWASP DAST                  | `node test/dast-audit.mjs` + `zap.yaml`                                 | All OWASP HTTP probes verified (`XFF` spoof pre-route, `401`, `405`, `415`, `413`, `429` batch)                              | Offline Docker |
| Chaos Fault Injection              | `node test/chaos-test.mjs` + `pumba` profile                            | Hung TLS blackhole aborted in `< 200ms` (`ETIMEDOUT`) + fleet partition & circuit breaker isolated cleanly                   | Offline Docker |
| Production Container Smoke         | `docker build` + `--read-only --cap-drop=ALL --network none`            | Runs as non-root `UID 10001` (`--version` verified) with `HEALTHCHECK`                                                       | Docker         |
| Packaging & Tarball Smoke          | `npm pack --dry-run` + isolated `.tgz` extract + OS bin symlink         | `dist/cli.js`, `assets/SKILL.md` (`< 20 KB`), `README.md` present; `src/` and `*.map` absent                                 | Offline Docker |
| Dependency, IaC & Secret Security  | `pnpm audit --prod --audit-level=high` + Trivy FS (`auditar-infra.sh`)  | `0` HIGH/CRITICAL vulnerabilities, Dockerfile/Compose/CI misconfigurations, or leaked secrets                                | Docker         |
| Architecture & AST Topology        | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manifests | Valid 7-control CALM graph, `0` AST layer violations/cycles, and SemVer/`mcpName` parity across 6 manifests & `npm`+`oci`    | Offline Docker |
| Live RouterOS v7 CHR Hardware Lab  | `scripts/live-chr-suite.mjs` + manual Scenarios **31–35**               | `30/30` automated + `31–35` manual v1.3.0 scenarios (`place-before`, LIFO multi-step, `/console/inspect`, CIS, SARIF)        | Docker Lab     |

---

## Hermetic Mock RouterOS v7 Server (`tests/mocks/mockRouterOsServer.ts`)

All RouterOS v7 interactions are tested hermetically with zero external network dependencies via `MockRouterOsServer`:

- Generates an ephemeral self-signed TLS certificate on loopback (`127.0.0.1`) using `/usr/bin/openssl` with computed SHA-256 fingerprint for real TOFU verification tests.
- Simulates RouterOS v7 `/rest/*` REST semantics: `GET`, `PUT` (create with auto `.id`), `PATCH` (update), `DELETE` (including `dynamic=true` guard fixtures), and `POST .../print` with `.proplist` and RPN `.query` evaluation.
- Simulates realistic fault modes: HTTP `403` permission denial (verifying CIS fail-closed behavior and `/rest/console/inspect` static dictionary fallback), `429`/`503` transient retries, per-router circuit breaker transitions, CHR vs physical RouterBOARD (`CIS-1.13`), single-step and multi-step Safe Mode blackout/rollback/compensation scenarios, oversized `> 5 MiB` payloads, and `>= 4 KiB` `/rest/file` export truncation.

---

## Test Suite Layout

- `tests/unit/securityAndUtils.test.ts` — Secret redactor, SSRF guard, HTTP auth/CIDR/rate-limiter/audit log rotation, logger, path guard, IDE config paths.
- `tests/unit/rbacAndJwt.test.ts` — `0600` `token_env` RBAC config (hard-rejecting plaintext tokens), real `ES256`/`RS256` PEM JWT validation (`alg: "none"` / `HS256` rejection, `exp`/`nbf`/`iss`/`aud` skew), RFC 9728 metadata, and fleet `ScopedPrincipal` visibility filtering.
- `tests/unit/otlpExporter.test.ts` — Opt-in zero-secret OTLP/HTTP JSON span exporter (`MCP_OTLP_ENDPOINT`), 20-key attribute allowlist, bounded 256-span queue, and secret scrubbing.
- `tests/unit/configAndClient.test.ts` — Single-router and YAML/JSON fleet inventory validation, `0600` permission checks, HTTPS client, TOFU pinning, retry/backoff, `readonlyGuard`, and README/SECURITY doc-parity guards.
- `tests/unit/circuitBreaker.test.ts` — Per-router `RouterCircuitBreaker` `CLOSED -> OPEN (30s) -> HALF_OPEN` state machine and non-tripping 4xx/guard errors.
- `tests/unit/consoleInspect.test.ts` — Dual `/rest/console/inspect` schema discovery, `(routeros_version, menu_path)` LRU cache, pre-flight payload validation, and HTTP `403` static `7.13..7.25+` dictionary fallback.
- `tests/security/adversarial.test.ts` — Path traversal, encoded slashes, control chars, forbidden CLI secret flags, prompt injection sanitization, SSRF IPv4/IPv6 bypass attempts, and HTTP spoofing.
- `tests/unit/services.test.ts` — Core domain services (diagnostics, L1/SFP/L2 topology, BGP/OSPF/Looking Glass, ISP services, CIS 36-directive audit, NIST NVD CVE matcher, dual-mode config diff, docs grounding).
- `tests/unit/cisAllBranches.test.ts` — Exhaustive FAIL / WARN / NA / FAIL_CLOSED coverage across all 36 CIS directives.
- `tests/unit/safeModeAndMutations.test.ts` — Classic Safe Mode 60s lifecycle (create/update/delete/command, dry-run, blackout rollback, `dynamic=true` block, double-lock write gate, PPPoE bounce, PoE reverse-DAG planner).
- `tests/unit/safeModeMultiStep.test.ts` — Multi-step Safe Mode (`1..10` ops), LIFO `:do { ... } on-error={}` wrapping, ordered-chain `place-before=*NEXT_ID`, active LIFO REST `4xx` compensation, and `verify_ping_target` reachability probes.
- `tests/unit/changeBlueprintsAndCisRemediation.test.ts` — All 8 typed change blueprints, pre-flight schema validation, and version-aware CIS auto-remediation (`manual_only_directives` separation).
- `tests/unit/complianceExport.test.ts` — Local `0600` **SARIF 2.1.0** and **RoSGrid Federation Bundle v1** fleet compliance exporter with SHA-256 digest and zero outbound push.
- `tests/unit/modernV7AndCerts.test.ts` — Zero-private-key TLS `/certificate` lifecycle audit (`WARN < 30d`, `CRITICAL < 7d`) and `mikrotik_inspect_modern_v7` across 6 domains with `UNSUPPORTED_ON_HARDWARE` degradation.
- `tests/unit/signedBaselineAndCompactQuery.test.ts` — `SHA-256` + detached **Ed25519** baseline signature verification (`BASELINE_SIGNATURE_INVALID`), `0600` golden capture, and `mikrotik_query_readonly` `offset`/`compact`/`proplist_hint`.
- `tests/unit/cliLifecycle.test.ts` — All 9 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`/`print-config`, `upgrade`, `uninstall`, `completion`, `export-compliance`) and `QA-CLI-TTY-01`.
- `tests/unit/mcpProtocol2026.test.ts` — All 29 tools `outputSchema` + `annotations`, 5 `MIKROTIK_TOOLSET_PROFILE` filters, 5 `mikrotik://` resources (including anti-XSS `mikrotik://ui/*` widgets), and adaptive `MIKROTIK_APPROVAL_MODE`.
- `tests/unit/edgeBranchesAndContracts.test.ts`, `tests/unit/branchHardening.test.ts`, `tests/unit/branchPrecision.test.ts`, `tests/unit/mutationHardening.test.ts` — Boundary, fallback, and mutant-killing coverage.
- `tests/unit/p0HardeningRealWorld.test.ts`, `tests/unit/p1RouterOsSemanticsRealWorld.test.ts`, `tests/unit/p2RealWorldContracts.test.ts` — Real-world hung TLS sockets, HTTP XFF/IPv6/RFC/415 hardening, RouterOS v7 semantics, OS symlink CLI subprocesses + `SIGTERM`, `bash -n`, 22 IDE config parsers, NDJSON rotation, strict v7 mock fidelity, 6-manifest parity, and trimodal fleet states.
- `tests/integration/mcpE2e.test.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`, `tests/integration/mcpHttpRbacAndElicitation.test.ts` — Full MCP protocol E2E over SDK `InMemoryTransport`, real spawned `stdio` child process with/without `elicitation`, Stateless Streamable HTTP (`POST /mcp`, RBAC/JWT, RFC 9728, OTLP), and 7-stage corporate diagnostic workflow.
- `test/` (`api_test.feature`, `start-bdd-fixture.mjs`, `load-test.mjs`, `dast-audit.mjs`, `chaos-test.mjs`, `test_publicar-mcp.bats`, `test_smoke-npmjs-install.bats`) — Enterprise black-box BDD, load/stress, active OWASP DAST, chaos fault-injection, and Bash BATS suites.

---

## Stryker Mutation Scope (22 Core Modules, `MSI >= 80%`)

`stryker.config.json` targets 22 security, transport, config, and domain modules with `coverageAnalysis: "perTest"`, `ignoreStatic: true`, `concurrency: 4`, and `thresholds.break: 80`:

- `src/security/**/*.ts` (`httpAuth.ts`, `rbac.ts`, `redactor.ts`, `ssrfGuard.ts`, `symlinkGuard.ts`)
- `src/mikrotik/`: `circuitBreaker.ts`, `client.ts`, `consoleInspect.ts`, `normalizers.ts`, `readonlyGuard.ts`, `safeMode.ts`
- `src/config/`: `env.ts`, `inventory.ts`
- `src/services/`: `certLifecycle.ts`, `changeBlueprints.ts`, `cis/evaluator.ts`, `cis/remediation.ts`, `complianceExport.ts`, `configDiff.ts`, `cveMatcher.ts`, `mutationPlanner.ts`
- `src/utils/pathGuard.ts`

---

## Running QA Commands (Rule Zero)

Using `Makefile` targets (always serialized 1 ephemeral container at a time):

```bash
# Refresh Graphify AST knowledge graph & verify 0 layer cycles
./scripts/actualizar-grafos-graphify.sh

# Full offline verification (lint, format, unit >=95%, bats, bdd, perf, dast, chaos, pack, governance)
make qa-all

# Individual Enterprise layers
make qa-bats
make qa-bdd
make qa-perf
make qa-dast
make qa-chaos
make qa-docker
make sync-governance

# Mutation testing (Stryker across 22 core modules, MSI >= 80%)
make qa-mutation

# Dependency audit + Trivy IaC/secret/CVE scan
make qa-security

# Full Enterprise certification pipeline
make certify
```

Direct Docker invocation example (offline):

```bash
docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e NODE_OPTIONS="--max-old-space-size=4096" \
  -v "$(pwd):/app" -w /app \
  sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 \
  sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run build && pnpm run test:unit"
```

> **Note on container package manager:** The pinned QA base image enforces `pnpm` (`pnpm-lock.yaml`) for dependency installation while allowing `npm pack`, `npm publish`, and end-user `npx -y @sinfallas/mcp-mikrotik-rest`.
