# Testing & Quality Assurance Guide

`@sinfallas/mcp-mikrotik-rest` enforces **QA-11X Enterprise** quality gates. Every verification stage runs inside **ephemeral, non-root Docker containers** (Rule Zero) with `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, running offline (`--network none`) for all unit, integration, lint, build, mutation, Playwright E2E, SBOM, and packaging checks.

---

## Quality Gates & Thresholds

| Gate                               | Tool                                                                       | Threshold                                                                                                                                | Mode           |
| ---------------------------------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Type Safety                        | `tsc -p tsconfig.typecheck.json --noEmit`                                  | `0` errors (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                                          | Offline Docker |
| Static Analysis & Complexity       | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`)          | `0` errors, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3`                    | Offline Docker |
| Code Formatting                    | `prettier --check`                                                         | `100%` formatted across `.ts`, `.mjs`, `.json`, `.yml`, `.md`                                                                            | Offline Docker |
| Unit, Security & Integration Tests | `vitest run --coverage` (`v8`, `perFile: true`)                            | `perFile` `>= 95%` statements/branches/functions/lines across every measured `src/` file (`100%` functions)                              | Offline Docker |
| Full-Repo Mutation Testing         | `stryker run` (`@stryker-mutator/vitest-runner`) — **all 71 `src/` files** | `MSI >= 80%` (`break: 80`, `perTest`, `ignoreStatic: true`, zero mutators excluded, incremental cache)                                   | Offline Docker |
| Shell, Packaging & Parity BATS     | `Dockerfile.qa` `qa-bash` (`shellcheck scripts/*.sh` + `bats test/*.bats`) | `0` ShellCheck warnings + all BATS suites passing (`bash`/`zsh`/`fish`/`node` parity & governance)                                       | Offline Docker |
| Widget Browser E2E & Accessibility | `Dockerfile.qa` `qa-e2e` (Headless Chromium + `axe-core`)                  | `24/24` assertions passing (`0` WCAG 2.1 AA violations, CSP SHA-256, dark/light, keyboard focus, filters, pagination, `postMessage`)     | Offline Docker |
| Black-Box BDD Contracts            | Karate `2.1.4` (`test/api_test.feature` against live HTTP SUT)             | `13/13` HTTP contract scenarios passing (`200`/`401`/`403`/`405`/`415`/`429`, RBAC, RFC 9728 `/.well-known/oauth-protected-resource`)    | Offline Docker |
| Load & Stress Resilience           | `node test/load-test.mjs`                                                  | `100/100` concurrent requests OK, `0` 5xx, `p95 <= 500ms`, `429 Retry-After`                                                             | Offline Docker |
| Active OWASP DAST & ZAP            | `node test/dast-audit.mjs` + `zap.yaml` (authenticated Bearer scan)        | `12/12` OWASP probes verified (`XFF` spoof pre-route, Slowloris abort, chunked `413`, `401`, `405`, `415`, `429` batch) + ZAP active     | Offline Docker |
| Chaos Fault Injection              | `node test/chaos-test.mjs` (zero `docker.sock` / zero `pumba`)             | `5/5` fault scenarios: hung TLS blackhole (`< 200ms`), fleet partition, circuit breaker, Safe Mode timeout rollback                      | Offline Docker |
| Local Production Container Smoke   | `docker build` + `--read-only --cap-drop=ALL --network none`               | Local image runs as non-root `UID 10001` (`1.4.0`), live HTTP `401` + `200 tools/list` + `HEALTHCHECK` exit `0`                          | Docker         |
| Packaging & Tarball Smoke          | `npm pack --dry-run` + isolated `.tgz` extract + OS bin symlink            | `dist/cli.js`, `assets/SKILL.md` (`< 20 KB`), `README.md` present; `src/`, `implementacion.md`, `*.map` absent                           | Offline Docker |
| Supply-Chain, SBOM & Security      | `pnpm audit --prod --audit-level=high` + Trivy FS + CycloneDX `1.5` SBOM   | `0` HIGH/CRITICAL CVEs/misconfigs/secrets + deterministic offline `reports/sbom.cdx.json`                                                | Docker         |
| Architecture & AST Topology        | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manifests    | Valid 7-control CALM `1.4.0`, `0` AST cycles/layer violations, SemVer/`mcpName` parity across 6 manifests (`npmjs`-only 1 package)       | Offline Docker |
| Live RouterOS v7 CHR Hardware Lab  | `scripts/live-chr-suite.mjs` (`--self-test-mock` + real CHR lab)           | `38/38` automated scenarios (`place-before`, multi-step LIFO, `/console/inspect`, `remote_syslog_siem`, CIS, SARIF, OTLP, RBAC, Ed25519) | Docker Lab     |

---

## Hermetic Mock RouterOS v7 Server (`tests/mocks/mockRouterOsServer.ts`)

All RouterOS v7 interactions are tested hermetically with zero external network dependencies via `MockRouterOsServer` and `tests/helpers/realNetworkHarnesses.ts`:

- Generates an ephemeral per-instance ECDSA `prime256v1` self-signed TLS certificate on loopback (`127.0.0.1`) with computed SHA-256 fingerprint for real TOFU verification tests.
- Simulates RouterOS v7 `/rest/*` REST semantics: `GET`, `PUT` (create with auto `.id` and `disabled: 'false'` defaults), `PATCH` (update), `DELETE` (including `dynamic=true` guard fixtures), `POST .../print` with `.proplist` and RPN `.query`, WireGuard keypair derivation, CLI rollback scheduler execution, and real UDP/TCP syslog packet emission.
- Simulates realistic fault modes: HTTP `403` permission denial (verifying CIS fail-closed behavior and `/rest/console/inspect` static dictionary fallback), `429`/`503` transient retries, per-router circuit breaker transitions, CHR vs physical RouterBOARD (`CIS-1.13`), multi-DELETE ascending `place-before` rollback/compensation, oversized `> 5 MiB` payloads, and `>= 4 KiB` `/rest/file` export truncation.

---

## Test Suite Layout

- `tests/unit/securityAndUtils.test.ts` — Secret redactor (28 substrings + 9 forbidden CLI flags), SSRF guard, IPv6 `%zone` CIDR normalization, HTTP auth/rate-limiter/audit log rotation, logger, path guard, IDE config paths.
- `tests/unit/rbacAndJwt.test.ts` — `0600` `token_env` RBAC config (hard-rejecting plaintext tokens), real `ES256`/`RS256` PEM JWT validation (`alg: "none"` / `HS256` rejection, `exp`/`nbf`/`iss`/`aud` skew), RFC 9728 absolute URLs (bracketed IPv6), and fleet `ScopedPrincipal` visibility filtering.
- `tests/unit/otlpExporter.test.ts` — Opt-in zero-secret OTLP/HTTP JSON span exporter (`MCP_OTLP_ENDPOINT`, `MCP_OTLP_HEADERS`), 20-key attribute allowlist, bounded 256-span queue, and secret scrubbing.
- `tests/unit/configAndClient.test.ts`, `tests/unit/circuitBreaker.test.ts`, `tests/unit/consoleInspect.test.ts` — Single/fleet inventory, `0600` checks, HTTPS client, TOFU pinning, retry/backoff, 11-table `readonlyGuard`, circuit breaker, and per-router 1h TTL `/rest/console/inspect`.
- `tests/security/adversarial.test.ts` — Path traversal, encoded slashes, control chars, Zero-Trust disk write gates (`output_file`, `save_golden_snapshot`), forbidden CLI secret flags, prompt injection sanitization, SSRF bypasses, and HTTP spoofing.
- `tests/unit/services.test.ts`, `tests/unit/cisAllBranches.test.ts`, `tests/unit/safeModeAndMutations.test.ts`, `tests/unit/safeModeMultiStep.test.ts` — Diagnostics, L1/SFP/L2 topology (`unknown_poe_load_parents`), BGP/OSPF/Looking Glass, ISP services, CIS 36 directives, NVD CVE, dual-mode `configDiff`, and multi-step Safe Mode (`SAFE_MODE_ALREADY_REVERTED`, `AbortSignal`, ascending multi-DELETE).
- `tests/unit/changeBlueprintsAndCisRemediation.test.ts`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts` — All 9 typed blueprints (`remote_syslog_siem` with real UDP/TCP syslog delivery), pre-flight schema validation, and CIS round-trip auto-remediation.
- `tests/unit/complianceExport.test.ts`, `tests/unit/modernV7AndCerts.test.ts`, `tests/unit/signedBaselineAndCompactQuery.test.ts`, `tests/unit/cliLifecycle.test.ts`, `tests/unit/mcpProtocol2026.test.ts` — SARIF/RoSGrid export, TLS `/certificate` & `modernV7`, signed baselines, JSONC-compatible CLI (`21` IDE clients, `doctor --strict`, live `upgrade`, `completion`), and `25 RO + 4 Mut = 29` tools + `5/6` resources + `9/10` prompts + `outputValidator`.
- `tests/unit/perFileCoverageGaps.test.ts`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `tests/unit/mutationHardeningV140.test.ts`, `tests/unit/mutationKillPassV140.test.ts`, `tests/unit/mutationKillPass2V140.test.ts`, `tests/unit/mockRouterOsFidelity.test.ts`, `tests/unit/realTimeoutsAndSockets.test.ts` — Per-file `>= 95%` coverage closure across all 4 metrics (`100%` functions), real RouterOS `7.21.5`/`7.25.2` fidelity, full-repo `MSI >= 80%` mutant killing, and real loopback socket/timeout/UDP/TCP/OTLP harnesses.
- `tests/integration/mcpE2e.test.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`, `tests/integration/mcpHttpRbacAndElicitation.test.ts`, `tests/integration/liveChrSelfTest.test.ts` — Full MCP E2E (`stdio` + HTTP + RBAC/JWT + elicitation + OTLP), 7-stage corporate workflow, and 38/38 mock live-CHR self-test.
- `tests/e2e/uiWidgets.playwright.mjs` — 24 headless Chromium + `axe-core` WCAG 2.1 AA, CSP SHA-256, filter, pagination, keyboard-focus, and `postMessage` widget tests (`make qa-e2e`).
- `test/` (`api_test.feature`, `start-bdd-fixture.mjs`, `load-test.mjs`, `dast-audit.mjs`, `chaos-test.mjs`, `test_*.bats`) — Karate 2.1.4 BDD (`13/13`), Load/Stress, Active OWASP DAST (`12/12`), Chaos (`5/5`), and BATS (`test_publicar-mcp`, `test_smoke-npmjs-install`, `test_qa_compose_topology`, `test_docs_and_governance_parity`).

---

## Full-Repo Stryker Mutation Scope (71 Files, `MSI >= 80%`)

`stryker.config.json` mutates the entire `src/**/*.ts` tree (**71 source files**, excluding only declarative types, static tool annotations, static CIS catalog tables, and static JSON output schemas, with zero mutators excluded):

- `vitest.stryker.config.ts` executes in `pool: 'threads', isolate: false` with `coverageAnalysis: "perTest"`, `ignoreStatic: true`, `incremental: true` (`.agents/.cache/stryker/incremental.json`), and `thresholds.break: 80`.
- Verified full-repo gate: **`MSI >= 80%`** across all 71 files (`src/security/`, `src/mikrotik/`, `src/services/`, `src/mcp/`, `src/cli/`, `src/utils/`).

---

## Running QA Commands (Rule Zero)

Using `Makefile` targets (always serialized 1 ephemeral container at a time; zero host tool execution):

```bash
# Refresh Graphify AST knowledge graph & verify 0 layer cycles
./scripts/actualizar-grafos-graphify.sh

# Full offline verification (lint, format, unit perFile >=95%, bats, bdd, e2e, perf, dast, chaos, pack, governance)
make qa-all

# Individual Enterprise layers
make qa-bats
make qa-e2e
make qa-bdd
make qa-perf
make qa-dast
make qa-chaos
make qa-zap
make qa-docker
make qa-sbom
make sync-governance

# Full-repo mutation testing (Stryker across all 71 src/ files, MSI >= 80%)
make qa-mutation

# Dependency audit + Trivy IaC/secret/CVE scan
make qa-security

# Full Enterprise certification pipeline
make certify
```

Direct Docker Compose invocation example (offline):

```bash
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -f docker-compose.qa.yml run --rm -T qa-runner \
  sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run build && pnpm run test:unit"
```

> **Note on container package manager:** The pinned QA base image enforces `pnpm` (`pnpm-lock.yaml`) for dependency installation while allowing `npm pack`, `npm publish`, and end-user `npx -y @sinfallas/mcp-mikrotik-rest`.
