# Testing & Quality Assurance Guide

`@sinfallas/mcp-mikrotik-rest` enforces **QA-11X Enterprise** quality gates. Every verification stage runs inside **ephemeral, non-root Docker containers** (Rule Zero) with `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, running offline (`--network none`) for all unit, integration, lint, build, mutation, Playwright E2E, SBOM, and packaging checks.

---

## Quality Gates & Thresholds

| Gate                               | Tool                                                                           | Threshold                                                                                                                                | Mode           |
| ---------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Type Safety                        | `tsc -p tsconfig.typecheck.json --noEmit`                                      | `0` errors (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                                          | Offline Docker |
| Static Analysis & Complexity       | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`, `ai-evals/`) | `0` errors, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3`                    | Offline Docker |
| Code Formatting                    | `prettier --check`                                                             | `100%` formatted across `.ts`, `.mjs`, `.json`, `.yml`, `.md`                                                                            | Offline Docker |
| Unit, Security & Integration Tests | `vitest run --coverage` (`v8`, `perFile: true`)                                | `60/60` files, `>= 349` tests, `perFile` `>= 95%` statements/branches/functions/lines across all `76/76` measured `src/` files           | Offline Docker |
| Offline AI Policy Evals (`$0`)     | `node ai-evals/run-offline-evals.mjs` (`ai-evals/mcpOfflineProvider.mjs`)      | `4/4` real `dist/` LLM/MCP security scenarios passing (`LLM01`/`LLM02`/`LLM06`/`LLM07`, forbids `provider: echo`)                        | Offline Docker |
| Full-Repo Mutation Testing         | `stryker run` (`@stryker-mutator/vitest-runner`) — **all 75 `src/` files**     | `MSI >= 80%` (`break: 80`, `perTest`, `ignoreStatic: true`, `annotations.ts` included, zero mutators excluded, incremental cache)        | Offline Docker |
| Shell, Packaging & Parity BATS     | `Dockerfile.qa` `qa-bash` (`shellcheck` + `bats test/*.bats`)                  | `0` ShellCheck warnings (`scripts/*.sh`) + `53+` BATS tests across 7 suites (`bash`/`zsh`/`fish`/`node`, compose & governance)           | Offline Docker |
| Widget Browser E2E & Accessibility | `Dockerfile.qa` `qa-e2e` (Headless Chromium + `axe-core`)                      | `33/33` Chromium runs passing (live `readMikrotikResource`, XSS, `0` WCAG 2.1 AA, CSP SHA-256, curved SVG, 360px/light, `iframe`)        | Offline Docker |
| Black-Box BDD Contracts            | Karate `2.1.4` (`test/api_test.feature` against live HTTP SUT)                 | `15/15` HTTP contract scenarios passing (`GET`/`HEAD /healthz`, `200`/`401`/`403`/`405`/`415`/`429`, strict `-32600` RBAC, RFC 9728)     | Offline Docker |
| Load & Stress Resilience           | `node test/load-test.mjs`                                                      | `100/100` concurrent JSON-RPC payload-verified requests OK, `0` 5xx, `p95 <= 500ms`, `429 Retry-After`                                   | Offline Docker |
| Active OWASP DAST & Blocking ZAP   | `node test/dast-audit.mjs` + `zap.yaml` (blocking CI gate `make qa-zap`)       | `14/14` OWASP probes (incl. Slowloris bounds, XFF & `Host: evil.example`) + ZAP 2.15 (`tools/call` probes, `onFail: error`, `risk >= 2`) | Offline Docker |
| Chaos Fault Injection              | `node test/chaos-test.mjs` (zero `docker.sock` / zero `pumba`)                 | `5/5` fault scenarios: hung TLS blackhole (`<= 2000ms`), fleet partition, circuit breaker, Safe Mode timeout rollback                    | Offline Docker |
| Local Production Container Smoke   | `scripts/qa-docker-smoke.sh` (`UID 10001`, `--read-only`, `--cap-drop=ALL`)    | Default stdio `CMD` handshake + `Dockerfile` `HEALTHCHECK` (HTTP & stdio) + internal Docker HTTPS to mock RouterOS (`3.0.0`)             | Docker         |
| Packaging & Tarball Smoke          | `pnpm pack` + isolated `.tgz` extract + OS bin symlink                         | `dist/cli.js`, `assets/SKILL.md` (`< 20 KB`), `README.md` present; `src/`, `implementacion.md`, `*.map` absent                           | Offline Docker |
| Supply-Chain, SBOM & Security      | `pnpm audit --prod --audit-level=high` + Trivy FS + CycloneDX `1.5` SBOM       | `0` HIGH/CRITICAL CVEs/misconfigs/secrets (incl. `scripts/` & tracked `.env*`) + deterministic offline `reports/sbom.cdx.json`           | Docker         |
| Architecture & AST Topology        | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manifests        | Valid 7-control CALM `3.0.0` (`QA-11X v3.27`), `0` AST cycles, SemVer/`@version`/`mcpName` parity across 6 manifests (`npmjs`-only)      | Offline Docker |
| Live RouterOS v7 CHR Hardware Lab  | `scripts/live-chr-suite.mjs` (`--self-test-mock` + real CHR lab)               | `38/38` automated scenarios (`place-before`, multi-step LIFO, `/console/inspect`, `remote_syslog_siem`, CIS, SARIF, OTLP, RBAC, Ed25519) | Docker Lab     |

---

## Hermetic Mock RouterOS v7 Server (`tests/mocks/mockRouterOsServer.ts`)

All RouterOS v7 interactions are tested hermetically with zero external network dependencies via `MockRouterOsServer` and `tests/helpers/realNetworkHarnesses.ts`:

- Generates an ephemeral per-instance ECDSA `prime256v1` self-signed TLS certificate on loopback (`127.0.0.1`) with computed SHA-256 fingerprint for real TOFU verification tests.
- Simulates strict RouterOS v7 `/rest/*` REST semantics: `GET`, `PUT` (create with auto `.id`, rejecting `place-before`, `disabled: 'false'` defaults), `PATCH` (update), `DELETE` (rejecting `dynamic=true` and name-based deletes), `POST .../print` (returning plain objects on singletons and arrays on tables with `.proplist` and RPN `.query`), WireGuard keypair derivation, strict CLI rollback scheduler execution, selective route latency (`forcedDelayByPath`), and real UDP syslog packet emission.
- Simulates realistic fault modes: HTTP `403` permission denial (verifying CIS fail-closed behavior and `/rest/console/inspect` static dictionary fallback), `429`/`503` transient retries, per-router circuit breaker transitions, CHR vs physical RouterBOARD (`CIS-1.13`), multi-DELETE ascending `place-before` rollback/compensation, oversized `> 5 MiB` payloads, and `>= 4 KiB` `/rest/file` export truncation.

---

## Test Suite Layout

- `tests/unit/securityAndUtils.test.ts` — Secret redactor (27 substrings + 5 bounded tokens incl. `camelCase`/Buffer/PEM/Cookie + 13 forbidden CLI flags), SSRF guard + shared `ipCidr.ts`, IPv6 `%zone` CIDR normalization, HTTP auth/rate-limiter/audit log rotation, logger, path guard, IDE config paths.
- `tests/unit/outputValidator.test.ts`, `tests/unit/wave4Hardening.test.ts`, `tests/unit/docsParity.test.ts` — Fail-closed `outputValidator` (`additionalProperties: false`, unknown types, prototype keys), `MIKROTIK_OFFLINE` air-gap cutoffs, IDE skill/Hermes YAML paths, and code-to-documentation parity checks.
- `tests/unit/rbacAndJwt.test.ts` — `0600` `token_env` RBAC config (hard-rejecting plaintext tokens), real `ES256`/`RS256` PEM JWT validation (mandatory `iss`/`aud`, explicit `mikrotik:*` scopes, namespaced `mcp_role`/`mikrotik_role`, `alg: "none"` / `HS256` rejection), RFC 9728 absolute URLs, and fleet `ScopedPrincipal` visibility filtering.
- `tests/unit/otlpExporter.test.ts`, `tests/integration/otlpRealCollector.test.ts` — Opt-in zero-secret OTLP/HTTP JSON span exporter (`MCP_OTLP_ENDPOINT`, `MCP_OTLP_HEADERS`), **21-key** attribute allowlist, `AsyncLocalStorage` + W3C `traceparent` inheritance, DNS SSRF checks, bounded 256-span queue (`droppedSpans`), and secret scrubbing.
- `tests/unit/configAndClient.test.ts`, `tests/unit/circuitBreaker.test.ts`, `tests/unit/consoleInspect.test.ts` — Single/fleet inventory, `0600` checks, HTTPS client, TOFU pinning, retry/backoff, 13-table `readonlyGuard`, circuit breaker, and per-router 1h TTL `/rest/console/inspect`.
- `tests/security/adversarial.test.ts` — Prototype-pollution matrix (`constructor`, `__proto__`, `prototype`, `toString`, `valueOf`, `hasOwnProperty`), pre-search log redaction oracle test, path traversal, encoded slashes, control chars, Zero-Trust disk write gates (`output_file`, `save_golden_snapshot`), 13 forbidden CLI secret flags, prompt injection sanitization, SSRF bypasses, and HTTP spoofing.
- `tests/unit/services.test.ts`, `tests/unit/cisAllBranches.test.ts`, `tests/unit/safeModeAndMutations.test.ts`, `tests/unit/safeModeMultiStep.test.ts` — Diagnostics, L1/SFP/L2 (`unknown_poe_load_parents`), BGP/OSPF/Looking Glass, ISP services, CIS 36 directives (`FAIL_CLOSED` on `/certificate` and `/routing/bgp/template`), NVD CVE, dual-mode `configDiff`, and multi-step Safe Mode (`SAFE_MODE_ALREADY_REVERTED`, `AbortSignal`, ascending multi-DELETE).
- `tests/unit/changeBlueprintsAndCisRemediation.test.ts`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts` — All 9 typed blueprints (`remote_syslog_siem` with real RFC3164/RFC5424 UDP syslog delivery), pre-flight schema validation, per-router mutex concurrency, and CIS round-trip auto-remediation.
- `tests/unit/complianceExport.test.ts`, `tests/unit/modernV7AndCerts.test.ts`, `tests/unit/signedBaselineAndCompactQuery.test.ts`, `tests/unit/cliLifecycle.test.ts`, `tests/unit/mcpProtocol2026.test.ts` — SARIF/RoSGrid export, TLS `/certificate` & `modernV7`, signed baselines (fail-closed `save_golden_snapshot`), JSONC-compatible CLI (`21` IDE clients, `doctor --strict`, live `upgrade`, `completion`), and `25 RO + 4 Mut = 29` tools + `5/6` resources + `9/10` prompts + `outputValidator`.
- `tests/unit/perFileCoverageGaps.test.ts`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `tests/unit/mutationHardeningV140.test.ts`, `tests/unit/mutationKillPassV140.test.ts`, `tests/unit/mutationKillPass2V140.test.ts`, `tests/unit/mockRouterOsFidelity.test.ts`, `tests/integration/realTimeoutsAndSockets.test.ts` — Per-file `>= 95%` coverage closure across all 4 metrics (`>= 95%` / `99.81%` functions), strict RouterOS `7.21.5`/`7.25.2` fidelity, full-repo `MSI >= 80%` mutant killing (zero gaming assertions), and real loopback socket/timeout/UDP/OTLP harnesses.
- `tests/integration/mcpE2e.test.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`, `tests/integration/mcpHttpRbacAndElicitation.test.ts`, `tests/integration/wave5RealWorldContracts.test.ts`, `tests/integration/wave1AuditP0SecurityAndCli.test.ts`, `tests/integration/wave2SafeModeSyslogCisServices.test.ts`, `tests/integration/wave3RealWorldSuites.test.ts`, `tests/integration/liveChrSelfTest.test.ts` — Full MCP E2E (`stdio` + HTTP + RBAC/JWT + elicitation + OTLP), `GET`/`HEAD /healthz`, HTTP `Origin` `403`, real TLS SNI, real TCP socket `CLIENT_DISCONNECTED`, real HTTP `SIGTERM` drain, spawned `dist/cli.js` all 9 subcommands + PTY `QA-CLI-TTY-01`, all 29 tools / 10 prompts / 6 resources SDK sweep, real UDP and TCP syslog OR delivery, expanded `chr-7.18.2-nominal.json` live parity, 7-stage corporate workflow, and 38/38 mock live-CHR self-test.
- `tests/unit/annotationsMatrix.test.ts`, `tests/unit/wave3CoreMutationHardening.test.ts`, `tests/unit/wave3ServicesCliMutationHardening.test.ts` — Exact 29-tool `TOOL_ANNOTATIONS` matrix and targeted core mutation-killing unit suites.
- `tests/e2e/uiWidgets.playwright.mjs` — 33 headless Chromium + `axe-core` runs over live `readMikrotikResource` HTML + XSS payloads (WCAG 2.1 AA, CSP SHA-256, negative unhashed `<script>` CSP block, router + PoE combined filters & empty-state rows, bidirectional curved SVG edges, exact-50 pagination + `aria-expanded`, light-mode canvas, 360px/light post-interaction axe, and `iframe sandbox="allow-scripts"` `document.referrer` `postMessage`, via `make qa-e2e`).
- `ai-evals/` (`promptfooconfig.yaml`, `mcpOfflineProvider.mjs`, `run-offline-evals.mjs`) — Real `$0` offline Node provider exercising compiled `dist/` MCP server, guards, redactor, SSRF allowlist, and 29/10/6 Tool-Poisoning checks (`make qa-ai-evals`).
- `test/` (`api_test.feature`, `start-bdd-fixture.mjs`, `load-test.mjs`, `dast-audit.mjs`, `chaos-test.mjs`, `test_*.bats`) — Karate 2.1.4 BDD (`15/15`), Load/Stress (`100/100`), Active OWASP DAST (`14/14`), Chaos (`5/5`), and `53+` BATS tests across 7 suites (`test_publicar-mcp`, `test_smoke-npmjs-install`, `test_qa_compose_topology`, `test_docs_and_governance_parity`, `test_shell_completions`, `test_maintenance_scripts`, `test_security_scripts`).

---

## Full-Repo Stryker Mutation Scope (75 Files, `MSI >= 80%`)

`stryker.config.json` mutates the entire `src/**/*.ts` tree (**75 source files**, including `src/mcp/tools/annotations.ts` and `src/mcp/outputSchemas.ts`, excluding only declarative types and static CIS catalog tables, with zero mutators excluded):

- `vitest.stryker.config.ts` executes in `pool: 'threads', isolate: false` with `coverageAnalysis: "perTest"`, `ignoreStatic: true`, `incremental: true` (`.agents/.cache/stryker/incremental.json`), and `thresholds.break: 80`.
- Verified gate: **`MSI >= 80%`** across the `src/` tree (`src/security/`, `src/mikrotik/`, `src/services/`, `src/mcp/`, `src/cli/`, `src/utils/`).

---

## Running QA Commands (Rule Zero)

Using `Makefile` targets or the shared POSIX/Docker orchestrator `bash ./scripts/certify-11x.sh` (always serialized 1 ephemeral container at a time; zero host tool execution, zero GNU `make` dependency):

```bash
# Refresh Graphify AST knowledge graph & verify 0 layer cycles
make qa-graph

# Full offline verification (lint, format, unit perFile >=95%, ai-evals, bats, bdd, e2e, perf, dast, chaos, docker, pack, sbom, governance)
make qa-all

# Individual Enterprise layers
make qa-ai-evals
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

# Full-repo mutation testing (Stryker across all 75 src/ files, MSI >= 80%)
make qa-mutation

# Dependency audit + Trivy IaC/secret/CVE scan
make qa-security

# Full Enterprise certification pipeline (shared POSIX/Docker orchestrator)
make certify
# Or directly without GNU make:
bash ./scripts/certify-11x.sh
```

Direct Docker Compose invocation example (offline):

```bash
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -f docker-compose.qa.yml run --rm -T qa-runner \
  sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run build && pnpm run test:unit"
```

> **Note on container package manager:** The pinned QA base image enforces `pnpm` (`pnpm-lock.yaml`) for dependency installation while allowing `pnpm pack`, `npm publish`, and end-user `npx -y @sinfallas/mcp-mikrotik-rest`.

See [docs/LIVE_CHR_TESTING.md](docs/LIVE_CHR_TESTING.md) to run the 38-scenario suite against dedicated MikroTik CHR fleets or in `--self-test-mock` mode.
