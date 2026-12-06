# Testing & Quality Assurance Guide

`@sinfallas/mcp-mikrotik-rest` enforces **QA-11X Enterprise** quality gates. Every verification stage runs inside **ephemeral, non-root Docker containers** (Rule Zero) with `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, running offline (`--network none`) for all unit, integration, lint, build, mutation, and packaging checks.

---

## Quality Gates & Thresholds

| Gate                               | Tool                                                                      | Threshold                                                                                                             | Mode           |
| ---------------------------------- | ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | -------------- |
| Type Safety                        | `tsc -p tsconfig.typecheck.json --noEmit`                                 | `0` errors (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                       | Offline Docker |
| Static Analysis & Complexity       | `eslint --max-warnings 0`                                                 | `0` errors, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3` | Offline Docker |
| Code Formatting                    | `prettier --check`                                                        | `100%` formatted                                                                                                      | Offline Docker |
| Unit, Security & Integration Tests | `vitest run --coverage` (`v8`)                                            | `>= 95%` statements, `>= 95%` branches, `>= 95%` functions, `>= 95%` lines                                            | Offline Docker |
| Mutation Testing                   | `stryker run` (`@stryker-mutator/vitest-runner`)                          | `MSI >= 80%` (`break: 80`) across security, guard, Safe Mode, CIS, CVE, and diff engines                              | Offline Docker |
| Packaging & Tarball Smoke          | `npm pack --dry-run` + isolated `.tgz` extract                            | `dist/cli.js`, `assets/SKILL.md`, `README.md` present; `src/`, `*.map`, `implementacion.md` absent                    | Offline Docker |
| Dependency & IaC Security          | `pnpm audit --prod --audit-level=high` + Trivy FS                         | `0` HIGH/CRITICAL vulnerabilities, misconfigurations, or leaked secrets                                               | Docker         |
| Architecture & Governance          | FINOS CALM (`architecture/mcp-mikrotik-rest.calm.json`) & manifest parity | Valid CALM graph + SemVer/`mcpName` parity across all manifests                                                       | Offline Docker |

---

## Hermetic Mock RouterOS v7 Server (`tests/mocks/mockRouterOsServer.ts`)

All RouterOS v7 interactions are tested hermetically with zero external network dependencies via `MockRouterOsServer`:

- Generates an ephemeral self-signed TLS certificate on loopback (`127.0.0.1`) using `/usr/bin/openssl` with computed SHA-256 fingerprint for real TOFU verification tests.
- Simulates RouterOS v7 `/rest/*` REST semantics: `GET`, `PUT` (create with auto `.id`), `PATCH` (update), `DELETE` (including `dynamic=true` guard fixtures), and `POST .../print` with `.proplist` and RPN `.query` evaluation.
- Simulates realistic fault modes: HTTP `403` permission denial (verifying CIS fail-closed behavior), `429`/`503` transient retries, CHR vs physical RouterBOARD (`CIS-1.13`), Safe Mode router blackout/rollback scenarios, oversized `> 5 MiB` payloads, and `>= 4 KiB` `/rest/file` export truncation.

---

## Test Suite Layout

- `tests/unit/securityAndUtils.test.ts` — Secret redactor, SSRF guard, HTTP auth/CIDR/rate-limiter/audit log rotation, logger, path guard, IDE config paths.
- `tests/unit/configAndClient.test.ts` — Single-router and YAML/JSON fleet inventory validation, `0600` permission checks, HTTPS client, TOFU pinning, retry/backoff, and `readonlyGuard`.
- `tests/security/adversarial.test.ts` — Path traversal, encoded slashes, control chars, forbidden CLI secret flags, prompt injection sanitization, SSRF IPv4/IPv6 bypass attempts, and HTTP spoofing.
- `tests/unit/services.test.ts` — All domain services (diagnostics, L1/SFP/L2 topology, BGP/OSPF/Looking Glass, ISP services, CIS 36-directive audit, NIST NVD CVE matcher, dual-mode config diff, docs grounding).
- `tests/unit/cisAllBranches.test.ts` — Exhaustive FAIL / WARN / NA / FAIL_CLOSED coverage across all 36 CIS directives.
- `tests/unit/safeModeAndMutations.test.ts` — Safe Mode 60s lifecycle (create/update/delete/command, dry-run, blackout rollback, `dynamic=true` block, double-lock write gate, PPPoE bounce, PoE reverse-DAG planner).
- `tests/unit/cliLifecycle.test.ts` — All 8 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`/`print-config`, `upgrade`, `uninstall`, `completion`) and `QA-CLI-TTY-01`.
- `tests/unit/edgeBranchesAndContracts.test.ts`, `tests/unit/branchHardening.test.ts`, `tests/unit/branchPrecision.test.ts` — Boundary, fallback, and error-path branch coverage.
- `tests/integration/mcpE2e.test.ts` — Full MCP protocol E2E over SDK `InMemoryTransport`, real spawned `stdio` child process, and real Stateless Streamable HTTP (`POST /mcp`).

---

## Running QA Commands (Rule Zero)

Using `Makefile` targets (or the equivalent `docker run` invocation directly if `make` is not installed):

```bash
# Full offline verification (typecheck, lint, format, build, unit coverage, tarball smoke, governance sync)
make qa-all

# Mutation testing (Stryker, MSI >= 80%)
make qa-mutation

# Dependency audit + Trivy FS scan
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
