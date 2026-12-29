# Changelog

All notable changes to `@sinfallas/mcp-mikrotik-rest` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Convergence Round 1 (`CRITICAL`/`HIGH` Hardening):**
  - Tightened `matchesPermittedOrigin` (`src/server.ts`) so configuring `MCP_HTTP_PUBLIC_URL` never falls through to hostname-only/loopback checks (blocking scheme downgrades, port mismatches, and arbitrary loopback origins with HTTP `403`).
  - Hardened `isValidHostname` (`src/services/changeBlueprints.ts`) to reject non-canonical IPv4 literals (`127.1`, `0177.0.0.1`, `2130706433`, `0`, `0x7f000001`) in `remote_syslog_siem` and `CIS-1.15`.
  - Blocked `.sig`, `.sha256`, `.pem`, `.pub`, and `.key` targets in `saveGoldenSnapshot` (`src/services/configDiff.ts`) so golden snapshot writes cannot overwrite detached signatures or verification keys.
  - Enforced fail-closed SNMPv3 crypto verification in `CIS-2.08` (`src/services/cis/rulesIsp.ts`, unanimous Curia verdict `OPT-A`): enabled `security=private` communities omitting `authentication-protocol` or `encryption-protocol` (RouterOS v7 MD5/DES defaults) now fail closed.

### Fixed

- **Convergence Round 1 Runtime, Safe Mode, CIS, UI & QA Pipeline Fixes:**
  - Added optional `warning` to `TOOL_OUTPUT_SCHEMAS.mikrotik_detect_traffic_anomalies` (`src/mcp/outputSchemas.ts`) to prevent `additionalProperties: false` crashes on `> 5 MiB` conntrack truncation, and upgraded `src/services/diagnostics/conntrack.ts` for balanced IPv4/IPv6 quota sharing, 2nd-sample truncation propagation, and independent `threshold_packets`/`threshold_pps` evaluation.
  - Normalized `AbortController.abort()` during `MikrotikRestClient` retry backoff (`src/mikrotik/client.ts`) to `CLIENT_DISCONNECTED` without tripping `RouterCircuitBreaker`.
  - Fixed active LIFO REST compensation in `src/mikrotik/safeMode.ts` to use empty-string `PATCH` for `ip/service` (avoiding unsupported `/unset`) and preserve `place-before` anchor lookups on 2-rule tail-chain multi-DELETE rollbacks.
  - Fixed HTML5 `<header>` prefix collision in `src/services/docsGrounding.ts` (`stripPairedHtmlBlock`), atomic `maxSteps` deferral and existing-action collision avoidance in `CIS-1.15` (`src/services/cis/remediation.ts`), and scoped forward-accept / narrow invalid-drop / `accept invalid` shadowing in `CIS-3.10` (`src/services/cis/rulesCorp.ts`).
  - Adjusted L2 Topology SVG geometry (`src/mcp/uiWidgets.ts`) so `sameRowSpan` Bezier curves and edge labels clear middle node boxes on every row (verified via Chromium `getBoundingClientRect()` E2E).
  - Hardened `scripts/certify-11x.sh` and `scripts/publicar-mcp.sh` `.tgz` smoke checks (`set -eu` + safe `"*.tgz"` quoting), fixed `Makefile` `qa-zap` teardown on failure, enabled mutations in `ai-evals/mcpOfflineProvider.mjs` LLM06 so `viewer` RBAC is truly exercised, strengthened real-world SDK/HALF_OPEN/streaming proofs, and reconciled EN/ES docs (`README`, `docs/TOOLS_REFERENCE`, `docs/SAFE_MODE_AND_SECURITY`, `assets/SKILL.md`).

## [3.0.0] - 2026-12-27

> **Release note:** Major Zero-Trust security, RouterOS v7 domain fidelity, Safe Mode/CIS reliability, real-world QA & Thin-Repo QA-11X v3.27 governance release implementing `REQ-301..REQ-314` (`docs/specs/features/v300-enterprise-audit-remediation.spec.md`).

### BREAKING CHANGES

- **Multi-Rule OR Syslog (`remote_syslog_siem` & `CIS-1.15`):** `remote_syslog_siem` and `CIS-1.15` remediation now emit **1 separate `/system/logging` rule per topic** (RouterOS evaluates comma-separated topics inside a single rule with logical AND, never OR), fail closed if `action_name` already exists, resolve live RouterOS version when omitted so `7.13–7.17` never receives `7.18` `remote-log-format`, and strip temporary `[mcp-sm:...]` prefixes post-disarm; `CIS-1.15` audit now rejects broken multi-severity AND rules (`critical,error,...`).
- **Fail-Closed `CIS-1.06` Remediation (`management_cidr` Required):** `mikrotik_plan_cis_remediation` now routes `CIS-1.06` to `manual_only_directives` (`manual_required`) whenever no explicit `management_cidr` is supplied (accepting one or more comma-separated CIDRs/IPs when provided).
- **Principal-Bound Safe Mode Proposals (`MutationPlanner`):** `mikrotik_apply_planned_change` now binds proposal execution strictly to the planning `principal_id` (`PROPOSAL_PRINCIPAL_MISMATCH`), acquires the per-router mutex and validates `safemode_seconds` before consuming the proposal, and fails closed (`NON_RECONSTRUCTIBLE_DELETE`) on `DELETE` rows containing non-empty script attributes.
- **Decoupled Symlink Opt-In (`MIKROTIK_ALLOW_SYMLINKS`):** `MIKROTIK_SKIP_PERMS_CHECK=true` no longer implicitly enables symlinked inventory/CA/RBAC/key paths; Kubernetes/Secret-mount symlinks now require explicit `MIKROTIK_ALLOW_SYMLINKS=true`.
- **Strict HTTP `Origin` & `/healthz` Hardening:** Streamable HTTP now rejects untrusted browser `Origin` headers with HTTP `403` (non-browser clients omitting `Origin` remain accepted), supports `GET` and `HEAD` on `/healthz`, restricts `/healthz` to `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` with a dedicated rate limit, and excludes `/healthz` from OTLP traces.
- **Strict Role-to-Scope Consistency & Legacy Bearer Validation (`rbac.ts`):** Enforces role-to-scope consistency across **all 4 roles** (`viewer`, `secops`, `operator`, `admin`) in both JWT and `0600` YAML/JSON scoped token files, and throws `RbacConfigError` on startup if a non-empty `MCP_HTTP_BEARER_TOKEN` is `< 32` chars or contains control characters.
- **Read-Only Guard Credential & Route Barriers (`readonlyGuard.ts`):** Expands `DENYLISTED_READONLY_PATHS` to **41** paths (blocking `ppp/secret`, `radius`, `ip/ipsec/identity`, `ip/hotspot/user`, `interface/wifi/security`, `interface/wireless/security-profiles`), blocks **44** mutating verbs, and requires explicit `filters` on `ip/route` and `ipv6/route` (`HIGH_CARDINALITY_FILTERS_REQUIRED`).
- **Hardened CIS Evaluators & Truncated Baseline Guard:** Closes fail-open/false-positive defects in `CIS-1.05` (`tls-version`), `CIS-1.07` (`allow-none-crypto`), `CIS-1.16`, `CIS-2.04` (`src-address-list`), `CIS-2.08`, `CIS-2.09`, `CIS-3.04` (`mode=none`, `tkip`), and `CIS-3.10`; `mikrotik_diff_config` refuses saving empty or `> 4 KiB` truncated `export_file` snapshots as golden baselines; SARIF 2.1.0 outputs now emit `kind: "resource"` and `executionSuccessful`.
- **Thin-Repo QA-11X v3.27 Governance:** Removed legacy wrapper `.agents/scripts/certify_task_completion.sh` (unified directly on `scripts/certify-11x.sh` / `make certify`) and removed `AUDITORIA_DEBATE.md` from version control.

#### Migration Guide (`2.1.0` -> `3.0.0`)

1. If running in Kubernetes with symlinked Secret/ConfigMap mounts, set `MIKROTIK_ALLOW_SYMLINKS=true` explicitly alongside `MIKROTIK_SKIP_PERMS_CHECK=true`.
2. In `MCP_HTTP_SCOPED_TOKENS_FILE` and JWT tokens, ensure explicit `role` / `mcp_role` values align strictly with granted `mikrotik:*` scopes across all 4 roles (`viewer`, `secops`, `operator`, `admin`), and ensure `MCP_HTTP_BEARER_TOKEN` is `>= 32` printable characters.
3. For browser-based HTTP MCP clients sending `Origin`, configure `MCP_HTTP_PUBLIC_URL` or `MCP_HTTP_ALLOWED_HOSTS` (loopback origins are allowed automatically on local binds).
4. Pass explicit `filters` when querying `ip/route` or `ipv6/route` via `mikrotik_query_readonly`, and use dedicated tools (`mikrotik_inspect_isp_services`, `mikrotik_inspect_routing_deep`, `mikrotik_inspect_modern_v7`) instead of generic queries against credential tables.
5. Pass explicit `management_cidr` to `mikrotik_plan_cis_remediation` when auto-remediating `CIS-1.06`, and replace any combined `topics="critical,error"` syslog rules with separate per-topic rules.
6. Replace invocations of `.agents/scripts/certify_task_completion.sh` with `bash ./scripts/certify-11x.sh` or `make certify`.

### Security

- **Wave 1 P0 SSRF, IPv6, HTTP, RBAC & Redactor Hardening (`REQ-301..REQ-306`):**
  - Kept DNS-pinned `undici` `Agent` open until response body consumption/cancellation in `src/security/ssrfGuard.ts`, blocked IPv6 transition/reserved prefixes (`::/96`, `64:ff9b:1::/48`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `fec0::/10`, `100::/64`) and unparseable DNS records fail-closed, fixed `opts === null` in `createPinnedLookup`, and enforced raw-path traversal checks before URL normalization in `assertAllowedLlmsUrl` / `assertAllowedNvdUrl`.
  - Stripped IPv6 brackets from TLS SNI (`RFC 6066`) and normalized IPv6 Host/Origin matching, isolated standard `AbortError` (`code: 20`) as `CLIENT_DISCONNECTED` without tripping the per-router Circuit Breaker, preserved wrapped HTTP `401`/`403` statuses in `mapClientTransportError`, prevented `MCP_OTLP_HEADERS` secret interpolation in `ConfigValidationError`, added `pass|passwd` token redaction in `src/security/redactor.ts`, preserved `BGP_COMMUNITY_ALLOWLIST` in `readonlyGuard.ts`, and restricted `ppp/secret` reads in `src/services/diagnostics/isp.ts` to a strict non-secret `.proplist`.

### Fixed

- **Wave 1 OTLP & CLI Reliability (`REQ-305`):** Eliminated self-cyclic root OTLP spans in stdio mode, tracked `droppedSpans` on failed shutdown drains, rejected post-shutdown enqueues, added `BigInt`-safe JSON logging, excluded the active executing package root from `_npx` pruning in `upgrade` (validating `--target` first), forwarded `{ env }` to `upgrade`, serialized `stdin.end` shutdown with `>= 5000ms` grace and `4500ms` HTTP drain, preserved `[[array_of_tables]]` in `stripCodexTomlSection`, scoped `uninstall --client <name>` away from workspace `.agents/skills/`, migrated stale Antigravity `~/.gemini/config/skills` copies, supported symlinked `$HOME` in `pathGuard.ts`, exited `1` on empty `export-compliance --fail-on-critical`, aligned `doctor` `llms.txt` cap to `1 MiB`, wrote `init-inventory`/`install-skill` atomically, emitted Hermes YAML fallback, accepted 0-byte JSON and UTF-8 BOM in `jsonc.ts`, and aligned Zsh/Fish global flags with Bash.
- **Wave 2 Safe Mode, CIS, RouterOS v7 Services & UI Widgets (`REQ-307..REQ-311`):**
  - Intersected Safe Mode `DELETE` rollback attributes with `ConsoleSchemaInspector` + expanded `READONLY_MENU_ATTRS`, re-armed the rollback scheduler after partial active REST `4xx` compensation, applied proportional LIFO cleanup timeouts (`>= 15s` or `steps * 5s`), anchored step comment markers (`-s01\]`..`-s10\]`), captured `armedAtMs` before `GET system/clock`, excluded `dynamic` rows from `place-before`, handled HTTP `500` `INSUFFICIENT_POLICY` definitively, permitted `bgp-communities`, merged `CIS-2.01..2.03` into 1 `ip/settings/set` step, validated `audit_report.router_id`, and re-verified PPPoE sessions inside the router mutex.
  - Upgraded RouterOS v7 services: dotted BGP attributes (`bgp.as-path`, `bgp.local-pref`, `bgp.med`, `bgp.ext-communities`, `bgp.large-communities`), `/routing/rpki/session` + `ip/ipsec/policy` + `blowfish`/`pfs-group=none` + disabled WireGuard filtering in `modernV7.ts`, preserved curated offline CPE ranges when live NVD returns empty _Awaiting Analysis_ entries + raw-count pagination in `cveMatcher.ts`, ranked `NO_SIGNAL > WARNING` + JSON array lane parsing in `sfp.ts`, spaced/decimal RTT + bounded `ip/route` egress in `probes.ts`, real `orig-rate`/`repl-rate` + 2-sample delta + `/ipv6/firewall/connection` + `> 5 MiB` truncation warning in `conntrack.ts`, and hardened `l1.ts`, `triage.ts`, `topology.ts`, `certLifecycle.ts`, `docsGrounding.ts`, and `complianceExport.ts`.
  - Upgraded `src/mcp/uiWidgets.ts` with explicit empty-state rows on 0-match filters, `aria-expanded` & `aria-live="polite"` on CIS pagination, visually separated bidirectional `A <-> B` curved SVG edges, apex-positioned `sameRowSpan` labels, and `prefers-color-scheme: light` SVG canvas adaptation.

### Added

- **Wave 3 Real-World QA, Real Offline Promptfoo Provider & Core Mutation Hardening (`REQ-312..REQ-313`):**
  - Replaced `provider: echo` in `ai-evals/promptfooconfig.yaml` with real `$0` offline Node provider `ai-evals/mcpOfflineProvider.mjs` + runner `ai-evals/run-offline-evals.mjs` executing compiled `dist/` MCP server/guards/redactor (`4/4` PASS), wired into `Makefile`, `scripts/certify-11x.sh`, and `.github/workflows/qa-11x-pr.yml`; upgraded Mode 1 Tool-Poisoning gate (`tests/security/ola0HardeningAndToolPoisoning.test.ts`) to assert exact `29` tools / `10` prompts / `6` resources.
  - Added `scripts/qa-docker-smoke.sh` (verifying non-root `UID 10001` `--read-only`, default stdio `CMD`, real `Dockerfile` `HEALTHCHECK` HTTP+stdio branches, and internal-network HTTPS connectivity to a mock RouterOS), unified pinned `sinfallas/base-node-ionic:26` digests (fixing `scripts/smoke-npmjs-install.sh` & `docs/LIVE_CHR_TESTING*.md`), wired `qa-ai-evals`, `qa-docker`, and `qa-sbom` into `make qa-all` & CI, added 3 parameterized `POST /mcp` `tools/call` probes to `zap.yaml`, tightened Slowloris (`test/dast-audit.mjs`) and Karate RBAC (`test/api_test.feature`) assertions, expanded Playwright E2E (+11 checks), BATS (`51/51` tests), expanded `chr-7.18.2-nominal.json`, and added `tests/integration/wave3RealWorldSuites.test.ts`, `tests/unit/annotationsMatrix.test.ts`, `tests/unit/wave3CoreMutationHardening.test.ts`, and `tests/unit/wave3ServicesCliMutationHardening.test.ts` (`60/60` files, `346/346` tests, `99.44%` stmts / `97.26%` branch / `99.81%` funcs across all `75/75` source files `>= 95%`), un-excluding `src/mcp/tools/annotations.ts` in `stryker.config.json` and raising probed core modules (`security.ts`, `httpAuth.ts`, `routing.ts`, `isp.ts`, `profile.ts`, `schemas.ts`, `commandCatalog.ts`) to `80.7%–83.3%` MSI.

### Documentation & Governance

- **Wave 4 Thin-Repo QA-11X v3.27 & 1:1 EN/ES Docs Parity (`REQ-314`):** Synced all 6 manifests to `3.0.0`, updated `.agents/.qa-11x-version` and `architecture/mcp-mikrotik-rest.calm.json` to `QA-11X v3.27`, expanded `docs/TOOLS_REFERENCE.es.md` to full 1:1 parity with EN, updated `SECURITY.{md,es.md}`, `TESTING.{md,es.md}`, `README.{md,es.md}`, `ROADMAP.{md,es.md}`, `docs/{SAFE_MODE_AND_SECURITY,LIVE_CHR_TESTING}.{md,es.md}`, `assets/SKILL.md` (`< 20 KiB`), ADRs `0002`/`0003`, `.env.example`, and EARS specs (`v201`, `v202`, `v300`), sanitized personal local paths in `docs/superpowers/specs/2026-12-08-mcp-mikrotik-rest-v140-design.md`, tightened `.local-lab` permissions (`0700`/`0600`), and refreshed `graphify-out/` and `reports/sbom.cdx.json`.

## [2.1.0] - 2026-12-23

### Added

- Added SSRF-guarded npm update check parity (`assertAllowedNpmRegistryUrl`, `64 KiB` byte cap, strict numeric SemVer comparison, validated redirects, redacted fail-soft errors, and structured `update_check` output) to `doctor` and `upgrade` (`src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/doctor.ts`, `src/cli/upgrade.ts`, `docs/specs/features/v202-ssrf-guarded-update-check.spec.md`, `tests/unit/updateCheck.test.ts`).

### Removed

- Removed `.github/workflows/publish.yml` so npmjs and Official MCP Registry releases remain strictly local in ephemeral non-root Docker (`make publish-mcp` / `scripts/publicar-mcp.sh`), keeping `.github/workflows/qa-11x-pr.yml` as CI-only verification with regression coverage in `tests/unit/p2RealWorldContracts.test.ts`.

### Fixed

- Pinned `playwright-core@1.65.2` and `@axe-core/playwright@4.14.1` in `devDependencies` (`pnpm-lock.yaml`) and aligned `Dockerfile.qa` (`qa-e2e`) to `mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3...` after `sinfallas/base-node-ionic:26` removed browserless `@axe-core/playwright`.
- Migrated `qa-pack` (`Makefile`, `package.json`, `scripts/certify-11x.sh`) from `npm pack` to `pnpm pack` and aligned `Dockerfile` and `scripts/certify-11x.sh` to the unified `sinfallas/base-node-ionic:26` digest.

## [2.0.1] - 2026-12-22

### Security

- **Ola 0 Hardening & Offline AI Evals (`SEG-01`, `SEG-15..18`, `ARQ-07`, `QA-02`, `QA-09`):**
  - Enforced exact `Host` header equality against `new URL(MCP_HTTP_PUBLIC_URL).hostname` in `src/server.ts`, JWT explicit `mcp_role`/`mikrotik_role` ↔ `mikrotik:*` scope cross-consistency in `src/security/rbac.ts`, and `SEC-17` BiDi/Tag/Variation-Selector/quote stripping in `src/mcp/prompts.ts`.
  - Eliminated DNS-rebinding TOCTOU in `src/security/ssrfGuard.ts` and `src/utils/otlpExporter.ts` using DNS-pinned `undici` `Agent` lookup hooks (`createPinnedLookup` / `createPinnedDnsAgent`).
  - Added blocking Mode 1 (`$0` offline) MCP Tool-Poisoning unit gate (`tests/security/ola0HardeningAndToolPoisoning.test.ts`), blocking Mode 2 (`$0` offline) Promptfoo suite (`ai-evals/promptfooconfig.yaml`), sanitized RouterOS v7.18.2 REST capture (`tests/fixtures/routeros-v7-captures/`), `.env*` mode `0600` check in `scripts/verificar-secretos.sh`, unified pinned `base-node-ionic:26` digest and `internal: true` BDD network in `docker-compose.qa.yml`/`Dockerfile.qa`, `outputSchemas.ts` in `stryker.config.json`, CALM v3.24 metadata, and EARS spec `docs/specs/features/v201-ola0-hardening-and-evals.spec.md`.

### Fixed

- Updated the pinned `sinfallas/base-bash-qa` manifest digest in `Dockerfile.qa` to `sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d` after the prior untagged digest was pruned on Docker Hub.

### Documentation

- Added explicit author and copyright attribution to `README.md` and `README.es.md`.

## [2.0.0] - 2026-12-11

> **Release note:** Major Zero-Trust security hardening, fail-closed HTTP/JWT/baseline/air-gap contracts, real-world QA pyramid remediation, and shared POSIX/Docker Enterprise certification closing all 42 consensus audit findings.

### BREAKING CHANGES

- **HTTP Reverse Proxy Trust Boundary (`MCP_HTTP_TRUST_PROXY=true`):** Now **requires** explicit `MCP_HTTP_TRUSTED_PROXY_CIDRS` at startup; `X-Forwarded-For` and `X-Forwarded-Proto` headers arriving from peers outside `MCP_HTTP_TRUSTED_PROXY_CIDRS` are ignored fail-closed.
- **HTTP Host Header / Non-Loopback Guard:** Binding to a non-loopback address (e.g., `0.0.0.0`) or enabling `MCP_HTTP_TRUST_PROXY=true` now **requires** `MCP_HTTP_PUBLIC_URL` or `MCP_HTTP_ALLOWED_HOSTS` to prevent DNS-rebinding and RFC 9728 Host Header Poisoning.
- **Strict Local JWT Claims (`MCP_HTTP_JWT_PUBKEY_PATH`):** Now **requires** both `MCP_HTTP_JWT_ISSUER` and `MCP_HTTP_JWT_AUDIENCE` at startup; rejects JWTs lacking explicit `mikrotik:*` scopes (removing the implicit `viewer` fallback); and resolves operator roles exclusively from namespaced claims (`mcp_role` or `mikrotik_role`, ignoring generic `role`).
- **Removed Phantom `MIKROTIK_ALLOW_WRITES`:** Removed `MIKROTIK_ALLOW_WRITES` from `server.json` (single-router mode uses `MIKROTIK_ENABLE_MUTATIONS`; per-router `allow_writes` applies exclusively to multi-router fleet inventories).
- **Fail-Closed `save_golden_snapshot` (`mikrotik_diff_config`):** Now rejects golden capture unless the target router has `allow_writes: true`, refuses partial snapshots containing `# unavailable` sections unless opt-in `allow_partial_snapshot: true` is passed, and refuses overwriting signed baselines with an existing `.sig` sidecar unless opt-in `force_overwrite_signed: true` is passed.
- **Strict Air-Gap Enforcement (`MIKROTIK_OFFLINE`):** `MIKROTIK_OFFLINE=true` (or `1`) now enforces an unconditional fail-closed cutoff across all outbound HTTPS clients (`NVD`, `manual.mikrotik.com`, `registry.npmjs.org`).
- **Fail-Closed CLI Compliance Exit (`export-compliance --fail-on-critical`):** Now exits with code `2` whenever any fleet router is `offline`, `error`, or returns `FAIL_CLOSED`.
- **Conditional-Write Tool Annotations:** `mikrotik_diff_config`, `mikrotik_export_compliance_sarif`, and `mikrotik_plan_poe_aware_upgrade` now declare `readOnlyHint: false` and `idempotentHint: false` (and `openWorldHint: true` on `mikrotik_plan_poe_aware_upgrade`) because they support opt-in local-write, flash-export, or network-update parameters.
- **Dead Internal Exports Removed:** Removed unused internal exports `validateBearerToken`, `getRequiredScopeForTool`, and `STATIC_ROUTEROS_SCHEMA_MENUS`.

#### Migration Guide (`1.4.0` -> `2.0.0`)

1. If running HTTP behind a reverse proxy (`MCP_HTTP_TRUST_PROXY=true`), set `MCP_HTTP_TRUSTED_PROXY_CIDRS="<proxy-ip>/32"` and either `MCP_HTTP_PUBLIC_URL="https://mcp.example.net"` or `MCP_HTTP_ALLOWED_HOSTS="mcp.example.net"`.
2. If binding HTTP on a non-loopback address (`MCP_HTTP_HOST=0.0.0.0`), configure `MCP_HTTP_PUBLIC_URL` or `MCP_HTTP_ALLOWED_HOSTS`.
3. If using `MCP_HTTP_JWT_PUBKEY_PATH`, set both `MCP_HTTP_JWT_ISSUER` and `MCP_HTTP_JWT_AUDIENCE`, emit explicit `mikrotik:*` scopes (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`), and emit operator roles under `mcp_role` or `mikrotik_role`.
4. Replace any `MIKROTIK_ALLOW_WRITES` single-router env var with `MIKROTIK_ENABLE_MUTATIONS=true` (and use per-router `allow_writes: true` in `routers.yaml` for fleets).
5. When rotating signed golden baselines via `mikrotik_diff_config(save_golden_snapshot=true)`, ensure the router has `allow_writes: true` and pass `force_overwrite_signed: true` (and re-sign `<baseline>.sig`).

### Security

- **Prototype Pollution & Output Validator Hardening (`src/mcp/resources.ts`, `src/mcp/outputValidator.ts`, `src/mcp/outputSchemas.ts`, `src/server.ts`):** Migrated dynamic handler/lookup maps to `Map` / `Object.create(null)` across resources, readonly guard, console schema dictionary, logs, and CLI flag tables; validated strict resource response shape + `redactSecrets()` before returning; closed `TYPE_CHECKERS` fail-closed and enforced `additionalProperties: false` across fixed-structure tool output schemas.
- **Secret Redaction & Log Oracle Closure (`src/security/redactor.ts`, `src/services/diagnostics/logs.ts`, `src/cli/argHelpers.ts`):** Normalized `camelCase` secret keys (`apiKey`, `privateKey`, `nvdApiKey`, `presharedKey`), masked `Buffer`/`Uint8Array`, PEM private keys, `Cookie`/`Set-Cookie`, and generic `<scheme>://` URL credentials; redacted log rows **before** applying `search_text` / `total_matched`; expanded `FORBIDDEN_SECRET_FLAGS` to all **13** CLI secret flags (adding `--passwd`, `--pwd`, `--bearer`, `--auth`).
- **Shared IP/CIDR Module, DNS SSRF & Anti-TOCTOU Hardening (`src/security/ipCidr.ts`, `src/security/ssrfGuard.ts`, `src/utils/otlpExporter.ts`, `src/mikrotik/readonlyGuard.ts`):** Extracted shared `src/security/ipCidr.ts` covering IPv4, IPv6, `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, RFC1918/CGNAT/ULA/link-local/loopback, and `*.localhost`; added DNS IP resolution checks in `ssrfGuard.ts` and `otlpExporter.ts`; expanded `DENYLISTED_READONLY_PATHS` to **35** paths (adding `user-manager`); hardened `O_NOFOLLOW` + `fstat` file reads, `mode & 0o022` checks on PEM/CA keys, atomic `0600` `.bak`/IDE writes, and restricted `output_file` to `.sarif`/`.json`.
- **Safe Mode Expansion & Supply-Chain Hardening (`src/mikrotik/safeMode.ts`, `.github/workflows/publish.yml`, `scripts/publicar-mcp.sh`, `scripts/verificar-secretos.sh`, `scripts/auditar-infra.sh`):** Expanded `DESTRUCTIVE_MUTATION_DENYLIST` to **24** menus (adding `container`, `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail`, `tool/sms`), blocked **14** explicit script-payload attributes plus `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/`, suppressed sensitive values in rollback scripts, removed verbose OIDC log dumps from `publish.yml`, hardened `publicar-mcp.sh` (reject symlinked `.env`, require `https://`, `--read-only` registry container), and scanned `.agents/scripts` + all tracked `.env*` files.

### Added

- **Unauthenticated Local `/healthz` Probe (`src/server.ts`, `Dockerfile`):** Exposed lightweight `GET /healthz` (`200 {"status":"ok"}`, `405 Allow: GET`, `403` outside local CIDRs, bypassing `HttpAuditLogger` and `preAuthRateLimiter`) wired into `Dockerfile` `HEALTHCHECK` (HTTP & stdio aware) and `docker-compose.qa.yml`.
- **OTLP Distributed Trace Propagation & Drop Telemetry (`src/utils/otlpExporter.ts`, `src/server.ts`):** Added `AsyncLocalStorage` `{ traceId, spanId }` propagation and inbound W3C `traceparent` support linking `mcp.http.request -> mcp.tools.call -> mikrotik.safe_mode.execute -> mikrotik.rest.request`, plus `droppedSpans` counters and rate-limited `stderr` alerts.
- **Shared POSIX/Docker Enterprise Orchestrator (`scripts/certify-11x.sh`, `Makefile`, `.agents/scripts/certify_task_completion.sh`):** Extracted `scripts/certify-11x.sh` (with `trap` cleanup and zero GNU `make` dependency) invoked by both `make certify` and `.agents/scripts/certify_task_completion.sh`, and added `make qa-graph`.
- **Blocking OWASP ZAP CI Gate & Real-World Integration Suites (`zap.yaml`, `.github/workflows/qa-11x-pr.yml`, `tests/integration/wave5RealWorldContracts.test.ts`, `tests/unit/outputValidator.test.ts`, `tests/unit/wave4Hardening.test.ts`, `tests/unit/docsParity.test.ts`):** Enabled blocking ZAP 2.15 `type: alert` / `onFail: error` + JSON `riskcode >= 2` gates in PR CI, real subprocess HTTP `SIGTERM` drain tests, real TCP disconnect `HALF_OPEN` circuit-breaker tests, real TLS SNI tests, real `readMikrotikResource` + XSS + sandboxed `iframe` Playwright E2E, and automated doc-to-code parity unit tests.

### Fixed

- **Safe Mode Concurrency, Abort-Shielded Cleanup & Circuit Breaker (`src/services/mutationPlanner.ts`, `src/mikrotik/client.ts`, `src/mikrotik/circuitBreaker.ts`, `src/services/configDiff.ts`):** Serialized mutations and PPPoE reconnects per `router_id` via async mutex, reserved `proposal_id` atomically before approval, shielded Safe Mode disarm/LIFO compensation and `export_file` cleanup via `runWithoutRequestAbortSignal`, made retry `sleepMs` abortable, prevented `CLIENT_DISCONNECTED` from calling `recordSuccess()` in `HALF_OPEN`, and bounded `ip/route` snapshot queries (`?static=true`).
- **CIS Fail-Closed Telemetry, PoE DAG, Schema Version Cache & Clean Shutdown (`src/services/cis/`, `src/services/topology.ts`, `src/mikrotik/consoleInspect.ts`, `src/cli.ts`, `src/server.ts`):** Emitted `FAIL_CLOSED` on `/certificate/print` and `/routing/bgp/template` errors and `FAIL` when TLS services reference missing certificates; fixed `isPureLeafProbe` using `depsByRouter` and `poe_dependent_refs`; cached RouterOS version per `router_id` (1 h TTL, never caching `'unknown'`); memoized `httpSrv.close()` with bounded drain + `closeAllConnections()` + audit/OTLP flush on `SIGINT`/`SIGTERM`; and closed `mcpSrv` on `stdin.once('end')`.
- **IDE Paths, Schema Parity, Strict Mock & npm 12 `bin` Normalization (`src/cli/installSkill.ts`, `src/cli/mcpConfig.ts`, `src/mcp/tools/diagnostics.ts`, `src/mcp/uiWidgets.ts`, `tests/mocks/mockRouterOsServer.ts`, `package.json`):** Normalized `package.json` `bin["mcp-mikrotik-rest"]` to `"dist/cli.js"`, resolved `.gemini/antigravity/skills` and `.hermes/config.yaml`, added `minItems: 1`/`maxItems: 16` to `mikrotik_get_router_logs` `topics`, fixed reactive pagination banner & `"Refresh"` label, hardened `MockRouterOsServer` to strict RouterOS v7 semantics, and removed all 8 Stryker anti-pattern `'Stryker was here!'` assertions.

## [1.4.0] - 2026-12-08

> **Release note:** Consolidates the internal `1.3.0` milestone and `1.4.0` hardening into the first public npmjs minor release after `1.2.0`.

### Added

- **9th Typed Blueprint (`remote_syslog_siem`), Expanded CIS Auto-Remediation & `mikrotik://mutation/blueprints` (`src/services/changeBlueprints.ts`, `src/services/cis/`, `src/mcp/resources.ts`):**
  - Added the 9th typed Safe Mode blueprint `remote_syslog_siem` (provisions `/system/logging/action` remote target + `/system/logging` rule with Safe Mode `name=` / `prefix~=` rollback anchors).
  - Expanded `mikrotik_plan_cis_remediation` auto-translators across `CIS-1.05`, `CIS-1.15`, `CIS-1.16`, `CIS-3.10` (`place-before`), dual-scope authorization (`mikrotik:audit` + `mikrotik:mutate`), and deduplicated `CIS-2.10`/`3.02`/`3.03` scoring in `profile="all"`.
  - Added 6th MCP resource `mikrotik://mutation/blueprints` (exposed only when mutations are enabled and authorized by RBAC; `5` read-only / `6` read-write resources, `9` read-only / `10` read-write SOP prompts).
- **Accessible Interactive MCP Widgets & Headless Chromium + `axe-core` E2E (`src/mcp/uiWidgets.ts`, `tests/e2e/uiWidgets.playwright.mjs`, `Dockerfile.qa`):**
  - Upgraded `mikrotik://ui/topology-l2` and `mikrotik://ui/cis-scorecard` with SHA-256 CSP (`script-src 'sha256-...'`, omitting `frame-ancestors`), WCAG 2.1 AA dark/light contrast, keyboard-focusable scrollable tables, SVG `<line>`/`<path>` graphs, live filters, 50-row finding pagination, and `Refresh` `postMessage` trigger; verified by 24 Playwright Chromium + `axe-core` assertions (`make qa-e2e`).
- **JSONC-Compatible CLI, Live `upgrade`, `doctor --strict`, `install-skill` Typo Guard & Offline CycloneDX 1.5 SBOM (`src/utils/jsonc.ts`, `src/cli/`, `scripts/generar-sbom-cyclonedx.sh`):**
  - Added `src/utils/jsonc.ts` supporting comments and trailing commas in `mcp-config --install` and `uninstall` across **21** supported IDE clients (backing up original files with comments to `.bak` and enforcing `0600`), plus `doctor --strict`, live npmjs `upgrade` execution, `install-skill` Levenshtein typo guard, and subcommand-scoped `bash`/`zsh`/`fish` completions.
  - Added deterministic offline CycloneDX `1.5` JSON SBOM generator (`scripts/generar-sbom-cyclonedx.sh` / `make qa-sbom`) and QA-11X Enterprise governance pillars (`.github/CODEOWNERS`, `.agents/scripts/certify_task_completion.sh`, `scripts/verify-governance.mjs`, Spec 19 bilingual parity).

### Changed

- **`npmjs`-Only Release Policy (`server.json`, `.github/workflows/publish.yml`, `Dockerfile`, `Makefile`):**
  - Removed the GHCR `oci` package entry and `publish-oci-ghcr` workflow job; `server.json` declares strictly 1 `npm` package (`stdio`), while `Dockerfile` remains available for local self-builds with live HTTP/stdio `HEALTHCHECK` (`UID 10001`).
- **Tool Classification & `unknown_poe_load_parents` (`src/mcp/tools/annotations.ts`, `src/services/topology.ts`):**
  - Reclassified `mikrotik_plan_poe_aware_upgrade` to read-only (`25` read-only + `4` opt-in mutation tools = `29` total) and promoted switches with unknown PoE loads (`unknown_poe_load_parents`) to the final upgrade wave with explicit warnings.
- **Full-Repo Quality Bar (`vitest.config.ts`, `stryker.config.json`, `docker-compose.qa.yml`, `scripts/live-chr-suite.mjs`):**
  - Enforced strict `perFile: true` coverage thresholds (`>= 95%` statements, branches, functions, and lines across all **74** measured `src/` files; `100%` functions, zero uncovered functions) and expanded Stryker mutation testing to all **71** `src/**/*.ts` files (`MSI >= 80%`, zero mutators excluded).
  - Removed `pumba` / `/var/run/docker.sock` from `docker-compose.qa.yml`; pinned `Dockerfile.qa` (`qa-bash` with `bash`/`zsh`/`fish`/`node` and `qa-e2e` Playwright + `axe-core`) and expanded `scripts/live-chr-suite.mjs` to **38/38** automated scenarios (removing hardcoded lab IPs, aligning mock `/rest/console/inspect` fixtures to real RouterOS `7.21.5`/`7.25.2` payloads, and adding Scenarios 36–38 for idempotent `place-before` firewall `DELETE` rollback, 3-op LIFO `:do {} on-error={}` + reachable/unreachable `verify_ping_target`, HTTP RBAC scoped tokens, compact query, and Ed25519 signed baseline tamper guard).

### Fixed

- **P0 Security, HTTP Slowloris & Client-Disconnect Abort, Safe Mode Multi-DELETE & Runtime Diagnostics (`src/security/`, `src/mikrotik/safeMode.ts`, `src/server.ts`, `src/services/`):**
  - Enforced Zero-Trust disk write path guards (`output_file`, `save_golden_snapshot`), IPv6 `%zone` CIDR normalization, 9 forbidden CLI secret flags, pre/post-auth composite rate limiting, chunked `413`, `504` request timeout (`MCP_HTTP_REQUEST_TIMEOUT_MS`), RFC 9728 absolute URLs with bracketed IPv6 (`MCP_HTTP_PUBLIC_URL`), Slowloris `connectionsCheckingInterval` in `http.createServer()`, and HTTP disconnect abort propagation via `ctx.res.once('close', onResClose)` instead of `ctx.req.once('close')`.
  - Hardened Safe Mode multi-DELETE restoration (ascending position order + idempotent nested `:if` + candidate anchors + `SAFE_MODE_ALREADY_REVERTED` + `AbortSignal`), wired `outputValidator.ts` into `dispatchToolCall`, enforced 11 high-cardinality anti-OOM tables, and preserved 54 global + 2 route-scoped runtime attributes in `configDiff.ts`.
- **Live RouterOS `v7.21.5` / `v7.25.2` Wire Fidelity & GNU Make / POSIX `dash` CI Safety (`src/mikrotik/consoleInspect.ts`, `src/services/changeBlueprints.ts`, `src/services/mutationPlanner.ts`, `src/services/cis/remediation.ts`, `Makefile`, `scripts/verify-governance.mjs`):**
  - Fixed `/rest/console/inspect` parsing to skip `type: "self"` rows and resolve `set`/`add` subcommand `child` argument metadata (`node-type: "arg"`) with `syntax` fallback, plus added `system/logging/action` (`bsd-syslog` -> `remote-log-format` rename at `>= 7.18`) to `STATIC_SCHEMA_DICTIONARY`.
  - Fixed `remote_syslog_siem` blueprint compilation on RouterOS `>= 7.18` to emit `remote-log-format=syslog` + `syslog-time-format=bsd-syslog` (preserving legacy `bsd-syslog` on `7.13–7.17`) and enforced alphanumeric `/^[A-Za-z0-9]{1,64}$/` validation on `action_name` to match RouterOS `/system/logging/action` constraints.
  - Eliminated GNU Make backslash-newline escapes inside single-quoted `node -e` recipes (`sync-governance` extracted to `scripts/verify-governance.mjs`; `qa-docker` converted to POSIX `set -eu` + single-line `node -e`).

## [1.3.0] - 2026-12-07

> **Note:** Internal milestone consolidated into the public `1.4.0` release on npmjs.

### Added

- **Multi-Step Safe Mode 60s (`1..10` Ops), `place-before` & `verify_ping_target` (`src/mikrotik/safeMode.ts`, `src/services/mutationPlanner.ts`):**
  - Added multi-step atomic planning (`steps: 1..10`) with every inverse CLI rollback command wrapped in `:do { <undo_cmd> } on-error={}` in strict **LIFO** order (`step N .. step 1`) followed unconditionally by `/system/scheduler remove [find name="..."]`.
  - Added ordered-table position preservation (`ip/firewall/{filter,nat,mangle,raw}`, `ipv6/firewall/*`, `routing/filter/rule`, `queue/simple`): `DELETE` rollbacks capture the next sibling `.id` and emit `place-before=*NEXT_ID` (omitted cleanly when removing the tail rule).
  - Added active **LIFO REST compensation** when step `K` fails with a definitive HTTP `4xx` error while the router remains reachable, disarming the scheduler only when all compensating rollbacks succeed.
  - Added optional `verify_ping_target` (validated literal IPv4/IPv6) executing a bounded `/rest/ping` reachability assertion alongside `GET /rest/system/identity` before disarming the rollback scheduler.
- **8 Typed Change Blueprints & CIS Auto-Remediation Planner (`src/services/changeBlueprints.ts`, `src/services/cis/remediation.ts`):**
  - Added 8 strictly validated, injection-safe blueprints inside `mikrotik_plan_network_change(blueprint=...)`: `firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record`, and `ntp_client_hardening`.
  - Added opt-in tool **`mikrotik_plan_cis_remediation`** (29th tool; 5th mutation/planning tool) translating failed 36-directive CIS findings into RouterOS version-aware (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`) multi-step Safe Mode proposals while separating protected/high-risk controls (`user`, `certificate`, `routerboard`, `ip/ssh`) into `manual_only_directives`.
- **Dual `/rest/console/inspect` Schema Validation (`src/mikrotik/consoleInspect.ts`):**
  - Added automatic pre-flight mutation payload attribute validation inside `mikrotik_plan_network_change` plus read-only tool **`mikrotik_inspect_menu_schema`** backed by an in-memory LRU cache keyed by `(routeros_version, menu_path)` and an offline RouterOS `7.13..7.25+` compatibility dictionary fallback when `/rest/console/inspect` returns HTTP `403` (keeping `/console` blocked in `mikrotik_query_readonly`).
- **MCP `2026` Protocol Upgrades (`src/mcp/outputSchemas.ts`, `src/mcp/uiWidgets.ts`, `src/mcp/resources.ts`, `src/server.ts`):**
  - Added strict JSON Schema **`outputSchema`** alongside `annotations` and `structuredContent` across all **29 MCP tools** (24 read-only + 5 opt-in mutation/planning).
  - Added adaptive human-in-the-loop **`MIKROTIK_APPROVAL_MODE`** (`auto` | `elicitation-required` | `code-only`, default `auto`): enforces interactive MCP `elicitation/create` (`form` mode displaying diff and `rollbackScript`) whenever `capabilities.elicitation` is negotiated on bidirectional `stdio`, falling back cleanly to `confirmation_code` on stateless HTTP (`POST /mcp`) without hanging (while `elicitation-required` rejects immediately with `ELICITATION_UNAVAILABLE_ON_TRANSPORT`).
  - Added 2 interactive HTML/SVG UI widget resources — **`mikrotik://ui/topology-l2`** and **`mikrotik://ui/cis-scorecard`** (expanding surface to **5 `mikrotik://` resources**) with strict HTML entity escaping (`& < > " '`) against XSS from untrusted router strings.
- **Scoped Toolset Profiles, Multi-Operator HTTP RBAC, Local ES256/RS256 JWT & RFC 9728 (`src/security/rbac.ts`, `src/mcp/toolProfiles.ts`, `src/security/httpAuth.ts`, `src/config/env.ts`, `src/config/inventory.ts`):**
  - Added **`MIKROTIK_TOOLSET_PROFILE`** (`full`, `noc-l1`, `isp-bras`, `core-routing`, `secops-audit`, default `full`) filtering `tools/list` and enforcing authorization in `tools/call`.
  - Added zero-dependency multi-operator HTTP RBAC via `0600` YAML/JSON **`MCP_HTTP_SCOPED_TOKENS_FILE`** (`token_env` references only — hard-rejecting plaintext `token` fields with exit code `2`), mapping `principal_id`, `role` (`viewer` | `operator` | `secops` | `admin`), `scopes` (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`), `toolset_profile`, `allowed_roles`, and `allowed_tags` (enforced across fleet visibility and recorded as `principal_id` in NDJSON audit logs).
  - Added local asymmetric **`ES256` / `RS256` JWT** verification (`MCP_HTTP_JWT_PUBKEY_PATH`, `MCP_HTTP_JWT_ISSUER`, `MCP_HTTP_JWT_AUDIENCE`) using native `node:crypto` with strict key-type algorithm pinning (rejecting `alg: "none"` and `HS*` algorithm confusion, validating `exp`/`nbf`/`iss`/`aud` with 30s clock skew) + `GET /.well-known/oauth-protected-resource` (**RFC 9728**) while maintaining 100% backward compatibility with `MCP_HTTP_BEARER_TOKEN`.
- **Per-Router Circuit Breakers & Compact Query Pagination (`src/mikrotik/circuitBreaker.ts`, `src/mikrotik/client.ts`, `src/mikrotik/readonlyGuard.ts`, `src/services/diagnostics/logs.ts`, `src/services/diagnostics/inventory.ts`):**
  - Added `RouterCircuitBreaker` (`CLOSED -> OPEN (30s) -> HALF_OPEN`, tripping after 3 consecutive transport/5xx errors without tripping on client 4xx/guard errors) exposed per router in `mikrotik_list_routers`.
  - Added `offset`, `total_available`, `has_more`, `compact: true` (stripping volatile live counters), and `proplist_hint` to `mikrotik_query_readonly`.
- **TLS `/certificate` Lifecycle Audit & Modern RouterOS `v7.13–v7.25+` Inspector (`src/services/certLifecycle.ts`, `src/services/modernV7.ts`, `src/services/diagnostics/health.ts`, `src/cli/doctor.ts`):**
  - Added zero-private-key `.proplist` TLS certificate lifecycle auditing (`WARN < 30d`, `CRITICAL < 7d`/expired across `www-ssl`, `api-ssl`, `ipsec`, `acme`), surfaced inside `mikrotik_get_router_health` and `mcp-mikrotik-rest doctor`.
  - Added read-only tool **`mikrotik_inspect_modern_v7`** covering 6 domains (`certificates`, `wireguard_vpn` stale handshakes & overlapping `allowed-address`, `ipsec_ikev2` weak cipher audit, `containers` without ever reading `/container/envs`, `netwatch_v7`, and `bgp_evpn_rpki`) with clean `UNSUPPORTED_ON_HARDWARE` degradation.
- **Cryptographically Signed Baselines (`SHA-256` + `Ed25519`) (`src/services/configDiff.ts`):**
  - Added `.sha256` / `expected_baseline_sha256` digest verification (`BASELINE_DIGEST_MISMATCH`), optional detached **Ed25519** `<baseline>.sig` verification via `MIKROTIK_BASELINE_PUBKEY_PATH` (`node:crypto`, failing closed with `BASELINE_SIGNATURE_INVALID`), and local `0600` golden capture (`save_golden_snapshot`).
- **Local-Only SARIF 2.1.0 / RoSGrid Export & Zero-Secret OTLP Telemetry (`src/services/complianceExport.ts`, `src/cli/exportCompliance.ts`, `src/utils/otlpExporter.ts`):**
  - Added read-only tool **`mikrotik_export_compliance_sarif`** and 9th CLI subcommand **`export-compliance`** (`--format sarif|rosgrid-bundle --output <file>`) generating **SARIF 2.1.0** or **RoSGrid Federation Bundle v1** consolidating CIS + NVD CVE + TLS `/certificate` findings locally with `0600` permissions, SHA-256 digest, and zero outbound push.
  - Added strictly opt-in OpenTelemetry OTLP/HTTP JSON span recorder (**`MCP_OTLP_ENDPOINT`**, HTTPS or loopback only) with a 20-key allowlist, bounded 256-span queue, and `redactSecrets()` scrubbing.
- **Multi-Transport OCI Distribution, SHA-40 CI, Expanded Stryker & 7-Control CALM (`server.json`, `Makefile`, `stryker.config.json`, `architecture/mcp-mikrotik-rest.calm.json`, `.github/workflows/*.yml`, `docs/`):**
  - Added GHCR `oci` package entry (`ghcr.io/tecno-consultores/mcp-mikrotik-rest`, `streamable-http`) alongside `npm` (`stdio`) in `server.json`, and updated `Makefile` `sync-governance` to validate all 6 manifests and every `srv.packages[]` entry.
  - Added 6 new critical Wave 1/2 modules to `stryker.config.json` (`circuitBreaker.ts`, `consoleInspect.ts`, `changeBlueprints.ts`, `cis/remediation.ts`, `complianceExport.ts`, `certLifecycle.ts` — 22 core modules at `MSI >= 80%`).
  - Added SHA-40 commit-pinned GitHub Actions workflows (`.github/workflows/qa-11x-pr.yml` for Rule Zero Docker PR gating and `.github/workflows/publish.yml` for npmjs OIDC + GHCR OCI container publishing).
  - Updated FINOS CALM architecture to `1.3.0` with 7 security/governance controls, updated `assets/SKILL.md` (`< 20 KB`), and documented live-CHR manual **Scenarios 31–35** across bilingual EN/ES guides.

## [1.2.0] - 2026-12-07

### Added

- **13-Layer QA-11X Enterprise Test Pyramid & Real-World Contracts (`test/`, `tests/unit/p0HardeningRealWorld.test.ts`, `tests/unit/p1RouterOsSemanticsRealWorld.test.ts`, `tests/unit/p2RealWorldContracts.test.ts`, `docker-compose.qa.yml`, `Makefile`, `zap.yaml`):**
  - Expanded `Vitest` suite to **101 tests** (`>= 95%` coverage across all 4 metrics; `98.66%` lines) adding real hung-TCP TLS handshake abort tests, real OS symlink CLI subprocess + `SIGTERM` + `bash -n` completion tests, real JSON/YAML/TOML config parsing across all 22 IDE clients, multi-cycle `0600` NDJSON audit rotation, sliding-window rate-limit expiry, strict RouterOS v7 mock contract parity, cross-manifest & CALM parity checks, and trimodal fleet states (Virgin / Nominal / Degraded).
  - Expanded **Stryker** mutation testing from 9 to **14 core modules** (`client.ts`, `inventory.ts`, `configDiff.ts`, `mutationPlanner.ts`, `pathGuard.ts` added; `4,478` mutants, `80.11%` MSI >= `80%`).
  - Added **ShellCheck + BATS** suite (`test/test_publicar-mcp.bats`, `test/test_smoke-npmjs-install.bats`, `10/10` tests, `0` ShellCheck warnings), **Karate 2.1.4 BDD** black-box HTTP contract suite (`test/api_test.feature`, `6/6` scenarios), **Load/Stress** benchmark (`test/load-test.mjs`: `100/100` OK, `p95 = 125ms`, `429 Retry-After`), **Active DAST** OWASP HTTP audit (`test/dast-audit.mjs` + `zap.yaml`, `6/6` probes), **Chaos** fault-injection suite (`test/chaos-test.mjs` + `pumba` profile), production **Dockerfile UID 10001 `--read-only` smoke test** (`make qa-docker`), and hydrated QA-11X offline scripts (`scripts/verificar-secretos.sh`, `scripts/auditar-infra.sh`, `scripts/limpieza.sh`, `scripts/actualizar-grafos-graphify.sh`).
  - Added **Scenario 30** to `scripts/live-chr-suite.mjs`: real live 30-second Safe Mode natural auto-rollback & scheduler self-clean verification on CHR `r5` (`30/30` live scenarios PASS, `0` secret leaks).
- **Backward-Compatible Tool & HTTP Enhancements:**
  - Added `MCP_HTTP_TRUSTED_PROXY_HOPS` (`1..10`, default `1`) for rightmost trusted `X-Forwarded-For` IP resolution.
  - Added `threshold_packets` alias alongside `threshold_pps` on `mikrotik_detect_traffic_anomalies` (clarifying RouterOS cumulative connection packet counters).

### Fixed

- **P0 Security, TLS Timeout, HTTP Hardening, CLI Symlinks & Verified CVE Catalog:**
  - Added explicit TLS handshake timeout & socket teardown (`socket.once('timeout')` + `ETIMEDOUT`) in `createPinnedTlsConnector()`, unified TLS precedence (`tofu_pin > ca_bundle > insecure_lab > system_ca`), fixed double-slash `client.print('menu/')`, hardened `buildRestPath` against `?`/`#`/`%2e%2e`, and moved `handleResponse` inside `mapTransportError`.
  - Hardened Stateless Streamable HTTP (`/mcp`): rightmost trusted `X-Forwarded-For` hop, IPv6 embedded-IPv4 CIDR normalization (`64:ff9b::192.0.2.1`, `::ffff:7f00:1`, `/104`), CIDR check before route/method disclosure, pre-parse `Content-Type: application/json` enforcement (`415 Unsupported Media Type`), RFC headers (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate: Bearer`, `Retry-After`), case-insensitive `Bearer`, atomic batch rate-limiting, `413` `Connection: close` + `req.destroy()`, `headersTimeout`/`requestTimeout`, clean `SIGINT`/`SIGTERM`/`stdin` EOF shutdown, and symlink-safe `HttpAuditLogger` (via pure leaf module `src/security/symlinkGuard.ts` keeping Graphify AST DAG 100% boundary-clean).
  - Hardened `readonlyGuard.ts` (**34 denylisted paths**, adding `ip/ipsec/installed-sa` & `system/console`, plus `NaN` limit guard), `redactor.ts` (**28 secret substrings**, adding `enc_key`, `static_key`, `cak`, preserving DAGs/`Date`/`RegExp`/`Map`/`Set`/`Buffer` and passwords containing `@` in URLs), `ssrfGuard.ts` (pre-URL traversal check, stream cancel/abort on `ResponseTooLargeError`, query/fragment rejection on `llms.txt`), and `pathGuard.ts`.
  - Fixed CLI edge bugs across `upgrade.ts` (npm/npx `.bin` symlinks + `npm_config_cache`), `uninstall.ts` (`--client` skill filtering, `.jsonc`, `.hermes/config.yaml`, `0600` `.bak` symlink checks), `doctor.ts` (exact `@version` boundary regex, `realpathSync`, bounded concurrency `5`, `--json` always on `stdout`), `mcpConfig.ts` (quoted/commented TOML tables, Goose `MIKROTIK_ENABLE_MUTATIONS`), `completion.ts` (Fish `\'` escaping), and `installSkill.ts` (`~/` expansion + `claude-code` alias).
  - Replaced offline CVE seed in `cveMatcher.ts` with **5 NVD-verified RouterOS v7 CVEs** (removing non-MikroTik WordPress `CVE-2025-24810` and correcting affected ranges), fixed paginated NVD v2.0 queries (`cpeName` + `startIndex` + `Primary` CVSS + `Rejected`/`negate`/prerelease handling), and added 5-minute negative caching.
- **P1 Real RouterOS v7 Semantics Across All Domain Services (100% v1.x Compatible):**
  - Switched PoE telemetry in `topology.ts` to `POST /rest/interface/ethernet/poe/monitor` (`once: ""`), resolved bridge member ports (`bridge,ether2`), deduplicated `router_ids`, detected cycles explicitly, and isolated offline routers without aborting fleet topology.
  - Aligned `l1.ts` (`stats: ""`, `ethernet/monitor` negotiated rate, `rx-error`/`tx-error`, `only_anomalies` pre-truncation), `sfp.ts` (`default-name`/`combo*`, QSFP comma-separated multilane parsing, copper/DAC vs `NO_SIGNAL`, no masking HTTP 403/timeout as unsupported), `normalizers.ts` (`500ms` uptime & `7.18-rc1` semver), `profile.ts` (`l3-hw-offloading` from switch/port), `conntrack.ts` (`byDst` `orig-packets`, minimal `.proplist`, IPv6 `total-ip6-entries`), `probes.ts` (true 1500B MTU DF probe, egress resolution including PPPoE/WireGuard/IPv6, Torch `dst-address6` & graceful `sniff`-permission degradation, unique hop count, ICMP error-status rejection), `triage.ts`/`isp.ts`/`logs.ts` (`bgp/connection` vs `bgp/session` outage detection, `qos_drops_count`, `degraded_probes[]`, `/ip/pool/used`, singleton menus in `mikrotik_query_readonly`).
  - Aligned `routing.ts` (`/routing/route` Looking Glass IPv4+IPv6, server-side `.query` `dst`, parallel BGP+OSPF), **36 CIS directives** (`CIS-2.06` `output.filter-chain` + `/routing/bgp/template` + `"0"` limit rejection, comma-separated CIDR splitting, `CIS-1.05` `tls-version`, `"auto"` handling, `CIS-1.15` `/system/logging`, `CIS-1.16`/`3.10` rule ordering + `!invalid`, `CIS-2.07` rejecting `auth="simple"`, `CIS-2.08` `write-access`/traps, `CIS-3.04`/`3.05` WiFi profiles + `wps` + `wpa2-eap` + `wireless` package), `configDiff.ts` (preserving firewall rule order, detecting `> 4095B` truncation via `entry.size`, stripping `# serial number =`, redacting `/snmp community name=`, surfacing total failures), `docsGrounding.ts` (Confluence HTML stripping, controlled 1-hop same-origin redirect, `)` URLs in `llms.txt`), and `safeMode.ts` (RouterOS v7 dotted keys like `output.filter-chain`/`security.wps`, `created.ret ?? created['.id']`, `unset` rollback for previously undefined attrs, `blackhole` on UPDATE, bounded verification timeout, no disarm on HTTP 408/429).
- **Infrastructure, Scripts & Bilingual Documentation:**
  - Hardened `Dockerfile`, `docker-compose.qa.yml` (offline `pnpm` env vars + full QA-11X pyramid services), `Makefile` (real Trivy + full 6-manifest/CALM `sync-governance`), `lefthook.yml` (Docker-native, no host GNU `make` dependency), `scripts/publicar-mcp.sh` (unquoted `#` tokens, `MCP_REGISTRY_URL`, top-level JSON reader), and `scripts/smoke-npmjs-install.sh` (Node 26 pinned, MCP `2025-03-26`, real `tools/call`).
  - Converted relative documentation links in `README.md` / `README.es.md` to absolute GitHub/website URLs (zero broken links on `npmjs.org`) and achieved 100% EN↔ES documentation and manifest parity for `v1.2.0`.

## [1.1.1] - 2026-12-07

### Fixed

- **Clean-Install Path Expansion & Doctor Diagnostics (`src/config/env.ts`, `src/config/inventory.ts`, `src/cli/doctor.ts`):**
  - Expanded leading `~/` paths cleanly via `expandLeadingTilde()` for `MIKROTIK_INVENTORY_FILE`, `MIKROTIK_BASELINES_DIR`, `MCP_HTTP_AUDIT_LOG_PATH`, `MIKROTIK_CA_CERT_PATH`, `ca_cert_path`, and `golden_rsc_path` so JSON IDE configs using `"~/.config/mcp-mikrotik-rest/routers.yaml"` never fail with `ENOENT`.
  - Displayed inline redacted `error="..."` details on unreachable routers in `doctor` text output (previously only visible in `--json`).
- **Live-Verified Clean-Install Quickstart (`README.md`, `README.es.md`, `docs/ROUTEROS_SETUP.md`, `docs/ROUTEROS_SETUP.es.md`, `assets/SKILL.md`):**
  - Added missing clean-install steps uncovered on live RouterOS `7.21.5` & `7.25.2` CHRs: workstation prerequisites & router clock/NTP verification, TLS CA + HTTPS certificate generation & signing (`mcp-ca` + `mcp-https`), mutually exclusive `7.13–7.23` (`address=`) vs `>= 7.24` (`available-from=`) `www-ssl` blocks, TCP `443` `chain=input` firewall rule, mandatory `policy=rest-api,api,...` (preventing `HTTP 500 std failure: not allowed (9)` while keeping `/ip/service/disable api`), `curl` REST pre-flight check, running `doctor` before IDE setup, replacing `mcp-config --install` placeholders in Fleet mode, and a troubleshooting quick-reference table.

## [1.1.0] - 2026-12-06

### Added

- **Corporate Network Diagnostic Workflow & Error-Detection Suite (`tests/integration/corporateDiagnosticWorkflow.test.ts`, Scenario 29 in `scripts/live-chr-suite.mjs`):** End-to-end 7-stage corporate troubleshooting simulation (L1/L2 triage, WireGuard site-to-site VPN, CAPsMAN WiFi controller, conntrack anomalies, corporate CIS profile, offline CVEs, and zero-leak check) plus fault-injection tests for mistyped `-32602` schemas, HTTP `403` fail-closed CIS, high-CPU saturation guard, partial fleet outage isolation, read-only guardrails, and Double-Lock `dry_run` remediation.
- **Copy-Paste 6-Router Fleet & Privileged (`mcp-rw`) Guided Onboarding (`README.md`, `README.es.md`, `docs/ROUTEROS_SETUP.md`, `docs/ROUTEROS_SETUP.es.md`):** Complete EN/ES step-by-step guides with batch `openssl` SHA-256 fingerprint extraction, 6-router mixed-role / mixed-write `routers.yaml`, exact Read-Only vs. Privileged (`MIKROTIK_ENABLE_MUTATIONS=true`) `mcp_config.json` snippets, per-IDE config path table, `rest-api` / `api` RouterOS policy note, and ready-to-paste first verification prompt.
- **Clean-Room Published `npmjs.org` Smoke Test (`scripts/smoke-npmjs-install.sh`, `Makefile` `smoke-npm`):** Runs inside non-root Docker with zero local files or `node_modules` mounted to verify real `npx --yes @sinfallas/mcp-mikrotik-rest@latest` installation, CLI subcommands, and read-only (`21` tools) + mutations-enabled (`25` tools) stdio handshakes directly from `registry.npmjs.org`.
- **Corporate Network Diagnostic Workflow Hardening & Regression Suite (`triage.ts`, `l1.ts`, `topology.ts`, `conntrack.ts`, `isp.ts`, `probes.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`):**
  - Added synthesized actionable `alerts[]` (`HIGH_CPU_LOAD`, `HIGH_MEMORY_USAGE`, `CONNTRACK_SATURATION`, `BGP_PEERS_DOWN`, `OSPF_NEIGHBORS_NOT_FULL`, `BFD_SESSIONS_DOWN`, `L1_ANOMALIES`, `QOS_DROPS`, `UNCLEAN_REBOOT_DETECTED`, `CRITICAL_LOGS`) to `mikrotik_router_triage_snapshot` and `total_inspected` to `inspectInterfacesAndL1` so zero-anomaly triage snapshots never look like zero interfaces.
  - Filtered MNDP self-loop neighbor edges (`neighbor_identity === selfIdentity && neighbor_address === selfHost`) from `mikrotik_get_l2_topology`.
  - Filtered non-unicast broadcast/unspecified conntrack entries (`0.0.0.0`, `255.255.255.255`, `::`) in `mikrotik_detect_traffic_anomalies` (exposing `ignored_broadcast_entries`), eliminating false-positive `0.0.0.0` source spikes.
  - Enriched `mikrotik_inspect_isp_services` with `dhcp_servers` + `dhcp_networks` (`ipam_pools`), `bridge_vlans` (`switching_rogue_dhcp`), `wireguard_peers` (`sdwan_tunnels`), and full CAPsMAN controller telemetry (`capsman`, `remote_caps`, `registration_table`) on `wifi_rf`.
  - Added deterministic `mtu_blackhole_detected` detection (`64B OK` + `1472B DF 100% loss`) to `mikrotik_run_360_diagnostics`.
  - Made `mikrotik_check_fleet_cves` resilient to partial branch outages: unreachable routers now return `status: "offline"` with a redacted error instead of aborting the entire fleet CVE audit.
  - Added 6 hermetic corporate workflow integration tests (`tests/integration/corporateDiagnosticWorkflow.test.ts`) and expanded `scripts/live-chr-suite.mjs` to **29 live scenarios** (`Corporate Workflow Live`).
- **Expanded 28-Scenario Live CHR Suite (`scripts/live-chr-suite.mjs`, `docs/LIVE_CHR_TESTING.{md,es.md}`):** Added 5 live hardware/registry scenarios derived from official MikroTik RouterOS v7 docs — full **WireGuard** interface + peer CRUD with `[REDACTED]` `private-key` and live keypair-preserving rollback, RFC 5737 blackhole **`/ip/route`** CRUD + live rollback, **Firewall address-list + passthrough filter rule** positive/zero drift cycle, **Static DNS (`ip/dns/static`) + `interface/list`** live rollback, and live **`npx @sinfallas/mcp-mikrotik-rest@latest`** stdio against `caps1` (28/28 PASS, 0 leaks).

### Fixed

- **Corporate Diagnostic Telemetry & Signal-Quality Fixes (`conntrack.ts`, `isp.ts`, `l1.ts`, `probes.ts`, `topology.ts`, `triage.ts`):**
  - Filtered non-unicast broadcast/unspecified endpoints (`0.0.0.0`, `255.255.255.255`, `::`, `unknown`) from `mikrotik_detect_traffic_anomalies` spike detection (tracking count in `ignored_broadcast_entries`), preventing DHCP discovery floods from generating false-positive DDoS alerts.
  - Added `wireguard_peers` (with `preshared-key`/`private-key` redacted) to `mikrotik_inspect_isp_services(scope="sdwan_tunnels")`, `dhcp_servers` + `dhcp_networks` to `scope="ipam_pools"`, `bridge_vlans` to `scope="switching_rogue_dhcp"`, and CAPsMAN controller telemetry (`capsman`, `remote_caps`, `registration_table`) to `scope="wifi_rf"` for RouterOS `7.25.2` CAPsMAN controllers with zero local radios.
  - Added `total_inspected` to `mikrotik_inspect_interfaces_and_l1`, synthesized actionable `alerts[]` (`HIGH_CPU_LOAD`, `HIGH_MEMORY_USAGE`, `CONNTRACK_SATURATION`, `BGP_PEERS_DOWN`, `OSPF_NEIGHBORS_NOT_FULL`, `BFD_SESSIONS_DOWN`, `L1_ANOMALIES`, `QOS_DROPS`, `UNCLEAN_REBOOT_DETECTED`, `CRITICAL_LOGS`) to `mikrotik_router_triage_snapshot`, and added `mtu_blackhole_detected` to `mikrotik_run_360_diagnostics`.
  - Filtered MNDP self-loop neighbor reflections (`neighbor_identity === selfIdentity && neighbor_address === selfHost`) in `mikrotik_get_l2_topology`.
- **WireGuard Read-Only Hardening & Real RouterOS v7.21.5 Rollback Fixes (`readonlyGuard.ts`, `safeMode.ts`):**
  - Blocked WireGuard mutating/secret-leaking commands `wg-import` and `show-client-config` in `MUTATING_EXACT_VERBS` (now 35 exact verbs).
  - Fixed RouterOS CLI double-quoted string escaping in `escapeRouterOsCliValue()`: removed invalid `\[` / `\]` escapes inside quotes (which caused `expected comment value` errors on `[mcp-sm:...]` comments during live `/system/scheduler` rollbacks) while preserving `\`, `"`, `$`, `?` escaping so `$[...]` command substitution remains neutralized.
  - Added per-menu read-only attribute stripping (`public-key` stripped on `interface/wireguard` while preserved on `interface/wireguard/peers`), 19 additional RouterOS v7 route & WireGuard peer runtime attributes (`immediate-gw`, `local-address`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.), and bare-flag rendering for valueless route flags (`"blackhole": ""` -> bare `blackhole`).
- **Live RouterOS v7.21.5 / 7.25.2 CHR Hardware Fixes (`probes.ts`, `cis/rulesBase.ts`, `cis/helpers.ts`, `safeMode.ts`):**
  - Parsed real RouterOS v7 compound/sub-millisecond ping RTT strings (`"1ms316us"`, `"512us"`, `"1s250ms"`, `"500ns"`) in `probes.ts`, fixing false `100%` packet loss summaries on sub-millisecond/microsecond LAN pings.
  - Fixed `CIS-1.10` to query the actual RouterOS v7 singleton `/rest/tool/bandwidth-server` instead of `/rest/tool/bandwidth-test` (`no such command`).
  - Excluded dynamic `/rest/ip/service` rows (`dynamic="true"`, such as active HTTPS connections, `ntp`, `discover`, `btest`) in `CIS-1.04`, `CIS-1.05`, and `CIS-1.06`, preventing false `CIS-1.05` TLS failures on valid static `www-ssl` configs.
  - Preserved non-secret RouterOS policy metadata (`minimum-password-length`, `password-authentication`, `allow-empty-password`) through both `cis/helpers.ts` and the MCP `toDualToolResult` redaction boundary (`src/mcp/tools/security.ts`) while keeping global secret redaction strict.
  - Stripped volatile live counters (`rx-byte`, `tx-byte`, `cache-used`, `freq-drift`, `bytes`, `packets`, etc.) and `dynamic="true"` rows from `mikrotik_diff_config(source="rest_snapshot")` (`src/services/configDiff.ts`) so consecutive snapshots on active routers never produce false configuration drift.
  - Hardened Safe Mode 60s rollback scripts against real RouterOS v7 CLI semantics: stripped read-only `creation-time` and runtime attributes on `DELETE` rollbacks, and formatted non-text boolean values as RouterOS CLI `yes`/`no` instead of `"true"`/`"false"`.
- **Documentation Parity (`README.md`, `SECURITY.md`):** Aligned documented environment variables (`MIKROTIK_USERNAME`, `MIKROTIK_TLS_FINGERPRINT_SHA256`, `MCP_HTTP_ALLOWED_CIDRS`, `MCP_HTTP_HOST`, `MCP_HTTP_AUDIT_LOG_PATH`), Quick Start `routers.yaml` schema (`router_id`, `name`, `username`, `role: CORE`), all 25 tool descriptions (`mikrotik_inspect_interfaces_and_l1`, `mikrotik_inspect_routing_bgp_ospf`, `mikrotik_inspect_routing_deep`, `mikrotik_run_live_diagnostic`, `mikrotik_run_360_diagnostics`, `mikrotik_profile_router_performance` CPU `>= 95%`, `mikrotik_inspect_isp_services`, `mikrotik_get_router_logs`, `mikrotik_plan_network_change` 5-minute TTL, `mikrotik_reconnect_pppoe_session` `confirm: true`, BGP Looking Glass community keys), mutating verb denylist summary, and HTTP `1 MiB` request body cap with the actual runtime code, enforced by a unit regression test.
- **Live Diagnostic `ip_version` Validation (`src/services/diagnostics/probes.ts`):** Validated literal IPv4/IPv6 `target` (including link-local `%zone`, bracketed `[ipv6]`/`[ipv6%zone]`, and IPv4-mapped IPv6 literals) and `src_address` values against `ip_version`, rejecting mismatches with JSON-RPC `-32602` (`InvalidParams`) before querying the router and echoing `ip_version` in responses when specified.
- **Per-Audit CIS Read Deduplication (`src/services/cis/evaluator.ts`):** Added per-audit promise memoization with canonical cache keys (normalizing leading `/`, defaulting `timeoutTier` to `standard`, and canonicalizing `PrintQueryOptions`) across concurrent read-only `get`, `print`, and `getHardwareOptional` calls so shared RouterOS menus are fetched once per audit while keeping separate audits fresh and preserving fail-closed HTTP `403` handling.
- **Redactor Mutation Hardening (`src/security/redactor.ts`):** Eliminated redundant delimiter-stripping helper in secret key-value scrubbing, added JSON-quoted secret key-value redaction (`"password": "..."`), and expanded unit boundary coverage to bring individual `redactor.ts` Stryker MSI well above `80%`.
- **Local-Only Docker Publishing (Zero GitHub Actions):** Removed `.github/workflows/` and `publishConfig.provenance`, added `.env.example` mirroring `qa-11x` (`NPM_TOKEN` + `MCP_GITHUB_TOKEN`), and added `publish-mcp-dry` / `publish-mcp` / `publish-mcp-registry` targets for 100% local ephemeral Docker publishing to `npmjs.org` and the Official MCP Registry (`registry.modelcontextprotocol.io`).

## [1.0.0] - 2026-12-06

### Added

- **Zero-Trust RouterOS v7.13+ HTTPS REST Client (`src/mikrotik/`):**
  - Native HTTPS `/rest/*` client using `undici` with TLS 1.2+, optional TOFU SHA-256 certificate pinning, RFC 6066 IP-safe SNI handling, 5 MiB response byte cap, bounded per-router connection pooling (`connections: 8`), and idempotent read-only retry/backoff on transient `429`/`502`/`503`/`504` errors.
  - 5-barrier read-only REST guard (`readonlyGuard.ts`) blocking path traversal, control characters, 32 sensitive/DoS paths (`/user`, `/certificate`, `/file`, `/system/backup`, `/ip/ipsec/key`, etc.), and mutating verbs.
  - Deterministic Safe Mode 60s engine (`safeMode.ts`) anchored to `/rest/system/clock`, supporting real RouterOS v7 REST verbs (`PUT`, `PATCH`, `DELETE` blocking `dynamic=true`, `POST`), `[mcp-sm:<id>]` create markers with regex-safe rollback matching, least-privilege scheduler policy (`read,write,policy,test`), non-consuming `dry_run: true`, automatic scheduler disarm on definitive HTTP 4xx rejection, and single-use 128-bit random confirmation codes (5 min TTL).
- **25 MCP `2025-03-26` Tools, 10 SOP Prompts, and 3 `mikrotik://` Resources (`src/mcp/`, `src/services/`):**
  - 21 read-only diagnostic, L1/SFP DDM, L2/PoE topology, BGP/OSPF/Looking Glass, ISP BRAS/IPAM/QoS, CPU profiling, Conntrack anomaly, log, docs grounding, dual-mode config diff, 36-directive CIS audit, and NIST NVD v2.0 CVE correlation tools.
  - 4 opt-in fail-closed mutation/planning tools (`mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_reconnect_pppoe_session`, `mikrotik_plan_poe_aware_upgrade`) behind double-lock gating (`MIKROTIK_ENABLE_MUTATIONS=true` + per-router `allow_writes: true`).
  - Explicit MCP `TOOL_ANNOTATIONS` and dual `content` + `structuredContent` outputs across all 25 tools.
- **Dual Transport & Security Hardening (`src/server.ts`, `src/security/`):**
  - `stdio` transport with `QA-CLI-TTY-01` anti-hang guard on interactive terminals.
  - Stateless Streamable HTTP transport (`POST /mcp`) with constant-time `>= 32`-char Bearer token authentication, IPv4/IPv6 CIDR allowlist, proxy-trust gate, per-IP read/mutation rate limiter (including JSON-RPC batch array accounting), 1 MiB payload cap, OWASP OSHP security headers, and NDJSON audit logging with `.1` rotation.
  - Recursive secret redactor (`redactor.ts`) with targeted BGP community allowlist preservation for Looking Glass and strict SSRF guard (`ssrfGuard.ts`) for `manual.mikrotik.com` and `services.nvd.nist.gov`.
- **Full CLI Lifecycle & Multi-Ecosystem Packaging (`src/cli/`, manifests, `scripts/`):**
  - 8 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` with `print-config` alias, `upgrade`, `uninstall`, `completion`) supporting 21+ MCP clients and both YAML and JSON fleet inventories (`password_env` only, `0600` enforcement).
  - Official MCP Registry `server.json` + `mcpName`, Claude Code `.claude-plugin/{plugin,marketplace}.json`, Gemini CLI `gemini-extension.json` & `GEMINI_EXTENSION.md`, embedded `assets/SKILL.md`, and autonomous Rule-Zero local Docker publisher `scripts/publicar-mcp.sh`.
- **QA-11X Enterprise Governance & Hermetic Test Suite:**
  - FINOS CALM architecture (`architecture/mcp-mikrotik-rest.calm.json`), ADRs (`docs/adr/0001..0003`), layer boundary manifest (`.agents/boundaries.json`), `MockRouterOsServer` with ephemeral self-signed TLS, `>= 95%` coverage across all 4 metrics, ESLint `CC <= 5`, and Stryker mutation testing (`MSI >= 80%`).
