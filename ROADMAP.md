# Roadmap

Strategic roadmap for `@sinfallas/mcp-mikrotik-rest` aligned with QA-11X Enterprise governance.

| Phase / Milestone | Target Version | Status    | Summary                                                                                         |
| ----------------- | -------------- | --------- | ----------------------------------------------------------------------------------------------- |
| Foundation        | `v1.0.0`       | Completed | Zero-trust REST HTTPS client, 25 tools, 36 CIS directives, Safe Mode 60s, dual transport        |
| Live Hardening    | `v1.1.0–1.1.1` | Completed | 7-stage corporate workflow, 6-router fleet guide, clean-room npmjs Docker smoke                 |
| 13-Layer QA-11X   | `v1.2.0`       | Completed | P0 TLS/HTTP/SSRF hardening, RouterOS v7 semantics, 13-layer QA pyramid, 30 live CHR scenarios   |
| MCP 2026 & RBAC   | `v1.3.0`       | Completed | Multi-step Safe Mode, 8 blueprints, CIS remediation, RBAC/JWT/RFC 9728, SARIF/RoSGrid, OTLP     |
| Enterprise 11X    | `v1.4.0`       | Completed | 9th blueprint `remote_syslog_siem`, Playwright+axe E2E, `perFile >= 95%`, full-repo MSI >=80%   |
| Zero-Trust Audit  | `v2.0.0`       | Completed | 42/42 audit closure: fail-closed HTTP/JWT/baselines/air-gap, `/healthz`, blocking ZAP CI, POSIX |
| Future            | `v2.1.0+`      | Planned   | Native RouterOS REST mTLS client certs & scheduled multi-router maintenance orchestration       |

---

## v1.0.0 — Completed Foundation

- [x] Zero-trust HTTPS REST-only client for MikroTik RouterOS v7.13+ with TOFU SHA-256 pinning and 5 MiB byte ceiling.
- [x] 25 MCP `2025-03-26` tools (21 read-only + 4 opt-in fail-closed mutation tools) with explicit `TOOL_ANNOTATIONS` and `structuredContent`.
- [x] 10 NOC SOP prompts with sanitized arguments and 3 `mikrotik://` resources including embedded `< 20 KB` `SKILL.md`.
- [x] Canonical 36-directive CIS RouterOS v7 security audit catalog (16 Base + 10 ISP + 10 CORP, fail-closed, CHR auto-exemption).
- [x] NIST NVD v2.0 CVE fleet correlation (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, optional `NVD_API_KEY`, bundled offline seed).
- [x] Dual-mode `mikrotik_diff_config` (`rest_snapshot` default + double-lock gated `export_file` with `finally` cleanup).
- [x] Deterministic Safe Mode 60s engine anchored to `/rest/system/clock` with real RouterOS v7 REST verbs (`PUT`/`PATCH`/`DELETE`/`POST`).
- [x] Dual transport (`stdio` with `QA-CLI-TTY-01` + hardened Stateless Streamable HTTP `POST /mcp`).
- [x] Full 8-command lifecycle CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `upgrade`, `uninstall`, `completion`) and multi-ecosystem manifests (`server.json`, Claude Plugin, Gemini Extension).
- [x] QA-11X Enterprise certification (`>= 95%` coverage, `CC <= 5`, Stryker `MSI >= 80%`, FINOS CALM, Rule Zero Docker).

---

## v1.1.0 & v1.1.1 — Completed Operational & Live-Hardware Hardening

- [x] Corporate 7-stage diagnostic workflow integration suite & Scenario 29 live CHR validation (`tests/integration/corporateDiagnosticWorkflow.test.ts`).
- [x] Copy-paste 6-router fleet onboarding, privileged `mcp-rw` setup, clean-install `~/` path expansion, and live-verified RouterOS `7.13–7.25+` Quick Start.
- [x] Clean-room `registry.npmjs.org` Docker smoke test (`scripts/smoke-npmjs-install.sh`).

---

## v1.2.0 — Completed Enterprise Hardening, RouterOS v7 Fidelity & 13-Layer QA-11X Pyramid

- [x] P0 Security & Transport hardening: explicit TLS TOFU handshake timeout (`ETIMEDOUT`), rightmost `MCP_HTTP_TRUSTED_PROXY_HOPS`, IPv6 embedded-IPv4 CIDR normalization, pre-route CIDR + pre-parse `415 Content-Type` + full RFC HTTP headers, 34 denylisted paths, 28 secret substrings, symlink-safe audit logging, and 5 NVD-verified RouterOS v7 CVEs with paginated NVD v2.0 + 5-min negative caching.
- [x] P1 RouterOS v7 real-world semantics across PoE `/monitor`, L1/SFP multilane QSFP, MTU 1500B DF blackhole detection, `/routing/route` Looking Glass, all 36 CIS directives (`output.filter-chain`, WiFi profiles, `auth="simple"` rejection), firewall-order-preserving `configDiff`, Confluence HTML docs grounding, and Safe Mode dotted keys / `unset` rollback.
- [x] Full 13-layer QA-11X Enterprise test pyramid (`101` Vitest tests `>= 95%`, expanded 14-module Stryker `80.11%` MSI, ShellCheck + 10 BATS, Karate 2.1.4 BDD, Load/Stress, Active DAST + ZAP, Chaos + Pumba, non-root `UID 10001` Dockerfile smoke, Trivy IaC/Secret audit, Graphify AST pure DAG) plus **30/30 live CHR scenarios** including real 30s Safe Mode natural auto-rollback (`r5`).

---

## v1.3.0 — Completed Enterprise MCP 2026, Multi-Step Safe Mode, RBAC/JWT & Compliance Export

- [x] Multi-step Safe Mode 60s (`1..10` ops) with LIFO `:do {} on-error={}` rollback wrapping, ordered-table `place-before=*NEXT_ID` restoration, active REST `4xx` LIFO compensation, and optional `verify_ping_target` reachability verification.
- [x] 8 typed change blueprints (`firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record`, `ntp_client_hardening`) and version-aware CIS auto-remediation planner (`mikrotik_plan_cis_remediation`).
- [x] Dual `/rest/console/inspect` schema validation (pre-flight inside `mikrotik_plan_network_change` + `mikrotik_inspect_menu_schema` with LRU cache and offline `7.13..7.25+` compatibility fallback).
- [x] MCP `2026` upgrades: strict `outputSchema` across all 29 tools, adaptive `MIKROTIK_APPROVAL_MODE` UI `elicitation`, and anti-XSS interactive widgets (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`).
- [x] Scoped toolset profiles (`MIKROTIK_TOOLSET_PROFILE`), multi-operator `0600` `token_env` HTTP RBAC, local `ES256`/`RS256` PEM JWT verification (anti algorithm-confusion), and RFC 9728 `/.well-known/oauth-protected-resource`.
- [x] Per-router `RouterCircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN`) and compact pagination (`offset`, `compact: true`, `proplist_hint`) in `mikrotik_query_readonly`.
- [x] TLS `/certificate` lifecycle expiry auditing (`mikrotik_get_router_health` & `doctor`) and modern RouterOS `v7.13–v7.25+` domain inspector (`mikrotik_inspect_modern_v7`: `certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`).
- [x] Cryptographically signed golden baselines (`SHA-256` + detached **Ed25519** `<baseline>.sig`) and local `0600` snapshot capture in `mikrotik_diff_config`.
- [x] Batch fleet compliance export (`mikrotik_export_compliance_sarif` + CLI `export-compliance` writing local `0600` **SARIF 2.1.0** or **RoSGrid Federation Bundle v1**, zero external push) and opt-in zero-secret OTLP span export (`MCP_OTLP_ENDPOINT`).
- [x] Multi-package `server.json` (`npm` `stdio` + GHCR `oci` `streamable-http`), SHA-40 pinned GitHub Actions CI (`qa-11x-pr.yml` + `publish.yml`), expanded 22-module Stryker mutation suite, 7-control FINOS CALM `1.3.0`, and live CHR Scenarios 31–35.

---

## v1.4.0 — Completed Enterprise Hardening, Full-Repo Mutation, Playwright E2E & `npmjs`-Only Parity

- [x] P0 Zero-Trust security hardening: disk-write path gates (`output_file`, `save_golden_snapshot`), IPv6 `%zone` CIDR handling, 9 forbidden CLI secret flags, pre/post-auth composite rate limiting, chunked `413`, `504` request timeout (`MCP_HTTP_REQUEST_TIMEOUT_MS`), Slowloris `connectionsCheckingInterval`, RFC 9728 absolute URLs with bracketed IPv6 (`MCP_HTTP_PUBLIC_URL`), and unified `outputValidator.ts` enforcement.
- [x] Safe Mode multi-DELETE ascending restoration, idempotent nested `:if` + candidate anchors, `SAFE_MODE_ALREADY_REVERTED`, `AbortSignal`, 9th typed blueprint `remote_syslog_siem`, expanded CIS auto-remediation (`CIS-1.05`/`1.15`/`1.16`/`3.10`), and 6th resource `mikrotik://mutation/blueprints`.
- [x] Reclassified `mikrotik_plan_poe_aware_upgrade` to read-only (`25` RO + `4` Mut = `29` tools, `5` RO / `6` RW resources, `9` RO / `10` RW prompts) with `unknown_poe_load_parents` wave promotion and 11 anti-OOM high-cardinality tables.
- [x] WCAG 2.1 AA interactive UI widgets (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) with SHA-256 CSP, keyboard-focusable tables, filters, pagination, and 24 headless Chromium + `axe-core` E2E assertions (`Dockerfile.qa` `qa-e2e`).
- [x] JSONC-compatible CLI (`mcp-config`, `uninstall` across 21 IDE clients, backing up original comments in `.bak`), `doctor --strict`, live npmjs `upgrade`, `install-skill` Levenshtein typo guard, and subcommand-scoped `bash`/`zsh`/`fish` completions.
- [x] `npmjs`-only release policy (1 `npm` entry in `server.json`, local-only `Dockerfile` with live HTTP/stdio `HEALTHCHECK`), deterministic offline CycloneDX `1.5` SBOM (`make qa-sbom`), `perFile` coverage `>= 95%` across all 4 metrics, full-repo 71-file Stryker mutation gate (`MSI >= 80%`, zero mutators excluded), 38/38 automated CHR scenarios (`--self-test-mock`), and 1:1 EN/ES QA-11X Spec 19 governance parity.

---

## v2.0.0 — Completed Enterprise Audit Remediation & Fail-Closed Zero-Trust Hardening

- [x] P0/P1 Zero-Trust security closure: `Map`-based anti-prototype-pollution registries, fail-closed `outputValidator.ts` with `additionalProperties: false`, `camelCase`/Buffer/PEM/Cookie redaction, pre-search log redaction, shared `src/security/ipCidr.ts` + DNS SSRF checks, fail-closed HTTP `MCP_HTTP_TRUSTED_PROXY_CIDRS` / `MCP_HTTP_ALLOWED_HOSTS` / JWT `iss`+`aud`+`mikrotik:*`+`mcp_role`, and `MIKROTIK_OFFLINE` air-gap cutoff.
- [x] Safe Mode & concurrency hardening: 24-path destructive denylist, 14 script-payload attrs + regex block, per-router `MutationPlanner` mutex + atomic proposal reservation, `runWithoutRequestAbortSignal` cleanup shielding, `CLIENT_DISCONNECTED` `HALF_OPEN` breaker isolation, CIS `FAIL_CLOSED` on `/certificate` and `/routing/bgp/template`, fail-closed `save_golden_snapshot`, and graceful HTTP `SIGTERM` drain.
- [x] Real-world QA & Enterprise governance: unauthenticated local `GET /healthz`, blocking OWASP ZAP 2.15 gate in PR CI (`make qa-zap`), strict RouterOS v7 `MockRouterOsServer`, real `readMikrotikResource` + sandboxed `iframe` Playwright E2E, 15/15 Karate BDD, 14/14 DAST, 72-file Stryker (`MSI >= 80%`), shared POSIX/Docker orchestrator `scripts/certify-11x.sh`, dynamic versioning across 6 manifests (`2.0.0`), and doc-to-code parity unit tests.

---

## v2.1.0+ — Future Exploration

- [ ] Native mutual TLS (mTLS) client certificate authentication support for RouterOS v7 REST endpoints.
- [ ] Scheduled multi-router maintenance window orchestration with cross-router dependency waves and automated post-change telemetry gates.
