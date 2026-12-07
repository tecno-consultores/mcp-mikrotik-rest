# Roadmap

Strategic roadmap for `@sinfallas/mcp-mikrotik-rest` aligned with QA-11X Enterprise governance.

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

## v1.3.0 — Planned Operational Enhancements

- [ ] Optional signed golden baseline repository integration (read-only Git/HTTPS bundle verification via SHA-256 digest) for `mikrotik_diff_config`.
- [ ] Extended RouterOS v7.24+ BGP EVPN, RPKI/ROA validation state, and Container (`/container`) security audit directives.
- [ ] Batch multi-router read-only fleet compliance report export (JSON/SARIF 2.1.0) for SecOps SIEM ingestion.
- [ ] Optional OpenTelemetry (OTLP) span export for NOC HTTP gateway observability (strictly opt-in, zero secrets in attributes).

---

## v2.0.0 — Future Exploration

- [ ] Multi-step atomic transaction plans inside Safe Mode 60s with dependency ordering and automated pre/post reachability assertions.
- [ ] Native mutual TLS (mTLS) client certificate authentication support for RouterOS v7 REST endpoints.
