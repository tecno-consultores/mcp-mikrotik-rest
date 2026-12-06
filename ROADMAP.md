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

## v1.1.0 — Planned Operational Enhancements

- [ ] Optional signed golden baseline repository integration (read-only Git/HTTPS bundle verification via SHA-256 digest) for `mikrotik_diff_config`.
- [ ] Extended RouterOS v7.24+ BGP EVPN, RPKI/ROA validation state, and Container (`/container`) security audit directives.
- [ ] Batch multi-router read-only fleet compliance report export (JSON/SARIF 2.1.0) for SecOps SIEM ingestion.
- [ ] Optional OpenTelemetry (OTLP) span export for NOC HTTP gateway observability (strictly opt-in, zero secrets in attributes).

---

## v1.2.0 — Future Exploration

- [ ] Hardware lab integration test profile against real RouterOS v7 CHR containers in isolated bridge networks (opt-in non-default target).
- [ ] Multi-step atomic transaction plans inside Safe Mode 60s with dependency ordering and automated pre/post reachability assertions.
- [ ] Native mutual TLS (mTLS) client certificate authentication support for RouterOS v7 REST endpoints.
