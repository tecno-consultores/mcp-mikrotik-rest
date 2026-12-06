# Changelog

All notable changes to `@sinfallas/mcp-mikrotik-rest` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
  - Official MCP Registry `server.json` + `mcpName`, Claude Code `.claude-plugin/{plugin,marketplace}.json`, Gemini CLI `gemini-extension.json` & `GEMINI_EXTENSION.md`, embedded `assets/SKILL.md`, Rule-Zero `scripts/publicar-mcp.sh`, and SHA-40-pinned GitHub Actions CI/Publish workflows.
- **QA-11X Enterprise Governance & Hermetic Test Suite:**
  - FINOS CALM architecture (`architecture/mcp-mikrotik-rest.calm.json`), ADRs (`docs/adr/0001..0003`), layer boundary manifest (`.agents/boundaries.json`), `MockRouterOsServer` with ephemeral self-signed TLS, `>= 95%` coverage across all 4 metrics, ESLint `CC <= 5`, and Stryker mutation testing (`MSI >= 80%`).
