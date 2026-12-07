# Changelog

All notable changes to `@sinfallas/mcp-mikrotik-rest` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
