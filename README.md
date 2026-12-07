# `@sinfallas/mcp-mikrotik-rest`

> **Languages:** **English** | [Español](README.es.md) · **Homepage:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/)

Zero-trust standalone Model Context Protocol (MCP `2025-03-26`) server for **MikroTik RouterOS v7.13+** fleets over the native HTTPS REST API (`/rest/*`) — **zero SSH**, **zero Telnet**, **zero external databases or caches**.

Built for ISP, WISP, Carrier, Enterprise NOC, and SecOps engineering teams using Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent, and 21+ MCP-compatible clients.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](SECURITY.md)

---

## Key Capabilities

- **25 MCP Tools** (21 read-only by default + 4 opt-in fail-closed mutation tools) with explicit MCP `2025-03-26` `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and dual `content` + `structuredContent` responses.
- **10 NOC SOP Prompts** (`sop_*`) with NFKC + control-character argument sanitization.
- **3 `mikrotik://` Resources** including an embedded `< 20 KB` NOC operator runbook (`mikrotik://skill/noc-operator`), passive fleet inventory (`mikrotik://fleet/inventory`), and consolidated L2/PoE topology (`mikrotik://fleet/topology/l2`).
- **Canonical 36-Directive CIS RouterOS v7 Security Benchmark** (16 Base including `CIS-1.13 protected-routerboot` with automatic CHR exemption, 10 ISP/Carrier, 10 Corporate/Enterprise) — strictly **fail-closed** (`FAIL_CLOSED` on HTTP `403`, never silently passing).
- **NIST NVD v2.0 CVE Fleet Intelligence** (`mikrotik_check_fleet_cves`) with CVSS fallback chain (`v4.0 -> v3.1 -> v3.0 -> v2.0`), optional `NVD_API_KEY`, 24-hour in-memory cache, and bundled offline RouterOS v7 critical CVE seed catalog.
- **Dual-Mode Configuration Drift (`mikrotik_diff_config`)**: pure read-only REST declarative snapshot by default, plus optional `source="export_file"` strictly gated behind the double-lock write gate with automatic cleanup in `finally` and a `>= 4 KiB` truncation warning.
- **Deterministic Safe Mode 60s**: uses the router's own local clock (`/rest/system/clock`), real RouterOS v7 REST verbs (`PUT`, `PATCH`, `DELETE` blocking `dynamic=true`, `POST`), `[mcp-sm:<id>]` marker comments for deterministic create rollbacks, least-privilege scheduler policy (`read,write,policy,test`), and per-router `allow_writes: false` defaults in fleet mode.
- **Zero-Trust Security Architecture**: split-credential isolation (`password_env` only — never plaintext in inventory files or CLI flags), HTTPS-only + TLS 1.2+ + optional TOFU SHA-256 certificate pinning, 5-barrier read-only REST guard, automatic recursive secret redaction, SSRF protection, and hardened Stateless Streamable HTTP (`POST /mcp`).
- **Full CLI Lifecycle Manager (8 Subcommands)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall`, and `completion` (`bash|zsh|fish`).

---

## Quick Start

### 1. Single-Router Mode (Read-Only Default)

Configure credentials strictly via environment variables (never CLI flags):

```bash
export MIKROTIK_HOST="192.168.88.1"
export MIKROTIK_USERNAME="mcp_ro"
export MIKROTIK_PASSWORD="your-strong-password"
# Optional: 64-hex SHA-256 certificate fingerprint for self-signed RouterOS certs (TOFU)
export MIKROTIK_TLS_FINGERPRINT_SHA256="aa:bb:cc:..."
```

Verify connectivity, RouterOS version (`>= 7.13`), and permissions:

```bash
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

Start the MCP server over `stdio` (note: interactive terminals show help instead of hanging — pass `--stdio` if testing manually on a TTY):

```bash
npx -y @sinfallas/mcp-mikrotik-rest serve --stdio
```

### 2. Multi-Router Fleet Mode (YAML or JSON)

Generate a `0600` fleet inventory template (supports `.yaml`, `.yml`, or `.json`):

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

Example `routers.yaml` (`chmod 600`):

```yaml
routers:
  - router_id: core-bgp-01
    name: Core BGP Router 01
    host: https://10.255.0.1
    port: 443
    username: mcp_ro
    password_env: MIKROTIK_PASS_CORE_01
    role: CORE
    allow_writes: false
    tags:
      - bgp
      - pop-central
    # Optional: 64-hex SHA-256 certificate fingerprint for self-signed RouterOS certs (TOFU)
    # tls_fingerprint_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
```

Point the server to the inventory file:

```bash
export MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml"
export MIKROTIK_PASS_CORE_01="strong-secret-for-core-01"
```

> **Security invariant:** Plaintext `password` fields inside inventory files and secret CLI flags (`--password`, `--token`, `--secret`, `--api-key`) are **hard-rejected** on startup (exit code `2`).

---

## Installing into AI IDEs & CLI Agents

Print or surgically install (`--install` creates a `.bak` backup and enforces `0600` file permissions) for 21+ MCP clients:

```bash
# Preview snippet for Antigravity, Claude Code, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Hermes, etc.
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client claude-code --print

# Surgically merge into all detected local MCP clients (pins exact version by default)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install

# Install bundled NOC operator skill (SKILL.md) with version stamp
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

### Native Multi-Ecosystem Distribution

- **Official MCP Registry**: `server.json` (`io.github.tecno-consultores/mcp-mikrotik-rest`)
- **Claude Code Plugin / Marketplace**: `.claude-plugin/plugin.json` & `.claude-plugin/marketplace.json`
- **Gemini CLI Extension**: `gemini-extension.json` & `GEMINI_EXTENSION.md`
- **Shell Autocompletion**: `mcp-mikrotik-rest completion bash|zsh|fish`

---

## RouterOS v7 Preparation (Least Privilege)

Create a dedicated HTTPS REST group and user on each RouterOS v7.13+ router:

```routeros
# Read-only NOC profile (recommended default)
/user/group/add name=mcp-ro policy=rest-api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CHANGE_ME_STRONG"

# Optional Safe Mode 60s write profile (only when MIKROTIK_ENABLE_MUTATIONS=true AND allow_writes=true)
/user/group/add name=mcp-rw policy=rest-api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CHANGE_ME_STRONG"
```

> **Important:** Enable `www-ssl` with a valid TLS certificate and disable plaintext `www`, `telnet`, `ftp`, and legacy binary `api` services. On RouterOS `>= 7.24`, restrict `/ip/service/set www-ssl available-from=...`.

---

## MCP Tools Catalog (25 Tools)

### Read-Only Telemetry, Routing, Security & Documentation (21 Tools)

| Tool                                  | Purpose                                                                                                                                       |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_list_routers`               | List configured fleet metadata and optional live reachability probe (zero secrets).                                                           |
| `mikrotik_get_router_health`          | CPU, RAM, uptime, board, RouterOS version, RouterBOARD firmware, temperature, voltage, PSU, fan.                                              |
| `mikrotik_check_sfp_optical_ddm`      | SFP/SFP+/QSFP optical DOM/DDM Rx/Tx power, temperature, bias, alarms, and thresholds.                                                         |
| `mikrotik_inspect_interfaces_and_l1`  | Ethernet L1/L2 counters (flags, degraded speed, MTU/L2MTU, link-downs, RX FCS/CRC errors, drops) and optional bounded traffic sample.         |
| `mikrotik_get_l2_topology`            | Consolidated MNDP/LLDP/PoE L2 topology graph across single or multiple routers.                                                               |
| `mikrotik_query_readonly`             | Guarded generic read-only REST query (`GET` / `POST .../print`) with `.proplist`, `.query`, and 5-barrier guard.                              |
| `mikrotik_inspect_routing_bgp_ospf`   | BGP sessions/connections (redacting `tcp-md5-key`) and OSPF neighbors/instances.                                                              |
| `mikrotik_query_bgp_looking_glass`    | Exact prefix lookup across RIB/FIB preserving BGP communities (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).     |
| `mikrotik_inspect_routing_deep`       | BFD sessions, BGP connections, v7 routing filters, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS, and passive DNS cache.         |
| `mikrotik_run_live_diagnostic`        | Bounded `ping` (1..5 packets) or `traceroute` (1..30 hops) with RTT/loss summary and optional `ip_version` (`ipv4`/`ipv6`) target validation. |
| `mikrotik_run_360_diagnostics`        | Composite path diagnostic: multi-MTU DF pings (64/512/1472B), correlated recent logs, and bounded Torch on dynamically resolved egress.       |
| `mikrotik_profile_router_performance` | CPU profiler (`/tool/profile` gated when CPU `>= 95%` unless forced), FastPath/FastTrack/L3HW status, single-core alerts (`>= 90%`).          |
| `mikrotik_detect_traffic_anomalies`   | Conntrack table utilization, top source/destination talkers, SYN/UDP flood indicators.                                                        |
| `mikrotik_inspect_isp_services`       | Scoped ISP/enterprise subsystems (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).                |
| `mikrotik_get_router_logs`            | Severity-, topic-, and text-filtered RouterOS log entries with secret scrubbing.                                                              |
| `mikrotik_run_cis_audit`              | Canonical 36-directive RouterOS v7 CIS benchmark (`base`, `isp`, `corp`, or `all`), fail-closed.                                              |
| `mikrotik_check_fleet_cves`           | Correlate fleet RouterOS versions with NIST NVD v2.0 + offline seed CVEs (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`).                               |
| `mikrotik_router_triage_snapshot`     | Rapid single-call NOC triage snapshot (health, critical logs, L1 drops, routing state).                                                       |
| `mikrotik_diff_config`                | Dual-mode declarative REST snapshot & golden diff (`source="rest_snapshot"` default; optional `source="export_file"` gated by double-lock).   |
| `mikrotik_search_docs`                | Search official MikroTik RouterOS v7 documentation (`manual.mikrotik.com`, SSRF-allowlisted).                                                 |
| `mikrotik_get_doc_topic`              | Retrieve and clean a specific official MikroTik documentation page (`manual.mikrotik.com`).                                                   |

### Opt-In Fail-Closed Mutation & Planning Tools (4 Tools)

Mutations require **both** `MIKROTIK_ENABLE_MUTATIONS=true` (without `--read-only`) **and** per-router `allow_writes: true` in fleet inventory.

| Tool                               | Purpose                                                                                                                                                            |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `mikrotik_plan_network_change`     | Create a single-use ephemeral change proposal (`proposal_id` + `confirmation_code`, 5 min / 300s TTL) with RouterOS rollback script preview and target validation. |
| `mikrotik_apply_planned_change`    | Execute a planned change inside deterministic Safe Mode 60s (supports `dry_run: true` non-consuming preview and automatic rollback verification).                  |
| `mikrotik_reconnect_pppoe_session` | Targeted single-subscriber PPPoE active session preview/bounce (`pppoe_username`, `reason`, explicit `confirm: true` to disconnect).                               |
| `mikrotik_plan_poe_aware_upgrade`  | Generate reverse-DAG wave upgrade plan (PoE leaves first, PoE switches/core last); passive by default (`check_for_updates: false`).                                |

---

## SOP Prompts (10) & Resources (3)

- **Prompts**: `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_safe_change_plan_and_safemode`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`.
- **Resources**: `mikrotik://skill/noc-operator`, `mikrotik://fleet/inventory`, `mikrotik://fleet/topology/l2`.

---

## Stateless Streamable HTTP Transport

For remote or shared NOC deployments, enable Stateless Streamable HTTP (`POST /mcp`):

```bash
export MCP_HTTP_BEARER_TOKEN="$(openssl rand -hex 32)"   # Required, >= 32 characters
export MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,10.255.0.0/24"
export MCP_HTTP_HOST="127.0.0.1"                         # Default loopback
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

HTTP mode enforces constant-time Bearer token validation (`crypto.timingSafeEqual`), IPv4/IPv6 CIDR allowlisting (ignoring `X-Forwarded-For` unless `MCP_HTTP_TRUST_PROXY=true`), per-IP rate limiting (60 reads/min, 15 mutations/min), 1 MiB request body caps, and NDJSON audit logging with `.1` log rotation.

---

## CLI Reference

| Command                                                                                     | Description                                                                                              |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `mcp-mikrotik-rest serve [--transport stdio\|http] [--port 3000] [--read-only] [--stdio]`   | Start MCP server over `stdio` or Stateless Streamable HTTP.                                              |
| `mcp-mikrotik-rest doctor [--offline] [--json]`                                             | Validate inventory, `0600` perms, HTTPS/TOFU, RouterOS `>= 7.13`, stale `npx` caches, IDE & skill drift. |
| `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`                              | Create a `0600` YAML or JSON fleet inventory template.                                                   |
| `mcp-mikrotik-rest install-skill [--target auto\|...] [--dry-run] [--json]`                 | Idempotently install bundled `SKILL.md` with version stamp.                                              |
| `mcp-mikrotik-rest mcp-config [--client <name\|auto\|all>] [--print\|--install]`            | Print or surgically install MCP config across 21+ clients (`print-config` alias supported).              |
| `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]` | Purge stale `~/.npm/_npx` caches for this package and resync installed skills.                           |
| `mcp-mikrotik-rest uninstall [--scope global\|workspace\|all] [--client <name\|all>]`       | Cleanly remove IDE MCP entries and installed skills (never deletes router inventories).                  |
| `mcp-mikrotik-rest completion <bash\|zsh\|fish>`                                            | Generate dynamic shell completion scripts.                                                               |

---

## Documentation (English & Español)

| Guide                                             | English                                                          | Español                                                                |
| ------------------------------------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Overview & Quick Start                            | [README.md](README.md)                                           | [README.es.md](README.es.md)                                           |
| Complete 25-Tool, 10-SOP & 3-Resource Reference   | [docs/TOOLS_REFERENCE.md](docs/TOOLS_REFERENCE.md)               | [docs/TOOLS_REFERENCE.es.md](docs/TOOLS_REFERENCE.es.md)               |
| RouterOS v7 Setup, TLS/TOFU & 21+ AI IDE Config   | [docs/ROUTEROS_SETUP.md](docs/ROUTEROS_SETUP.md)                 | [docs/ROUTEROS_SETUP.es.md](docs/ROUTEROS_SETUP.es.md)                 |
| Zero-Trust Security, 36 CIS Rules & Safe Mode 60s | [docs/SAFE_MODE_AND_SECURITY.md](docs/SAFE_MODE_AND_SECURITY.md) | [docs/SAFE_MODE_AND_SECURITY.es.md](docs/SAFE_MODE_AND_SECURITY.es.md) |
| Live CHR Lab Verification & npmjs Release Guide   | [docs/LIVE_CHR_TESTING.md](docs/LIVE_CHR_TESTING.md)             | [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md)             |
| Security Policy                                   | [SECURITY.md](SECURITY.md)                                       | [SECURITY.es.md](SECURITY.es.md)                                       |
| Testing & QA-11X Enterprise                       | [TESTING.md](TESTING.md)                                         | [TESTING.es.md](TESTING.es.md)                                         |
| Changelog & Roadmap                               | [CHANGELOG.md](CHANGELOG.md) / [ROADMAP.md](ROADMAP.md)          | [CHANGELOG.es.md](CHANGELOG.es.md) / [ROADMAP.es.md](ROADMAP.es.md)    |

---

## Development & QA-11X Enterprise Certification

All builds, linters, tests, mutation tests, packaging checks, and security scans execute inside non-root ephemeral Docker containers (QA-11X Rule Zero). See [TESTING.md](TESTING.md) and [SECURITY.md](SECURITY.md) for details.

```bash
make qa-all        # Offline typecheck, ESLint (CC<=5), Prettier, build, Vitest (>=95%), pack smoke
make qa-mutation   # Offline Stryker mutation testing (MSI >= 80%)
make qa-security   # pnpm audit --prod + Trivy FS scan
```

## License

MIT — see [LICENSE](LICENSE).
