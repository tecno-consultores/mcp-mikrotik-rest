# `@sinfallas/mcp-mikrotik-rest`

> **Languages:** **English** | [Español](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md) · **Homepage:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/)

Zero-trust standalone Model Context Protocol (MCP `2025-03-26`) server for **MikroTik RouterOS v7.13+** fleets over the native HTTPS REST API (`/rest/*`) — **zero SSH**, **zero Telnet**, **zero external databases or caches**.

Built for ISP, WISP, Carrier, Enterprise NOC, and SecOps engineering teams using Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent, and 22 MCP-compatible clients.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)

---

## Key Capabilities

- **25 MCP Tools** (21 read-only by default + 4 opt-in fail-closed mutation tools) with explicit MCP `2025-03-26` `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and dual `content` + `structuredContent` responses.
- **10 NOC SOP Prompts** (`sop_*`) with NFKC + control-character argument sanitization.
- **3 `mikrotik://` Resources** including an embedded `< 20 KB` NOC operator runbook (`mikrotik://skill/noc-operator`), passive fleet inventory (`mikrotik://fleet/inventory`), and consolidated L2/PoE topology (`mikrotik://fleet/topology/l2`).
- **Canonical 36-Directive CIS RouterOS v7 Security Benchmark** (16 Base including `CIS-1.13 protected-routerboot` with automatic CHR exemption, 10 ISP/Carrier, 10 Corporate/Enterprise) — strictly **fail-closed** (`FAIL_CLOSED` on HTTP `403`, never silently passing).
- **NIST NVD v2.0 CVE Fleet Intelligence** (`mikrotik_check_fleet_cves`) with paginated `cpeName` queries, CVSS fallback chain (`v4.0 -> v3.1 -> v3.0 -> v2.0`, `Primary` source preference), optional `NVD_API_KEY`, 24-hour positive + 5-minute negative cache, and a bundled **5-CVE NVD-verified RouterOS v7** offline catalog.
- **Dual-Mode Configuration Drift (`mikrotik_diff_config`)**: pure read-only REST declarative snapshot by default (preserving firewall rule order and stripping volatile counters), plus optional `source="export_file"` strictly gated behind the double-lock write gate with automatic cleanup in `finally` and `> 4095B` truncation detection via `entry.size`.
- **Deterministic Safe Mode 60s**: uses the router's own local clock (`/rest/system/clock`), real RouterOS v7 REST verbs (`PUT`, `PATCH`, `DELETE` blocking `dynamic=true`, `POST`), dotted v7 keys (`output.filter-chain`, `security.wps`), `[mcp-sm:<id>]` marker comments + `unset` rollback for previously undefined attributes, least-privilege scheduler policy (`read,write,policy,test`), and per-router `allow_writes: false` defaults in fleet mode.
- **Zero-Trust Security Architecture**: split-credential isolation (`password_env` only — never plaintext in inventory files or CLI flags), HTTPS-only + TLS 1.2+ + optional TOFU SHA-256 certificate pinning with explicit handshake timeouts (`ETIMEDOUT`), 5-barrier read-only REST guard (**34 denylisted paths**, **35 mutating verbs + 12 prefixes**), automatic **28-substring** recursive secret redaction, SSRF protection, and hardened Stateless Streamable HTTP (`POST /mcp`).
- **Full CLI Lifecycle Manager (8 Subcommands)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall`, and `completion` (`bash|zsh|fish`).

---

## Quick Start

> **Clean installation?** RouterOS does **not** ship with an HTTPS certificate, enabled `www-ssl`, TCP 443 firewall rule, or REST API user out of the box. Complete the [Step-by-Step Clean Installation](#step-by-step-clean-installation-single-router-or-6-router-fleet) below first (or see [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)), then use the quick commands here.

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

## Step-by-Step: Clean Installation (Single Router or 6-Router Fleet)

Follow these 7 live-verified steps from a fresh RouterOS v7.13+ device and a clean workstation (Linux/macOS) with zero missing steps.

### Step 0 — Prerequisites & Router Clock

On your **workstation**:

```bash
node -v        # Requires Node.js >= 20.19.0
openssl version
# Find your workstation/NOC IP (used as 10.255.0.10/32 in the RouterOS ACLs below):
hostname -I | awk '{print $1}'   # macOS: ipconfig getifaddr en0
```

On **each MikroTik router** (WinBox/Terminal), verify the system clock before generating TLS certificates so `NotBefore`/`NotAfter` dates are valid:

```routeros
/system/clock/print
# If the date is wrong, sync NTP first:
/system/ntp/client/set enabled=yes servers=pool.ntp.org
```

### Step 1 — RouterOS: Generate & Sign the HTTPS TLS Certificate

Skip this step only if the router already has a valid signed TLS certificate (replace `10.255.0.1` with each router's management IP):

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca

# Wait ~5 seconds and verify both certificates are signed/trusted before Step 2:
/certificate/print
```

### Step 2 — RouterOS: Enable HTTPS REST (`www-ssl`), Allow Firewall TCP 443 & Disable Cleartext

> **Version note:** RouterOS `7.13 – 7.23` uses `address=`; RouterOS `>= 7.24` replaced it with `available-from=`. Run **only** the block matching `/system/resource/print`!

**RouterOS 7.13 – 7.23:**

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

**RouterOS >= 7.24:**

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

### Step 3 — RouterOS: Create Least-Privilege Group & User + Verify REST with `curl`

Pick **Option A — Read-Only + Full 36-Rule CIS Audit (`mcp-cis`, recommended default)** or **Option B — Privileged Safe Mode 60s (`mcp-rw`, opt-in)**:

```routeros
# Option A — Read-Only + Full 36-Rule CIS Audit (recommended default)
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="STRONG_UNIQUE_PASSWORD"

# Option B — Privileged Writes with Safe Mode 60s (never grant 'sensitive' or 'reboot')
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="STRONG_UNIQUE_PASSWORD"
```

> **Why `rest-api,api,...`?** RouterOS v7 REST internally bridges to the API permission layer; omitting `api` returns `HTTP 500 std failure: not allowed (9)` on every request. Because Step 2 runs `/ip/service/disable api`, binary TCP port `8728` stays completely closed.

Confirm HTTPS, firewall TCP 443, and RBAC work from your workstation before touching the MCP:

```bash
curl -k -sS -u "mcp_cis:STRONG_UNIQUE_PASSWORD" https://10.255.0.1/rest/system/identity
# Expected: {"name":"your-router-identity"}
```

### Step 4 — Workstation: Extract SHA-256 TLS TOFU Fingerprint(s)

For self-signed certificates, extract the exact SHA-256 fingerprint (never use `NODE_TLS_REJECT_UNAUTHORIZED=0`):

```bash
# Single router (or list all 6 fleet IPs in the loop):
for ip in 10.255.0.1 10.255.0.2 10.255.0.3 10.255.0.4 10.255.0.5 10.255.0.6; do
  fp=$(openssl s_client -connect "${ip}:443" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  echo "${ip} -> ${fp}"
done
```

### Step 5 — Workstation: Create Your `routers.yaml` (`chmod 600`) (Fleet Mode)

Skip to Step 6 if using Single-Router Mode with `MIKROTIK_HOST`. For a multi-router fleet (e.g., 6 routers):

```bash
mkdir -p -m 700 ~/.config/mcp-mikrotik-rest
cat <<'EOF' > ~/.config/mcp-mikrotik-rest/routers.yaml
routers:
  - router_id: r1-edge
    name: Edge BGP 01
    host: https://10.255.0.1
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R1
    role: EDGE_BGP
    allow_writes: false
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R1"
    tags: [bgp, edge]

  - router_id: r2-core
    name: Core OSPF 01
    host: https://10.255.0.2
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R2
    role: CORE
    allow_writes: false
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R2"
    tags: [core, ospf]

  - router_id: r3-bras
    name: BRAS PPPoE 01
    host: https://10.255.0.3
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R3
    role: BRAS
    allow_writes: false
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R3"
    tags: [bras, pppoe]

  - router_id: r4-access
    name: Access Tower North
    host: https://10.255.0.4
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R4
    role: ACCESS
    allow_writes: false
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R4"
    tags: [access, pop-north]

  - router_id: r5-branch
    name: Branch Office Lab
    host: https://10.255.0.5
    port: 443
    username: mcp_rw
    password_env: MIKROTIK_PASS_R5
    role: CORP
    allow_writes: true    # Only routers with allow_writes: true accept Safe Mode writes
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R5"
    tags: [branch, lab]

  - router_id: r6-capsman
    name: CAPsMAN WiFi Controller
    host: https://10.255.0.6
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R6
    role: CAPSMAN
    allow_writes: false
    tls_fingerprint_sha256: "REPLACE_64_HEX_FP_R6"
    tags: [wifi, capsman]
EOF
chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml
```

### Step 6 — Workstation: Verify Connectivity & Permissions with `doctor` First

Run `doctor` **before** editing your IDE config so any firewall, TLS pin, or RBAC issue is caught immediately:

```bash
MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml" \
MIKROTIK_PASS_R1="..." MIKROTIK_PASS_R2="..." MIKROTIK_PASS_R3="..." \
MIKROTIK_PASS_R4="..." MIKROTIK_PASS_R5="..." MIKROTIK_PASS_R6="..." \
npx -y @sinfallas/mcp-mikrotik-rest doctor
# Confirm every router prints: reachable=true version=7.x >=7.13=true cis_policy=true
```

### Step 7 — Register MCP + NOC Skill in Your AI IDE, Restart & Run First Prompt

```bash
# Auto-inject into Antigravity (or swap 'antigravity' for cursor, claude-desktop, claude-code, vscode, gemini-cli, auto)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client antigravity --install
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target antigravity
```

> **Important:** `mcp-config --install` writes single-router placeholder `env` vars (`MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`). Open your IDE's MCP config file (for Antigravity: `~/.gemini/antigravity/mcp_config.json` or `~/.gemini/config/mcp_config.json`; full per-IDE table in [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)) and **replace** the `env` block with your verified Fleet settings (leading `~/` paths are expanded automatically):

**Read-Only Fleet Config (Default):**

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve", "--read-only"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "~/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_PASS_R1": "STRONG_PASS_R1",
        "MIKROTIK_PASS_R2": "STRONG_PASS_R2",
        "MIKROTIK_PASS_R3": "STRONG_PASS_R3",
        "MIKROTIK_PASS_R4": "STRONG_PASS_R4",
        "MIKROTIK_PASS_R5": "STRONG_PASS_R5",
        "MIKROTIK_PASS_R6": "STRONG_PASS_R6"
      }
    }
  }
}
```

Restart Antigravity / your IDE and paste this first verification prompt:

> _"List all 6 MikroTik routers in my fleet, check their RouterOS version and CPU/RAM health, and run a base CIS audit on `r1-edge`."_

---

## Switching to a Privileged User (`mcp-rw` + Safe Mode 60s Double-Lock)

To let your AI agent apply changes (firewall rules, address-lists, WireGuard peers, static routes, DNS records) safely with automatic 60-second rollback, **exactly 3 settings** change (Double-Lock):

1. **On MikroTik:** Create the `mcp-rw` group & user (`policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,...`) — never grant `sensitive`, `reboot`, `ftp`, or `ssh`.
2. **In `routers.yaml`:** Set `username: mcp_rw` and `allow_writes: true` **only** on the routers where writes are allowed (keep `allow_writes: false` on production core/edge routers to mix read-only and read-write in the same fleet!).
3. **In `mcp_config.json`:** Remove `"--read-only"` from `args` and add `"MIKROTIK_ENABLE_MUTATIONS": "true"` in `env`:

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "/home/YOUR_USER/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_ENABLE_MUTATIONS": "true",
        "MIKROTIK_PASS_R1": "STRONG_PASS_R1",
        "MIKROTIK_PASS_R5": "STRONG_PASS_R5_RW"
      }
    }
  }
}
```

**Built-in safety guarantees even with `mcp-rw` enabled:**

- **Two-phase confirmation:** Every write requires `mikrotik_plan_network_change` (produces a single-use `proposal_id` + `confirmation_code` valid 5 min + exact rollback script preview) before `mikrotik_apply_planned_change`.
- **Automatic 60s rollback:** Before applying, the server arms a `/system/scheduler` job using the router's own `/system/clock + 60s`; if post-change connectivity drops, RouterOS reverts automatically.
- **14 permanently blocked paths:** Even with `mcp-rw` + Double-Lock armed, the MCP unconditionally rejects `system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `file`, `console`, `import`, `system/script`, and `system/scheduler`.

---

## Installing into AI IDEs & CLI Agents

Print or surgically install (`--install` creates a `.bak` backup and enforces `0600` file permissions) for 22 MCP clients:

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
# Read-only NOC profile (minimal)
/user/group/add name=mcp-ro policy=rest-api,api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CHANGE_ME_STRONG"

# Extended read-only + full 36-rule CIS audit (recommended default)
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CHANGE_ME_STRONG"

# Optional Safe Mode 60s write profile (only when MIKROTIK_ENABLE_MUTATIONS=true AND allow_writes=true)
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CHANGE_ME_STRONG"
```

> **Important:** Generate/sign a TLS certificate (`mcp-ca` + `mcp-https`), enable `www-ssl` (`address=` on RouterOS `7.13–7.23`, `available-from=` on `>= 7.24`), allow TCP `443` on `chain=input` from your management IP, and disable plaintext `www`, `telnet`, `ftp`, and legacy binary `api` services. Full troubleshooting guide: [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md).

---

## MCP Tools Catalog (25 Tools)

### Read-Only Telemetry, Routing, Security & Documentation (21 Tools)

| Tool                                  | Purpose                                                                                                                                                                                         |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_list_routers`               | List configured fleet metadata and optional live reachability probe (zero secrets).                                                                                                             |
| `mikrotik_get_router_health`          | CPU, RAM, uptime, board, RouterOS version, RouterBOARD firmware, temperature, voltage, PSU, fan.                                                                                                |
| `mikrotik_check_sfp_optical_ddm`      | SFP/SFP+/QSFP optical DOM/DDM Rx/Tx power, temperature, bias, alarms, and thresholds.                                                                                                           |
| `mikrotik_inspect_interfaces_and_l1`  | Ethernet L1/L2 counters (flags, degraded speed, MTU/L2MTU, link-downs, RX FCS/CRC errors, drops) and optional bounded traffic sample.                                                           |
| `mikrotik_get_l2_topology`            | Consolidated MNDP/LLDP/PoE (`/interface/ethernet/poe/monitor`) L2 topology graph across single or multiple routers with cycle detection & offline isolation.                                    |
| `mikrotik_query_readonly`             | Guarded generic read-only REST query (`GET` / `POST .../print` + singletons) with `.proplist`, `.query`, and 5-barrier guard (34 denylisted paths, 35 verbs).                                   |
| `mikrotik_inspect_routing_bgp_ospf`   | BGP sessions/connections (redacting `tcp-md5-key`) and OSPF neighbors/instances queried in parallel.                                                                                            |
| `mikrotik_query_bgp_looking_glass`    | Exact IPv4/IPv6 prefix lookup across `/routing/route` RIB/FIB preserving BGP communities (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).                            |
| `mikrotik_inspect_routing_deep`       | BFD sessions, BGP connections, v7 routing filters, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS, and passive DNS cache.                                                           |
| `mikrotik_run_live_diagnostic`        | Bounded `ping` (1..5 packets) or `traceroute` (1..30 hops) with RTT/loss summary and optional `ip_version` (`ipv4`/`ipv6`) target validation.                                                   |
| `mikrotik_run_360_diagnostics`        | Composite path diagnostic: multi-MTU DF pings (64/512/1500B total IPv4 frame), correlated recent logs, and bounded Torch on dynamically resolved egress (graceful degradation without `sniff`). |
| `mikrotik_profile_router_performance` | CPU profiler (`/tool/profile` gated when CPU `>= 95%` unless forced), FastPath/FastTrack/L3HW switch offload status, single-core alerts (`>= 90%`).                                             |
| `mikrotik_detect_traffic_anomalies`   | Conntrack IPv4/IPv6 table utilization, top source/destination talkers (`threshold_packets` / `threshold_pps`), SYN/UDP flood indicators.                                                        |
| `mikrotik_inspect_isp_services`       | Scoped ISP/enterprise subsystems (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).                                                                  |
| `mikrotik_get_router_logs`            | Severity-, topic-, and text-filtered RouterOS log entries with secret scrubbing.                                                                                                                |
| `mikrotik_run_cis_audit`              | Canonical 36-directive RouterOS v7 CIS benchmark (`base`, `isp`, `corp`, or `all`), fail-closed.                                                                                                |
| `mikrotik_check_fleet_cves`           | Correlate fleet RouterOS versions with NIST NVD v2.0 + offline seed CVEs (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`).                                                                                 |
| `mikrotik_router_triage_snapshot`     | Rapid single-call NOC triage snapshot (health, critical logs, L1 drops, routing state).                                                                                                         |
| `mikrotik_diff_config`                | Dual-mode declarative REST snapshot & golden diff (`source="rest_snapshot"` default; optional `source="export_file"` gated by double-lock).                                                     |
| `mikrotik_search_docs`                | Search official MikroTik RouterOS v7 documentation (`manual.mikrotik.com`, SSRF-allowlisted).                                                                                                   |
| `mikrotik_get_doc_topic`              | Retrieve and clean a specific official MikroTik documentation page (`manual.mikrotik.com`).                                                                                                     |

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
export MCP_HTTP_TRUST_PROXY="false"                      # Set true only behind a trusted reverse proxy
export MCP_HTTP_TRUSTED_PROXY_HOPS="1"                   # Rightmost trusted XFF hops (1..10)
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

HTTP mode enforces IPv4/IPv6 CIDR allowlisting (including embedded-IPv4 IPv6 like `::ffff:127.0.0.1` and `64:ff9b::192.0.2.1`) **before** route/method disclosure, resolves the rightmost trusted `X-Forwarded-For` hop via `MCP_HTTP_TRUSTED_PROXY_HOPS` (only when `MCP_HTTP_TRUST_PROXY=true`), validates Bearer tokens in constant time (`crypto.timingSafeEqual`, RFC 9110 case-insensitive `Bearer`), rejects non-JSON `Content-Type` pre-parse with `415 Unsupported Media Type`, emits full RFC & OWASP security headers (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate: Bearer`, `Retry-After`), enforces atomic per-IP batch rate limiting (`60` reads/min, `15` mutations/min), caps request bodies at `1 MiB` (`413` + `Connection: close`), and writes symlink-safe `0600` NDJSON audit logs with `.1` rotation.

---

## CLI Reference

| Command                                                                                     | Description                                                                                              |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `mcp-mikrotik-rest serve [--transport stdio\|http] [--port 3000] [--read-only] [--stdio]`   | Start MCP server over `stdio` or Stateless Streamable HTTP.                                              |
| `mcp-mikrotik-rest doctor [--offline] [--json]`                                             | Validate inventory, `0600` perms, HTTPS/TOFU, RouterOS `>= 7.13`, stale `npx` caches, IDE & skill drift. |
| `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`                              | Create a `0600` YAML or JSON fleet inventory template.                                                   |
| `mcp-mikrotik-rest install-skill [--target auto\|...] [--dry-run] [--json]`                 | Idempotently install bundled `SKILL.md` with version stamp.                                              |
| `mcp-mikrotik-rest mcp-config [--client <name\|auto\|all>] [--print\|--install]`            | Print or surgically install MCP config across 22 clients (`print-config` alias supported).               |
| `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]` | Purge stale `~/.npm/_npx` caches for this package and resync installed skills.                           |
| `mcp-mikrotik-rest uninstall [--scope global\|workspace\|all] [--client <name\|all>]`       | Cleanly remove IDE MCP entries and installed skills (never deletes router inventories).                  |
| `mcp-mikrotik-rest completion <bash\|zsh\|fish>`                                            | Generate dynamic shell completion scripts.                                                               |

---

## Documentation (English & Español)

| Guide                                             | English                                                                                                                                                                                   | Español                                                                                                                                                                                               |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Overview & Quick Start                            | [README.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md)                                                                                                   | [README.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md)                                                                                                         |
| Complete 25-Tool, 10-SOP & 3-Resource Reference   | [docs/TOOLS_REFERENCE.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.md)                                                                       | [docs/TOOLS_REFERENCE.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.es.md)                                                                             |
| RouterOS v7 Setup, TLS/TOFU & 22 AI IDE Configs   | [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)                                                                         | [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)                                                                               |
| Zero-Trust Security, 36 CIS Rules & Safe Mode 60s | [docs/SAFE_MODE_AND_SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.md)                                                         | [docs/SAFE_MODE_AND_SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.es.md)                                                               |
| Live CHR Lab Verification & npmjs Release Guide   | [docs/LIVE_CHR_TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.md)                                                                     | [docs/LIVE_CHR_TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.es.md)                                                                           |
| Security Policy                                   | [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)                                                                                               | [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)                                                                                                     |
| Testing & 13-Layer QA-11X Enterprise              | [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md)                                                                                                 | [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md)                                                                                                       |
| Changelog & Roadmap                               | [CHANGELOG.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.md) / [ROADMAP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.md) | [CHANGELOG.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.es.md) / [ROADMAP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.es.md) |

---

## Development & QA-11X Enterprise Certification

All 13 Enterprise QA layers — typecheck, ESLint (`CC <= 5`), Prettier, Vitest (`101` tests, `>= 95%`), expanded Stryker mutation testing (`14` modules, `80.11%` MSI), ShellCheck + BATS (`10/10`), Karate 2.1.4 BDD (`6/6`), Load/Stress, Active OWASP DAST, Chaos fault-injection, non-root `UID 10001` Dockerfile smoke, Trivy IaC/secret scans, FINOS CALM, Graphify AST DAG, and `30/30` live CHR verification (including real 30s Safe Mode natural auto-rollback) — execute inside non-root ephemeral Docker containers (QA-11X Rule Zero). See [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md) and [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md) for details.

```bash
make qa-all        # Offline lint, format, unit (>=95%), BATS, Karate BDD, perf, DAST, chaos, pack, governance
make qa-docker     # Build production Dockerfile & verify UID 10001 --read-only smoke test
make qa-mutation   # Offline Stryker mutation testing across 14 core modules (MSI >= 80%)
make qa-security   # pnpm audit --prod + Trivy IaC/secret/CVE scan
make certify       # Full Enterprise QA-11X certification pipeline
make smoke-npm     # Clean-room Docker npx smoke test directly against registry.npmjs.org
```

## License

MIT — see [LICENSE](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE).
