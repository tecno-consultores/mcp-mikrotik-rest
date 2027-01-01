# `@sinfallas/mcp-mikrotik-rest`

> **Languages:** **English** | [Español](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md) · **Homepage:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/)

Zero-trust standalone Model Context Protocol (MCP `2025-03-26` + `2026` extensions) server for **MikroTik RouterOS v7.13+** fleets over the native HTTPS REST API (`/rest/*`) — **zero SSH**, **zero Telnet**, **zero external databases or caches**.

Built for ISP, WISP, Carrier, Enterprise NOC, and SecOps engineering teams using Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent, and 21 MCP-compatible clients.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)

[![MikroTik RouterOS v7 REST MCP server](https://mcprush.com/badge/mikrotik-routeros-v7-rest-mcp/card.svg)](https://mcprush.com/to/mikrotik-routeros-v7-rest-mcp?ref=badge)

---

## Key Capabilities

- **30 MCP Tools** (26 read-only by default + 4 opt-in fail-closed mutation tools) with strict JSON Schema **`outputSchema`** + runtime **`outputValidator`**, explicit MCP **`annotations`** (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), dual `content` + `structuredContent` responses, scheduled maintenance wave orchestration (`mikrotik_plan_maintenance_waves`), and 5 scoped toolset profiles (`MIKROTIK_TOOLSET_PROFILE`: `full`, `noc-l1`, `isp-bras`, `core-routing`, `secops-audit`).
- **9 Read-Only / 10 Read-Write NOC SOP Prompts** (`sop_*`) with NFKC + control-character argument sanitization (`sop_safe_change_plan_and_safemode` exposed only when mutations are authorized).
- **5 Read-Only / 6 Read-Write `mikrotik://` Resources** including an embedded `< 20 KB` NOC operator runbook (`mikrotik://skill/noc-operator`), passive fleet inventory (`mikrotik://fleet/inventory`), consolidated L2/PoE topology (`mikrotik://fleet/topology/l2`), 2 WCAG 2.1 AA interactive anti-XSS HTML/SVG UI widgets with SHA-256 CSP (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`), and opt-in `mikrotik://mutation/blueprints`.
- **Multi-Step Safe Mode 60s (`1..10` Ops), 9 Typed Blueprints & CIS Auto-Remediation**: anchored to `/rest/system/clock`, wraps every LIFO inverse command in `:do { ... } on-error={}` + `/system/scheduler remove`, restores ordered firewall/routing/queue rule position via ascending multi-DELETE idempotent `place-before=*NEXT_ID`, performs active LIFO REST compensation on HTTP `4xx`, supports `AbortSignal`, `SAFE_MODE_ALREADY_REVERTED` detection, optional `verify_ping_target` probes, pre-flight `/rest/console/inspect` validation, adaptive `MIKROTIK_APPROVAL_MODE` (`auto` | `elicitation-required` | `code-only`), and dual-scope `mikrotik_plan_cis_remediation` (including `remote_syslog_siem`).
- **Canonical 36-Directive CIS RouterOS v7 Benchmark, TLS `/certificate` Lifecycle & Modern v7 Inspector**: strictly **fail-closed** (`FAIL_CLOSED` on HTTP `403`, CHR auto-exemption on `CIS-1.13`, IPv6 firewall rule parity in `CIS-1.16` & `CIS-3.10`), zero-private-key TLS expiry monitoring in `mikrotik_get_router_health` & `doctor`, and 9-domain `mikrotik_inspect_modern_v7` (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`, `doh`, `vrf`, `ipv6_nd`).
- **NIST NVD v2.0 CVE Fleet Intelligence & Local SARIF 2.1.0 / RoSGrid Compliance Export**: paginated `cpeName` NVD v2.0 queries merged with 5 NVD-verified offline RouterOS v7 CVEs, plus `mikrotik_export_compliance_sarif` and CLI `export-compliance` writing local `0600` **SARIF 2.1.0** or **RoSGrid Federation Bundle v1** reports with SHA-256 digest and zero external push.
- **Signed Dual-Mode Configuration Drift (`mikrotik_diff_config`)**: pure read-only REST declarative snapshot by default (preserving firewall rule order and stripping volatile counters), `.sha256` / `expected_baseline_sha256` + detached **Ed25519** `<baseline>.sig` verification (`MIKROTIK_BASELINE_PUBKEY_PATH`), local `0600` golden capture (`save_golden_snapshot`), plus double-lock gated `source="export_file"`.
- **Zero-Trust Security, Multi-Operator RBAC/JWT/JWKS, mTLS & Resilience**: split-credential isolation (`password_env` / `token_env` only, `MIKROTIK_ALLOW_SYMLINKS` decoupled from `MIKROTIK_SKIP_PERMS_CHECK`), HTTPS-only TLS 1.2+ with TOFU SHA-256 pinning and native RouterOS REST mTLS client certificates (`MIKROTIK_TLS_CLIENT_CERT_FILE` / `MIKROTIK_TLS_CLIENT_KEY_FILE`), per-router `RouterCircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN`), 5-barrier read-only guard (**41 denylisted paths**, **44 verbs + 12 prefixes**, **13 anti-OOM tables** including `ipv6/firewall/connection` and `ipv6/firewall/address-list`, mandatory filters on `ip/route`/`ipv6/route`/`routing/route`/`ip/firewall/connection`/`ipv6/firewall/connection`, compact `offset` pagination), **27-substring + 5 bounded-token** recursive redaction (`camelCase`/`cak`/`cookie`/`set_cookie`/`pass`/`passwd`/Buffer/PEM/Cookie), streaming-safe DNS-pinned SSRF allowlisting (`src/security/ipCidr.ts`, air-gap `MIKROTIK_OFFLINE`), hardened Stateless Streamable HTTP (`POST /mcp` + local `GET`/`HEAD /healthz`, fail-closed Origin/Host/proxy allowlists, `0600` RBAC with strict role-scope checks across all 4 roles, local `ES256`/`RS256` PEM JWT and SSRF-pinned dynamic OIDC/JWKS rotation via `MCP_HTTP_JWT_JWKS_URL` with mandatory `iss`/`aud`/`mikrotik:*`/`mcp_role`, RFC 9728 `/.well-known/oauth-protected-resource`), and opt-in zero-secret OTLP (`MCP_OTLP_ENDPOINT`, **21** attributes + W3C `traceparent`).
- **Full CLI Lifecycle Manager (9 Subcommands)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall`, `completion` (`bash|zsh|fish`), and `export-compliance`.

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

> **Security invariant:** Plaintext `password` fields inside inventory files and all **13** secret CLI flags (`--password`, `--passwd`, `--pass`, `--pwd`, `--token`, `--bearer`, `--bearer-token`, `--http-bearer-token`, `--auth`, `--secret`, `--api-key`, `--apikey`, `--nvd-api-key`) are **hard-rejected** on startup (exit code `2`).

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

- **Two-phase confirmation & adaptive UI elicitation:** Every write requires `mikrotik_plan_network_change` (classic, multi-step `1..10` ops, or 9 typed blueprints including `remote_syslog_siem`) or `mikrotik_plan_cis_remediation` (single-use `proposal_id` + `confirmation_code` valid 5 min + pre-flight `/rest/console/inspect` validation + exact LIFO rollback preview) before `mikrotik_apply_planned_change`. With `MIKROTIK_APPROVAL_MODE=auto` (default), clients declaring `capabilities.elicitation` over `stdio` additionally prompt an interactive human UI approval form; stateless HTTP (`POST /mcp`) falls back cleanly to `confirmation_code` without blocking.
- **Automatic multi-step 60s LIFO rollback:** Before applying, the server arms a `/system/scheduler` job using `/system/clock + 60s` with every undo wrapped in `:do { ... } on-error={}` (LIFO order, preserving ordered firewall rule position via `place-before=*NEXT_ID`) and optionally verifies `/rest/ping` (`verify_ping_target`) before disarming.
- **24 permanently blocked destructive paths & script-payload defense:** Even with `mcp-rw` + Double-Lock armed (keep `mcp-cis` read-only accounts strictly segregated from `mcp-rw` writable accounts because `write+policy` enables scheduler/policy privileges), the MCP unconditionally rejects **24** destructive menus (`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/console`, `system/clock`, `system/routerboard/settings`, `file`, `console`, `import`, `system/script`, `system/scheduler`, `snmp/community`, `container`, `container/envs`, `ip/ipsec/key`, `tool/fetch`, `tool/e-mail`, `tool/sms`) and all **14+** script-payload attributes (`on-*`, `*-script`).

---

## Installing into AI IDEs & CLI Agents

Print or surgically install (`--install` parses JSONC comments/trailing commas, backs up the original file to `.bak`, and enforces `0600` file permissions) for 21 MCP clients:

```bash
# Preview snippet for Antigravity, Claude Code, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Hermes, etc.
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client claude-code --print

# Surgically merge into all detected local MCP clients (pins exact version by default)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install

# Install bundled NOC operator skill (SKILL.md) with version stamp
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

### Native Multi-Ecosystem Distribution

- **Official MCP Registry (`npmjs`-Only Package)**: `server.json` (`io.github.tecno-consultores/mcp-mikrotik-rest`) shipping the signed `npm` (`stdio`) package (`@sinfallas/mcp-mikrotik-rest`)
- **Local Self-Build Container (`UID 10001`, `--read-only`)**: build locally with `docker build -t mcp-mikrotik-rest:local .` (no public GHCR/Docker Hub image is published)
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

## MCP Tools Catalog (29 Tools — All with `outputSchema` & `annotations`)

### Read-Only Telemetry, Schema, Modern v7, Routing, Security & Compliance (25 Tools)

| Tool                                  | Purpose                                                                                                                                                                                                                         |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_list_routers`               | List RBAC-visible fleet metadata, optional live reachability probe, and per-router `circuit_breaker` state (zero secrets).                                                                                                      |
| `mikrotik_get_router_health`          | CPU, RAM, uptime, board, RouterOS version, RouterBOARD firmware, sensors, and zero-private-key TLS `/certificate` expiry summary.                                                                                               |
| `mikrotik_check_sfp_optical_ddm`      | SFP/SFP+/QSFP optical DOM/DDM Rx/Tx power, temperature, bias, alarms, and thresholds.                                                                                                                                           |
| `mikrotik_inspect_interfaces_and_l1`  | Ethernet L1/L2 counters (flags, degraded speed, MTU/L2MTU, link-downs, RX FCS/CRC errors, drops) and optional bounded traffic sample.                                                                                           |
| `mikrotik_get_l2_topology`            | Consolidated MNDP/LLDP/PoE (`/interface/ethernet/poe/monitor`) L2 topology graph across single or multiple routers with cycle detection & offline isolation.                                                                    |
| `mikrotik_plan_poe_aware_upgrade`     | Read-only reverse-DAG wave upgrade plan (PoE leaves first, PoE switches/core last; promotes `unknown_poe_load_parents` to final wave with warnings; never reboots).                                                             |
| `mikrotik_query_readonly`             | Guarded generic read-only REST query (`GET` / `POST .../print` + singletons) with `.proplist`, `.query`, `offset`, `compact: true`, `proplist_hint`, and 5-barrier guard (41 paths, 44 verbs, 12 prefixes, 13 anti-OOM tables). |
| `mikrotik_inspect_menu_schema`        | Dual-use `/rest/console/inspect` (`syntax` \| `child`) schema discovery cached by `(routeros_version, menu_path)` with offline `7.13..7.25+` dictionary fallback on HTTP `403`.                                                 |
| `mikrotik_inspect_modern_v7`          | Inspect 6 modern RouterOS v7 domains (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers` without `/container/envs`, `netwatch_v7`, `bgp_evpn_rpki`) with `UNSUPPORTED_ON_HARDWARE`.                                   |
| `mikrotik_inspect_routing_bgp_ospf`   | BGP sessions/connections (redacting `tcp-md5-key`) and OSPF neighbors/instances queried in parallel.                                                                                                                            |
| `mikrotik_query_bgp_looking_glass`    | Exact IPv4/IPv6 prefix lookup across `/routing/route` RIB/FIB preserving BGP communities (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).                                                            |
| `mikrotik_inspect_routing_deep`       | BFD sessions, BGP connections, v7 routing filters, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS, and passive DNS cache.                                                                                           |
| `mikrotik_run_live_diagnostic`        | Bounded `ping` (1..5 packets) or `traceroute` (1..30 hops) with RTT/loss summary and optional `ip_version` (`ipv4`/`ipv6`) target validation.                                                                                   |
| `mikrotik_run_360_diagnostics`        | Composite path diagnostic: multi-MTU DF pings (64/512/1500B total IPv4 frame), correlated recent logs, and bounded Torch on dynamically resolved egress (graceful degradation without `sniff`).                                 |
| `mikrotik_profile_router_performance` | CPU profiler (`/tool/profile` gated when CPU `>= 95%` unless forced), FastPath/FastTrack/L3HW switch offload status, single-core alerts (`>= 90%`).                                                                             |
| `mikrotik_detect_traffic_anomalies`   | Conntrack IPv4/IPv6 table utilization, top source/destination talkers (`threshold_packets` / `threshold_pps`), SYN/UDP flood indicators.                                                                                        |
| `mikrotik_inspect_isp_services`       | Scoped ISP/enterprise subsystems (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).                                                                                                  |
| `mikrotik_get_router_logs`            | Severity-, topic-, and text-filtered RouterOS log entries with secret scrubbing.                                                                                                                                                |
| `mikrotik_run_cis_audit`              | Canonical 36-directive RouterOS v7 CIS benchmark (`base`, `isp`, `corp`, or `all`), fail-closed.                                                                                                                                |
| `mikrotik_check_fleet_cves`           | Correlate fleet RouterOS versions with NIST NVD v2.0 + offline seed CVEs (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`).                                                                                                                 |
| `mikrotik_export_compliance_sarif`    | Export fleet CIS + NIST NVD CVE + TLS `/certificate` compliance as local `0600` **SARIF 2.1.0** or **RoSGrid Federation Bundle v1** JSON with SHA-256 digest (zero outbound push).                                              |
| `mikrotik_router_triage_snapshot`     | Rapid single-call NOC triage snapshot (health, critical logs, L1 drops, routing state, synthesized `alerts[]`).                                                                                                                 |
| `mikrotik_diff_config`                | Dual-mode declarative REST snapshot & signed golden diff (`SHA-256` + detached **Ed25519** `<baseline>.sig`, local `0600` `save_golden_snapshot`, optional double-lock `source="export_file"`).                                 |
| `mikrotik_search_docs`                | Search official MikroTik RouterOS v7 documentation (`manual.mikrotik.com`, SSRF-allowlisted).                                                                                                                                   |
| `mikrotik_get_doc_topic`              | Retrieve and clean a specific official MikroTik documentation page (`manual.mikrotik.com`).                                                                                                                                     |

### Opt-In Fail-Closed Mutation Tools (4 Tools)

Mutations require **both** `MIKROTIK_ENABLE_MUTATIONS=true` (without `--read-only`) **and** per-router `allow_writes: true` in fleet inventory.

| Tool                               | Purpose                                                                                                                                                                                                                         |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_plan_network_change`     | Create a single-use proposal (`TTL 5 min`) supporting classic, multi-step (`1..10` ops LIFO `:do {} on-error={}` + `place-before`), or 9 typed blueprints (`remote_syslog_siem`, etc.) with pre-flight `/rest/console/inspect`. |
| `mikrotik_apply_planned_change`    | Execute single/multi-step Safe Mode 60s (`dry_run: true`, active LIFO REST `4xx` compensation, `SAFE_MODE_ALREADY_REVERTED`, optional `verify_ping_target`, and adaptive `MIKROTIK_APPROVAL_MODE` UI `elicitation`).            |
| `mikrotik_plan_cis_remediation`    | Compile failed CIS audit controls into version-aware (`7.13–7.23` vs `>= 7.24`) multi-step Safe Mode proposals (requires `mikrotik:audit` + `mikrotik:mutate`) while separating protected menus as manual.                      |
| `mikrotik_reconnect_pppoe_session` | Targeted single-subscriber PPPoE active session preview/bounce (`pppoe_username`, `reason`, explicit `confirm: true` to disconnect).                                                                                            |

---

## SOP Prompts (9 RO / 10 RW) & Resources (5 RO / 6 RW)

- **Prompts:** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`, plus opt-in `sop_safe_change_plan_and_safemode` (RW only).
- **Resources:** `mikrotik://skill/noc-operator`, `mikrotik://fleet/inventory`, `mikrotik://fleet/topology/l2`, `mikrotik://ui/topology-l2` (WCAG 2.1 AA SHA-256 CSP HTML/SVG widget), `mikrotik://ui/cis-scorecard` (WCAG 2.1 AA SHA-256 CSP CIS scorecard widget), plus opt-in `mikrotik://mutation/blueprints` (RW only).

---

## Stateless Streamable HTTP Transport, Multi-Operator RBAC, Local JWT & OTLP

For remote or shared NOC deployments, enable Stateless Streamable HTTP (`POST /mcp` + RFC 9728 `GET /.well-known/oauth-protected-resource`):

```bash
# Auth Option A: Legacy single-tenant Bearer token (>= 32 characters)
export MCP_HTTP_BEARER_TOKEN="$(openssl rand -hex 32)"
# Auth Option B: Multi-operator 0600 YAML/JSON RBAC file (token_env references only)
export MCP_HTTP_SCOPED_TOKENS_FILE="$HOME/.config/mcp-mikrotik-rest/http-rbac.yaml"
# Auth Option C: Local ES256/RS256 PEM JWT verification (anti algorithm-confusion)
export MCP_HTTP_JWT_PUBKEY_PATH="$HOME/.config/mcp-mikrotik-rest/jwt-pub.pem"
export MCP_HTTP_JWT_ISSUER="https://idp.example.net"
export MCP_HTTP_JWT_AUDIENCE="mcp-mikrotik-rest"

# Network, policy, baselines & optional zero-secret OTLP
export MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,10.255.0.0/24"
export MCP_HTTP_HOST="127.0.0.1"                         # Default loopback (non-loopback requires PUBLIC_URL or ALLOWED_HOSTS)
export MCP_HTTP_TRUST_PROXY="false"                      # Set true only behind a trusted reverse proxy (requires TRUSTED_PROXY_CIDRS)
export MCP_HTTP_TRUSTED_PROXY_CIDRS="127.0.0.1/32"       # Required when MCP_HTTP_TRUST_PROXY=true
export MCP_HTTP_TRUSTED_PROXY_HOPS="1"                   # Rightmost trusted XFF hops (1..10)
export MCP_HTTP_PUBLIC_URL="https://mcp.example.net"     # Canonical external origin for RFC 9728 metadata & Host guard
export MCP_HTTP_ALLOWED_HOSTS="mcp.example.net"          # Explicit Host header allowlist (alternative to MCP_HTTP_PUBLIC_URL)
export MCP_HTTP_REQUEST_TIMEOUT_MS="60000"               # Per-request 504 timeout (100..300000 ms)
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
export MCP_HTTP_AUDIT_MAX_BYTES="10485760"               # Audit log rotation threshold (>= 1024 bytes)
export MIKROTIK_OFFLINE="false"                          # Set true/1 to hard-disable all external HTTPS (NVD/docs/npmjs)
export LOG_LEVEL="info"                                  # error | warn | info | debug
export MIKROTIK_TOOLSET_PROFILE="full"                   # full | noc-l1 | isp-bras | core-routing | secops-audit
export MIKROTIK_APPROVAL_MODE="auto"                     # auto | elicitation-required | code-only
export MIKROTIK_BASELINE_PUBKEY_PATH="$HOME/.config/mcp-mikrotik-rest/baseline-ed25519.pub.pem"
export MCP_OTLP_ENDPOINT="http://127.0.0.1:4318/v1/traces"
export MCP_OTLP_HEADERS="x-tenant=noc"                   # Optional comma-separated k=v OTLP headers

npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

HTTP mode also exposes lightweight `GET`/`HEAD /healthz` (`200 {"status":"ok"}`, restricted to `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` with its dedicated rate limiter returning `429 Retry-After`, excluded from audit & OTLP traces), evaluates IPv4/IPv6 CIDR allowlists via shared `src/security/ipCidr.ts` **before** route/method disclosure, requires `MCP_HTTP_TRUSTED_PROXY_CIDRS` when `MCP_HTTP_TRUST_PROXY=true` and `MCP_HTTP_PUBLIC_URL`/`MCP_HTTP_ALLOWED_HOSTS` when binding non-loopback or behind proxies, enforces `0600` `token_env` RBAC (`viewer` | `operator` | `secops` | `admin`, `allowed_tags`/`allowed_roles`) or local `ES256`/`RS256` PEM JWT verification (requiring `iss`/`aud`, explicit `mikrotik:*` scopes, namespaced `mcp_role`/`mikrotik_role`, rejecting `alg: "none"` and `HS*`, publishing RFC 9728 metadata at `GET /.well-known/oauth-protected-resource`) alongside constant-time legacy `MCP_HTTP_BEARER_TOKEN`, rejects non-JSON `Content-Type` pre-parse with `415`, emits full RFC & OWASP security headers, enforces IPv6 `/64`-normalized atomic batch rate limiting (`60` reads/min, `15` mutations/min), caps request bodies at `1 MiB` (`413` + `Connection: close`), and writes symlink-safe append-only `0600` NDJSON audit logs with `principal_id` attribution and `.1` rotation.

---

## CLI Reference (9 Subcommands)

| Command                                                                                             | Description                                                                                                      |
| --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `mcp-mikrotik-rest serve [--transport stdio\|http] [--port 3000] [--read-only] [--stdio]`           | Start MCP server over `stdio` or Stateless Streamable HTTP.                                                      |
| `mcp-mikrotik-rest doctor [--offline] [--strict] [--json]`                                          | Validate inventory, `0600` perms, HTTPS/TOFU, RouterOS `>= 7.13`, TLS `/certificate` expiry, caches & IDE drift. |
| `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`                                      | Create a `0600` YAML or JSON fleet inventory template.                                                           |
| `mcp-mikrotik-rest install-skill [--target auto\|...] [--dry-run] [--json]`                         | Idempotently install bundled `SKILL.md` (`< 20 KB`) with version stamp & Levenshtein typo guard.                 |
| `mcp-mikrotik-rest mcp-config [--client <name\|auto\|all>] [--print\|--install]`                    | Print or surgically install JSONC-compatible MCP config across 21 clients (`print-config` alias, `.bak` backup). |
| `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]`         | Live-refresh from npmjs, purge stale `~/.npm/_npx` caches, and resync installed skills.                          |
| `mcp-mikrotik-rest uninstall [--scope global\|workspace\|all] [--client <name\|all>]`               | Cleanly remove IDE MCP entries (JSONC-compatible, `.bak` backup) and installed skills (keeps inventories).       |
| `mcp-mikrotik-rest completion <bash\|zsh\|fish>`                                                    | Generate subcommand-scoped dynamic shell completion scripts.                                                     |
| `mcp-mikrotik-rest export-compliance --format sarif\|rosgrid-bundle --output <file> [--online-cve]` | Export local `0600` **SARIF 2.1.0** or **RoSGrid Federation Bundle v1** report with SHA-256 digest (zero push).  |

---

## Documentation (English & Español)

| Guide                                                        | English                                                                                                                                                                                   | Español                                                                                                                                                                                               |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Overview & Quick Start                                       | [README.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md)                                                                                                   | [README.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md)                                                                                                         |
| Complete 29-Tool, 9-Blueprint, 5-Profile & 6-Resource Guide  | [docs/TOOLS_REFERENCE.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.md)                                                                       | [docs/TOOLS_REFERENCE.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.es.md)                                                                             |
| RouterOS v7 Setup, TLS/TOFU & 21 AI IDE Configs              | [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)                                                                         | [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)                                                                               |
| Zero-Trust Security, RBAC/JWT, 36 CIS & Multi-Step Safe Mode | [docs/SAFE_MODE_AND_SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.md)                                                         | [docs/SAFE_MODE_AND_SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.es.md)                                                               |
| Live CHR Lab Verification (Scenarios 1–38) & Release Guide   | [docs/LIVE_CHR_TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.md)                                                                     | [docs/LIVE_CHR_TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.es.md)                                                                           |
| Security Policy                                              | [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)                                                                                               | [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)                                                                                                     |
| Testing & 13-Layer QA-11X Enterprise                         | [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md)                                                                                                 | [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md)                                                                                                       |
| Changelog & Roadmap                                          | [CHANGELOG.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.md) / [ROADMAP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.md) | [CHANGELOG.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.es.md) / [ROADMAP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.es.md) |
| ADR-0001: REST-Only Zero-SSH Architecture                    | [docs/adr/0001-rest-only-zero-ssh-architecture.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0001-rest-only-zero-ssh-architecture.md)                     | English only                                                                                                                                                                                          |
| ADR-0002: Safe Mode 60s Scheduler Rollback                   | [docs/adr/0002-safemode-scheduler-rollback.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0002-safemode-scheduler-rollback.md)                             | English only                                                                                                                                                                                          |
| ADR-0003: Dual-Mode Configuration Diff                       | [docs/adr/0003-dual-mode-config-diff.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0003-dual-mode-config-diff.md)                                         | English only                                                                                                                                                                                          |

---

## Development & QA-11X Enterprise Certification

All 13 Enterprise QA layers — typecheck, ESLint (`CC <= 5`), Prettier, Vitest (`perFile >= 95%` across all 4 metrics across **76** `src/` files, `>= 95%` / `99.81%` functions), full-repo Stryker mutation testing (**75** mutated `src/` files, `MSI >= 80%`, zero mutators excluded), ShellCheck + BATS (`bash`/`zsh`/`fish`), Playwright Chromium + `axe-core` E2E (`33/33` live runs incl. sandboxed `iframe`), Karate 2.1.4 BDD (`15/15`), Load/Stress (`100/100`), Active OWASP DAST (`14/14`) + blocking OWASP ZAP 2.15 in PR CI, Chaos (`5/5`), local `UID 10001` Dockerfile smoke (`/healthz`), Trivy IaC/secret scans, offline CycloneDX `1.5` SBOM, 7-control FINOS CALM `3.0.0`, Graphify AST DAG, SHA-40 pinned GitHub Actions CI, and 38/38 automated CHR Scenarios (`--self-test-mock` + live EVE-NG lab) — execute inside non-root ephemeral Docker containers (QA-11X Rule Zero). See [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md) and [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md) for details.

```bash
make qa-all        # Offline lint, format, unit (perFile >= 95%), qa-ai-evals, BATS, Karate BDD, Playwright E2E, perf, DAST, chaos, qa-docker, qa-sbom, pack, governance
make qa-zap        # Blocking OWASP ZAP 2.15 authenticated scan + JSON riskcode >= 2 gate (also enforced in PR CI)
make qa-docker     # Build local Dockerfile & verify UID 10001 --read-only live HTTP smoke + /healthz HEALTHCHECK
make qa-mutation   # Offline Stryker mutation testing across 75 mutated src/ files (MSI >= 80%)
make qa-security   # pnpm audit --prod + Trivy IaC/secret/CVE scan
make qa-sbom       # Deterministic offline CycloneDX 1.5 JSON SBOM (reports/sbom.cdx.json)
make qa-graph      # Refresh Graphify AST knowledge graph in offline Docker
make certify       # Shared POSIX/Docker Enterprise QA-11X certification pipeline (bash ./scripts/certify-11x.sh)
make smoke-npm     # Clean-room Docker npx smoke test directly against registry.npmjs.org
```

## License

MIT — see [LICENSE](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE).

- **Author:** Jesus Palencia (`<sinfallas@gmail.com>`)
- **Copyright:** `Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)`
