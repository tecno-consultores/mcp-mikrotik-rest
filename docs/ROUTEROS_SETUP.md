# MikroTik RouterOS v7 Setup, TLS/TOFU Pinning & AI IDE Integration

> **English** | [Español](ROUTEROS_SETUP.es.md) · [Back to README](../README.md)

---

## 1. RouterOS v7.13+ HTTPS REST API Preparation

### Step 0: Prerequisites & Router Clock

On your **workstation** (Linux/macOS):

```bash
node -v        # Requires Node.js >= 20.19.0
openssl version
# Find your management IP (replace 10.255.0.10/32 below with this IP):
hostname -I | awk '{print $1}'   # macOS: ipconfig getifaddr en0
```

On **each RouterOS v7.13+ device** (WinBox/Terminal), check the clock so newly generated certificates have valid dates:

```routeros
/system/clock/print
# If the clock is unsynced:
/system/ntp/client/set enabled=yes servers=pool.ntp.org
```

### Step 1: Generate or Import a TLS Certificate

Skip this step only if the router already has a valid signed TLS certificate (replace `10.255.0.1` with each router's IP):

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca

# Wait ~5 seconds and verify both certificates are signed/trusted before Step 2:
/certificate/print
```

### Step 2: Enable `www-ssl`, Allow Firewall TCP 443 & Disable Plaintext Services

Run **only** the block matching your `/system/resource/print` version (`address=` and `available-from=` are mutually exclusive across RouterOS versions):

For **RouterOS 7.13 – 7.23** (`address`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

For **RouterOS >= 7.24** (`available-from`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

### Step 3: Create Least-Privilege RouterOS Users

Choose the minimum profile matching your operational scope (never grant `sensitive` or `reboot`):

```routeros
# Profile A — Strict Read-Only NOC Diagnostics (minimal)
/user/group/add name=mcp-ro policy=rest-api,api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CHANGE_ME_STRONG_RO"

# Profile B — Extended Read-Only + Full 36-Directive CIS Audit (recommended default; adds 'policy' WITHOUT 'write' for /user read)
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CHANGE_ME_STRONG_CIS"

# Profile C — Opt-In Safe Mode 60s Writes (STRICTLY segregate: use ONLY on routers with allow_writes: true)
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CHANGE_ME_STRONG_RW"
```

> **Security Segregation (`mcp-cis` vs `mcp-rw`):** Never reuse `mcp_rw` credentials on read-only routers. Because RouterOS grants policy/scheduler management privileges whenever `write` and `policy` are combined (required for `/system/scheduler` Safe Mode rollback), keep `mcp-cis` (`!write`) strictly on read-only fleet nodes and restrict `mcp-rw` to dedicated `allow_writes: true` devices with source-IP `address=` ACLs.

> **Why `policy=rest-api,api,...` is mandatory:** RouterOS v7 REST internally bridges to the API permission layer. Omitting `api` causes RouterOS to reject **every** REST request with `HTTP 500 std failure: not allowed (9)`. Keeping `/ip/service/disable api` (Step 2) guarantees binary TCP port `8728` stays completely closed.

### Step 4: Pre-Flight Verify REST HTTPS with `curl`

Test directly from your workstation before touching the MCP server:

```bash
curl -k -sS -u "mcp_cis:CHANGE_ME_STRONG_CIS" https://10.255.0.1/rest/system/identity
# Expected: {"name":"your-router-identity"}
```

---

## 2. Extracting SHA-256 TOFU Certificate Fingerprints

Extract the exact SHA-256 leaf fingerprint from a single router (works with self-signed certificates without ever using `NODE_TLS_REJECT_UNAUTHORIZED=0`):

```bash
openssl s_client -connect 10.255.0.1:443 -servername router.example.local </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | cut -d= -f2
```

For a **6-router fleet**, extract all 6 normalized 64-hex fingerprints in one loop:

```bash
for ip in 10.255.0.1 10.255.0.2 10.255.0.3 10.255.0.4 10.255.0.5 10.255.0.6; do
  fp=$(openssl s_client -connect "${ip}:443" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  echo "${ip} -> ${fp}"
done
```

Use the 64-hex fingerprint (with or without colons) in `MIKROTIK_TLS_FINGERPRINT_SHA256` (single router) or per-router `tls_fingerprint_sha256` in `routers.yaml`.

---

## 3. Multi-Router Fleet Inventory (`routers.yaml` / `routers.json`)

Create a `0600` inventory file via CLI:

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

### Complete 6-Router Fleet Example (Mixed Roles & Mixed Read-Only / Safe Mode Writes)

You can mix read-only routers (`allow_writes: false`) and opt-in writable routers (`allow_writes: true`) in the same `~/.config/mcp-mikrotik-rest/routers.yaml` (`chmod 600`):

```yaml
routers:
  - router_id: r1-edge # Slug ^[a-z0-9][a-z0-9_-]{0,63}$
    name: Edge BGP Pop North
    host: https://10.255.0.1 # Hostname, IP, [IPv6], or https:// URL
    port: 443 # 1..65535 (default 443)
    username: mcp_cis
    password_env: MIKROTIK_PASS_R1 # Env var name ONLY (plaintext 'password' hard-rejected!)
    role: EDGE_BGP # EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP
    tags: [bgp, pop-north]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R1'
    # ca_cert_path: "/etc/ssl/private/isp-ca.pem"  # Optional custom CA bundle
    # golden_rsc_path: "r1-edge.rsc"               # Optional relative to MIKROTIK_BASELINES_DIR
    allow_writes: false # Default false (double-lock safety gate)

  - router_id: r2-core
    name: Core OSPF 01
    host: https://10.255.0.2
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R2
    role: CORE
    tags: [core, ospf]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R2'
    allow_writes: false

  - router_id: r3-bras
    name: BRAS PPPoE 01
    host: https://10.255.0.3
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R3
    role: BRAS
    tags: [bras, pppoe]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R3'
    allow_writes: false

  - router_id: r4-access
    name: Access Tower North
    host: https://10.255.0.4
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R4
    role: ACCESS
    tags: [access, pop-north]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R4'
    allow_writes: false

  - router_id: r5-branch
    name: Branch Office Lab
    host: https://10.255.0.5
    port: 443
    username: mcp_rw
    password_env: MIKROTIK_PASS_R5
    role: CORP
    tags: [branch, lab]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R5'
    allow_writes: true # Authorized for two-phase Safe Mode 60s writes

  - router_id: r6-capsman
    name: CAPsMAN WiFi Controller
    host: https://10.255.0.6
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R6
    role: CAPSMAN
    tags: [wifi, capsman]
    tls_fingerprint_sha256: 'REPLACE_64_HEX_FP_R6'
    allow_writes: false
```

Enforce permissions and verify all 6 routers before connecting an AI client:

```bash
chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml
MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml" \
MIKROTIK_PASS_R1="..." MIKROTIK_PASS_R2="..." MIKROTIK_PASS_R3="..." \
MIKROTIK_PASS_R4="..." MIKROTIK_PASS_R5="..." MIKROTIK_PASS_R6="..." \
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

---

## 4. Configuring 21 AI IDEs & CLI Agents (Read-Only vs. Privileged)

Use `mcp-config` to print or surgically merge (JSONC-compatible parsing, backing up original comments to `.bak`, and enforcing `0600` permissions) for Antigravity, Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, OpenAI Codex (TOML), Gemini CLI, Hermes Agent, OpenCode, Zed, Cline, Roo Code, Kilo Code, Amazon Q, JetBrains AI, Devin, Augment, Trae, Continue (YAML), and Goose (YAML):

```bash
# Auto-detect installed clients and preview changes safely
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install --dry-run

# Or target a specific IDE (e.g., antigravity, cursor, claude-desktop, vscode, gemini-cli)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client antigravity --install

# Install the bundled NOC operator skill (SKILL.md)
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

### Config File Paths by AI Client

| AI Client          | Default MCP Config File Path                                                                                                                   |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| **Antigravity**    | `~/.gemini/antigravity/mcp_config.json` (skills in `~/.gemini/antigravity/skills`, fallback `~/.gemini/config/`)                               |
| **Hermes Agent**   | `~/.hermes/mcp.json` (with automatic `.hermes/config.yaml` YAML fallback)                                                                      |
| **Claude Code**    | `~/.claude.json` (or project `.mcp.json`)                                                                                                      |
| **Claude Desktop** | `~/.config/Claude/claude_desktop_config.json` (Linux) · `~/Library/Application Support/Claude/` (macOS)                                        |
| **Cursor**         | `~/.cursor/mcp.json` (or `.cursor/mcp.json`)                                                                                                   |
| **VS Code**        | `~/.config/Code/User/mcp.json` (Linux) · `~/Library/Application Support/Code/User/mcp.json` (macOS) · `%APPDATA%\Code\User\mcp.json` (Windows) |
| **Gemini CLI**     | `~/.gemini/settings.json`                                                                                                                      |
| **OpenAI Codex**   | `~/.codex/config.toml`                                                                                                                         |

### Full Fleet `mcp_config.json` — Mode A: Read-Only (Default)

> **Note:** `mcp-config --install` generates single-router placeholder `env` entries (`MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`). Replace that `env` object with your verified Fleet settings below (leading `~/` paths are expanded automatically).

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

### Full Fleet `mcp_config.json` — Mode B: Privileged (`mcp-rw` + Safe Mode 60s Double-Lock)

Remove `"--read-only"` from `args` and add `"MIKROTIK_ENABLE_MUTATIONS": "true"` in `env`. Writes are STILL blocked on every router in `routers.yaml` whose `allow_writes` is `false` (and the 24 destructive menus + script-payload attributes remain blocked everywhere):

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "~/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_ENABLE_MUTATIONS": "true",
        "MIKROTIK_PASS_R1": "STRONG_PASS_R1",
        "MIKROTIK_PASS_R2": "STRONG_PASS_R2",
        "MIKROTIK_PASS_R3": "STRONG_PASS_R3",
        "MIKROTIK_PASS_R4": "STRONG_PASS_R4",
        "MIKROTIK_PASS_R5": "STRONG_PASS_R5_RW",
        "MIKROTIK_PASS_R6": "STRONG_PASS_R6"
      }
    }
  }
}
```

### First Verification Prompt (After Restarting Your IDE)

> _"List all 6 MikroTik routers in my fleet, check their RouterOS version and CPU/RAM health, and run a base CIS audit on `r1-edge`."_

---

## 5. Clean-Install Troubleshooting Quick Reference

| Error / Symptom                                           | Root Cause                                                                  | Exact Fix                                                                                                         |
| --------------------------------------------------------- | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `HTTP 500 std failure: not allowed (9)`                   | RouterOS group policy has `rest-api` without `api`                          | Add `api` to `/user/group/set <group> policy=rest-api,api,...` (keep `/ip/service/disable api`).                  |
| `input does not match any value of certificate`           | `www-ssl` enabled before generating/signing `mcp-https`                     | Run Step 1 (`/certificate/add` + `/certificate/sign`) and wait until `/certificate/print` shows signed.           |
| `expected end of command` on `address=`/`available-from=` | Wrong parameter for RouterOS version                                        | Use `address=` on RouterOS `7.13 – 7.23`, or `available-from=` on RouterOS `>= 7.24`.                             |
| `ETIMEDOUT` / `ECONNREFUSED` on port `443`                | `defconf` firewall blocks TCP 443 on `chain=input` or `www-ssl` is disabled | Add the `chain=input dst-port=443 action=accept place-before=0` rule and verify `/ip/service/print`.              |
| `HTTP 401 Unauthorized`                                   | Wrong password or workstation IP outside user's `address=` CIDR             | Check your IP with `hostname -I` and verify `/user/print` `address=` and `www-ssl` ACL match your real source IP. |
| `TLS_PIN_MISMATCH` / self-signed certificate error        | Missing or stale SHA-256 fingerprint                                        | Re-run the `openssl s_client` command in Section 2 and paste the exact 64-hex fingerprint.                        |
| `Insecure inventory permissions (0644)`                   | `routers.yaml` readable by group/others                                     | Run `chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml`.                                                         |

### Upgrading & Clean Uninstall

```bash
# Upgrade later (prunes stale ~/.npm/_npx caches & resyncs skills)
npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade

# Clean uninstall (never deletes user router inventories)
npx -y @sinfallas/mcp-mikrotik-rest uninstall --scope all --dry-run
```
