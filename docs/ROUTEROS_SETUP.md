# MikroTik RouterOS v7 Setup, TLS/TOFU Pinning & AI IDE Integration

> **English** | [Español](ROUTEROS_SETUP.es.md) · [Back to README](../README.md)

---

## 1. RouterOS v7.13+ HTTPS REST API Preparation

### Step 1: Generate or Import a TLS Certificate

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca
```

### Step 2: Enable `www-ssl` & Disable Plaintext Services

For **RouterOS 7.13 – 7.23** (`address`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
```

For **RouterOS >= 7.24** (`available-from`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
```

### Step 3: Create Least-Privilege RouterOS Users

Choose the minimum profile matching your operational scope (never grant `sensitive`):

```routeros
# Profile A — Strict Read-Only NOC Diagnostics (default)
/user/group/add name=mcp-ro policy=rest-api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CHANGE_ME_STRONG_RO"

# Profile B — Extended Read-Only + Full 36-Directive CIS Audit (adds 'policy' for /user read)
/user/group/add name=mcp-cis policy=rest-api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CHANGE_ME_STRONG_CIS"

# Profile C — Opt-In Safe Mode 60s Writes (only for routers with allow_writes: true)
/user/group/add name=mcp-rw policy=rest-api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CHANGE_ME_STRONG_RW"
```

---

## 2. Extracting the SHA-256 TOFU Certificate Fingerprint

Extract the exact SHA-256 leaf fingerprint from your router (works with self-signed certificates without ever using `NODE_TLS_REJECT_UNAUTHORIZED=0`):

```bash
openssl s_client -connect 10.255.0.1:443 -servername router.example.local </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | cut -d= -f2
```

Use the 64-hex fingerprint (with or without colons) in `MIKROTIK_TLS_FINGERPRINT_SHA256` or per-router `tls_fingerprint_sha256` in `routers.yaml`.

---

## 3. Fleet Inventory Configuration (`routers.yaml` / `routers.json`)

Create a `0600` inventory file via CLI:

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

Complete schema reference:

```yaml
routers:
  - router_id: edge-bgp-01 # Slug ^[a-z0-9][a-z0-9_-]{0,63}$
    name: Edge BGP Pop North
    host: https://10.255.0.1 # Hostname, IP, [IPv6], or https:// URL
    port: 443 # 1..65535 (default 443)
    username: mcp_cis
    password_env: MIKROTIK_PASS_EDGE_01 # Env var name ONLY (plaintext 'password' rejected!)
    role: EDGE_BGP # EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP
    tags:
      - bgp
      - pop-north
    tls_fingerprint_sha256: '117b3203a7debac0...' # Optional TOFU SHA-256 pin
    # ca_cert_path: "/etc/ssl/private/isp-ca.pem"  # Optional custom CA bundle
    # golden_rsc_path: "edge-bgp-01.rsc"           # Optional relative to MIKROTIK_BASELINES_DIR
    allow_writes: false # Default false (double-lock safety gate)
```

Verify everything before connecting an AI client:

```bash
export MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml"
export MIKROTIK_PASS_EDGE_01="..."
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

---

## 4. Configuring 21+ AI IDEs & CLI Agents

Use `mcp-config` to print or surgically merge (with `.bak` backup and `0600` permissions) for Antigravity, Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, OpenAI Codex (TOML), Gemini CLI, Hermes Agent, OpenCode, Zed, Cline, Roo Code, Kilo Code, Amazon Q, JetBrains AI, Devin, Augment, Trae, Continue (YAML), and Goose (YAML):

```bash
# Auto-detect installed clients and preview changes safely
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install --dry-run

# Apply installation (pinned version by default)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install

# Install the bundled NOC operator skill (SKILL.md)
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto

# Upgrade later (prunes stale ~/.npm/_npx caches & resyncs skills)
npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade

# Clean uninstall (never deletes user router inventories)
npx -y @sinfallas/mcp-mikrotik-rest uninstall --scope all --dry-run
```
