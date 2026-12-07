<!-- SPDX-License-Identifier: MIT -->

# Security Architecture, CIS Benchmark & Safe Mode 60s

[Leer en Español](./SAFE_MODE_AND_SECURITY.es.md) · [README](../README.md) · [Tools Reference](./TOOLS_REFERENCE.md) · [RouterOS Setup](./ROUTEROS_SETUP.md)

`@sinfallas/mcp-mikrotik-rest` is built around **Zero-Trust, Fail-Closed Network Operations**. Read-only execution is the immutable default, every destructive path is permanently blocked, and opt-in writes are wrapped in a deterministic router-clock **Safe Mode 60s** rollback scheduler.

---

## 1. Five-Barrier Read-Only Defense (`mikrotik_query_readonly`)

Every generic read request passes through five independent barriers in `src/mikrotik/readonlyGuard.ts`:

1. **Canonical Path & Traversal Barrier:** Up to 3 rounds of `decodeURIComponent()` + Unicode `NFKC` normalization; rejects control characters, `?`, `#`, `\`, `..`, `.`, empty segments, `rest/` prefix/suffix, and anything outside `^[a-z0-9-]+(?:/[a-z0-9-]+)*$`.
2. **34-Path Sensitive Denylist:** Blocks credential stores, certificates, files, scripts, schedulers, backups, firmware, traffic generators, and shell/export menus (prefix-matched):
   - `user`, `certificate`, `file`, `snmp/community`, `container/envs`, `ip/ipsec/key`, `ip/ipsec/installed-sa`
   - `system/script`, `system/scheduler`, `system/license`, `system/reset-configuration`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/routerboard/settings`, `disk/format-drive`
   - `ip/ssh`, `ip/cloud`, `ip/service`
   - `tool/fetch`, `tool/sniffer`, `tool/e-mail`, `tool/user-manager`, `tool/sms`, `tool/bandwidth-test`, `tool/flood-ping`, `tool/traffic-generator`, `tool/mac-scan`, `tool/ping-speed`
   - `import`, `export`, `console`, `system/console`
3. **Mutating Verb & Prefix Barrier:** Rejects all **35 exact mutating verbs** (`add`, `set`, `remove`, `enable`, `disable`, `reset`, `run`, `install`, `load`, `save`, `export`, `import`, `upgrade`, `downgrade`, `reboot`, `shutdown`, `flush`, `clear`, `start`, `stop`, `kill`, `disconnect`, `reconnect`, `send`, `sign`, `release`, `renew`, `cancel`, `make-static`, `reset-counters`, `force-update`, `check-for-updates`, `format-drive`, `wg-import`, `show-client-config`) and **12 mutating prefixes** (`add-`, `set-`, `remove-`, `delete-`, `reset-`, `clear-`, `flush-`, `enable-`, `disable-`, `format-`, `import-`, `export-`).
4. **9-Table Anti-OOM Cardinality Gate:** Requires a `.proplist` or `filters` and enforces a strict cap (`limit <= 100`, `NaN`-safe) on high-cardinality tables (`ip/route`, `ipv6/route`, `ip/firewall/connection`, `ppp/active`, `ip/arp`, `ipv6/neighbor`, `ip/dhcp-server/lease`, `interface/bridge/host`, `ip/firewall/address-list`).
5. **Recursive Secret Redaction:** Every REST response and MCP `structuredContent` payload (including nested `err.cause` and DAG object graphs) passes through `redactSecrets()` before returning to the LLM, scrubbing **28** normalized secret key substrings (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `cak`, `token`, `community`, `jwt`, URL credentials even with `@` in passwords, etc.) while preserving non-secret CIS metadata (`minimum-password-length`, `password-authentication`).

---

## 2. Split-Credential Isolation & TLS TOFU SHA-256 Pinning

- **Zero Plaintext Secrets in YAML:** Fleet inventories (`routers.yaml`) must have permissions `0600` (world/group-readable files like `0644` are refused). Every router specifies `username` plus a `password_env` environment variable reference; literal `password:` fields are hard-rejected at startup.
- **No Global TLS Disabling:** `NODE_TLS_REJECT_UNAUTHORIZED=0` is never used. Every router uses the system CA, a custom CA bundle (`ca_cert_path`), or explicit **SHA-256 TOFU pinning** (`tls_fingerprint_sha256` verified inside the `undici` TLS socket `checkServerIdentity` callback).
- **IPv4/IPv6 SNI Guard:** Raw IP addresses are never passed as TLS `servername`, preventing Node.js 22+/26 RFC 6066 SNI rejections while maintaining strict certificate pinning.
- **SSRF & Outbound Network Allowlist:** Outbound documentation and CVE intelligence requests are locked strictly to HTTPS port 443 on `manual.mikrotik.com` and `services.nvd.nist.gov` (no raw IPs, no userinfo, no path traversal, `1 MiB` response cap, `10s` timeout).

---

## 3. Double-Lock Opt-In Writes & Safe Mode 60s Lifecycle

Write operations are **disabled by default**. To enable writes for a specific router, **both locks** must be explicitly armed:

1. Global environment variable: `MIKROTIK_ENABLE_MUTATIONS=true` (strict `"true"` or `"false"`; `--read-only` CLI flag always overrides to read-only)
2. Per-router flag in `routers.yaml`: `allow_writes: true` (defaults to `false` for every fleet router)

### 14 Permanently Blocked Destructive Mutation Paths

Even with Double-Lock armed, the following menus are permanently rejected (`DESTRUCTIVE_PATH_BLOCKED`):

`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `file`, `console`, `import`, `system/script`, `system/scheduler`.

### Safe Mode 60s Two-Phase Execution

```text
1. mikrotik_plan_network_change (Phase 1 — zero router mutation)
   ├── Validates method (PUT / PATCH / DELETE / canonical POST .../set)
   ├── Rejects dynamic [D] rows and CLI injection characters
   ├── Captures pre-state snapshot & generates single-use proposal_id + confirmation_code (TTL 5 min)
   └── Builds RouterOS rollback CLI script (strips 44 read-only attrs, supports dotted keys & unset, maps bools to yes/no)

2. mikrotik_apply_planned_change (Phase 2 — safemode_seconds: 30..300, default 60)
   ├── dry_run=true verifies plan WITHOUT consuming confirmation_code
   ├── Reads router /system/clock (never host wall clock) & schedules rollback at clock + safemode_seconds
   ├── Executes REST mutation (PUT / PATCH / DELETE / POST .../set)
   ├── Verifies post-change REST connectivity (HTTP 200 on /system/identity)
   ├── SUCCESS -> deletes the rollback scheduler (zero leftover jobs)
   └── FAILURE / LOCKOUT -> router executes rollback automatically in <= safemode_seconds
```

### Live-Verified RouterOS v7.21.5 / v7.25.2 Rollback Guarantees

- **Boolean & Bare-Flag Mapping (`yes` / `no`, `blackhole`):** RouterOS REST returns `"true"`/`"false"`, but RouterOS CLI rejects `disabled="false"`. `formatCliAttrPair()` converts boolean attributes to unquoted `yes`/`no` (preserving literal text inside `comment`, `name`, and `list`), and renders RouterOS valueless route flags (like `"blackhole": ""`) as bare `blackhole`.
- **Read-Only & Per-Menu Attribute Stripping:** 44 volatile/read-only runtime attributes (`.id`, `dynamic`, `running`, `invalid`, `creation-time`, `immediate-gw`, `local-address`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.) plus per-menu read-only fields (`public-key` stripped on `interface/wireguard`, preserved on `interface/wireguard/peers`) are handled cleanly before reconstructing `DELETE` rollback `add` commands.
- **CLI Injection Defense:** Rejects ASCII control characters (CR/LF/NUL) and escapes `\`, `"`, `$`, `?` inside RouterOS double-quoted values (keeping `[` and `]` valid RouterOS string literals while neutralizing `$[...]` command substitution via `\$`).

---

## 4. 36-Directive CIS RouterOS v7 Security Benchmark

`mikrotik_run_cis_audit` evaluates up to **36 directives** across three composable profiles (`base`, `isp`, `corp`, or `all`). Every directive handles missing permissions or unsupported hardware deterministically (`PASS`, `FAIL`, `EXEMPT_CHR`, `NOT_APPLICABLE`, or `FAIL_CLOSED`).

### Base Profile (16 Directives — `CIS-1.01` .. `CIS-1.16`)

| ID       | Control                                                               |
| -------- | --------------------------------------------------------------------- |
| CIS-1.01 | Default `admin` user disabled or renamed                              |
| CIS-1.02 | Administrative users restricted by source CIDR (`/user address`)      |
| CIS-1.03 | Strong password policy (`minimum-password-length>=12`, categories>=3) |
| CIS-1.04 | Cleartext management services (`telnet`, `ftp`, `www`, `api`) off     |
| CIS-1.05 | TLS services (`www-ssl`, `api-ssl`) use valid certs & TLS >= 1.2      |
| CIS-1.06 | Active services restricted (`address` & `available-from` on >=7.24)   |
| CIS-1.07 | SSH hardened (`strong-crypto=yes`, `forwarding-enabled=no`)           |
| CIS-1.08 | MAC-Server / MAC-WinBox restricted & `mac-ping` disabled              |
| CIS-1.09 | Neighbor discovery restricted from WAN (`MGMT` or `none`)             |
| CIS-1.10 | Bandwidth test server disabled (`/tool/bandwidth-server`)             |
| CIS-1.11 | DNS remote requests disabled (`allow-remote-requests=no`)             |
| CIS-1.12 | IP Cloud DDNS disabled (`ddns-enabled=no`)                            |
| CIS-1.13 | Protected RouterBOOT enabled (`EXEMPT_CHR` on virtual CHR/x86)        |
| CIS-1.14 | NTP client enabled and synchronized                                   |
| CIS-1.15 | Remote syslog forwarding target configured                            |
| CIS-1.16 | Input firewall chain has explicit non-dynamic default `drop`          |

### ISP Profile (10 Directives — `CIS-2.01` .. `CIS-2.10`)

| ID       | Control                                                              |
| -------- | -------------------------------------------------------------------- |
| CIS-2.01 | Reverse Path Filtering (`rp-filter=strict` or `loose`)               |
| CIS-2.02 | ICMP redirects disabled (`send-redirects=no`, `accept-redirects=no`) |
| CIS-2.03 | TCP SYN cookies enabled (`tcp-syncookies=yes`)                       |
| CIS-2.04 | Bogon/martian ingress filtering configured                           |
| CIS-2.05 | BGP sessions hardened (BFD / max-prefix / TCP-MD5 or GTSM)           |
| CIS-2.06 | Explicit `input.filter` and `output.filter-chain` (incl. `/routing/bgp/template`) on active BGP peers |
| CIS-2.07 | OSPF interface authentication enabled (SHA/MD5)                      |
| CIS-2.08 | SNMP disabled or hardened to SNMPv3 `authPriv`                       |
| CIS-2.09 | Control-plane input rate-limiting or management VRF configured       |
| CIS-2.10 | Proxy, SOCKS, UPnP, and RoMON disabled on ISP edge                   |

### Corporate / Enterprise Profile (10 Directives — `CIS-3.01` .. `CIS-3.10`)

| ID       | Control                                                           |
| -------- | ----------------------------------------------------------------- |
| CIS-3.01 | SMB file sharing disabled (`/ip/smb`)                             |
| CIS-3.02 | UPnP disabled (`/ip/upnp`)                                        |
| CIS-3.03 | Web Proxy and SOCKS disabled (`/ip/proxy`, `/ip/socks`)           |
| CIS-3.04 | Wi-Fi WPA3/WPA2-AES enforced and WPS disabled (`/interface/wifi`) |
| CIS-3.05 | Wi-Fi management protection enabled and FT/PMKID hardened         |
| CIS-3.06 | PoE ports avoid unsafe `forced-on` mode                           |
| CIS-3.07 | Bridge VLAN filtering enabled on active L2 bridges                |
| CIS-3.08 | DHCP snooping enabled on active access bridges                    |
| CIS-3.09 | Unused physical Ethernet ports administratively disabled          |
| CIS-3.10 | Forward firewall drops `connection-state=invalid` packets         |

---

## 5. Stateless Streamable HTTP Transport Hardening

When running `mcp-mikrotik-rest serve --transport http --port 3000`:

- **Loopback Default:** Binds to `127.0.0.1:3000` (`MCP_HTTP_HOST` / `MCP_HTTP_PORT`) unless explicitly overridden.
- **Pre-Route IPv4 / IPv6 CIDR Allowlist & Trusted Proxy Hops:** Evaluates `MCP_HTTP_ALLOWED_CIDRS` (normalizing `::ffff:` and embedded-IPv4 IPv6 like `64:ff9b::192.0.2.1`) **before** route/method disclosure, resolving the rightmost trusted `X-Forwarded-For` hop via `MCP_HTTP_TRUSTED_PROXY_HOPS` (`1..10`, default `1`, only when `MCP_HTTP_TRUST_PROXY=true`).
- **Constant-Time Bearer Auth & Pre-Parse Media-Type Check:** Requires `MCP_HTTP_BEARER_TOKEN` (`crypto.timingSafeEqual`, RFC 9110 case-insensitive `Bearer`, emits `WWW-Authenticate: Bearer` on `401`) and rejects non-JSON `Content-Type` pre-parse with `415 Unsupported Media Type`.
- **Atomic Batch Rate Limiting & Payload Cap:** Per-IP atomic batch rate limiting (`60` reads/min, `15` mutations/min, `Retry-After` on `429`, max `10,000` tracked clients) + `1 MiB` request body cap (`413` + `Connection: close` + `req.destroy()`).
- **OWASP & RFC Security Headers (OSHP):** Every response emits `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` (plus `Allow: POST` on `405`).
- **Symlink-Safe Tamper-Evident Audit Log:** Optional `0600` NDJSON audit trail (`MCP_HTTP_AUDIT_LOG_PATH`, verified via `symlinkGuard`) with `.1` log rotation (`10 MiB` default cap) and zero-secret redaction.
