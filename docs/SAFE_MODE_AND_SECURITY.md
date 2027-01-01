<!-- SPDX-License-Identifier: MIT -->

# Security Architecture, CIS Benchmark & Multi-Step Safe Mode 60s

[Leer en Español](./SAFE_MODE_AND_SECURITY.es.md) · [README](../README.md) · [Tools Reference](./TOOLS_REFERENCE.md) · [RouterOS Setup](./ROUTEROS_SETUP.md)

`@sinfallas/mcp-mikrotik-rest` is built around **Zero-Trust, Fail-Closed Network Operations**. Read-only execution is the immutable default, every destructive path is permanently blocked, and opt-in single-step or multi-step writes are wrapped in a deterministic router-clock **Safe Mode 60s** LIFO rollback scheduler.

---

## 1. Five-Barrier Read-Only Defense (`mikrotik_query_readonly`)

Every generic read request passes through five independent barriers in `src/mikrotik/readonlyGuard.ts`:

1. **Canonical Path & Traversal Barrier:** Up to 3 rounds of `decodeURIComponent()` + Unicode `NFKC` normalization; rejects control characters, `?`, `#`, `\`, `..`, `.`, empty segments, `rest/` prefix/suffix, and anything outside `^[a-z0-9-]+(?:/[a-z0-9-]+)*$`.
2. **41-Path Sensitive Denylist:** Blocks credential stores, certificates, files, scripts, schedulers, backups, firmware, traffic generators, and shell/export menus (prefix-matched):
   - `user`, `user-manager`, `certificate`, `file`, `snmp/community`, `container/envs`, `ip/ipsec/key`, `ip/ipsec/identity`, `ip/ipsec/installed-sa`, `ppp/secret`, `radius`, `ip/hotspot/user`, `interface/wifi/security`, `interface/wireless/security-profiles`
   - `system/script`, `system/scheduler`, `system/license`, `system/reset-configuration`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/routerboard/settings`, `disk/format-drive`
   - `ip/ssh`, `ip/cloud`, `ip/service`
   - `tool/fetch`, `tool/sniffer`, `tool/e-mail`, `tool/user-manager`, `tool/sms`, `tool/bandwidth-test`, `tool/flood-ping`, `tool/traffic-generator`, `tool/mac-scan`, `tool/ping-speed`
   - `import`, `export`, `console`, `system/console`
   > **Note:** `/console` stays permanently blocked inside `mikrotik_query_readonly`. Schema inspection (`mikrotik_inspect_menu_schema` & pre-flight validation) calls only read-only `/rest/console/inspect` (`request: "syntax" | "child"`), and TLS lifecycle checks (`certLifecycle.ts`) query `/certificate` strictly with a zero-private-key `.proplist`.
3. **Mutating Verb & Prefix Barrier:** Rejects all **44 exact mutating verbs** (`add`, `set`, `remove`, `enable`, `disable`, `reset`, `run`, `install`, `load`, `save`, `export`, `import`, `upgrade`, `downgrade`, `reboot`, `shutdown`, `flush`, `clear`, `start`, `stop`, `kill`, `disconnect`, `reconnect`, `send`, `sign`, `release`, `renew`, `cancel`, `make-static`, `reset-counters`, `force-update`, `check-for-updates`, `format-drive`, `wg-import`, `show-client-config`, `move`, `unset`, `delete`, `create`, `restore`, `power-cycle`, `blink`, `comment`, `wol`) and **12 mutating prefixes** (`add-`, `set-`, `remove-`, `delete-`, `reset-`, `clear-`, `flush-`, `enable-`, `disable-`, `format-`, `import-`, `export-`).
4. **13-Table Anti-OOM Cardinality Gate, Guided Pagination & Safe `group_by`:** Requires a `.proplist` or `filters` (filters remain strictly mandatory on `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, and `ipv6/firewall/connection`, including when `group_by` is used) and enforces a uniform per-page cap (`limit <= 100`, `NaN`-safe — page size, not a hard table cutoff) across all tables including the 13 high-cardinality tables (`ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, `ipv6/firewall/connection`, `ppp/active`, `ip/arp`, `ipv6/neighbor`, `ip/dhcp-server/lease`, `interface/bridge/host`, `ip/firewall/address-list`, `ipv6/firewall/address-list`, `interface/wifi/registration-table`; IPv4/IPv6 `address-list` default `.proplist` includes `'dynamic'`). Supports `offset` (`0..10000`), `total_available`, `has_more`, `next_offset` (omitted if `> 10000`), actionable `pagination_hint`, `compact: true` (volatile-counter stripping), `proplist_hint`, and strictly validated in-memory `group_by` (`1..64` chars matching `^\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$`, zero control chars, minimal `.proplist: [group_by]`, prototype-safe `Map<string, number>`).
5. **Recursive Secret Redaction:** Every REST response, `group_by` attribute value (redacted in `{ [group_by]: rawValue }` context **prior** to counting so sensitive columns collapse cleanly to `"[REDACTED]"` without leaking distinct-secret cardinality while preserving `BGP_COMMUNITY_ALLOWLIST`), and MCP `structuredContent` payload (including nested `err.cause` and DAG object graphs) passes through `redactSecrets()` before returning to the LLM, scrubbing **27** normalized secret key substrings (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `token`, `community`, `jwt`, etc.) plus **5** bounded secret tokens (`cak`, `cookie`, `set_cookie`, `pass`, `passwd`), PEM private keys, `Cookie`/`Set-Cookie` headers, and URL credentials even with `@` in passwords, while preserving non-secret CIS metadata (`minimum-password-length`, `password-authentication`).

---

## 2. Split-Credential Isolation, Circuit Breakers, Signed Baselines & TLS TOFU

- **Zero Plaintext Secrets in YAML/JSON:** Fleet inventories (`routers.yaml`) and HTTP RBAC files (`MCP_HTTP_SCOPED_TOKENS_FILE`) must have permissions `0600`. Literal `password:` / `token:` fields are hard-rejected at startup (exit code `2`); only `password_env` / `token_env` references are allowed.
- **No Global TLS Disabling:** `NODE_TLS_REJECT_UNAUTHORIZED=0` is never used. Every router uses explicit **SHA-256 TOFU pinning** (`tls_fingerprint_sha256` inside `undici`'s `checkServerIdentity`), a custom CA bundle (`ca_cert_path`), or the system CA with explicit TLS handshake timeouts (`ETIMEDOUT`).
- **Per-Router Circuit Breaker (`src/mikrotik/circuitBreaker.ts`):** Transitions `CLOSED -> OPEN (30s) -> HALF_OPEN` after 3 consecutive transport/5xx failures, failing fast with `CIRCUIT_OPEN` so one unreachable router cannot stall fleet operations (client 4xx and security-guard errors never trip the breaker).
- **Cryptographically Signed Golden Baselines (`mikrotik_diff_config`):** Supports `.sha256` sidecars or explicit `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) **and** optional detached **Ed25519** signatures (`<baseline>.sig`) verified locally against `MIKROTIK_BASELINE_PUBKEY_PATH` using `node:crypto` (failing closed with `BASELINE_SIGNATURE_INVALID` if invalid or missing when a public key is configured). Local golden capture (`save_golden_snapshot: true`) fails closed unless `allow_writes: true`, rejects `# unavailable` partial snapshots without `allow_partial_snapshot: true`, refuses overwriting signed `.sig` baselines without `force_overwrite_signed: true`, and writes atomically inside `MIKROTIK_BASELINES_DIR` at mode `0600` with symlink protection.
- **SSRF & Outbound Network Allowlist (`MIKROTIK_OFFLINE`):** Outbound documentation, CVE, and version lookups are locked to HTTPS port 443 on `manual.mikrotik.com`, `services.nvd.nist.gov`, and `registry.npmjs.org` (DNS-resolved IPs verified via `src/security/ipCidr.ts`, unconditionally cut off when `MIKROTIK_OFFLINE=true`). Optional OTLP spans (`MCP_OTLP_ENDPOINT`) allow only `https://` or loopback hosts (`127.0.0.1`, `localhost`, `[::1]`), propagate W3C `traceparent` via `AsyncLocalStorage`, track `droppedSpans`, and strictly allowlist **21** non-secret span attributes passed through `redactSecrets()`.

---

## 3. Double-Lock Opt-In Writes & Multi-Step Safe Mode 60s Lifecycle

Write operations are **disabled by default**. To enable writes for a specific router, **both locks** must be explicitly armed:

1. Global environment variable: `MIKROTIK_ENABLE_MUTATIONS=true` (strict `"true"` or `"false"`; `--read-only` CLI flag always overrides to read-only)
2. Per-router flag in `routers.yaml`: `allow_writes: true` (defaults to `false` for every fleet router)

### 24 Permanently Blocked Destructive Mutation Paths & Script-Payload Defense

Even with Double-Lock armed, the following **24** menus are permanently rejected (`DESTRUCTIVE_PATH_BLOCKED`):

`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/console`, `system/clock`, `system/routerboard/settings`, `file`, `console`, `import`, `system/script`, `system/scheduler`, `snmp/community`, `container`, `container/envs`, `ip/ipsec/key`, `tool/fetch`, `tool/e-mail`, `tool/sms`.

Additionally, **14** explicit script-payload attributes (`up-script`, `down-script`, `test-script`, `lease-script`, `binding-script`, `on-up`, `on-down`, `on-login`, `on-logout`, `on-master`, `on-backup`, `on-fail`, `script`, `on-event`) plus any key matching `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/` are unconditionally blocked (`SCRIPT_ATTRIBUTE_BLOCKED`), with a single frozen strict-boolean exception (`SAFE_NON_SCRIPT_MENU_ATTRS`) for RFC 4861 `on-link` (`yes|no|true|false`) exclusively on `ipv6/nd/prefix` and `ipv6/nd/prefix/default`; sensitive attribute values are suppressed from generated rollback scripts.

> **Account Segregation Warning (`mcp-cis` vs `mcp-rw`):** Keep read-only CIS audit credentials (`mcp-cis`, `policy` without `write`) strictly segregated from opt-in write credentials (`mcp-rw`, `write + policy` required for `/system/scheduler` rollback on routers with `allow_writes: true`), because combining `write + policy` in RouterOS enables policy/scheduler privileges on the router.

### Safe Mode 60s Multi-Step Two-Phase Execution (`1..10` Ops, Blueprints & CIS Remediation)

```text
1. mikrotik_plan_network_change (or mikrotik_plan_cis_remediation) — Phase 1 (zero router mutation)
   ├── Modes: classic single-step | multi-step (steps: 1..10) | 9 typed blueprints (incl. remote_syslog_siem) | CIS remediation
   ├── Pre-flight /rest/console/inspect payload attribute validation (LRU cache + 7.13..7.25+ fallback)
   ├── Rejects dynamic [D] rows, 24 destructive menus, 14+ script-payload attrs, and CLI injection characters
   ├── Ordered chains (firewall filter/nat/mangle/raw, routing/filter/rule, queue/simple): captures next .id for place-before=*NEXT_ID
   ├── Captures pre-state snapshot & generates single-use proposal_id + confirmation_code (TTL 5 min)
   └── Builds LIFO rollback script: each undo wrapped in `:do { <undo_cmd> } on-error={}` + `/system/scheduler remove`

2. mikrotik_apply_planned_change — Phase 2 (safemode_seconds: 10..300, default 60)
   ├── Per-router async mutex serializes concurrent mutations & PPPoE reconnects on the same router_id
   ├── dry_run=true verifies plan WITHOUT consuming confirmation_code
   ├── Adaptive approval via MIKROTIK_APPROVAL_MODE (auto | elicitation-required | code-only):
   │   ├── stdio + client capabilities.elicitation -> prompts human UI form (diff + rollbackScript) + confirmation_code
   │   ├── cancel / -32601 / transport failure -> fail-closed (ELICITATION_CANCELED | ELICITATION_UNAVAILABLE_ON_TRANSPORT | ELICITATION_TRANSPORT_ERROR) with hint to use MIKROTIK_APPROVAL_MODE=code-only on headless/daemon stdio hosts (proposal unconsumed)
   │   ├── stateless HTTP POST /mcp (auto) -> clean confirmation_code fallback without blocking
   │   └── elicitation-required without UI capability -> immediate ELICITATION_UNAVAILABLE_ON_TRANSPORT error
   ├── Reads router /system/clock (never host wall clock) & arms LIFO rollback scheduler at clock + safemode_seconds
   ├── Executes REST steps 1..N; on definitive HTTP 4xx at step K, runs abort-shielded LIFO REST compensation for 1..K-1
   ├── Verifies post-change reachability: GET /rest/system/identity + optional verify_ping_target (/rest/ping)
   ├── SUCCESS -> deletes the rollback scheduler under runWithoutRequestAbortSignal (zero leftover jobs)
   └── FAILURE / LOCKOUT / PING LOSS -> preserves scheduler intact so RouterOS executes LIFO rollback in <= safemode_seconds
```

### Live-Verified RouterOS v7.21.5 / v7.25.2 Rollback Guarantees

- **LIFO Error Isolation (`:do {} on-error={}`):** Each inverse CLI statement runs inside `:do { ... } on-error={}` in reverse order (`step N .. step 1`), followed unconditionally by `/system/scheduler remove [find name="..."]` so a mid-batch partial execution never aborts prior undos or leaks a scheduler job.
- **Ordered-Chain Restoration (`place-before=*NEXT_ID`):** Deleting one or more rules from an ordered table captures ascending sibling `.id` candidate anchors during planning and emits idempotent nested `:if` rollback `add ... place-before=*NEXT_ID` commands (omitted cleanly when deleting the last rule in the table).
- **Boolean, Dotted-Key & Bare-Flag Mapping:** Converts boolean attributes to unquoted RouterOS CLI `yes`/`no`, handles v7 dotted keys (`output.filter-chain`, `security.wps`), emits `unset` for newly added attributes, and renders valueless flags (`blackhole`) cleanly.
- **Read-Only & Per-Menu Attribute Stripping:** Strips **54** global volatile/read-only runtime attributes (`.id`, `dynamic`, `running`, `invalid`, `creation-time`, `immediate-gw`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.) plus **6** menu-scoped read-only sets (`interface/wireguard`, `interface/vlan`, `interface/bridge/port`, `ip/dhcp-server/lease`, `ip/route` incl. `local-address`, `ipv6/route` — 29 menu-scoped entries total) before reconstructing `DELETE` rollback commands.
- **CLI Injection Defense:** Rejects ASCII control characters (CR/LF/NUL) and escapes `\`, `"`, `$`, `?` inside RouterOS double-quoted values while neutralizing `$[...]` command substitution via `\$`.

---

## 4. 36-Directive CIS RouterOS v7 Security Benchmark & Auto-Remediation

`mikrotik_run_cis_audit` evaluates up to **36 directives** across three composable profiles (`base`, `isp`, `corp`, or `all`). Every directive handles missing permissions or unsupported hardware deterministically (`PASS`, `FAIL`, `EXEMPT_CHR`, `NOT_APPLICABLE`, or `FAIL_CLOSED`).

`mikrotik_plan_cis_remediation` translates failed controls into RouterOS version-aware (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`) multi-step Safe Mode proposals while unconditionally moving protected/high-risk controls (`user`, `certificate`, `routerboard`, `ip/ssh`) into `manual_only_directives`.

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

| ID       | Control                                                                                               |
| -------- | ----------------------------------------------------------------------------------------------------- |
| CIS-2.01 | Reverse Path Filtering (`rp-filter=strict` or `loose`)                                                |
| CIS-2.02 | ICMP redirects disabled (`send-redirects=no`, `accept-redirects=no`)                                  |
| CIS-2.03 | TCP SYN cookies enabled (`tcp-syncookies=yes`)                                                        |
| CIS-2.04 | Bogon/martian ingress filtering configured                                                            |
| CIS-2.05 | BGP sessions hardened (BFD / max-prefix / TCP-MD5 or GTSM)                                            |
| CIS-2.06 | Explicit `input.filter` and `output.filter-chain` (incl. `/routing/bgp/template`) on active BGP peers |
| CIS-2.07 | OSPF interface authentication enabled (SHA/MD5)                                                       |
| CIS-2.08 | SNMP disabled or hardened to SNMPv3 `authPriv`                                                        |
| CIS-2.09 | Control-plane input rate-limiting or management VRF configured                                        |
| CIS-2.10 | Proxy, SOCKS, UPnP, and RoMON disabled on ISP edge                                                    |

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

## 5. Stateless Streamable HTTP Hardening, Multi-Operator RBAC, Local JWT & RFC 9728

When running `mcp-mikrotik-rest serve --transport http --port 3000`:

- **Loopback Default & Local `/healthz`:** Binds to `127.0.0.1:3000` (`MCP_HTTP_HOST` / `MCP_HTTP_PORT`) unless explicitly overridden, rejects untrusted browser `Origin` headers with HTTP `403`, and exposes lightweight `GET`/`HEAD /healthz` (`200 {"status":"ok"}`, `405` `Allow: GET, HEAD` on other methods, restricted to `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` with dedicated rate limiting, excluded from `HttpAuditLogger` and OTLP traces).
- **Pre-Route IPv4 / IPv6 CIDR Allowlist, Trusted Proxy CIDRs & Host Guard:** Evaluates `MCP_HTTP_ALLOWED_CIDRS` via shared `src/security/ipCidr.ts` **before** route/method disclosure; requires explicit `MCP_HTTP_TRUSTED_PROXY_CIDRS` when `MCP_HTTP_TRUST_PROXY=true` (ignoring `X-Forwarded-For`/`X-Forwarded-Proto` from untrusted peers); and requires `MCP_HTTP_PUBLIC_URL` or `MCP_HTTP_ALLOWED_HOSTS` on non-loopback binds or behind proxies (blocking DNS-rebinding & RFC 9728 Host Header Poisoning).
- **Multi-Operator `0600` RBAC (`MCP_HTTP_SCOPED_TOKENS_FILE`):** YAML/JSON file referencing environment variables via `token_env` only (plaintext `token` rejected), assigning `principal_id`, `role` (`viewer` | `operator` | `secops` | `admin`), `scopes` (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`), `toolset_profile`, `allowed_roles`, and `allowed_tags`. Enforced on `tools/list`, `tools/call`, fleet visibility, and recorded as `principal_id` in NDJSON audit logs.
- **Local Asymmetric JWT (`MCP_HTTP_JWT_PUBKEY_PATH` + mandatory `MCP_HTTP_JWT_ISSUER` & `MCP_HTTP_JWT_AUDIENCE`):** Verifies `ES256` (P-256) or `RS256` (`>= 2048`-bit) tokens locally using `node:crypto` pinned to the public key algorithm — rejecting `alg: "none"`, `HS*` confusion tokens, and JWTs lacking explicit `mikrotik:*` scopes (no `viewer` fallback), reading roles strictly from `mcp_role`/`mikrotik_role`, and enforcing `exp`/`nbf`/`iss`/`aud` with 30s skew. Exposes **RFC 9728** OAuth Protected Resource Metadata at `GET /.well-known/oauth-protected-resource`.
- **Legacy Single-Tenant Bearer (`MCP_HTTP_BEARER_TOKEN`):** Remains 100% supported (`>= 32` chars, `crypto.timingSafeEqual`, RFC 9110 case-insensitive `Bearer`, emits `WWW-Authenticate: Bearer` on `401`).
- **Pre-Parse Media-Type, IPv6 `/64` Batch Rate Limiting, OSHP Headers & Blocking ZAP CI:** Rejects non-JSON `Content-Type` pre-parse with `415 Unsupported Media Type`, enforces IPv6 `/64`-normalized atomic batch rate limits (`60` reads/min, `15` mutations/min, `Retry-After` on `429`), caps request bodies at `1 MiB` (`413` + `Connection: close`), emits full OWASP/RFC headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Allow: POST`), verifies against blocking OWASP ZAP 2.15 in PR CI (`make qa-zap`), and records symlink-safe append-only `0600` NDJSON audit logs (`MCP_HTTP_AUDIT_LOG_PATH`) with bounded queue and `.1` rotation.
- **Anti-XSS UI Widgets & Local-Only Compliance Export:** `mikrotik://ui/topology-l2` and `mikrotik://ui/cis-scorecard` enforce `base-uri 'none'; form-action 'none'` CSP and HTML-escape all untrusted router strings (`& < > " '`), while `mikrotik_export_compliance_sarif` and `mcp-mikrotik-rest export-compliance` write `0600` `.sarif`/`.json` **SARIF 2.1.0** / **RoSGrid Federation Bundle v1** files strictly locally with zero external push.
