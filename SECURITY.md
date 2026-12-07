# Security Policy & Zero-Trust Threat Model

`@sinfallas/mcp-mikrotik-rest` is designed under a **Zero-Trust, Read-Only-by-Default** posture for high-stakes ISP, Carrier, and Enterprise MikroTik RouterOS v7 networks.

---

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |
| `< 1.0` | No        |

---

## Security Controls Summary

### 1. Zero SSH / Zero Telnet / HTTPS-Only REST

- Exclusively communicates with MikroTik RouterOS `>= 7.13` via native HTTPS REST (`/rest/*`) over TLS 1.2+.
- Plaintext HTTP (`http://`), SSH, Telnet, WinBox, and legacy binary API transports are never used.
- Optional **TOFU SHA-256 certificate pinning** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) and private CA bundles (`MIKROTIK_CA_CERT_PATH` / `ca_cert_path`) with explicit TLS handshake timeouts (`ETIMEDOUT` teardown) and deterministic precedence (`tofu_pin > ca_bundle > insecure_lab > system_ca`) — never setting `NODE_TLS_REJECT_UNAUTHORIZED=0`.

### 2. Split-Credential Isolation

- Secrets are **never accepted via CLI arguments** (`--password`, `--token`, `--secret`, `--api-key` trigger an immediate exit code `2` before any server startup).
- Fleet inventory files (`.yaml`, `.yml`, `.json`) **hard-reject** plaintext `password` fields and accept only `password_env` references pointing to host environment variables.
- Fleet inventory files must have strict `0600` (owner-only) permissions on POSIX hosts.

### 3. Five-Barrier Read-Only REST Guard

Every read-only tool request passes through `src/mikrotik/readonlyGuard.ts`:

1. **Method allowlist:** only `GET` and `POST` to `/print` endpoints.
2. **Path normalization & traversal rejection:** rejects `..`, encoded slashes (`%2f`, `%5c`), control characters, and query injection.
3. **Sensitive path denylist:** blocks **34** sensitive/DoS paths including `/user`, `/certificate`, `/file`, `/snmp/community`, `/ip/ipsec/key`, `/ip/ipsec/installed-sa`, `/system/backup`, `/system/script`, `/system/scheduler`, `/system/console`, `/tool/fetch`, `/tool/bandwidth-test`, and `/tool/flood-ping`.
4. **Mutating verb denylist:** blocks **35** exact mutating REST verbs (including `wg-import` and `show-client-config`) and **12** mutating prefixes across any path segment (including `/add`, `/set`, `/remove`, `/reset`, `/reboot`, `/shutdown`, `/export`, `/import`, `/enable`, `/disable`, `/run`).
5. **Response size ceiling & anti-OOM caps:** caps every HTTP response stream at `5 MiB` and enforces `limit <= 100` across 9 high-cardinality tables (`NaN`-safe) to prevent router/host memory exhaustion.

### 4. Double-Lock Mutation Gate & Safe Mode 60s

Mutating operations (`mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_reconnect_pppoe_session`, `mikrotik_plan_poe_aware_upgrade` active check, and `mikrotik_diff_config` with `source="export_file"`) require **both**:

1. Global opt-in `MIKROTIK_ENABLE_MUTATIONS=true` (and no `--read-only` CLI flag), **and**
2. Per-router `allow_writes: true` in fleet inventory (defaults to `false`).

Planned changes execute inside deterministic **Safe Mode 60s**:

- Anchored to the router's local clock (`/rest/system/clock`), immune to host/router NTP skew.
- Schedules an automatic rollback task (`policy=read,write,policy,test`) before applying any mutation.
- Tags created records with `[mcp-sm:<planId>]` markers for deterministic rollback and blocks deletion of `dynamic=true` items.
- Uses single-use ephemeral proposals (`proposal_id` + 128-bit random `confirmation_code` verified with constant-time SHA-256 comparison, 5-minute / 300s TTL) and supports non-consuming `dry_run: true` previews.

### 5. Recursive Secret Redaction & Fail-Closed CIS Auditing

- All tool outputs, logs, and error payloads (including nested `err.cause` and DAG object graphs) pass through `src/security/redactor.ts`, masking **28** normalized secret key substrings (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `cak`, SNMP `community`, RADIUS secrets, tokens, JWTs, WireGuard keys, and URL credentials even when passwords contain `@`), preserving only BGP communities in Looking Glass and non-secret CIS policy metadata.
- The 36-directive CIS RouterOS v7 audit engine fails closed (`FAIL_CLOSED`) whenever RouterOS returns HTTP `403` or incomplete telemetry — it never reports `PASS` on missing evidence.
- Fleet CVE correlation (`src/services/cveMatcher.ts`) ships a **5-CVE NVD-verified RouterOS v7** offline catalog merged with paginated NIST NVD v2.0 queries (`cpeName`, `Primary` CVSS prioritization, `Rejected`/`negate` filtering, and 5-minute negative caching).

### 6. SSRF Guard & Hardened HTTP Transport

- External documentation, CVE, and version-check requests are strictly allowlisted to `https://manual.mikrotik.com` (max 1 controlled same-origin redirect), `https://services.nvd.nist.gov`, and `https://registry.npmjs.org` (`doctor`/`upgrade`), validating traversal before URL parsing, cancelling streams on `ResponseTooLargeError`, and blocking private/loopback/link-local/RFC1918/CGNAT/ULA/IPv4-mapped IPv6 addresses.
- Stateless Streamable HTTP (`POST /mcp`) binds to `MCP_HTTP_HOST` (`127.0.0.1` by default), evaluates IPv4/IPv6 CIDR allowlists (`MCP_HTTP_ALLOWED_CIDRS`, including embedded-IPv4 IPv6 like `::ffff:127.0.0.1` and `64:ff9b::192.0.2.1`) **before** route/method disclosure, selects the rightmost trusted proxy hop via `MCP_HTTP_TRUSTED_PROXY_HOPS` (default `1`, only when `MCP_HTTP_TRUST_PROXY=true`), requires a `>= 32`-character Bearer token compared with `crypto.timingSafeEqual` (case-insensitive RFC 9110 `Bearer`), rejects non-JSON `Content-Type` pre-parse with `415 Unsupported Media Type`, emits full RFC & OWASP security headers (`Referrer-Policy: no-referrer`, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Allow: POST`, `WWW-Authenticate: Bearer`, `Retry-After`), enforces atomic per-IP batch rate limits (`60` reads/min, `15` mutations/min), caps request bodies at `1 MiB` (`413` + `Connection: close`), enforces `headersTimeout`/`requestTimeout`, and records symlink-guarded `0600` NDJSON audit logs (`MCP_HTTP_AUDIT_LOG_PATH`) with `.1` rotation.

---

## Reporting a Vulnerability

Do **not** open public GitHub issues for security vulnerabilities.

Report suspected vulnerabilities privately via GitHub Security Advisories at:
`https://github.com/tecno-consultores/mcp-mikrotik-rest/security/advisories/new`

Include:

- Affected version and RouterOS version
- Reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

We acknowledge reports within 48 hours and coordinate a fix and advisory release prior to public disclosure.
