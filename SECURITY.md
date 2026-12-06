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
- Optional **TOFU SHA-256 certificate pinning** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) lets operators pin self-signed RouterOS certificates without globally disabling TLS verification.

### 2. Split-Credential Isolation

- Secrets are **never accepted via CLI arguments** (`--password`, `--token`, `--secret`, `--api-key` trigger an immediate exit code `2` before any server startup).
- Fleet inventory files (`.yaml`, `.yml`, `.json`) **hard-reject** plaintext `password` fields and accept only `password_env` references pointing to host environment variables.
- Fleet inventory files must have strict `0600` (owner-only) permissions on POSIX hosts.

### 3. Five-Barrier Read-Only REST Guard

Every read-only tool request passes through `src/mikrotik/readonlyGuard.ts`:

1. **Method allowlist:** only `GET` and `POST` to `/print` endpoints.
2. **Path normalization & traversal rejection:** rejects `..`, encoded slashes (`%2f`, `%5c`), control characters, and query injection.
3. **Sensitive path denylist:** blocks 32 sensitive/DoS paths including `/user`, `/certificate`, `/file`, `/snmp/community`, `/ip/ipsec/key`, `/system/backup`, `/system/script`, `/system/scheduler`, `/tool/fetch`, `/tool/bandwidth-test`, and `/tool/flood-ping`.
4. **Mutating verb denylist:** blocks 33 exact mutating REST verbs and 12 mutating prefixes across any path segment (including `/add`, `/set`, `/remove`, `/reset`, `/reboot`, `/shutdown`, `/export`, `/import`, `/enable`, `/disable`, `/run`).
5. **Response size ceiling:** caps every HTTP response stream at `5 MiB` to prevent router/host memory exhaustion.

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

- All tool outputs, logs, and error payloads pass through `src/security/redactor.ts`, masking passwords, pre-shared keys, private keys, SNMP community strings, RADIUS secrets, tokens, and WireGuard keys (preserving only BGP communities for `mikrotik_query_bgp_looking_glass`).
- The 36-directive CIS RouterOS v7 audit engine fails closed (`FAIL_CLOSED`) whenever RouterOS returns HTTP `403` or incomplete telemetry — it never reports `PASS` on missing evidence.

### 6. SSRF Guard & Hardened HTTP Transport

- External documentation and CVE requests are strictly allowlisted to `https://manual.mikrotik.com` and `https://services.nvd.nist.gov`, resolving DNS and blocking private/loopback/link-local/RFC1918/CGNAT/ULA/IPv4-mapped IPv6 addresses.
- Stateless Streamable HTTP (`POST /mcp`) binds to `MCP_HTTP_HOST` (`127.0.0.1` by default), requires a `>= 32`-character Bearer token compared with `crypto.timingSafeEqual`, enforces IPv4/IPv6 CIDR allowlists (`MCP_HTTP_ALLOWED_CIDRS`), ignores `X-Forwarded-For` unless `MCP_HTTP_TRUST_PROXY=true`, enforces per-IP read/mutation rate limits, caps request bodies at `1 MiB`, and records NDJSON audit logs (`MCP_HTTP_AUDIT_LOG_PATH`) with `.1` rotation.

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
