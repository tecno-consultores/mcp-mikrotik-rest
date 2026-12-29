# Security Policy & Zero-Trust Threat Model

`@sinfallas/mcp-mikrotik-rest` is designed under a **Zero-Trust, Read-Only-by-Default** posture for high-stakes ISP, Carrier, and Enterprise MikroTik RouterOS v7 networks.

---

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `3.x`   | Yes       |
| `< 3.0` | No        |

---

## Security Controls Summary

### 1. Zero SSH / Zero Telnet / HTTPS-Only REST & Circuit Breakers

- Exclusively communicates with MikroTik RouterOS `>= 7.13` via native HTTPS REST (`/rest/*`) over TLS 1.2+.
- Plaintext HTTP (`http://`), SSH, Telnet, WinBox, and legacy binary API transports are never used (preserving `ADR-0001`).
- Optional **TOFU SHA-256 certificate pinning** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) and private CA bundles (`MIKROTIK_CA_CERT_PATH` / `ca_cert_path`) with explicit TLS handshake timeouts (`ETIMEDOUT` teardown) and deterministic precedence (`tofu_pin > ca_bundle > insecure_lab > system_ca`) — never setting `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Per-router `RouterCircuitBreaker` (`CLOSED -> OPEN (30s) -> HALF_OPEN`) isolates unresponsive routers after 3 consecutive transport/5xx failures without tripping on client 4xx, `CLIENT_DISCONNECTED`, or security-guard rejections (client aborts release `HALF_OPEN` probes without marking success).

### 2. Split-Credential Isolation & Signed Baselines

- Secrets are **never accepted via CLI arguments** (**13** forbidden flags: `--password`, `--passwd`, `--pass`, `--pwd`, `--token`, `--bearer`, `--bearer-token`, `--http-bearer-token`, `--auth`, `--secret`, `--api-key`, `--apikey`, `--nvd-api-key` trigger an immediate exit code `2` before any server startup).
- Fleet inventory files (`.yaml`, `.yml`, `.json`) and HTTP RBAC files (`MCP_HTTP_SCOPED_TOKENS_FILE`) **hard-reject** plaintext `password` / `token` fields and accept only `password_env` / `token_env` references pointing to host environment variables (opened with `O_NOFOLLOW` + `fstat`, rejecting group/world-writable `0o022` modes on PEM/CA keys).
- Inventory, RBAC, golden snapshot (`save_golden_snapshot`), and compliance export (`output_file`, restricted strictly to `.sarif`/`.json` extensions) paths enforce strict Zero-Trust write gates (`0600` owner-only permissions on POSIX hosts, symlink rejection unless explicit `MIKROTIK_ALLOW_SYMLINKS=true` is armed separately from `MIKROTIK_SKIP_PERMS_CHECK`, atomic `O_NOFOLLOW`/`O_EXCL` `0600` writes, and canonical `realpath` confinement to `MIKROTIK_BASELINES_DIR` / workspace root).
- Golden baselines in `mikrotik_diff_config` support cryptographic integrity verification via `.sha256` / `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) and optional detached **Ed25519** signatures (`<baseline>.sig` verified with `MIKROTIK_BASELINE_PUBKEY_PATH` via native `node:crypto`, failing closed with `BASELINE_SIGNATURE_INVALID` on missing or invalid signatures). Saving a golden snapshot (`save_golden_snapshot: true`) fails closed unless `allow_writes: true` is set on the target router, rejects partial snapshots (`# unavailable`) without `allow_partial_snapshot: true`, and refuses overwriting a signed baseline (`.sig`) without `force_overwrite_signed: true`.

### 3. Five-Barrier Read-Only REST Guard

Every read-only tool request passes through `src/mikrotik/readonlyGuard.ts`:

1. **Method allowlist:** only `GET` and `POST` to `/print` endpoints.
2. **Path normalization & traversal rejection:** rejects `..`, encoded slashes (`%2f`, `%5c`), control characters, and query injection.
3. **Sensitive path denylist:** blocks **41** sensitive/DoS paths including `/user`, `/user-manager`, `/certificate`, `/file`, `/snmp/community`, `/container/envs`, `/ip/ipsec/key`, `/ip/ipsec/identity`, `/ip/ipsec/installed-sa`, `/ppp/secret`, `/radius`, `/ip/hotspot/user`, `/interface/wifi/security`, `/interface/wireless/security-profiles`, `/system/backup`, `/system/script`, `/system/scheduler`, `/system/console`, `/console`, `/tool/fetch`, `/tool/bandwidth-test`, and `/tool/flood-ping`. (Dedicated `/certificate` lifecycle audits and `/rest/console/inspect` schema lookups use strict read-only `.proplist` / `syntax` endpoints and never leak private keys or expose `/console` to generic queries.)
4. **Mutating verb denylist:** blocks **44** exact mutating REST verbs (including `wg-import`, `show-client-config`, `move`, `unset`, `delete`, `create`, `restore`, `power-cycle`, `blink`, `comment`, `wol`) and **12** mutating prefixes across any path segment (including `/add`, `/set`, `/remove`, `/reset`, `/reboot`, `/shutdown`, `/export`, `/import`, `/enable`, `/disable`, `/run`).
5. **Response size ceiling & anti-OOM caps:** caps every HTTP response stream at `5 MiB` and enforces `limit <= 100` across **13** high-cardinality tables (`NaN`-safe, requiring explicit `filters` on `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, and `ipv6/firewall/connection`), plus `offset` pagination and `compact: true` volatile-counter stripping.

### 4. Double-Lock Multi-Step Safe Mode 60s & Adaptive Human-in-the-Loop Approval

Mutating operations (**4** guarded mutation tools: `mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_plan_cis_remediation`, `mikrotik_reconnect_pppoe_session`, plus conditional-write options on `mikrotik_diff_config`, `mikrotik_export_compliance_sarif`, and `mikrotik_plan_poe_aware_upgrade` — all marked `readOnlyHint: false`) require **both**:

1. Global opt-in `MIKROTIK_ENABLE_MUTATIONS=true` (and no `--read-only` CLI flag), **and**
2. Per-router `allow_writes: true` in fleet inventory (defaults to `false`).

Planned changes (classic single-step, multi-step `1..10` ops, **9** typed blueprints including `remote_syslog_siem`, or dual-scope CIS auto-remediation) execute inside deterministic **Safe Mode 60s** (`safemode_seconds: 10..300`, default `60`):

- Permanently blocks **24** destructive menus (`DESTRUCTIVE_MUTATION_DENYLIST`, including `/container`, `/system/console`, `/system/clock`, `/system/routerboard/settings`, `/tool/fetch`, `/tool/e-mail`, `/tool/sms`) and **14** explicit script-payload attributes (`FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` + `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/`), suppresses sensitive attribute values in rollback scripts, and serializes mutations per `router_id` via an async mutex.
- **RouterOS Account Segregation (`mcp-cis` vs `mcp-rw`):** Keep read-only CIS audit accounts (`mcp-cis`, `policy` without `write`) strictly segregated from opt-in write accounts (`mcp-rw`, `write + policy` required for `/system/scheduler` rollback on writable routers only), as RouterOS grants scheduler/policy capabilities whenever `write + policy` are combined.
- Anchored to the router's local clock (`/rest/system/clock`), immune to host/router NTP skew, with cleanup/disarm/LIFO compensation calls shielded via `runWithoutRequestAbortSignal`.
- Wraps every inverse rollback command in `:do { <undo_cmd> } on-error={}` in strict **LIFO** order (`step N .. step 1`), followed unconditionally by `/system/scheduler remove [find name="..."]`, so partial batch errors never abort earlier rollbacks or scheduler self-cleanup.
- Preserves exact rule order on ordered chains (`ip/firewall/{filter,nat,mangle,raw}`, `ipv6/firewall/*`, `routing/filter/rule`, `queue/simple`) via ascending multi-DELETE restoration with idempotent nested `:if` candidate `place-before=*NEXT_ID` anchors, tags created items with `[mcp-sm:<planId>]` (or `name=`/`prefix~=` for `system/logging*`), and blocks deletion of `dynamic=true` items.
- Performs active **LIFO REST compensation** if step `K` fails with HTTP `4xx` while reachable, supports `AbortSignal` cancellation, detects `SAFE_MODE_ALREADY_REVERTED` when the router rollback scheduler already fired, and supports optional `verify_ping_target` (`/rest/ping` probe) alongside `GET /rest/system/identity` before disarming the rollback scheduler.
- Uses single-use ephemeral proposals (`proposal_id` + 128-bit random `confirmation_code` verified with constant-time SHA-256 comparison, 5-minute / 300s TTL, bound strictly to the planning `principal_id` with `PROPOSAL_PRINCIPAL_MISMATCH` protection), non-consuming `dry_run: true` previews, and adaptive **`MIKROTIK_APPROVAL_MODE`** (`auto` | `elicitation-required` | `code-only`): enforces interactive MCP `elicitation/create` UI confirmation when negotiated over `stdio`, falling back cleanly to `confirmation_code` on stateless HTTP (`POST /mcp`) without blocking, while `elicitation-required` fails closed with `ELICITATION_UNAVAILABLE_ON_TRANSPORT` on transports without elicitation.

### 5. Recursive Secret Redaction, Anti-XSS UI Widgets, Fail-Closed CIS & Zero-Secret OTLP/SARIF

- All tool outputs, resources, logs (redacted **before** `search_text` filtering to prevent secret-existence oracles), compliance exports, OTLP spans, and error payloads (including nested `err.cause` and DAG object graphs) pass through `src/security/redactor.ts`, masking **27** normalized secret key substrings plus **5** bounded secret tokens (`cak`, `cookie`, `set_cookie`, `pass`, `passwd`) (with `camelCase -> snake_case` normalization, `Buffer`/`Uint8Array` masking, PEM private keys, `Cookie`/`Set-Cookie`, and generic `<scheme>://` URL credentials even when passwords contain `@`), preserving only BGP communities in Looking Glass and non-secret CIS policy metadata.
- Interactive UI widget resources (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) enforce a strict SHA-256 CSP (`default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-...'`) and HTML/SVG entity escaping (`& < > " '`) on every router-originated string (`identity`, `comment`, `neighbor`, `certificate name`, rule text) to prevent stored XSS, validated in headless Chromium + `axe-core` including `iframe sandbox="allow-scripts"`.
- The 36-directive CIS RouterOS v7 audit engine fails closed (`FAIL_CLOSED`) whenever RouterOS returns HTTP `403` or errors on `/certificate/print` (`CIS-1.05`) or `/routing/bgp/template` (`CIS-2.05`/`2.06`), marks TLS services referencing absent certificates as `FAIL`, and `mikrotik_plan_cis_remediation` unconditionally routes protected menus (`user`, `certificate`, `routerboard`, `ip/ssh`) into `manual_only_directives`.
- Fleet compliance exports (`mikrotik_export_compliance_sarif` and CLI `export-compliance`, exiting `2` under `--fail-on-critical` when any router is `offline`/`error`/`FAIL_CLOSED`) write **SARIF 2.1.0** or **RoSGrid Federation Bundle v1** strictly locally (`0600`, `.sarif`/`.json` only, SHA-256 digest) with **zero outbound HTTP push** to external backends.
- Optional OpenTelemetry OTLP/HTTP export (`MCP_OTLP_ENDPOINT`, HTTPS or loopback only, DNS IP validated via `src/security/ipCidr.ts`) enforces a strict **21-key** attribute allowlist (`OTLP_ALLOWED_ATTRIBUTE_KEYS`), `AsyncLocalStorage` + W3C `traceparent` trace propagation, bounded 256-span queue with `droppedSpans` telemetry, and `redactSecrets()`.

### 6. SSRF Guard, Hardened HTTP Transport, Multi-Operator RBAC & Local JWT

- External documentation, CVE, and version-check requests are strictly allowlisted to `https://manual.mikrotik.com` (max 1 controlled same-origin redirect), `https://services.nvd.nist.gov`, and `https://registry.npmjs.org` (`doctor`/`upgrade`), unconditionally cut off when `MIKROTIK_OFFLINE=true` (or `1`), validating traversal before URL parsing, checking DNS-resolved IPs via shared `src/security/ipCidr.ts` with streaming-safe DNS-pinned `undici` agents, cancelling streams on `ResponseTooLargeError` / 3xx redirects, and blocking private/loopback/link-local/RFC1918/CGNAT/ULA/NAT64/6to4/Teredo/IPv4-compatible/IPv4-mapped IPv6 addresses.
- Stateless Streamable HTTP (`POST /mcp` plus lightweight `GET`/`HEAD /healthz` restricted to `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` with a dedicated rate limit and excluded from OTLP traces) binds to `MCP_HTTP_HOST` (`127.0.0.1` by default), evaluates IPv4/IPv6 CIDR allowlists (`MCP_HTTP_ALLOWED_CIDRS` via `src/security/ipCidr.ts`) **before** route/method disclosure, rejects untrusted browser `Origin` headers with HTTP `403`, requires `MCP_HTTP_TRUSTED_PROXY_CIDRS` when `MCP_HTTP_TRUST_PROXY=true` (ignoring untrusted peer `X-Forwarded-For`/`X-Forwarded-Proto`), requires `MCP_HTTP_PUBLIC_URL` or `MCP_HTTP_ALLOWED_HOSTS` on non-loopback binds or behind proxies (blocking DNS-rebinding and RFC 9728 Host Header Poisoning), and supports three authentication modes:
  1. **Multi-operator `0600` RBAC (`MCP_HTTP_SCOPED_TOKENS_FILE`)**: `token_env`-only secrets mapped to readable `principal_id`, `role` (`viewer` | `operator` | `secops` | `admin`, enforcing strict role-to-scope consistency across all 4 roles), `scopes`, `toolset_profile`, `allowed_roles`, and `allowed_tags`.
  2. **Local asymmetric JWT (`MCP_HTTP_JWT_PUBKEY_PATH` + mandatory `MCP_HTTP_JWT_ISSUER` & `MCP_HTTP_JWT_AUDIENCE`)**: verifies `ES256` (P-256) or `RS256` (`>= 2048`-bit) signatures locally via `node:crypto` pinned to the loaded public key type — unconditionally rejecting `alg: "none"`, symmetric `HS*` algorithm-confusion attacks, role/scope contradictions across all 4 roles, and JWTs lacking explicit `mikrotik:*` scopes (no `viewer` fallback), reading roles solely from namespaced `mcp_role`/`mikrotik_role` claims, enforcing `exp`/`nbf`/`iss`/`aud` with 30s clock skew — and publishes absolute **RFC 9728** metadata at `GET /.well-known/oauth-protected-resource`.
  3. **Legacy single-tenant Bearer (`MCP_HTTP_BEARER_TOKEN`)**: `>= 32`-character token (failing closed with `RbacConfigError` if shorter or containing control chars) compared with `crypto.timingSafeEqual` (case-insensitive RFC 9110 `Bearer`).
- Rejects non-JSON `Content-Type` pre-parse with `415 Unsupported Media Type`, emits full RFC & OWASP security headers (`Referrer-Policy: no-referrer`, `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Allow: POST`, `WWW-Authenticate`, `Retry-After`), enforces pre-auth + post-auth IPv6 `/64`-normalized composite atomic batch rate limits (`60` reads/min, `15` mutations/min), caps request bodies (including chunked streams) at `1 MiB` (`413` + `Connection: close`), enforces Slowloris `headersTimeout`/`connectionsCheckingInterval`, graceful `SIGTERM` drain (`4500ms` HTTP drain / `5000ms` CLI grace + audit/OTLP flush), and per-request `504` timeout (`MCP_HTTP_REQUEST_TIMEOUT_MS`), and records symlink-guarded append-only `0600` NDJSON audit logs (`MCP_HTTP_AUDIT_LOG_PATH`, `MCP_HTTP_AUDIT_MAX_BYTES`) with bounded pending queue, `principal_id` attribution, and `.1` rotation.
- **Supply-Chain, Blocking OWASP ZAP CI & Offline CycloneDX 1.5 SBOM:** Releases publish exclusively to `npmjs` + Official MCP Registry (`server.json` declares strictly 1 `npm` package; local `Dockerfile` is self-build only), verified with blocking OWASP ZAP 2.15 in PR CI (`make qa-zap`, including parameterized `tools/call` probes), real `$0` offline Promptfoo policy evals (`ai-evals/mcpOfflineProvider.mjs`), `pnpm audit --prod --audit-level=high`, Trivy FS IaC/secret scans (covering `scripts/` and all tracked `.env*`), and deterministic offline `reports/sbom.cdx.json` (`make qa-sbom`).

---

## Security Documentation & Architecture Decision Records

- [docs/SAFE_MODE_AND_SECURITY.md](docs/SAFE_MODE_AND_SECURITY.md) — Detailed 5-barrier read-only guard, 36-directive CIS benchmark, and Safe Mode 60s lifecycle.
- [ADR-0001: REST-Only Zero-SSH Architecture](docs/adr/0001-rest-only-zero-ssh-architecture.md)
- [ADR-0002: Safe Mode 60s Scheduler Rollback](docs/adr/0002-safemode-scheduler-rollback.md)
- [ADR-0003: Dual-Mode Configuration Diff](docs/adr/0003-dual-mode-config-diff.md)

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
