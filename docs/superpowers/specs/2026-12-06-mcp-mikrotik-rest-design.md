# Design Document: `@sinfallas/mcp-mikrotik-rest`

> **Historical Specification (`v1.0.0`):** This document captures the initial v1.0.0 architecture design baseline (2026-12-06). For current `v1.2.0` contracts (34 denylisted paths, 28 secret substrings, 5 verified NVD RouterOS v7 CVEs, HTTP RFC headers & `MCP_HTTP_TRUSTED_PROXY_HOPS`, RouterOS v7 semantics, and 13-layer QA-11X Enterprise pyramid), refer to [`README.md`](../../../README.md), [`SECURITY.md`](../../../SECURITY.md), [`TESTING.md`](../../../TESTING.md), and [`docs/TOOLS_REFERENCE.md`](../../TOOLS_REFERENCE.md).

- **Date:** 2026-12-06
- **Package:** `@sinfallas/mcp-mikrotik-rest` (CLI binary: `mcp-mikrotik-rest`)
- **License:** `MIT`
- **Repository:** `https://github.com/tecno-consultores/mcp-mikrotik-rest`
- **QA Standard:** QA-11X v3.17 — **Tier `enterprise`**
- **Protocol:** Model Context Protocol (MCP) `2025-03-26` via `@modelcontextprotocol/sdk` v1.x

---

## 1. Intent and Why

NOC engineers, ISPs, and NetOps teams operating MikroTik RouterOS v7.13+ fleets need AI assistants (Claude Desktop, Claude Code, Antigravity, Cursor, Windsurf, Cline, Zed, Codex CLI, Hermes Agent) to inspect hardware health, optical links, routing protocols, security posture, and logs—and optionally perform strictly guarded configuration changes—without exposing SSH, legacy binary API ports (`8728`/`8729`), plaintext router passwords, or external database/cache infrastructure.

`@sinfallas/mcp-mikrotik-rest` is a **100% standalone, zero-trust Node.js/TypeScript MCP server** published to `npmjs` (`npx -y @sinfallas/mcp-mikrotik-rest`) that communicates **exclusively** over MikroTik RouterOS v7.13+ native HTTPS REST API (`/rest/*`) with zero external backend, zero PostgreSQL, and zero Redis/KeyDB.

---

## 2. Goals, Non-Goals, and Anti-Goals

### 2.1 Goals
- **Complete 25-tool MCP surface (MCP `2025-03-26`):** 21 read-only diagnostic/audit/grounding tools + 4 opt-in fail-closed mutation tools, all declaring explicit MCP `TOOL_ANNOTATIONS` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and returning dual `content` + `structuredContent` payloads.
- **10 NOC SOP Prompts & 3 Read-Only Resources (`mikrotik://`):** Argument-sanitized operational playbooks and an embedded `< 20 KB` `assets/SKILL.md` operational skill installable globally or per-workspace via CLI.
- **Dual Transport:** `stdio` (default for desktop/IDE MCP hosts, with `QA-CLI-TTY-01` anti-hang on interactive TTY) and optional Stateless Streamable HTTP (`--transport http`) with Bearer auth, CIDR allowlist, in-memory rate limiting, and structured audit logging.
- **Production MCP Lifecycle CLI (8 Subcommands):** `serve`, `doctor` (router checks + `npx` stale cache & IDE/skill drift detection + on-demand npmjs update check), `init-inventory`, `install-skill` (`--target auto|all|workspace|...` with version stamp & symlink protection), `mcp-config` (`--print` / `--install` across 21+ MCP clients with `0600` atomic backups, `--pin-version` vs `--latest`, plus `print-config` alias), `upgrade` (prunes stale `~/.npm/_npx/*` caches + re-syncs bundled skill + IDE reload notice), `uninstall` (cleanly removes IDE entries & installed skill copies without touching router inventories), and `completion` (`bash | zsh | fish`) driven by a single declarative `commandCatalog.ts`.
- **Single-Router & Fleet Inventory:** Environment-variable quick mode and JSON/YAML multi-router fleet inventory (`MIKROTIK_INVENTORY_FILE`) with POSIX `0600` permission enforcement, `password_env` split-credential isolation, TOFU SHA-256 certificate pinning, and per-router `allow_writes` gating.
- **Deterministic Safe Mode 60s:** Two-phase (`plan -> apply`) change workflow with router-clock-synchronized `/system/scheduler` Dead Man's Switch rollback and strict RouterOS CLI escaping.
- **Multi-Ecosystem Distribution:** Official MCP Registry manifest (`server.json` + `"mcpName"`), Claude Code plugin (`.claude-plugin/plugin.json` + `marketplace.json`), Gemini CLI extension (`gemini-extension.json`), `.npmrc` (`ignore-scripts=true`, `engine-strict=true`), CI OIDC `publish.yml`, and autonomous Rule-Zero Docker publisher `scripts/publicar-mcp.sh` (`--dry-run`, `--otp`, `--registry`).
- **QA-11X Tier `enterprise` Certification:** Ephemeral non-root Docker QA (`Rule Zero`), `>= 95%` lines/statements/branches/functions coverage, `CC <= 5`, Stryker `MSI >= 80%`, ESLint (`security` + `sonarjs`, `--max-warnings 0`), strict TypeScript, Trivy FS, Graphify AST topological checks (`.agents/boundaries.json`), FINOS CALM architecture (`architecture/mcp-mikrotik-rest.calm.json`), ADRs (`docs/adr/`), and `npm publish --provenance` readiness.
- **Fresh English Public Documentation:** Brand-new `README.md` (English), `CHANGELOG.md`, `TESTING.md`, `SECURITY.md`, `ROADMAP.md`, `.github/CODEOWNERS`, and `assets/SKILL.md`.

### 2.2 Non-Goals
- Supporting MikroTik RouterOS v6, SSH scraping, Telnet, WinBox, or legacy binary API (`8728`/`8729`).
- Requiring any external database, cache daemon, or centralized web console.
- Building a browser UI or persistent background OS service/daemon.
- Automatically pushing commits to GitHub or publishing to `npmjs` during local implementation (`QA-GIT-GATE-01`).

### 2.3 Anti-Goals (Failure Conditions Even If Features Work)
- Any password, `Authorization` header, Bearer token, private key, or secret leaking into `stdout`, `stderr`, tool output, error messages, or config diffs.
- Any non-JSON-RPC byte written to `stdout` in `stdio` transport mode.
- Setting `NODE_TLS_REJECT_UNAUTHORIZED=0` anywhere in process/runtime code.
- Listing or executing any mutating tool when `MIKROTIK_ENABLE_MUTATIONS=false` (default), `--read-only` is set, or `router.allow_writes !== true` in fleet mode.
- Unbounded queries against high-cardinality RouterOS tables causing router CPU/RAM spikes or client OOM.
- Bare CLI invocation hanging indefinitely in an interactive user terminal (`QA-CLI-TTY-01`).

---

## 3. Technical Constraints & Runtime

- **Runtime:** Node.js `>= 20.19.0` (LTS 20 / 22 / 24).
- **Language & Compiler:** TypeScript `5.x`, ESM (`"type": "module"`), `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `verbatimModuleSyntax: true`.
- **Package Manager & Lockfile:** `npm` with committed `package-lock.json`; Docker/CI builds use `npm ci --ignore-scripts` (`QA-DOCKER-LOCK-01`).
- **Production Dependencies (Zero Native C++ Addons):**
  - `@modelcontextprotocol/sdk` (v1.x, MCP `2025-03-26`)
  - `zod` (strict runtime validation)
  - `undici` (keep-alive HTTPS connection pooling, tiered timeouts, custom TLS/TOFU)
  - `yaml` (pure-JS YAML parser/serializer for `MIKROTIK_INVENTORY_FILE` and `print-config --client hermes`)
  - Optional: lightweight pure-JS unified diff (`diff` or a small internal Myers/line-diff helper if it keeps `CC <= 5`).
- **Package Manifest (`package.json`) & Supply-Chain Hardening (`.npmrc`):**
  - `"name": "@sinfallas/mcp-mikrotik-rest"`
  - `"mcpName": "io.github.tecno-consultores/mcp-mikrotik-rest"` (Official MCP Registry verification key)
  - `"license": "MIT"`
  - `"bin": { "mcp-mikrotik-rest": "./dist/cli.js" }`
  - `"files": ["dist", "assets/SKILL.md", "README.md", "LICENSE", "CHANGELOG.md"]`
  - `"engines": { "node": ">=20.19.0" }`
  - `"publishConfig": { "access": "public", "provenance": true }`
  - `.npmrc` committed with `ignore-scripts=true`, `engine-strict=true`, `fund=false`.
  - *Note on `exactOptionalPropertyTypes` + Zod:* keep `exactOptionalPropertyTypes: true` in `tsconfig.json` and normalize optional fields cleanly at the Zod/service boundary (omitting `undefined` keys via typed helpers so there is zero `any` or type-suppression debt).
- **Repository Hygiene:** `implementacion.md` (working Spanish specification) will be excluded from the public English repository (via `.gitignore` or removal after design approval).

---

## 4. Architectural Approaches Considered & Selection

### Approach A (Selected): Strict Layered Architecture with Pure Functional Core & Cohesive Sub-Modules
- Follows the horizontal layer topology (`config`, `utils`, `security` -> `mikrotik` -> `services` -> `mcp` -> `server`, `cli`), statically verified by `.agents/boundaries.json`, Graphify `verify_topological_health.py`, and FINOS CALM (`architecture/mcp-mikrotik-rest.calm.json`).
- Decomposes naturally large domains (`cisAudit`, `diagnostics`, `tools`, `prompts`, `mockRouterOsServer`) into small, single-responsibility sub-modules under dedicated folders (e.g., `src/services/cis/{catalog,rulesBase,rulesIsp,rulesCorp,evaluator}.ts`, `src/services/diagnostics/{health,sfp,l1,probes,profile,conntrack,isp}.ts`, `src/mcp/tools/{inventory,diagnostics,routing,security,mutations,schemas}.ts`) re-exported via thin barrel modules (`cisAudit.ts`, `diagnostics.ts`, `tools.ts`).
- **Trade-offs:** More small files than a flat layout, in exchange for guaranteeing `CC <= 5` and cognitive complexity `<= 5`, avoiding Graphify god-node alerts, isolating pure logic for `>= 95%` branch coverage, and keeping Stryker mutation testing (`MSI >= 80%`) fast and deterministic.

### Approach B (Rejected): Literal Flat Single-File Modules
- Places all 36 CIS rules in one `cisAudit.ts`, all 8 diagnostic workflows in one `diagnostics.ts`, and all 25 tool schemas/handlers in one `tools.ts`.
- **Why rejected:** Files grow to 600–1,200+ lines, triggering god-module warnings in topological audits, making `CC <= 5` brittle and slowing Stryker mutation runs significantly.

### Approach C (Rejected): Vertical Feature Slices with Dynamic Auto-Registry
- Groups tool schema, service, REST call, and tests together per feature folder.
- **Why rejected:** Conflicts with the clean horizontal security-boundary enforcement (`mcp` never talks directly to `undici`/credentials; `security` has zero upward dependencies) required by `.agents/boundaries.json` and FINOS CALM.

---

## 5. System Architecture & Layer Contracts

```text
Layer 0 (Foundation — zero internal deps):   src/utils/*, src/security/redactor.ts, src/security/ssrfGuard.ts
Layer 1 (Config & Auth):                     src/config/*, src/security/httpAuth.ts
Layer 2 (RouterOS v7 REST & Guards):         src/mikrotik/* (client, normalizers, readonlyGuard, safeMode)
Layer 3 (Domain Services):                   src/services/* (cis/, diagnostics/, routing, topology, configDiff, cveMatcher, docsGrounding, mutationPlanner)
Layer 4 (MCP Protocol Adapters):             src/mcp/* (tools/, prompts/, resources)
Layer 5 (Composition & Entrypoints):         src/server.ts, src/cli.ts
```

Forbidden dependency edges (enforced in `.agents/boundaries.json` and CALM):
- Lower layers MUST NEVER import from higher layers (`security`/`config`/`utils` cannot import `mikrotik`/`services`/`mcp`; `mikrotik` cannot import `services`/`mcp`; `services` cannot import `mcp`/`server`/`cli`).
- Zero circular dependencies (3-color DFS gate).

### 5.1 Configuration, Inventory & Split-Credential Isolation (`src/config/`)
1. **Single-Router Mode (Environment Variables):**
   - `MIKROTIK_HOST` (hostname, IP, or `https://host[:port]` URL; rejects `http://` or non-HTTPS schemes)
   - `MIKROTIK_PORT` (integer `1..65535`, default `443`; ignored only if explicit port is already embedded in `MIKROTIK_HOST` URL—if both are set and conflict, fail-closed on startup)
   - `MIKROTIK_USERNAME` (non-empty string, no NUL)
   - `MIKROTIK_PASSWORD` (non-empty string, stored only in process memory inside credential resolver, never serialized into router metadata)
   - `MIKROTIK_ROUTER_ID` (slug `^[a-z0-9][a-z0-9_-]{0,63}$`, default `default`)
   - `MIKROTIK_ROLE` (`EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP`, default `CORP`)
   - `MIKROTIK_TLS_FINGERPRINT_SHA256` (optional 64-hex SHA-256 fingerprint, colons allowed & normalized)
   - `MIKROTIK_CA_CERT_PATH` (optional PEM file path)
   - `MIKROTIK_ALLOW_INSECURE_TLS` (`"true" | "false"`, default `false`; strict parser, rejects arbitrary strings)
2. **Fleet Mode (`MIKROTIK_INVENTORY_FILE` in `.json`, `.yaml`, or `.yml`):**
   - POSIX permission check via `fs.stat`: reject if `(stat.mode & 0o077) !== 0` (group/world readable or writable) unless `MIKROTIK_SKIP_PERMS_CHECK=true` is explicitly set in test environments.
   - Schema per entry in `routers[]`:
     - `router_id` (unique stable slug)
     - `name` (human display name)
     - `host` (hostname/IP or `https://...`)
     - `port` (optional integer `1..65535`, default `443`)
     - `username` (string)
     - `password_env` (env var name `^[A-Z_][A-Z0-9_]*$`; plaintext `password` field in inventory file is **strictly rejected** by Zod schema!)
     - `role` (`EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP`)
     - `tags` (`string[]`, default `[]`)
     - `tls_fingerprint_sha256` (optional SHA-256 TOFU fingerprint)
     - `ca_cert_path` (optional PEM path)
     - `allow_insecure_tls` (optional boolean, default `false`)
     - `golden_rsc_path` (optional path relative to `MIKROTIK_BASELINES_DIR` or validated under it)
     - `allow_writes` (optional boolean, **default `false`** in fleet mode)
   - Compatibility: if both `MIKROTIK_INVENTORY_FILE` and `MIKROTIK_HOST` are configured, `MIKROTIK_INVENTORY_FILE` takes precedence (or merges if single-router `router_id` does not collide; if `MIKROTIK_INVENTORY_FILE` is set, single-router env vars are ignored with an informational `stderr` notice so behavior is unambiguous).
3. **Global Security & Operational Env Vars:**
   - `MIKROTIK_ENABLE_MUTATIONS` (strict boolean `"true"|"false"`, default `false`)
   - `MIKROTIK_BASELINES_DIR` (optional root directory for `mikrotik_diff_config` baseline/golden files)
   - `NVD_API_KEY` (optional NIST NVD v2.0 API key sent via `apiKey` header, redacted everywhere)
   - `LOG_LEVEL` (`error | warn | info | debug`, default `info`, strictly to `stderr`)
4. **Double-Lock Write Gate:**
   - Global gate: `MIKROTIK_ENABLE_MUTATIONS === true` AND `--read-only` CLI flag NOT passed.
   - Fleet per-router gate: in fleet mode, target router MUST ALSO have `allow_writes === true` (default `false`). In single-router env mode, global gate authorizes that single router.
5. **No Secret CLI Flags:**
   - Reject `--password`, `--token`, `--secret`, `--api-key` flags in `cli.ts` with exit code `2` and guidance to use environment variables.

### 5.2 RouterOS v7 REST Client (`src/mikrotik/client.ts`)
- Built on `undici` (`Pool` per router with Keep-Alive reuse) and Node `tls`/`crypto`.
- **Tiered Timeouts:** `connect: 5_000 ms`, `standard: 15_000 ms`, `diagnostic: 35_000 ms` (for 360/Torch/profile/export).
- **Anti-OOM Body Cap:** Streams response chunks and aborts immediately if payload exceeds `5 MiB` (`5 * 1024 * 1024` bytes), returning a structured `RESPONSE_TOO_LARGE` error.
- **TLS & TOFU SHA-256 Pinning:**
  - Enforces HTTPS (`/rest/*`) unconditionally.
  - Loads custom CA PEM when `ca_cert_path` is provided.
  - When `tls_fingerprint_sha256` is configured, verifies `peerCertificate.fingerprint256` inside TLS socket / `checkServerIdentity` (constant-time comparison against normalized SHA-256 hex); mismatches fail closed with `TLS_PIN_MISMATCH` without falling back. Note: when `tls_fingerprint_sha256` is set for a self-signed router cert without a CA, the client validates the exact pinned leaf SHA-256 fingerprint directly on the TLS handshake (`rejectUnauthorized: false` strictly paired with mandatory fingerprint assertion in `checkServerIdentity` / socket verification, NEVER global `NODE_TLS_REJECT_UNAUTHORIZED=0`).
  - Only allows unverified TLS when `allow_insecure_tls === true` for that router, emitting a `WARN` to `stderr`.
- **CHR / Hardware-Missing Graceful Degradation:**
  - When RouterOS returns HTTP `400` or `404` on hardware-dependent endpoints (`/rest/interface/ethernet/poe`, `/rest/interface/wifi`, `/rest/system/routerboard/settings`, `/rest/system/routerboard`, `/rest/system/health`, `/rest/interface/ethernet/monitor` DDM fields), returns `{ supported: false, reason: "UNSUPPORTED_ON_HARDWARE" }` without aborting composite tools.
- **RouterOS v7 REST Conventions:**
  - Filtered reads use `POST /rest/<menu>/print` with `.proplist` and `.query` (RPN filter arrays).
  - Singleton updates use `POST /rest/<menu>/set` (canonical singleton registry: `ip/dns`, `system/identity`, `system/clock`, `snmp`, `system/ntp/client`, `ip/cloud`, `ip/smb`, `ip/upnp`, `tool/mac-server`, `tool/mac-server/mac-winbox`, `tool/mac-server/ping`, `ip/firewall/connection/tracking`, `ip/settings`, `ipv6/settings`).

### 5.3 Universal Read-Only Guard (`src/mikrotik/readonlyGuard.ts`) & Trust-Boundary Split
- **Trust-Boundary Scope:** Barriers 2–4 (32-path denylist, mutating verb blocker, 100-row table cap) strictly govern the arbitrary-path tool `mikrotik_query_readonly`. Internal domain services (`cisAudit`, `configDiff`, `safeMode`, `poeUpgrade`, `diagnostics/conntrack`) call dedicated fixed-endpoint internal methods on `MikrotikRestClient`, still enforcing path sanitization, the `5 MiB` body cap, tiered timeouts, and global `redactSecrets()`.
- All 5 mandatory barriers execute in strict order for `mikrotik_query_readonly`:
1. **Path Normalization:** Up to 3 iterations of `decodeURIComponent` (failing closed on malformed `%` encoding) + Unicode `NFKC`; block `\x00`, `\r`, `\n`, `\`, `?`, `#`, `.`, `..`, leading/trailing `rest/`; enforce strict regex `^[a-z0-9-]+(?:/[a-z0-9-]+)*$`.
2. **32-Path Cryptographic & Anti-DoS Denylist** (exact match or prefix match `path === d || path.startsWith(d + "/")`):
   `user`, `certificate`, `file`, `snmp/community`, `container/envs`, `ip/ipsec/key`, `system/script`, `system/scheduler`, `system/license`, `system/reset-configuration`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/routerboard/settings`, `disk/format-drive`, `ip/ssh`, `ip/cloud`, `ip/service`, `tool/fetch`, `tool/sniffer`, `tool/e-mail`, `tool/user-manager`, `tool/sms`, `tool/bandwidth-test`, `tool/flood-ping`, `tool/traffic-generator`, `tool/mac-scan`, `tool/ping-speed`, `import`, `export`, `console`.
3. **Mutating Verb & Prefix Blocker:** Reject any path segment matching:
   - Exact verbs (33): `add`, `set`, `remove`, `enable`, `disable`, `reset`, `run`, `install`, `load`, `save`, `export`, `import`, `upgrade`, `downgrade`, `reboot`, `shutdown`, `flush`, `clear`, `start`, `stop`, `kill`, `disconnect`, `reconnect`, `send`, `sign`, `release`, `renew`, `cancel`, `make-static`, `reset-counters`, `force-update`, `check-for-updates`, `format-drive`.
   - Prefixes (12): `add-`, `set-`, `remove-`, `delete-`, `reset-`, `clear-`, `flush-`, `enable-`, `disable-`, `format-`, `import-`, `export-`.
4. **9 High-Cardinality Anti-OOM Tables:** `ip/route`, `ipv6/route`, `ip/firewall/connection`, `ppp/active`, `ip/arp`, `ipv6/neighbor`, `ip/dhcp-server/lease`, `interface/bridge/host`, `ip/firewall/address-list` — require at least one filter OR cap results strictly to `limit <= 100` (default `50`) and mark `truncated: true` if capped.
5. **Deep Recursive Redaction (`src/security/redactor.ts`):** Normalizes object keys via `NFKC` + `-` -> `_` lowercase and replaces values with `[REDACTED]` whenever a key contains any of the 25 secret substrings (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `pre_shared_key`, `tcp_md5_key`, `auth_key`, `encryption_key`, `wpa_pre_shared_key`, `wpa2_pre_shared_key`, `wpa_key`, `api_key`, `master_key`, `shared_key`, `signing_key`, `md5_key`, `hmac_key`, `tls_key`, `ssh_key`, `psk`, `token`, `community`, `authorization`, `jwt`), plus regex scrubbing of `Bearer <tok>`, `Basic <b64>`, and `password=...` patterns inside raw strings/logs/errors/diffs.
   - *Builder call (BGP vs SNMP precision):* In `/rest/snmp/community` records (used internally by `CIS-2.08`), the actual secret community string lives under the `"name"` key and is explicitly redacted before returning evidence; conversely, `mikrotik_query_bgp_looking_glass` preserves allowlisted non-secret BGP route-attribute keys (`bgp-communities`, `communities`, `ext-communities`, `large-communities`) while keeping global `community` redaction active everywhere else.

### 5.4 Deterministic Safe Mode 60s (`src/mikrotik/safeMode.ts` & `src/services/mutationPlanner.ts`)
- **True RouterOS v7 REST Verb Semantics & `.id` Addressing:**
  - `PUT /rest/<menu>` = **create** (`add`)
  - `PATCH /rest/<menu>/<id>` = **update** (`set`)
  - `DELETE /rest/<menu>/<id>` = **remove**
  - `POST /rest/<menu>/<cmd>` = **explicit command** (planner permits `set` for singletons/targeted items and `add` treated identically to `PUT`; bare `POST /rest/<menu>` without a command verb is rejected fail-closed with `-32602` since RouterOS v7 returns HTTP 400).
  - Dedicated mutation path validation (separate from `readonlyGuard.ts`) still runs 3x `decodeURIComponent` + `NFKC` + traversal/NUL checks, allows an optional trailing RouterOS `.id` segment (`^\*[0-9A-Fa-f]+$`) on `PATCH`/`DELETE` (or extracts/validates `payload[".id"]` when omitted from `ros_path`), and blocks the destructive mutation denylist: `system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `file`, `console`, `import`, `system/script`, `system/scheduler` (direct scheduler tampering is blocked; Safe Mode manages its own internal `mcp-safemode-*` scheduler).
- **Strict CLI Escaping:** Escapes `\`, `"`, `$`, `?`, `[`, `]`, rejects `\x00`, `\r`, `\n`, and control chars (`0x00..0x1f`, `0x7f`) fail-closed before embedding any value into RouterOS `on-event` script strings.
- **Router Clock Synchronization:** Reads `GET /rest/system/clock` (`date`, `time`) and computes `start-date` + `start-time` at `clock + safemode_seconds` (`30..300`, default `60`), handling RouterOS v7 ISO (`YYYY-MM-DD`) and legacy (`mmm/dd/yyyy`) formats plus midnight/month/year rollovers.
- **Rollback Script Generation:**
  - `PATCH` (and singleton `POST <menu>/set`): Fetches current `before` state; rejects `[D]` dynamic entries (`dynamic === "true"`); generates exact `/<menu> set [find .id="<id>"] <k>="<escaped_before>"` (or singleton `/<menu> set <k>="<escaped_before>"`).
  - `PUT` (and `POST <menu>/add`): Requires the target menu to support `comment` (rejects fail-closed otherwise). Appends a unique marker `[mcp-sm:<shortId>]` to the planned `comment` payload; generates `/<menu> remove [find comment~"<escaped_marker>"]`.
  - `DELETE`: Fetches `before` item; rejects `dynamic === "true"` or items with non-reconstructible read-only state fail-closed; strips runtime/read-only keys (`.id`, `dynamic`, `running`, `invalid`, `bytes`, `packets`, `actual-mtu`, `last-link-up-time`, `link-downs`) and generates `/<menu> add <writable_attrs>`.
- **Least-Privilege Scheduler Policy (*Builder call*):** When arming `/rest/system/scheduler/add`, always set explicit `policy: "read,write,policy,test"` (omitting `policy` in RouterOS v7 REST inherits the full default mask including `reboot`/`password`/`sniff` and fails with `"not enough permissions"` on least-privilege accounts).
- **Two-Phase Proposal Lifecycle:**
  - `mikrotik_plan_network_change` stores an ephemeral in-memory proposal (`TTL: 5 min`, bounded max 100 active proposals, `crypto.randomBytes(16).toString("hex")` for `proposal_id` and `confirmation_code`, constant-time verification).
  - `mikrotik_apply_planned_change` executes: (1) validate proposal, confirmation code, TTL, and double-lock write gate -> (2) **if `dry_run: true`, return plan & rollback preview without consuming the proposal and without touching the router** (*Builder call*) -> (3) atomically consume the single-use proposal (preventing replay) -> (4) read `/rest/system/clock` and create `/system/scheduler` (`mcp-safemode-<shortId>`, `policy: "read,write,policy,test"`) whose `on-event` runs the rollback script and self-deletes the scheduler -> (5) execute the RouterOS REST mutation -> (6) verify post-change health via `GET /rest/system/identity` -> (7a) if healthy, delete the rollback scheduler and return `APPLIED_AND_VERIFIED` -> (7b) if timeout/network error, **preserve scheduler untouched** and return `SAFE_MODE_ROLLBACK_TRIGGERED` with remaining seconds and scheduler identifier.

---

## 6. MCP Surface Specification

### 6.1 Strict Argument Validation (Zero Unsafe Coercion)
All tool/prompt inputs pass through strict Zod schemas before handler execution:
- Any validation failure returns JSON-RPC error `-32602` (`Invalid params`).
- Rejects `boolean` passed as `number`, `float`/`NaN`/`Infinity` where integer or bounded finite number is expected, string `"false"`/`"true"` where strict boolean is expected, and any NUL byte (`\x00`) anywhere in strings or nested objects.

### 6.2 25 MCP Tools (Annotations & Structured Outputs)
Every registered tool declares explicit MCP `2025-03-26` annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`)—all 21 Category 1–4 tools set `readOnlyHint: true, destructiveHint: false` (with `openWorldHint: true` only on NVD/MikroTik docs tools), while Category 5 mutation tools set `readOnlyHint: false` (`destructiveHint: true` on `mikrotik_apply_planned_change` and `mikrotik_reconnect_pppoe_session`)—and returns both redacted JSON text in `content[]` and matching `structuredContent`.

#### Category 1: Inventory, Health, L1/L2 & Topology (5 Read-Only)
1. `mikrotik_list_routers` (`status_filter?`, `role_filter?`, `tag?`) — Performs bounded concurrent HTTPS probes (max concurrency `5`, short timeout) against `/rest/system/resource` and `identity` so `status_filter` works accurately on cold start, caching last-known status in RAM without exposing credentials.
2. `mikrotik_get_router_health` (`router_id`)
3. `mikrotik_check_sfp_optical_ddm` (`router_id`, `interface_name?`) — auto-discovers up to 16 SFP/QSFP ports, DDM telemetry + semaphore `OPTIMAL | WARNING | CRITICAL | NO_SIGNAL`, CHR degradation.
4. `mikrotik_inspect_interfaces_and_l1` (`router_id`, `interface_names?`, `include_traffic_sample?: true`, `only_anomalies?: false`)
5. `mikrotik_get_l2_topology` (`router_id?`, `include_poe?: true`)

#### Category 2: Universal Zero-Trust Query, Routing & Deep Diagnostics (7 Read-Only)
6. `mikrotik_query_readonly` (`router_id`, `ros_path`, `filters?`, `proplist?`, `limit?: 50 [1..100]`)
7. `mikrotik_inspect_routing_bgp_ospf` (`router_id`, `protocol?: "bgp" | "ospf" | "all"`)
8. `mikrotik_query_bgp_looking_glass` (`router_id`, `query_type?: "route" | "advertised"`, `prefix?`, `peer_session?`) — preserves allowlisted BGP community attributes (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).
9. `mikrotik_inspect_routing_deep` (`router_id`, `dns_test_domain?`, `limit?: 50 [1..100]`) — BFD, sanitized BGP, v7 routing filters, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS, and passive DNS inspection via `/rest/ip/dns` + `POST /rest/ip/dns/cache/print` filtered by `dns_test_domain` with resilient fallback on empty/error (zero active ICMP probes).
10. `mikrotik_run_live_diagnostic` (`router_id`, `tool: "ping" | "traceroute"`, `target`, `count?: 4 [1..5]`, `vrf?`, `src_address?`, `interface?`, `size?: [28..1500]`, `do_not_fragment?`, `max_hops?: [1..30]`, `ip_version?: "ipv4" | "ipv6"`)
11. `mikrotik_run_360_diagnostics` (`router_id`, `target_ip`, `interface?`) — multi-MTU ping (`64`, `512`, `1472 B` DF), `/rest/log` correlation, bounded 2–3s `/rest/tool/torch` dynamically resolving egress interface via route lookup (never hardcoding `ether1`).
12. `mikrotik_profile_router_performance` (`router_id`, `include_profile?: true`, `duration_seconds?: 2 [1..3]`, `force_on_high_cpu?: false`) — per-core CPU (`>= 90%` alert), FastPath/FastTrack, L3HW, and `/rest/tool/profile` gated by `CPU >= 95%` anti-saturation guard (override only if `force_on_high_cpu === true` strict boolean).

#### Category 3: ISP Subsystems, CIS Audit, CVE NVD, Logs, Config Diff & Snapshots (7 Read-Only)
13. `mikrotik_detect_traffic_anomalies` (`router_id`, `threshold_pps?: 1000`, `threshold_conns?: 500`) — reads `/rest/ip/firewall/connection/tracking` (`total-entries`/`max-entries` for `conntrack.utilization_pct`) plus a bounded per-IP sample of `/rest/ip/firewall/connection/print` (capped at `2000` rows within the `5 MiB` cap, setting `sampled: true` when total exceeds sample) to detect source/destination spikes.
14. `mikrotik_inspect_isp_services` (`router_id`, `scope: "ppp_bras" | "ipam_pools" | "qos_queues" | "switching_rogue_dhcp" | "sdwan_tunnels" | "wifi_rf"`, `limit?: 50 [1..100]`)
15. `mikrotik_get_router_logs` (`router_id`, `limit?: 50 [1..500]`, `severity_min?`, `topic_contains?`, `search_text?`)
16. `mikrotik_run_cis_audit` (`router_id`, `profile?: "all" | "base" | "isp" | "corp"`) — **Canonical 36-directive RouterOS v7 CIS catalog:**
    - **16 Base Directives (`CIS-1.01`..`CIS-1.16`):**
      - `CIS-1.01`: Default `admin` user disabled/renamed
      - `CIS-1.02`: All active administrative users restricted by source `address` CIDR
      - `CIS-1.03`: Strong password policy enabled (`/user/settings` minimum length/complexity)
      - `CIS-1.04`: Insecure cleartext services disabled (`telnet`, `ftp`, `www`, `api`)
      - `CIS-1.05`: Encrypted management services (`www-ssl`, `api-ssl`) have valid non-empty `certificate` and TLS enabled
      - `CIS-1.06`: Active management services restricted by `address` (and `available-from` on RouterOS `>= 7.24`)
      - `CIS-1.07`: SSH hardened (`strong-crypto=yes`, `forwarding-enabled=no`)
      - `CIS-1.08`: MAC-Server triple probe disabled or restricted to management interface list (`mac-server`, `mac-winbox`, `mac-ping`)
      - `CIS-1.09`: Neighbor discovery (`ip/neighbor/discovery-settings`) restricted/disabled on WAN
      - `CIS-1.10`: Bandwidth test server (`tool/bandwidth-test`) disabled
      - `CIS-1.11`: DNS remote requests (`allow-remote-requests`) disabled or firewalled from WAN
      - `CIS-1.12`: IP Cloud DDNS/Update disabled unless required
      - `CIS-1.13`: `protected-routerboot` enabled (auto-exempt `EXEMPT_CHR` on virtual CHR/x86 hardware!)
      - `CIS-1.14`: NTP client enabled and synchronized for reliable audit timestamps
      - `CIS-1.15`: Remote syslog forwarding configured (`/system/logging/action` remote)
      - `CIS-1.16`: Input firewall chain has explicit default drop rule (excluding `dynamic=true` rules)
    - **10 ISP Directives (`CIS-2.01`..`CIS-2.10`):**
      - `CIS-2.01`: Strict/loose Reverse Path Filtering (`rp-filter` in `/ip/settings`) enabled
      - `CIS-2.02`: ICMP redirects (`send-redirects=no`, `accept-redirects=no`) disabled
      - `CIS-2.03`: TCP SYN cookies (`tcp-syncookies=yes`) enabled
      - `CIS-2.04`: Bogon / martian ingress filtering present in firewall/raw
      - `CIS-2.05`: BGP sessions configured with `tcp-md5-key` or GTSM/TTL security (`use-bfd`/max-prefix limits checked without exposing keys)
      - `CIS-2.06`: BGP routing filter rules (`in-filter`/`out-filter`) attached to external peers
      - `CIS-2.07`: OSPF area/interface authentication configured
      - `CIS-2.08`: SNMP disabled or restricted to SNMPv3 (`authPriv`) + restricted `src-address` (no default `public`/`private`)
      - `CIS-2.09`: Control-plane / management VRF or input rate-limiting protection present
      - `CIS-2.10`: Proxy/SOCKS/UPnP/RoMON disabled on ISP edge/core routers
    - **10 CORP Directives (`CIS-3.01`..`CIS-3.10`):**
      - `CIS-3.01`: SMB file sharing (`/ip/smb`) disabled
      - `CIS-3.02`: UPnP (`/ip/upnp`) disabled
      - `CIS-3.03`: Web Proxy (`/ip/proxy`) and SOCKS (`/ip/socks`) disabled
      - `CIS-3.04`: Wi-Fi WPA3/WPA2-AES enforced & WPS disabled (CHR/non-Wi-Fi graceful `NOT_APPLICABLE`)
      - `CIS-3.05`: Wi-Fi PMKID caching disabled / management-protection enabled (`NOT_APPLICABLE` if no Wi-Fi)
      - `CIS-3.06`: PoE ports do not use unsafe `forced-on` mode (`NOT_APPLICABLE` if no PoE)
      - `CIS-3.07`: Bridge VLAN filtering / storm protection hygiene on L2 bridges
      - `CIS-3.08`: DHCP snooping enabled on access bridges (`dhcp-snooping=yes`)
      - `CIS-3.09`: Unused physical Ethernet ports administratively disabled
      - `CIS-3.10`: Forward firewall chain drops invalid packets (`connection-state=invalid`)
    - Evaluation is strictly **fail-closed** (errors querying a required menu yield `FAIL` / `ERROR_FAIL_CLOSED`, never `PASS`; HTTP `403` yields `FAIL_CLOSED` with `INSUFFICIENT_POLICY` remediation guidance). *Builder call:* for `CIS-2.05`, evaluate non-sensitive BGP hardening indicators (`use-bfd`, `max-prefix`, `input.filter`, and `tcp-md5-key` only when returned); if `tcp-md5-key` is absent due to an intentionally least-privilege account lacking `sensitive`, report `WARN / INSUFFICIENT_POLICY_SENSITIVE` rather than incentivizing granting `sensitive`. Excludes `dynamic=true` entries where applicable, computes `0..100` score over applicable directives, and emits sanitized `evidence[]` (with `/snmp/community` `name` values explicitly scrubbed).
17. `mikrotik_check_fleet_cves` (`router_id?`, `offline_only?: false`) — NIST NVD v2.0 (`services.nvd.nist.gov`, SSRF-guarded) + optional `NVD_API_KEY` + CVSS priority `v4.0 -> v3.1 -> v3.0 -> v2.0` + resilient RouterOS channel/pre-release parser (`7.21.5 (long-term)`, `rc`, `beta`) + `unanalyzed_cves` bucket + 24h in-memory cache + bundled offline RouterOS v7 critical CVE seed catalog.
18. `mikrotik_router_triage_snapshot` (`router_id`) — Single-call composite NOC snapshot (health/CPU, L1 anomalies, BGP/OSPF/BFD, Conntrack, QoS drops, critical logs).
19. `mikrotik_diff_config` (`router_id`, `baseline_file_path?`, `compare_with_golden?: false`, `source?: "rest_snapshot" | "export_file"`) — **Dual-mode**:
    - Default `source: "rest_snapshot"`: Pure read-only deterministic snapshot across core REST menus (identity, interfaces, IP addresses, static routes, firewall filter/nat/raw, services, DNS, NTP, BGP, OSPF) rendered in deterministic RouterOS `.rsc`-style sections (redacted) and unified-diffed against baseline/golden file under `MIKROTIK_BASELINES_DIR` (canonical `realpath` anti-traversal guard). *Builder call:* if neither `baseline_file_path` nor `compare_with_golden: true` is passed, return the current sanitized snapshot (`diff: null`, `baseline_compared: false`) so operators can capture initial baselines easily.
    - Optional `source: "export_file"`: **Strictly gated by the double-lock write gate** (`MIKROTIK_ENABLE_MUTATIONS=true`, no `--read-only`, and `router.allow_writes=true` in fleet mode) so strict read-only mode guarantees zero flash writes. When authorized, invokes `/rest/export` to an ephemeral filename, reads & immediately deletes it in `finally`, strips volatile header timestamps, redacts secrets, emits an explicit `TRUNCATED_4KIB_WARNING` if the returned content hits RouterOS v7's 4096-byte `/rest/file` cap, and fails cleanly if the router lacks `ftp`/`write` policy.

#### Category 4: Official MikroTik v7 Docs Grounding (2 Read-Only)
20. `mikrotik_search_docs` (`query`, `category?`, `max_results?: 5 [1..10]`) — Fetches & caches `https://manual.mikrotik.com/llms.txt` (24h RAM TTL) with exact/prefix/token ranking + embedded offline canonical RouterOS v7 index fallback.
21. `mikrotik_get_doc_topic` (`doc_path_or_url`, `max_characters?: 8000 [256..32000]`) — Strict anti-SSRF guard (`src/security/ssrfGuard.ts`): exclusively `https://manual.mikrotik.com/docs/...`, rejects traversal/IP literals/userinfo/non-443 ports/other hosts, `redirect: "error"`, 10s timeout, `1 MiB` response cap.

#### Category 5: Guarded Mutations (4 Tools — Unregistered & Blocked Unless Enabled)
22. `mikrotik_plan_network_change` (`router_id`, `ros_path`, `http_method: "POST" | "PATCH" | "PUT" | "DELETE"`, `payload`, `justification`)
23. `mikrotik_apply_planned_change` (`proposal_id`, `confirmation_code`, `safemode_seconds?: 60 [30..300]`, `dry_run?: false`)
24. `mikrotik_reconnect_pppoe_session` (`router_id`, `pppoe_username`, `reason`, `confirm?: false`) — preview when `confirm !== true`; dynamic `.id` lookup + disconnect when `confirm === true`.
25. `mikrotik_plan_poe_aware_upgrade` (`router_ids[]`, `channel?: "stable" | "long-term" | "testing" | "development"`, `safety_stop_threshold_percent?: 1.0 [0.1..100.0]`, `check_for_updates?: false`) — **Passive by default:** queries `GET /rest/system/package/update` (annotating any channel mismatch without modifying the router's configured channel) and L2/PoE topology to compute reverse-DAG upgrade waves (PoE-powered leaves first, PoE switches/core last) without rebooting devices. Only if `check_for_updates === true` (strict boolean) does it enforce the double-lock write gate across **all** `router_ids[]` (failing closed as a whole if any router disallows writes) and trigger `POST /rest/system/package/update/check-for-updates`.

### 6.3 10 MCP SOP Prompts (`prompts/list`, `prompts/get`)
All arguments sanitized (strip control chars, NUL, newlines, length cap) prior to template rendering:
1. `sop_router_health_and_triage` (`router_id*`)
2. `sop_wan_routing_bgp_ospf_instability` (`router_id*`, `prefix?`)
3. `sop_security_cis_audit_and_drift` (`router_id*`)
4. `sop_safe_change_plan_and_safemode` (`router_id*`, `change_goal*`)
5. `sop_topology_l2_and_poe_upgrade_plan` (`router_id?`)
6. `sop_cve_and_log_incident_response` (`router_id?`)
7. `sop_mikrotik_docs_grounding` (`topic_query*`)
8. `sop_cpu_saturation_triage` (`router_id*`)
9. `sop_cgnat_conntrack_exhaustion` (`router_id*`)
10. `sop_radius_pppoe_and_mpls_diagnostics` (`router_id*`)

### 6.4 3 MCP Read-Only Resources (`resources/list`, `resources/read`)
1. `mikrotik://skill/noc-operator` (`text/markdown`) — Embedded `assets/SKILL.md` (`< 20 KB`) covering L1–L3 workflow, all 25 tools, 10 SOPs, and Safe Mode rules.
2. `mikrotik://fleet/inventory` (`application/json`) — Fast passive summary of configured fleet metadata plus last-known cached health status (zero secrets, no blocking probes).
3. `mikrotik://fleet/topology/l2` (`application/json`) — Consolidated MNDP/LLDP/PoE L2 graph across fleet.

### 6.5 CLI Lifecycle Subcommands (`src/cli/`, `src/cli.ts`) & `QA-CLI-TTY-01`
Driven by a single declarative `src/cli/commandCatalog.ts` (powering `--help`, subcommand help, Levenshtein *"Did you mean...?"* flag typo suggestions, and shell completion) and `src/utils/ideConfigPaths.ts` (cross-platform config paths + symlink traversal guards):

1. `mcp-mikrotik-rest` / `mcp-mikrotik-rest serve [--transport stdio|http] [--port 3000] [--read-only] [--stdio]`
   - **`QA-CLI-TTY-01` Anti-Hang:** On bare invocation with no subcommand, if `process.stdin.isTTY` is true and `--stdio` is not explicitly passed, print CLI usage help and exit `0` (`<= 5s`). When stdin is a non-TTY pipe (standard MCP clients invoking `npx -y @sinfallas/mcp-mikrotik-rest`), start the `stdio` MCP server immediately.
   - In `stdio` mode, `stdout` is exclusively JSON-RPC 2.0 frames; all logs go strictly to `stderr`. Zero background npmjs update calls occur during `stdio` sessions (preserving strict zero-trust network posture).
2. `mcp-mikrotik-rest doctor [--offline] [--json]`
   - Verifies inventory/env, `0600` permissions, HTTPS/TOFU reachability, RouterOS `>= 7.13`, tiered minimum REST policy readiness (baseline read-only `rest-api,read,test`; extended CIS audit `policy`; mutation Safe Mode `write,policy`, advising against `sensitive`), and optional `manual.mikrotik.com` reachability.
   - Inspects MCP installation health: `binary_origin` (`npx-cache | global-bin | local-workspace`), multiple stale `~/.npm/_npx/*` cache entries, IDE MCP config presence & version-pin drift, installed `mikrotik-noc-operator` skill version stamp drift (`.mikrotik-mcp-version`), and on-demand npmjs latest version check (skipped when `--offline` or `MIKROTIK_OFFLINE=1`).
3. `mcp-mikrotik-rest init-inventory [--output ~/.config/mcp-mikrotik-rest/routers.yaml]`
   - Generates JSON or YAML template (based on extension) with `chmod 0600` using `password_env` and `allow_writes: false`.
4. `mcp-mikrotik-rest install-skill [--target auto|workspace|antigravity|gemini-cli|claude|cursor|windsurf|codex|hermes|opencode|copilot|agents|all|<dir>] [--dry-run] [--json]`
   - Idempotently installs the npm-bundled `assets/SKILL.md` as `mikrotik-noc-operator/SKILL.md` with symlink-segment validation (`assertNoSymlinkSegments`) and writes a `.mikrotik-mcp-version` stamp file so `doctor`/`upgrade` detect drift. (`--client` accepted as backward-compatible alias for `--target`).
5. `mcp-mikrotik-rest mcp-config [--client <21+ clients|auto|all>] [--print|--install] [--pin-version|--latest] [--read-only] [--dry-run] [--json]` *(with `print-config` alias)*
   - Supports 21+ MCP clients (`antigravity`, `claude-code`, `claude-desktop`, `cursor`, `vscode`, `windsurf`, `codex` [TOML], `gemini-cli`, `hermes`, `opencode`, `zed`, `cline`, `roo-code`, `kilo-code`, `amazon-q`, `jetbrains-ai`, `devin`, `augment`, `trae`, `continue` [YAML], `goose` [YAML], plus `auto`/`all`).
   - `--print` (default) outputs copy-ready blocks with `${MIKROTIK_PASSWORD}` placeholders; `--install` surgically merges the `mikrotik-rest` server entry into the client config with automatic `.bak` backup, `chmod 0600`, anti-symlink protection, and `--pin-version` (default `@<version>`) vs `--latest`.
6. `mcp-mikrotik-rest upgrade [--cache-only] [--target auto|all|...] [--offline] [--dry-run] [--json]`
   - Safely scans `~/.npm/_npx/*` and prunes stale cache entries for `@sinfallas/mcp-mikrotik-rest` (removing a hash dir only if exclusive to this package, or pruning only the package + `.bin` entry if shared), re-syncs installed global `mikrotik-noc-operator` skills from the bundled `assets/SKILL.md`, and prints an explicit IDE MCP reload notice.
7. `mcp-mikrotik-rest uninstall [--scope global|workspace|all] [--client <name|all>] [--dry-run] [--no-backup] [--json]`
   - Cleanly and idempotently removes `mikrotik-rest` entries from IDE MCP configs (with `.bak` backups) and removes installed `mikrotik-noc-operator` skill directories/stamps—**never** deleting user router inventory files.
8. `mcp-mikrotik-rest completion <bash|zsh|fish>`
   - Generates shell autocompletion scripts dynamically from `commandCatalog.ts`.

---

## 7. Security Model (HTTP Mode & Global Controls)

- **Streamable HTTP Mode (`--transport http`):**
  - **Stateless request-response (`POST /mcp`):** Each HTTP request runs an isolated JSON-RPC 2.0 MCP call with zero server-side SSE session tables or session-leak DoS surface (Safe Mode proposals remain ephemeral in process-wide RAM bounded to `TTL 5 min` and max `100` entries).
  - Binds to `127.0.0.1` by default (never `0.0.0.0` without explicit `MCP_HTTP_HOST=0.0.0.0`).
  - Requires `MCP_HTTP_BEARER_TOKEN` (`>= 32` chars, validated with `crypto.timingSafeEqual`).
  - Requires non-empty `MCP_HTTP_ALLOWED_CIDRS` (supports IPv4/IPv6 CIDR matching; rejects requests outside allowlist with `403`). *Builder call:* Client IP defaults to `req.socket.remoteAddress` (ignoring spoofable `X-Forwarded-For` unless explicit `MCP_HTTP_TRUST_PROXY=true` is set).
  - In-memory sliding/token-bucket rate limiting: `60` read ops/min and `15` mutation ops/min per client.
  - Structured JSON audit log on `stderr` (or `MCP_HTTP_AUDIT_LOG_PATH` append-only NDJSON with built-in size-threshold `.1` rotation via `MCP_HTTP_AUDIT_MAX_BYTES`, default `10 MiB`, compatible with external `logrotate` and zero extra deps), passed through `redactSecrets()`.
- **Global Redaction (`src/security/redactor.ts`):** Applied uniformly to every `stderr` log record, thrown/serialized error, MCP tool payload, resource output, and config diff.
- **Anti-SSRF (`src/security/ssrfGuard.ts`):** Enforces strict host/scheme/path allowlists for `manual.mikrotik.com/docs/...`, `manual.mikrotik.com/llms.txt`, and `services.nvd.nist.gov/rest/json/cves/2.0`, blocking redirects (`redirect: "error"`), private IP literals, and DNS rebinding/userinfo tricks.

---

## 8. QA-11X Tier `enterprise` Governance, Architecture & Verification

### 8.1 Governance & Enterprise Artifacts
- `.qa-11x.json` (`tier: "enterprise"`, `tierConfirmedByUser: true`), `AGENTS.md` (Thin-Repo connector), `.gitignore` (11X hygiene + `implementacion.md`), `lefthook.yml`.
- Human docs in English: `README.md` (new), `CHANGELOG.md` (with `## [Unreleased]`), `TESTING.md`, `SECURITY.md`, `ROADMAP.md`, `.github/CODEOWNERS`.
- Enterprise architecture artifacts:
  - `.agents/boundaries.json` (6-layer topological dependency rules).
  - `architecture/mcp-mikrotik-rest.calm.json` (FINOS CALM model validated by `validate_calm_architecture`).
  - `docs/adr/0001-rest-only-zero-ssh-architecture.md`, `docs/adr/0002-safemode-scheduler-rollback.md`, `docs/adr/0003-dual-mode-config-diff.md`.
- Multi-ecosystem distribution manifests & autonomous publisher:
  - `server.json` (Official MCP Registry `registry.modelcontextprotocol.io` schema matching `package.json` `"mcpName"`).
  - `.claude-plugin/plugin.json` & `.claude-plugin/marketplace.json` (Claude Code plugin & marketplace manifest referencing `assets/SKILL.md` and `mcpServers`).
  - `gemini-extension.json` (Gemini CLI extension manifest).
  - `scripts/publicar-mcp.sh` (Rule-Zero ephemeral Docker publisher supporting `--dry-run`, `--otp`, `--registry`, `--registry-only` with SHA-256-verified `mcp-publisher`).
- Ephemeral non-root Docker QA (`Rule Zero`):
  - `Dockerfile` (multi-stage non-root UID `10001`, pinned base image, `npm ci --ignore-scripts`).
  - `docker-compose.qa.yml` & `Makefile` (`qa-lint`, `qa-unit`, `qa-mutation`, `qa-security`, `qa-pack`, `qa-all`, `sync-governance`, `certify`) using digest-pinned `sinfallas/base-node-ionic:26`.
  - `.github/workflows/ci.yml` & `.github/workflows/publish.yml` (Actions pinned to SHA-40 per `SEC-CI-ACTION-REF`; `publish.yml` triggers on `v*` with `permissions: { contents: read, id-token: write }` and `npm publish --provenance --access public`).

### 8.2 Verification & Test Strategy (100% Hermetic in Non-Root Docker)
- **Faithful Mock RouterOS v7 HTTPS Server (`tests/mocks/mockRouterOsServer.ts`):**
  - Ephemeral self-signed TLS cert (tests TOFU SHA-256 match, mismatch, CA trust, and insecure opt-in).
  - Real RPN `.query` evaluator (`#|`, `#&`, `#!`, `=key=val`, `?key`) and `.proplist` projection on `POST /rest/<menu>/print`.
  - CHR mode toggling `400` on PoE/Wi-Fi/RouterBOARD/health endpoints.
  - `/rest/system/clock` + `/rest/system/scheduler` state store + simulated network blackout during Safe Mode 60s proving the rollback scheduler survives intact.
  - `/rest/export` + `/rest/file` 4 KiB truncation simulation for `mikrotik_diff_config`.
- **Coverage & Mutation Gates:**
  - `Vitest` v8 coverage: **`>= 95%` lines, `>= 95%` statements, `>= 95%` branches, `>= 95%` functions**.
  - `ESLint --max-warnings 0` with `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `eslint-plugin-security`.
  - `Stryker` mutation testing: **`MSI >= 80%`**.
  - `tsc --noEmit` (`0` errors), `prettier --check .`, `npm audit --omit=dev` (`0` HIGH/CRITICAL), Trivy FS (`0` HIGH/CRITICAL).
- **Mandatory Security, Contract & E2E Suites:**
  - `tests/security/`: 3x URL-encoding + NFKC traversal, all 32 denylisted paths, mutating verbs/prefixes, CLI metacharacter injection in Safe Mode, `NaN`/`Infinity`/`"false"` strict validation (`-32602`), SSRF attacks on `mikrotik_get_doc_topic` & NVD, `0644` inventory rejection, plaintext `password` field rejection, CLI `--password` rejection, global secret redaction.
  - `tests/integration/`: SDK contract tests using `InMemoryTransport` + `Client` (`QA-CONTRACT-SDK-01`), real spawned `stdio` process tests (verifying zero non-JSON-RPC bytes on `stdout` and zero secret leaks on `stdout`/`stderr`), `QA-CLI-TTY-01` TTY help exit-0 test, real Streamable HTTP tests (Bearer, CIDR allowlist, rate limit, `127.0.0.1` default), and `npm pack --dry-run` + isolated `.tgz` install smoke test.

---

## 9. Incremental 5-Phase Execution Order

1. **Phase 1 — QA-11X Enterprise Bootstrap, Core Security, REST Client & Mock Server:** Governance files, FINOS CALM, ADRs, Docker/Makefile/CI scaffolding, `env.ts`, `inventory.ts`, `redactor.ts`, `ssrfGuard.ts`, `readonlyGuard.ts`, `normalizers.ts`, `client.ts` (TOFU SHA-256), `mockRouterOsServer.ts`, unit + adversarial tests.
2. **Phase 2 — Diagnostics, Routing, Topology, CIS (36), CVE NVD, Config Diff & Docs Grounding:** All read-only domain services (`diagnostics/`, `routing.ts`, `topology.ts`, `cis/`, `cveMatcher.ts`, `configDiff.ts`, `docsGrounding.ts`) + comprehensive unit & security tests.
3. **Phase 3 — Safe Mode 60s & Two-Phase Mutation Planner:** `safeMode.ts` (router clock, CLI escaping, deterministic rollback for `PATCH`/`PUT`/`POST`/`DELETE`) and `mutationPlanner.ts` (ephemeral single-use proposals, double-lock write gate) + failure/blackout tests.
4. **Phase 4 — MCP Layer, Embedded `SKILL.md`, Dual Transport & Full Lifecycle CLI:** Wire all 25 tools (with `TOOL_ANNOTATIONS` + `structuredContent`), 10 SOP prompts, 3 `mikrotik://` resources, `assets/SKILL.md`, `stdio` + Stateless Streamable `http` (`httpAuth.ts`), `ideConfigPaths.ts`, `commandCatalog.ts`, and all 8 CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`/`print-config`, `upgrade`, `uninstall`, `completion`) with `QA-CLI-TTY-01`, SDK `InMemoryTransport`, CLI lifecycle tests, and real `stdio`/`http` E2E tests.
5. **Phase 5 — Enterprise QA-11X Certification, Multi-Ecosystem Manifests, Docs & `npmjs` Pack Readiness:** New English `README.md`, `CHANGELOG.md`, `TESTING.md`, `SECURITY.md`, `ROADMAP.md`, `server.json`, `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, `scripts/publicar-mcp.sh`, full Docker QA (`qa-lint`, `qa-unit >= 95%`, `qa-mutation >= 80%`, `npm audit`, Trivy FS, Graphify AST refresh, `validate_calm_architecture`, `certify_11x_gate`), `npm pack --dry-run` + `.tgz` smoke test, `clean_workspace_11x`, local git commit (zero `git push`).

---

## 10. Explicitly Left to the Builder

- Exact internal helper decomposition and TypeScript type/interface naming within sub-modules (provided exported contracts, `CC <= 5`, and `.agents/boundaries.json` hold).
- Exact human-readable wording of Zod validation error details (provided JSON-RPC `-32602` code and secret redaction hold).
- Exact selection of canonical RouterOS v7 topic entries inside the embedded offline docs fallback index and initial RouterOS v7 critical CVE seed list (covering major published MikroTik RouterOS v7 CVEs and core documentation topics).
- Detailed step-by-step task sequence and file-level test commands in the implementation plan (`superpowers:writing-plans`).
