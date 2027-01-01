# Complete MCP Surface Reference (30 Tools, 9/10 SOP Prompts, 5/6 Resources & 9 CLI Commands)

> **English** | [Español](TOOLS_REFERENCE.es.md) · [Back to README](../README.md)

`@sinfallas/mcp-mikrotik-rest` implements **Model Context Protocol (MCP `2025-03-26` / `2026` extensions)** over `@modelcontextprotocol/sdk`. Every one of the **30 tools** returns dual `content` (redacted JSON text) and `structuredContent` payloads, declares strict JSON Schema **`outputSchema`** and explicit MCP **`annotations`** (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and validates parameters strictly (JSON-RPC `-32602` on invalid types, string booleans like `"false"`, `NaN`/`Infinity`, floats where integers are required, or `\x00` NUL bytes).

---

## 1. Read-Only Tools (26 — Always Enabled, Profile-Filterable)

### 1.1 Inventory, Health, L1/L2 & Topology (7 Tools)

#### 1. `mikrotik_list_routers`

- **Annotations:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- **Parameters:** `status_filter?: "online" | "offline" | "all"`, `role_filter?: "EDGE_BGP" | "CORE" | "BRAS" | "ACCESS" | "CAPSMAN" | "CORP"`, `tag?: string`
- **Behavior:** Runs bounded concurrent HTTPS probes (max concurrency `5`) against `/rest/system/resource` and `/rest/system/identity` across the configured fleet (filtered by HTTP RBAC `ScopedPrincipal` `allowed_roles` / `allowed_tags` when active), returning reachability, RouterOS version, board model, TLS mode (`tofu_pin | ca_bundle | system_ca | insecure_lab`), per-router **`circuit_breaker`** snapshot (`CLOSED | OPEN | HALF_OPEN`), and tags without ever exposing credentials.

#### 2. `mikrotik_get_router_health`

- **Parameters:** `router_id: string`
- **Behavior:** Aggregates `/rest/system/resource`, `/rest/system/health` (CHR-degradable), `/rest/system/routerboard` (CHR-degradable), `/rest/system/identity`, and a zero-private-key **TLS `/certificate` lifecycle summary** (`WARN < 30d`, `CRITICAL < 7d`/expired, `soonest_expiry_days`) into CPU%, RAM/HDD usage, uptime seconds, architecture, board name, sensors, and firmware versions.

#### 3. `mikrotik_check_sfp_optical_ddm`

- **Parameters:** `router_id: string`, `interface_name?: string`
- **Behavior:** Auto-discovers up to 16 SFP/SFP+/QSFP interfaces and runs optical DDM monitor queries (supporting JSON array lanes), classifying Rx/Tx power (dBm), bias current, and module temperature into `OPTIMAL | WARNING | CRITICAL | NO_SIGNAL` (prioritizing `NO_SIGNAL` above `WARNING`). Gracefully degrades on virtual CHRs without SFP hardware.

#### 4. `mikrotik_inspect_interfaces_and_l1`

- **Parameters:** `router_id: string`, `interface_names?: string[]`, `include_traffic_sample?: boolean (default true)`, `only_anomalies?: boolean (default false)`
- **Behavior:** Inspects Ethernet L1/L2 counters (`rx-fcs-error`, `rx-drop`, `tx-drop`, `link-downs`, MTU/L2MTU, degraded `10/100Mbps` negotiation, flags `[R]/[D]/[X]/[I]`) plus bounded `monitor-traffic` samples.

#### 5. `mikrotik_get_l2_topology`

- **Parameters:** `router_id?: string`, `include_poe?: boolean (default true)`
- **Behavior:** Builds a physical L2 graph from `/rest/ip/neighbor` (MNDP/LLDP/CDP, matching bridge member ports like `bridge,ether2` and filtering self-loops) and `POST /rest/interface/ethernet/poe/monitor` (`once: ""`, CHR-degradable) with cycle detection and offline-router isolation across single or multiple routers.

#### 6. `mikrotik_plan_poe_aware_upgrade`

- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true` (because opt-in `check_for_updates: true` triggers outbound RouterOS update checks)
- **Parameters:** `router_ids: string[]`, `channel?: "stable" | "long-term" | "testing" | "development"`, `safety_stop_threshold_percent?: number [0.1..100]`, `check_for_updates?: boolean (default false)`
- **Behavior:** Passive reverse-DAG wave upgrade planner (`GET /rest/system/package/update` + L2/PoE topology -> PoE leaves first, PoE switches/core last; never reboots). Switches with active/unknown PoE loads are promoted to the final wave in `unknown_poe_load_parents` with explicit warnings. If `check_for_updates === true`, enforces the double-lock write gate on every router before invoking `check-for-updates`.

#### 6b. `mikrotik_plan_maintenance_waves`

- **Annotations:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- **Parameters:** `router_ids: string[]`, `dependencies?: { router_id: string, depends_on: string }[]`, `window_start_utc: string`, `window_duration_minutes: int [5..1440]`, `max_parallel_per_wave?: int [1..20]`, `estimated_minutes_per_wave?: int [1..120]`, `telemetry_gates?: { max_cpu_pct?, min_free_memory_pct?, require_bgp_sessions_established?, max_interface_errors? }`
- **Behavior:** Computes acyclic dependency-ordered multi-router maintenance waves inside a scheduled UTC window, probing live pre-change telemetry gates (`/system/resource`, optional `/routing/bgp/session` and `/interface` error counters) and emitting `READY | BLOCKED_BY_TELEMETRY | WINDOW_EXCEEDED` with post-change abort criteria (strictly read-only).

---

### 1.2 Universal Guarded Query, Schema Discovery, Modern v7 & Routing (9 Tools)

#### 7. `mikrotik_query_readonly`

- **Parameters:** `router_id: string`, `ros_path: string`, `filters?: Record<string, string>`, `proplist?: string[]`, `limit?: int [1..100] (default 50, per-page size)`, `offset?: int [0..10000] (default 0)`, `compact?: boolean (default false)`, `group_by?: string (1..64 chars matching ^\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$)`
- **Behavior:** Universal zero-trust RouterOS v7 `POST /rest/<menu>/print` (plus read-only singleton fallback) engine protected by 5 mandatory barriers (3x `decodeURIComponent` + NFKC, **41 denylisted paths**, **44 mutating verbs + 12 prefixes**, **13** high-cardinality anti-OOM tables uniformly paginated at `limit <= 100` per page — NOT a hard table cutoff — with `'dynamic'` included in the default `.proplist` for `ip/firewall/address-list` and `ipv6/firewall/address-list` and mandatory `filters` on `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, and `ipv6/firewall/connection`, plus 27-substring + 5 bounded-token recursive `[REDACTED]` preserving allowlisted BGP communities). Returns `total_available`, `offset`, `returned_count`, `total_returned`, `has_more`, `truncated`, optional `next_offset` (when `has_more` and `offset + returned_count <= 10000`), actionable `pagination_hint` (when `has_more`), optional `proplist_hint` on wide rows, and strips volatile live counters when `compact: true`. When `group_by` is specified, sends a minimal `.proplist: [group_by]` whenever `proplist` is omitted (or appends `group_by` if missing from an explicit `proplist`), redacts each value in `{ [group_by]: rawValue }` context prior to counting in a prototype-safe `Map<string, number>` (normalizing missing/`null`/`""` to `"(empty)"`), sorts deterministically (`count` DESC, `value` ASC), paginates groups with `limit`/`offset`, and returns `group_by`, `total_groups`, `groups: [{ value, count }]`, and `items: []`.

#### 8. `mikrotik_inspect_menu_schema`

- **Parameters:** `router_id: string`, `menu_path: string`, `routeros_version?: string`
- **Behavior:** Dual-use `/rest/console/inspect` (`request: "syntax" | "child"`) read-only schema inspector returning exact RouterOS attributes, child commands, and version rename notes (e.g., `address` -> `available-from` on `>= 7.24`). Cached in-memory by `(router_id, routeros_version, menu_path)` with a 1-hour TTL LRU cache; degrades cleanly with a warning to an embedded static RouterOS `7.13..7.25+` compatibility dictionary whenever `/rest/console/inspect` returns HTTP `403`. `/console` remains permanently blocked inside `mikrotik_query_readonly`.

#### 9. `mikrotik_inspect_modern_v7`

- **Parameters:** `router_id: string`, `domain: "certificates" | "wireguard_vpn" | "ipsec_ikev2" | "containers" | "netwatch_v7" | "bgp_evpn_rpki" | "doh" | "vrf" | "ipv6_nd"`, `stale_handshake_seconds?: int (default 180)`
- **Behavior:** Deep read-only audit of modern RouterOS `v7.13–v7.25+` subsystems:
  - `certificates`: TLS `/certificate` lifecycle (`WARN < 30d`, `CRITICAL < 7d`/expired, RSA `< 2048`-bit, usages `www-ssl`/`api-ssl`/`ipsec`/`acme`, zero private keys via strict `.proplist`).
  - `wireguard_vpn`: active interface/peer inventory (skipping disabled interfaces), stale handshakes (`> stale_handshake_seconds`), and overlapping `allowed-address` CIDRs (redacting keys).
  - `ipsec_ikev2`: IKEv2 profiles, proposals, policies (`ip/ipsec/policy`), active peers, and weak-cipher flagging (`des`, `3des`, `blowfish`, `md5`, `sha1`, `modp768`, `modp1024`, `pfs-group=none`, IKEv1 `main`/`aggressive` mode).
  - `containers`: `/container` status/config/mounts audit (never touching `/container/envs`).
  - `netwatch_v7`: `/tool/netwatch` probe types (`icmp`, `http-get`, `https-get`, `tcp-conn`, `dns`, `simple`) and down alerts.
  - `bgp_evpn_rpki`: BGP EVPN instances/VPNs and RPKI validation sessions/state (`/routing/rpki/session`).
  - `doh`: `/ip/dns` DNS-over-HTTPS TLS verification (`verify-doh-cert`), HTTPS scheme enforcement, and `allow-remote-requests` hygiene.
  - `vrf`: `/ip/vrf` interface assignment completeness and orphaned custom `/routing/table` FIB detection.
  - `ipv6_nd`: `/ipv6/nd` & `/ipv6/nd/prefix` SLAAC/RDNSS, `ra-lifetime`, and autonomous/on-link flag hygiene.
  - Degrades cleanly with `status: "UNSUPPORTED_ON_HARDWARE"` when optional packages are not installed.

#### 10. `mikrotik_inspect_routing_bgp_ospf`

- **Parameters:** `router_id: string`, `protocol?: "bgp" | "ospf" | "all" (default "all")`
- **Behavior:** Inspects BGP v7 sessions & connections (redacting `tcp-md5-key`) and OSPF v7 neighbors & instances in parallel.

#### 11. `mikrotik_query_bgp_looking_glass`

- **Parameters:** `router_id: string`, `query_type?: "route" | "advertised" (default "route")`, `prefix?: string`, `peer_session?: string`
- **Behavior:** Queries active BGP IPv4/IPv6 routes via `/routing/route` or server-filtered `advertised` prefixes requesting RouterOS v7 dotted attributes (`bgp.as-path`, `bgp.local-pref`, `bgp.med`, `bgp.ext-communities`, `bgp.large-communities`) while explicitly preserving allowlisted BGP community attributes (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).

#### 12. `mikrotik_inspect_routing_deep`

- **Parameters:** `router_id: string`, `dns_test_domain?: string`, `limit?: int [1..100] (default 50)`
- **Behavior:** Consolidates BFD sessions, sanitized BGP connections, v7 routing filter rules, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS servers, and passive DNS cache inspection (`/rest/ip/dns` + `POST /rest/ip/dns/cache/print`, zero active ICMP probes).

#### 13. `mikrotik_run_live_diagnostic`

- **Parameters:** `router_id: string`, `tool: "ping" | "traceroute"`, `target: string`, `count?: int [1..5] (default 4)`, `vrf?: string`, `src_address?: string`, `interface?: string`, `size?: int [28..1500]`, `do_not_fragment?: boolean`, `max_hops?: int [1..30]`, `ip_version?: "ipv4" | "ipv6"`
- **Behavior:** Bounded ping/traceroute with RouterOS v7 microsecond/compound RTT parsing (`"1ms316us"`, `"512us"`, `"1s250ms"` -> `rtt_min_ms`, `rtt_avg_ms`, `rtt_max_ms`, `packet_loss_pct`). Rejects literal IPv4/IPv6 mismatches with JSON-RPC `-32602` before touching the router.

#### 14. `mikrotik_run_360_diagnostics`

- **Parameters:** `router_id: string`, `target_ip: string`, `interface?: string`
- **Behavior:** Single-call 360° triage: multi-MTU DF pings (`64`, `512`, `1500 B` total IPv4 frame -> `mtu_blackhole_detected`), target/egress-filtered `/rest/log` correlation, and bounded 2s `/rest/tool/torch` on the egress interface dynamically resolved via bounded LPM over `ip/route`/`ipv6/route` (gracefully degrading when `sniff` policy is absent).

#### 15. `mikrotik_profile_router_performance`

- **Parameters:** `router_id: string`, `include_profile?: boolean (default true)`, `duration_seconds?: int [1..3] (default 2)`, `force_on_high_cpu?: boolean (default false)`
- **Behavior:** Inspects per-core CPU load (flagging single-core `>= 90%`), FastPath/FastTrack/L3HW status, and `/rest/tool/profile` gated by a `CPU >= 95%` anti-saturation guard unless strict boolean `force_on_high_cpu === true`.

---

### 1.3 ISP Subsystems, CIS Audit, CVEs, Compliance Export, Logs, Signed Diff & Triage (8 Tools)

#### 16. `mikrotik_detect_traffic_anomalies`

- **Parameters:** `router_id: string`, `threshold_packets?: int (default 1000, preferred alias)`, `threshold_pps?: int (backward-compatible alias)`, `threshold_conns?: int (default 500)`
- **Behavior:** Evaluates `/rest/ip/firewall/connection/tracking` (IPv4 + IPv6 `total-ip6-entries` -> `conntrack.utilization_pct`) plus minimal-`.proplist` bounded per-IP connection sampling across `/ip/firewall/connection` and `/ipv6/firewall/connection` (max `2000` rows within the `5 MiB` cap with explicit truncation warning, measuring real `orig-rate`/`repl-rate` or 2-sample deltas for `threshold_pps` and ignoring broadcast/unspecified endpoints).

#### 17. `mikrotik_inspect_isp_services`

- **Parameters:** `router_id: string`, `scope: "ppp_bras" | "ipam_pools" | "qos_queues" | "switching_rogue_dhcp" | "sdwan_tunnels" | "wifi_rf"`, `limit?: int [1..100] (default 50)`
- **Behavior:** Inspects specialized ISP/enterprise subsystems (using a secret-free `.proplist` on `ppp/secret`) with automatic `[REDACTED]` scrubbing and CHR graceful degradation.

#### 18. `mikrotik_get_router_logs`

- **Parameters:** `router_id: string`, `limit?: int [1..500] (default 50)`, `severity_min?: "debug" | "info" | "warning" | "error" | "critical"`, `topic_contains?: string`, `topics?: string | string[] [1..16]`, `search_text?: string`
- **Behavior:** Filtered read of `/rest/log/print` applying `redactSecrets()` **before** `search_text` / `total_matched` evaluation to prevent secret-existence oracles.

#### 19. `mikrotik_run_cis_audit`

- **Parameters:** `router_id: string`, `profile?: "all" | "base" | "isp" | "corp" (default "all")`
- **Behavior:** Evaluates the canonical **36-directive RouterOS v7 CIS Benchmark** (`16 Base + 10 ISP + 10 CORP`) with per-audit REST read deduplication, RouterOS `>= 7.24` `available-from` awareness, exclusion of `dynamic="true"` entries, CHR auto-exemption on `CIS-1.13`, rejection of broken multi-severity AND syslog rules on `CIS-1.15`, `FAIL_CLOSED` on HTTP `403` or `/certificate/print`/`/routing/bgp/template` errors, and sanitized `evidence[]`.

#### 20. `mikrotik_check_fleet_cves`

- **Annotations:** `openWorldHint: true` (cut off fail-closed when `MIKROTIK_OFFLINE=true` or `offline_only: true`)
- **Parameters:** `router_id?: string`, `offline_only?: boolean (default false)`
- **Behavior:** Queries NIST NVD v2.0 (`services.nvd.nist.gov`, raw-count paginated `cpeName`, SSRF-guarded, optional `NVD_API_KEY`, 24h positive + 5-min negative cache), prioritizes `Primary` CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, filters `Rejected`/`negate` entries, handles RouterOS channels/pre-releases, preserves curated CPE ranges when live NVD returns _Awaiting Analysis_ without ranges, reports `unanalyzed_cves`, and merges with the bundled **5-CVE NVD-verified RouterOS v7** offline catalog.

#### 21. `mikrotik_export_compliance_sarif`

- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true` (opt-in local `output_file` write + optional online NVD lookup)
- **Parameters:** `format?: "sarif" | "rosgrid-bundle" (default "sarif")`, `router_id?: string`, `cis_profile?: "all" | "base" | "isp" | "corp" (default "all")`, `include_cve?: boolean (default true)`, `offline_cve_only?: boolean (default false)`, `output_file?: string`
- **Behavior:** Aggregates fleet **36-directive CIS findings + NIST NVD v2.0 CVE matches + TLS `/certificate` expiry alerts** into valid **SARIF 2.1.0** (`sarif-2.1.0.json`, with `kind: "resource"` and `executionSuccessful`) or **RoSGrid Federation Bundle v1** (`rosgrid-federation-bundle/v1`) JSON with a `sha256_digest`. Optional `output_file` (`.sarif` or `.json` only, rejecting `.rsc`/`.sha256`/`.sig`) writes strictly locally at POSIX mode `0600` (enforcing Zero-Trust symlink/workspace confinement guards) — **zero outbound push** to external backends.

#### 22. `mikrotik_router_triage_snapshot`

- **Parameters:** `router_id: string`
- **Behavior:** One-call NOC composite snapshot combining health/CPU, L1 anomalies, BGP/OSPF/BFD summary, Conntrack utilization, QoS queue drops, synthesized `alerts[]`, and recent error/critical logs.

#### 23. `mikrotik_diff_config`

- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: false` (because opt-in `save_golden_snapshot` writes locally and `source="export_file"` triggers RouterOS flash export)
- **Parameters:** `router_id: string`, `baseline_file_path?: string`, `compare_with_golden?: boolean (default false)`, `source?: "rest_snapshot" | "export_file" (default "rest_snapshot")`, `expected_baseline_sha256?: string`, `save_golden_snapshot?: boolean (default false)`, `write_sha256_sidecar?: boolean (default false)`, `allow_partial_snapshot?: boolean (default false)`, `force_overwrite_signed?: boolean (default false)`
- **Behavior:**
  - `source="rest_snapshot"` (default): Pure read-only deterministic snapshot preserving firewall rule order (`filter`/`nat`/`raw`), bounding `ip/route` (`?static=true`), and stripping volatile live counters and `dynamic="true"` rows.
  - **Signed Baseline Integrity:** Validates `.sha256` sidecar or `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) **and** optional detached **Ed25519** `<baseline>.sig` when `MIKROTIK_BASELINE_PUBKEY_PATH` is configured (failing closed with `BASELINE_SIGNATURE_INVALID`).
  - **Fail-Closed Local `0600` Golden Capture:** Setting `save_golden_snapshot: true` requires per-router `allow_writes: true`, rejects empty or `> 4 KiB` truncated `export_file` snapshots as well as snapshots with `# unavailable` sections unless `allow_partial_snapshot: true`, refuses overwriting baselines with an existing `.sig` sidecar unless `force_overwrite_signed: true`, and writes atomically (`O_NOFOLLOW`/`O_EXCL`) inside `MIKROTIK_BASELINES_DIR` at mode `0600` (plus optional `.sha256` sidecar).
  - `source="export_file"`: Strictly gated by the double-lock write gate (`MIKROTIK_ENABLE_MUTATIONS=true` + `allow_writes=true`), cleans up temp files in `finally` under `runWithoutRequestAbortSignal`, and emits `TRUNCATED_4KIB_WARNING` when `entry.size > 4095`.

---

### 1.4 Official MikroTik Docs Grounding (2 Tools)

#### 24. `mikrotik_search_docs`

- **Annotations:** `openWorldHint: true` (cut off fail-closed when `MIKROTIK_OFFLINE=true`)
- **Parameters:** `query: string`, `category?: string`, `max_results?: int [1..10] (default 5)`
- **Behavior:** Searches `https://manual.mikrotik.com/llms.txt` (24h RAM cache + embedded offline RouterOS v7 fallback index).

#### 25. `mikrotik_get_doc_topic`

- **Annotations:** `openWorldHint: true` (cut off fail-closed when `MIKROTIK_OFFLINE=true`)
- **Parameters:** `doc_path_or_url: string`, `max_characters?: int [256..32000] (default 8000)`
- **Behavior:** Fetches official documentation from `https://manual.mikrotik.com/docs/...` (converting Confluence HTML to clean readable text) with strict SSRF allowlisting + DNS IP checks (`ipCidr.ts`), max 1 controlled same-origin redirect, 10s timeout, and `1 MiB` response cap.

---

## 2. Opt-In Guarded Mutation Tools (4 — Unregistered by Default)

Disabled and hidden from `tools/list` unless `MIKROTIK_ENABLE_MUTATIONS=true` (without `--read-only`). Fleet routers additionally require `allow_writes: true`.

#### 26. `mikrotik_plan_network_change`

- **Parameters:** `router_id: string`, `justification: string`, **exactly one** planning mode:
  - Classic single-step: `ros_path`, `http_method: "PUT" | "PATCH" | "DELETE" | "POST"`, `payload`
  - Multi-step (`1..10` ops): `steps: Array<{ ros_path, http_method, payload }>`
  - Typed blueprint: `blueprint: { name, params }` (9 blueprints — see Section 3 below)
  - Optional: `verify_ping_target?: string` (literal IPv4/IPv6), `routeros_version?: string`, `strict_schema_validation?: boolean`
- **Behavior:** Runs pre-flight `/rest/console/inspect` schema validation, supports RouterOS v7 singleton menus (`POST <menu>/set`, incl. `ipv6/nd/prefix/default`, `interface/bridge/settings`, `ip/dhcp-server/config`, `system/ntp/server`, etc.; rejects `PATCH`/`DELETE` on singletons with actionable `SINGLETON_REQUIRES_POST_SET` / `SINGLETON_DELETE_UNSUPPORTED`), allowlists strict boolean `on-link` (`yes|no|true|false`) exclusively on `ipv6/nd/prefix` and `ipv6/nd/prefix/default` while blocking all script attributes (`SCRIPT_ATTRIBUTE_BLOCKED`), captures `before` state (intersecting writable `DELETE` attributes with `ConsoleSchemaInspector`, failing closed with `NON_RECONSTRUCTIBLE_DELETE` on non-empty script fields, excluding `dynamic` rows from ascending multi-DELETE `place-before=*NEXT_ID` candidate anchors), wraps every LIFO inverse command in idempotent `:do { ... } on-error={}` + `/system/scheduler remove`, binds the proposal to the planning `principal_id`, and stores a single-use ephemeral proposal (`TTL 5 min`, 128-bit confirmation code) without mutating the router.

#### 27. `mikrotik_apply_planned_change`

- **Annotations:** `destructiveHint: true`
- **Parameters:** `proposal_id: string`, `confirmation_code: string`, `safemode_seconds?: int [10..300] (default 60)`, `dry_run?: boolean (default false)`
- **Behavior:** Acquires the per-router write mutex and validates `safemode_seconds`, `principal_id` (`PROPOSAL_PRINCIPAL_MISMATCH`), double-lock gate, and adaptive **`MIKROTIK_APPROVAL_MODE`** (`ELICITATION_DECLINED` vs `ELICITATION_CANCELED` vs `ELICITATION_UNAVAILABLE_ON_TRANSPORT` vs `ELICITATION_TRANSPORT_ERROR`, recommending `MIKROTIK_APPROVAL_MODE=code-only` on headless/daemon `stdio` hosts without modal UI) before consuming the proposal; captures `armedAtMs` prior to `/rest/system/clock` and arms `/system/scheduler` (`policy="read,write,policy,test"`); executes 1..10 steps (performing abort-shielded active LIFO REST compensation and scheduler re-arm if step `K` hits HTTP `4xx`, supporting `AbortSignal`); verifies `/rest/system/identity` + optional `verify_ping_target` (`/rest/ping`); disarms on success (`APPLIED_AND_VERIFIED`, stripping temporary `[mcp-sm:...]` logging prefixes post-disarm) or reports `SAFE_MODE_ALREADY_REVERTED` / `SAFE_MODE_ROLLBACK_TRIGGERED` on timeout/blackout.

#### 28. `mikrotik_plan_cis_remediation`

- **Parameters:** `router_id: string`, `profile?: "all" | "base" | "isp" | "corp" (default "all")`, `control_ids?: string[]`, `max_steps?: int [1..10]`, `management_cidr?: string`, `mgmt_interface_list?: string`, `ntp_servers?: string[]`, `syslog_server?: string`, `syslog_port?: int [1..65535]`, `justification?: string`, `verify_ping_target?: string`, `routeros_version?: string`, `strict_schema_validation?: boolean`
- **Behavior:** Requires both `mikrotik:audit` and `mikrotik:mutate` scopes in RBAC mode. Runs a fresh CIS audit internally (while the internal service helper validates `audit_report.router_id === router_id` when an audit report is supplied programmatically) and compiles failed auto-remediable controls (`CIS-1.04`, `1.06` requiring explicit `management_cidr`, `1.08`, `1.09`, `1.10`, `1.11`, `1.12`, `1.14`, `1.15` emitting 1 OR rule per topic, merged `2.01..2.03`, `2.10`, `3.01`, `3.02`, `3.03`, `3.06`, `3.09`, `3.10`) into a RouterOS version-aware (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`) multi-step Safe Mode proposal ready for review and `mikrotik_apply_planned_change`, while cleanly isolating protected/high-risk directives — including `CIS-1.05` (`certificate`), `CIS-1.16` (`ip/firewall/filter` default input drop), `user`/`user/settings`, `system/routerboard`, `ip/ssh`, and BGP/OSPF/SNMP/Wi-Fi/Bridge controls — plus unparameterized `CIS-1.06` in `manual_only_directives`.

#### 29. `mikrotik_reconnect_pppoe_session`

- **Annotations:** `destructiveHint: true`
- **Parameters:** `router_id: string`, `pppoe_username: string`, `reason: string`, `confirm?: boolean (default false)`
- **Behavior:** Previews the active PPPoE session when `confirm !== true`; re-verifies and dynamically resolves `.id` in `/rest/ppp/active` inside the per-router mutex and disconnects only when `confirm === true`.

---

## 3. Nine Typed Change Blueprints (`mikrotik_plan_network_change`)

| Blueprint                     | Target Menu(s)                                           | Required Parameters                                           | Optional Parameters                                                                                                                                                                      |
| ----------------------------- | -------------------------------------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `firewall_address_list_entry` | `ip/firewall/address-list`, `ipv6/firewall/address-list` | `list` + `address` (`add`) \| `item_id` (`remove`)            | `action`, `ip_version`, `timeout`, `disabled`, `comment`                                                                                                                                 |
| `wireguard_peer_onboard`      | `interface/wireguard/peers`                              | `interface`, `public_key`, `allowed_address`                  | `name`, `endpoint_address`, `endpoint_port`, `persistent_keepalive`, `preshared_key`, `disabled`, `comment`                                                                              |
| `vlan_interface_provision`    | `interface/vlan`, `ip/address`                           | `name`, `vlan_id`, `interface`                                | `mtu`, `ip_address`, `disabled`, `comment`                                                                                                                                               |
| `nat_port_forward`            | `ip/firewall/nat`                                        | `protocol`, `dst_port`, `to_addresses`                        | `to_ports`, `in_interface`, `in_interface_list`, `dst_address`, `src_address`, `src_address_list`, `place_before`, `disabled`, `comment`                                                 |
| `bgp_peer_admin_state`        | `routing/bgp/connection`                                 | `connection_id`, `disabled`                                   | `comment`                                                                                                                                                                                |
| `dhcp_static_lease`           | `ip/dhcp-server/lease`                                   | `address`, `mac_address`                                      | `server`, `lease_time`, `disabled`, `comment`                                                                                                                                            |
| `dns_static_record`           | `ip/dns/static`                                          | `name`, `address` (A/AAAA) \| `cname` (CNAME) \| `text` (TXT) | `type`, `ttl`, `disabled`, `comment`                                                                                                                                                     |
| `ntp_client_hardening`        | `system/ntp/client`                                      | `servers`                                                     | `enabled`, `mode`, `vrf`                                                                                                                                                                 |
| `remote_syslog_siem`          | `system/logging/action`, `system/logging`                | `remote_address`                                              | `action_name` (`^[A-Za-z0-9]{1,64}$`, fails closed if existing), `remote_port`, `topics` (1 separate OR rule per topic), `bsd_syslog` (`remote-log-format=syslog` on RouterOS `>= 7.18`) |

---

## 4. Five Scoped Toolset Profiles (`MIKROTIK_TOOLSET_PROFILE`)

Configure `MIKROTIK_TOOLSET_PROFILE` globally (default `full`) or per HTTP RBAC principal (`toolset_profile` in `MCP_HTTP_SCOPED_TOKENS_FILE` / JWT claim):

| Profile        | Intended Persona          | Tool Scope (Exact `src/mcp/toolProfiles.ts` Membership)                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------- | ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `full`         | Senior NOC / NetOps Admin | All **30** tools (26 read-only + 4 opt-in mutation tools when double-lock & scopes permit).                                                                                                                                                                                                                                                                                                                                                  |
| `noc-l1`       | Tier-1 NOC Triage         | **18** read-only tools: `list_routers`, `get_router_health`, `check_sfp_optical_ddm`, `inspect_interfaces_and_l1`, `get_l2_topology`, `plan_poe_aware_upgrade`, `plan_maintenance_waves`, `query_readonly`, `run_live_diagnostic`, `run_360_diagnostics`, `profile_router_performance`, `detect_traffic_anomalies`, `get_router_logs`, `router_triage_snapshot`, `inspect_menu_schema`, `inspect_modern_v7`, `search_docs`, `get_doc_topic`. |
| `isp-bras`     | ISP BRAS / Subscriber Ops | **22** tools: all 18 `noc-l1` tools + `inspect_isp_services` + opt-in `reconnect_pppoe_session`, `plan_network_change`, `apply_planned_change` (no BGP/OSPF/Looking Glass tools).                                                                                                                                                                                                                                                            |
| `core-routing` | Core / Backbone Routing   | **23** tools: inventory, health, SFP DDM, L1/L2, PoE upgrade & maintenance wave planners, `query_readonly`, `inspect_routing_bgp_ospf`, `query_bgp_looking_glass`, `inspect_routing_deep`, live/360° probes, performance, logs, triage, `diff_config`, schema, `modern_v7`, docs + opt-in `plan_network_change`, `apply_planned_change`.                                                                                                     |
| `secops-audit` | SecOps & Compliance Audit | **15** tools: `list_routers`, `get_router_health`, `query_readonly`, `get_router_logs`, `run_cis_audit`, `check_fleet_cves`, `diff_config`, `export_compliance_sarif`, `inspect_menu_schema`, `inspect_modern_v7`, `plan_maintenance_waves`, `search_docs`, `get_doc_topic` + opt-in `plan_cis_remediation`, `apply_planned_change`.                                                                                                         |

---

## 5. 9/10 NOC SOP Prompts, 5/6 `mikrotik://` Resources & 9 CLI Subcommands

### Prompts (`prompts/list`, `prompts/get`)

1. `sop_router_health_and_triage` (`router_id*`)
2. `sop_wan_routing_bgp_ospf_instability` (`router_id*`, `prefix?`)
3. `sop_security_cis_audit_and_drift` (`router_id*`)
4. `sop_topology_l2_and_poe_upgrade_plan` (`router_id?`)
5. `sop_cve_and_log_incident_response` (`router_id?`)
6. `sop_mikrotik_docs_grounding` (`topic_query*`)
7. `sop_cpu_saturation_triage` (`router_id*`)
8. `sop_cgnat_conntrack_exhaustion` (`router_id*`)
9. `sop_radius_pppoe_and_mpls_diagnostics` (`router_id*`)
10. `sop_safe_change_plan_and_safemode` (`router_id*`, `change_goal*`) — opt-in RW only (hidden in read-only mode or without `mikrotik:mutate`)

### Resources (`resources/list`, `resources/read`)

1. `mikrotik://skill/noc-operator` (`text/markdown`, `< 20 KB`) — Bundled NOC operator runbook (`assets/SKILL.md`).
2. `mikrotik://fleet/inventory` (`application/json`) — Fast passive fleet metadata, circuit-breaker status & cached reachability (zero secrets).
3. `mikrotik://fleet/topology/l2` (`application/json`) — Consolidated MNDP/LLDP/PoE L2 fleet graph.
4. `mikrotik://ui/topology-l2` (`text/html`) — WCAG 2.1 AA interactive HTML/SVG L2/PoE topology widget with SHA-256 CSP and strict `& < > " '` escaping.
5. `mikrotik://ui/cis-scorecard` (`text/html`) — WCAG 2.1 AA interactive HTML/SVG 36-directive CIS compliance scorecard widget with SHA-256 CSP, filters, and 50-row pagination.
6. `mikrotik://mutation/blueprints` (`application/json`) — Typed schema catalog of all 9 Safe Mode blueprints (opt-in RW only; hidden in read-only mode or without `mikrotik:mutate`).

### CLI Subcommands (9)

1. `mcp-mikrotik-rest serve [--transport stdio|http] [--port 3000] [--read-only] [--stdio]`
2. `mcp-mikrotik-rest doctor [--offline] [--strict] [--json]` (includes TLS `/certificate` expiry alerts & strict exit code)
3. `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`
4. `mcp-mikrotik-rest install-skill [--target auto|...] [--dry-run] [--json]` (with Levenshtein typo guard)
5. `mcp-mikrotik-rest mcp-config [--client <name|auto|all>] [--print|--install]` (`print-config` alias; JSONC-compatible parsing with `.bak` backup across 21 clients)
6. `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]` (live npmjs check + cache refresh)
7. `mcp-mikrotik-rest uninstall [--scope global|workspace|all] [--client <name|all>]` (JSONC-compatible parsing with `.bak` backup)
8. `mcp-mikrotik-rest completion <bash|zsh|fish>` (subcommand-scoped completions)
9. `mcp-mikrotik-rest export-compliance --format <sarif|rosgrid-bundle> --output <file> [--router <id>] [--profile all|base|isp|corp] [--online-cve] [--fail-on-critical]` (exits `1` on empty inventory and `2` under `--fail-on-critical` when any router is critical, `offline`, `error`, or `FAIL_CLOSED`)
