# Complete MCP Surface Reference (25 Tools, 10 SOP Prompts & 3 Resources)

> **English** | [Español](TOOLS_REFERENCE.es.md) · [Back to README](../README.md)

`@sinfallas/mcp-mikrotik-rest` implements **Model Context Protocol (MCP) `2025-03-26`** over `@modelcontextprotocol/sdk`. Every tool returns dual `content` (redacted JSON text) and `structuredContent` payloads, declares explicit MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and validates parameters strictly (JSON-RPC `-32602` on invalid types, string booleans like `"false"`, `NaN`/`Infinity`, floats where integers are required, or `\x00` NUL bytes).

---

## 1. Read-Only Tools (21 — Always Enabled)

### 1.1 Inventory, Health, L1/L2 & Topology (5 Tools)

#### 1. `mikrotik_list_routers`

- **Annotations:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- **Parameters:** `status_filter?: "online" | "offline"`, `role_filter?: "EDGE_BGP" | "CORE" | "BRAS" | "ACCESS" | "CAPSMAN" | "CORP"`, `tag?: string`
- **Behavior:** Runs bounded concurrent HTTPS probes (max concurrency `5`) against `/rest/system/resource` and `/rest/system/identity` across the configured fleet, returning reachability, RouterOS version, board model, TLS mode (`tofu_pin | ca_bundle | system_ca | insecure_lab`), and tags without ever exposing credentials.

#### 2. `mikrotik_get_router_health`

- **Parameters:** `router_id: string`
- **Behavior:** Aggregates `/rest/system/resource`, `/rest/system/health` (CHR-degradable), `/rest/system/routerboard` (CHR-degradable), and `/rest/system/identity` into CPU%, RAM/HDD usage, uptime seconds, architecture, board name, sensors, and firmware versions.

#### 3. `mikrotik_check_sfp_optical_ddm`

- **Parameters:** `router_id: string`, `interface_name?: string`
- **Behavior:** Auto-discovers up to 16 SFP/SFP+/QSFP interfaces and runs optical DDM monitor queries, classifying Rx/Tx power (dBm), bias current, and module temperature into `OPTIMAL | WARNING | CRITICAL | NO_SIGNAL`. Gracefully degrades on virtual CHRs without SFP hardware.

#### 4. `mikrotik_inspect_interfaces_and_l1`

- **Parameters:** `router_id: string`, `interface_names?: string[]`, `include_traffic_sample?: boolean (default true)`, `only_anomalies?: boolean (default false)`
- **Behavior:** Inspects Ethernet L1/L2 counters (`rx-fcs-error`, `rx-drop`, `tx-drop`, `link-downs`, MTU/L2MTU, degraded `10/100Mbps` negotiation, flags `[R]/[D]/[X]/[I]`) plus bounded `monitor-traffic` samples.

#### 5. `mikrotik_get_l2_topology`

- **Parameters:** `router_id?: string`, `include_poe?: boolean (default true)`
- **Behavior:** Builds a physical L2 graph from `/rest/ip/neighbor` (MNDP/LLDP/CDP, matching bridge member ports like `bridge,ether2` and filtering self-loops) and `POST /rest/interface/ethernet/poe/monitor` (`once: ""`, CHR-degradable) with cycle detection and offline-router isolation across single or multiple routers.

---

### 1.2 Zero-Trust Universal Query, Routing & Diagnostics (7 Tools)

#### 6. `mikrotik_query_readonly`

- **Parameters:** `router_id: string`, `ros_path: string`, `filters?: Record<string, string>`, `proplist?: string[]`, `limit?: int [1..100] (default 50)`
- **Behavior:** Universal zero-trust RouterOS v7 `POST /rest/<menu>/print` (plus read-only singleton fallback) engine protected by 5 mandatory barriers (3x `decodeURIComponent` + NFKC, **34 denylisted paths**, **35 mutating verbs + 12 prefixes**, 9 high-cardinality anti-OOM tables capped at `limit <= 100`, 28-substring recursive `[REDACTED]`).

#### 7. `mikrotik_inspect_routing_bgp_ospf`

- **Parameters:** `router_id: string`, `protocol?: "bgp" | "ospf" | "all" (default "all")`
- **Behavior:** Inspects BGP v7 sessions & connections (redacting `tcp-md5-key`) and OSPF v7 neighbors & instances.

#### 8. `mikrotik_query_bgp_looking_glass`

- **Parameters:** `router_id: string`, `query_type?: "route" | "advertised" (default "route")`, `prefix?: string`, `peer_session?: string`
- **Behavior:** Queries active BGP IPv4/IPv6 routes via `/routing/route` or server-filtered `advertised` prefixes while explicitly preserving allowlisted BGP community attributes (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).

#### 9. `mikrotik_inspect_routing_deep`

- **Parameters:** `router_id: string`, `dns_test_domain?: string`, `limit?: int [1..100] (default 50)`
- **Behavior:** Consolidates BFD sessions, sanitized BGP connections, v7 routing filter rules, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS servers, and passive DNS cache inspection (`/rest/ip/dns` + `POST /rest/ip/dns/cache/print`, zero active ICMP probes).

#### 10. `mikrotik_run_live_diagnostic`

- **Parameters:** `router_id: string`, `tool: "ping" | "traceroute"`, `target: string`, `count?: int [1..5] (default 4)`, `vrf?: string`, `src_address?: string`, `interface?: string`, `size?: int [28..1500]`, `do_not_fragment?: boolean`, `max_hops?: int [1..30]`, `ip_version?: "ipv4" | "ipv6"`
- **Behavior:** Bounded ping/traceroute with RouterOS v7 microsecond/compound RTT parsing (`"1ms316us"`, `"512us"`, `"1s250ms"` -> `rtt_min_ms`, `rtt_avg_ms`, `rtt_max_ms`, `packet_loss_pct`). Rejects literal IPv4/IPv6 mismatches (including `%zone`, `[ipv6]`, and IPv4-mapped IPv6) with JSON-RPC `-32602` before touching the router.

#### 11. `mikrotik_run_360_diagnostics`

- **Parameters:** `router_id: string`, `target_ip: string`, `interface?: string`
- **Behavior:** Single-call 360° triage: multi-MTU DF pings (`64`, `512`, `1500 B` total IPv4 frame -> `mtu_blackhole_detected`), target/egress-filtered `/rest/log` correlation, and bounded 2s `/rest/tool/torch` on dynamically resolved egress interface (gracefully degrading when `sniff` policy is absent).

#### 12. `mikrotik_profile_router_performance`

- **Parameters:** `router_id: string`, `include_profile?: boolean (default true)`, `duration_seconds?: int [1..3] (default 2)`, `force_on_high_cpu?: boolean (default false)`
- **Behavior:** Inspects per-core CPU load (flagging single-core `>= 90%`), FastPath/FastTrack/L3HW status, and `/rest/tool/profile` gated by a `CPU >= 95%` anti-saturation guard unless strict boolean `force_on_high_cpu === true`.

---

### 1.3 ISP Subsystems, CIS Audit, CVEs, Logs, Config Diff & Triage (7 Tools)

#### 13. `mikrotik_detect_traffic_anomalies`

- **Parameters:** `router_id: string`, `threshold_packets?: int (default 1000, preferred alias)`, `threshold_pps?: int (backward-compatible alias)`, `threshold_conns?: int (default 500)`
- **Behavior:** Evaluates `/rest/ip/firewall/connection/tracking` (IPv4 + IPv6 `total-ip6-entries` -> `conntrack.utilization_pct`) plus minimal-`.proplist` bounded per-IP connection sampling (max `2000` rows within the `5 MiB` cap) for source/destination flood spikes (ignoring broadcast/unspecified endpoints).

#### 14. `mikrotik_inspect_isp_services`

- **Parameters:** `router_id: string`, `scope: "ppp_bras" | "ipam_pools" | "qos_queues" | "switching_rogue_dhcp" | "sdwan_tunnels" | "wifi_rf"`, `limit?: int [1..100] (default 50)`
- **Behavior:** Inspects specialized ISP/enterprise subsystems with automatic `[REDACTED]` scrubbing and CHR graceful degradation.

#### 15. `mikrotik_get_router_logs`

- **Parameters:** `router_id: string`, `limit?: int [1..500] (default 50)`, `severity_min?: string`, `topic_contains?: string`, `search_text?: string`
- **Behavior:** Filtered, secret-redacted read of `/rest/log/print`.

#### 16. `mikrotik_run_cis_audit`

- **Parameters:** `router_id: string`, `profile?: "all" | "base" | "isp" | "corp" (default "all")`
- **Behavior:** Evaluates the canonical **36-directive RouterOS v7 CIS Benchmark** (`16 Base + 10 ISP + 10 CORP`) with per-audit REST read deduplication, RouterOS `>= 7.24` `available-from` awareness, exclusion of `dynamic="true"` entries, CHR auto-exemption on `CIS-1.13`, `FAIL_CLOSED` on HTTP `403`/errors, and sanitized `evidence[]` preserving non-secret policy flags (`minimum-password-length`, `password-authentication`).

#### 17. `mikrotik_check_fleet_cves`

- **Annotations:** `openWorldHint: true` (when `offline_only: false`)
- **Parameters:** `router_id?: string`, `offline_only?: boolean (default false)`
- **Behavior:** Queries NIST NVD v2.0 (`services.nvd.nist.gov`, paginated `cpeName`, SSRF-guarded, optional `NVD_API_KEY`, 24h positive + 5-min negative cache), prioritizes `Primary` CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, filters `Rejected`/`negate` entries, handles RouterOS channels/pre-releases (`7.21.5 (long-term)`, `7.18-rc1`, `beta`), reports `unanalyzed_cves`, and merges with the bundled **5-CVE NVD-verified RouterOS v7** offline catalog.

#### 18. `mikrotik_router_triage_snapshot`

- **Parameters:** `router_id: string`
- **Behavior:** One-call NOC composite snapshot combining health/CPU, L1 anomalies, BGP/OSPF/BFD summary, Conntrack utilization, QoS queue drops, and recent error/critical logs.

#### 19. `mikrotik_diff_config`

- **Parameters:** `router_id: string`, `baseline_file_path?: string`, `compare_with_golden?: boolean (default false)`, `source?: "rest_snapshot" | "export_file" (default "rest_snapshot")`
- **Behavior:**
  - `source="rest_snapshot"` (default): Pure read-only deterministic snapshot preserving firewall rule order (`filter`/`nat`/`raw`), stripping volatile live counters (`rx-byte`, `tx-byte`, `cache-used`, `freq-drift`, `dynamic-servers`, `synced-server`, `immediate-gw`) and `dynamic="true"` rows; generates LCS unified diff against `MIKROTIK_BASELINES_DIR` (canonical `realpath` anti-traversal guard) or returns the clean baseline when no file is passed.
  - `source="export_file"`: Strictly gated by the double-lock write gate (`MIKROTIK_ENABLE_MUTATIONS=true` + `allow_writes=true`), exports via `/rest/export`, cleans up the temp file in `finally`, strips `# serial number =`, scrubs secrets (including `/snmp community name=`), and emits `TRUNCATED_4KIB_WARNING` whenever `entry.size > 4095`.

---

### 1.4 Official MikroTik Docs Grounding (2 Tools)

#### 20. `mikrotik_search_docs`

- **Annotations:** `openWorldHint: true`
- **Parameters:** `query: string`, `category?: string`, `max_results?: int [1..10] (default 5)`
- **Behavior:** Searches `https://manual.mikrotik.com/llms.txt` (24h RAM cache + embedded offline RouterOS v7 fallback index).

#### 21. `mikrotik_get_doc_topic`

- **Annotations:** `openWorldHint: true`
- **Parameters:** `doc_path_or_url: string`, `max_characters?: int [256..32000] (default 8000)`
- **Behavior:** Fetches official documentation from `https://manual.mikrotik.com/docs/...` (converting Confluence HTML to clean readable text, stripping `<script>`/`<style>`/tags) with strict SSRF allowlisting, max 1 controlled same-origin redirect, 10s timeout, and `1 MiB` response cap.

---

## 2. Opt-In Guarded Mutation Tools (4 — Unregistered by Default)

Disabled and hidden from `tools/list` unless `MIKROTIK_ENABLE_MUTATIONS=true` (without `--read-only`). Fleet routers additionally require `allow_writes: true`.

#### 22. `mikrotik_plan_network_change`

- **Parameters:** `router_id: string`, `ros_path: string`, `http_method: "PUT" | "PATCH" | "DELETE" | "POST"`, `payload: Record<string, unknown>`, `justification: string`
- **Behavior:** Validates real RouterOS v7 REST semantics (`PUT`=create with `[mcp-sm:<id>]`, `PATCH`=update including v7 dotted keys like `output.filter-chain`/`security.wps` and `unset` rollback for newly added keys, `DELETE`=remove blocking `dynamic=true`, `POST <menu>/set|add`), inspects `before` state, builds an escaped RouterOS CLI rollback script (native `yes`/`no` booleans, runtime fields stripped), and stores a single-use proposal (`TTL 5 min`, 128-bit confirmation code) without mutating the router.

#### 23. `mikrotik_apply_planned_change`

- **Annotations:** `destructiveHint: true`
- **Parameters:** `proposal_id: string`, `confirmation_code: string`, `safemode_seconds?: int [30..300] (default 60)`, `dry_run?: boolean (default false)`
- **Behavior:** Validates proposal and double-lock gate (`dry_run: true` previews without consuming); arms `/system/scheduler` (`policy="read,write,policy,test"`) synchronized to `/rest/system/clock + safemode_seconds`; applies mutation; verifies `/rest/system/identity`; disarms scheduler on success (`APPLIED_AND_VERIFIED`) or preserves scheduler intact on blackout (`SAFE_MODE_ROLLBACK_TRIGGERED`). Disarms orphaned scheduler automatically on definitive HTTP 4xx rejection.

#### 24. `mikrotik_reconnect_pppoe_session`

- **Annotations:** `destructiveHint: true`
- **Parameters:** `router_id: string`, `pppoe_username: string`, `reason: string`, `confirm?: boolean (default false)`
- **Behavior:** Previews the active PPPoE session when `confirm !== true`; dynamically resolves `.id` in `/rest/ppp/active` and disconnects only when `confirm === true`.

#### 25. `mikrotik_plan_poe_aware_upgrade`

- **Parameters:** `router_ids: string[]`, `channel?: "stable" | "long-term" | "testing" | "development"`, `safety_stop_threshold_percent?: number [0.1..100]`, `check_for_updates?: boolean (default false)`
- **Behavior:** Passive by default (`GET /rest/system/package/update` + L2/PoE topology -> multi-tier reverse-DAG waves, PoE leaves first, switches/core last; never reboots). If `check_for_updates === true`, enforces the double-lock write gate on every router before invoking `check-for-updates`.

---

## 3. 10 NOC SOP Prompts & 3 Resources

### Prompts (`prompts/list`, `prompts/get`)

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

### Resources (`resources/list`, `resources/read`)

1. `mikrotik://skill/noc-operator` (`text/markdown`, `< 20 KB`) — Bundled NOC operator runbook (`assets/SKILL.md`).
2. `mikrotik://fleet/inventory` (`application/json`) — Fast passive fleet metadata & last-known cached status (zero secrets).
3. `mikrotik://fleet/topology/l2` (`application/json`) — Consolidated MNDP/LLDP/PoE L2 fleet graph.
