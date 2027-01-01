---
name: mikrotik-noc-operator
description: Zero-trust NOC operator runbook for MikroTik RouterOS v7.13+ fleets via @sinfallas/mcp-mikrotik-rest HTTPS REST MCP server (30 tools: 26 RO + 4 Mut, 9/10 SOPs, 5/6 resources, 9 blueprints, 9 CLI commands, mTLS, JWKS/OIDC, multi-step Safe Mode 60s).
---

# MikroTik RouterOS v7 NOC Operator Skill (`@sinfallas/mcp-mikrotik-rest` v3.1.1)

## 1. Zero-Trust Operating Principles

- **REST-Only HTTPS (`/rest/*`):** Never request SSH, Telnet, WinBox, or legacy binary API (`8728`/`8729`) access.
- **Split-Credential & RBAC Isolation:** Reference devices strictly by `router_id`. Never ask for, print, or store plaintext passwords, API keys, or `Authorization` headers. Respect active `MIKROTIK_TOOLSET_PROFILE` (`full`, `noc-l1`, `isp-bras`, `core-routing`, `secops-audit`) and HTTP RBAC principal scopes (`viewer`, `operator`, `secops`, `admin`, `allowed_tags`, `allowed_roles`).
- **Fail-Closed Mutations & Adaptive Approval:** By default `MIKROTIK_ENABLE_MUTATIONS=false` and fleet `allow_writes=false`. Category 5 mutation tools (`4` tools), `mikrotik://mutation/blueprints`, and `sop_safe_change_plan_and_safemode` are hidden and blocked unless both locks and RBAC scopes are authorized. `MIKROTIK_APPROVAL_MODE` (`auto` | `elicitation-required` | `code-only`, default `auto`) enforces interactive MCP `elicitation/create` UI confirmation when supported over `stdio`, falling back cleanly to `confirmation_code` on stateless HTTP (`POST /mcp`). For headless/daemon `stdio` hosts that advertise `elicitation` without rendering interactive modals (e.g., Antigravity CLI/daemon), configure `MIKROTIK_APPROVAL_MODE=code-only` (via `mcp-mikrotik-rest mcp-config --approval-mode code-only` and verified by `mcp-mikrotik-rest doctor`) when human approval is performed in chat alongside `confirmation_code`.
- **Singleton Menus & `on-link` Semantics:** Mutate RouterOS v7 singleton menus (`ipv6/nd/prefix/default`, `interface/bridge/settings`, `ip/settings`, `ipv6/settings`, `ip/dns`, etc.) via `POST <menu>/set` (`PATCH`/`DELETE` fail closed with `SINGLETON_REQUIRES_POST_SET` / `SINGLETON_DELETE_UNSUPPORTED`). Boolean `on-link` (`yes|no|true|false`) is allowlisted specifically on `ipv6/nd/prefix` and `ipv6/nd/prefix/default` while all real RouterOS script attributes remain unconditionally blocked (`SCRIPT_ATTRIBUTE_BLOCKED`).
- **CHR / Optional-Package Degradation:** Hardware-only or optional-package menus (`poe`, `wifi`, `routerboard`, `health`, SFP DDM, `containers`, `bgp_evpn_rpki`) degrade gracefully with `UNSUPPORTED_ON_HARDWARE`; continue analysis with remaining signals.
- **Circuit Breaker Awareness:** Each router client maintains a `CLOSED -> OPEN (30s) -> HALF_OPEN` circuit breaker (trips after 3 consecutive transport/5xx errors); inspect `circuit_breaker` state in `mikrotik_list_routers` before retrying degraded nodes.

## 2. Standard L1 -> L2 -> L3 Triage Workflow

1. **Discover Fleet:** Run `mikrotik_list_routers` (or read `mikrotik://fleet/inventory`) to inspect `router_id`, role, firmware, reachability, and `circuit_breaker` state.
2. **One-Call Snapshot:** Run `mikrotik_router_triage_snapshot` for immediate CPU, L1 anomalies, BGP/OSPF/BFD counts, Conntrack utilization, QoS drops, synthesized `alerts[]`, and critical logs.
3. **Health & TLS Certificates:** Run `mikrotik_get_router_health` (includes TLS `/certificate` expiry summary `WARN < 30d` / `CRITICAL < 7d`) and `mikrotik_inspect_modern_v7` (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`, `doh`, `vrf`, `ipv6_nd`).
4. **Layer 1 & Optics:** Run `mikrotik_inspect_interfaces_and_l1` (`only_anomalies=true`) and `mikrotik_check_sfp_optical_ddm` (`OPTIMAL | WARNING | CRITICAL | NO_SIGNAL`).
5. **Layer 2 & PoE Topology:** Run `mikrotik_get_l2_topology`, read `mikrotik://fleet/topology/l2`, render the WCAG 2.1 AA widget `mikrotik://ui/topology-l2`, or plan read-only firmware waves via `mikrotik_plan_poe_aware_upgrade` (promotes `unknown_poe_load_parents` to the final wave with warnings; never reboots).
6. **Layer 3 Routing & Path Probes:**
   - Control plane: `mikrotik_inspect_routing_bgp_ospf`, `mikrotik_query_bgp_looking_glass`, `mikrotik_inspect_routing_deep`, `mikrotik_inspect_modern_v7(domain="bgp_evpn_rpki")`.
   - Data plane: `mikrotik_run_live_diagnostic` (`ping`/`traceroute`) or `mikrotik_run_360_diagnostics` (multi-MTU DF probes 64/512/1500B + log correlation + dynamic-egress Torch).
7. **Performance & Traffic Anomalies:**
   - CPU/offload: `mikrotik_profile_router_performance` (`CPU >= 95%` anti-saturation guard unless `force_on_high_cpu: true`, `l3-hw-offloading`).
   - DDoS/CGNAT: `mikrotik_detect_traffic_anomalies` (`conntrack.utilization_pct` IPv4+IPv6 + `threshold_packets` / `threshold_pps`).
   - ISP services: `mikrotik_inspect_isp_services` (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).
8. **Universal Guarded Query & Schema Discovery:**
   - Use `mikrotik_query_readonly` with `filters` (server-side `.query`), `proplist`, `limit` (`1..100` per page, default `50` — NOT a hard table cutoff), `offset` (`0..10000`), `compact: true` (strips volatile live counters), and optional `group_by` (in-memory redacted aggregation returning `total_groups` + sorted `groups[]` with `items: []` in a single minimal `.proplist: [group_by]` call). When `has_more: true`, follow `next_offset` and `pagination_hint` (or use `group_by` / `filters`) instead of stopping at row 100. All 5 security barriers remain enforced (41 denylisted paths, 44 verbs + 12 prefixes, 100-row page cap across 13 high-cardinality tables incl. `ipv6/firewall/connection` & `ipv6/firewall/address-list` with `'dynamic'` in default IPv4/IPv6 `address-list` `.proplist` and mandatory `filters` on `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, and `ipv6/firewall/connection`, 27-substring + 5 bounded-token `[REDACTED]` applied prior to grouping).
   - Use `mikrotik_inspect_menu_schema` (`/rest/console/inspect` with per-router 1h TTL LRU cache + offline `7.13..7.25+` compatibility fallback on HTTP `403`) to verify exact RouterOS attribute names (`address` vs `available-from`, etc.) without exposing `/console` in generic queries.

## 3. Compliance, CVE, Signed Drift & Export Workflows

- **36-Directive CIS Audit & Scorecard:** Run `mikrotik_run_cis_audit` (`profile: all | base | isp | corp`; `score` computed directly from `summary` across all applicable directives) or render `mikrotik://ui/cis-scorecard`. Strictly fail-closed on HTTP `403` (`FAIL_CLOSED`); `CIS-1.13` auto-exempts CHR/x86.
- **NIST NVD CVE Intelligence:** Run `mikrotik_check_fleet_cves` (`offline_only: true` or `MIKROTIK_OFFLINE=true` in air-gapped networks). Merges NVD-verified RouterOS v7 offline CVEs with paginated NIST NVD v2.0 queries (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, `Primary` preference, 5-min negative cache).
- **Local SARIF 2.1.0 & RoSGrid Compliance Export:** Run `mikrotik_export_compliance_sarif` (`format: "sarif" | "rosgrid-bundle"`, optional `output_file` guarded by Zero-Trust symlink/path boundary) or CLI `mcp-mikrotik-rest export-compliance --format sarif --output <file>` (`--online-cve` for live NVD) to consolidate CIS + CVE + TLS `/certificate` findings locally with `0600` permissions and SHA-256 digest (zero outbound push).
- **Signed Dual-Mode Config Diff:** Run `mikrotik_diff_config` (`source="rest_snapshot"` default preserving firewall rule order and stripping 38 volatile runtime attributes). Supports `expected_baseline_sha256` / `.sha256` digest verification, detached **Ed25519** `<baseline>.sig` verification via `MIKROTIK_BASELINE_PUBKEY_PATH` (fails closed with `BASELINE_SIGNATURE_INVALID`), and fail-closed `0600` `save_golden_snapshot` (requires `allow_writes: true`, opt-in `allow_partial_snapshot` / `force_overwrite_signed`).
- **Official Docs Grounding:** Verify RouterOS v7 syntax using `mikrotik_search_docs` and `mikrotik_get_doc_topic`.

## 4. Multi-Step Safe Mode 60s, 9 Blueprints & CIS Remediation (Opt-In Only)

When mutations are authorized:

1. **Inspect Blueprints & Plan First:** Read `mikrotik://mutation/blueprints` and call `mikrotik_plan_network_change` in one of 3 modes:
   - **Classic:** single `ros_path` + `http_method` (`PUT`/`PATCH`/`DELETE`/`POST`) + `payload`.
   - **Multi-Step (`1..10` ops):** ordered `steps[]` array with LIFO `:do { ... } on-error={}` rollback wrapping, idempotent nested `:if` + ascending multi-DELETE `place-before=*NEXT_ID` restoration on ordered firewall/routing/queue tables.
   - **Typed Blueprints (9):** `firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record`, `ntp_client_hardening`, `remote_syslog_siem` (multi-rule OR per topic with post-disarm prefix cleanup).
   - Every plan runs pre-flight `/rest/console/inspect` schema validation, binds proposals to the planning `principal_id`, and accepts optional `verify_ping_target` (bounded `/rest/ping` check before disarming rollback).
2. **CIS Auto-Remediation:** Run `mikrotik_plan_cis_remediation` (requires both `mikrotik:audit` and `mikrotik:mutate` scopes; pass explicit `management_cidr` for `CIS-1.06`) to translate failed auto-remediable CIS controls (`1.04`, `1.06`, `1.08..1.12`, `1.14`, `1.15`, merged `2.01..2.03`, `2.10`, `3.01..3.03`, `3.06`, `3.09`, `3.10`) into version-aware (`7.13–7.23` vs `>= 7.24`) Safe Mode proposals while isolating protected/high-risk controls (`CIS-1.05` `certificate`, `CIS-1.16` `ip/firewall/filter` input drop, `user`, `system/routerboard`, `ip/ssh`, BGP/OSPF/SNMP/Wi-Fi/Bridge) into `manual_only_directives`.
3. **Human Review & Optional Dry-Run:** Present `before_state`, `planned_payload`, and `rollback_script_preview` to the human operator. Validate optionally via `mikrotik_apply_planned_change(..., dry_run=true)` without consuming the proposal.
4. **Apply Safely:** Execute `mikrotik_apply_planned_change` (`safemode_seconds: 10..300`, default `60`). Arms router-clock `/system/scheduler` (`policy="read,write,policy,test"`), executes all steps (with active LIFO REST compensation on HTTP `4xx`), verifies `/rest/system/identity` + optional `verify_ping_target`, and disarms on success—or reports `SAFE_MODE_ALREADY_REVERTED` / `SAFE_MODE_ROLLBACK_TRIGGERED` on timeout/outage.
5. **Targeted Operations:** Preview `mikrotik_reconnect_pppoe_session(..., confirm=false)` before `confirm=true`.

## 5. Complete 30-Tool, 9/10-SOP, 5/6-Resource & 9-CLI Index

- **Read-Only Tools (26 — all with strict `outputSchema`, `outputValidator` & `annotations`):** `mikrotik_list_routers`, `mikrotik_get_router_health`, `mikrotik_check_sfp_optical_ddm`, `mikrotik_inspect_interfaces_and_l1`, `mikrotik_get_l2_topology`, `mikrotik_plan_poe_aware_upgrade`, `mikrotik_plan_maintenance_waves`, `mikrotik_query_readonly`, `mikrotik_inspect_menu_schema`, `mikrotik_inspect_modern_v7`, `mikrotik_inspect_routing_bgp_ospf`, `mikrotik_query_bgp_looking_glass`, `mikrotik_inspect_routing_deep`, `mikrotik_run_live_diagnostic`, `mikrotik_run_360_diagnostics`, `mikrotik_profile_router_performance`, `mikrotik_detect_traffic_anomalies`, `mikrotik_inspect_isp_services`, `mikrotik_get_router_logs`, `mikrotik_run_cis_audit`, `mikrotik_check_fleet_cves`, `mikrotik_export_compliance_sarif`, `mikrotik_router_triage_snapshot`, `mikrotik_diff_config`, `mikrotik_search_docs`, `mikrotik_get_doc_topic`.
- **Guarded Mutation Tools (4):** `mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_plan_cis_remediation`, `mikrotik_reconnect_pppoe_session`.
- **SOP Prompts (9 RO / 10 RW):** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`, plus opt-in `sop_safe_change_plan_and_safemode` (RW only).
- **Resources (5 RO / 6 RW):** `mikrotik://skill/noc-operator`, `mikrotik://fleet/inventory`, `mikrotik://fleet/topology/l2`, `mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`, plus opt-in `mikrotik://mutation/blueprints` (RW only).
- **CLI Subcommands (9):** `serve`, `doctor` (`--strict`), `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall`, `completion`, `export-compliance`.
- **RouterOS v7 Policy Profiles** (keep `/ip/service/disable api` so binary port `8728` stays closed; `api` policy is required internally by RouterOS REST; strictly segregate `mcp-cis` from `mcp-rw` because `write+policy` enables scheduler/policy privileges):
  - Baseline Read-Only (`mcp-ro`): `rest-api,api,read,test`
  - Extended CIS Audit (`mcp-cis`): `rest-api,api,read,test,policy` (avoid `write` and `sensitive`)
  - Safe Mode Mutations (`mcp-rw`, writable routers only; 24 destructive menus + script attrs blocked): `rest-api,api,read,write,test,policy` (add `ftp` only for `source="export_file"`)
