---
name: mikrotik-noc-operator
description: Zero-trust NOC operator runbook for MikroTik RouterOS v7.13+ fleets via @sinfallas/mcp-mikrotik-rest HTTPS REST MCP server (25 tools, 10 SOPs, Safe Mode 60s).
---

# MikroTik RouterOS v7 NOC Operator Skill (`@sinfallas/mcp-mikrotik-rest`)

## 1. Zero-Trust Operating Principles

- **REST-Only HTTPS (`/rest/*`):** Never request SSH, Telnet, WinBox, or legacy binary API (`8728`/`8729`) access.
- **Split-Credential Isolation:** Reference devices strictly by `router_id`. Never ask for, print, or store plaintext passwords, API keys, or `Authorization` headers.
- **Fail-Closed Mutations:** By default `MIKROTIK_ENABLE_MUTATIONS=false` and fleet `allow_writes=false`. Category 5 tools are hidden and blocked unless explicitly enabled on both server and target router.
- **CHR / Virtual Degradation:** Hardware-only menus (`poe`, `wifi`, `routerboard`, `health`, SFP DDM) degrade gracefully with `{ supported: false, reason: "UNSUPPORTED_ON_HARDWARE" }`; continue analysis with remaining signals.

## 2. Standard L1 -> L2 -> L3 Triage Workflow

1. **Discover Fleet:** Run `mikrotik_list_routers` (or read passive `mikrotik://fleet/inventory`) to identify `router_id`, role, firmware, and reachability.
2. **One-Call Snapshot:** Run `mikrotik_router_triage_snapshot` for immediate CPU, L1 anomalies, BGP/OSPF/BFD counts, Conntrack utilization, QoS drops, and error/critical logs.
3. **Layer 1 & Optics:** Run `mikrotik_inspect_interfaces_and_l1` (`only_anomalies=true`) and `mikrotik_check_sfp_optical_ddm` (`OPTIMAL | WARNING | CRITICAL | NO_SIGNAL`).
4. **Layer 2 & PoE Topology:** Run `mikrotik_get_l2_topology` (or read `mikrotik://fleet/topology/l2`) to trace MNDP/LLDP neighbors and PoE power dependencies.
5. **Layer 3 Routing & Path Probes:**
   - Control plane: `mikrotik_inspect_routing_bgp_ospf`, `mikrotik_query_bgp_looking_glass`, `mikrotik_inspect_routing_deep`.
   - Data plane: `mikrotik_run_live_diagnostic` (`ping`/`traceroute`) or `mikrotik_run_360_diagnostics` (multi-MTU DF probes 64/512/1500B + log correlation + dynamic-egress Torch with graceful degradation without `sniff`).
6. **Performance & Traffic Anomalies:**
   - CPU/offload: `mikrotik_profile_router_performance` (respects `CPU >= 95%` anti-saturation guard unless `force_on_high_cpu: true`, inspects switch/port `l3-hw-offloading`).
   - DDoS/CGNAT: `mikrotik_detect_traffic_anomalies` (`conntrack.utilization_pct` IPv4+IPv6 + top source/destination spikes using `threshold_packets` / `threshold_pps`).
   - ISP services: `mikrotik_inspect_isp_services` (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).
7. **Universal Guarded Query:** Use `mikrotik_query_readonly` for any non-denylisted RouterOS v7 menu or singleton (enforces 5 security barriers: 34 denylisted paths, 35 mutating verbs + 12 prefixes, 100-row anti-OOM cap, 28-substring `[REDACTED]`).

## 3. Compliance, CVE & Drift Workflows

- **36-Directive CIS Audit:** Run `mikrotik_run_cis_audit` (`profile: all | base | isp | corp`). Fail-closed on query errors/HTTP 403 (`INSUFFICIENT_POLICY`); `CIS-1.13` auto-exempts CHR/x86; `CIS-2.05` warns cleanly when least-privilege accounts omit `sensitive`.
- **NIST NVD CVE Intelligence:** Run `mikrotik_check_fleet_cves` (`offline_only: true` in air-gapped environments). Merges 5 NVD-verified RouterOS v7 offline CVEs with paginated NIST NVD v2.0 queries (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, `Primary` preference, 5-min negative cache) and reports `unanalyzed_cves` transparently.
- **Dual-Mode Config Diff:** Run `mikrotik_diff_config` (pure read-only `source="rest_snapshot"` default preserving firewall rule order; omit baseline to capture a clean sanitized baseline; optional `source="export_file"` requires double-lock write gate and detects RouterOS's `> 4095B` `/rest/file` truncation via `entry.size`).
- **Official Docs Grounding:** Verify RouterOS v7 syntax before advising changes using `mikrotik_search_docs` and `mikrotik_get_doc_topic`.

## 4. Safe Mode 60s Change Protocol (Opt-In Only)

When mutations are authorized:

1. Always call `mikrotik_plan_network_change` first (`PUT` create with `[mcp-sm:<id>]` marker, `PATCH` update, `DELETE` remove, or `POST <menu>/set|add`).
2. Present `before_state`, `planned_payload`, and `rollback_script_preview` to the human operator and obtain explicit approval.
3. Optionally validate with `mikrotik_apply_planned_change(..., dry_run=true)` without consuming the proposal.
4. Execute `mikrotik_apply_planned_change` (`safemode_seconds: 30..300`, default `60`). The server syncs with `/rest/system/clock`, arms least-privilege `mcp-safemode-*` rollback scheduler (`policy="read,write,policy,test"`), applies the change, verifies `/rest/system/identity`, and disarms on success—or preserves the rollback scheduler intact on timeout (`SAFE_MODE_ROLLBACK_TRIGGERED`).
5. For PPPoE disconnects, preview first via `mikrotik_reconnect_pppoe_session(..., confirm=false)` before `confirm=true`.
6. For fleet firmware upgrades, run `mikrotik_plan_poe_aware_upgrade` (passive by default; PoE-powered leaf devices in Wave 1, PoE switches/core last; never reboots devices).

## 5. Complete 25-Tool & 10-SOP Index

- **Read-Only Tools (21):** `mikrotik_list_routers`, `mikrotik_get_router_health`, `mikrotik_check_sfp_optical_ddm`, `mikrotik_inspect_interfaces_and_l1`, `mikrotik_get_l2_topology`, `mikrotik_query_readonly`, `mikrotik_inspect_routing_bgp_ospf`, `mikrotik_query_bgp_looking_glass`, `mikrotik_inspect_routing_deep`, `mikrotik_run_live_diagnostic`, `mikrotik_run_360_diagnostics`, `mikrotik_profile_router_performance`, `mikrotik_detect_traffic_anomalies`, `mikrotik_inspect_isp_services`, `mikrotik_get_router_logs`, `mikrotik_run_cis_audit`, `mikrotik_check_fleet_cves`, `mikrotik_router_triage_snapshot`, `mikrotik_diff_config`, `mikrotik_search_docs`, `mikrotik_get_doc_topic`.
- **Guarded Mutation Tools (4):** `mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_reconnect_pppoe_session`, `mikrotik_plan_poe_aware_upgrade`.
- **SOP Prompts (10):** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_safe_change_plan_and_safemode`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`.
- **RouterOS v7 Policy Profiles** (keep `/ip/service/disable api` so binary port `8728` stays closed; `api` policy is required internally by RouterOS REST):
  - Baseline Read-Only: `rest-api,api,read,test`
  - Extended CIS Audit: `rest-api,api,read,test,policy` (avoid `sensitive`)
  - Safe Mode Mutations: `rest-api,api,read,write,test,policy` (add `ftp` only for `source="export_file"`)
