// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';

const RO_LOCAL: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const RO_OPEN_WORLD: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
});

const CONDITIONAL_MUTATE_LOCAL: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
});

const CONDITIONAL_MUTATE_OPEN_WORLD: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
});

export const MUTATION_TOOL_NAMES: ReadonlySet<string> = new Set([
  'mikrotik_plan_network_change',
  'mikrotik_apply_planned_change',
  'mikrotik_reconnect_pppoe_session',
  'mikrotik_plan_cis_remediation',
]);

export const TOOL_ANNOTATIONS: Readonly<Record<string, ToolAnnotations>> = Object.freeze({
  mikrotik_list_routers: RO_LOCAL,
  mikrotik_get_router_health: RO_LOCAL,
  mikrotik_check_sfp_optical_ddm: RO_LOCAL,
  mikrotik_inspect_interfaces_and_l1: RO_LOCAL,
  mikrotik_get_l2_topology: RO_LOCAL,
  mikrotik_query_readonly: RO_LOCAL,
  mikrotik_inspect_routing_bgp_ospf: RO_LOCAL,
  mikrotik_query_bgp_looking_glass: RO_LOCAL,
  mikrotik_inspect_routing_deep: RO_LOCAL,
  mikrotik_run_live_diagnostic: RO_LOCAL,
  mikrotik_run_360_diagnostics: RO_LOCAL,
  mikrotik_profile_router_performance: RO_LOCAL,
  mikrotik_detect_traffic_anomalies: RO_LOCAL,
  mikrotik_inspect_isp_services: RO_LOCAL,
  mikrotik_get_router_logs: RO_LOCAL,
  mikrotik_inspect_menu_schema: RO_LOCAL,
  mikrotik_inspect_modern_v7: RO_LOCAL,
  mikrotik_run_cis_audit: RO_LOCAL,
  mikrotik_check_fleet_cves: RO_OPEN_WORLD,
  mikrotik_router_triage_snapshot: RO_LOCAL,
  mikrotik_diff_config: CONDITIONAL_MUTATE_LOCAL,
  mikrotik_search_docs: RO_OPEN_WORLD,
  mikrotik_get_doc_topic: RO_OPEN_WORLD,
  mikrotik_export_compliance_sarif: CONDITIONAL_MUTATE_OPEN_WORLD,
  mikrotik_plan_network_change: Object.freeze({
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  }),
  mikrotik_apply_planned_change: Object.freeze({
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  }),
  mikrotik_reconnect_pppoe_session: Object.freeze({
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  }),
  mikrotik_plan_poe_aware_upgrade: CONDITIONAL_MUTATE_OPEN_WORLD,
  mikrotik_plan_maintenance_waves: RO_LOCAL,
  mikrotik_plan_cis_remediation: Object.freeze({
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  }),
});
