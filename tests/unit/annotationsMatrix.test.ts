// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { ALL_TOOL_SPECS, MUTATION_TOOL_NAMES, TOOL_ANNOTATIONS } from '../../src/mcp/tools.js';

describe('TOOL_ANNOTATIONS & MUTATION_TOOL_NAMES exact 29-tool matrix (REQ-313)', () => {
  it('verifies exact 29-tool TOOL_ANNOTATIONS matrix and MUTATION_TOOL_NAMES', () => {
    expect([...MUTATION_TOOL_NAMES].sort((a, b) => a.localeCompare(b))).toEqual([
      'mikrotik_apply_planned_change',
      'mikrotik_plan_cis_remediation',
      'mikrotik_plan_network_change',
      'mikrotik_reconnect_pppoe_session',
    ]);
    const expectedMap: Record<
      string,
      {
        readonly readOnlyHint: boolean;
        readonly destructiveHint: boolean;
        readonly idempotentHint: boolean;
        readonly openWorldHint: boolean;
      }
    > = {
      mikrotik_list_routers: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_get_router_health: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_check_sfp_optical_ddm: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_interfaces_and_l1: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_get_l2_topology: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_query_readonly: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_routing_bgp_ospf: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_query_bgp_looking_glass: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_routing_deep: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_run_live_diagnostic: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_run_360_diagnostics: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_profile_router_performance: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_detect_traffic_anomalies: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_isp_services: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_get_router_logs: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_menu_schema: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_inspect_modern_v7: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_run_cis_audit: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_check_fleet_cves: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      mikrotik_router_triage_snapshot: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_diff_config: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
      mikrotik_search_docs: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      mikrotik_get_doc_topic: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
      mikrotik_export_compliance_sarif: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
      mikrotik_plan_network_change: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
      mikrotik_apply_planned_change: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
      mikrotik_reconnect_pppoe_session: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
      mikrotik_plan_poe_aware_upgrade: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
      mikrotik_plan_maintenance_waves: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      mikrotik_plan_cis_remediation: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    };
    expect(Object.keys(TOOL_ANNOTATIONS).sort((a, b) => a.localeCompare(b))).toEqual(
      ALL_TOOL_SPECS.map((t) => t.name).sort((a, b) => a.localeCompare(b))
    );
    for (const [name, expected] of Object.entries(expectedMap)) {
      expect(TOOL_ANNOTATIONS[name]).toEqual(expected);
    }
  });
});
