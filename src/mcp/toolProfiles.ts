// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { FleetInventory } from '../config/inventory.js';
import type { MikrotikRestClient } from '../mikrotik/client.js';
import {
  principalHasScope,
  type McpScope,
  type ScopedPrincipal,
  type ToolsetProfileName,
} from '../security/rbac.js';
import { MUTATION_TOOL_NAMES } from './tools/annotations.js';
import type { ToolRuntimeContext } from './tools/types.js';

const ALL_29_TOOL_NAMES: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_check_sfp_optical_ddm',
  'mikrotik_inspect_interfaces_and_l1',
  'mikrotik_get_l2_topology',
  'mikrotik_query_readonly',
  'mikrotik_run_live_diagnostic',
  'mikrotik_run_360_diagnostics',
  'mikrotik_profile_router_performance',
  'mikrotik_detect_traffic_anomalies',
  'mikrotik_inspect_isp_services',
  'mikrotik_get_router_logs',
  'mikrotik_inspect_menu_schema',
  'mikrotik_inspect_modern_v7',
  'mikrotik_inspect_routing_bgp_ospf',
  'mikrotik_query_bgp_looking_glass',
  'mikrotik_inspect_routing_deep',
  'mikrotik_run_cis_audit',
  'mikrotik_check_fleet_cves',
  'mikrotik_router_triage_snapshot',
  'mikrotik_diff_config',
  'mikrotik_search_docs',
  'mikrotik_get_doc_topic',
  'mikrotik_export_compliance_sarif',
  'mikrotik_plan_network_change',
  'mikrotik_apply_planned_change',
  'mikrotik_reconnect_pppoe_session',
  'mikrotik_plan_poe_aware_upgrade',
  'mikrotik_plan_cis_remediation',
]);

const NOC_L1_TOOLS: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_check_sfp_optical_ddm',
  'mikrotik_inspect_interfaces_and_l1',
  'mikrotik_get_l2_topology',
  'mikrotik_query_readonly',
  'mikrotik_run_live_diagnostic',
  'mikrotik_run_360_diagnostics',
  'mikrotik_profile_router_performance',
  'mikrotik_detect_traffic_anomalies',
  'mikrotik_get_router_logs',
  'mikrotik_router_triage_snapshot',
  'mikrotik_inspect_menu_schema',
  'mikrotik_inspect_modern_v7',
  'mikrotik_search_docs',
  'mikrotik_get_doc_topic',
]);

const ISP_BRAS_TOOLS: readonly string[] = Object.freeze([
  ...NOC_L1_TOOLS,
  'mikrotik_inspect_isp_services',
  'mikrotik_reconnect_pppoe_session',
  'mikrotik_plan_network_change',
  'mikrotik_apply_planned_change',
  'mikrotik_plan_poe_aware_upgrade',
]);

const CORE_ROUTING_TOOLS: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_check_sfp_optical_ddm',
  'mikrotik_inspect_interfaces_and_l1',
  'mikrotik_get_l2_topology',
  'mikrotik_query_readonly',
  'mikrotik_inspect_routing_bgp_ospf',
  'mikrotik_query_bgp_looking_glass',
  'mikrotik_inspect_routing_deep',
  'mikrotik_run_live_diagnostic',
  'mikrotik_run_360_diagnostics',
  'mikrotik_profile_router_performance',
  'mikrotik_get_router_logs',
  'mikrotik_router_triage_snapshot',
  'mikrotik_diff_config',
  'mikrotik_inspect_menu_schema',
  'mikrotik_inspect_modern_v7',
  'mikrotik_search_docs',
  'mikrotik_get_doc_topic',
  'mikrotik_plan_network_change',
  'mikrotik_apply_planned_change',
]);

const SECOPS_AUDIT_TOOLS: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_query_readonly',
  'mikrotik_get_router_logs',
  'mikrotik_run_cis_audit',
  'mikrotik_check_fleet_cves',
  'mikrotik_diff_config',
  'mikrotik_export_compliance_sarif',
  'mikrotik_inspect_menu_schema',
  'mikrotik_inspect_modern_v7',
  'mikrotik_search_docs',
  'mikrotik_get_doc_topic',
  'mikrotik_plan_cis_remediation',
  'mikrotik_apply_planned_change',
]);

export const TOOLSET_PROFILES: Readonly<Record<ToolsetProfileName, ReadonlySet<string>>> =
  Object.freeze({
    full: new Set(ALL_29_TOOL_NAMES),
    'noc-l1': new Set(NOC_L1_TOOLS),
    'isp-bras': new Set(ISP_BRAS_TOOLS),
    'core-routing': new Set(CORE_ROUTING_TOOLS),
    'secops-audit': new Set(SECOPS_AUDIT_TOOLS),
  });

export const AUDIT_SCOPE_TOOL_NAMES: ReadonlySet<string> = new Set([
  'mikrotik_run_cis_audit',
  'mikrotik_check_fleet_cves',
  'mikrotik_diff_config',
  'mikrotik_export_compliance_sarif',
]);

export function getRequiredScopeForTool(toolName: string): McpScope {
  if (MUTATION_TOOL_NAMES.has(toolName)) {
    return 'mikrotik:mutate';
  }
  return AUDIT_SCOPE_TOOL_NAMES.has(toolName) ? 'mikrotik:audit' : 'mikrotik:read';
}

export function isToolAllowedInProfile(toolName: string, profile: ToolsetProfileName): boolean {
  return TOOLSET_PROFILES[profile].has(toolName);
}

export function isToolAuthorizedForRequest(
  toolName: string,
  serverProfile: ToolsetProfileName,
  principal?: ScopedPrincipal
): boolean {
  if (!isToolAllowedInProfile(toolName, serverProfile)) {
    return false;
  }
  if (!principal) {
    return true;
  }
  const inPrincipalProfile = isToolAllowedInProfile(toolName, principal.toolsetProfile);
  const hasScope = principalHasScope(principal, getRequiredScopeForTool(toolName));
  return inPrincipalProfile && hasScope;
}

function assertPrincipalAuthorizedForTool(toolName: string, principal: ScopedPrincipal): void {
  if (!isToolAllowedInProfile(toolName, principal.toolsetProfile)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Tool '${toolName}' is not permitted for principal '${principal.principalId}' (profile '${principal.toolsetProfile}').`
    );
  }
  const requiredScope = getRequiredScopeForTool(toolName);
  if (!principalHasScope(principal, requiredScope)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Principal '${principal.principalId}' lacks required scope '${requiredScope}' for tool '${toolName}'.`
    );
  }
}

export function assertToolAuthorizedForRequest(
  toolName: string,
  serverProfile: ToolsetProfileName,
  principal?: ScopedPrincipal
): void {
  if (!isToolAllowedInProfile(toolName, serverProfile)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Tool '${toolName}' is not enabled in active toolset profile '${serverProfile}'.`
    );
  }
  if (principal) {
    assertPrincipalAuthorizedForTool(toolName, principal);
  }
}

export function getAuthorizedRouterClient(
  ctx: ToolRuntimeContext,
  routerId: string
): MikrotikRestClient {
  ctx.inventory.assertRouterVisible(routerId, ctx.principal);
  return ctx.clients.getClient(routerId);
}

export function createScopedInventoryView(
  inventory: FleetInventory,
  principal?: ScopedPrincipal
): FleetInventory {
  if (!principal || (!principal.allowedRoles && !principal.allowedTags)) {
    return inventory;
  }
  const visible = inventory.filterVisibleRouters(principal);
  const creds = new Map(visible.map((r) => [r.router_id, inventory.getCredentials(r.router_id)]));
  return new FleetInventory(inventory.runtimeConfig, visible, creds, inventory.sourceMode);
}
