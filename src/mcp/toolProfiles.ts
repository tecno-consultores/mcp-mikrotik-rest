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
  'mikrotik_plan_poe_aware_upgrade',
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
  'mikrotik_plan_cis_remediation',
]);

const NOC_L1_TOOLS: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_check_sfp_optical_ddm',
  'mikrotik_inspect_interfaces_and_l1',
  'mikrotik_get_l2_topology',
  'mikrotik_plan_poe_aware_upgrade',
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
]);

const CORE_ROUTING_TOOLS: readonly string[] = Object.freeze([
  'mikrotik_list_routers',
  'mikrotik_get_router_health',
  'mikrotik_check_sfp_optical_ddm',
  'mikrotik_inspect_interfaces_and_l1',
  'mikrotik_get_l2_topology',
  'mikrotik_plan_poe_aware_upgrade',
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

const DUAL_AUDIT_MUTATE_TOOL_NAMES: ReadonlySet<string> = new Set([
  'mikrotik_plan_cis_remediation',
]);

export function getRequiredScopesForTool(toolName: string): readonly McpScope[] {
  if (DUAL_AUDIT_MUTATE_TOOL_NAMES.has(toolName)) {
    return ['mikrotik:audit', 'mikrotik:mutate'];
  }
  if (MUTATION_TOOL_NAMES.has(toolName)) {
    return ['mikrotik:mutate'];
  }
  return AUDIT_SCOPE_TOOL_NAMES.has(toolName) ? ['mikrotik:audit'] : ['mikrotik:read'];
}

export function getRequiredScopeForTool(toolName: string): McpScope {
  const scopes = getRequiredScopesForTool(toolName);
  return scopes[scopes.length - 1] ?? 'mikrotik:read';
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
  const hasAllScopes = getRequiredScopesForTool(toolName).every((scope) =>
    principalHasScope(principal, scope)
  );
  return inPrincipalProfile && hasAllScopes;
}

function assertPrincipalAuthorizedForTool(toolName: string, principal: ScopedPrincipal): void {
  if (!isToolAllowedInProfile(toolName, principal.toolsetProfile)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Tool '${toolName}' is not permitted for principal '${principal.principalId}' (profile '${principal.toolsetProfile}').`
    );
  }
  const missingScope = getRequiredScopesForTool(toolName).find(
    (scope) => !principalHasScope(principal, scope)
  );
  if (missingScope) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Principal '${principal.principalId}' lacks required scope '${missingScope}' for tool '${toolName}'.`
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

export interface CapabilityAccessPolicy {
  readonly primaryTool?: string;
  readonly requiresMutations?: boolean;
  readonly requiredScope?: McpScope;
}

function isMutationModeBlocked(policy: CapabilityAccessPolicy, ctx: ToolRuntimeContext): boolean {
  const cfg = ctx.inventory.runtimeConfig;
  return Boolean(policy.requiresMutations) && (!cfg.enableMutations || cfg.readOnlyMode);
}

function isPrimaryToolAuthorized(policy: CapabilityAccessPolicy, ctx: ToolRuntimeContext): boolean {
  if (!policy.primaryTool) {
    return true;
  }
  return isToolAuthorizedForRequest(
    policy.primaryTool,
    ctx.inventory.runtimeConfig.toolsetProfile,
    ctx.principal
  );
}

export function isCapabilityAuthorizedForContext(
  policy: CapabilityAccessPolicy,
  ctx: ToolRuntimeContext
): boolean {
  if (isMutationModeBlocked(policy, ctx)) {
    return false;
  }
  if (!isPrimaryToolAuthorized(policy, ctx)) {
    return false;
  }
  return !policy.requiredScope || principalHasScope(ctx.principal, policy.requiredScope);
}

function assertRequiredScopeForContext(
  label: string,
  requiredScope: McpScope | undefined,
  principal?: ScopedPrincipal
): void {
  if (!requiredScope || principalHasScope(principal, requiredScope)) {
    return;
  }
  const id = principal?.principalId ?? 'unknown';
  throw new McpError(
    ErrorCode.InvalidRequest,
    `Principal '${id}' lacks required scope '${requiredScope}' for ${label}.`
  );
}

export function assertCapabilityAuthorizedForContext(
  label: string,
  policy: CapabilityAccessPolicy,
  ctx: ToolRuntimeContext
): void {
  if (isMutationModeBlocked(policy, ctx)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `${label} is disabled in read-only mode (MIKROTIK_ENABLE_MUTATIONS=false or --read-only).`
    );
  }
  if (policy.primaryTool) {
    assertToolAuthorizedForRequest(
      policy.primaryTool,
      ctx.inventory.runtimeConfig.toolsetProfile,
      ctx.principal
    );
  }
  assertRequiredScopeForContext(label, policy.requiredScope, ctx.principal);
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
