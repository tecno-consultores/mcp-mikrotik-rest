// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { principalHasScope } from '../../security/rbac.js';
import {
  checkSfpOpticalDdm,
  getRouterHealth,
  inspectInterfacesAndL1,
  listFleetRouters,
  type ListRoutersFilter,
} from '../../services/diagnostics.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../services/topology.js';
import { TOOL_OUTPUT_SCHEMAS } from '../outputSchemas.js';
import {
  ROUTER_ID_SCHEMA,
  ROUTER_ROLE_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictFiniteRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { createScopedInventoryView, getAuthorizedRouterClient } from '../toolProfiles.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec, ToolRuntimeContext } from './types.js';

const LIST_ROUTERS_SCHEMA = z
  .object({
    status_filter: z.enum(['online', 'offline', 'all']).optional(),
    role_filter: ROUTER_ROLE_SCHEMA.optional(),
    tag: strictNonEmptyString(64).optional(),
  })
  .strict();

const ROUTER_ONLY_SCHEMA = z.object({ router_id: ROUTER_ID_SCHEMA }).strict();

const SFP_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    interface_name: strictNonEmptyString(64).optional(),
  })
  .strict();

const L1_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    interface_names: z.array(strictNonEmptyString(64)).max(32).optional(),
    include_traffic_sample: STRICT_BOOL.optional(),
    only_anomalies: STRICT_BOOL.optional(),
  })
  .strict();

const L2_TOPO_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA.optional(),
    include_poe: STRICT_BOOL.optional(),
  })
  .strict();

const POE_UPGRADE_SCHEMA = z
  .object({
    router_ids: z.array(ROUTER_ID_SCHEMA).min(1).max(64),
    channel: z.enum(['stable', 'long-term', 'testing', 'development']).optional(),
    safety_stop_threshold_percent: strictFiniteRange(0.1, 100.0).optional(),
    check_for_updates: STRICT_BOOL.optional(),
  })
  .strict();

function assertAllUpgradeRoutersVisible(
  ctx: ToolRuntimeContext,
  routerIds: readonly string[]
): void {
  for (const id of routerIds) {
    ctx.inventory.assertRouterVisible(id, ctx.principal);
  }
}

function assertMutateScopeForUpgrade(ctx: ToolRuntimeContext): void {
  if (principalHasScope(ctx.principal, 'mikrotik:mutate')) {
    return;
  }
  const id = ctx.principal?.principalId ?? 'unknown';
  throw new McpError(
    ErrorCode.InvalidRequest,
    `Principal '${id}' lacks required scope 'mikrotik:mutate' for mikrotik_plan_poe_aware_upgrade(check_for_updates=true).`
  );
}

function assertCheckForUpdatesAuthorized(ctx: ToolRuntimeContext): void {
  const cfg = ctx.inventory.runtimeConfig;
  if (!cfg.enableMutations || cfg.readOnlyMode) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      'WRITE_GATE_DENIED: mikrotik_plan_poe_aware_upgrade(check_for_updates=true) requires MIKROTIK_ENABLE_MUTATIONS=true and non-read-only mode.'
    );
  }
  assertMutateScopeForUpgrade(ctx);
}

export const INVENTORY_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_list_routers',
    category: 'readonly',
    definition: {
      name: 'mikrotik_list_routers',
      description:
        'List configured MikroTik routers with live bounded HTTPS reachability, circuit breaker state, model/version, and TLS/TOFU mode (zero secrets).',
      annotations: TOOL_ANNOTATIONS.mikrotik_list_routers!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          status_filter: { type: 'string', enum: ['online', 'offline', 'all'] },
          role_filter: {
            type: 'string',
            enum: ['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'],
          },
          tag: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_list_routers!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(LIST_ROUTERS_SCHEMA, rawArgs);
      const filter: ListRoutersFilter = {
        ...(stripUndefinedKeys(args) as ListRoutersFilter),
        ...(ctx.principal ? { principal: ctx.principal } : {}),
        circuit_breaker_lookup: ctx.clients,
      };
      const data = await listFleetRouters(ctx.inventory, ctx.clients, ctx.statusCache, filter);
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_get_router_health',
    category: 'readonly',
    definition: {
      name: 'mikrotik_get_router_health',
      description:
        'Inspect RouterOS v7 CPU, RAM, uptime, HDD, hardware sensors, RouterBOARD metadata, and TLS certificate summary with CHR graceful degradation.',
      annotations: TOOL_ANNOTATIONS.mikrotik_get_router_health!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: { router_id: { type: 'string' } },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_get_router_health!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(ROUTER_ONLY_SCHEMA, rawArgs);
      const report = await getRouterHealth(getAuthorizedRouterClient(ctx, args.router_id));
      return toDualToolResult(report as unknown as Record<string, unknown>);
    },
  },
  {
    name: 'mikrotik_check_sfp_optical_ddm',
    category: 'readonly',
    definition: {
      name: 'mikrotik_check_sfp_optical_ddm',
      description:
        'Auto-discover up to 16 SFP/QSFP optical interfaces and evaluate DDM Rx/Tx power, bias, temperature, and optical semaphore.',
      annotations: TOOL_ANNOTATIONS.mikrotik_check_sfp_optical_ddm!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          interface_name: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_check_sfp_optical_ddm!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(SFP_SCHEMA, rawArgs);
      const data = await checkSfpOpticalDdm(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.interface_name
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_inspect_interfaces_and_l1',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_interfaces_and_l1',
      description:
        'Inspect Ethernet L1/L2 counters (CRC/FCS, drops, degraded speeds, link-downs, flags) with optional bounded traffic sample.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_interfaces_and_l1!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          interface_names: { type: 'array', items: { type: 'string' }, maxItems: 32 },
          include_traffic_sample: { type: 'boolean' },
          only_anomalies: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_interfaces_and_l1!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(L1_SCHEMA, rawArgs);
      const data = await inspectInterfacesAndL1(
        getAuthorizedRouterClient(ctx, router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_get_l2_topology',
    category: 'readonly',
    definition: {
      name: 'mikrotik_get_l2_topology',
      description:
        'Build physical L2 topology graph from MNDP/LLDP neighbors and PoE-out status for a router or entire fleet.',
      annotations: TOOL_ANNOTATIONS.mikrotik_get_l2_topology!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          router_id: { type: 'string' },
          include_poe: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_get_l2_topology!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(L2_TOPO_SCHEMA, rawArgs);
      if (args.router_id !== undefined) {
        ctx.inventory.assertRouterVisible(args.router_id, ctx.principal);
      }
      const scopedInv = createScopedInventoryView(ctx.inventory, ctx.principal);
      const data = await getL2Topology(scopedInv, ctx.clients, stripUndefinedKeys(args));
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_plan_poe_aware_upgrade',
    category: 'readonly',
    definition: {
      name: 'mikrotik_plan_poe_aware_upgrade',
      description:
        'Compute reverse-DAG PoE-aware upgrade waves (PoE leaves first, PoE switches/core last) passively by default; optional check_for_updates=true gated across all target routers.',
      annotations: TOOL_ANNOTATIONS.mikrotik_plan_poe_aware_upgrade!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_ids'],
        properties: {
          router_ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 64 },
          channel: { type: 'string', enum: ['stable', 'long-term', 'testing', 'development'] },
          safety_stop_threshold_percent: { type: 'number', minimum: 0.1, maximum: 100 },
          check_for_updates: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_plan_poe_aware_upgrade!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(POE_UPGRADE_SCHEMA, rawArgs);
      assertAllUpgradeRoutersVisible(ctx, args.router_ids);
      if (args.check_for_updates === true) {
        assertCheckForUpdatesAuthorized(ctx);
      }
      const data = await planPoeAwareUpgrade(
        ctx.inventory,
        ctx.clients,
        stripUndefinedKeys(args) as unknown as Parameters<typeof planPoeAwareUpgrade>[2]
      );
      return toDualToolResult(data);
    },
  },
];
