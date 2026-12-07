// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import {
  checkSfpOpticalDdm,
  getRouterHealth,
  inspectInterfacesAndL1,
  listFleetRouters,
} from '../../services/diagnostics.js';
import { getL2Topology } from '../../services/topology.js';
import {
  ROUTER_ID_SCHEMA,
  ROUTER_ROLE_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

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

export const INVENTORY_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_list_routers',
    category: 'readonly',
    definition: {
      name: 'mikrotik_list_routers',
      description:
        'List configured MikroTik routers with live bounded HTTPS reachability, model/version, and TLS/TOFU mode (zero secrets).',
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
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(LIST_ROUTERS_SCHEMA, rawArgs);
      const data = await listFleetRouters(
        ctx.inventory,
        ctx.clients,
        ctx.statusCache,
        stripUndefinedKeys(args)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_get_router_health',
    category: 'readonly',
    definition: {
      name: 'mikrotik_get_router_health',
      description:
        'Inspect RouterOS v7 CPU, RAM, uptime, HDD, hardware sensors, and RouterBOARD metadata with CHR graceful degradation.',
      annotations: TOOL_ANNOTATIONS.mikrotik_get_router_health!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: { router_id: { type: 'string' } },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(ROUTER_ONLY_SCHEMA, rawArgs);
      const report = await getRouterHealth(ctx.clients.getClient(args.router_id));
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
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(SFP_SCHEMA, rawArgs);
      const data = await checkSfpOpticalDdm(
        ctx.clients.getClient(args.router_id),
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
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(L1_SCHEMA, rawArgs);
      const data = await inspectInterfacesAndL1(
        ctx.clients.getClient(router_id),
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
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(L2_TOPO_SCHEMA, rawArgs);
      const data = await getL2Topology(ctx.inventory, ctx.clients, stripUndefinedKeys(args));
      return toDualToolResult(data);
    },
  },
];
