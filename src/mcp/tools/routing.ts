// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { BGP_COMMUNITY_ALLOWLIST } from '../../security/redactor.js';
import {
  inspectRoutingBgpOspf,
  inspectRoutingDeep,
  queryBgpLookingGlass,
} from '../../services/routing.js';
import { TOOL_OUTPUT_SCHEMAS } from '../outputSchemas.js';
import {
  ROUTER_ID_SCHEMA,
  parseStrictToolArgs,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { getAuthorizedRouterClient } from '../toolProfiles.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

const BGP_OSPF_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    protocol: z.enum(['bgp', 'ospf', 'all']).optional(),
  })
  .strict();

const LOOKING_GLASS_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    query_type: z.enum(['route', 'advertised']).optional(),
    prefix: strictNonEmptyString(64).optional(),
    peer_session: strictNonEmptyString(64).optional(),
  })
  .strict();

const ROUTING_DEEP_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    dns_test_domain: strictNonEmptyString(253).optional(),
    limit: strictIntRange(1, 100).optional(),
  })
  .strict();

export const ROUTING_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_inspect_routing_bgp_ospf',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_routing_bgp_ospf',
      description:
        'Inspect RouterOS v7 BGP sessions/connections (redacting tcp-md5-key) and OSPF neighbors/instances.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_routing_bgp_ospf!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          protocol: { type: 'string', enum: ['bgp', 'ospf', 'all'] },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_routing_bgp_ospf!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(BGP_OSPF_SCHEMA, rawArgs);
      const data = await inspectRoutingBgpOspf(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.protocol
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_query_bgp_looking_glass',
    category: 'readonly',
    definition: {
      name: 'mikrotik_query_bgp_looking_glass',
      description:
        'Query active BGP routes or advertised prefixes while preserving non-secret BGP community attributes.',
      annotations: TOOL_ANNOTATIONS.mikrotik_query_bgp_looking_glass!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          query_type: { type: 'string', enum: ['route', 'advertised'] },
          prefix: { type: 'string' },
          peer_session: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_query_bgp_looking_glass!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(LOOKING_GLASS_SCHEMA, rawArgs);
      const data = await queryBgpLookingGlass(
        getAuthorizedRouterClient(ctx, router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data, { allowlistKeys: BGP_COMMUNITY_ALLOWLIST });
    },
  },
  {
    name: 'mikrotik_inspect_routing_deep',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_routing_deep',
      description:
        'Deep routing inspection: BFD, BGP, v7 routing filters, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS, sanitized RADIUS, and passive DNS cache.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_routing_deep!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          dns_test_domain: { type: 'string' },
          limit: { type: 'integer', minimum: 1, maximum: 100 },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_routing_deep!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(ROUTING_DEEP_SCHEMA, rawArgs);
      const data = await inspectRoutingDeep(
        getAuthorizedRouterClient(ctx, router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
];
