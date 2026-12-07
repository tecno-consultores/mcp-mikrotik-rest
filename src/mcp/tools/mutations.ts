// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { SafeModeError } from '../../mikrotik/safeMode.js';
import { planPoeAwareUpgrade } from '../../services/topology.js';
import {
  ROUTER_ID_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictFiniteRange,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

const PLAN_CHANGE_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    ros_path: strictNonEmptyString(256),
    http_method: z.enum(['POST', 'PATCH', 'PUT', 'DELETE']),
    payload: z.record(z.string(), z.unknown()),
    justification: strictNonEmptyString(512),
  })
  .strict();

const APPLY_CHANGE_SCHEMA = z
  .object({
    proposal_id: strictNonEmptyString(64),
    confirmation_code: strictNonEmptyString(64),
    safemode_seconds: strictIntRange(30, 300).optional(),
    dry_run: STRICT_BOOL.optional(),
  })
  .strict();

const RECONNECT_PPPOE_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    pppoe_username: strictNonEmptyString(128),
    reason: strictNonEmptyString(256),
    confirm: STRICT_BOOL.optional(),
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

export const MUTATION_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_plan_network_change',
    category: 'mutation',
    definition: {
      name: 'mikrotik_plan_network_change',
      description:
        'Phase 1 of Safe Mode 60s workflow: validate path, inspect before-state, generate escaped rollback CLI script, and issue ephemeral proposal_id + confirmation_code without mutating the router.',
      annotations: TOOL_ANNOTATIONS.mikrotik_plan_network_change!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'ros_path', 'http_method', 'payload', 'justification'],
        properties: {
          router_id: { type: 'string' },
          ros_path: { type: 'string' },
          http_method: { type: 'string', enum: ['POST', 'PATCH', 'PUT', 'DELETE'] },
          payload: { type: 'object' },
          justification: { type: 'string' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(PLAN_CHANGE_SCHEMA, rawArgs);
      try {
        const data = await ctx.mutationPlanner.planNetworkChange(args);
        return toDualToolResult(data);
      } catch (err) {
        if (err instanceof SafeModeError && err.code === 'INVALID_POST_COMMAND') {
          throw new McpError(ErrorCode.InvalidParams, err.message);
        }
        throw err;
      }
    },
  },
  {
    name: 'mikrotik_apply_planned_change',
    category: 'mutation',
    definition: {
      name: 'mikrotik_apply_planned_change',
      description:
        'Phase 2 of Safe Mode 60s workflow: verify single-use proposal + confirmation_code, arm router-clock rollback scheduler, apply mutation, and verify health (or dry_run preview without consuming proposal).',
      annotations: TOOL_ANNOTATIONS.mikrotik_apply_planned_change!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['proposal_id', 'confirmation_code'],
        properties: {
          proposal_id: { type: 'string' },
          confirmation_code: { type: 'string' },
          safemode_seconds: { type: 'integer', minimum: 30, maximum: 300 },
          dry_run: { type: 'boolean' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(APPLY_CHANGE_SCHEMA, rawArgs);
      const data = await ctx.mutationPlanner.applyPlannedChange(
        stripUndefinedKeys(args) as unknown as Parameters<
          typeof ctx.mutationPlanner.applyPlannedChange
        >[0]
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_reconnect_pppoe_session',
    category: 'mutation',
    definition: {
      name: 'mikrotik_reconnect_pppoe_session',
      description:
        'Preview an active PPPoE session (confirm=false) or dynamically resolve .id and disconnect it to trigger reconnection (confirm=true).',
      annotations: TOOL_ANNOTATIONS.mikrotik_reconnect_pppoe_session!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'pppoe_username', 'reason'],
        properties: {
          router_id: { type: 'string' },
          pppoe_username: { type: 'string' },
          reason: { type: 'string' },
          confirm: { type: 'boolean' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(RECONNECT_PPPOE_SCHEMA, rawArgs);
      const data = await ctx.mutationPlanner.reconnectPppoeSession(
        stripUndefinedKeys(args) as unknown as Parameters<
          typeof ctx.mutationPlanner.reconnectPppoeSession
        >[0]
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_plan_poe_aware_upgrade',
    category: 'mutation',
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
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(POE_UPGRADE_SCHEMA, rawArgs);
      const data = await planPoeAwareUpgrade(
        ctx.inventory,
        ctx.clients,
        stripUndefinedKeys(args) as unknown as Parameters<typeof planPoeAwareUpgrade>[2]
      );
      return toDualToolResult(data);
    },
  },
];
