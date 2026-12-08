// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { SafeModeError } from '../../mikrotik/safeMode.js';
import { BLUEPRINT_NAMES } from '../../services/changeBlueprints.js';
import type {
  ApplyPlannedChangeParams,
  PlanCisRemediationOptions,
  PlanNetworkChangeParams,
  ReconnectPppoeParams,
} from '../../services/mutationPlanner.js';
import { planPoeAwareUpgrade } from '../../services/topology.js';
import { TOOL_OUTPUT_SCHEMAS } from '../outputSchemas.js';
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
import type { RegisteredToolSpec, ToolRuntimeContext } from './types.js';

const PLAN_STEP_SCHEMA = z
  .object({
    ros_path: strictNonEmptyString(256),
    http_method: z.enum(['POST', 'PATCH', 'PUT', 'DELETE']),
    payload: z.record(z.string(), z.unknown()),
  })
  .strict();

const BLUEPRINT_INPUT_SCHEMA = z
  .object({
    name: z.enum(BLUEPRINT_NAMES),
    params: z.record(z.string(), z.unknown()),
  })
  .strict();

const PLAN_CHANGE_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    ros_path: strictNonEmptyString(256).optional(),
    http_method: z.enum(['POST', 'PATCH', 'PUT', 'DELETE']).optional(),
    payload: z.record(z.string(), z.unknown()).optional(),
    steps: z.array(PLAN_STEP_SCHEMA).min(1).max(10).optional(),
    blueprint: BLUEPRINT_INPUT_SCHEMA.optional(),
    justification: strictNonEmptyString(512),
    verify_ping_target: strictNonEmptyString(128).optional(),
    routeros_version: strictNonEmptyString(64).optional(),
    strict_schema_validation: STRICT_BOOL.optional(),
  })
  .strict();

const APPLY_CHANGE_SCHEMA = z
  .object({
    proposal_id: strictNonEmptyString(64),
    confirmation_code: strictNonEmptyString(64),
    safemode_seconds: strictIntRange(10, 300).optional(),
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

const PLAN_CIS_REMEDIATION_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    profile: z.enum(['all', 'base', 'isp', 'corp']).optional(),
    control_ids: z.array(strictNonEmptyString(32)).min(1).max(36).optional(),
    max_steps: strictIntRange(1, 10).optional(),
    management_cidr: strictNonEmptyString(64).optional(),
    mgmt_interface_list: strictNonEmptyString(64).optional(),
    ntp_servers: z.array(strictNonEmptyString(128)).min(1).max(4).optional(),
    syslog_server: strictNonEmptyString(128).optional(),
    syslog_port: strictIntRange(1, 65535).optional(),
    justification: strictNonEmptyString(512).optional(),
    verify_ping_target: strictNonEmptyString(128).optional(),
    routeros_version: strictNonEmptyString(64).optional(),
    strict_schema_validation: STRICT_BOOL.optional(),
  })
  .strict();

const INVALID_PLAN_ERROR_CODES: ReadonlySet<string> = new Set([
  'INVALID_POST_COMMAND',
  'INVALID_PLAN_MODE',
  'SCRIPT_ATTRIBUTE_BLOCKED',
]);

function mapPlanError(err: unknown): never {
  if (err instanceof SafeModeError && INVALID_PLAN_ERROR_CODES.has(err.code)) {
    throw new McpError(ErrorCode.InvalidParams, err.message);
  }
  throw err;
}

function buildApplyParams(
  ctx: ToolRuntimeContext,
  args: z.infer<typeof APPLY_CHANGE_SCHEMA>
): ApplyPlannedChangeParams {
  return {
    ...(stripUndefinedKeys(args) as unknown as ApplyPlannedChangeParams),
    approvalMode: ctx.inventory.runtimeConfig.approvalMode,
    ...(ctx.requestHumanApproval ? { requestHumanApproval: ctx.requestHumanApproval } : {}),
    ...(ctx.principal ? { principal: ctx.principal } : {}),
  };
}

function assertAllUpgradeRoutersVisible(
  ctx: ToolRuntimeContext,
  routerIds: readonly string[]
): void {
  for (const id of routerIds) {
    ctx.inventory.assertRouterVisible(id, ctx.principal);
  }
}

export const MUTATION_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_plan_network_change',
    category: 'mutation',
    definition: {
      name: 'mikrotik_plan_network_change',
      description:
        'Phase 1 of Safe Mode 60s workflow: plan classic single-step, multi-step (1..10 ops LIFO), or typed blueprint mutation with /rest/console/inspect pre-flight validation and rollback CLI preview without mutating the router.',
      annotations: TOOL_ANNOTATIONS.mikrotik_plan_network_change!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'justification'],
        properties: {
          router_id: { type: 'string' },
          ros_path: { type: 'string' },
          http_method: { type: 'string', enum: ['POST', 'PATCH', 'PUT', 'DELETE'] },
          payload: { type: 'object' },
          steps: {
            type: 'array',
            minItems: 1,
            maxItems: 10,
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['ros_path', 'http_method', 'payload'],
              properties: {
                ros_path: { type: 'string' },
                http_method: { type: 'string', enum: ['POST', 'PATCH', 'PUT', 'DELETE'] },
                payload: { type: 'object' },
              },
            },
          },
          blueprint: {
            type: 'object',
            additionalProperties: false,
            required: ['name', 'params'],
            properties: {
              name: { type: 'string', enum: [...BLUEPRINT_NAMES] },
              params: { type: 'object' },
            },
          },
          justification: { type: 'string' },
          verify_ping_target: { type: 'string' },
          routeros_version: { type: 'string' },
          strict_schema_validation: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_plan_network_change!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(PLAN_CHANGE_SCHEMA, rawArgs);
      try {
        const params: PlanNetworkChangeParams = {
          ...(stripUndefinedKeys(args) as unknown as PlanNetworkChangeParams),
          ...(ctx.principal ? { principal: ctx.principal } : {}),
        };
        const data = await ctx.mutationPlanner.planNetworkChange(params);
        return toDualToolResult(data);
      } catch (err) {
        return mapPlanError(err);
      }
    },
  },
  {
    name: 'mikrotik_apply_planned_change',
    category: 'mutation',
    definition: {
      name: 'mikrotik_apply_planned_change',
      description:
        'Phase 2 of Safe Mode 60s workflow: verify single-use proposal + confirmation_code + adaptable human elicitation, arm LIFO rollback scheduler, apply mutation, and verify health/ping.',
      annotations: TOOL_ANNOTATIONS.mikrotik_apply_planned_change!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['proposal_id', 'confirmation_code'],
        properties: {
          proposal_id: { type: 'string' },
          confirmation_code: { type: 'string' },
          safemode_seconds: { type: 'integer', minimum: 10, maximum: 300 },
          dry_run: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_apply_planned_change!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(APPLY_CHANGE_SCHEMA, rawArgs);
      const data = await ctx.mutationPlanner.applyPlannedChange(buildApplyParams(ctx, args));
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_reconnect_pppoe_session!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(RECONNECT_PPPOE_SCHEMA, rawArgs);
      const params: ReconnectPppoeParams = {
        ...(stripUndefinedKeys(args) as unknown as ReconnectPppoeParams),
        ...(ctx.principal ? { principal: ctx.principal } : {}),
      };
      const data = await ctx.mutationPlanner.reconnectPppoeSession(params);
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_plan_poe_aware_upgrade!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(POE_UPGRADE_SCHEMA, rawArgs);
      assertAllUpgradeRoutersVisible(ctx, args.router_ids);
      const data = await planPoeAwareUpgrade(
        ctx.inventory,
        ctx.clients,
        stripUndefinedKeys(args) as unknown as Parameters<typeof planPoeAwareUpgrade>[2]
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_plan_cis_remediation',
    category: 'mutation',
    definition: {
      name: 'mikrotik_plan_cis_remediation',
      description:
        'Translate failed CIS Benchmark directives into a Safe Mode multi-step remediation plan adapted for RouterOS 7.13–7.23 vs >=7.24, separating protected manual_only_directives.',
      annotations: TOOL_ANNOTATIONS.mikrotik_plan_cis_remediation!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          profile: { type: 'string', enum: ['all', 'base', 'isp', 'corp'] },
          control_ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 36 },
          max_steps: { type: 'integer', minimum: 1, maximum: 10 },
          management_cidr: { type: 'string' },
          mgmt_interface_list: { type: 'string' },
          ntp_servers: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 4 },
          syslog_server: { type: 'string' },
          syslog_port: { type: 'integer', minimum: 1, maximum: 65535 },
          justification: { type: 'string' },
          verify_ping_target: { type: 'string' },
          routeros_version: { type: 'string' },
          strict_schema_validation: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_plan_cis_remediation!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(PLAN_CIS_REMEDIATION_SCHEMA, rawArgs);
      const opts: PlanCisRemediationOptions = {
        ...(stripUndefinedKeys(rest) as PlanCisRemediationOptions),
        ...(ctx.principal ? { principal: ctx.principal } : {}),
      };
      const data = await ctx.mutationPlanner.planCisRemediation(router_id, opts);
      return toDualToolResult(data);
    },
  },
];
