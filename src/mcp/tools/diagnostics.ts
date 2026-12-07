// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import {
  detectTrafficAnomalies,
  executeReadonlyQuery,
  getRouterLogs,
  inspectIspServices,
  profileRouterPerformance,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../services/diagnostics.js';
import {
  ROUTER_ID_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

const READONLY_QUERY_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    ros_path: strictNonEmptyString(256),
    filters: z.record(z.string().min(1).max(64), z.string().max(256)).optional(),
    proplist: z.array(strictNonEmptyString(64)).max(32).optional(),
    limit: strictIntRange(1, 100).optional(),
  })
  .strict();

const LIVE_DIAG_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    tool: z.enum(['ping', 'traceroute']),
    target: strictNonEmptyString(256),
    count: strictIntRange(1, 5).optional(),
    vrf: strictNonEmptyString(64).optional(),
    src_address: strictNonEmptyString(64).optional(),
    interface: strictNonEmptyString(64).optional(),
    size: strictIntRange(28, 1500).optional(),
    do_not_fragment: STRICT_BOOL.optional(),
    max_hops: strictIntRange(1, 30).optional(),
    ip_version: z.enum(['ipv4', 'ipv6']).optional(),
  })
  .strict();

const DIAG_360_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    target_ip: strictNonEmptyString(64),
    interface: strictNonEmptyString(64).optional(),
  })
  .strict();

const PROFILE_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    include_profile: STRICT_BOOL.optional(),
    duration_seconds: strictIntRange(1, 3).optional(),
    force_on_high_cpu: STRICT_BOOL.optional(),
  })
  .strict();

const ANOMALY_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    threshold_packets: strictIntRange(1, 10_000_000).optional(),
    threshold_pps: strictIntRange(1, 10_000_000).optional(),
    threshold_conns: strictIntRange(1, 10_000_000).optional(),
  })
  .strict();

const ISP_SERVICES_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    scope: z.enum([
      'ppp_bras',
      'ipam_pools',
      'qos_queues',
      'switching_rogue_dhcp',
      'sdwan_tunnels',
      'wifi_rf',
    ]),
    limit: strictIntRange(1, 100).optional(),
  })
  .strict();

const LOGS_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    limit: strictIntRange(1, 500).optional(),
    severity_min: z.enum(['debug', 'info', 'warning', 'error', 'critical']).optional(),
    topic_contains: strictNonEmptyString(64).optional(),
    search_text: strictNonEmptyString(128).optional(),
  })
  .strict();

export const DIAGNOSTIC_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_query_readonly',
    category: 'readonly',
    definition: {
      name: 'mikrotik_query_readonly',
      description:
        'Universal zero-trust RouterOS v7 read-only REST query guarded by 5 security barriers (34-path denylist, verb blocker, anti-OOM, deep redaction).',
      annotations: TOOL_ANNOTATIONS.mikrotik_query_readonly!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'ros_path'],
        properties: {
          router_id: { type: 'string' },
          ros_path: { type: 'string' },
          filters: { type: 'object', additionalProperties: { type: 'string' } },
          proplist: { type: 'array', items: { type: 'string' }, maxItems: 32 },
          limit: { type: 'integer', minimum: 1, maximum: 100 },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(READONLY_QUERY_SCHEMA, rawArgs);
      const data = await executeReadonlyQuery(
        ctx.clients.getClient(router_id),
        stripUndefinedKeys(rest) as unknown as Parameters<typeof executeReadonlyQuery>[1]
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_run_live_diagnostic',
    category: 'readonly',
    definition: {
      name: 'mikrotik_run_live_diagnostic',
      description:
        'Execute bounded RouterOS v7 ping (1..5 packets) or traceroute (1..30 hops) with RTT min/avg/max and packet loss summary.',
      annotations: TOOL_ANNOTATIONS.mikrotik_run_live_diagnostic!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'tool', 'target'],
        properties: {
          router_id: { type: 'string' },
          tool: { type: 'string', enum: ['ping', 'traceroute'] },
          target: { type: 'string' },
          count: { type: 'integer', minimum: 1, maximum: 5 },
          vrf: { type: 'string' },
          src_address: { type: 'string' },
          interface: { type: 'string' },
          size: { type: 'integer', minimum: 28, maximum: 1500 },
          do_not_fragment: { type: 'boolean' },
          max_hops: { type: 'integer', minimum: 1, maximum: 30 },
          ip_version: { type: 'string', enum: ['ipv4', 'ipv6'] },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(LIVE_DIAG_SCHEMA, rawArgs);
      const { router_id, ...rest } = args;
      const cleanParams = stripUndefinedKeys(rest) as unknown as Parameters<
        typeof runLiveDiagnostic
      >[1];
      const data = await runLiveDiagnostic(ctx.clients.getClient(router_id), cleanParams);
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_run_360_diagnostics',
    category: 'readonly',
    definition: {
      name: 'mikrotik_run_360_diagnostics',
      description:
        'Composite 360-degree path diagnostic: multi-MTU DF pings (64/512/1500B total IP size), correlated logs, and bounded Torch on dynamically resolved egress interface.',
      annotations: TOOL_ANNOTATIONS.mikrotik_run_360_diagnostics!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'target_ip'],
        properties: {
          router_id: { type: 'string' },
          target_ip: { type: 'string' },
          interface: { type: 'string' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(DIAG_360_SCHEMA, rawArgs);
      const data = await run360Diagnostics(
        ctx.clients.getClient(args.router_id),
        args.target_ip,
        args.interface
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_profile_router_performance',
    category: 'readonly',
    definition: {
      name: 'mikrotik_profile_router_performance',
      description:
        'Inspect per-core CPU load (>=90% alert), FastPath/FastTrack/L3HW offload, and /tool/profile guarded by CPU>=95% anti-saturation protection.',
      annotations: TOOL_ANNOTATIONS.mikrotik_profile_router_performance!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          include_profile: { type: 'boolean' },
          duration_seconds: { type: 'integer', minimum: 1, maximum: 3 },
          force_on_high_cpu: { type: 'boolean' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(PROFILE_SCHEMA, rawArgs);
      const data = await profileRouterPerformance(
        ctx.clients.getClient(router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_detect_traffic_anomalies',
    category: 'readonly',
    definition: {
      name: 'mikrotik_detect_traffic_anomalies',
      description:
        'Compute Conntrack utilization_pct and detect top source/destination connection and packet spikes from bounded connection table samples.',
      annotations: TOOL_ANNOTATIONS.mikrotik_detect_traffic_anomalies!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          threshold_packets: { type: 'integer', minimum: 1, maximum: 10000000 },
          threshold_pps: { type: 'integer', minimum: 1, maximum: 10000000 },
          threshold_conns: { type: 'integer', minimum: 1, maximum: 10000000 },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(ANOMALY_SCHEMA, rawArgs);
      const data = await detectTrafficAnomalies(
        ctx.clients.getClient(router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_inspect_isp_services',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_isp_services',
      description:
        'Inspect ISP and enterprise subsystems (ppp_bras, ipam_pools, qos_queues, switching_rogue_dhcp, sdwan_tunnels, wifi_rf) with redaction and CHR degradation.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_isp_services!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'scope'],
        properties: {
          router_id: { type: 'string' },
          scope: {
            type: 'string',
            enum: [
              'ppp_bras',
              'ipam_pools',
              'qos_queues',
              'switching_rogue_dhcp',
              'sdwan_tunnels',
              'wifi_rf',
            ],
          },
          limit: { type: 'integer', minimum: 1, maximum: 100 },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(ISP_SERVICES_SCHEMA, rawArgs);
      const data = await inspectIspServices(
        ctx.clients.getClient(args.router_id),
        args.scope,
        args.limit
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_get_router_logs',
    category: 'readonly',
    definition: {
      name: 'mikrotik_get_router_logs',
      description:
        'Read filtered and redacted RouterOS logs from /rest/log/print by severity, topic, or search text.',
      annotations: TOOL_ANNOTATIONS.mikrotik_get_router_logs!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          limit: { type: 'integer', minimum: 1, maximum: 500 },
          severity_min: { type: 'string', enum: ['debug', 'info', 'warning', 'error', 'critical'] },
          topic_contains: { type: 'string' },
          search_text: { type: 'string' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(LOGS_SCHEMA, rawArgs);
      const data = await getRouterLogs(ctx.clients.getClient(router_id), stripUndefinedKeys(rest));
      return toDualToolResult(data);
    },
  },
];
