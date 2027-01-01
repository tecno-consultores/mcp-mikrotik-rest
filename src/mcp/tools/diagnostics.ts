// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { ConsoleSchemaInspector } from '../../mikrotik/consoleInspect.js';
import {
  MAX_READONLY_GROUP_BY_LEN,
  MAX_READONLY_OFFSET,
  ReadonlyGuardError,
  isValidReadonlyGroupBy,
} from '../../mikrotik/readonlyGuard.js';
import {
  ISP_METADATA_ALLOWLIST,
  detectTrafficAnomalies,
  executeReadonlyQuery,
  getRouterLogs,
  inspectIspServices,
  profileRouterPerformance,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../services/diagnostics.js';
import { MODERN_V7_DOMAINS, inspectModernRouterOsV7 } from '../../services/modernV7.js';
import { MaintenanceWavePlanError, planMaintenanceWaves } from '../../services/maintenanceWaves.js';
import { TOOL_OUTPUT_SCHEMAS } from '../outputSchemas.js';
import {
  ROUTER_ID_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { getAuthorizedRouterClient } from '../toolProfiles.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

const READONLY_QUERY_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    ros_path: strictNonEmptyString(256),
    filters: z.record(z.string().min(1).max(64), z.string().max(256)).optional(),
    proplist: z.array(strictNonEmptyString(64)).max(32).optional(),
    limit: strictIntRange(1, 100).optional(),
    offset: strictIntRange(0, MAX_READONLY_OFFSET).optional(),
    compact: STRICT_BOOL.optional(),
    group_by: z
      .string()
      .min(1)
      .max(MAX_READONLY_GROUP_BY_LEN)
      .refine(
        isValidReadonlyGroupBy,
        'group_by must match ^\\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$ (1..64 chars)'
      )
      .optional(),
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
    topics: z
      .union([strictNonEmptyString(64), z.array(strictNonEmptyString(64)).min(1).max(16)])
      .optional(),
    search_text: strictNonEmptyString(128).optional(),
  })
  .strict();

const INSPECT_MENU_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    menu_path: strictNonEmptyString(256),
    routeros_version: strictNonEmptyString(64).optional(),
  })
  .strict();

const MAINTENANCE_DEP_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    depends_on: ROUTER_ID_SCHEMA,
  })
  .strict();

const MAINTENANCE_GATES_SCHEMA = z
  .object({
    max_cpu_pct: strictIntRange(1, 100).optional(),
    min_free_memory_pct: strictIntRange(1, 99).optional(),
    require_bgp_sessions_established: STRICT_BOOL.optional(),
    max_interface_errors: strictIntRange(0, 1_000_000).optional(),
  })
  .strict();

const PLAN_MAINTENANCE_WAVES_SCHEMA = z
  .object({
    router_ids: z.array(ROUTER_ID_SCHEMA).min(1).max(64),
    dependencies: z.array(MAINTENANCE_DEP_SCHEMA).max(128).optional(),
    window_start_utc: strictNonEmptyString(64),
    window_duration_minutes: strictIntRange(5, 1440),
    max_parallel_per_wave: strictIntRange(1, 20).optional(),
    estimated_minutes_per_wave: strictIntRange(1, 120).optional(),
    telemetry_gates: MAINTENANCE_GATES_SCHEMA.optional(),
  })
  .strict();

const INSPECT_MODERN_V7_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    domain: z.enum(MODERN_V7_DOMAINS),
    stale_handshake_seconds: strictIntRange(0, 86_400).optional(),
  })
  .strict();

export const DIAGNOSTIC_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_query_readonly',
    category: 'readonly',
    definition: {
      name: 'mikrotik_query_readonly',
      description:
        'Universal zero-trust RouterOS v7 read-only REST query guarded by 5 security barriers (denylist, verb blocker, anti-OOM pagination with offset/next_offset, compact mode, in-memory group_by aggregation, deep redaction).',
      annotations: TOOL_ANNOTATIONS.mikrotik_query_readonly!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'ros_path'],
        properties: {
          router_id: {
            type: 'string',
            description: 'Target router identifier from mikrotik_list_routers.',
          },
          ros_path: {
            type: 'string',
            description:
              'Canonical RouterOS v7 menu path without leading /rest or trailing /print (e.g., "ip/firewall/address-list", "ip/address").',
          },
          filters: {
            type: 'object',
            additionalProperties: { type: 'string' },
            description:
              'Exact key-value equality filters translated to server-side RouterOS .query predicates (mandatory on ip/route, ipv6/route, routing/route, ip/firewall/connection, ipv6/firewall/connection).',
          },
          proplist: {
            type: 'array',
            items: { type: 'string' },
            maxItems: 32,
            description:
              'Optional RouterOS .proplist attribute subset to minimize payload size (max 32 attributes).',
          },
          limit: {
            type: 'integer',
            minimum: 1,
            maximum: 100,
            description:
              'Page size (1..100, default 50). This is a per-page limit, NOT a hard table cutoff; when has_more is true, continue paginating with offset: next_offset.',
          },
          offset: {
            type: 'integer',
            minimum: 0,
            maximum: MAX_READONLY_OFFSET,
            description:
              'Zero-based pagination offset (0..10000, default 0). When has_more is true, pass next_offset from the previous response to fetch the next page.',
          },
          compact: {
            type: 'boolean',
            description:
              'When true, strips volatile live traffic/timestamp counters from returned items to reduce payload noise (default false).',
          },
          group_by: {
            type: 'string',
            minLength: 1,
            maxLength: MAX_READONLY_GROUP_BY_LEN,
            pattern: '^\\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$',
            description:
              'Optional RouterOS attribute name (e.g., "list", "dynamic", "routing-table") to group and count distinct redacted values in memory in one call. Sends minimal .proplist: [group_by] when proplist is omitted, enforces all 5 security barriers, sorts by count DESC then value ASC, paginates groups with limit/offset, and returns groups[] with items: [].',
          },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_query_readonly!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(READONLY_QUERY_SCHEMA, rawArgs);
      try {
        const data = await executeReadonlyQuery(
          getAuthorizedRouterClient(ctx, router_id),
          stripUndefinedKeys(rest) as unknown as Parameters<typeof executeReadonlyQuery>[1]
        );
        return toDualToolResult(data);
      } catch (err) {
        if (err instanceof ReadonlyGuardError && err.code === 'HIGH_CARDINALITY_FILTERS_REQUIRED') {
          throw new McpError(ErrorCode.InvalidParams, err.message);
        }
        throw err;
      }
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_run_live_diagnostic!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(LIVE_DIAG_SCHEMA, rawArgs);
      const { router_id, ...rest } = args;
      const cleanParams = stripUndefinedKeys(rest) as unknown as Parameters<
        typeof runLiveDiagnostic
      >[1];
      const data = await runLiveDiagnostic(getAuthorizedRouterClient(ctx, router_id), cleanParams);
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_run_360_diagnostics!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(DIAG_360_SCHEMA, rawArgs);
      const data = await run360Diagnostics(
        getAuthorizedRouterClient(ctx, args.router_id),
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_profile_router_performance!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(PROFILE_SCHEMA, rawArgs);
      const data = await profileRouterPerformance(
        getAuthorizedRouterClient(ctx, router_id),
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_detect_traffic_anomalies!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(ANOMALY_SCHEMA, rawArgs);
      const data = await detectTrafficAnomalies(
        getAuthorizedRouterClient(ctx, router_id),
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_isp_services!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(ISP_SERVICES_SCHEMA, rawArgs);
      const data = await inspectIspServices(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.scope,
        args.limit
      );
      return toDualToolResult(data, { allowlistKeys: ISP_METADATA_ALLOWLIST });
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
          topics: {
            oneOf: [
              { type: 'string' },
              { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 16 },
            ],
          },
          search_text: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_get_router_logs!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(LOGS_SCHEMA, rawArgs);
      const data = await getRouterLogs(
        getAuthorizedRouterClient(ctx, router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_inspect_menu_schema',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_menu_schema',
      description:
        'Inspect RouterOS v7 menu syntax and child commands via cached /rest/console/inspect with automatic HTTP 403/404 fallback to the offline 7.13..7.25+ compatibility dictionary.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_menu_schema!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'menu_path'],
        properties: {
          router_id: { type: 'string' },
          menu_path: { type: 'string' },
          routeros_version: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_menu_schema!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(INSPECT_MENU_SCHEMA, rawArgs);
      const inspector = ctx.schemaInspector ?? new ConsoleSchemaInspector();
      const inspection = await inspector.inspectMenu(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.menu_path,
        args.routeros_version
      );
      return toDualToolResult({ router_id: args.router_id, ...inspection });
    },
  },
  {
    name: 'mikrotik_inspect_modern_v7',
    category: 'readonly',
    definition: {
      name: 'mikrotik_inspect_modern_v7',
      description:
        'Inspect modern RouterOS v7.13–v7.25+ domains (certificates, wireguard_vpn, ipsec_ikev2, containers without /container/envs, netwatch_v7, bgp_evpn_rpki, doh, vrf, ipv6_nd) with hardware graceful degradation.',
      annotations: TOOL_ANNOTATIONS.mikrotik_inspect_modern_v7!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id', 'domain'],
        properties: {
          router_id: { type: 'string' },
          domain: {
            type: 'string',
            enum: [
              'certificates',
              'wireguard_vpn',
              'ipsec_ikev2',
              'containers',
              'netwatch_v7',
              'bgp_evpn_rpki',
              'doh',
              'vrf',
              'ipv6_nd',
            ],
          },
          stale_handshake_seconds: { type: 'integer', minimum: 0, maximum: 86400 },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_inspect_modern_v7!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(INSPECT_MODERN_V7_SCHEMA, rawArgs);
      const opts =
        args.stale_handshake_seconds !== undefined
          ? { staleHandshakeSeconds: args.stale_handshake_seconds }
          : {};
      const report = await inspectModernRouterOsV7(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.router_id,
        args.domain,
        opts
      );
      return toDualToolResult(report as unknown as Record<string, unknown>);
    },
  },
  {
    name: 'mikrotik_plan_maintenance_waves',
    category: 'readonly',
    definition: {
      name: 'mikrotik_plan_maintenance_waves',
      description:
        'Compute dependency-ordered multi-router maintenance waves inside a scheduled UTC window with live pre-change telemetry gates and post-change rollback criteria (strictly read-only).',
      annotations: TOOL_ANNOTATIONS.mikrotik_plan_maintenance_waves!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_ids', 'window_start_utc', 'window_duration_minutes'],
        properties: {
          router_ids: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 64 },
          dependencies: {
            type: 'array',
            maxItems: 128,
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['router_id', 'depends_on'],
              properties: {
                router_id: { type: 'string' },
                depends_on: { type: 'string' },
              },
            },
          },
          window_start_utc: { type: 'string' },
          window_duration_minutes: { type: 'integer', minimum: 5, maximum: 1440 },
          max_parallel_per_wave: { type: 'integer', minimum: 1, maximum: 20 },
          estimated_minutes_per_wave: { type: 'integer', minimum: 1, maximum: 120 },
          telemetry_gates: {
            type: 'object',
            additionalProperties: false,
            properties: {
              max_cpu_pct: { type: 'integer', minimum: 1, maximum: 100 },
              min_free_memory_pct: { type: 'integer', minimum: 1, maximum: 99 },
              require_bgp_sessions_established: { type: 'boolean' },
              max_interface_errors: { type: 'integer', minimum: 0, maximum: 1000000 },
            },
          },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_plan_maintenance_waves!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(PLAN_MAINTENANCE_WAVES_SCHEMA, rawArgs);
      try {
        const plan = await planMaintenanceWaves(
          ctx.inventory,
          (id) => getAuthorizedRouterClient(ctx, id),
          buildMaintenanceWavesInput(args, ctx.principal)
        );
        return toDualToolResult(plan as unknown as Record<string, unknown>);
      } catch (err) {
        if (err instanceof MaintenanceWavePlanError) {
          throw new McpError(ErrorCode.InvalidParams, `${err.code}: ${err.message}`);
        }
        throw err;
      }
    },
  },
];

function buildMaintenanceWavesInput(
  args: ReturnType<typeof parseStrictToolArgs<typeof PLAN_MAINTENANCE_WAVES_SCHEMA>>,
  principal: Parameters<typeof planMaintenanceWaves>[2]['principal']
): Parameters<typeof planMaintenanceWaves>[2] {
  const input: Record<string, unknown> = {
    router_ids: args.router_ids,
    window_start_utc: args.window_start_utc,
    window_duration_minutes: args.window_duration_minutes,
  };
  for (const [k, v] of [
    ['dependencies', args.dependencies],
    ['max_parallel_per_wave', args.max_parallel_per_wave],
    ['estimated_minutes_per_wave', args.estimated_minutes_per_wave],
    ['telemetry_gates', args.telemetry_gates],
    ['principal', principal],
  ] as const) {
    if (v !== undefined) {
      input[k] = v;
    }
  }
  return input as unknown as Parameters<typeof planMaintenanceWaves>[2];
}
