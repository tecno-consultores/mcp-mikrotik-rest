// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { validateStructuredPayloadAgainstSchema, type JsonSchemaNode } from './outputValidator.js';

export type ToolOutputSchema = NonNullable<Tool['outputSchema']>;

const STR = { type: 'string' } as const;
const STR_OR_NULL = { type: ['string', 'null'] } as const;
const NUM = { type: 'number' } as const;
const NUM_OR_NULL = { type: ['number', 'null'] } as const;
const INT = { type: 'integer' } as const;
const BOOL = { type: 'boolean' } as const;
const OBJ = { type: 'object' } as const;
const OBJ_OR_NULL = { type: ['object', 'null'] } as const;
const STR_ARR = { type: 'array', items: { type: 'string' } } as const;
const OBJ_ARR = { type: 'array', items: { type: 'object' } } as const;
const ANY_ARR = { type: 'array' } as const;

const ERROR_OUTPUT_PROPERTIES: Readonly<Record<string, object>> = Object.freeze({
  error: { type: 'string', description: 'Redacted error summary when isError is true' },
  code: { type: 'string', description: 'Machine-readable error code when isError is true' },
  details: { description: 'Optional redacted error details' },
});

function buildOutputSchema(
  properties: Record<string, object>,
  required: readonly string[]
): ToolOutputSchema {
  return {
    type: 'object',
    properties: {
      ...ERROR_OUTPUT_PROPERTIES,
      ...properties,
    },
    anyOf: [{ required: [...required] }, { required: ['error', 'code'] }],
    additionalProperties: false,
  };
}

export const TOOL_OUTPUT_SCHEMAS: Readonly<Record<string, ToolOutputSchema>> = Object.freeze({
  mikrotik_list_routers: buildOutputSchema(
    {
      total: INT,
      source_mode: { type: 'string', enum: ['fleet_file', 'single_env', 'empty'] },
      routers: {
        type: 'array',
        items: {
          type: 'object',
          required: [
            'router_id',
            'name',
            'host',
            'port',
            'role',
            'tags',
            'tls_mode',
            'allow_writes',
            'status',
            'circuit_breaker',
          ],
          properties: {
            router_id: STR,
            name: STR,
            host: STR,
            port: INT,
            role: STR,
            tags: STR_ARR,
            tls_mode: STR,
            allow_writes: BOOL,
            status: { type: 'string', enum: ['online', 'offline', 'unknown'] },
            circuit_breaker: {
              type: 'object',
              required: ['state', 'consecutiveFailures', 'openUntilMs'],
              properties: {
                state: { type: 'string', enum: ['CLOSED', 'OPEN', 'HALF_OPEN'] },
                consecutiveFailures: INT,
                openUntilMs: NUM_OR_NULL,
              },
              additionalProperties: false,
            },
            identity: STR,
            routeros_version: STR,
            board_name: STR,
            error: STR,
            checked_at: STR,
          },
          additionalProperties: false,
        },
      },
    },
    ['total', 'source_mode', 'routers']
  ),
  mikrotik_get_router_health: buildOutputSchema(
    {
      router_id: STR,
      identity: STR,
      routeros_version: STR,
      architecture: STR,
      board_name: STR,
      uptime: STR,
      uptime_seconds: NUM,
      cpu_count: INT,
      cpu_load_pct: NUM,
      memory: OBJ,
      hdd: OBJ,
      sensors: OBJ,
      routerboard: OBJ,
      certificates_summary: OBJ,
    },
    [
      'router_id',
      'identity',
      'routeros_version',
      'architecture',
      'board_name',
      'uptime',
      'uptime_seconds',
      'cpu_count',
      'cpu_load_pct',
      'memory',
      'hdd',
      'sensors',
      'routerboard',
      'certificates_summary',
    ]
  ),
  mikrotik_check_sfp_optical_ddm: buildOutputSchema(
    {
      router_id: STR,
      inspected_count: INT,
      readings: OBJ_ARR,
    },
    ['router_id', 'inspected_count', 'readings']
  ),
  mikrotik_inspect_interfaces_and_l1: buildOutputSchema(
    {
      router_id: STR,
      total: INT,
      total_inspected: INT,
      anomaly_count: INT,
      truncated: BOOL,
      interfaces: OBJ_ARR,
    },
    ['router_id', 'total', 'total_inspected', 'anomaly_count', 'truncated', 'interfaces']
  ),
  mikrotik_get_l2_topology: buildOutputSchema(
    {
      scope: STR,
      router_count: INT,
      nodes: OBJ_ARR,
      unreachable_routers: OBJ_ARR,
    },
    ['scope', 'router_count', 'nodes']
  ),
  mikrotik_query_readonly: buildOutputSchema(
    {
      router_id: STR,
      ros_path: STR,
      high_cardinality_table: BOOL,
      compact: BOOL,
      total_available: INT,
      offset: INT,
      returned_count: INT,
      total_returned: INT,
      has_more: BOOL,
      truncated: BOOL,
      next_offset: INT,
      pagination_hint: STR,
      proplist_hint: STR,
      group_by: STR,
      total_groups: INT,
      groups: {
        type: 'array',
        items: {
          type: 'object',
          required: ['value', 'count'],
          additionalProperties: false,
          properties: {
            value: STR,
            count: INT,
          },
        },
      },
      items: OBJ_ARR,
    },
    [
      'router_id',
      'ros_path',
      'high_cardinality_table',
      'compact',
      'total_available',
      'offset',
      'returned_count',
      'total_returned',
      'has_more',
      'truncated',
      'items',
    ]
  ),
  mikrotik_run_live_diagnostic: buildOutputSchema(
    {
      router_id: STR,
      tool: { type: 'string', enum: ['ping', 'traceroute'] },
      target: STR,
      ip_version: { type: 'string', enum: ['ipv4', 'ipv6'] },
      summary: OBJ,
      samples: OBJ_ARR,
      hop_count: INT,
      hops: OBJ_ARR,
    },
    ['router_id', 'tool', 'target']
  ),
  mikrotik_run_360_diagnostics: buildOutputSchema(
    {
      router_id: STR,
      target_ip: STR,
      resolved_egress_interface: STR_OR_NULL,
      mtu_blackhole_detected: BOOL,
      mtu_probes: OBJ,
      torch: OBJ,
      log_correlation_mode: { type: 'string', enum: ['matched', 'recent_fallback'] },
      correlated_logs: OBJ_ARR,
    },
    [
      'router_id',
      'target_ip',
      'resolved_egress_interface',
      'mtu_blackhole_detected',
      'mtu_probes',
      'torch',
      'log_correlation_mode',
      'correlated_logs',
    ]
  ),
  mikrotik_profile_router_performance: buildOutputSchema(
    {
      router_id: STR,
      total_cpu_load_pct: NUM,
      single_core_alerts: OBJ_ARR,
      cores: OBJ_ARR,
      acceleration: OBJ,
      profiler: OBJ,
    },
    ['router_id', 'total_cpu_load_pct', 'single_core_alerts', 'cores', 'acceleration', 'profiler']
  ),
  mikrotik_detect_traffic_anomalies: buildOutputSchema(
    {
      router_id: STR,
      conntrack: OBJ,
      sample_size: INT,
      sampled: BOOL,
      sample_truncated_by_size_limit: BOOL,
      warning: STR,
      ignored_broadcast_entries: INT,
      protocol_breakdown: OBJ,
      tcp_state_breakdown: OBJ,
      source_spikes: OBJ_ARR,
      destination_spikes: OBJ_ARR,
    },
    [
      'router_id',
      'conntrack',
      'sample_size',
      'sampled',
      'ignored_broadcast_entries',
      'source_spikes',
      'destination_spikes',
    ]
  ),
  mikrotik_inspect_isp_services: {
    type: 'object',
    properties: {
      ...ERROR_OUTPUT_PROPERTIES,
      router_id: STR,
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
      limit: INT,
      active_sessions_count: INT,
      active_sessions: OBJ_ARR,
      configured_secrets_count: INT,
      configured_secrets: OBJ_ARR,
      pools: OBJ_ARR,
      pool_used_count: INT,
      pool_used: OBJ_ARR,
      dhcp_servers: OBJ_ARR,
      dhcp_networks: OBJ_ARR,
      leases_count: INT,
      leases: OBJ_ARR,
      simple_queues: OBJ_ARR,
      queue_trees: OBJ_ARR,
      bridges: OBJ_ARR,
      bridge_ports: OBJ_ARR,
      bridge_vlans: OBJ_ARR,
      dhcp_alerts: OBJ_ARR,
      wireguard_interfaces: OBJ_ARR,
      wireguard_peers: OBJ_ARR,
      ipsec_active_peers: OBJ_ARR,
      supported: BOOL,
      reason: STR,
      interfaces: OBJ_ARR,
      capsman: OBJ_OR_NULL,
      remote_caps: OBJ_ARR,
      registration_table: OBJ_ARR,
    },
    anyOf: [
      {
        properties: { scope: { const: 'ppp_bras' } },
        required: [
          'router_id',
          'scope',
          'limit',
          'active_sessions_count',
          'active_sessions',
          'configured_secrets_count',
          'configured_secrets',
        ],
      },
      {
        properties: { scope: { const: 'ipam_pools' } },
        required: [
          'router_id',
          'scope',
          'limit',
          'pools',
          'pool_used_count',
          'pool_used',
          'dhcp_servers',
          'dhcp_networks',
          'leases_count',
          'leases',
        ],
      },
      {
        properties: { scope: { const: 'qos_queues' } },
        required: ['router_id', 'scope', 'limit', 'simple_queues', 'queue_trees'],
      },
      {
        properties: { scope: { const: 'switching_rogue_dhcp' } },
        required: [
          'router_id',
          'scope',
          'limit',
          'bridges',
          'bridge_ports',
          'bridge_vlans',
          'dhcp_alerts',
        ],
      },
      {
        properties: { scope: { const: 'sdwan_tunnels' } },
        required: [
          'router_id',
          'scope',
          'limit',
          'wireguard_interfaces',
          'wireguard_peers',
          'ipsec_active_peers',
        ],
      },
      {
        properties: { scope: { const: 'wifi_rf' } },
        required: [
          'router_id',
          'scope',
          'limit',
          'supported',
          'interfaces',
          'capsman',
          'remote_caps',
          'registration_table',
        ],
      },
      { required: ['error', 'code'] },
    ],
    additionalProperties: false,
  },
  mikrotik_get_router_logs: buildOutputSchema(
    {
      router_id: STR,
      total_matched: INT,
      returned: INT,
      entries: OBJ_ARR,
    },
    ['router_id', 'total_matched', 'returned', 'entries']
  ),
  mikrotik_inspect_menu_schema: buildOutputSchema(
    {
      router_id: STR,
      menu_path: STR,
      routeros_version: STR,
      source: {
        type: 'string',
        enum: ['live_console_inspect', 'static_compatibility_dictionary'],
      },
      attributes: STR_ARR,
      child_commands: STR_ARR,
      version_notes: STR_ARR,
      warning: STR,
    },
    [
      'router_id',
      'menu_path',
      'routeros_version',
      'source',
      'attributes',
      'child_commands',
      'version_notes',
    ]
  ),
  mikrotik_inspect_modern_v7: buildOutputSchema(
    {
      status: { type: 'string', enum: ['OK', 'UNSUPPORTED_ON_HARDWARE'] },
      router_id: STR,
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
      inspected_at: STR,
      reason: STR,
      summary: OBJ,
      findings: OBJ_ARR,
      data: OBJ,
    },
    ['status', 'router_id', 'domain', 'inspected_at']
  ),
  mikrotik_inspect_routing_bgp_ospf: buildOutputSchema(
    {
      router_id: STR,
      protocol: { type: 'string', enum: ['bgp', 'ospf', 'all'] },
      bgp: OBJ,
      ospf: OBJ,
    },
    ['router_id', 'protocol']
  ),
  mikrotik_query_bgp_looking_glass: buildOutputSchema(
    {
      router_id: STR,
      query_type: { type: 'string', enum: ['route', 'advertised'] },
      total_returned: INT,
      entries: OBJ_ARR,
    },
    ['router_id', 'query_type', 'total_returned', 'entries']
  ),
  mikrotik_inspect_routing_deep: buildOutputSchema(
    {
      router_id: STR,
      limit: INT,
      degraded_probes: OBJ_ARR,
      bfd_sessions: OBJ_ARR,
      bgp_connections: OBJ_ARR,
      routing_filters: OBJ_ARR,
      inactive_ipv4_routes: OBJ_ARR,
      inactive_ipv6_routes: OBJ_ARR,
      mpls_ldp_neighbors: OBJ_ARR,
      vpls_interfaces: OBJ_ARR,
      radius_servers: OBJ_ARR,
      dns_passive: OBJ,
    },
    [
      'router_id',
      'limit',
      'degraded_probes',
      'bfd_sessions',
      'bgp_connections',
      'routing_filters',
      'inactive_ipv4_routes',
      'inactive_ipv6_routes',
      'mpls_ldp_neighbors',
      'vpls_interfaces',
      'radius_servers',
      'dns_passive',
    ]
  ),
  mikrotik_run_cis_audit: buildOutputSchema(
    {
      router_id: STR,
      profile: { type: 'string', enum: ['all', 'base', 'isp', 'corp'] },
      routeros_version: STR,
      is_chr: BOOL,
      score: NUM,
      summary: OBJ,
      findings: OBJ_ARR,
    },
    ['router_id', 'profile', 'routeros_version', 'is_chr', 'score', 'summary', 'findings']
  ),
  mikrotik_check_fleet_cves: buildOutputSchema(
    {
      feed_source: { type: 'string', enum: ['nvd_live', 'nvd_cache', 'offline_seed'] },
      catalog_size: INT,
      routers: OBJ_ARR,
    },
    ['feed_source', 'catalog_size', 'routers']
  ),
  mikrotik_router_triage_snapshot: buildOutputSchema(
    {
      router_id: STR,
      captured_at: STR,
      alerts: STR_ARR,
      degraded_probes: STR_ARR,
      health: OBJ,
      l1_anomalies: OBJ,
      routing: OBJ,
      conntrack: OBJ,
      qos_drops_count: INT,
      qos_drops: OBJ_ARR,
      critical_logs: OBJ_ARR,
    },
    [
      'router_id',
      'captured_at',
      'alerts',
      'degraded_probes',
      'health',
      'l1_anomalies',
      'routing',
      'conntrack',
      'qos_drops_count',
      'qos_drops',
      'critical_logs',
    ]
  ),
  mikrotik_diff_config: buildOutputSchema(
    {
      router_id: STR,
      source: { type: 'string', enum: ['rest_snapshot', 'export_file'] },
      baseline_compared: BOOL,
      has_drift: BOOL,
      diff: STR_OR_NULL,
      warnings: STR_ARR,
      snapshot: STR,
      baseline_path: STR,
      baseline_sha256: STR,
      baseline_integrity: OBJ,
      golden_snapshot_saved: BOOL,
      saved_golden_path: STR,
      saved_golden_sha256: STR,
      saved_sha256_sidecar_path: STR,
    },
    ['router_id', 'source', 'baseline_compared', 'has_drift', 'diff', 'warnings']
  ),
  mikrotik_search_docs: buildOutputSchema(
    {
      query: STR,
      source: { type: 'string', enum: ['live', 'cache', 'offline_fallback'] },
      total_returned: INT,
      results: OBJ_ARR,
    },
    ['query', 'source', 'total_returned', 'results']
  ),
  mikrotik_get_doc_topic: buildOutputSchema(
    {
      url: STR,
      truncated: BOOL,
      character_count: INT,
      content: STR,
    },
    ['url', 'truncated', 'character_count', 'content']
  ),
  mikrotik_export_compliance_sarif: buildOutputSchema(
    {
      format: { type: 'string', enum: ['sarif', 'rosgrid-bundle'] },
      schema_version: STR,
      generated_at: STR,
      sha256_digest: STR,
      routers_evaluated: INT,
      findings_count: INT,
      summary: OBJ,
      document: OBJ,
      written_path: STR,
    },
    [
      'format',
      'schema_version',
      'generated_at',
      'sha256_digest',
      'routers_evaluated',
      'findings_count',
      'summary',
      'document',
    ]
  ),
  mikrotik_plan_network_change: buildOutputSchema(
    {
      status: { type: 'string', enum: ['PLANNED'] },
      router_mutated: BOOL,
      plan_mode: { type: 'string', enum: ['single_step', 'multi_step', 'blueprint'] },
      blueprint: STR,
      blueprint_summary: STR,
      proposal_id: STR,
      confirmation_code: STR,
      expires_at: STR,
      router_id: STR,
      http_method: { type: 'string', enum: ['POST', 'PATCH', 'PUT', 'DELETE'] },
      rest_path: STR,
      justification: STR,
      before_state: OBJ_OR_NULL,
      planned_payload: OBJ,
      steps_count: INT,
      steps: OBJ_ARR,
      rollback_script_preview: STR,
      schema_validation: OBJ,
      verify_ping_target: STR,
      actor: OBJ,
    },
    [
      'status',
      'router_mutated',
      'plan_mode',
      'steps_count',
      'proposal_id',
      'confirmation_code',
      'expires_at',
      'router_id',
      'justification',
      'rollback_script_preview',
      'schema_validation',
    ]
  ),
  mikrotik_apply_planned_change: buildOutputSchema(
    {
      status: { type: 'string', enum: ['DRY_RUN_PREVIEW', 'APPLIED_AND_VERIFIED'] },
      proposal_consumed: BOOL,
      router_mutated: BOOL,
      proposal_id: STR,
      router_id: STR,
      plan_mode: { type: 'string', enum: ['single_step', 'multi_step', 'blueprint'] },
      blueprint: STR,
      http_method: STR,
      rest_path: STR,
      steps_count: INT,
      steps_applied: INT,
      safemode_seconds: INT,
      scheduler_name: STR,
      router_identity: STR,
      rollback_script_preview: STR,
      mutation_result: { description: 'Redacted RouterOS REST response for single-step mutation' },
      step_results: ANY_ARR,
      verify_ping_target: STR,
      ping_replies_received: INT,
      approval_method: {
        type: 'string',
        enum: ['elicitation+confirmation_code', 'confirmation_code'],
      },
      planned_by: OBJ,
      applied_by: OBJ,
      operator_note: STR,
    },
    [
      'status',
      'proposal_id',
      'router_id',
      'proposal_consumed',
      'plan_mode',
      'steps_count',
      'router_mutated',
    ]
  ),
  mikrotik_reconnect_pppoe_session: buildOutputSchema(
    {
      status: { type: 'string', enum: ['SESSION_NOT_FOUND', 'PREVIEW_ONLY', 'DISCONNECTED'] },
      router_id: STR,
      pppoe_username: STR,
      disconnected: BOOL,
      reason: STR,
      session_id: STR,
      matching_sessions_count: INT,
      active_session: OBJ,
      additional_sessions_present: BOOL,
      matching_sessions: OBJ_ARR,
      actor: OBJ,
      approval_method: {
        type: 'string',
        enum: ['elicitation+confirmation_code', 'confirmation_code'],
      },
      operator_note: STR,
    },
    ['status', 'router_id', 'pppoe_username', 'disconnected']
  ),
  mikrotik_plan_poe_aware_upgrade: buildOutputSchema(
    {
      mode: { type: 'string', enum: ['active_check_for_updates', 'passive_readonly'] },
      reboots_executed: BOOL,
      desired_channel: STR,
      safety_stop_threshold_percent: NUM,
      safety_gate: OBJ,
      cycle_detected: BOOL,
      unknown_poe_load_parents: STR_ARR,
      warnings: STR_ARR,
      partial_plan: BOOL,
      unreachable_routers: OBJ_ARR,
      waves: OBJ_ARR,
      routers: OBJ_ARR,
    },
    [
      'mode',
      'reboots_executed',
      'desired_channel',
      'safety_stop_threshold_percent',
      'safety_gate',
      'cycle_detected',
      'unknown_poe_load_parents',
      'waves',
      'routers',
    ]
  ),
  mikrotik_plan_cis_remediation: buildOutputSchema(
    {
      status: { type: 'string', enum: ['PLANNED', 'NO_ACTIONABLE_STEPS'] },
      router_mutated: BOOL,
      router_id: STR,
      cis_profile: { type: 'string', enum: ['all', 'base', 'isp', 'corp'] },
      cis_score: NUM,
      routeros_version: STR,
      is_at_least_7_24: BOOL,
      actionable_steps_count: INT,
      remediation_proposals: OBJ_ARR,
      manual_only_directives: OBJ_ARR,
      deferred_controls: STR_ARR,
      proposal_id: STR,
      confirmation_code: STR,
      expires_at: STR,
      plan_mode: { type: 'string', enum: ['single_step', 'multi_step', 'blueprint'] },
      blueprint: STR,
      blueprint_summary: STR,
      http_method: { type: 'string', enum: ['POST', 'PATCH', 'PUT', 'DELETE'] },
      rest_path: STR,
      justification: STR,
      before_state: OBJ_OR_NULL,
      planned_payload: OBJ,
      steps_count: INT,
      steps: OBJ_ARR,
      rollback_script_preview: STR,
      schema_validation: OBJ,
      verify_ping_target: STR,
      actor: OBJ,
    },
    [
      'status',
      'router_mutated',
      'router_id',
      'cis_profile',
      'cis_score',
      'routeros_version',
      'is_at_least_7_24',
      'actionable_steps_count',
      'remediation_proposals',
      'manual_only_directives',
      'deferred_controls',
    ]
  ),
  mikrotik_plan_maintenance_waves: buildOutputSchema(
    {
      status: { type: 'string', enum: ['READY', 'BLOCKED_BY_TELEMETRY', 'WINDOW_EXCEEDED'] },
      window_start_utc: STR,
      window_end_utc: STR,
      window_duration_minutes: INT,
      total_routers: INT,
      total_waves: INT,
      max_parallel_per_wave: INT,
      estimated_total_minutes: INT,
      telemetry_gates: OBJ,
      waves: OBJ_ARR,
      router_telemetry: OBJ_ARR,
      warnings: STR_ARR,
    },
    [
      'status',
      'window_start_utc',
      'window_end_utc',
      'window_duration_minutes',
      'total_routers',
      'total_waves',
      'max_parallel_per_wave',
      'estimated_total_minutes',
      'telemetry_gates',
      'waves',
      'router_telemetry',
      'warnings',
    ]
  ),
});

export function getToolOutputSchema(toolName: string): ToolOutputSchema {
  const schema = Object.hasOwn(TOOL_OUTPUT_SCHEMAS, toolName)
    ? TOOL_OUTPUT_SCHEMAS[toolName]
    : undefined;
  if (!schema) {
    throw new Error(`Missing outputSchema definition for MCP tool '${toolName}'.`);
  }
  return schema;
}

export function validateStructuredToolOutput(
  toolName: string,
  structuredContent: Record<string, unknown>
): void {
  const schema = getToolOutputSchema(toolName);
  validateStructuredPayloadAgainstSchema(
    toolName,
    schema as unknown as JsonSchemaNode,
    structuredContent
  );
}
