// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  ErrorCode,
  McpError,
  type GetPromptResult,
  type Prompt,
} from '@modelcontextprotocol/sdk/types.js';
import { ROUTER_ID_REGEX } from '../config/env.js';
import {
  assertCapabilityAuthorizedForContext,
  isCapabilityAuthorizedForContext,
  type CapabilityAccessPolicy,
} from './toolProfiles.js';
import type { ToolRuntimeContext } from './tools/types.js';

interface SopPromptSpec {
  readonly prompt: Prompt;
  readonly policy: CapabilityAccessPolicy;
  readonly render: (args: Readonly<Record<string, string>>) => string;
}

const MAX_PROMPT_ARG_LEN = 128;

const FORBIDDEN_CODEPOINT_RANGES: readonly (readonly [number, number])[] = [
  [0x0000, 0x001f],
  [0x007f, 0x007f],
  [0x0080, 0x009f],
  [0x061c, 0x061c],
  [0x200b, 0x200f],
  [0x2028, 0x2029],
  [0x202a, 0x202e],
  [0x2066, 0x2069],
  [0xfe00, 0xfe0f],
  [0xfeff, 0xfeff],
  [0xe0000, 0xe007f],
  [0xe0100, 0xe01ef],
];

const PROMPT_ESCAPE_CHARS = new Set(['"', '\\', '`']);

function isForbiddenPromptCodePoint(cp: number): boolean {
  return FORBIDDEN_CODEPOINT_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi);
}

function isAllowedPromptChar(ch: string): boolean {
  const cp = Number(ch.codePointAt(0));
  return !isForbiddenPromptCodePoint(cp) && !PROMPT_ESCAPE_CHARS.has(ch);
}

export function sanitizePromptArg(raw: unknown): string {
  if (typeof raw !== 'string') {
    return '';
  }
  const cleaned = Array.from(raw.normalize('NFKC')).filter(isAllowedPromptChar).join('');
  return cleaned.trim().slice(0, MAX_PROMPT_ARG_LEN);
}

function assertValidPromptRouterId(routerId: string | undefined): void {
  if (routerId && !ROUTER_ID_REGEX.test(routerId)) {
    throw new McpError(
      ErrorCode.InvalidParams,
      "Invalid prompt argument 'router_id': must match ^[a-z0-9][a-z0-9_-]{0,63}$."
    );
  }
}

function sanitizeArgsMap(
  rawArgs: Record<string, string> | undefined,
  requiredKeys: readonly string[]
): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawArgs ?? {})) {
    sanitized[k] = sanitizePromptArg(v);
  }
  for (const reqKey of requiredKeys) {
    if (!sanitized[reqKey]) {
      throw new McpError(ErrorCode.InvalidParams, `Missing required prompt argument '${reqKey}'.`);
    }
  }
  assertValidPromptRouterId(sanitized.router_id);
  return sanitized;
}

const SOP_PROMPTS: readonly SopPromptSpec[] = [
  {
    prompt: {
      name: 'sop_router_health_and_triage',
      description:
        'SOP-1: Run full L1-L3 NOC health and triage workflow for a MikroTik RouterOS v7 device.',
      arguments: [{ name: 'router_id', description: 'Target router_id slug', required: true }],
    },
    policy: { primaryTool: 'mikrotik_router_triage_snapshot' },
    render: (a) =>
      `Execute NOC triage for router "${a.router_id}": 1) Call mikrotik_router_triage_snapshot; 2) Inspect L1 anomalies with mikrotik_inspect_interfaces_and_l1 and optics with mikrotik_check_sfp_optical_ddm; 3) Summarize severity and root cause.`,
  },
  {
    prompt: {
      name: 'sop_wan_routing_bgp_ospf_instability',
      description:
        'SOP-2: Investigate WAN BGP/OSPF flapping, missing prefixes, or asymmetric paths.',
      arguments: [
        { name: 'router_id', description: 'Target router_id slug', required: true },
        { name: 'prefix', description: 'Optional affected IPv4/IPv6 prefix', required: false },
      ],
    },
    policy: { primaryTool: 'mikrotik_inspect_routing_bgp_ospf' },
    render: (a) => {
      const prefixClause = a.prefix ? ` for prefix "${a.prefix}"` : '';
      return `Investigate BGP/OSPF instability on "${a.router_id}"${prefixClause}: 1) Run mikrotik_inspect_routing_bgp_ospf; 2) Run mikrotik_query_bgp_looking_glass; 3) Run mikrotik_inspect_routing_deep and correlate with mikrotik_get_router_logs.`;
    },
  },
  {
    prompt: {
      name: 'sop_security_cis_audit_and_drift',
      description:
        'SOP-3: Execute 36-directive CIS RouterOS v7 security benchmark and configuration drift audit.',
      arguments: [{ name: 'router_id', description: 'Target router_id slug', required: true }],
    },
    policy: { primaryTool: 'mikrotik_run_cis_audit' },
    render: (a) =>
      `Audit security posture for "${a.router_id}": 1) Call mikrotik_run_cis_audit(profile="all"); 2) Call mikrotik_diff_config(compare_with_golden=true, source="export_file") for .rsc golden baselines or source="rest_snapshot" for read-only REST baselines; 3) Prioritize FAIL/FAIL_CLOSED directives with remediation steps.`,
  },
  {
    prompt: {
      name: 'sop_safe_change_plan_and_safemode',
      description: 'SOP-4: Prepare and apply a guarded Safe Mode 60s network configuration change.',
      arguments: [
        { name: 'router_id', description: 'Target router_id slug', required: true },
        {
          name: 'change_goal',
          description: 'Concise engineering change objective',
          required: true,
        },
      ],
    },
    policy: { primaryTool: 'mikrotik_plan_network_change', requiresMutations: true },
    render: (a) =>
      `Plan safe change on "${a.router_id}" for goal "${a.change_goal}": 1) Ground syntax via mikrotik_search_docs; 2) Inspect current state read-only; 3) Call mikrotik_plan_network_change and show rollback_script_preview; 4) Wait for explicit human approval before mikrotik_apply_planned_change.`,
  },
  {
    prompt: {
      name: 'sop_topology_l2_and_poe_upgrade_plan',
      description:
        'SOP-5: Map L2 MNDP/LLDP/PoE topology and generate a reverse-DAG firmware upgrade plan.',
      arguments: [
        {
          name: 'router_id',
          description: 'Optional single router_id (default: entire fleet)',
          required: false,
        },
      ],
    },
    policy: { primaryTool: 'mikrotik_get_l2_topology' },
    render: (a) => {
      const scope = a.router_id ? ` starting at "${a.router_id}"` : ' across fleet';
      return `Build L2 topology and PoE-aware upgrade plan${scope}: 1) Call mikrotik_get_l2_topology(include_poe=true); 2) Call mikrotik_plan_poe_aware_upgrade (passive mode); 3) Present wave order (PoE leaves first, PoE switches/core last).`;
    },
  },
  {
    prompt: {
      name: 'sop_cve_and_log_incident_response',
      description:
        'SOP-6: Correlate RouterOS v7 NIST NVD CVEs with active router logs for incident response.',
      arguments: [
        {
          name: 'router_id',
          description: 'Optional router_id (default: entire fleet)',
          required: false,
        },
      ],
    },
    policy: { primaryTool: 'mikrotik_check_fleet_cves' },
    render: (a) => {
      const target = a.router_id ? ` for "${a.router_id}"` : ' for fleet';
      return `Run CVE & log incident triage${target}: 1) Call mikrotik_check_fleet_cves; 2) Review unanalyzed_cves and critical CVEs; 3) Correlate security/system logs via mikrotik_get_router_logs(severity_min="warning").`;
    },
  },
  {
    prompt: {
      name: 'sop_mikrotik_docs_grounding',
      description:
        'SOP-7: Ground RouterOS v7 syntax and REST endpoints directly in official MikroTik documentation.',
      arguments: [
        { name: 'topic_query', description: 'RouterOS v7 topic to research', required: true },
      ],
    },
    policy: { primaryTool: 'mikrotik_search_docs' },
    render: (a) =>
      `Ground RouterOS v7 reference for "${a.topic_query}": 1) Call mikrotik_search_docs; 2) Fetch top relevant pages via mikrotik_get_doc_topic; 3) Cite exact official manual URLs and v7 REST conventions.`,
  },
  {
    prompt: {
      name: 'sop_cpu_saturation_triage',
      description:
        'SOP-8: Diagnose high single-core or total CPU load without triggering router lockups.',
      arguments: [{ name: 'router_id', description: 'Target router_id slug', required: true }],
    },
    policy: { primaryTool: 'mikrotik_profile_router_performance' },
    render: (a) =>
      `Diagnose CPU load on "${a.router_id}": 1) Call mikrotik_profile_router_performance(force_on_high_cpu=false); 2) Inspect FastPath/FastTrack/L3HW offload and single_core_alerts; 3) Check mikrotik_detect_traffic_anomalies for traffic floods.`,
  },
  {
    prompt: {
      name: 'sop_cgnat_conntrack_exhaustion',
      description:
        'SOP-9: Investigate CGNAT/firewall connection tracking saturation and subscriber anomalies.',
      arguments: [{ name: 'router_id', description: 'Target router_id slug', required: true }],
    },
    policy: { primaryTool: 'mikrotik_detect_traffic_anomalies' },
    render: (a) =>
      `Investigate Conntrack exhaustion on "${a.router_id}": 1) Call mikrotik_detect_traffic_anomalies; 2) Inspect ipam_pools and qos_queues via mikrotik_inspect_isp_services; 3) Identify top offender IPs and mitigation options.`,
  },
  {
    prompt: {
      name: 'sop_radius_pppoe_and_mpls_diagnostics',
      description:
        'SOP-10: Troubleshoot BRAS PPPoE subscribers, RADIUS timeouts, and MPLS/LDP/VPLS paths.',
      arguments: [{ name: 'router_id', description: 'Target router_id slug', required: true }],
    },
    policy: { primaryTool: 'mikrotik_inspect_isp_services' },
    render: (a) =>
      `Troubleshoot PPPoE/RADIUS/MPLS on "${a.router_id}": 1) Call mikrotik_inspect_isp_services(scope="ppp_bras"); 2) Call mikrotik_inspect_routing_deep for RADIUS counters and MPLS/LDP/VPLS status; 3) Check logs via mikrotik_get_router_logs(topic_contains="ppp").`,
  },
];

const PROMPT_MAP = new Map<string, SopPromptSpec>(SOP_PROMPTS.map((s) => [s.prompt.name, s]));

export function listSopPrompts(ctx?: ToolRuntimeContext): Prompt[] {
  if (!ctx) {
    return SOP_PROMPTS.map((s) => s.prompt);
  }
  return SOP_PROMPTS.filter((s) => isCapabilityAuthorizedForContext(s.policy, ctx)).map(
    (s) => s.prompt
  );
}

export function getSopPrompt(
  name: string,
  rawArgs?: Record<string, string>,
  ctx?: ToolRuntimeContext
): GetPromptResult {
  const spec = PROMPT_MAP.get(name);
  if (!spec) {
    throw new McpError(ErrorCode.InvalidParams, `Unknown SOP prompt '${name}'.`);
  }
  if (ctx) {
    assertCapabilityAuthorizedForContext(`SOP prompt '${name}'`, spec.policy, ctx);
  }
  const requiredKeys = (spec.prompt.arguments ?? [])
    .filter((arg) => arg.required)
    .map((arg) => arg.name);
  const sanitized = sanitizeArgsMap(rawArgs, requiredKeys);
  return {
    description: spec.prompt.description ?? name,
    messages: [
      {
        role: 'user',
        content: { type: 'text', text: spec.render(sanitized) },
      },
    ],
  };
}
