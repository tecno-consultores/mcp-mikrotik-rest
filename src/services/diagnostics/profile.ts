// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { redactSecrets } from '../../security/redactor.js';

export interface ProfilePerformanceOptions {
  readonly include_profile?: boolean;
  readonly duration_seconds?: number;
  readonly force_on_high_cpu?: boolean;
}

const SINGLE_CORE_ALERT_PCT = 90;
const HIGH_CPU_GUARD_PCT = 95;

interface CoreReading {
  readonly cpu: string;
  readonly load_pct: number;
  readonly alert: boolean;
}

function parseCoreReadings(rows: readonly Record<string, unknown>[]): CoreReading[] {
  return rows.map((row, idx) => {
    const cpu = typeof row.cpu === 'string' ? row.cpu : `cpu${idx}`;
    const loadPct = parseRouterOsNumber(row.load) ?? 0;
    return { cpu, load_pct: loadPct, alert: loadPct >= SINGLE_CORE_ALERT_PCT };
  });
}

function extractAcceleration(
  ipSettings: Record<string, unknown>,
  ethernets: readonly Record<string, unknown>[]
): {
  readonly fastpath_active: boolean;
  readonly fasttrack_active: boolean;
  readonly l3hw_offload_ports: number;
} {
  const l3hwPorts = ethernets.filter((e) => parseRouterOsBool(e['switch-l3-hw-offloading'])).length;
  return {
    fastpath_active: parseRouterOsBool(ipSettings['ipv4-fast-path-active']),
    fasttrack_active: parseRouterOsBool(ipSettings['ipv4-fasttrack-active']),
    l3hw_offload_ports: l3hwPorts,
  };
}

function shouldRunToolProfile(
  includeProfile: boolean,
  cpuLoad: number,
  forceOnHighCpu: boolean
): { readonly run: boolean; readonly skippedReason?: string } {
  if (!includeProfile) {
    return { run: false, skippedReason: 'NOT_REQUESTED' };
  }
  if (cpuLoad >= HIGH_CPU_GUARD_PCT && forceOnHighCpu !== true) {
    return { run: false, skippedReason: 'HIGH_CPU_SATURATION_GUARD' };
  }
  return { run: true };
}

async function runToolProfile(
  client: MikrotikRestClient,
  durationSeconds: number
): Promise<readonly Record<string, unknown>[]> {
  const res = await client.postCommand<Record<string, unknown>[]>(
    'tool/profile',
    { duration: `${durationSeconds}s` },
    'diagnostic'
  );
  return Array.isArray(res) ? redactSecrets(res) : [];
}

async function executeProfileIfAllowed(
  client: MikrotikRestClient,
  decision: { readonly run: boolean; readonly skippedReason?: string },
  durationSeconds: number
): Promise<Record<string, unknown>> {
  const samples = decision.run ? await runToolProfile(client, durationSeconds) : [];
  return {
    executed: decision.run,
    ...(decision.skippedReason ? { skipped_reason: decision.skippedReason } : {}),
    samples,
  };
}

export async function profileRouterPerformance(
  client: MikrotikRestClient,
  options: ProfilePerformanceOptions = {}
): Promise<Record<string, unknown>> {
  const [resource, cpuRows, ipSettings, ethernets] = await Promise.all([
    client.get<Record<string, unknown>>('system/resource'),
    client.print<Record<string, unknown>>('system/resource/cpu'),
    client.get<Record<string, unknown>>('ip/settings'),
    client.print<Record<string, unknown>>('interface/ethernet', {
      proplist: ['name', 'switch-l3-hw-offloading'],
    }),
  ]);
  const totalCpu = parseRouterOsNumber(resource['cpu-load']) ?? 0;
  const cores = parseCoreReadings(cpuRows);
  const decision = shouldRunToolProfile(
    options.include_profile !== false,
    totalCpu,
    options.force_on_high_cpu === true
  );
  const profiler = await executeProfileIfAllowed(client, decision, options.duration_seconds ?? 2);
  return {
    router_id: client.router.router_id,
    total_cpu_load_pct: totalCpu,
    single_core_alerts: cores.filter((c) => c.alert),
    cores,
    acceleration: extractAcceleration(ipSettings, ethernets),
    profiler,
  };
}
