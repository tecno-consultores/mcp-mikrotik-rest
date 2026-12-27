// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { redactErrorMessage, redactSecrets } from '../../security/redactor.js';

export interface ProfilePerformanceOptions {
  readonly include_profile?: boolean;
  readonly duration_seconds?: number;
  readonly force_on_high_cpu?: boolean;
}

const SINGLE_CORE_ALERT_PCT = 90;
const HIGH_CPU_GUARD_PCT = 95;
const MAX_PROFILE_SAMPLES = 50;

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

function countL3HwPorts(
  switchPorts: readonly Record<string, unknown>[],
  ethernets: readonly Record<string, unknown>[]
): number {
  const fromSwitchPorts = switchPorts.filter((p) =>
    parseRouterOsBool(p['l3-hw-offloading'])
  ).length;
  if (fromSwitchPorts > 0) {
    return fromSwitchPorts;
  }
  return ethernets.filter(
    (e) =>
      parseRouterOsBool(e['l3-hw-offloading']) || parseRouterOsBool(e['switch-l3-hw-offloading'])
  ).length;
}

function extractAcceleration(
  ipSettings: Record<string, unknown>,
  switches: readonly Record<string, unknown>[],
  switchPorts: readonly Record<string, unknown>[],
  ethernets: readonly Record<string, unknown>[]
): {
  readonly fastpath_active: boolean;
  readonly fasttrack_active: boolean;
  readonly l3hw_switch_enabled: boolean;
  readonly l3hw_offload_ports: number;
} {
  return {
    fastpath_active: parseRouterOsBool(ipSettings['ipv4-fast-path-active']),
    fasttrack_active: parseRouterOsBool(ipSettings['ipv4-fasttrack-active']),
    l3hw_switch_enabled: switches.some((s) => parseRouterOsBool(s['l3-hw-offloading'])),
    l3hw_offload_ports: countL3HwPorts(switchPorts, ethernets),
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

function formatProfileSamples(res: unknown): Record<string, unknown> {
  const allSamples = Array.isArray(res) ? redactSecrets(res as Record<string, unknown>[]) : [];
  const truncated = allSamples.length > MAX_PROFILE_SAMPLES;
  return {
    executed: true,
    ...(truncated ? { samples_truncated: true } : {}),
    samples: allSamples.slice(0, MAX_PROFILE_SAMPLES),
  };
}

async function executeProfileIfAllowed(
  client: MikrotikRestClient,
  decision: { readonly run: boolean; readonly skippedReason?: string },
  durationSeconds: number
): Promise<Record<string, unknown>> {
  if (!decision.run) {
    return {
      executed: false,
      ...(decision.skippedReason ? { skipped_reason: decision.skippedReason } : {}),
      samples: [],
    };
  }
  try {
    const res = await client.postCommand<Record<string, unknown>[]>(
      'tool/profile',
      { duration: `${durationSeconds}s` },
      'diagnostic'
    );
    return formatProfileSamples(res);
  } catch (err) {
    return {
      executed: false,
      skipped_reason: 'PROFILER_UNAVAILABLE',
      error: redactErrorMessage(err),
      samples: [],
    };
  }
}

function unwrapHardwareRows(res: {
  readonly supported: boolean;
  readonly data?: unknown;
}): readonly Record<string, unknown>[] {
  return res.supported && Array.isArray(res.data) ? (res.data as Record<string, unknown>[]) : [];
}

function clampProfileDurationSeconds(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) {
    return 2;
  }
  return Math.min(10, Math.max(1, Math.trunc(raw)));
}

export async function profileRouterPerformance(
  client: MikrotikRestClient,
  options: ProfilePerformanceOptions = {}
): Promise<Record<string, unknown>> {
  const [resource, cpuRows, ipSettings, ethernets, switchRes, switchPortRes] = await Promise.all([
    client.get<Record<string, unknown>>('system/resource'),
    client.print<Record<string, unknown>>('system/resource/cpu'),
    client.get<Record<string, unknown>>('ip/settings'),
    client.print<Record<string, unknown>>('interface/ethernet', {
      proplist: ['name', 'l3-hw-offloading', 'switch-l3-hw-offloading'],
    }),
    client.getHardwareOptional<Record<string, unknown>[]>('interface/ethernet/switch'),
    client.getHardwareOptional<Record<string, unknown>[]>('interface/ethernet/switch/port'),
  ]);
  const totalCpu = parseRouterOsNumber(resource['cpu-load']) ?? 0;
  const cores = parseCoreReadings(cpuRows);
  const decision = shouldRunToolProfile(
    options.include_profile !== false,
    totalCpu,
    options.force_on_high_cpu === true
  );
  const profiler = await executeProfileIfAllowed(
    client,
    decision,
    clampProfileDurationSeconds(options.duration_seconds)
  );
  return {
    router_id: client.router.router_id,
    total_cpu_load_pct: totalCpu,
    single_core_alerts: cores.filter((c) => c.alert),
    cores,
    acceleration: extractAcceleration(
      ipSettings,
      unwrapHardwareRows(switchRes),
      unwrapHardwareRows(switchPortRes),
      ethernets
    ),
    profiler,
  };
}
