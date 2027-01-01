// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsBool } from '../mikrotik/normalizers.js';
import type { ScopedPrincipal } from '../security/rbac.js';
import { redactErrorMessage } from '../security/redactor.js';

export interface MaintenanceDependency {
  readonly router_id: string;
  readonly depends_on: string;
}

export interface MaintenanceTelemetryGates {
  readonly max_cpu_pct?: number;
  readonly min_free_memory_pct?: number;
  readonly require_bgp_sessions_established?: boolean;
  readonly max_interface_errors?: number;
}

export interface PlanMaintenanceWavesInput {
  readonly router_ids: readonly string[];
  readonly dependencies?: readonly MaintenanceDependency[];
  readonly window_start_utc: string;
  readonly window_duration_minutes: number;
  readonly max_parallel_per_wave?: number;
  readonly estimated_minutes_per_wave?: number;
  readonly telemetry_gates?: MaintenanceTelemetryGates;
  readonly principal?: ScopedPrincipal;
}

export interface RouterTelemetryEvaluation {
  readonly router_id: string;
  readonly role: string;
  readonly reachable: boolean;
  readonly gate_passed: boolean;
  readonly cpu_load_pct: number | null;
  readonly free_memory_pct: number | null;
  readonly bgp_sessions_checked: boolean;
  readonly bgp_non_established_count: number;
  readonly interface_errors_total: number;
  readonly blocking_reasons: readonly string[];
}

export interface MaintenanceWaveBatch {
  readonly wave_index: number;
  readonly dependency_layer: number;
  readonly router_ids: readonly string[];
  readonly scheduled_start_utc: string;
  readonly scheduled_end_utc: string;
  readonly pre_gate_status: 'PASS' | 'BLOCKED';
  readonly post_change_telemetry_gates: Readonly<Record<string, unknown>>;
  readonly abort_on_gate_failure: boolean;
}

export interface MaintenanceWavePlanResult {
  readonly status: 'READY' | 'BLOCKED_BY_TELEMETRY' | 'WINDOW_EXCEEDED';
  readonly window_start_utc: string;
  readonly window_end_utc: string;
  readonly window_duration_minutes: number;
  readonly total_routers: number;
  readonly total_waves: number;
  readonly max_parallel_per_wave: number;
  readonly estimated_total_minutes: number;
  readonly telemetry_gates: Required<MaintenanceTelemetryGates>;
  readonly waves: readonly MaintenanceWaveBatch[];
  readonly router_telemetry: readonly RouterTelemetryEvaluation[];
  readonly warnings: readonly string[];
}

export class MaintenanceWavePlanError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'MaintenanceWavePlanError';
    this.code = code;
  }
}

const DEFAULT_GATES: Required<MaintenanceTelemetryGates> = Object.freeze({
  max_cpu_pct: 75,
  min_free_memory_pct: 15,
  require_bgp_sessions_established: false,
  max_interface_errors: 100,
});

function parseIsoStartMs(raw: string): number {
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new MaintenanceWavePlanError(
      'INVALID_MAINTENANCE_WINDOW',
      `Invalid ISO-8601 window_start_utc: '${raw}'.`
    );
  }
  return ms;
}

function deduplicateRouters(rawIds: readonly string[]): readonly string[] {
  const unique = [...new Set(rawIds)];
  if (unique.length === 0) {
    throw new MaintenanceWavePlanError(
      'EMPTY_ROUTER_LIST',
      'Maintenance wave planning requires at least one router_id.'
    );
  }
  return unique;
}

function validateDependencies(
  routerSet: ReadonlySet<string>,
  deps: readonly MaintenanceDependency[]
): void {
  for (const dep of deps) {
    if (!routerSet.has(dep.router_id) || !routerSet.has(dep.depends_on)) {
      throw new MaintenanceWavePlanError(
        'UNKNOWN_DEPENDENCY_ROUTER',
        `Dependency '${dep.router_id} -> ${dep.depends_on}' references a router outside router_ids.`
      );
    }
    if (dep.router_id === dep.depends_on) {
      throw new MaintenanceWavePlanError(
        'CYCLIC_DEPENDENCY',
        `Self-dependency detected on router '${dep.router_id}'.`
      );
    }
  }
}

function buildDependencyGraph(
  routers: readonly string[],
  deps: readonly MaintenanceDependency[]
): { readonly indegree: Map<string, number>; readonly dependents: Map<string, string[]> } {
  const indegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const id of routers) {
    indegree.set(id, 0);
    dependents.set(id, []);
  }
  const seenEdges = new Set<string>();
  for (const dep of deps) {
    const key = `${dep.depends_on}=>${dep.router_id}`;
    if (!seenEdges.has(key)) {
      seenEdges.add(key);
      dependents.get(dep.depends_on)!.push(dep.router_id);
      indegree.set(dep.router_id, (indegree.get(dep.router_id) ?? 0) + 1);
    }
  }
  return { indegree, dependents };
}

function consumeLayerNodes(
  ready: readonly string[],
  indegree: Map<string, number>,
  dependents: ReadonlyMap<string, readonly string[]>
): void {
  for (const id of ready) {
    indegree.delete(id);
    for (const next of dependents.get(id) ?? []) {
      indegree.set(next, (indegree.get(next) ?? 1) - 1);
    }
  }
}

export function computeDependencyLayers(
  routers: readonly string[],
  deps: readonly MaintenanceDependency[]
): readonly (readonly string[])[] {
  const routerSet = new Set(routers);
  validateDependencies(routerSet, deps);
  const { indegree, dependents } = buildDependencyGraph(routers, deps);
  const layers: string[][] = [];
  let remaining = routers.length;

  while (remaining > 0) {
    const ready = [...indegree.entries()]
      .filter(([, deg]) => deg === 0)
      .map(([id]) => id)
      .sort((a, b) => a.localeCompare(b));
    if (ready.length === 0) {
      throw new MaintenanceWavePlanError(
        'CYCLIC_DEPENDENCY',
        'Circular router dependency detected in maintenance wave plan.'
      );
    }
    layers.push(ready);
    consumeLayerNodes(ready, indegree, dependents);
    remaining -= ready.length;
  }
  return layers;
}

function parseNumericString(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed === '') {
    return null;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

function toFiniteNumber(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isFinite(raw) ? raw : null;
  }
  return typeof raw === 'string' ? parseNumericString(raw) : null;
}

function computeFreeMemPct(res: Record<string, unknown>): number | null {
  const free = toFiniteNumber(res['free-memory']);
  const total = toFiniteNumber(res['total-memory']);
  if (free === null || total === null || total <= 0) {
    return null;
  }
  return Math.round((free / total) * 10_000) / 100;
}

function countNonEstablishedBgp(sessions: readonly Record<string, unknown>[]): number {
  return sessions.filter((s) => {
    if (parseRouterOsBool(s.disabled)) {
      return false;
    }
    return !parseRouterOsBool(s.established);
  }).length;
}

const IFACE_ERROR_KEYS = ['rx-error', 'tx-error', 'rx-drop', 'tx-drop'] as const;

function sumSingleInterfaceErrors(iface: Record<string, unknown>): number {
  let sum = 0;
  for (const key of IFACE_ERROR_KEYS) {
    sum += toFiniteNumber(iface[key]) ?? 0;
  }
  return sum;
}

function sumInterfaceErrors(interfaces: readonly Record<string, unknown>[]): number {
  let total = 0;
  for (const iface of interfaces) {
    total += sumSingleInterfaceErrors(iface);
  }
  return total;
}

function evaluateResourceThresholds(
  cpu: number | null,
  freeMem: number | null,
  gates: Required<MaintenanceTelemetryGates>
): string[] {
  const reasons: string[] = [];
  if (cpu !== null && cpu > gates.max_cpu_pct) {
    reasons.push(`CPU ${cpu}% exceeds gate <= ${gates.max_cpu_pct}%`);
  }
  if (freeMem !== null && freeMem < gates.min_free_memory_pct) {
    reasons.push(`Free memory ${freeMem}% below gate >= ${gates.min_free_memory_pct}%`);
  }
  return reasons;
}

function evaluateMetricThresholds(
  metrics: {
    readonly cpu: number | null;
    readonly freeMem: number | null;
    readonly bgpDown: number;
    readonly ifaceErrors: number;
  },
  gates: Required<MaintenanceTelemetryGates>
): string[] {
  const reasons = evaluateResourceThresholds(metrics.cpu, metrics.freeMem, gates);
  if (gates.require_bgp_sessions_established && metrics.bgpDown > 0) {
    reasons.push(`${metrics.bgpDown} enabled BGP session(s) not established`);
  }
  if (metrics.ifaceErrors > gates.max_interface_errors) {
    reasons.push(
      `Interface errors/drops ${metrics.ifaceErrors} exceed gate <= ${gates.max_interface_errors}`
    );
  }
  return reasons;
}

async function probeRouterTelemetry(
  client: MikrotikRestClient,
  routerId: string,
  role: string,
  gates: Required<MaintenanceTelemetryGates>
): Promise<RouterTelemetryEvaluation> {
  try {
    const resource = await client.get<Record<string, unknown>>('system/resource');
    const cpu = toFiniteNumber(resource['cpu-load']);
    const freeMem = computeFreeMemPct(resource);
    const bgpRows = gates.require_bgp_sessions_established
      ? await client.print<Record<string, unknown>>('routing/bgp/session')
      : [];
    const ifRows = await client.print<Record<string, unknown>>('interface', {
      proplist: ['name', 'rx-error', 'tx-error', 'rx-drop', 'tx-drop'],
    });
    const bgpDown = countNonEstablishedBgp(bgpRows);
    const ifaceErrors = sumInterfaceErrors(ifRows);
    const reasons = evaluateMetricThresholds({ cpu, freeMem, bgpDown, ifaceErrors }, gates);
    return {
      router_id: routerId,
      role,
      reachable: true,
      gate_passed: reasons.length === 0,
      cpu_load_pct: cpu,
      free_memory_pct: freeMem,
      bgp_sessions_checked: gates.require_bgp_sessions_established,
      bgp_non_established_count: bgpDown,
      interface_errors_total: ifaceErrors,
      blocking_reasons: reasons,
    };
  } catch (err) {
    return {
      router_id: routerId,
      role,
      reachable: false,
      gate_passed: false,
      cpu_load_pct: null,
      free_memory_pct: null,
      bgp_sessions_checked: gates.require_bgp_sessions_established,
      bgp_non_established_count: 0,
      interface_errors_total: 0,
      blocking_reasons: [`Router unreachable: ${redactErrorMessage(err)}`],
    };
  }
}

function chunkLayer(ids: readonly string[], maxParallel: number): readonly (readonly string[])[] {
  const batches: string[][] = [];
  for (let i = 0; i < ids.length; i += maxParallel) {
    batches.push(ids.slice(i, i + maxParallel));
  }
  return batches;
}

function buildWaveBatchEntry(
  batch: readonly string[],
  meta: {
    readonly waveIndex: number;
    readonly dependencyLayer: number;
    readonly startMs: number;
    readonly stepMs: number;
    readonly gates: Required<MaintenanceTelemetryGates>;
  },
  telemetryById: ReadonlyMap<string, RouterTelemetryEvaluation>
): MaintenanceWaveBatch {
  const allPass = batch.every((id) => telemetryById.get(id)?.gate_passed === true);
  return {
    wave_index: meta.waveIndex,
    dependency_layer: meta.dependencyLayer,
    router_ids: batch,
    scheduled_start_utc: new Date(meta.startMs).toISOString(),
    scheduled_end_utc: new Date(meta.startMs + meta.stepMs).toISOString(),
    pre_gate_status: allPass ? 'PASS' : 'BLOCKED',
    post_change_telemetry_gates: { ...meta.gates },
    abort_on_gate_failure: true,
  };
}

function buildWaveSchedule(
  layers: readonly (readonly string[])[],
  telemetryById: ReadonlyMap<string, RouterTelemetryEvaluation>,
  cfg: {
    readonly startMs: number;
    readonly maxParallel: number;
    readonly minutesPerWave: number;
    readonly gates: Required<MaintenanceTelemetryGates>;
  }
): MaintenanceWaveBatch[] {
  const waves: MaintenanceWaveBatch[] = [];
  let cursorMs = cfg.startMs;
  const stepMs = cfg.minutesPerWave * 60_000;

  for (let layerIdx = 0; layerIdx < layers.length; layerIdx += 1) {
    for (const batch of chunkLayer(layers[layerIdx]!, cfg.maxParallel)) {
      waves.push(
        buildWaveBatchEntry(
          batch,
          {
            waveIndex: waves.length + 1,
            dependencyLayer: layerIdx + 1,
            startMs: cursorMs,
            stepMs,
            gates: cfg.gates,
          },
          telemetryById
        )
      );
      cursorMs += stepMs;
    }
  }
  return waves;
}

function clampWaveParams(input: PlanMaintenanceWavesInput): {
  readonly maxParallel: number;
  readonly minutesPerWave: number;
} {
  return {
    maxParallel: Math.min(Math.max(1, Math.trunc(input.max_parallel_per_wave ?? 2)), 20),
    minutesPerWave: Math.min(Math.max(1, Math.trunc(input.estimated_minutes_per_wave ?? 10)), 120),
  };
}

function resolveOverallStatus(
  allGatesPassed: boolean,
  estimatedMinutes: number,
  windowMinutes: number
): 'READY' | 'BLOCKED_BY_TELEMETRY' | 'WINDOW_EXCEEDED' {
  if (!allGatesPassed) {
    return 'BLOCKED_BY_TELEMETRY';
  }
  return estimatedMinutes > windowMinutes ? 'WINDOW_EXCEEDED' : 'READY';
}

export async function planMaintenanceWaves(
  inventory: FleetInventory,
  clientFactory: (routerId: string) => MikrotikRestClient,
  input: PlanMaintenanceWavesInput
): Promise<MaintenanceWavePlanResult> {
  const routers = deduplicateRouters(input.router_ids);
  const startMs = parseIsoStartMs(input.window_start_utc);
  const { maxParallel, minutesPerWave } = clampWaveParams(input);
  const gates: Required<MaintenanceTelemetryGates> = {
    ...DEFAULT_GATES,
    ...input.telemetry_gates,
  };
  const metas = routers.map((id) => inventory.assertRouterVisible(id, input.principal));
  const layers = computeDependencyLayers(routers, input.dependencies ?? []);
  const telemetry = await Promise.all(
    metas.map((meta) =>
      probeRouterTelemetry(clientFactory(meta.router_id), meta.router_id, meta.role, gates)
    )
  );
  const telemetryById = new Map(telemetry.map((t) => [t.router_id, t]));
  const waves = buildWaveSchedule(layers, telemetryById, {
    startMs,
    maxParallel,
    minutesPerWave,
    gates,
  });
  const estimatedTotalMinutes = waves.length * minutesPerWave;
  const allPassed = telemetry.every((t) => t.gate_passed);
  const warnings: string[] = [];
  if (estimatedTotalMinutes > input.window_duration_minutes) {
    warnings.push(
      `Estimated duration (${estimatedTotalMinutes}m) exceeds maintenance window (${input.window_duration_minutes}m).`
    );
  }
  if (!allPassed) {
    warnings.push(
      'One or more routers failed pre-change telemetry gates; resolve before execution.'
    );
  }
  return {
    status: resolveOverallStatus(allPassed, estimatedTotalMinutes, input.window_duration_minutes),
    window_start_utc: new Date(startMs).toISOString(),
    window_end_utc: new Date(startMs + input.window_duration_minutes * 60_000).toISOString(),
    window_duration_minutes: input.window_duration_minutes,
    total_routers: routers.length,
    total_waves: waves.length,
    max_parallel_per_wave: maxParallel,
    estimated_total_minutes: estimatedTotalMinutes,
    telemetry_gates: gates,
    waves,
    router_telemetry: telemetry,
    warnings,
  };
}
