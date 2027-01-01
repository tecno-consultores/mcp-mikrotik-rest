// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Unit tests for REQ-319 (mikrotik_plan_maintenance_waves DAG waves & live telemetry gates).

import { describe, expect, it } from 'vitest';
import type { FleetInventory, RouterMetadata } from '../../src/config/inventory.js';
import type { MikrotikRestClient } from '../../src/mikrotik/client.js';
import { validateStructuredToolOutput } from '../../src/mcp/outputSchemas.js';
import {
  MaintenanceWavePlanError,
  computeDependencyLayers,
  planMaintenanceWaves,
} from '../../src/services/maintenanceWaves.js';

function makeFakeInventory(routers: readonly RouterMetadata[]): FleetInventory {
  const byId = new Map(routers.map((r) => [r.router_id, r]));
  const lookup = (id: string): RouterMetadata => {
    const found = byId.get(id);
    if (!found) {
      throw new Error(`Unknown router '${id}'`);
    }
    return found;
  };
  return {
    getRouter: lookup,
    assertRouterVisible: lookup,
  } as unknown as FleetInventory;
}

function makeRouterMeta(id: string, role: RouterMetadata['role'] = 'CORE'): RouterMetadata {
  return {
    router_id: id,
    name: id,
    host: '127.0.0.1',
    port: 443,
    origin: 'https://127.0.0.1:443',
    username: 'ro',
    role,
    tags: ['prod'],
    tls_mode: 'system_ca',
    allow_insecure_tls: false,
    allow_writes: false,
  };
}

describe('REQ-319: Maintenance wave DAG orchestration and live telemetry gates', () => {
  it('REQ-319 computes deterministic topological dependency layers and rejects cycles/self/unknown deps', () => {
    const layers = computeDependencyLayers(
      ['core-2', 'edge-1', 'core-1', 'access-1'],
      [
        { router_id: 'core-1', depends_on: 'edge-1' },
        { router_id: 'core-2', depends_on: 'edge-1' },
        { router_id: 'access-1', depends_on: 'core-1' },
        { router_id: 'access-1', depends_on: 'core-2' },
      ]
    );
    expect(layers).toEqual([['edge-1'], ['core-1', 'core-2'], ['access-1']]);

    try {
      computeDependencyLayers(
        ['r1', 'r2'],
        [
          { router_id: 'r1', depends_on: 'r2' },
          { router_id: 'r2', depends_on: 'r1' },
        ]
      );
      expect.unreachable('expected cycle error');
    } catch (err) {
      expect(err).toBeInstanceOf(MaintenanceWavePlanError);
      expect((err as MaintenanceWavePlanError).name).toBe('MaintenanceWavePlanError');
      expect((err as MaintenanceWavePlanError).code).toBe('CYCLIC_DEPENDENCY');
      expect((err as MaintenanceWavePlanError).message).toContain('Circular router dependency');
    }

    try {
      computeDependencyLayers(['r1'], [{ router_id: 'r1', depends_on: 'r1' }]);
      expect.unreachable('expected self-dependency error');
    } catch (err) {
      expect(err).toBeInstanceOf(MaintenanceWavePlanError);
      expect((err as MaintenanceWavePlanError).code).toBe('CYCLIC_DEPENDENCY');
      expect((err as MaintenanceWavePlanError).message).toContain(
        "Self-dependency detected on router 'r1'"
      );
    }

    try {
      computeDependencyLayers(['r1'], [{ router_id: 'r1', depends_on: 'missing' }]);
      expect.unreachable('expected unknown dependency error');
    } catch (err) {
      expect(err).toBeInstanceOf(MaintenanceWavePlanError);
      expect((err as MaintenanceWavePlanError).code).toBe('UNKNOWN_DEPENDENCY_ROUTER');
      expect((err as MaintenanceWavePlanError).message).toContain("Dependency 'r1 -> missing'");
    }
  });

  it('REQ-319 plans READY multi-wave schedule, evaluates live telemetry gates, and validates outputSchema', async () => {
    const inv = makeFakeInventory([
      makeRouterMeta('edge-1', 'EDGE_BGP'),
      makeRouterMeta('core-1', 'CORE'),
      makeRouterMeta('core-2', 'CORE'),
    ]);
    const printCalls: { menu: string; opts?: unknown }[] = [];
    const okClient = {
      get: async () => ({
        'cpu-load': '12',
        'free-memory': '800000000',
        'total-memory': '1000000000',
      }),
      print: async (menu: string, opts?: unknown) => {
        printCalls.push({ menu, opts });
        return menu === 'routing/bgp/session'
          ? [{ established: 'true', disabled: 'false' }]
          : [{ name: 'ether1', 'rx-error': '1', 'tx-error': '2', 'rx-drop': '3', 'tx-drop': '4' }];
      },
    } as unknown as MikrotikRestClient;

    const plan = await planMaintenanceWaves(inv, () => okClient, {
      router_ids: ['core-2', 'edge-1', 'core-1'],
      dependencies: [
        { router_id: 'core-1', depends_on: 'edge-1' },
        { router_id: 'core-2', depends_on: 'edge-1' },
      ],
      window_start_utc: '2026-12-31T22:00:00Z',
      window_duration_minutes: 30,
      max_parallel_per_wave: 0,
      estimated_minutes_per_wave: 10,
      telemetry_gates: {
        max_cpu_pct: 12,
        min_free_memory_pct: 80,
        require_bgp_sessions_established: true,
        max_interface_errors: 10,
      },
    });
    expect(plan.status).toBe('READY');
    expect(plan.window_start_utc).toBe('2026-12-31T22:00:00.000Z');
    expect(plan.window_end_utc).toBe('2026-12-31T22:30:00.000Z');
    expect(plan.max_parallel_per_wave).toBe(1);
    expect(plan.estimated_total_minutes).toBe(30);
    expect(plan.total_waves).toBe(3);
    expect(plan.warnings).toEqual([]);
    expect(plan.waves.map((w) => w.router_ids)).toEqual([['edge-1'], ['core-1'], ['core-2']]);
    expect(plan.waves[0]).toEqual({
      wave_index: 1,
      dependency_layer: 1,
      router_ids: ['edge-1'],
      scheduled_start_utc: '2026-12-31T22:00:00.000Z',
      scheduled_end_utc: '2026-12-31T22:10:00.000Z',
      pre_gate_status: 'PASS',
      post_change_telemetry_gates: {
        max_cpu_pct: 12,
        min_free_memory_pct: 80,
        require_bgp_sessions_established: true,
        max_interface_errors: 10,
      },
      abort_on_gate_failure: true,
    });
    expect(plan.waves[1]?.wave_index).toBe(2);
    expect(plan.waves[1]?.dependency_layer).toBe(2);
    expect(plan.waves[1]?.scheduled_start_utc).toBe('2026-12-31T22:10:00.000Z');
    expect(plan.waves[1]?.scheduled_end_utc).toBe('2026-12-31T22:20:00.000Z');
    expect(plan.waves[2]?.wave_index).toBe(3);
    expect(plan.waves[2]?.scheduled_start_utc).toBe('2026-12-31T22:20:00.000Z');
    expect(plan.router_telemetry[0]).toMatchObject({
      reachable: true,
      gate_passed: true,
      cpu_load_pct: 12,
      free_memory_pct: 80,
      bgp_sessions_checked: true,
      bgp_non_established_count: 0,
      interface_errors_total: 10,
      blocking_reasons: [],
    });
    const ifCall = printCalls.find((c) => c.menu === 'interface');
    expect(ifCall?.opts).toEqual({
      proplist: ['name', 'rx-error', 'tx-error', 'rx-drop', 'tx-drop'],
    });
    expect(() =>
      validateStructuredToolOutput(
        'mikrotik_plan_maintenance_waves',
        plan as unknown as Record<string, unknown>
      )
    ).not.toThrow();
  });

  it('REQ-319 returns BLOCKED_BY_TELEMETRY on degraded CPU/memory/BGP/unreachable and WINDOW_EXCEEDED on tight window', async () => {
    const inv = makeFakeInventory([makeRouterMeta('r1'), makeRouterMeta('r2')]);
    const clients: Record<string, MikrotikRestClient> = {
      r1: {
        get: async () => ({
          'cpu-load': '92',
          'free-memory': '50000000',
          'total-memory': '1000000000',
        }),
        print: async (menu: string) =>
          menu === 'routing/bgp/session'
            ? [{ established: 'false', disabled: 'false' }]
            : [
                {
                  name: 'ether1',
                  'rx-error': '500',
                  'tx-error': '0',
                  'rx-drop': '0',
                  'tx-drop': '0',
                },
              ],
      } as unknown as MikrotikRestClient,
      r2: {
        get: async () => {
          throw new Error('ECONNREFUSED');
        },
        print: async () => [],
      } as unknown as MikrotikRestClient,
    };

    const blocked = await planMaintenanceWaves(inv, (id) => clients[id]!, {
      router_ids: ['r1', 'r2'],
      window_start_utc: '2026-12-31T22:00:00Z',
      window_duration_minutes: 60,
      telemetry_gates: { require_bgp_sessions_established: true, max_interface_errors: 10 },
    });
    expect(blocked.status).toBe('BLOCKED_BY_TELEMETRY');
    expect(blocked.waves[0]?.pre_gate_status).toBe('BLOCKED');
    expect(blocked.warnings).toContain(
      'One or more routers failed pre-change telemetry gates; resolve before execution.'
    );
    expect(blocked.router_telemetry[0]?.blocking_reasons).toEqual([
      'CPU 92% exceeds gate <= 75%',
      'Free memory 5% below gate >= 15%',
      '1 enabled BGP session(s) not established',
      'Interface errors/drops 500 exceed gate <= 10',
    ]);
    expect(blocked.router_telemetry[0]?.gate_passed).toBe(false);
    expect(blocked.router_telemetry[1]?.reachable).toBe(false);
    expect(blocked.router_telemetry[1]?.gate_passed).toBe(false);
    expect(blocked.router_telemetry[1]?.blocking_reasons[0]).toContain('Router unreachable:');

    const healthyClient = {
      get: async () => ({
        'cpu-load': '5',
        'free-memory': '900000000',
        'total-memory': '1000000000',
      }),
      print: async () => [],
    } as unknown as MikrotikRestClient;

    // Mixed batch (1 pass + 1 blocked in same wave) marks wave BLOCKED
    const mixed = await planMaintenanceWaves(
      inv,
      (id) => (id === 'r1' ? healthyClient : clients.r2!),
      {
        router_ids: ['r1', 'r2'],
        window_start_utc: '2026-12-31T22:00:00Z',
        window_duration_minutes: 60,
        max_parallel_per_wave: 2,
      }
    );
    expect(mixed.status).toBe('BLOCKED_BY_TELEMETRY');
    expect(mixed.waves[0]?.pre_gate_status).toBe('BLOCKED');

    const bgpMenusCalled: string[] = [];
    const noBgpClient = {
      get: async () => ({
        'cpu-load': '5',
        'free-memory': '900000000',
        'total-memory': '1000000000',
      }),
      print: async (menu: string) => {
        bgpMenusCalled.push(menu);
        return [];
      },
    } as unknown as MikrotikRestClient;
    const exceeded = await planMaintenanceWaves(inv, () => noBgpClient, {
      router_ids: ['r1', 'r2'],
      window_start_utc: '2026-12-31T22:00:00Z',
      window_duration_minutes: 5,
      max_parallel_per_wave: 1,
      estimated_minutes_per_wave: 10,
    });
    expect(exceeded.status).toBe('WINDOW_EXCEEDED');
    expect(exceeded.warnings).toEqual([
      'Estimated duration (20m) exceeds maintenance window (5m).',
    ]);
    expect(bgpMenusCalled).not.toContain('routing/bgp/session');

    try {
      await planMaintenanceWaves(inv, () => healthyClient, {
        router_ids: ['r1'],
        window_start_utc: 'not-a-date',
        window_duration_minutes: 30,
      });
      expect.unreachable('expected invalid window');
    } catch (err) {
      expect(err).toBeInstanceOf(MaintenanceWavePlanError);
      expect((err as MaintenanceWavePlanError).code).toBe('INVALID_MAINTENANCE_WINDOW');
      expect((err as MaintenanceWavePlanError).message).toContain(
        "Invalid ISO-8601 window_start_utc: 'not-a-date'"
      );
    }

    try {
      await planMaintenanceWaves(inv, () => healthyClient, {
        router_ids: [],
        window_start_utc: '2026-12-31T22:00:00Z',
        window_duration_minutes: 30,
      });
      expect.unreachable('expected empty list');
    } catch (err) {
      expect(err).toBeInstanceOf(MaintenanceWavePlanError);
      expect((err as MaintenanceWavePlanError).code).toBe('EMPTY_ROUTER_LIST');
      expect((err as MaintenanceWavePlanError).message).toContain('at least one router_id');
    }
  });

  it('REQ-319 deduplicates repeated dependencies and handles numeric/blank/NaN telemetry and disabled BGP sessions', async () => {
    const inv = makeFakeInventory([makeRouterMeta('r1'), makeRouterMeta('r2')]);
    const numericClient = {
      get: async () => ({
        'cpu-load': 18,
        'free-memory': '   ',
        'total-memory': 0,
      }),
      print: async (menu: string) =>
        menu === 'routing/bgp/session'
          ? [{ disabled: 'true', established: 'false' }]
          : [{ name: 'ether1', 'rx-error': Number.NaN, 'tx-error': 'bad' }],
    } as unknown as MikrotikRestClient;

    const plan = await planMaintenanceWaves(inv, () => numericClient, {
      router_ids: ['r1', 'r2'],
      dependencies: [
        { router_id: 'r2', depends_on: 'r1' },
        { router_id: 'r2', depends_on: 'r1' },
      ],
      window_start_utc: '2026-12-31T22:00:00Z',
      window_duration_minutes: 60,
      telemetry_gates: { require_bgp_sessions_established: true },
    });
    expect(plan.status).toBe('READY');
    expect(plan.total_waves).toBe(2);
    expect(plan.waves.map((w) => w.router_ids)).toEqual([['r1'], ['r2']]);
    expect(plan.router_telemetry[0]?.cpu_load_pct).toBe(18);
    expect(plan.router_telemetry[0]?.free_memory_pct).toBeNull();
    expect(plan.router_telemetry[0]?.bgp_non_established_count).toBe(0);
    expect(plan.router_telemetry[0]?.interface_errors_total).toBe(0);
  });
});
