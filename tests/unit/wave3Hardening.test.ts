// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { hasCriticalComplianceFinding } from '../../src/cli/exportCompliance.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  RouterCircuitBreaker,
  isClientDisconnectedError,
} from '../../src/mikrotik/circuitBreaker.js';
import {
  MikrotikClientRegistry,
  runWithRequestAbortSignal,
  runWithoutRequestAbortSignal,
} from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import {
  SafeModeError,
  executeMultiStepSafeMode,
  prepareMultiStepRollbackPlan,
  prepareRollbackPlan,
} from '../../src/mikrotik/safeMode.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import {
  writeComplianceExportFile,
  type ComplianceExportResult,
} from '../../src/services/complianceExport.js';
import { BaselineIntegrityError, diffRouterConfig } from '../../src/services/configDiff.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { planPoeAwareUpgrade } from '../../src/services/topology.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  for (const item of closables.splice(0)) {
    await item.close().catch(() => undefined);
  }
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeSingleRouterSetup(
  mock: MockRouterOsServer,
  extraEnv: NodeJS.ProcessEnv = {}
): {
  readonly inv: ReturnType<typeof loadFleetInventory>;
  readonly clients: MikrotikClientRegistry;
} {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'edge-w3',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
    ...extraEnv,
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const clients = new MikrotikClientRegistry(inv);
  closables.push({ close: () => clients.closeAll() });
  return { inv, clients };
}

describe('Wave 3 hardening — circuit breaker CLIENT_DISCONNECTED, abortable retry, cleanup isolation & Safe Mode', () => {
  it('separates CLIENT_DISCONNECTED from 4xx in RouterCircuitBreaker and isolates cleanup via runWithoutRequestAbortSignal', async () => {
    let now = 1_000;
    const cb = new RouterCircuitBreaker({
      routerId: 'r-cb',
      failureThreshold: 2,
      openDurationMs: 5_000,
      now: () => now,
    });
    expect(isClientDisconnectedError({ code: 'CLIENT_DISCONNECTED' })).toBe(true);
    expect(isClientDisconnectedError({ code: 'ROUTEROS_HTTP_ERROR' })).toBe(false);

    // CLOSED -> CLIENT_DISCONNECTED leaves state CLOSED
    cb.beforeRequest(now);
    cb.releaseHalfOpenProbe(now);
    expect(cb.getSnapshot(now).state).toBe('CLOSED');

    // Trip OPEN -> expire -> HALF_OPEN -> CLIENT_DISCONNECTED releases probe WITHOUT closing circuit
    cb.recordFailure(now);
    cb.recordFailure(now);
    expect(cb.getSnapshot(now).state).toBe('OPEN');
    now += 6_000;
    cb.beforeRequest(now); // transitions to HALF_OPEN
    cb.releaseHalfOpenProbe(now);
    expect(cb.getSnapshot(now).consecutiveFailures).toBe(2);
    expect(cb.getSnapshot(now).state).toBe('HALF_OPEN'); // immediately eligible for fresh probe
    cb.beforeRequest(now); // fresh probe allowed!
    cb.recordNonTrippingResponse(); // real 4xx closes circuit
    expect(cb.getSnapshot(now).state).toBe('CLOSED');

    // runWithoutRequestAbortSignal executes cleanly inside an already-aborted request signal
    const mock = new MockRouterOsServer({ identity: 'w3-cleanup' });
    await mock.start();
    closables.push(mock);
    const { clients } = makeSingleRouterSetup(mock);
    const client = clients.getClient('edge-w3');

    const outer = new AbortController();
    outer.abort(Object.assign(new Error('client closed'), { code: 'CLIENT_DISCONNECTED' }));
    const idResult = await runWithRequestAbortSignal(outer.signal, () =>
      runWithoutRequestAbortSignal(() => client.get<Record<string, unknown>>('system/identity'))
    );
    expect(idResult.name).toBe('w3-cleanup');

    // runWithoutRequestAbortSignal enforces its own bounded cleanup timeout
    mock.forcedDelayByPath.set('system/identity', 250);
    await expect(
      runWithoutRequestAbortSignal(() => client.get<Record<string, unknown>>('system/identity'), 35)
    ).rejects.toThrow(/Cleanup operation timed out|timed out|ETIMEDOUT/i);
    mock.forcedDelayByPath.clear();

    // Abortable retry backoff rejects promptly on both Error and non-Error abort reasons,
    // and cleans up listener when a retry with a live signal completes
    mock.forcedStatusByPath.set('system/clock', 503);
    const retryErrCtrl = new AbortController();
    setTimeout(
      () =>
        retryErrCtrl.abort(Object.assign(new Error('cancelled'), { code: 'CLIENT_DISCONNECTED' })),
      15
    );
    await expect(client.get('system/clock', 'standard', retryErrCtrl.signal)).rejects.toThrow();

    const retryStrCtrl = new AbortController();
    setTimeout(() => retryStrCtrl.abort('string-abort-reason'), 15);
    await expect(client.get('system/clock', 'standard', retryStrCtrl.signal)).rejects.toThrow();

    const liveRetryCtrl = new AbortController();
    setTimeout(() => mock.forcedStatusByPath.clear(), 30);
    await expect(
      client.get('system/clock', 'standard', liveRetryCtrl.signal)
    ).resolves.toBeDefined();
    mock.forcedStatusByPath.clear();
  });

  it('compensates system/logging/action (name) and system/logging (prefix), enforces budget & blocks sensitive UPDATE rollback', async () => {
    const mock = new MockRouterOsServer({ identity: 'w3-sm' });
    await mock.start();
    closables.push(mock);
    const { clients } = makeSingleRouterSetup(mock);
    const client = clients.getClient('edge-w3');

    // Sensitive attribute on UPDATE rejected before generating on-event
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'routing/bgp/connection/*1',
        httpMethod: 'PATCH',
        payload: { 'tcp-md5-key': 'rotated-secret' },
        shortId: 'sens01',
      })
    ).rejects.toThrow(SafeModeError);

    // Multi-step create system/logging/action + system/logging followed by 400 rejection on step 3
    // forces LIFO compensation using name + prefix proplists when RouterOS omits .id on create response
    const built = await prepareMultiStepRollbackPlan(client, {
      steps: [
        {
          rosPath: 'system/logging/action',
          httpMethod: 'PUT',
          payload: { name: 'w3siem', target: 'remote', remote: '10.20.30.40' },
        },
        {
          rosPath: 'system/logging',
          httpMethod: 'PUT',
          payload: { topics: 'info', action: 'w3siem', prefix: 'w3' },
        },
        {
          rosPath: 'ip/firewall/address-list',
          httpMethod: 'PUT',
          payload: { list: 'fail-trigger', address: '198.51.100.1' },
        },
      ],
      shortId: 'logc01',
    });
    const origPut = client.put.bind(client);
    client.put = (async (menuPath: string, payload: Record<string, unknown>) => {
      if (menuPath === 'ip/firewall/address-list') {
        const res = await origPut(menuPath, payload);
        return res;
      }
      await origPut(menuPath, payload);
      return {}; // Simulate RouterOS omitting .id/ret on create response
    }) as typeof client.put;
    mock.forcedStatusByPath.set('ip/firewall/address-list', 400);

    await expect(
      executeMultiStepSafeMode(client, {
        steps: built.steps.map((plan) => ({ httpMethod: 'PUT' as const, plan })),
        combinedRollbackScript: built.combinedRollbackScript,
        shortId: 'logc01',
        safemodeSeconds: 60,
      })
    ).rejects.toThrow(/SAFE_MODE_MULTI_STEP_COMPENSATED|compensated 2 prior step/);
    mock.forcedStatusByPath.clear();
    expect(
      (mock.state.tables['system/logging/action'] ?? []).some((r) => r.name === 'w3siem')
    ).toBe(false);
    expect(
      (mock.state.tables['system/logging'] ?? []).some(
        (r) => typeof r.prefix === 'string' && r.prefix.includes('mcp-sm:logc01')
      )
    ).toBe(false);

    // Exhausted Safe Mode remaining budget aborts before next step
    const budgetBuilt = await prepareMultiStepRollbackPlan(client, {
      steps: [
        { rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { servers: '1.1.1.1' } },
        { rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { servers: '9.9.9.9' } },
      ],
      shortId: 'budg01',
    });
    const realDateNow = Date.now;
    let stepCalls = 0;
    const origPost = client.postCommand.bind(client);
    client.postCommand = (async (menuPath: string, payload?: Record<string, unknown>) => {
      const res = await origPost(menuPath, payload);
      if (menuPath === 'ip/dns/set') {
        stepCalls += 1;
        Date.now = () => realDateNow() + 60_000;
      }
      return res;
    }) as typeof client.postCommand;
    try {
      await expect(
        executeMultiStepSafeMode(client, {
          steps: budgetBuilt.steps.map((plan) => ({ httpMethod: 'POST' as const, plan })),
          combinedRollbackScript: budgetBuilt.combinedRollbackScript,
          shortId: 'budg01',
          safemodeSeconds: 10,
        })
      ).rejects.toThrow(/Remaining Safe Mode window/);
      expect(stepCalls).toBe(1);
    } finally {
      Date.now = realDateNow;
    }
  });
});

describe('Wave 3 hardening — MutationPlanner concurrency, baselines, compliance, PoE DAG, version cache & HTTP close', () => {
  it('enforces pending_approval lock, TTL re-check, per-principal cap, router mutex, and PPPoE approval/ID checks', async () => {
    const mock = new MockRouterOsServer({ identity: 'w3-mp' });
    await mock.start();
    closables.push(mock);
    const { inv, clients } = makeSingleRouterSetup(mock);
    const planner = new MutationPlanner(inv, clients);

    // 1. Concurrent applyPlannedChange on same proposal -> second gets PROPOSAL_APPROVAL_IN_PROGRESS
    const planned = (await planner.planNetworkChange({
      router_id: 'edge-w3',
      ros_path: 'ip/dns/set',
      http_method: 'POST',
      payload: { servers: '1.1.1.1' },
      justification: 'concurrent approval test',
    })) as { proposal_id: string; confirmation_code: string };

    let releaseApproval!: () => void;
    const approvalGate = new Promise<void>((r) => {
      releaseApproval = r;
    });
    const p1 = planner.applyPlannedChange({
      proposal_id: planned.proposal_id,
      confirmation_code: planned.confirmation_code,
      approvalMode: 'elicitation-required',
      requestHumanApproval: async () => {
        await approvalGate;
        return { approved: true, operatorNote: 'ok' };
      },
    });
    const p2 = planner.applyPlannedChange({
      proposal_id: planned.proposal_id,
      confirmation_code: planned.confirmation_code,
    });
    await expect(p2).rejects.toThrow(/already awaiting approval/);
    releaseApproval();
    expect((await p1).status).toBe('APPLIED_AND_VERIFIED');

    // 2. Proposal expires while awaiting slow human approval -> PROPOSAL_EXPIRED
    const baseTime = 1_000_000;
    const expPlan = (await planner.planNetworkChange(
      {
        router_id: 'edge-w3',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '9.9.9.9' },
        justification: 'expire during approval',
      },
      baseTime
    )) as { proposal_id: string; confirmation_code: string };
    await expect(
      planner.applyPlannedChange(
        {
          proposal_id: expPlan.proposal_id,
          confirmation_code: expPlan.confirmation_code,
          approvalMode: 'elicitation-required',
          requestHumanApproval: async () => {
            await new Promise((r) => setTimeout(r, 30));
            return { approved: true };
          },
        },
        baseTime + 5 * 60 * 1000 - 10
      )
    ).rejects.toThrow(/expired while awaiting approval/);

    // 3. Per-principal proposal cap (25) blocks 26th proposal
    const actor = { principal_id: 'quota-op' };
    for (let i = 0; i < 25; i += 1) {
      await planner.planNetworkChange({
        router_id: 'edge-w3',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: `quota ${i}`,
        actor,
      });
    }
    await expect(
      planner.planNetworkChange({
        router_id: 'edge-w3',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: 'quota 26',
        actor,
      })
    ).rejects.toThrow(/reached maximum of 25/);

    // 4. reconnectPppoeSession enforces approvalMode and ROUTEROS_ID_RE validation
    mock.state.tables['ppp/active'] = [
      { '.id': 'bad-id-injection', name: 'baduser', address: '10.0.0.2' },
    ];
    await expect(
      planner.reconnectPppoeSession({
        router_id: 'edge-w3',
        pppoe_username: 'baduser',
        reason: 'id validation test',
        confirm: true,
      })
    ).rejects.toThrow(/invalid RouterOS .id/);

    mock.state.tables['ppp/active'] = [{ '.id': '*A1', name: 'gooduser', address: '10.0.0.3' }];
    await expect(
      planner.reconnectPppoeSession({
        router_id: 'edge-w3',
        pppoe_username: 'gooduser',
        reason: 'needs elicitation',
        confirm: true,
        approvalMode: 'elicitation-required',
      })
    ).rejects.toThrow(/elicitation is required/);

    const disconnected = await planner.reconnectPppoeSession({
      router_id: 'edge-w3',
      pppoe_username: 'gooduser',
      reason: 'approved disconnect',
      confirm: true,
      approvalMode: 'elicitation-required',
      requestHumanApproval: async () => ({ approved: true, operatorNote: 'approved-by-noc' }),
    });
    expect(disconnected.status).toBe('DISCONNECTED');
    expect(disconnected.approval_method).toBe('elicitation+confirmation_code');
    expect(disconnected.operator_note).toBe('approved-by-noc');
  });

  it('enforces configDiff partial/signed guards, export fallback cleanup, SARIF extension guard, offline critical exit, PoE leaf & version cache', async () => {
    const mock = new MockRouterOsServer({ identity: 'w3-diff', version: '7.24.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const baseDir = makeTempDir('mcp-w3-base-');
    const { inv, clients } = makeSingleRouterSetup(mock, { MIKROTIK_BASELINES_DIR: baseDir });
    const client = clients.getClient('edge-w3');

    // Partial snapshot emits SNAPSHOT_SECTION_UNAVAILABLE warning & blocks save unless allow_partial_snapshot=true
    mock.forcedStatusByPath.set('routing/ospf/instance/print', 500);
    await expect(
      diffRouterConfig(inv, client, {
        baseline_file_path: 'partial.rsc',
        save_golden_snapshot: true,
      })
    ).rejects.toThrow(BaselineIntegrityError);

    const partialSaved = await diffRouterConfig(inv, client, {
      baseline_file_path: 'partial.rsc',
      save_golden_snapshot: true,
      allow_partial_snapshot: true,
    });
    expect(partialSaved.golden_snapshot_saved).toBe(true);
    expect(partialSaved.warnings as string[]).toContain(
      'SNAPSHOT_SECTION_UNAVAILABLE:routing/ospf/instance'
    );
    mock.forcedStatusByPath.clear();

    // export_file failure on file/print still triggers remove-by-name cleanup in finally
    mock.forcedStatusByPath.set('file/print', 500);
    await expect(diffRouterConfig(inv, client, { source: 'export_file' })).rejects.toThrow();
    mock.forcedStatusByPath.clear();
    expect(mock.requests.some((r) => r.path === 'file/remove')).toBe(true);

    // Compliance export forbids .rsc/.sha256/.sig and requires .sarif/.json when baseDir is set
    expect(() => writeComplianceExportFile('edge.rsc', '{}', { baseDir })).toThrow(PathGuardError);
    expect(() => writeComplianceExportFile('report.txt', '{}', { baseDir })).toThrow(
      PathGuardError
    );
    const okSarif = writeComplianceExportFile('report.sarif', '{}', { baseDir });
    expect(okSarif.path.endsWith('report.sarif')).toBe(true);

    // Offline router triggers hasCriticalComplianceFinding -> CLI exit code 2
    const offlineExport: ComplianceExportResult = {
      format: 'sarif',
      schema_version: '2.1.0',
      generated_at: '2026-01-01T00:00:00Z',
      sha256_digest: '0'.repeat(64),
      routers_evaluated: 1,
      findings_count: 0,
      summary: {
        routers_total: 1,
        routers_online: 0,
        routers_offline: 1,
        average_cis_score: 0,
        cis_failed_total: 0,
        cis_warned_total: 0,
        cve_matches_total: 0,
        cert_critical_total: 0,
        cert_warn_total: 0,
      },
      document: { runs: [{ results: [] }] },
      serialized_json: '{}',
    };
    expect(hasCriticalComplianceFinding(offlineExport)).toBe(true);

    // PoE neighbor with neither identity nor address is classified as unknown PoE load (not a pure leaf)
    mock.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether1',
        identity: '',
        address: '',
        'mac-address': 'AA:BB:CC:DD:EE:FF',
      },
    ];
    mock.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether1', 'poe-out-status': 'powered-on', 'poe-out-power': '8.5' },
    ];
    const poePlan = await planPoeAwareUpgrade(inv, clients, { router_ids: ['edge-w3'] });
    expect(poePlan.unknown_poe_load_parents).toEqual(['edge-w3']);
    const waves = poePlan.waves as { role: string; router_ids: string[] }[];
    expect(waves[0]?.role).toBe('poe_parents_and_core');

    // ConsoleSchemaInspector caches RouterOS version per router_id across menus within TTL
    let tick = 10_000;
    const inspector = new ConsoleSchemaInspector({ ttlMs: 60_000, now: () => tick });
    mock.requests.length = 0;
    await inspector.inspectMenu(client, 'ip/dns');
    await inspector.inspectMenu(client, 'ip/service');
    const resGets1 = mock.requests.filter((r) => r.path === 'system/resource').length;
    expect(resGets1).toBe(1);
    tick += 120_000;
    await inspector.inspectMenu(client, 'ip/address');
    const resGets2 = mock.requests.filter((r) => r.path === 'system/resource').length;
    expect(resGets2).toBe(2);

    // Idempotent memoized HTTP server close()
    const token = 'W'.repeat(40);
    const httpEnv: NodeJS.ProcessEnv = {
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
    };
    const bundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(httpEnv), httpEnv)
    );
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    await Promise.all([srv.close(), srv.close()]);
    await bundle.close();
  });
});
