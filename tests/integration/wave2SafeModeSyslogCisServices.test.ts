// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../src/mcp/uiWidgets.js';
import {
  MikrotikClientRegistry,
  MikrotikRestClient,
  MikrotikRestError,
} from '../../src/mikrotik/client.js';
import { ResponseTooLargeError } from '../../src/security/ssrfGuard.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import { parseMultiLaneNumbers } from '../../src/mikrotik/normalizers.js';
import {
  SafeModeError,
  executeMultiStepSafeMode,
  executeSafeModeMutation,
  prepareMultiStepRollbackPlan,
  prepareRollbackPlan,
} from '../../src/mikrotik/safeMode.js';
import { auditRouterCertificates } from '../../src/services/certLifecycle.js';
import {
  ChangeBlueprintError,
  compileChangeBlueprint,
  isValidNonLoopbackSyslogTarget,
} from '../../src/services/changeBlueprints.js';
import { runCisAudit } from '../../src/services/cis/evaluator.js';
import {
  hasNonEmptyRestriction,
  makeFailClosedFinding,
  mergeNonEmptyAttrs,
} from '../../src/services/cis/helpers.js';
import { buildCisRemediationSteps } from '../../src/services/cis/remediation.js';
import {
  exportFleetCompliance,
  writeComplianceExportFile,
} from '../../src/services/complianceExport.js';
import {
  BaselineIntegrityError,
  diffRouterConfig,
  saveGoldenSnapshot,
} from '../../src/services/configDiff.js';
import { CveFeedCache, loadCveCatalog, parseNvdV2Response } from '../../src/services/cveMatcher.js';
import { detectTrafficAnomalies } from '../../src/services/diagnostics/conntrack.js';
import { FleetStatusCache, listFleetRouters } from '../../src/services/diagnostics/inventory.js';
import { inspectInterfacesAndL1 } from '../../src/services/diagnostics/l1.js';
import { getRouterLogs } from '../../src/services/diagnostics/logs.js';
import { parseMsValue, run360Diagnostics } from '../../src/services/diagnostics/probes.js';
import { profileRouterPerformance } from '../../src/services/diagnostics/profile.js';
import { checkSfpOpticalDdm } from '../../src/services/diagnostics/sfp.js';
import { getRouterTriageSnapshot } from '../../src/services/diagnostics/triage.js';
import {
  DocsIndexCache,
  extractReadableDocText,
  searchMikrotikDocs,
} from '../../src/services/docsGrounding.js';
import { inspectModernRouterOsV7 } from '../../src/services/modernV7.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { inspectRoutingDeep, queryBgpLookingGlass } from '../../src/services/routing.js';
import { getL2Topology } from '../../src/services/topology.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> | void }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createClientForMock(
  mock: MockRouterOsServer,
  extraEnv: NodeJS.ProcessEnv = {}
): {
  readonly inv: ReturnType<typeof loadFleetInventory>;
  readonly clients: MikrotikClientRegistry;
  readonly client: MikrotikRestClient;
} {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
    ...extraEnv,
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const clients = new MikrotikClientRegistry(inv);
  closables.push({ close: () => clients.closeAll() });
  return { inv, clients, client: clients.getClient('default') };
}

afterEach(async () => {
  while (closables.length > 0) {
    const item = closables.pop();
    if (item) {
      await item.close();
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('Wave 2 Safe Mode, Syslog OR, CIS, RouterOS v7 Services & UI Widgets (REQ-307..REQ-311)', () => {
  it('REQ-307: remote_syslog_siem emits 1 OR rule per topic, strips [mcp-sm] prefix post-disarm, fails closed on duplicate action_name, and CIS-1.15 rejects multi-severity AND rules', async () => {
    // 1. Blueprint compiles 1 action + 3 separate single-topic OR rules
    const compiled = compileChangeBlueprint(
      'remote_syslog_siem',
      { remote_address: '198.51.100.20', topics: ['critical', 'error', 'account', 'critical'] },
      { routerosVersion: '7.18.2' }
    );
    expect(compiled.steps).toHaveLength(4);
    expect(compiled.steps[0]?.rosPath).toBe('system/logging/action');
    expect(compiled.steps.slice(1).map((s) => s.payload.topics)).toEqual([
      'critical',
      'error',
      'account',
    ]);

    // 2. firewall_address_list_entry forbids item_id on add; HMS duration rejects 99:99:99
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        action: 'add',
        list: 'block',
        address: '203.0.113.10',
        item_id: '*1',
      })
    ).toThrow(/forbids item_id/);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        action: 'add',
        list: 'block',
        address: '203.0.113.10',
        timeout: '99:99:99',
      })
    ).toThrow(/Duration/);

    // 3. Plan + apply remote_syslog_siem strips temporary [mcp-sm:...] prefix post-disarm
    const mock = new MockRouterOsServer({ identity: 'w2-syslog', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const { inv, clients, client } = createClientForMock(mock);

    // Missing name on system/logging/action fails closed with MISSING_LOGGING_ACTION_NAME
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'system/logging/action',
        httpMethod: 'PUT',
        payload: { target: 'remote', remote: '198.51.100.20' },
        shortId: 'lognonam',
      })
    ).rejects.toMatchObject({ code: 'MISSING_LOGGING_ACTION_NAME' });

    const planner = new MutationPlanner(inv, clients);
    const plan = await planner.planNetworkChange({
      router_id: 'default',
      blueprint: {
        name: 'remote_syslog_siem',
        params: {
          action_name: 'siemprod',
          remote_address: '198.51.100.20',
          topics: ['critical', 'error'],
        },
      },
      justification: 'Deploy SIEM OR logging rules',
    });
    expect(plan.steps_count).toBe(3);

    await planner.applyPlannedChange({
      proposal_id: String(plan.proposal_id),
      confirmation_code: String(plan.confirmation_code),
      safemode_seconds: 30,
    });

    const loggingRows = mock.state.tables['system/logging'] ?? [];
    const siemRules = loggingRows.filter((r) => r.action === 'siemprod');
    expect(siemRules).toHaveLength(2);
    expect(siemRules.every((r) => (typeof r.prefix === 'string' ? r.prefix : '') === '')).toBe(
      true
    );

    // Second plan reusing existing action_name 'siemprod' MUST fail closed
    await expect(
      planner.planNetworkChange({
        router_id: 'default',
        blueprint: {
          name: 'remote_syslog_siem',
          params: { action_name: 'siemprod', remote_address: '198.51.100.20' },
        },
        justification: 'Duplicate action_name check',
      })
    ).rejects.toMatchObject({ code: 'ACTION_NAME_ALREADY_EXISTS' });

    // CIS-1.15 passes with single-topic OR rules, FAILS with multi-severity AND rule
    const passAudit = await runCisAudit(client, 'base');
    expect(passAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('PASS');

    mock.state.tables['system/logging'] = [
      { '.id': '*90', topics: 'critical,error,account', action: 'siemprod', disabled: 'false' },
    ];
    const failAudit = await runCisAudit(client, 'base');
    expect(failAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');

    // Non-canonical IPv4 literals rejected in remote_syslog_siem and CIS-1.15; valid hostnames pass
    for (const badHost of [
      '127.1',
      '0177.0.0.1',
      '2130706433',
      '0',
      '0x7f000001',
      '0x7f.1',
      '127.0.1',
    ]) {
      expect(() =>
        compileChangeBlueprint('remote_syslog_siem', { remote_address: badHost })
      ).toThrow(/non-loopback|hostname/i);
      expect(() =>
        buildCisRemediationSteps(failAudit, { controlIds: ['CIS-1.15'], syslogServer: badHost })
      ).toThrow(/INVALID_SYSLOG_SERVER|non-loopback/i);
      mock.state.tables['system/logging/action'] = [
        { '.id': '*5', name: 'badsiem', target: 'remote', remote: badHost },
      ];
      mock.state.tables['system/logging'] = [
        { '.id': '*6', topics: 'critical', action: 'badsiem', disabled: 'false' },
      ];
      const badSyslogAudit = await runCisAudit(client, 'base');
      expect(badSyslogAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');
    }
    for (const okHost of [
      'siem1.corp.internal',
      'syslog-01.example.com',
      '10-log.corp.local',
      'syslog',
    ]) {
      const okCompiled = compileChangeBlueprint('remote_syslog_siem', { remote_address: okHost });
      expect(okCompiled.steps).toHaveLength(4);
    }

    // CIS-1.15 atomic batching under maxSteps=3 defers all 4 steps (0 orphan siem action)
    mock.state.tables['system/logging/action'] = [];
    mock.state.tables['system/logging'] = [];
    const emptySyslogAudit = await runCisAudit(client, 'base');
    const deferredCis115 = buildCisRemediationSteps(emptySyslogAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
      maxSteps: 3,
    });
    expect(deferredCis115.steps).toHaveLength(0);
    expect(deferredCis115.deferred_controls).toContain('CIS-1.15');

    // Existing 'siem' action matching target emits only 3 topic rules and avoids ACTION_NAME_ALREADY_EXISTS
    mock.state.tables['system/logging/action'] = [
      {
        '.id': '*10',
        name: 'siem',
        target: 'remote',
        remote: '198.51.100.20',
        'remote-port': '514',
      },
    ];
    mock.state.tables['system/logging'] = [];
    const existingSameAudit = await runCisAudit(client, 'base');
    const reusePlan = buildCisRemediationSteps(existingSameAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
      syslogPort: 514,
    });
    expect(reusePlan.steps).toHaveLength(3);
    expect(reusePlan.steps.every((s) => s.rosPath === 'system/logging')).toBe(true);
    const plannerReuse = await planner.planCisRemediation('default', {
      audit_report: existingSameAudit,
      control_ids: ['CIS-1.15'],
      syslog_server: '198.51.100.20',
      syslog_port: 514,
    });
    expect(plannerReuse.status).toBe('PLANNED');

    // Existing 'siem' + 'siem2' on different targets & non-alnum 'siem-bad' choose non-colliding 'siem3'
    mock.state.tables['system/logging/action'] = [
      { '.id': '*10', name: 'siem', target: 'remote', remote: '192.0.2.99', 'remote-port': '514' },
      { '.id': '*11', name: 'siem2', target: 'remote', remote: '192.0.2.98' },
      {
        '.id': '*12',
        name: 'siem-bad',
        target: 'remote',
        remote: '198.51.100.20',
        'remote-port': '514',
      },
    ];
    const existingDiffAudit = await runCisAudit(client, 'base');
    const uniquePlan = buildCisRemediationSteps(existingDiffAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
      syslogPort: 514,
    });
    expect(uniquePlan.steps).toHaveLength(4);
    expect(uniquePlan.steps[0]?.payload.name).toBe('siem3');
    const plannerUnique = await planner.planCisRemediation('default', {
      audit_report: existingDiffAudit,
      control_ids: ['CIS-1.15'],
      syslog_server: '198.51.100.20',
      syslog_port: 514,
    });
    expect(plannerUnique.status).toBe('PLANNED');
    planner.close();
  });

  it('REQ-308: Safe Mode DELETE script/readonly/dynamic-anchor guards, -s01..10 regex anchoring, partial compensation scheduler narrowing & MutationPlanner locks/principal binding', async () => {
    const mock = new MockRouterOsServer({ identity: 'w2-sm', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const { inv, clients, client } = createClientForMock(mock);

    // 1. DELETE with non-empty script attribute fails closed (NON_RECONSTRUCTIBLE_DELETE)
    mock.state.tables['tool/netwatch'] = [
      { '.id': '*55', host: '198.51.100.1', 'up-script': ':log info "up"', disabled: 'false' },
    ];
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'tool/netwatch/*55',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'delscr01',
      })
    ).rejects.toMatchObject({ code: 'NON_RECONSTRUCTIBLE_DELETE' });

    // 2. DELETE strips expanded READONLY_MENU_ATTRS on interface/vlan & skips dynamic place-before anchor
    mock.state.tables['interface/vlan'] = [
      {
        '.id': '*20',
        name: 'vlan100',
        'vlan-id': '100',
        interface: 'ether1',
        'mac-address': '00:11:22:33:44:55',
        running: 'true',
      },
    ];
    const vlanDel = await prepareRollbackPlan(client, {
      rosPath: 'interface/vlan/*20',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'vlandel1',
    });
    expect(vlanDel.rollbackScript).not.toContain('mac-address=');
    expect(vlanDel.rollbackScript).toContain('vlan-id="100"');

    mock.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'accept', comment: 'target-del' },
      { '.id': '*2', chain: 'input', action: 'accept', dynamic: 'true', comment: 'dyn-fasttrack' },
      { '.id': '*3', chain: 'input', action: 'drop', comment: 'static-next' },
    ];
    const orderedDel = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/filter/*1',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'orddel01',
    });
    expect(orderedDel.placeBeforeId).toBe('*3');

    // 3. Multi-step zero-padded -s01..-s10 + anchored \] regex prevents -s01 matching -s010
    const tenSteps = Array.from({ length: 10 }, (_, idx) => ({
      rosPath: 'ip/firewall/address-list',
      httpMethod: 'PUT' as const,
      payload: { list: 'pad-test', address: `203.0.113.${idx + 1}` },
    }));
    const multi10 = await prepareMultiStepRollbackPlan(client, {
      steps: tenSteps,
      shortId: 'padcheck',
    });
    expect(multi10.steps[0]?.rollbackScript).toContain('mcp-sm:padcheck-s01\\\\]');
    expect(multi10.steps[9]?.rollbackScript).toContain('mcp-sm:padcheck-s10\\\\]');

    // 4. Routing menu allows bgp-communities in rollback; ip/service uses empty-set instead of unset
    mock.state.tables['ip/route'] = [
      {
        '.id': '*7',
        'dst-address': '198.51.100.0/24',
        gateway: '192.0.2.1',
        'bgp-communities': '65000:100',
      },
    ];
    const routePatch = await prepareRollbackPlan(client, {
      rosPath: 'ip/route/*7',
      httpMethod: 'PATCH',
      payload: { 'bgp-communities': '65000:200' },
      shortId: 'bgpcom01',
    });
    expect(routePatch.rollbackScript).toContain('bgp-communities="65000:100"');

    mock.state.tables['ip/service'] = [{ '.id': '*8', name: 'api-ssl', disabled: 'false' }];
    const svcPatch = await prepareRollbackPlan(client, {
      rosPath: 'ip/service/*8',
      httpMethod: 'PATCH',
      payload: { 'available-from': '10.0.0.0/24' },
      shortId: 'svcp0001',
    });
    expect(svcPatch.rollbackScript).toContain('available-from=""');
    expect(svcPatch.rollbackScript).not.toContain(' unset ');

    // 5. HTTP 500 INSUFFICIENT_POLICY treated as definitive rejection -> scheduler disarmed
    const polPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/address-list',
      httpMethod: 'PUT',
      payload: { list: 'pol-test', address: '203.0.113.99' },
      shortId: 'pol50001',
    });
    mock.setSimulatedPolicyDeniedPaths(['ip/firewall/address-list']);
    await expect(
      executeSafeModeMutation(client, {
        httpMethod: 'PUT',
        plan: polPlan,
        shortId: 'pol50001',
        safemodeSeconds: 30,
      })
    ).rejects.toMatchObject({ code: 'INSUFFICIENT_POLICY' });
    mock.setSimulatedPolicyDeniedPaths([]);
    const leftoverSched = (mock.state.tables['system/scheduler'] ?? []).filter(
      (s) => s.name === 'mcp-safemode-pol50001'
    );
    expect(leftoverSched).toHaveLength(0);

    // 6. Partial multi-step compensation narrows armed scheduler on-event to ONLY uncompensated steps
    mock.state.tables['ip/firewall/address-list'] = [
      { '.id': '*30', list: 'keep', address: '198.51.100.30', comment: 'step1' },
      { '.id': '*31', list: 'keep', address: '198.51.100.31', comment: 'step2' },
      { '.id': '*32', list: 'keep', address: '198.51.100.32', comment: 'step3' },
    ];
    const partPlan = await prepareMultiStepRollbackPlan(client, {
      steps: [
        {
          rosPath: 'ip/firewall/address-list/*30',
          httpMethod: 'PATCH',
          payload: { comment: 'm1' },
        },
        {
          rosPath: 'ip/firewall/address-list/*31',
          httpMethod: 'PATCH',
          payload: { comment: 'm2' },
        },
        {
          rosPath: 'ip/firewall/address-list/*32',
          httpMethod: 'PATCH',
          payload: { comment: 'fail' },
        },
      ],
      shortId: 'partcm01',
    });
    // Force step 3 to fail 400 and compensation of *30 to fail 500 while *31 succeeds
    mock.forcedStatusByPath.set('ip/firewall/address-list/*32', 400);
    let patch30Count = 0;
    const origPatch = client.patch.bind(client);
    const wrappedClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      patch: async <T = unknown>(p: string, body: Record<string, unknown>) => {
        if (p === 'ip/firewall/address-list/*30') {
          patch30Count += 1;
          if (patch30Count >= 2) {
            throw new MikrotikRestError({
              code: 'ROUTEROS_HTTP_ERROR',
              status: 500,
              message: 'forced comp failure',
              routerId: 'default',
            });
          }
        }
        return origPatch<T>(p, body);
      },
    });
    await expect(
      executeMultiStepSafeMode(wrappedClient, {
        steps: partPlan.steps.map((p) => ({ httpMethod: 'PATCH' as const, plan: p })),
        combinedRollbackScript: partPlan.combinedRollbackScript,
        shortId: 'partcm01',
        safemodeSeconds: 45,
      })
    ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
    mock.forcedStatusByPath.delete('ip/firewall/address-list/*32');
    const narrowedSched = (mock.state.tables['system/scheduler'] ?? []).find(
      (s) => s.name === 'mcp-safemode-partcm01'
    );
    const narrowedEvent =
      typeof narrowedSched?.['on-event'] === 'string' ? narrowedSched['on-event'] : '';
    expect(narrowedEvent).toContain('*30');
    expect(narrowedEvent).not.toContain('*31');

    // 7. MutationPlanner: invalid safemode_seconds does not consume proposal; principal binding; audit router_id check; PPPoE TOCTOU
    const planner = new MutationPlanner(inv, clients, {
      schemaInspector: new ConsoleSchemaInspector(),
    });
    const planned = await planner.planNetworkChange({
      router_id: 'default',
      ros_path: 'ip/firewall/address-list',
      http_method: 'PUT',
      payload: { list: 'bind-test', address: '203.0.113.77' },
      justification: 'Principal binding check',
      actor: { principal_id: 'alice.ops', role: 'operator' },
    });
    // Invalid safemode_seconds=5 fails BEFORE consuming proposal
    await expect(
      planner.applyPlannedChange({
        proposal_id: String(planned.proposal_id),
        confirmation_code: String(planned.confirmation_code),
        safemode_seconds: 5,
        actor: { principal_id: 'alice.ops', role: 'operator' },
      })
    ).rejects.toMatchObject({ code: 'INVALID_SAFEMODE_WINDOW' });
    // Different principal rejected without consuming proposal
    await expect(
      planner.applyPlannedChange({
        proposal_id: String(planned.proposal_id),
        confirmation_code: String(planned.confirmation_code),
        safemode_seconds: 30,
        actor: { principal_id: 'bob.ops', role: 'operator' },
      })
    ).rejects.toMatchObject({ code: 'PROPOSAL_PRINCIPAL_MISMATCH' });
    // Original principal succeeds
    const applied = await planner.applyPlannedChange({
      proposal_id: String(planned.proposal_id),
      confirmation_code: String(planned.confirmation_code),
      safemode_seconds: 30,
      actor: { principal_id: 'alice.ops', role: 'operator' },
    });
    expect(applied.status).toBe('APPLIED_AND_VERIFIED');

    // Mismatched audit_report.router_id rejected
    const audit = await runCisAudit(client, 'base');
    await expect(
      planner.planCisRemediation('default', {
        audit_report: { ...audit, router_id: 'other-router' },
      })
    ).rejects.toMatchObject({ code: 'AUDIT_REPORT_ROUTER_MISMATCH' });

    // PPPoE session disappearing during approval fails closed inside lock
    mock.state.tables['ppp/active'] = [{ '.id': '*A1', name: 'cust-01', address: '100.64.0.1' }];
    await expect(
      planner.reconnectPppoeSession({
        router_id: 'default',
        pppoe_username: 'cust-01',
        reason: 'Stale PPPoE reset',
        confirm: true,
        approvalMode: 'auto',
        requestHumanApproval: async () => {
          mock.state.tables['ppp/active'] = [];
          return { approved: true };
        },
      })
    ).rejects.toMatchObject({ code: 'SESSION_CHANGED_OR_GONE' });
    planner.close();
  });

  it('REQ-309: CIS-1.06 fail-closed & multi-CIDR, CIS-2.01..2.03 merge, CIS-1.14 no-op guard, hardened evaluators & configDiff >4 KiB guard', async () => {
    expect(hasNonEmptyRestriction('0.0.0.0')).toBe(false);
    expect(hasNonEmptyRestriction('::')).toBe(false);
    expect(hasNonEmptyRestriction('0.0.0.0/00')).toBe(false);
    expect(hasNonEmptyRestriction('0.0.0.0/1,128.0.0.0/1')).toBe(false);
    expect(hasNonEmptyRestriction('10.10.0.0/24,198.51.100.5')).toBe(true);

    const mock = new MockRouterOsServer({ identity: 'w2-cis', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);
    const { client } = createClientForMock(mock);

    // CIS-1.05: omitted tls-version fails; ECDSA P-521 passes; zero TLS services -> NOT_APPLICABLE
    mock.state.tables['certificate'] = [
      {
        '.id': '*1',
        name: 'ec-cert',
        'key-type': '',
        'key-size': '521',
        expired: 'false',
        revoked: 'false',
      },
    ];
    mock.state.tables['ip/service'] = [
      { '.id': '*1', name: 'www-ssl', certificate: 'ec-cert', disabled: 'false' },
    ];
    let baseAudit = await runCisAudit(client, 'base');
    expect(baseAudit.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('FAIL');

    mock.state.tables['ip/service'] = [
      {
        '.id': '*1',
        name: 'www-ssl',
        certificate: 'ec-cert',
        'tls-version': 'only-1.3',
        'available-from': '10.0.0.0/24',
        disabled: 'false',
      },
      { '.id': '*2', name: 'ssh', disabled: 'false' },
    ];
    mock.state.singletons['ip/ssh'] = {
      'strong-crypto': 'true',
      'forwarding-enabled': 'no',
      'allow-none-crypto': 'true',
    };
    mock.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'drop', 'src-port': '53', disabled: 'false' },
      { '.id': '*2', chain: 'input', action: 'log', limit: '5/1m,5:packet', disabled: 'false' },
      {
        '.id': '*3',
        chain: 'forward',
        action: 'accept',
        'in-interface-list': 'LAN',
        disabled: 'false',
      },
      {
        '.id': '*4',
        chain: 'forward',
        action: 'drop',
        'connection-state': 'invalid',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/firewall/raw'] = [
      {
        '.id': '*1',
        chain: 'output',
        action: 'drop',
        'src-address-list': 'bogons',
        disabled: 'false',
      },
    ];
    mock.state.singletons['snmp'] = {
      enabled: 'true',
      'trap-target': '0.0.0.0',
      'trap-version': '2',
    };
    mock.state.tables['snmp/community'] = [
      {
        '.id': '*1',
        name: 'sec-v3',
        security: 'private',
        'write-access': 'false',
        addresses: '10.0.0.0/24',
        'authentication-protocol': 'MD5',
        'encryption-protocol': 'DES',
        disabled: 'false',
      },
    ];
    mock.state.tables['interface/wifi'] = [{ '.id': '*1', name: 'wifi1', disabled: 'true' }];

    const fullAudit = await runCisAudit(client, 'all');
    const byId = (id: string) => fullAudit.findings.find((f) => f.id === id);
    expect(byId('CIS-1.05')?.status).toBe('PASS');
    expect(byId('CIS-1.07')?.status).toBe('FAIL');
    expect(byId('CIS-1.16')?.status).toBe('FAIL');
    expect(byId('CIS-2.04')?.status).toBe('FAIL');
    expect(byId('CIS-2.08')?.status).toBe('FAIL');
    expect(byId('CIS-2.09')?.status).toBe('FAIL');
    expect(byId('CIS-3.04')?.status).toBe('NOT_APPLICABLE');
    expect(byId('CIS-3.10')?.status).toBe('PASS');

    // Zero active TLS services -> CIS-1.05 NOT_APPLICABLE
    mock.state.tables['ip/service'] = [{ '.id': '*2', name: 'ssh', disabled: 'false' }];
    baseAudit = await runCisAudit(client, 'base');
    expect(baseAudit.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('NOT_APPLICABLE');

    // CIS-1.06 fails closed even if CIS-1.05 is PASS with CIDR; multi-CIDR accepted; CIS-2.01..2.03 merge into 1 step
    const cis106Manual = buildCisRemediationSteps(fullAudit, { controlIds: ['CIS-1.06'] });
    expect(cis106Manual.steps).toHaveLength(0);
    expect(cis106Manual.manual_only_directives[0]?.control_id).toBe('CIS-1.06');

    const cis106Multi = buildCisRemediationSteps(fullAudit, {
      controlIds: ['CIS-1.06'],
      managementCidr: '10.0.0.0/24, 198.51.100.10',
    });
    expect(cis106Multi.steps[0]?.payload['available-from']).toBe('10.0.0.0/24,198.51.100.10');

    const ipSettingsReport = {
      ...fullAudit,
      findings: [
        {
          id: 'CIS-2.01',
          category: 'isp' as const,
          title: 'RPF',
          status: 'FAIL' as const,
          reason: 'off',
          remediation: 'on',
          evidence: [],
        },
        {
          id: 'CIS-2.02',
          category: 'isp' as const,
          title: 'Redirects',
          status: 'FAIL' as const,
          reason: 'on',
          remediation: 'off',
          evidence: [],
        },
        {
          id: 'CIS-2.03',
          category: 'isp' as const,
          title: 'SYN cookies',
          status: 'FAIL' as const,
          reason: 'off',
          remediation: 'on',
          evidence: [],
        },
        {
          id: 'CIS-1.14',
          category: 'base' as const,
          title: 'NTP',
          status: 'FAIL' as const,
          reason: 'unsynced',
          remediation: 'check ntp',
          evidence: [{ enabled: 'true', servers: 'pool.ntp.org', status: 'waiting' }],
        },
      ],
    };
    const mergedPlan = buildCisRemediationSteps(ipSettingsReport);
    expect(mergedPlan.steps).toHaveLength(1);
    expect(mergedPlan.steps[0]?.rosPath).toBe('ip/settings/set');
    expect(mergedPlan.steps[0]?.payload).toEqual({
      'rp-filter': 'loose',
      'send-redirects': 'false',
      'accept-redirects': 'false',
      'tcp-syncookies': 'true',
    });
    expect(mergedPlan.manual_only_directives[0]?.control_id).toBe('CIS-1.14');

    // configDiff saveGoldenSnapshot rejects empty/truncated BEFORE creating nested directories
    const baseDir = makeTempDir('w2-golden-');
    expect(() =>
      saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'nested/not-created/r1.rsc',
        content: '   ',
      })
    ).toThrow(BaselineIntegrityError);
    expect(fs.existsSync(path.join(baseDir, 'nested'))).toBe(false);
    expect(() =>
      saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'nested2/r1.rsc',
        content: '/system identity\nset name=r1',
        warnings: ['TRUNCATED_4KIB_WARNING'],
      })
    ).toThrow(BaselineIntegrityError);
    expect(fs.existsSync(path.join(baseDir, 'nested2'))).toBe(false);

    // Forbidden sidecar/key extensions rejected fail-closed even with forceOverwriteSigned=true
    for (const badTarget of [
      'router.rsc.sig',
      'router.rsc.SIG',
      'router.rsc.sha256',
      'signing.pem',
      'signing.pub',
      'private.key',
    ]) {
      expect(() =>
        saveGoldenSnapshot({
          baselinesDir: baseDir,
          targetPath: badTarget,
          content: '/system identity\nset name=r1',
          forceOverwriteSigned: true,
        })
      ).toThrow(BaselineIntegrityError);
      expect(fs.existsSync(path.join(baseDir, badTarget))).toBe(false);
    }
  });

  it('REQ-310: RouterOS v7 domain services (BGP, RPKI/IPsec/WG, NVD, SFP, probes, conntrack PPS/IPv6, L1, triage, topology, certs, docs, compliance, logs, inventory, profile)', async () => {
    const mock = new MockRouterOsServer({ identity: 'w2-dom', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const { inv, clients, client } = createClientForMock(mock);

    // 1. BGP Looking Glass exact prefix boundary + v7 dotted keys
    mock.state.tables['routing/route'] = [
      {
        '.id': '*1',
        'dst-address': '10.1.0.0/24',
        bgp: 'true',
        'bgp.as-path': '65001',
        'bgp.origin': 'igp',
      },
      { '.id': '*2', 'dst-address': '10.1.0.0/16', bgp: 'true' },
    ];
    const lg = await queryBgpLookingGlass(client, { prefix: '10.1.0.0/24' });
    expect(lg.total_returned).toBe(1);
    const lgEmpty = await queryBgpLookingGlass(client, { prefix: '198.51.100.0/24' });
    expect(lgEmpty.total_returned).toBe(0);

    // 2. modernV7: RPKI /routing/rpki/session, IPsec policy + blowfish/pfs=none, WG disabled iface + bogus handshake
    mock.state.tables['routing/rpki/session'] = [
      { '.id': '*1', group: 'rpki-main', address: '198.51.100.50', state: 'idle' },
    ];
    const rpkiRes = await inspectModernRouterOsV7(client, 'default', 'bgp_evpn_rpki');
    expect(rpkiRes.summary?.degraded_rpki_count).toBe(1);

    mock.state.tables['ip/ipsec/proposal'] = [
      {
        '.id': '*1',
        name: 'weak-prop',
        'enc-algorithms': 'blowfish',
        'auth-algorithms': 'sha256',
        'pfs-group': 'none',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/ipsec/policy'] = [
      {
        '.id': '*1',
        peer: 'p1',
        'src-address': '10.0.0.0/24',
        'dst-address': '10.1.0.0/24',
        active: 'true',
      },
    ];
    const ipsecRes = await inspectModernRouterOsV7(client, 'default', 'ipsec_ikev2');
    expect(ipsecRes.summary?.policies_count).toBe(1);
    expect((ipsecRes.findings ?? []).length).toBeGreaterThanOrEqual(2);

    mock.state.tables['interface/wireguard'] = [
      { '.id': '*1', name: 'wg-off', disabled: 'true' },
      { '.id': '*2', name: 'wg-on', disabled: 'false' },
    ];
    mock.state.tables['interface/wireguard/peers'] = [
      { '.id': '*1', interface: 'wg-off', 'last-handshake': 'never', disabled: 'false' },
      { '.id': '*2', interface: 'wg-on', 'last-handshake': 'unparseable-junk', disabled: 'false' },
    ];
    const wgRes = await inspectModernRouterOsV7(client, 'default', 'wireguard_vpn');
    expect(wgRes.summary?.stale_handshakes).toBe(1);

    // 3. CVE matcher: preserves seed ranges on Awaiting Analysis, paginates Rejected page, ignores long_term/ltr
    const cveCache = new CveFeedCache();
    let pageCalls = 0;
    const loaded = await loadCveCatalog({
      offlineOnly: false,
      cache: cveCache,
      fetchFn: async () => {
        pageCalls += 1;
        if (pageCalls === 1) {
          return new Response(
            JSON.stringify({
              totalResults: 2,
              vulnerabilities: [{ cve: { id: 'CVE-2020-0001', vulnStatus: 'Rejected' } }],
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            totalResults: 2,
            vulnerabilities: [
              {
                cve: {
                  id: 'CVE-2025-10948',
                  vulnStatus: 'Awaiting Analysis',
                  descriptions: [{ lang: 'en', value: 'Awaiting CPE' }],
                  metrics: {},
                  configurations: [],
                },
              },
            ],
          }),
          { status: 200 }
        );
      },
    });
    expect(pageCalls).toBe(2);
    const merged10948 = loaded.records.find((r) => r.cve_id === 'CVE-2025-10948');
    expect(merged10948?.affected_ranges.length).toBeGreaterThan(0);
    const ltrCves = parseNvdV2Response({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2099-0001',
            descriptions: [{ lang: 'en', value: 'LTR test' }],
            metrics: {},
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:7.18:long_term:*:*:*:*:*:*',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    expect(ltrCves[0]?.affected_ranges[0]?.minInclusive).toBe('7.18');

    // 4. SFP multi-lane array/semicolon + NO_SIGNAL > WARNING + overload tie-break
    expect(parseMultiLaneNumbers(['-5.0', '-20.0'])).toEqual([-5, -20]);
    expect(parseMultiLaneNumbers('-2.0;+2.5;-0.5')).toEqual([-2, 2.5, -0.5]);
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'qsfp1', 'default-name': 'qsfp1', 'full-duplex': 'false' },
    ];
    mock.customPostHandlers.set('interface/ethernet/monitor', () => [
      {
        name: 'qsfp1',
        status: 'link-ok',
        'sfp-module-present': 'true',
        'sfp-rx-power': ['-19.5', '-35.0'],
        'sfp-tx-power': '-2.0;-1.5',
      },
    ]);
    const sfp = await checkSfpOpticalDdm(client, 'qsfp1');
    expect(sfp.readings[0]?.semaphore).toBe('NO_SIGNAL');
    mock.customPostHandlers.set('interface/ethernet/monitor', () => [
      {
        name: 'qsfp1',
        status: 'link-ok',
        'sfp-module-present': 'true',
        'sfp-rx-power': '-0.5,2.5',
      },
    ]);
    const sfpOver = await checkSfpOpticalDdm(client, 'qsfp1');
    expect(sfpOver.readings[0]?.rx_power_dbm).toBe(2.5);
    mock.customPostHandlers.delete('interface/ethernet/monitor');

    // 5. Probes: spaced/decimal/<1ms/colon RTT, @vrf stripping, IPv6 DF 400 fallback
    expect(parseMsValue('1ms 234us')).toBe(1.234);
    expect(parseMsValue('1.5s')).toBe(1500);
    expect(parseMsValue('<1ms')).toBe(0.5);
    expect(parseMsValue('00:00:00.012')).toBe(12);
    mock.state.tables['ipv6/route'] = [
      { '.id': '*1', 'dst-address': '::/0', 'immediate-gw': 'fe80::1%ether1@main', active: 'true' },
    ];
    const origPost = client.postCommand.bind(client);
    const ipv6DfClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      postCommand: async <T = unknown>(
        menuPath: string,
        body: Record<string, unknown> = {},
        tier?: 'standard' | 'diagnostic',
        sig?: AbortSignal
      ) => {
        if (menuPath === 'ping' && Object.hasOwn(body, 'do-not-fragment')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 400,
            message: 'do-not-fragment unsupported for ipv6',
            routerId: 'default',
          });
        }
        return origPost<T>(menuPath, body, tier, sig);
      },
    });
    mock.customPostHandlers.set('ping', () => [{ seq: '0', time: '1ms 500us' }]);
    const diag360 = await run360Diagnostics(ipv6DfClient, '2001:db8::5');
    expect(diag360.resolved_egress_interface).toBe('ether1');
    expect((diag360.mtu_probes as Record<string, { received: number }>).mtu_64?.received).toBe(1);
    mock.customPostHandlers.delete('ping');

    // 6. Conntrack: PPS 2-sample delta + IPv6 merge + symmetric bySrc
    let ctCalls = 0;
    mock.customPostHandlers.set('ip/firewall/connection/print', () => {
      ctCalls += 1;
      return [
        {
          'src-address': '198.51.100.5:1234',
          'dst-address': '203.0.113.5:443',
          protocol: 'tcp',
          'tcp-state': 'established',
          'orig-packets': String(ctCalls === 1 ? 100 : 400),
          'repl-packets': '50',
          'orig-rate': '5000',
          'repl-rate': '1000',
        },
      ];
    });
    const ctRes = await detectTrafficAnomalies(client, {
      threshold_pps: 500,
      threshold_conns: 999,
    });
    expect((ctRes.source_spikes as { measured_pps?: number }[])[0]?.measured_pps).toBeGreaterThan(
      500
    );
    mock.customPostHandlers.delete('ip/firewall/connection/print');

    // 7. L1 HALF_DUPLEX + per-interface monitor-traffic fallback
    mock.state.tables['interface'] = [
      { '.id': '*1', name: 'qsfp1', running: 'true', disabled: 'false' },
      { '.id': '*2', name: 'lo', running: 'true', disabled: 'false' },
    ];
    const l1FallbackClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      postCommand: async <T = unknown>(
        menuPath: string,
        body: Record<string, unknown> = {},
        tier?: 'standard' | 'diagnostic',
        sig?: AbortSignal
      ) => {
        const ifaceVal = typeof body.interface === 'string' ? body.interface : '';
        if (menuPath === 'interface/monitor-traffic' && ifaceVal.includes('lo')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 400,
            message: 'lo unsupported',
            routerId: 'default',
          });
        }
        return origPost<T>(menuPath, body, tier, sig);
      },
    });
    mock.customPostHandlers.set('interface/monitor-traffic', () => [
      { name: 'qsfp1', 'rx-bits-per-second': '1000', 'tx-bits-per-second': '2000' },
    ]);
    const l1Res = await inspectInterfacesAndL1(l1FallbackClient, { include_traffic_sample: true });
    const qsfpRow = l1Res.interfaces.find((i) => i.name === 'qsfp1');
    expect(qsfpRow?.anomalies).toContain('HALF_DUPLEX');
    expect(qsfpRow?.traffic_sample?.rx_bps).toBe(1000);
    mock.customPostHandlers.delete('interface/monitor-traffic');

    // 8. Triage: disabled queue ignored, BGP_PEERS_DOWN suppressed when session degraded, HDD>=90% & CERTIFICATES_CRITICAL alerts
    mock.state.singletons['system/resource'] = {
      ...mock.state.singletons['system/resource'],
      'total-hdd-space': '1000',
      'free-hdd-space': '50',
    };
    mock.state.tables['certificate'] = [
      { '.id': '*1', name: 'exp-cert', 'expires-after': '-5d', 'key-size': '521' },
    ];
    mock.state.tables['queue/simple'] = [
      { '.id': '*1', name: 'q-off', dropped: '10/20', disabled: 'true' },
    ];
    mock.forcedStatusByPath.set('routing/bgp/session/print', 500);
    const triage = await getRouterTriageSnapshot(client);
    mock.forcedStatusByPath.delete('routing/bgp/session/print');
    expect(triage.qos_drops_count).toBe(0);
    expect(triage.alerts as string[]).toContain('HIGH_HDD_USAGE:95%');
    expect(triage.alerts as string[]).toContain('CERTIFICATES_CRITICAL:1');
    expect((triage.alerts as string[]).some((a) => a.startsWith('BGP_PEERS_DOWN'))).toBe(false);

    // 9. certLifecycle negative expires-after & P-521 ECDSA; docsGrounding blank query / &amp; / comments
    const certRep = await auditRouterCertificates(client, 'default', {
      nowMs: Date.UTC(2026, 5, 1),
    });
    expect(certRep.findings[0]?.expired).toBe(true);
    expect(certRep.findings[0]?.days_until_expiry).toBe(-5);
    expect(certRep.findings[0]?.reasons).not.toContain('WEAK_RSA_KEY');

    const docsRes = await searchMikrotikDocs(new DocsIndexCache(), { query: '   ', offline: true });
    expect(docsRes.total_returned).toBe(0);
    const cleanedHtml = extractReadableDocText(
      '<html><body><!-- secret comment --><p>A &amp;lt; B</p></body></html>'
    );
    expect(cleanedHtml).toBe('A &lt; B');
    const html5Doc = extractReadableDocText(
      '<!doctype html><html><head><title>x</title></head><body><header>Nav</header><main>BGP Routing Details</main></body></html>'
    );
    expect(html5Doc).toContain('BGP Routing Details');
    expect(html5Doc).not.toContain('x');

    // 10. Topology MNDP/LLDP bridge port dedup; logs exact tokens; profile duration clamp; compliance SARIF resource/offline/symlinked baseDir; inventory HALF_OPEN
    mock.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'bridge,ether1',
        identity: 'sw-1',
        'mac-address': 'AA:BB:CC:DD:EE:01',
      },
      { '.id': '*2', interface: 'ether1', identity: 'sw-1', 'mac-address': 'AA:BB:CC:DD:EE:01' },
    ];
    const topo = await getL2Topology(inv, clients, { router_id: 'default', include_poe: false });
    expect(topo.nodes[0]?.edges).toHaveLength(1);

    mock.state.tables['log'] = [
      { '.id': '*1', topics: 'my-error-custom,info', message: 'not an error severity' },
      { '.id': '*2', topics: 'bgp,error', message: 'real bgp error' },
    ];
    const logRes = await getRouterLogs(client, { severity_min: 'error' });
    expect(logRes.total_matched).toBe(1);

    let profDur = '';
    mock.customPostHandlers.set('tool/profile', (body) => {
      profDur = typeof body.duration === 'string' ? body.duration : '';
      return [];
    });
    await profileRouterPerformance(client, { include_profile: true, duration_seconds: 99 });
    expect(profDur).toBe('10s');
    mock.customPostHandlers.delete('tool/profile');

    const realOut = makeTempDir('w2-sarif-real-');
    const symOut = path.join(makeTempDir('w2-sarif-sym-'), 'link');
    fs.symlinkSync(realOut, symOut);
    const written = writeComplianceExportFile('out.sarif', '{}', { baseDir: symOut });
    expect(fs.existsSync(written.path)).toBe(true);

    const sarifRes = await exportFleetCompliance(inv, clients, { format: 'sarif' });
    const sarifRun = (
      sarifRes.document as {
        runs: {
          invocations: { executionSuccessful: boolean }[];
          results: { locations: { logicalLocations: { kind: string }[] }[] }[];
        }[];
      }
    ).runs[0]!;
    expect(sarifRun.invocations[0]?.executionSuccessful).toBe(true);
    expect(sarifRun.results[0]?.locations[0]?.logicalLocations[0]?.kind).toBe('resource');

    // HALF_OPEN sequential probe recovers without dual-call collision
    const halfOpenClient = new MikrotikRestClient(
      inv.getRouter('default'),
      inv.getCredentials('default'),
      undefined,
      { circuitBreaker: { failureThreshold: 2, openDurationMs: 30 } }
    );
    closables.push(halfOpenClient);
    mock.forcedStatusByPath.set('system/resource', 500);
    await expect(halfOpenClient.get('system/resource')).rejects.toThrow();
    await expect(halfOpenClient.get('system/resource')).rejects.toThrow();
    expect(halfOpenClient.getCircuitSnapshot().state).toBe('OPEN');
    mock.forcedStatusByPath.delete('system/resource');
    await new Promise((r) => setTimeout(r, 50));
    expect(halfOpenClient.getCircuitSnapshot().state).toBe('HALF_OPEN');

    const halfOpenClients = Object.assign(Object.create(clients) as MikrotikClientRegistry, {
      getClient: () => halfOpenClient,
    });
    const statusCache = new FleetStatusCache();
    const listRes = await listFleetRouters(inv, halfOpenClients, statusCache);
    expect(listRes.routers[0]?.status).toBe('online');
    expect(listRes.routers[0]?.circuit_breaker.state).toBe('CLOSED');
    expect(halfOpenClient.getCircuitSnapshot().state).toBe('CLOSED');
  });

  it('REQ-311: uiWidgets render empty-filter rows, aria-expanded/aria-live pagination, light-theme SVG vars, curved bidirectional A<->B edges, and arc apex labels', () => {
    const topoHtml = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 3,
      nodes: [
        {
          router_id: 'r1',
          identity: 'r1',
          poe_supported: true,
          edges: [
            {
              source_router_id: 'r1',
              local_interface: 'ether1',
              neighbor_identity: 'r2',
              neighbor_address: '10.0.0.2',
              neighbor_mac: '00:00:00:00:00:02',
              neighbor_board: 'CHR',
              poe_powered: true,
              poe_power_w: 12,
            },
            {
              source_router_id: 'r1',
              local_interface: 'sfp1',
              neighbor_identity: 'r3',
              neighbor_address: '10.0.0.3',
              neighbor_mac: '00:00:00:00:00:03',
              neighbor_board: 'CHR',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
        {
          router_id: 'r2',
          identity: 'r2',
          poe_supported: false,
          edges: [
            {
              source_router_id: 'r2',
              local_interface: 'ether2',
              neighbor_identity: 'r1',
              neighbor_address: '10.0.0.1',
              neighbor_mac: '00:00:00:00:00:01',
              neighbor_board: 'CHR',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
        { router_id: 'r3', identity: 'r3', poe_supported: false, edges: [] },
      ],
    });
    expect(topoHtml).toContain('data-empty-filter-row');
    expect(topoHtml).toContain('--svg-bg:#f8fafc');
    expect(topoHtml).toContain('background:var(--svg-bg)');
    // Bidirectional r1 <-> r2 uses quadratic <path> curves (plus sameRowSpan r1 -> r3)
    expect((topoHtml.match(/<path d="M /g) ?? []).length).toBe(3);

    const manyFindings = Array.from({ length: 55 }, (_, i) => ({
      id: `CIS-1.${String(i + 1).padStart(2, '0')}`,
      category: 'base' as const,
      title: `Finding ${i + 1}`,
      status: 'FAIL' as const,
      reason: 'failed',
      remediation: 'fix',
      evidence: [],
    }));
    const cisHtml = renderCisScorecardWidgetHtml([
      {
        router_id: 'r1',
        name: 'r1',
        status: 'online',
        report: {
          router_id: 'r1',
          profile: 'all',
          routeros_version: '7.18.2',
          is_chr: true,
          score: 20,
          summary: {
            total: 55,
            applicable: 55,
            passed: 0,
            warned: 0,
            failed: 55,
            fail_closed: 0,
            exempt_or_na: 0,
          },
          findings: manyFindings,
        },
      },
    ]);
    expect(cisHtml).toContain('data-empty-filter-row');
    expect(cisHtml).toContain('aria-expanded="false"');
    expect(cisHtml).toContain('aria-live="polite"');
  });

  it('REQ-308..REQ-310: covers routing boundary/fallback, legacy wireless CIS-3.04, IPv6 conntrack truncation, L1 fallbacks & Safe Mode cleanup edges', async () => {
    const mock = new MockRouterOsServer({ version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const { client } = createClientForMock(mock);

    // 1. routing.ts: unified routing/route empty with explicit prefix skips ip/route; non-matching prefix & IPv6 ':' boundary; ip/dns error catch
    mock.state.tables['routing/route'] = [];
    const reqCountBefore = mock.requests.length;
    const emptyUnified = await queryBgpLookingGlass(client, { prefix: '198.51.100' });
    expect(emptyUnified.total_returned).toBe(0);
    expect(mock.requests.slice(reqCountBefore).some((r) => r.path.startsWith('ip/route'))).toBe(
      false
    );

    mock.state.tables['routing/route'] = [
      { '.id': '*1', 'dst-address': '203.0.113.0/24', bgp: 'true' },
      { '.id': '*2', 'dst-address': '2001:db8::/32', bgp: 'true' },
    ];
    const noMatch = await queryBgpLookingGlass(client, { prefix: '198.51.99' });
    expect(noMatch.total_returned).toBe(0);
    const v6Match = await queryBgpLookingGlass(client, { prefix: '2001:db8' });
    expect(v6Match.total_returned).toBe(1);

    mock.forcedStatusByPath.set('ip/dns', 403);
    const deepDegraded = await inspectRoutingDeep(client);
    expect(
      (deepDegraded.degraded_probes as { menu: string }[]).some((d) => d.menu === 'ip/dns')
    ).toBe(true);
    mock.forcedStatusByPath.delete('ip/dns');

    // 2. rulesCorp.ts: legacy interface/wireless mode=none and unicast-ciphers=tkip fail CIS-3.04
    mock.state.tables['interface/wifi'] = [];
    mock.state.tables['interface/wireless'] = [
      {
        '.id': '*1',
        name: 'wlan1',
        disabled: 'false',
        'security-profile': 'open-prof',
        'wps-mode': 'disabled',
      },
    ];
    mock.state.tables['interface/wireless/security-profiles'] = [
      { '.id': '*1', name: 'open-prof', mode: 'none', 'authentication-types': 'wpa2-psk' },
    ];
    const corpModeNone = await runCisAudit(client, 'corp');
    expect(corpModeNone.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');

    mock.state.tables['interface/wireless/security-profiles'] = [
      {
        '.id': '*1',
        name: 'open-prof',
        mode: 'dynamic-keys',
        'authentication-types': 'wpa2-psk',
        'unicast-ciphers': 'tkip',
      },
    ];
    const corpTkip = await runCisAudit(client, 'corp');
    expect(corpTkip.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');

    // 3. conntrack.ts: ipv6/firewall/connection ResponseTooLargeError sets sizeTruncated warning; 404 degrades gracefully
    const origPrint = client.print.bind(client);
    const v6TooLargeClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      print: async <T = unknown>(menu: string, opts?: Record<string, unknown>) => {
        if (menu === 'ipv6/firewall/connection') {
          throw new ResponseTooLargeError(1024);
        }
        return origPrint<T>(menu, opts);
      },
    });
    const ctV6Trunc = await detectTrafficAnomalies(v6TooLargeClient, { threshold_pps: 10 });
    expect(ctV6Trunc.sample_truncated_by_size_limit).toBe(true);
    expect(ctV6Trunc.warning).toBe('CONNTRACK_TRUNCATED_OVER_5MIB_UNDER_LOAD');

    mock.forcedStatusByPath.set('ipv6/firewall/connection/print', 404);
    const ctV6Missing = await detectTrafficAnomalies(client, { threshold_packets: 100 });
    expect(ctV6Missing.sample_truncated_by_size_limit).toBeUndefined();
    expect(ctV6Missing.warning).toBeUndefined();
    mock.forcedStatusByPath.delete('ipv6/firewall/connection/print');

    // 3b. conntrack.ts: IPv6 non-starvation with 2100 IPv4 rows, IPv4 >5MiB preserves IPv6, 2nd-sample >5MiB truncation, independent threshold_packets + threshold_pps
    const manyV4Rows = Array.from({ length: 2100 }, (_, i) => ({
      'src-address': `198.51.100.${(i % 200) + 1}:${1000 + i}`,
      'dst-address': '203.0.113.10:443',
      protocol: 'tcp',
      'orig-packets': '1',
      'repl-packets': '1',
    }));
    const v6SpikeRows = [
      {
        'src-address': '[2001:db8::99]:54321',
        'dst-address': '[2001:db8::1]:443',
        protocol: 'tcp',
        'orig-packets': '5000',
        'repl-packets': '500',
      },
    ];
    mock.customPostHandlers.set('ip/firewall/connection/print', () => manyV4Rows);
    mock.customPostHandlers.set('ipv6/firewall/connection/print', () => v6SpikeRows);
    const ctBalanced = await detectTrafficAnomalies(client, {
      threshold_packets: 2000,
      threshold_conns: 9999,
    });
    expect(ctBalanced.sample_size).toBe(2000);
    expect(ctBalanced.sampled).toBe(true);
    expect(
      (ctBalanced.source_spikes as { ip: string }[]).some((s) => s.ip === '2001:db8::99')
    ).toBe(true);

    // IPv4 ResponseTooLargeError preserves IPv6 rows while setting size-limit warning; non-size error still throws
    const v4TooLargeClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      print: async <T = unknown>(menu: string, opts?: Record<string, unknown>) => {
        if (menu === 'ip/firewall/connection') {
          throw new ResponseTooLargeError(5 * 1024 * 1024);
        }
        return origPrint<T>(menu, opts);
      },
    });
    const ctV4Trunc = await detectTrafficAnomalies(v4TooLargeClient, {
      threshold_packets: 2000,
      threshold_conns: 9999,
    });
    expect(ctV4Trunc.sample_truncated_by_size_limit).toBe(true);
    expect(ctV4Trunc.warning).toBe('CONNTRACK_TRUNCATED_OVER_5MIB_UNDER_LOAD');
    expect(ctV4Trunc.sample_size).toBe(1);
    expect((ctV4Trunc.source_spikes as { ip: string }[])[0]?.ip).toBe('2001:db8::99');

    const v4HardErrClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      print: async <T = unknown>(menu: string, opts?: Record<string, unknown>) => {
        if (menu === 'ip/firewall/connection') {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 500,
            message: 'conntrack failed',
            routerId: 'default',
          });
        }
        return origPrint<T>(menu, opts);
      },
    });
    await expect(detectTrafficAnomalies(v4HardErrClient)).rejects.toThrow(/conntrack failed/);

    // 2nd-sample ResponseTooLargeError sets truncation warning & does NOT falsely compare cumulative packets against threshold_pps
    let secondSampleCalls = 0;
    const secondTruncClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      print: async <T = unknown>(menu: string, opts?: Record<string, unknown>) => {
        if (menu === 'ip/firewall/connection') {
          secondSampleCalls += 1;
          if (secondSampleCalls === 1) {
            return [
              {
                'src-address': '198.51.100.77:1234',
                'dst-address': '203.0.113.77:443',
                protocol: 'tcp',
                'orig-packets': '5000',
                'repl-packets': '100',
              },
            ] as unknown as T[];
          }
          throw new ResponseTooLargeError(5 * 1024 * 1024);
        }
        if (menu === 'ipv6/firewall/connection') {
          return [];
        }
        return origPrint<T>(menu, opts);
      },
    });
    const ctSecondTrunc = await detectTrafficAnomalies(secondTruncClient, {
      threshold_pps: 100,
      threshold_conns: 999,
    });
    expect(ctSecondTrunc.sample_truncated_by_size_limit).toBe(true);
    expect(ctSecondTrunc.warning).toBe('CONNTRACK_TRUNCATED_OVER_5MIB_UNDER_LOAD');
    expect(ctSecondTrunc.source_spikes).toEqual([]);

    // Independent threshold_packets + threshold_pps both evaluated simultaneously
    let dualCalls = 0;
    mock.customPostHandlers.set('ip/firewall/connection/print', () => {
      dualCalls += 1;
      return [
        {
          'src-address': '198.51.100.10:1000',
          'dst-address': '203.0.113.10:443',
          protocol: 'tcp',
          'orig-packets': '6000',
          'repl-packets': '0',
        },
        {
          'src-address': '198.51.100.20:2000',
          'dst-address': '203.0.113.20:443',
          protocol: 'tcp',
          'orig-packets': String(dualCalls === 1 ? 100 : 400),
          'repl-packets': '0',
        },
      ];
    });
    mock.customPostHandlers.set('ipv6/firewall/connection/print', () => []);
    const ctDual = await detectTrafficAnomalies(client, {
      threshold_packets: 5000,
      threshold_pps: 200,
      threshold_conns: 999,
    });
    const dualIps = (ctDual.source_spikes as { ip: string }[]).map((s) => s.ip);
    expect(dualIps).toContain('198.51.100.10');
    expect(dualIps).toContain('198.51.100.20');
    mock.customPostHandlers.delete('ip/firewall/connection/print');
    mock.customPostHandlers.delete('ipv6/firewall/connection/print');

    // 4. l1.ts: batch monitor-traffic error with partial single-interface failure; ethernet/monitor error & missing rate; ethernet/print stats fallback
    mock.state.tables.interface = [
      { '.id': '*1', name: 'ether1', type: 'ether', running: 'true', disabled: 'false' },
      { '.id': '*2', name: 'ether2', type: 'ether', running: 'true', disabled: 'false' },
    ];
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether1', running: 'true', disabled: 'false' },
      { '.id': '*2', name: 'ether2', running: 'true', disabled: 'false' },
    ];
    const origPostCmd = client.postCommand.bind(client);
    const l1FallbackClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      postCommand: async <T = unknown>(cmd: string, body: Record<string, unknown>) => {
        if (cmd === 'interface/ethernet/print' && Object.hasOwn(body, 'stats')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 400,
            message: 'stats unsupported',
            routerId: 'default',
          });
        }
        if (cmd === 'interface/ethernet/monitor') {
          return [{ name: 'ether1' }, { name: 'ether2', rate: '1Gbps' }] as unknown as T;
        }
        if (cmd === 'interface/monitor-traffic') {
          if (body.interface === 'ether1,ether2' || body.interface === 'ether2') {
            throw new MikrotikRestError({
              code: 'ROUTEROS_HTTP_ERROR',
              status: 400,
              message: 'traffic unsupported',
              routerId: 'default',
            });
          }
          return [
            { name: 'ether1', 'rx-bits-per-second': '1000', 'tx-bits-per-second': '2000' },
          ] as unknown as T;
        }
        return origPostCmd<T>(cmd, body);
      },
    });
    const l1Res = await inspectInterfacesAndL1(l1FallbackClient, { include_traffic_sample: true });
    expect(l1Res.interfaces.find((i) => i.name === 'ether1')?.traffic_sample?.rx_bps).toBe(1000);
    expect(l1Res.interfaces.find((i) => i.name === 'ether2')?.traffic_sample).toBeUndefined();
    expect(l1Res.interfaces.find((i) => i.name === 'ether2')?.speed).toBe('1Gbps');

    mock.forcedStatusByPath.set('interface/ethernet/monitor', 400);
    const l1MonErr = await inspectInterfacesAndL1(client, { include_traffic_sample: false });
    expect(l1MonErr.total).toBe(2);
    mock.forcedStatusByPath.delete('interface/ethernet/monitor');

    // 5. safeMode.ts: empty script attr on DELETE, post-disarm logging prefix fallback & patch error, DELETE compensation with writableAttrs & scheduler patch failure
    mock.state.tables['ip/dhcp-server/lease'] = [
      { '.id': '*88', address: '198.51.100.88', 'mac-address': 'AA:BB:CC:DD:EE:88', script: '' },
    ];
    const emptyScriptDel = await prepareRollbackPlan(client, {
      rosPath: 'ip/dhcp-server/lease/*88',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'escr0001',
    });
    expect(emptyScriptDel.rollbackScript).not.toContain('script=');

    const logPlan = await prepareRollbackPlan(client, {
      rosPath: 'system/logging',
      httpMethod: 'PUT',
      payload: { action: 'remote-siem', topics: 'critical' },
      shortId: 'stf00001',
    });
    const origPut = client.put.bind(client);
    const origPatch = client.patch.bind(client);
    const noIdLoggingClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      put: async <T = unknown>(p: string, body: Record<string, unknown>) => {
        const res = await origPut<T>(p, body);
        return (p === 'system/logging' ? {} : res) as T;
      },
      patch: async <T = unknown>(p: string, body: Record<string, unknown>) => {
        if (p.startsWith('system/logging/')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 500,
            message: 'post-disarm patch fail',
            routerId: 'default',
          });
        }
        return origPatch<T>(p, body);
      },
    });
    const logRes = await executeSafeModeMutation(noIdLoggingClient, {
      httpMethod: 'PUT',
      plan: logPlan,
      shortId: 'stf00001',
      safemodeSeconds: 30,
    });
    expect(logRes.status).toBe('APPLIED_AND_VERIFIED');

    // Multi-step DELETE compensation with writableAttrs + scheduler narrowing patch error swallowed best-effort
    mock.state.tables['ip/firewall/address-list'] = [
      { '.id': '*40', list: 'wlist', address: '198.51.100.40', comment: 'c1', extra: 'drop-me' },
      { '.id': '*41', list: 'wlist', address: '198.51.100.41', comment: 'c2' },
      { '.id': '*42', list: 'wlist', address: '198.51.100.42', comment: 'c3' },
    ];
    const writableMap = new Map<string, ReadonlySet<string>>([
      ['ip/firewall/address-list', new Set(['list', 'address', 'comment'])],
    ]);
    const compPlan = await prepareMultiStepRollbackPlan(client, {
      steps: [
        { rosPath: 'ip/firewall/address-list/*40', httpMethod: 'DELETE', payload: {} },
        {
          rosPath: 'ip/firewall/address-list/*41',
          httpMethod: 'PATCH',
          payload: { comment: 'u2' },
        },
        {
          rosPath: 'ip/firewall/address-list/*42',
          httpMethod: 'PATCH',
          payload: { comment: 'u3' },
        },
      ],
      shortId: 'wcomp001',
      writableAttrsByMenu: writableMap,
    });
    mock.forcedStatusByPath.set('ip/firewall/address-list/*42', 400);
    let patch41Calls = 0;
    const schedPatchFailClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      patch: async <T = unknown>(p: string, body: Record<string, unknown>) => {
        if (p === 'ip/firewall/address-list/*41') {
          patch41Calls += 1;
          if (patch41Calls >= 2) {
            throw new MikrotikRestError({
              code: 'ROUTEROS_HTTP_ERROR',
              status: 500,
              message: 'comp patch 41 failed',
              routerId: 'default',
            });
          }
        }
        if (p.startsWith('system/scheduler/')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 500,
            message: 'scheduler patch failed',
            routerId: 'default',
          });
        }
        return origPatch<T>(p, body);
      },
    });
    await expect(
      executeMultiStepSafeMode(schedPatchFailClient, {
        steps: [
          { httpMethod: 'DELETE', plan: compPlan.steps[0]! },
          { httpMethod: 'PATCH', plan: compPlan.steps[1]! },
          { httpMethod: 'PATCH', plan: compPlan.steps[2]! },
        ],
        combinedRollbackScript: compPlan.combinedRollbackScript,
        shortId: 'wcomp001',
        safemodeSeconds: 60,
      })
    ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
    mock.forcedStatusByPath.delete('ip/firewall/address-list/*42');
    const restored40 = mock.state.tables['ip/firewall/address-list'].find(
      (r) => r.address === '198.51.100.40'
    );
    expect(restored40).toBeDefined();
    expect(restored40?.extra).toBeUndefined();
  });

  it('Round 2 regressions: CIS-1.15 action collision & topics, syslog target sanitization, Wi-Fi/BGP inheritance, HTTP 500 policy fail-closed, compliance allowlist, Ed25519 flags, L1 duplex & CVE pagination/cache', async () => {
    const mock = new MockRouterOsServer({ identity: 'r2-edge', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const baseDir = makeTempDir('r2-baselines-');
    const { inv, clients, client } = createClientForMock(mock, {
      MIKROTIK_BASELINES_DIR: baseDir,
    });
    const planner = new MutationPlanner(inv, clients);
    closables.push({ close: () => planner.close() });

    // 1. CIS-1.15: disabled remote 'siem' matching target MUST NOT be reused and MUST NOT collide
    mock.state.tables['system/logging/action'] = [
      {
        '.id': '*10',
        name: 'siem',
        target: 'remote',
        remote: '198.51.100.20',
        'remote-port': '514',
        disabled: 'true',
      },
    ];
    mock.state.tables['system/logging'] = [];
    const disabledSiemAudit = await runCisAudit(client, 'base');
    const disabledFinding = disabledSiemAudit.findings.find((f) => f.id === 'CIS-1.15');
    expect(disabledFinding?.status).toBe('FAIL');
    expect(disabledFinding?.evidence.some((e) => e.name === 'siem')).toBe(true);
    const disabledPlan = buildCisRemediationSteps(disabledSiemAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
      syslogPort: 514,
    });
    expect(disabledPlan.steps).toHaveLength(4);
    expect(disabledPlan.steps[0]?.payload.name).toBe('siem2');
    const disabledPlanned = await planner.planCisRemediation('default', {
      audit_report: disabledSiemAudit,
      control_ids: ['CIS-1.15'],
      syslog_server: '198.51.100.20',
      syslog_port: 514,
    });
    expect(disabledPlanned.status).toBe('PLANNED');

    // Disk/memory/loopback pre-existing actions named siem/siem2/siem3 are visible & avoided
    mock.state.tables['system/logging/action'] = [
      { '.id': '*1', name: 'siem', target: 'disk', disabled: 'false' },
      { '.id': '*2', name: 'siem2', target: 'memory', disabled: 'false' },
      { '.id': '*3', name: 'siem3', target: 'remote', remote: '127.0.0.1', disabled: 'false' },
    ];
    const diskSiemAudit = await runCisAudit(client, 'base');
    const diskPlan = buildCisRemediationSteps(diskSiemAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
    });
    expect(diskPlan.steps).toHaveLength(4);
    expect(diskPlan.steps[0]?.payload.name).toBe('siem4');

    // Disk 'siem' alongside a DIFFERENT active remote action still avoids 'siem' collision
    mock.state.tables['system/logging/action'] = [
      { '.id': '*1', name: 'siem', target: 'disk', disabled: 'false' },
      { '.id': '*2', name: 'otherlog', target: 'remote', remote: '192.0.2.50', disabled: 'false' },
    ];
    const mixedActionAudit = await runCisAudit(client, 'base');
    const mixedPlan = buildCisRemediationSteps(mixedActionAudit, {
      controlIds: ['CIS-1.15'],
      syslogServer: '198.51.100.20',
    });
    expect(mixedPlan.steps[0]?.payload.name).toBe('siem2');

    // CIS-1.15 topic tightening: system,!system, system,debug & account,debug FAIL; system,info & account,!debug PASS
    mock.state.tables['system/logging/action'] = [
      {
        '.id': '*2',
        name: 'siemprod',
        target: 'remote',
        remote: '198.51.100.20',
        disabled: 'false',
      },
    ];
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'system,!system', action: 'siemprod', disabled: 'false' },
    ];
    const negatedSysAudit = await runCisAudit(client, 'base');
    expect(negatedSysAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'system,debug', action: 'siemprod', disabled: 'false' },
    ];
    const debugSysAudit = await runCisAudit(client, 'base');
    expect(debugSysAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'system,info', action: 'siemprod', disabled: 'false' },
    ];
    const infoSysAudit = await runCisAudit(client, 'base');
    expect(infoSysAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('PASS');
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'account,debug', action: 'siemprod', disabled: 'false' },
    ];
    const acctDebugAudit = await runCisAudit(client, 'base');
    expect(acctDebugAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'account,!debug', action: 'siemprod', disabled: 'false' },
    ];
    const acctNotDebugAudit = await runCisAudit(client, 'base');
    expect(acctNotDebugAudit.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('PASS');

    // 2. Syslog target control characters and leading/trailing whitespace rejected fail-closed
    for (const dirtyTarget of [' 10.0.0.5\r\n', '10.0.0.5\n', ' 10.0.0.5', '10.0.0.5 ']) {
      expect(isValidNonLoopbackSyslogTarget(dirtyTarget)).toBe(false);
      expect(() =>
        compileChangeBlueprint('remote_syslog_siem', { remote_address: dirtyTarget })
      ).toThrow(ChangeBlueprintError);
      expect(() =>
        buildCisRemediationSteps(diskSiemAudit, {
          controlIds: ['CIS-1.15'],
          syslogServer: dirtyTarget,
        })
      ).toThrow(/INVALID_SYSLOG_SERVER|non-loopback/i);
    }
    expect(isValidNonLoopbackSyslogTarget('10.0.0.5')).toBe(true);

    // 3. Wi-Fi v7 security.encryption=tkip FAILS CIS-3.04; empty-string child props inherit parent config/security
    mock.state.tables['interface/wifi/configuration'] = [
      {
        '.id': '*1',
        name: 'corp-cfg',
        security: 'corp-sec',
        'security.management-protection': 'required',
        'security.ft': 'false',
      },
    ];
    mock.state.tables['interface/wifi/security'] = [
      {
        '.id': '*1',
        name: 'corp-sec',
        'authentication-types': 'wpa2-psk',
        wps: 'disable',
        encryption: 'ccmp,tkip',
      },
    ];
    mock.state.tables['interface/wifi'] = [
      {
        '.id': '*1',
        name: 'wifi1',
        disabled: 'false',
        configuration: 'corp-cfg',
        'security.authentication-types': '',
        'security.wps': '',
        'security.encryption': '',
        'security.management-protection': '',
        'security.ft': '',
      },
    ];
    const wifiTkipAudit = await runCisAudit(client, 'corp');
    expect(wifiTkipAudit.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');
    expect(wifiTkipAudit.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');

    mock.state.tables['interface/wifi/security'] = [
      {
        '.id': '*1',
        name: 'corp-sec',
        'authentication-types': 'wpa3-psk',
        wps: 'disable',
        encryption: 'ccmp',
      },
    ];
    const wifiStrongAudit = await runCisAudit(client, 'corp');
    expect(wifiStrongAudit.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('PASS');
    expect(wifiStrongAudit.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');

    // Direct mergeNonEmptyAttrs check: skips null/undefined and never clobbers parent with blank, while preserving own explicit ''
    const mergeTarget: Record<string, unknown> = { a: 'keep', b: 'keep2', c: 'keep3' };
    mergeNonEmptyAttrs(mergeTarget, { a: undefined, b: null, c: '   ', d: 'set', e: '' });
    expect(mergeTarget).toEqual({ a: 'keep', b: 'keep2', c: 'keep3', d: 'set', e: '' });

    // 4. BGP empty-string child props inherit parent template filters/BFD/limits/MD5
    mock.state.tables['routing/bgp/template'] = [
      {
        '.id': '*1',
        name: 'isp-tpl',
        'use-bfd': 'true',
        'input.limit-process-routes-ipv4': '500000',
        'input.filter': 'isp-in',
        'output.filter-chain': 'isp-out',
        'tcp-md5-key': 'TemplateMd5!2026',
      },
    ];
    mock.state.tables['routing/bgp/connection'] = [
      {
        '.id': '*1',
        name: 'up-peer',
        disabled: 'false',
        templates: 'isp-tpl',
        'use-bfd': '',
        'input.limit-process-routes-ipv4': '',
        'input.filter': '',
        'output.filter-chain': '',
        'tcp-md5-key': '',
      },
    ];
    const bgpInheritAudit = await runCisAudit(client, 'isp');
    expect(bgpInheritAudit.findings.find((f) => f.id === 'CIS-2.05')?.status).toBe('PASS');
    expect(bgpInheritAudit.findings.find((f) => f.id === 'CIS-2.06')?.status).toBe('PASS');

    // 5. RouterOS v7 HTTP 500 INSUFFICIENT_POLICY classified properly in CIS fail-closed findings
    mock.setSimulatedPolicyDeniedPaths(['user/print']);
    const polDeniedAudit = await runCisAudit(client, 'base');
    mock.setSimulatedPolicyDeniedPaths([]);
    const cis101Denied = polDeniedAudit.findings.find((f) => f.id === 'CIS-1.01');
    expect(cis101Denied?.status).toBe('FAIL_CLOSED');
    expect(cis101Denied?.reason).toContain('INSUFFICIENT_POLICY');
    expect(cis101Denied?.reason).toContain('HTTP 500');
    expect(cis101Denied?.remediation).toContain('read,policy,rest-api');

    const statuslessPolicyFinding = makeFailClosedFinding(
      { id: 'CIS-1.01', category: 'base', title: 'Admin', remediation: 'Fix admin.' },
      new MikrotikRestError({ code: 'INSUFFICIENT_POLICY', message: 'denied', routerId: 'r1' })
    );
    expect(statuslessPolicyFinding.reason).toContain('INSUFFICIENT_POLICY');
    expect(statuslessPolicyFinding.remediation).toContain('read,policy,rest-api');

    // 6. complianceExport preserves CIS_METADATA_ALLOWLIST keys (minimum-password-length, always-allow-password-login)
    mock.state.singletons['user/settings'] = {
      'minimum-password-length': '6',
      'minimum-categories': '1',
    };
    mock.state.singletons['ip/ssh'] = {
      'strong-crypto': 'false',
      'forwarding-enabled': 'no',
      'always-allow-password-login': 'yes',
    };
    const bundleRes = await exportFleetCompliance(inv, clients, {
      format: 'rosgrid-bundle',
      cis_profile: 'base',
      offline_cve_only: true,
    });
    const bundleRouters = (
      bundleRes.document as {
        routers: {
          cis: {
            non_passing_findings: { id: string; evidence: Record<string, unknown>[] }[];
          };
        }[];
      }
    ).routers;
    const cis103Exported = bundleRouters[0]?.cis.non_passing_findings.find(
      (f) => f.id === 'CIS-1.03'
    );
    const cis107Exported = bundleRouters[0]?.cis.non_passing_findings.find(
      (f) => f.id === 'CIS-1.07'
    );
    expect(cis103Exported?.evidence[0]?.['minimum-password-length']).toBe('6');
    expect(cis107Exported?.evidence[0]?.['always-allow-password-login']).toBe('yes');

    const sarifExport = await exportFleetCompliance(inv, clients, {
      format: 'sarif',
      cis_profile: 'base',
      offline_cve_only: true,
    });
    expect(sarifExport.findings_count).toBeGreaterThan(0);

    // 7. configDiff loadEd25519PublicKey respects allowSymlinks and skipPermsCheck
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const signedBaselinePath = path.join(baseDir, 'signed.rsc');
    const signedBytes = Buffer.from('/system/identity\nset name=r2-edge\n', 'utf8');
    fs.writeFileSync(signedBaselinePath, signedBytes, { mode: 0o600 });
    fs.writeFileSync(`${signedBaselinePath}.sig`, crypto.sign(null, signedBytes, privateKey), {
      mode: 0o600,
    });
    const pubKeyDir = makeTempDir('r2-pubkey-');
    const realPubKey = path.join(pubKeyDir, 'baseline.pub.pem');
    const symPubKey = path.join(pubKeyDir, 'baseline-link.pub.pem');
    fs.writeFileSync(realPubKey, publicKey.export({ type: 'spki', format: 'pem' }).toString(), {
      mode: 0o600,
    });
    fs.chmodSync(realPubKey, 0o664);
    fs.symlinkSync(realPubKey, symPubKey);

    await expect(
      diffRouterConfig(inv, client, {
        baseline_file_path: 'signed.rsc',
        baseline_pubkey_path: symPubKey,
      })
    ).rejects.toThrow(BaselineIntegrityError);
    await expect(
      diffRouterConfig(inv, client, {
        baseline_file_path: 'signed.rsc',
        baseline_pubkey_path: realPubKey,
      })
    ).rejects.toThrow(BaselineIntegrityError);

    const { inv: permissiveInv, client: permissiveClient } = createClientForMock(mock, {
      MIKROTIK_BASELINES_DIR: baseDir,
      MIKROTIK_ALLOW_SYMLINKS: 'true',
      MIKROTIK_SKIP_PERMS_CHECK: 'true',
    });
    const verifiedDiff = await diffRouterConfig(permissiveInv, permissiveClient, {
      baseline_file_path: 'signed.rsc',
      baseline_pubkey_path: symPubKey,
    });
    expect(verifiedDiff.baseline_integrity).toEqual({
      sha256_verified: false,
      signature_verified: true,
    });

    // 8. l1.ts: live negotiated full-duplex from /interface/ethernet/monitor overrides static eth['full-duplex']
    mock.state.tables.interface = [
      { '.id': '*1', name: 'ether1', type: 'ether', running: 'true', disabled: 'false' },
      { '.id': '*2', name: 'ether2', type: 'ether', running: 'true', disabled: 'false' },
      { '.id': '*3', name: 'ether3', type: 'ether', running: 'true', disabled: 'false' },
    ];
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether1', 'auto-negotiation': 'yes', 'full-duplex': 'false' },
      { '.id': '*2', name: 'ether2', 'auto-negotiation': 'yes', 'full-duplex': 'true' },
      { '.id': '*3', name: 'ether3', 'auto-negotiation': 'yes', 'full-duplex': 'true' },
    ];
    mock.customPostHandlers.set('interface/ethernet/monitor', () => [
      { name: 'ether1', rate: '1Gbps', 'full-duplex': 'true' },
      { name: 'ether2', rate: '100Mbps', 'full-duplex': 'false' },
      { name: 'ether3', 'full-duplex': 'false' },
    ]);
    const l1LiveDuplex = await inspectInterfacesAndL1(client, { include_traffic_sample: false });
    mock.customPostHandlers.delete('interface/ethernet/monitor');
    const eth1Row = l1LiveDuplex.interfaces.find((i) => i.name === 'ether1');
    const eth2Row = l1LiveDuplex.interfaces.find((i) => i.name === 'ether2');
    const eth3Row = l1LiveDuplex.interfaces.find((i) => i.name === 'ether3');
    expect(eth1Row?.speed).toBe('1Gbps');
    expect(eth1Row?.anomalies).not.toContain('HALF_DUPLEX');
    expect(eth2Row?.speed).toBe('100Mbps');
    expect(eth2Row?.anomalies).toContain('DEGRADED_SPEED:100Mbps');
    expect(eth2Row?.anomalies).toContain('HALF_DUPLEX');
    expect(eth3Row?.speed).toBe('unknown');
    expect(eth3Row?.anomalies).toContain('HALF_DUPLEX');

    // 9. cveMatcher.ts: short-page startIndex+=rawCount pagination, CVSS fallback with non-empty ranges, empty-feed negative cache
    const seenStartIndices: string[] = [];
    const paginatedRes = await loadCveCatalog({
      offlineOnly: false,
      cache: new CveFeedCache(),
      fetchFn: async (input) => {
        let rawUrl: string;
        if (typeof input === 'string') {
          rawUrl = input;
        } else if (input instanceof URL) {
          rawUrl = input.href;
        } else {
          rawUrl = input.url;
        }
        const reqUrl = new URL(rawUrl);
        const idx = reqUrl.searchParams.get('startIndex') ?? '0';
        seenStartIndices.push(idx);
        if (idx === '0') {
          return new Response(
            JSON.stringify({
              totalResults: 3,
              vulnerabilities: [
                {
                  cve: {
                    id: 'CVE-2025-10948',
                    descriptions: [{ lang: 'en', value: 'Live range without CVSS yet' }],
                    metrics: {},
                    configurations: [
                      {
                        nodes: [
                          {
                            cpeMatch: [
                              {
                                vulnerable: true,
                                criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                                versionStartIncluding: '7.0',
                                versionEndExcluding: '7.20.1',
                              },
                            ],
                          },
                        ],
                      },
                    ],
                  },
                },
                {
                  cve: {
                    id: 'CVE-2026-39042',
                    descriptions: [{ lang: 'en', value: 'Live range with live CVSS' }],
                    metrics: {
                      cvssMetricV31: [{ cvssData: { baseScore: 8.1, baseSeverity: 'HIGH' } }],
                    },
                    configurations: [
                      {
                        nodes: [
                          {
                            cpeMatch: [
                              {
                                vulnerable: true,
                                criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                                versionStartIncluding: '7.0',
                                versionEndExcluding: '7.21.4',
                              },
                            ],
                          },
                        ],
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            totalResults: 3,
            vulnerabilities: [
              {
                cve: {
                  id: 'CVE-2099-77777',
                  descriptions: [{ lang: 'en', value: 'Page 2 short-page CVE' }],
                  metrics: {
                    cvssMetricV31: [{ cvssData: { baseScore: 6.5, baseSeverity: 'MEDIUM' } }],
                  },
                  configurations: [],
                },
              },
            ],
          }),
          { status: 200 }
        );
      },
    });
    expect(seenStartIndices).toEqual(['0', '2']);
    expect(paginatedRes.source).toBe('nvd_live');
    const fallbackCvss = paginatedRes.records.find((r) => r.cve_id === 'CVE-2025-10948');
    expect(fallbackCvss?.affected_ranges).toEqual([
      { minInclusive: '7.0', maxExclusive: '7.20.1' },
    ]);
    expect(fallbackCvss?.cvss_version).toBe('4.0');
    expect(fallbackCvss?.cvss_score).toBe(7.4);
    expect(fallbackCvss?.severity).toBe('HIGH');
    const liveCvss = paginatedRes.records.find((r) => r.cve_id === 'CVE-2026-39042');
    expect(liveCvss?.cvss_score).toBe(8.1);
    expect(paginatedRes.records.some((r) => r.cve_id === 'CVE-2099-77777')).toBe(true);

    // Empty live feed triggers 5-minute negative cache (no repeated NVD hammering)
    const emptyFeedCache = new CveFeedCache();
    let emptyFeedCalls = 0;
    const emptyFetch: typeof fetch = async () => {
      emptyFeedCalls += 1;
      return new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), {
        status: 200,
      });
    };
    const emptyFirst = await loadCveCatalog({
      offlineOnly: false,
      cache: emptyFeedCache,
      fetchFn: emptyFetch,
    });
    const emptySecond = await loadCveCatalog({
      offlineOnly: false,
      cache: emptyFeedCache,
      fetchFn: emptyFetch,
    });
    expect(emptyFirst.source).toBe('offline_seed');
    expect(emptySecond.source).toBe('offline_seed');
    expect(emptyFeedCalls).toBe(1);
  });

  it('Round 3 regressions (R3-P2-001..005 & LOW polish): Wi-Fi v7 precedence, mgmtInterfaceList=all rejection, CIS-1.15/1.02, SNMP export redaction, sub-second WG handshakes, SFP policy, conntrack proto keys & export key extensions', async () => {
    const mock = new MockRouterOsServer({ identity: 'r3-edge', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);
    const baseDir = makeTempDir('r3-baselines-');
    const { inv, clients, client } = createClientForMock(mock, {
      MIKROTIK_BASELINES_DIR: baseDir,
    });
    const planner = new MutationPlanner(inv, clients);
    closables.push({ close: () => planner.close() });

    // 1. R3-P2-001: RouterOS v7 Wi-Fi precedence: cfg.security < cfg inline < iface.security < iface inline
    mock.state.tables['interface/wifi/security'] = [
      {
        '.id': '*1',
        name: 'strong-sec',
        'authentication-types': 'wpa3-psk',
        wps: 'disable',
        encryption: 'ccmp',
        'management-protection': 'required',
        ft: 'false',
      },
      {
        '.id': '*2',
        name: 'weak-sec',
        'authentication-types': 'wpa-psk',
        wps: 'push-button',
        encryption: 'tkip',
        'management-protection': 'disabled',
        ft: 'true',
      },
    ];
    mock.state.tables['interface/wifi/configuration'] = [
      {
        '.id': '*1',
        name: 'corp-cfg',
        security: 'strong-sec',
        'security.wps': 'push-button',
        'security.encryption': '',
      },
    ];
    mock.state.tables['interface/wifi'] = [
      {
        '.id': '*1',
        name: 'wifi1',
        disabled: 'false',
        configuration: 'corp-cfg',
        'security.wps': '',
      },
    ];
    // Inline cfg security.wps overrides cfg.security (strong-sec) -> CIS-3.04 FAIL, CIS-3.05 PASS
    const cfgInlineOverride = await runCisAudit(client, 'corp');
    expect(cfgInlineOverride.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');
    expect(cfgInlineOverride.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');

    // Explicit iface.security overrides cfg.security and cfg inline; blank iface attrs keep profile
    mock.state.tables['interface/wifi/configuration'] = [
      {
        '.id': '*1',
        name: 'corp-cfg',
        security: 'weak-sec',
        'security.wps': 'push-button',
      },
    ];
    mock.state.tables['interface/wifi'] = [
      {
        '.id': '*1',
        name: 'wifi1',
        disabled: 'false',
        configuration: 'corp-cfg',
        security: 'strong-sec',
        'security.wps': '',
        'security.encryption': '',
      },
    ];
    const ifaceSecOverride = await runCisAudit(client, 'corp');
    expect(ifaceSecOverride.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('PASS');
    expect(ifaceSecOverride.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');

    // Inline iface security.encryption overrides iface.security -> CIS-3.04 FAIL
    mock.state.tables['interface/wifi'] = [
      {
        '.id': '*1',
        name: 'wifi1',
        disabled: 'false',
        configuration: 'corp-cfg',
        security: 'strong-sec',
        'security.encryption': 'tkip',
      },
    ];
    const ifaceInlineOverride = await runCisAudit(client, 'corp');
    expect(ifaceInlineOverride.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');

    // 2. R3-P2-002: validateOptionalMgmtList fails closed on 'all' (case-insensitive)
    mock.state.singletons['tool/mac-server'] = { 'allowed-interface-list': 'all' };
    mock.state.singletons['ip/neighbor/discovery-settings'] = {
      'discover-interface-list': 'all',
    };
    const mgmtAudit = await runCisAudit(client, 'base');
    for (const forbiddenList of ['all', 'ALL', 'All']) {
      expect(() =>
        buildCisRemediationSteps(mgmtAudit, {
          controlIds: ['CIS-1.08', 'CIS-1.09'],
          mgmtInterfaceList: forbiddenList,
        })
      ).toThrow(SafeModeError);
      try {
        buildCisRemediationSteps(mgmtAudit, {
          controlIds: ['CIS-1.08', 'CIS-1.09'],
          mgmtInterfaceList: forbiddenList,
        });
      } catch (err) {
        expect((err as SafeModeError).code).toBe('INVALID_INTERFACE_LIST');
      }
    }
    await expect(
      planner.planCisRemediation('default', {
        audit_report: mgmtAudit,
        control_ids: ['CIS-1.08', 'CIS-1.09'],
        mgmt_interface_list: 'all',
      })
    ).rejects.toMatchObject({ code: 'INVALID_INTERFACE_LIST' });
    const nonePlan = buildCisRemediationSteps(mgmtAudit, {
      controlIds: ['CIS-1.08', 'CIS-1.09'],
      mgmtInterfaceList: 'none',
    });
    expect(nonePlan.steps.length).toBeGreaterThanOrEqual(2);

    // 3. R3-P2-003 + LOW: CIS-1.15 rejects account,debug & accepts !debug; CIS-1.02 zero active users reason
    mock.state.tables.user = [
      { '.id': '*1', name: 'admin', disabled: 'true', address: '10.0.0.0/24' },
    ];
    mock.state.tables['system/logging/action'] = [
      {
        '.id': '*1',
        name: 'siemprod',
        target: 'remote',
        remote: '198.51.100.20',
        disabled: 'false',
      },
    ];
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'account,debug', action: 'siemprod', disabled: 'false' },
    ];
    const r3BaseFail = await runCisAudit(client, 'base');
    const cis102Empty = r3BaseFail.findings.find((f) => f.id === 'CIS-1.02');
    expect(cis102Empty?.status).toBe('FAIL');
    expect(cis102Empty?.reason).toBe('No active local users found (fail-closed).');
    expect(cis102Empty?.evidence).toEqual([]);
    expect(r3BaseFail.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');

    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'system,!debug', action: 'siemprod', disabled: 'false' },
    ];
    const r3SysNotDebug = await runCisAudit(client, 'base');
    expect(r3SysNotDebug.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('PASS');

    // 4. R3-P2-004: redactSnmpCommunityLine single-pass redacts escaped quotes and unquoted tokens on same line
    mock.customPostHandlers.set('export', (body) => {
      const fileBase = typeof body.file === 'string' ? body.file : 'mcp-export';
      const snmpExport = [
        '# 2026-12-29 12:00:00 by RouterOS 7.18.2',
        '/system identity',
        'set name=r3-edge',
        '/snmp community',
        'set [ find name=oldUnquoted ] name="sec\\"ret \\"comm\\"" addresses=10.0.0.0/24',
        'add name="escaped-end\\\\" addresses=10.0.0.0/24',
        'add name=plainSecret addresses=10.0.0.0/24',
        '/ip dns',
        'set allow-remote-requests=no',
      ].join('\n');
      mock.state.tables.file = [
        {
          '.id': '*F901',
          name: `${fileBase}.rsc`,
          type: 'script',
          size: String(Buffer.byteLength(snmpExport, 'utf8')),
          contents: snmpExport,
        },
      ];
      return [];
    });
    await diffRouterConfig(inv, client, {
      source: 'export_file',
      save_golden_snapshot: true,
      baseline_file_path: 'r3-snmp.rsc',
    });
    mock.customPostHandlers.delete('export');
    const savedSnmpRsc = fs.readFileSync(path.join(baseDir, 'r3-snmp.rsc'), 'utf8');
    expect(savedSnmpRsc).toContain('set name=r3-edge');
    expect(savedSnmpRsc).toContain(
      'set [ find name=[REDACTED] ] name="[REDACTED]" addresses=10.0.0.0/24'
    );
    expect(savedSnmpRsc).toContain('add name="[REDACTED]" addresses=10.0.0.0/24');
    expect(savedSnmpRsc).toContain('add name=[REDACTED] addresses=10.0.0.0/24');
    for (const leaked of ['oldUnquoted', 'sec', 'escaped-end', 'plainSecret']) {
      expect(savedSnmpRsc).not.toContain(leaked);
    }

    // 5. R3-P2-005: WireGuard sub-second handshake formats recognized as 0s (never falsely STALE_HANDSHAKE)
    mock.state.tables['interface/wireguard'] = [
      { '.id': '*1', name: 'wg-subsec', disabled: 'false' },
    ];
    mock.state.tables['interface/wireguard/peers'] = [
      { '.id': '*1', name: 'p-ms', interface: 'wg-subsec', 'last-handshake': '450ms' },
      { '.id': '*2', name: 'p-us', interface: 'wg-subsec', 'last-handshake': '500us' },
      { '.id': '*3', name: 'p-ns', interface: 'wg-subsec', 'last-handshake': '100ns' },
      { '.id': '*4', name: 'p-dec-ms', interface: 'wg-subsec', 'last-handshake': '450.5ms' },
      { '.id': '*5', name: 'p-dec-s', interface: 'wg-subsec', 'last-handshake': '0.5s' },
      { '.id': '*6', name: 'p-hms', interface: 'wg-subsec', 'last-handshake': '00:00:00.450' },
      { '.id': '*7', name: 'p-zero', interface: 'wg-subsec', 'last-handshake': '0s' },
      { '.id': '*8', name: 'p-bad-hms', interface: 'wg-subsec', 'last-handshake': '00:00:00.abc' },
      { '.id': '*9', name: 'p-bad', interface: 'wg-subsec', 'last-handshake': 'unparseable-junk' },
    ];
    const wgSubsec = await inspectModernRouterOsV7(client, 'default', 'wireguard_vpn');
    expect(wgSubsec.summary?.stale_handshakes).toBe(2);
    expect((wgSubsec.findings ?? []).map((f) => f.peer)).toEqual(['p-bad-hms', 'p-bad']);

    // 6. LOW: sfp.ts maps INSUFFICIENT_POLICY (HTTP 500 or statusless) to INSUFFICIENT_PERMISSIONS
    mock.setSimulatedPolicyDeniedPaths(['interface/ethernet/monitor']);
    const sfpPolicy500 = await checkSfpOpticalDdm(client, 'sfp-sfpplus1');
    mock.setSimulatedPolicyDeniedPaths([]);
    expect(sfpPolicy500.readings[0]?.status).toBe('error');
    expect(sfpPolicy500.readings[0]?.reason).toBe('INSUFFICIENT_PERMISSIONS');

    const statuslessPolicyClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      postCommand: async () => {
        throw new MikrotikRestError({
          code: 'INSUFFICIENT_POLICY',
          message: 'policy denied',
          routerId: 'default',
        });
      },
    });
    const sfpPolicyNoStatus = await checkSfpOpticalDdm(statuslessPolicyClient, 'sfp-sfpplus1');
    expect(sfpPolicyNoStatus.readings[0]?.reason).toBe('INSUFFICIENT_PERMISSIONS');

    const genericErrClient = Object.assign(Object.create(client) as MikrotikRestClient, {
      postCommand: async () => {
        throw new Error('socket reset');
      },
    });
    const sfpGenericErr = await checkSfpOpticalDdm(genericErrClient, 'sfp-sfpplus1');
    expect(sfpGenericErr.readings[0]?.reason).toBe('MONITOR_TIMEOUT_OR_ERROR');

    // 7. LOW: conntrack.ts safely tallies Object.prototype keys (toString, constructor, __proto__)
    mock.customPostHandlers.set('ip/firewall/connection/print', () => [
      {
        'src-address': '198.51.100.1:1001',
        'dst-address': '203.0.113.1:443',
        protocol: 'toString',
        'tcp-state': 'toString',
        'orig-packets': '1',
        'repl-packets': '1',
      },
      {
        'src-address': '198.51.100.1:1002',
        'dst-address': '203.0.113.1:443',
        protocol: 'constructor',
        'tcp-state': 'constructor',
        'orig-packets': '1',
        'repl-packets': '1',
      },
      {
        'src-address': '198.51.100.1:1003',
        'dst-address': '203.0.113.1:443',
        protocol: 'constructor',
        'tcp-state': '__proto__',
        'orig-packets': '1',
        'repl-packets': '1',
      },
      {
        'src-address': '198.51.100.1:1004',
        'dst-address': '203.0.113.1:443',
        protocol: '__proto__',
        'tcp-state': '',
        'orig-packets': '1',
        'repl-packets': '1',
      },
    ]);
    mock.customPostHandlers.set('ipv6/firewall/connection/print', () => []);
    const ctProto = await detectTrafficAnomalies(client);
    mock.customPostHandlers.delete('ip/firewall/connection/print');
    mock.customPostHandlers.delete('ipv6/firewall/connection/print');
    const protoMap = ctProto.protocol_breakdown as Record<string, number>;
    const tcpMap = ctProto.tcp_state_breakdown as Record<string, number>;
    expect(Object.getPrototypeOf(protoMap)).toBe(Object.prototype);
    expect(Object.hasOwn(protoMap, '__proto__')).toBe(true);
    expect(protoMap['__proto__']).toBe(1);
    expect(protoMap.constructor).toBe(2);
    expect(protoMap.tostring).toBe(1);
    expect(Object.hasOwn(tcpMap, '__proto__')).toBe(true);
    expect(tcpMap['__proto__']).toBe(1);
    expect(tcpMap.constructor).toBe(1);
    expect(tcpMap.tostring).toBe(1);

    // 8. LOW: complianceExport.ts rejects .pem, .pub, and .key in FORBIDDEN_EXPORT_EXTENSIONS
    const exportDir = makeTempDir('r3-export-ext-');
    for (const keyFile of ['signing.pem', 'signing.PEM', 'signing.pub', 'private.key']) {
      expect(() => writeComplianceExportFile(path.join(exportDir, keyFile), '{}')).toThrow(
        PathGuardError
      );
      expect(() => writeComplianceExportFile(keyFile, '{}', { baseDir: exportDir })).toThrow(
        /protected baseline extension/
      );
      expect(fs.existsSync(path.join(exportDir, keyFile))).toBe(false);
    }
  });
});
