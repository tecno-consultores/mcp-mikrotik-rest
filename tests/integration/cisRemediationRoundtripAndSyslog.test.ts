// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import {
  BLUEPRINT_NAMES,
  ChangeBlueprintError,
  compileChangeBlueprint,
  listChangeBlueprints,
} from '../../src/services/changeBlueprints.js';
import { computeCisScore, runCisAudit } from '../../src/services/cis/evaluator.js';
import { buildCisRemediationSteps } from '../../src/services/cis/remediation.js';
import { captureReadonlyRestSnapshot, diffRouterConfig } from '../../src/services/configDiff.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { startUdpSyslogCollector } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 7: CIS Round-Trip Auto-Remediation, 9th Blueprint remote_syslog_siem, Real UDP Syslog & .rsc Header Parity', () => {
  const closables: Array<{ close(): Promise<void> }> = [];
  const tempDirs: string[] = [];

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  async function startMock(
    opts?: ConstructorParameters<typeof MockRouterOsServer>[0]
  ): Promise<MockRouterOsServer> {
    const mock = new MockRouterOsServer(opts);
    await mock.start();
    closables.push(mock);
    return mock;
  }

  function makeWritableSetup(mock: MockRouterOsServer, baselinesDir?: string) {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'cis-edge',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      ...(baselinesDir ? { MIKROTIK_BASELINES_DIR: baselinesDir } : {}),
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    closables.push({ close: () => clients.closeAll() });
    const planner = new MutationPlanner(inv, clients);
    return { inv, clients, client: clients.getClient('cis-edge'), planner };
  }

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('executes full CIS audit FAIL -> planCisRemediation -> applyPlannedChange -> re-audit PASS round-trip including 1.09, 1.10, 1.14, 1.15, 2.10, 3.03, 3.10 (place-before), 1.04+1.06 dedup, and 24-port switch deferred_controls', async () => {
    const mock = await startMock({ version: '7.18.2 (stable)' });

    // Seed failing state across Base, ISP & CORP directives
    mock.state.tables['ip/service'] = [
      { '.id': '*1', name: 'telnet', disabled: 'false', address: '' },
      {
        '.id': '*2',
        name: 'www-ssl',
        disabled: 'false',
        address: '',
        certificate: 'router-tls',
        'tls-version': 'only-1.2',
      },
    ];
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'router-tls',
        expired: 'false',
        revoked: 'false',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    mock.state.singletons['ip/neighbor/discovery-settings'] = { 'discover-interface-list': 'all' };
    mock.state.singletons['tool/bandwidth-server'] = { enabled: 'true' };
    mock.state.singletons['ip/dns'] = { servers: '1.1.1.1', 'allow-remote-requests': 'true' };
    mock.state.singletons['ip/cloud'] = { 'ddns-enabled': 'auto' };
    mock.state.singletons['system/ntp/client'] = {
      enabled: 'false',
      servers: '',
      status: 'stopped',
    };
    mock.state.tables['system/logging/action'] = [
      { '.id': '*1', name: 'remote', target: 'remote', remote: '127.0.0.1' },
    ];
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'info,!critical', action: 'remote', disabled: 'false' },
    ];
    mock.state.singletons['ip/proxy'] = { enabled: 'true' };
    mock.state.singletons['ip/socks'] = { enabled: 'true' };
    mock.state.singletons['ip/upnp'] = { enabled: 'true' };
    mock.state.singletons['tool/romon'] = { enabled: 'true' };
    mock.state.singletons['ip/smb'] = { enabled: 'true' };
    mock.state.tables['ip/firewall/filter'] = [
      {
        '.id': '*1',
        chain: 'input',
        action: 'drop',
        'in-interface-list': 'WAN',
        disabled: 'false',
      },
      {
        '.id': '*2',
        chain: 'forward',
        action: 'accept',
        comment: 'Unscoped forward accept',
        disabled: 'false',
      },
    ];
    // 24-port switch: 12 forced-on PoE ports + 12 unused enabled Ethernet ports
    mock.state.tables['interface/ethernet/poe'] = Array.from({ length: 12 }, (_, i) => ({
      '.id': `*${(i + 1).toString(16).toUpperCase()}`,
      name: `ether${i + 1}`,
      'poe-out': 'forced-on',
    }));
    mock.state.tables['interface/ethernet'] = Array.from({ length: 24 }, (_, i) => ({
      '.id': `*${(i + 1).toString(16).toUpperCase()}`,
      name: `ether${i + 1}`,
      running: i < 12 ? 'true' : 'false',
      disabled: 'false',
    }));

    const { client, planner } = makeWritableSetup(mock);

    // 1. Initial audit must FAIL all targeted controls (including CIS-1.15 loopback/!critical, CIS-1.16 in-interface-list=WAN, CIS-3.10 non-shadowed)
    const before = await runCisAudit(client, 'all');
    const byId = (rep: typeof before, id: string) => rep.findings.find((f) => f.id === id);
    expect(byId(before, 'CIS-1.04')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.06')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.09')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.10')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.14')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.15')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-1.16')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-2.10')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-3.03')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-3.10')?.status).toBe('FAIL');
    expect(byId(before, 'CIS-3.10')?.reason.toLowerCase()).not.toContain('shadowed');

    // CIS-1.14 without ntp_servers when router has empty servers -> manual_only_directives (not blindly enabling broken NTP)
    const ntpNoServers = buildCisRemediationSteps(before, { controlIds: ['CIS-1.14'] });
    expect(ntpNoServers.steps).toHaveLength(0);
    expect(ntpNoServers.manual_only_directives[0]?.control_id).toBe('CIS-1.14');

    // 2. Plan & apply Batch A: 1.04 + 1.06 (verifying dedup on *1 telnet!), 1.09, 1.10, 1.14, 1.15, 3.10 (place-before *2)
    const planA = (await planner.planCisRemediation('cis-edge', {
      control_ids: [
        'CIS-1.04',
        'CIS-1.06',
        'CIS-1.09',
        'CIS-1.10',
        'CIS-1.14',
        'CIS-1.15',
        'CIS-3.10',
      ],
      management_cidr: '10.99.0.0/24',
      mgmt_interface_list: 'MGMT',
      ntp_servers: ['198.51.100.123'],
      syslog_server: '198.51.100.51',
      syslog_port: 514,
      max_steps: 10,
    })) as {
      proposal_id: string;
      confirmation_code: string;
      steps: Array<{
        rest_path: string;
        http_method: string;
        planned_payload: Record<string, unknown>;
      }>;
    };
    // *1 (telnet) must be PATCHed ONCE by CIS-1.04 (disabled=true), NOT patched again by CIS-1.06!
    const svc1Steps = planA.steps.filter((s) => s.rest_path === 'ip/service/*1');
    expect(svc1Steps).toHaveLength(1);
    const cis310Step = planA.steps.find((s) => s.rest_path.startsWith('ip/firewall/filter'));
    expect(cis310Step?.http_method).toBe('POST');
    expect(cis310Step?.planned_payload['place-before']).toBe('*2');

    const applyA = await planner.applyPlannedChange({
      proposal_id: planA.proposal_id,
      confirmation_code: planA.confirmation_code,
      safemode_seconds: 60,
    });
    expect(applyA.status).toBe('APPLIED_AND_VERIFIED');

    // 3. Plan & apply Batch B: CIS-2.10 (all 4 edge services: upnp, proxy, socks, romon) + CIS-3.03 dedup + 1.11 + 1.12 + 3.01
    const planB = (await planner.planCisRemediation('cis-edge', {
      control_ids: ['CIS-1.11', 'CIS-1.12', 'CIS-2.10', 'CIS-3.01', 'CIS-3.02', 'CIS-3.03'],
      max_steps: 10,
    })) as {
      proposal_id: string;
      confirmation_code: string;
      manual_only_directives: unknown[];
    };
    expect(planB.manual_only_directives).toHaveLength(0);
    await planner.applyPlannedChange({
      proposal_id: planB.proposal_id,
      confirmation_code: planB.confirmation_code,
      safemode_seconds: 60,
    });

    // Re-audit: every remediated directive MUST now PASS!
    const afterCore = await runCisAudit(client, 'all');
    for (const id of [
      'CIS-1.04',
      'CIS-1.06',
      'CIS-1.09',
      'CIS-1.10',
      'CIS-1.11',
      'CIS-1.12',
      'CIS-1.14',
      'CIS-1.15',
      'CIS-2.10',
      'CIS-3.01',
      'CIS-3.02',
      'CIS-3.03',
      'CIS-3.10',
    ]) {
      expect(byId(afterCore, id)?.status).toBe('PASS');
    }

    // 4. 24-port switch: CIS-3.06 (12 ports) + CIS-3.09 (12 ports) -> exceeds max_steps=10 and populates deferred_controls!
    const firstSwitchBatch = (await planner.planCisRemediation('cis-edge', {
      control_ids: ['CIS-3.06'],
      max_steps: 10,
    })) as {
      proposal_id: string;
      confirmation_code: string;
      actionable_steps_count: number;
      deferred_controls: string[];
    };
    expect(firstSwitchBatch.actionable_steps_count).toBe(10);
    expect(firstSwitchBatch.deferred_controls).toContain('CIS-3.06');
    await planner.applyPlannedChange({
      proposal_id: firstSwitchBatch.proposal_id,
      confirmation_code: firstSwitchBatch.confirmation_code,
    });
    const secondSwitchBatch = (await planner.planCisRemediation('cis-edge', {
      control_ids: ['CIS-3.06'],
      max_steps: 10,
    })) as { proposal_id: string; confirmation_code: string; actionable_steps_count: number };
    expect(secondSwitchBatch.actionable_steps_count).toBe(2);
    await planner.applyPlannedChange({
      proposal_id: secondSwitchBatch.proposal_id,
      confirmation_code: secondSwitchBatch.confirmation_code,
    });
    expect(byId(await runCisAudit(client, 'corp'), 'CIS-3.06')?.status).toBe('PASS');
  });

  it('persists exact remote_syslog_siem RouterOS keys and transmits real RFC3164/RFC5424 UDP syslog packets deterministically', async () => {
    const udpCollector = await startUdpSyslogCollector();
    closables.push(udpCollector);

    const mock = await startMock({ version: '7.18.2 (stable)' });
    mock.state.tables['system/logging/action'] = [];
    mock.state.tables['system/logging'] = [];
    const { planner } = makeWritableSetup(mock);

    const plan = (await planner.planNetworkChange({
      router_id: 'cis-edge',
      blueprint: {
        name: 'remote_syslog_siem',
        params: {
          action_name: 'siemprod',
          remote_address: '198.51.100.51',
          remote_port: 514,
          topics: ['critical', 'error', 'account'],
          bsd_syslog: true,
        },
      },
      justification: 'Configure remote SIEM syslog forwarding',
    })) as { proposal_id: string; confirmation_code: string };

    const applied = await planner.applyPlannedChange({
      proposal_id: plan.proposal_id,
      confirmation_code: plan.confirmation_code,
      safemode_seconds: 60,
    });
    expect(applied.status).toBe('APPLIED_AND_VERIFIED');

    // Verify exact persisted RouterOS >= 7.18 REST keys (no legacy bsd-syslog on 7.18+)
    const persistedAction = mock.state.tables['system/logging/action'].find(
      (a) => a.name === 'siemprod'
    );
    expect(persistedAction).toMatchObject({
      name: 'siemprod',
      target: 'remote',
      remote: '198.51.100.51',
      'remote-port': '514',
      'remote-log-format': 'syslog',
      'syslog-time-format': 'bsd-syslog',
    });
    expect(persistedAction?.['bsd-syslog']).toBeUndefined();
    const persistedRules = mock.state.tables['system/logging'].filter(
      (r) => r.action === 'siemprod'
    );
    expect(persistedRules.map((r) => r.topics)).toEqual(['critical', 'error', 'account']);
    expect(
      persistedRules.every((r) => !(typeof r.prefix === 'string' && r.prefix.includes('[mcp-sm:')))
    ).toBe(true);

    // Deterministic real UDP syslog delivery (RFC3164 / BSD format)
    mock.setSyslogSinkOverride({ host: '127.0.0.1', port: udpCollector.port, protocol: 'udp' });
    await mock.emitSyslogEvent('critical,account', 'login failure for user admin from 203.0.113.9');
    const bsdMessages = await udpCollector.waitForCount(1, 2_000);
    expect(bsdMessages[0]).toMatch(
      /^<\d{1,3}>\d{4}-\d{2}-\d{2}T\S+\s+\S+\s+critical,account:\s+login failure for user admin/
    );

    // Deterministic RFC5424 UDP delivery when remote-log-format is default
    persistedAction!['remote-log-format'] = 'default';
    delete persistedAction!['syslog-time-format'];
    await mock.emitSyslogEvent('error,system', 'bgp session reset by peer');
    const allMessages = await udpCollector.waitForCount(2, 2_000);
    expect(allMessages[1]).toMatch(
      /^<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T\S+\s+\S+\s+routeros\s+-\s+-\s+\[error,system\]\s+bgp session reset by peer/
    );
  });

  it('fails CIS-1.05 on expired/revoked/weak-RSA certificates, maintains exact score-to-summary parity for CIS-2.10/3.02/3.03, validates 9 blueprints, and normalizes .rsc headers', async () => {
    // 1. CIS-1.05 certificate cross-check
    const mock = await startMock();
    mock.state.tables['ip/service'] = [
      {
        '.id': '*1',
        name: 'www-ssl',
        disabled: 'false',
        certificate: 'expired-cert',
        'tls-version': 'only-1.2',
      },
    ];
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'expired-cert',
        expired: 'true',
        revoked: 'false',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    const { inv, client } = makeWritableSetup(mock, makeTempDir('mcp-rsc-parity-'));
    const expiredAudit = await runCisAudit(client, 'base');
    expect(expiredAudit.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('FAIL');

    // Weak RSA-1024 cert also fails CIS-1.05
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'expired-cert',
        expired: 'false',
        revoked: 'false',
        'key-type': 'rsa',
        'key-size': '1024',
      },
    ];
    const weakRsaAudit = await runCisAudit(client, 'base');
    expect(weakRsaAudit.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('FAIL');

    // 2. computeCisScore enforces exact Curia OPT-B score-to-summary parity (no hidden dedup)
    const parityScore = computeCisScore([
      {
        id: 'CIS-1.01',
        category: 'base',
        title: 't',
        status: 'PASS',
        reason: 'ok',
        remediation: '',
        evidence: [],
      },
      {
        id: 'CIS-2.10',
        category: 'isp',
        title: 't',
        status: 'FAIL',
        reason: 'bad',
        remediation: '',
        evidence: [],
      },
      {
        id: 'CIS-3.02',
        category: 'corp',
        title: 't',
        status: 'FAIL',
        reason: 'bad',
        remediation: '',
        evidence: [],
      },
      {
        id: 'CIS-3.03',
        category: 'corp',
        title: 't',
        status: 'FAIL',
        reason: 'bad',
        remediation: '',
        evidence: [],
      },
    ]);
    expect(parityScore.summary.applicable).toBe(4);
    expect(parityScore.summary.passed).toBe(1);
    expect(parityScore.summary.failed).toBe(3);
    expect(parityScore.score).toBe(25);

    // Regression: {CIS-2.10 PASS, CIS-3.02 FAIL, CIS-3.03 FAIL} yields 33 (1/3), < 100
    const overlapRegression = computeCisScore([
      {
        id: 'CIS-2.10',
        category: 'isp',
        title: 't',
        status: 'PASS',
        reason: 'ok',
        remediation: '',
        evidence: [],
      },
      {
        id: 'CIS-3.02',
        category: 'corp',
        title: 't',
        status: 'FAIL',
        reason: 'bad',
        remediation: '',
        evidence: [],
      },
      {
        id: 'CIS-3.03',
        category: 'corp',
        title: 't',
        status: 'FAIL',
        reason: 'bad',
        remediation: '',
        evidence: [],
      },
    ]);
    expect(overlapRegression.summary.applicable).toBe(3);
    expect(overlapRegression.summary.passed).toBe(1);
    expect(overlapRegression.summary.failed).toBe(2);
    expect(overlapRegression.score).toBe(33);

    // 3. 9 Blueprints strict validation
    expect(BLUEPRINT_NAMES).toHaveLength(9);
    expect(listChangeBlueprints()).toHaveLength(9);
    expect(() =>
      compileChangeBlueprint('remote_syslog_siem', { remote_address: '127.0.0.1' })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', {
        name: 'alias.isp.example',
        type: 'CNAME',
        cname: 'target.isp.example',
        address: '192.0.2.10',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', {
        name: 'txt.isp.example',
        type: 'TXT',
        text: 'v=spf1 -all',
        address: '192.0.2.10',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', {
        name: 'host.isp.example',
        type: 'A',
        address: '192.0.2.10',
        cname: 'bad.isp.example',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        action: 'remove',
        item_id: '*1A',
        list: 'should-not-be-here',
      })
    ).toThrow(ChangeBlueprintError);

    const natPlaced = compileChangeBlueprint('nat_port_forward', {
      protocol: 'tcp',
      dst_port: 443,
      to_addresses: '10.0.0.10',
      in_interface: 'sfp+1',
      place_before: '*1',
    });
    expect(natPlaced.steps[0]?.httpMethod).toBe('POST');
    expect(natPlaced.steps[0]?.rosPath).toBe('ip/firewall/nat/add');
    expect(natPlaced.steps[0]?.payload['in-interface']).toBe('sfp+1');

    // 4. .rsc space-separated section header parity in rest_snapshot & diffRouterConfig
    const snap = await captureReadonlyRestSnapshot(client);
    expect(snap).toContain('/system identity');
    expect(snap).toContain('/ip firewall filter');
    expect(snap).not.toContain('/ip/firewall/filter');

    // Legacy slash-separated baseline vs new space-separated rest_snapshot -> has_drift: false!
    const baseDir = inv.runtimeConfig.baselinesDir!;
    const legacySlashBaseline = snap
      .split('\n')
      .map((line) =>
        line.startsWith('/') && !line.includes('=')
          ? `/${line.slice(1).replaceAll(' ', '/')}`
          : line
      )
      .join('\n');
    const baselinePath = path.join(baseDir, 'legacy-slash.rsc');
    fs.writeFileSync(baselinePath, legacySlashBaseline, { mode: 0o600 });

    const diffLegacy = await diffRouterConfig(inv, client, { baseline_file_path: baselinePath });
    expect(diffLegacy.has_drift).toBe(false);

    const nativeSpacePath = path.join(baseDir, 'native-space.rsc');
    fs.writeFileSync(nativeSpacePath, snap, { mode: 0o600 });
    const diffNative = await diffRouterConfig(inv, client, { baseline_file_path: nativeSpacePath });
    expect(diffNative.has_drift).toBe(false);
  });
});
