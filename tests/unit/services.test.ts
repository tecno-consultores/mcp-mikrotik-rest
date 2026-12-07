// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { REDACTED_VALUE } from '../../src/security/redactor.js';
import {
  FULL_CIS_CATALOG,
  createMemoizedAuditClient,
  runCisAudit,
} from '../../src/services/cisAudit.js';
import { buildUnifiedDiff, diffRouterConfig } from '../../src/services/configDiff.js';
import {
  CveFeedCache,
  checkFleetCves,
  extractHighestPriorityCvss,
  matchRouterVersionAgainstCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import { parseMsValue } from '../../src/services/diagnostics/probes.js';
import {
  FleetStatusCache,
  checkSfpOpticalDdm,
  classifyOpticalSemaphore,
  detectTrafficAnomalies,
  executeReadonlyQuery,
  getRouterHealth,
  getRouterLogs,
  getRouterTriageSnapshot,
  inspectInterfacesAndL1,
  inspectIspServices,
  listFleetRouters,
  profileRouterPerformance,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../src/services/diagnostics.js';
import {
  DocsIndexCache,
  getMikrotikDocTopic,
  parseLlmsTxt,
  searchMikrotikDocs,
} from '../../src/services/docsGrounding.js';
import {
  inspectRoutingBgpOspf,
  inspectRoutingDeep,
  queryBgpLookingGlass,
} from '../../src/services/routing.js';
import {
  WriteGateDeniedError,
  getL2Topology,
  planPoeAwareUpgrade,
} from '../../src/services/topology.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Domain Services against MockRouterOsServer', () => {
  let mock: MockRouterOsServer;
  let chrMock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-01.isp.local', version: '7.24.1 (stable)' });
    chrMock = new MockRouterOsServer({
      identity: 'chr-01.lab',
      version: '7.15.3 (long-term)',
      chrMode: true,
    });
    await Promise.all([mock.start(), chrMock.start()]);
  });

  afterAll(async () => {
    await Promise.all([mock.close(), chrMock.close()]);
  });

  function buildFleet(
    options: {
      enableMutations?: boolean;
      allowWritesEdge?: boolean;
      allowWritesChr?: boolean;
      baselinesDir?: string;
      goldenPath?: string;
    } = {}
  ) {
    const dir = makeTempDir('mcp-fleet-');
    const invFile = path.join(dir, 'fleet.yaml');
    const yaml = [
      'routers:',
      '  - router_id: edge-01',
      '    name: Edge 01',
      `    host: ${mock.origin}`,
      `    username: ${mock.username}`,
      '    password_env: EDGE_PW',
      '    role: EDGE_BGP',
      '    tags: [edge, prod]',
      `    tls_fingerprint_sha256: ${mock.fingerprintSha256}`,
      `    allow_writes: ${options.allowWritesEdge ? 'true' : 'false'}`,
      ...(options.goldenPath ? [`    golden_rsc_path: ${options.goldenPath}`] : []),
      '  - router_id: chr-01',
      '    name: CHR Lab',
      `    host: ${chrMock.origin}`,
      `    username: ${chrMock.username}`,
      '    password_env: CHR_PW',
      '    role: ACCESS',
      '    tags: [lab]',
      `    tls_fingerprint_sha256: ${chrMock.fingerprintSha256}`,
      `    allow_writes: ${options.allowWritesChr ? 'true' : 'false'}`,
    ].join('\n');
    fs.writeFileSync(invFile, yaml, { mode: 0o600 });
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invFile,
      MIKROTIK_ENABLE_MUTATIONS: options.enableMutations ? 'true' : 'false',
      ...(options.baselinesDir ? { MIKROTIK_BASELINES_DIR: options.baselinesDir } : {}),
      EDGE_PW: mock.password,
      CHR_PW: chrMock.password,
      NVD_API_KEY: 'test-nvd-key-secret',
    };
    const cfg = parseRuntimeEnv(env);
    const inventory = loadFleetInventory(cfg, env);
    const clients = new MikrotikClientRegistry(inventory);
    return { inventory, clients };
  }

  it('runs fleet listing, health, SFP DDM, L1, live probes, 360 diag, profiler, conntrack, ISP, logs, and triage', async () => {
    const { inventory, clients } = buildFleet();
    try {
      const cache = new FleetStatusCache();
      expect(cache.getPassiveSummary(inventory)).toHaveLength(2);

      const listed = await listFleetRouters(inventory, clients, cache, {
        status_filter: 'online',
        role_filter: 'EDGE_BGP',
        tag: 'edge',
      });
      expect(listed.total).toBe(1);
      expect(cache.get('edge-01')?.status).toBe('online');

      const edge = clients.getClient('edge-01');
      const chr = clients.getClient('chr-01');

      const health = await getRouterHealth(edge);
      expect(health.identity).toBe('edge-01.isp.local');
      expect(health.sensors.supported).toBe(true);
      const chrHealth = await getRouterHealth(chr);
      expect(chrHealth.sensors.supported).toBe(false);
      expect(chrHealth.routerboard.supported).toBe(false);

      expect(classifyOpticalSemaphore(-5)).toBe('OPTIMAL');
      expect(classifyOpticalSemaphore(-20)).toBe('WARNING');
      expect(classifyOpticalSemaphore(-26)).toBe('CRITICAL');
      expect(classifyOpticalSemaphore(-35)).toBe('NO_SIGNAL');
      expect(classifyOpticalSemaphore(null)).toBe('NO_SIGNAL');

      const sfp = await checkSfpOpticalDdm(edge);
      expect(sfp.readings[0]?.semaphore).toBe('OPTIMAL');
      const chrSfp = await checkSfpOpticalDdm(chr, 'sfp-sfpplus1');
      expect(chrSfp.readings[0]?.supported).toBe(false);

      const l1 = await inspectInterfacesAndL1(edge, { only_anomalies: true });
      expect(l1.anomaly_count).toBeGreaterThanOrEqual(1);
      expect(l1.interfaces[0]?.name).toBe('ether1');

      const pingRes = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '1.1.1.1',
        count: 2,
        do_not_fragment: true,
      });
      expect((pingRes.summary as { received: number }).received).toBe(2);
      expect(Object.hasOwn(pingRes, 'ip_version')).toBe(false);

      // ip_version matching, hostname passthrough, and -32602 mismatch validation
      const pingV4 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '1.1.1.1',
        src_address: '10.0.0.1',
        ip_version: 'ipv4',
      });
      expect(pingV4.ip_version).toBe('ipv4');
      const pingV6 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '2001:db8::1',
        ip_version: 'ipv6',
      });
      expect(pingV6.ip_version).toBe('ipv6');
      const pingLinkLocalV6 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: 'fe80::1%ether1',
        ip_version: 'ipv6',
      });
      expect(pingLinkLocalV6.ip_version).toBe('ipv6');
      const pingBracketV6 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '[2001:db8::1]',
        ip_version: 'ipv6',
      });
      expect(pingBracketV6.ip_version).toBe('ipv6');
      const pingBracketZoneV6 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '[fe80::1%ether1]',
        ip_version: 'ipv6',
      });
      expect(pingBracketZoneV6.ip_version).toBe('ipv6');
      const pingMappedV6 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '::ffff:192.0.2.1',
        ip_version: 'ipv6',
      });
      expect(pingMappedV6.ip_version).toBe('ipv6');
      const pingHostV4 = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: 'bad%zone',
        ip_version: 'ipv4',
      });
      expect(pingHostV4.ip_version).toBe('ipv4');
      const pingNonV6Bracket = await runLiveDiagnostic(edge, {
        tool: 'ping',
        target: '[1.1.1.1]',
        ip_version: 'ipv6',
      });
      expect(pingNonV6Bracket.ip_version).toBe('ipv6');

      const isInvalidParamsError = (err: unknown): boolean =>
        err instanceof McpError && Number(err.code) === Number(ErrorCode.InvalidParams);
      const postSpy = vi.spyOn(edge, 'postCommand');
      await expect(
        runLiveDiagnostic(edge, { tool: 'ping', target: '1.1.1.1', ip_version: 'ipv6' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, { tool: 'traceroute', target: '2001:db8::1', ip_version: 'ipv4' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, { tool: 'ping', target: 'fe80::1%ether1', ip_version: 'ipv4' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, { tool: 'ping', target: '[2001:db8::1]', ip_version: 'ipv4' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, { tool: 'ping', target: '[fe80::1%ether1]', ip_version: 'ipv4' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, { tool: 'ping', target: '::ffff:192.0.2.1', ip_version: 'ipv4' })
      ).rejects.toSatisfy(isInvalidParamsError);
      await expect(
        runLiveDiagnostic(edge, {
          tool: 'ping',
          target: 'example.com',
          src_address: '[2001:db8::1]',
          ip_version: 'ipv4',
        })
      ).rejects.toSatisfy(isInvalidParamsError);
      expect(postSpy).not.toHaveBeenCalled();
      postSpy.mockRestore();

      const traceRes = await runLiveDiagnostic(edge, {
        tool: 'traceroute',
        target: '1.1.1.1',
        max_hops: 5,
      });
      expect(traceRes.hop_count).toBe(2);
      expect(Object.hasOwn(traceRes, 'ip_version')).toBe(false);
      const traceHostV6 = await runLiveDiagnostic(edge, {
        tool: 'traceroute',
        target: 'example.com',
        ip_version: 'ipv6',
      });
      expect(traceHostV6.ip_version).toBe('ipv6');

      const d360 = await run360Diagnostics(edge, '1.1.1.1');
      expect(d360.resolved_egress_interface).toBe('sfp-sfpplus1');

      // RouterOS v7 real compound/microsecond RTT parser (e.g. "1ms316us", "512us", "1s250ms")
      expect(parseMsValue('1ms316us')).toBe(1.316);
      expect(parseMsValue('512us')).toBe(0.512);
      expect(parseMsValue('1s250ms')).toBe(1250);
      expect(parseMsValue('500ns')).toBe(0.001);
      expect(parseMsValue('12ms')).toBe(12);
      expect(parseMsValue('4.5')).toBe(4.5);
      expect(parseMsValue(3.2)).toBe(3.2);
      expect(parseMsValue('timeout')).toBeNull();
      expect(parseMsValue('')).toBeNull();
      expect(parseMsValue('1msfoo')).toBeNull();

      // High CPU guard (>= 95%) blocks /tool/profile unless force_on_high_cpu === true
      mock.state.singletons['system/resource']!['cpu-load'] = '97';
      const guarded = await profileRouterPerformance(edge, {
        include_profile: true,
        force_on_high_cpu: false,
      });
      expect((guarded.profiler as { executed: boolean; skipped_reason: string }).executed).toBe(
        false
      );
      expect((guarded.profiler as { skipped_reason: string }).skipped_reason).toBe(
        'HIGH_CPU_SATURATION_GUARD'
      );
      const forced = await profileRouterPerformance(edge, {
        include_profile: true,
        force_on_high_cpu: true,
      });
      expect((forced.profiler as { executed: boolean }).executed).toBe(true);
      mock.state.singletons['system/resource']!['cpu-load'] = '18';

      const anomalies = await detectTrafficAnomalies(edge, {
        threshold_conns: 1,
        threshold_pps: 10,
      });
      expect((anomalies.conntrack as { utilization_pct: number }).utilization_pct).toBeGreaterThan(
        0
      );
      expect((anomalies.source_spikes as unknown[]).length).toBeGreaterThan(0);

      for (const scope of [
        'ppp_bras',
        'ipam_pools',
        'qos_queues',
        'switching_rogue_dhcp',
        'sdwan_tunnels',
        'wifi_rf',
      ] as const) {
        const isp = await inspectIspServices(edge, scope, 10);
        expect(JSON.stringify(isp)).not.toContain('PppoeUserPass!123');
        expect(JSON.stringify(isp)).not.toContain('WG_PRIVATE_KEY_SECRET');
        expect(JSON.stringify(isp)).not.toContain('SuperWifiSecret!99');
      }
      const chrWifi = await inspectIspServices(chr, 'wifi_rf', 10);
      expect(chrWifi.supported).toBe(false);

      const logs = await getRouterLogs(edge, { severity_min: 'warning', topic_contains: 'bgp' });
      expect(logs.returned).toBe(1);

      const ro = await executeReadonlyQuery(edge, {
        ros_path: 'ip/address',
        proplist: ['address'],
        limit: 10,
      });
      expect(ro.total_returned).toBe(2);

      const triage = await getRouterTriageSnapshot(edge);
      expect(
        (triage.routing as { bgp_sessions_established: number }).bgp_sessions_established
      ).toBe(1);
    } finally {
      await clients.closeAll();
    }
  });

  it('runs routing tools preserving BGP communities while redacting TCP-MD5/RADIUS secrets', async () => {
    const { clients } = buildFleet();
    try {
      const edge = clients.getClient('edge-01');
      const bgpOspf = await inspectRoutingBgpOspf(edge, 'all');
      expect(JSON.stringify(bgpOspf)).not.toContain('BgpMd5TopSecret!');
      expect(JSON.stringify(bgpOspf)).toContain(REDACTED_VALUE);

      const lg = await queryBgpLookingGlass(edge, { query_type: 'route', prefix: '203.0.113' });
      const entries = lg.entries as Record<string, unknown>[];
      expect(entries[0]?.['bgp-communities']).toBe('65001:100');
      expect(entries[0]?.['ext-communities']).toBe('rt:65001:200');
      expect(entries[0]?.['large-communities']).toBe('65001:1:100');

      const adv = await queryBgpLookingGlass(edge, {
        query_type: 'advertised',
        peer_session: 'upstream-isp-1',
      });
      expect((adv.entries as Record<string, unknown>[])[0]?.['bgp-communities']).toBe('65100:500');

      const deep = await inspectRoutingDeep(edge, { dns_test_domain: 'mikrotik.com', limit: 20 });
      expect(JSON.stringify(deep)).not.toContain('RadiusSecret!2026');
      expect((deep.dns_passive as { cache_hits: number }).cache_hits).toBe(1);
    } finally {
      await clients.closeAll();
    }
  });

  it('runs L2 topology and passive/active PoE-aware reverse-DAG upgrade planner', async () => {
    const { inventory, clients } = buildFleet({
      enableMutations: true,
      allowWritesEdge: true,
      allowWritesChr: false,
    });
    try {
      const topo = await getL2Topology(inventory, clients, { include_poe: true });
      expect(topo.router_count).toBe(2);

      // Passive default succeeds even when chr-01 disallows writes
      const passivePlan = await planPoeAwareUpgrade(inventory, clients, {
        router_ids: ['edge-01', 'chr-01'],
        channel: 'long-term',
      });
      expect(passivePlan.mode).toBe('passive_readonly');
      expect(passivePlan.reboots_executed).toBe(false);
      const waves = passivePlan.waves as { role: string; router_ids: string[] }[];
      expect(waves[0]?.role).toBe('poe_leaves');
      expect(waves[0]?.router_ids).toEqual(['chr-01']);
      expect(waves[1]?.role).toBe('poe_parents_and_core');
      expect(waves[1]?.router_ids).toEqual(['edge-01']);

      // Active check_for_updates=true fails closed if ANY router disallows writes
      await expect(
        planPoeAwareUpgrade(inventory, clients, {
          router_ids: ['edge-01', 'chr-01'],
          check_for_updates: true,
        })
      ).rejects.toThrow(WriteGateDeniedError);

      // Active check_for_updates=true succeeds for edge-01 alone
      const activePlan = await planPoeAwareUpgrade(inventory, clients, {
        router_ids: ['edge-01'],
        check_for_updates: true,
      });
      expect(activePlan.mode).toBe('active_check_for_updates');
    } finally {
      await clients.closeAll();
    }
  });

  it('runs canonical 36-directive CIS audit with CHR exemption, SNMP scrubbing, least-privilege BGP WARN, and fail-closed 403', async () => {
    expect(FULL_CIS_CATALOG).toHaveLength(36);
    const { clients } = buildFleet();
    try {
      const edge = clients.getClient('edge-01');
      const chr = clients.getClient('chr-01');

      const fullReport = await runCisAudit(edge, 'all');
      expect(fullReport.findings).toHaveLength(36);
      expect(fullReport.score).toBe(100);

      // CHR auto-exempts CIS-1.13 protected-routerboot
      const chrBase = await runCisAudit(chr, 'base');
      expect(chrBase.findings).toHaveLength(16);
      expect(chrBase.findings.find((f) => f.id === 'CIS-1.13')?.status).toBe('EXEMPT_CHR');

      // CIS-2.05 least-privilege WARN when tcp-md5-key absent; CIS-2.08 redacts snmp community name
      const origConn = mock.state.tables['routing/bgp/connection']![0]!;
      const savedMd5 = origConn['tcp-md5-key'];
      delete origConn['tcp-md5-key'];
      mock.state.singletons.snmp = { enabled: 'true', 'trap-version': '3' };
      const ispReport = await runCisAudit(edge, 'isp');
      expect(ispReport.findings.find((f) => f.id === 'CIS-2.05')?.status).toBe('WARN');
      expect(JSON.stringify(ispReport)).not.toContain('secret-snmp-str');
      expect(ispReport.findings.find((f) => f.id === 'CIS-2.08')?.status).toBe('PASS');
      origConn['tcp-md5-key'] = savedMd5;
      mock.state.singletons.snmp = { enabled: 'false', 'trap-version': '3' };

      // Fail-closed on HTTP 403
      mock.forcedStatusByPath.set('user/print', 403);
      const deniedReport = await runCisAudit(edge, 'base');
      const c101 = deniedReport.findings.find((f) => f.id === 'CIS-1.01');
      expect(c101?.status).toBe('FAIL_CLOSED');
      expect(c101?.reason).toContain('INSUFFICIENT_POLICY');
      mock.forcedStatusByPath.clear();

      // CIS-1.15 must FAIL on default unconfigured 0.0.0.0 remote syslog,
      // and CIS-1.16 must FAIL when input chain only drops connection-state=invalid
      const savedLogActions = mock.state.tables['system/logging/action'];
      const savedFwFilter = mock.state.tables['ip/firewall/filter'];
      mock.state.tables['system/logging/action'] = [
        { '.id': '*1', name: 'remote', target: 'remote', remote: '0.0.0.0' },
      ];
      mock.state.tables['ip/firewall/filter'] = [
        {
          '.id': '*1',
          chain: 'input',
          action: 'drop',
          'connection-state': 'invalid',
          dynamic: 'false',
          disabled: 'false',
        },
      ];
      const strictBase = await runCisAudit(edge, 'base');
      expect(strictBase.findings.find((f) => f.id === 'CIS-1.15')?.status).toBe('FAIL');
      expect(strictBase.findings.find((f) => f.id === 'CIS-1.16')?.status).toBe('FAIL');
      mock.state.tables['system/logging/action'] = savedLogActions!;
      mock.state.tables['ip/firewall/filter'] = savedFwFilter!;
    } finally {
      await clients.closeAll();
    }
  });

  it('deduplicates shared REST reads within a single CIS audit while refreshing across separate audits', async () => {
    const { clients } = buildFleet();
    try {
      const edge = clients.getClient('edge-01');
      const getSpy = vi.spyOn(edge, 'get');
      const printSpy = vi.spyOn(edge, 'print');
      const hwSpy = vi.spyOn(edge, 'getHardwareOptional');

      const countCalls = (spy: { mock: { calls: unknown[][] } }, menuPath: string): number =>
        spy.mock.calls.filter((call) => call[0] === menuPath).length;

      const report1 = await runCisAudit(edge, 'all');
      expect(report1.findings).toHaveLength(36);
      expect(report1.score).toBe(100);

      // Every shared REST endpoint is fetched strictly once per audit
      expect(countCalls(printSpy, 'user')).toBe(1);
      expect(countCalls(printSpy, 'ip/service')).toBe(1);
      expect(countCalls(printSpy, 'ip/firewall/filter')).toBe(1);
      expect(countCalls(printSpy, 'routing/bgp/connection')).toBe(1);
      expect(countCalls(printSpy, 'interface/bridge')).toBe(1);
      expect(countCalls(getSpy, 'ip/settings')).toBe(1);
      expect(countCalls(getSpy, 'ip/proxy')).toBe(1);
      expect(countCalls(getSpy, 'ip/socks')).toBe(1);
      expect(countCalls(getSpy, 'ip/upnp')).toBe(1);
      expect(countCalls(hwSpy, 'interface/wifi')).toBe(1);

      // Separate audit run fetches fresh data (cache is strictly per-audit)
      const report2 = await runCisAudit(edge, 'all');
      expect(report2.findings).toHaveLength(36);
      expect(countCalls(printSpy, 'ip/service')).toBe(2);
      expect(countCalls(getSpy, 'ip/settings')).toBe(2);
      expect(countCalls(printSpy, 'ip/firewall/filter')).toBe(2);

      // Shared endpoint HTTP 403 is fetched once and fails closed for all dependent rules
      printSpy.mockClear();
      mock.forcedStatusByPath.set('ip/service/print', 403);
      const denied = await runCisAudit(edge, 'base');
      mock.forcedStatusByPath.clear();
      expect(countCalls(printSpy, 'ip/service')).toBe(1);
      for (const id of ['CIS-1.04', 'CIS-1.05', 'CIS-1.06']) {
        expect(denied.findings.find((f) => f.id === id)?.status).toBe('FAIL_CLOSED');
      }

      // Canonical cache keys collapse leading '/', default timeoutTier, and equivalent print options
      getSpy.mockClear();
      printSpy.mockClear();
      hwSpy.mockClear();
      const memo = createMemoizedAuditClient(edge);
      await Promise.all([
        memo.get('ip/settings'),
        memo.get('/ip/settings', 'standard'),
        memo.get('///ip/settings'),
      ]);
      expect(getSpy).toHaveBeenCalledTimes(1);
      await memo.get('ip/settings', 'diagnostic');
      expect(getSpy).toHaveBeenCalledTimes(2);

      await Promise.all([
        memo.getHardwareOptional('interface/wifi'),
        memo.getHardwareOptional('/interface/wifi', 'standard'),
      ]);
      expect(hwSpy).toHaveBeenCalledTimes(1);
      await memo.getHardwareOptional('interface/wifi', 'diagnostic');
      expect(hwSpy).toHaveBeenCalledTimes(2);

      await Promise.all([
        memo.print('user'),
        memo.print('/user', {}),
        memo.print('user', { timeoutTier: 'standard', proplist: [], query: [] }),
      ]);
      expect(printSpy).toHaveBeenCalledTimes(1);
      await Promise.all([
        memo.print('user', { proplist: ['name'], query: ['=disabled=false'] }),
        memo.print('/user', {
          query: ['=disabled=false'],
          proplist: ['name'],
          timeoutTier: 'standard',
        }),
      ]);
      expect(printSpy).toHaveBeenCalledTimes(2);
      await memo.print('user', { timeoutTier: 'diagnostic' });
      expect(printSpy).toHaveBeenCalledTimes(3);

      getSpy.mockRestore();
      printSpy.mockRestore();
      hwSpy.mockRestore();
    } finally {
      await clients.closeAll();
    }
  });

  it('matches NIST NVD v2.0 CVEs with CVSS v4.0->v2.0 priority, unanalyzed bucket, cache, and offline fallback', async () => {
    expect(
      extractHighestPriorityCvss({
        cvssMetricV40: [{ cvssData: { baseScore: 9.3, baseSeverity: 'CRITICAL' } }],
        cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: 'HIGH' } }],
      }).cvss_version
    ).toBe('4.0');
    expect(
      extractHighestPriorityCvss({
        cvssMetricV30: [{ cvssData: { baseScore: 6.5, baseSeverity: 'MEDIUM' } }],
      }).cvss_version
    ).toBe('3.0');
    expect(
      extractHighestPriorityCvss({
        cvssMetricV2: [{ cvssData: { baseScore: 5.0 }, baseSeverity: 'MEDIUM' }],
      }).cvss_version
    ).toBe('2.0');
    expect(extractHighestPriorityCvss(null).cvss_version).toBe('unknown');

    const mockNvdPayload = {
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-99999',
            descriptions: [{ lang: 'en', value: 'Test RouterOS vuln' }],
            metrics: { cvssMetricV40: [{ cvssData: { baseScore: 8.8, baseSeverity: 'HIGH' } }] },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                        versionStartIncluding: '7.0',
                        versionEndExcluding: '7.16',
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
            id: 'CVE-2026-88888',
            descriptions: [{ lang: 'en', value: 'No CPE range' }],
            metrics: {},
            configurations: [],
          },
        },
      ],
    };
    const parsed = parseNvdV2Response(mockNvdPayload);
    expect(parsed).toHaveLength(2);
    const matched = matchRouterVersionAgainstCves('7.15.3 (long-term)', parsed);
    expect(matched.matched_cves.map((c) => c.cve_id)).toContain('CVE-2026-99999');
    expect(matched.unanalyzed_cves.map((c) => c.cve_id)).toContain('CVE-2026-88888');

    const { inventory, clients } = buildFleet();
    try {
      const cveCache = new CveFeedCache();
      let fetchCalls = 0;
      const mockFetch: typeof fetch = async (_url, init) => {
        fetchCalls += 1;
        const headers = init?.headers as Record<string, string>;
        expect(headers.apiKey).toBe('test-nvd-key-secret');
        return new Response(JSON.stringify(mockNvdPayload), { status: 200 });
      };
      const liveRes = await checkFleetCves(inventory, clients, cveCache, { fetchFn: mockFetch });
      expect(liveRes.feed_source).toBe('nvd_live');
      expect(fetchCalls).toBe(1);

      const cachedRes = await checkFleetCves(inventory, clients, cveCache, { fetchFn: mockFetch });
      expect(cachedRes.feed_source).toBe('nvd_cache');
      expect(fetchCalls).toBe(1);

      const offlineRes = await checkFleetCves(inventory, clients, new CveFeedCache(), {
        offline_only: true,
      });
      expect(offlineRes.feed_source).toBe('offline_seed');
    } finally {
      await clients.closeAll();
    }
  });

  it('runs dual-mode config diff (readonly rest_snapshot default + gated export_file with 4 KiB warning & finally cleanup)', async () => {
    const baseDir = makeTempDir('mcp-baselines-');
    fs.writeFileSync(path.join(baseDir, 'golden.rsc'), '/system/identity\nset name=old-router\n');
    const { inventory: roInv, clients: roClients } = buildFleet({
      enableMutations: false,
      baselinesDir: baseDir,
      goldenPath: 'golden.rsc',
    });
    try {
      const edge = roClients.getClient('edge-01');
      // Capture initial snapshot without baseline
      const snapOnly = await diffRouterConfig(roInv, edge);
      expect(snapOnly.baseline_compared).toBe(false);
      expect(snapOnly.diff).toBeNull();
      expect(String(snapOnly.snapshot)).not.toContain('BgpMd5TopSecret!');

      // Compare against golden baseline
      const diffed = await diffRouterConfig(roInv, edge, { compare_with_golden: true });
      expect(diffed.baseline_compared).toBe(true);
      expect(diffed.has_drift).toBe(true);
      expect(String(diffed.diff)).toContain('-set name=old-router');

      // Traversal blocked
      await expect(
        diffRouterConfig(roInv, edge, { baseline_file_path: '../../../etc/passwd' })
      ).rejects.toThrow(PathGuardError);

      // export_file blocked in read-only mode
      await expect(diffRouterConfig(roInv, edge, { source: 'export_file' })).rejects.toThrow(
        WriteGateDeniedError
      );
      expect(buildUnifiedDiff('a', 'b', 'same\n', 'same\n').has_drift).toBe(false);

      // rest_snapshot strips volatile runtime counters & dynamic rows so consecutive snapshots have zero false drift
      const savedIfaces = [...mock.state.tables.interface!];
      const savedSvcs = [...mock.state.tables['ip/service']!];
      mock.state.tables.interface = [
        { '.id': '*1', name: 'ether1', type: 'ether', 'rx-byte': '100', 'tx-byte': '200' },
      ];
      mock.state.tables['ip/service'] = [
        { '.id': '*6', name: 'www-ssl', disabled: 'false', dynamic: 'false', port: '443' },
        {
          '.id': '*79',
          name: 'www-ssl',
          dynamic: 'true',
          connection: 'true',
          remote: '10.0.0.1:41234',
        },
      ];
      const snapA = await diffRouterConfig(roInv, edge, { source: 'rest_snapshot' });
      mock.state.tables.interface = [
        { '.id': '*1', name: 'ether1', type: 'ether', 'rx-byte': '999999', 'tx-byte': '888888' },
      ];
      mock.state.tables['ip/service'] = [
        { '.id': '*6', name: 'www-ssl', disabled: 'false', dynamic: 'false', port: '443' },
        {
          '.id': '*80',
          name: 'www-ssl',
          dynamic: 'true',
          connection: 'true',
          remote: '10.0.0.1:59999',
        },
      ];
      const snapB = await diffRouterConfig(roInv, edge, { source: 'rest_snapshot' });
      mock.state.tables.interface = savedIfaces;
      mock.state.tables['ip/service'] = savedSvcs;
      expect(String(snapA.snapshot)).not.toContain('rx-byte=');
      expect(String(snapA.snapshot)).not.toContain('remote=');
      expect(
        buildUnifiedDiff('snapA', 'snapB', String(snapA.snapshot), String(snapB.snapshot)).has_drift
      ).toBe(false);
      // Real LCS unified diff aligns insertions without marking trailing unchanged lines as drift
      const aligned = buildUnifiedDiff(
        'base.rsc',
        'curr.rsc',
        ['line1', 'line2', 'line3', 'line4', 'line5'].join('\n'),
        ['line1', 'inserted', 'line2', 'line3', 'line4', 'line5'].join('\n')
      );
      expect(aligned.has_drift).toBe(true);
      expect(aligned.unified_diff).toContain('@@ -1,4 +1,5 @@');
      expect(aligned.unified_diff).toContain('+inserted');
      expect(aligned.unified_diff).not.toContain('-line2');
      expect(aligned.unified_diff).not.toContain('-line5');

      // LCS deletion + modification + unchanged middle lines + giant-diff linear fallback
      const mixed = buildUnifiedDiff(
        'old.rsc',
        'new.rsc',
        ['a', 'del-me', 'keep-mid', 'old-line', 'z'].join('\n'),
        ['a', 'keep-mid', 'new-line', 'added-end', 'z'].join('\n')
      );
      expect(mixed.unified_diff).toContain('-del-me');
      expect(mixed.unified_diff).toContain(' keep-mid');
      expect(mixed.unified_diff).toContain('+added-end');

      const bigA = Array.from({ length: 520 }, (_, i) => `old-${i}`).join('\n');
      const bigB = Array.from({ length: 520 }, (_, i) => `new-${i}`).join('\n');
      const bigDiff = buildUnifiedDiff('bigA', 'bigB', bigA, bigB);
      expect(bigDiff.has_drift).toBe(true);
      expect(bigDiff.unified_diff).toContain('-old-0');
      expect(bigDiff.unified_diff).toContain('+new-0');
    } finally {
      await roClients.closeAll();
    }

    // export_file succeeds when authorized, cleans up file in finally, and emits 4 KiB warning
    const { inventory: rwInv, clients: rwClients } = buildFleet({
      enableMutations: true,
      allowWritesEdge: true,
      baselinesDir: baseDir,
    });
    try {
      mock.exportTruncate4k = true;
      const res = await diffRouterConfig(rwInv, rwClients.getClient('edge-01'), {
        source: 'export_file',
      });
      expect(res.warnings).toContain('TRUNCATED_4KIB_WARNING');
      expect(String(res.snapshot)).not.toContain('RadiusExportLeak!2026');
      expect(mock.state.tables.file).toHaveLength(0);

      // Fail-closed when exported .rsc file is absent (e.g. missing ftp policy)
      mock.forcedStatusByPath.set('file/print', 200);
      mock.forcedStatusByPath.delete('file/print');
      const savedExportHandler = mock.state.tables.file;
      mock.forcedStatusByPath.set('export', 200);
      await expect(
        diffRouterConfig(rwInv, rwClients.getClient('edge-01'), { source: 'export_file' })
      ).rejects.toThrow(/not found on router/i);
      mock.forcedStatusByPath.clear();
      mock.state.tables.file = savedExportHandler!;
    } finally {
      mock.exportTruncate4k = false;
      await rwClients.closeAll();
    }
  });

  it('searches official MikroTik docs with live cache + offline fallback and fetches topics safely', async () => {
    const parsed = parseLlmsTxt(
      '## Routing\n- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP): BGP v7 guide\n'
    );
    expect(parsed).toHaveLength(1);

    const cache = new DocsIndexCache();
    const okFetch: typeof fetch = async () =>
      new Response(
        '## Routing\n- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP): BGP v7 guide\n',
        { status: 200 }
      );
    const live = await searchMikrotikDocs(cache, { query: 'BGP', category: 'routing' }, okFetch);
    expect(live.source).toBe('live');
    const fromCache = await searchMikrotikDocs(cache, { query: 'BGP' }, okFetch);
    expect(fromCache.source).toBe('cache');

    const failFetch: typeof fetch = async () => {
      throw new Error('offline');
    };
    const fallback = await searchMikrotikDocs(
      new DocsIndexCache(),
      { query: 'REST API' },
      failFetch
    );
    expect(fallback.source).toBe('offline_fallback');
    expect((fallback.results as { title: string }[])[0]?.title).toBe('REST API');

    const topicFetch: typeof fetch = async () =>
      new Response('# REST API\n' + 'A'.repeat(1000), { status: 200 });
    const topic = await getMikrotikDocTopic(
      { doc_path_or_url: '/docs/spaces/ROS/pages/47579162/REST+API', max_characters: 300 },
      topicFetch
    );
    expect(topic.truncated).toBe(true);
    expect(topic.character_count).toBe(300);
  });

  it('orders a 3-tier PoE chain into 3 distinct reverse-DAG upgrade waves (ap -> dist -> core)', async () => {
    const core = new MockRouterOsServer({ identity: 'core-sw' });
    const dist = new MockRouterOsServer({ identity: 'dist-sw' });
    const ap = new MockRouterOsServer({ identity: 'ap-01', chrMode: true });
    core.state.tables['ip/neighbor'] = [
      { '.id': '*1', interface: 'ether2', identity: 'dist-sw', address: '10.0.0.2' },
    ];
    core.state.tables['interface/ethernet/poe'] = [
      {
        '.id': '*1',
        name: 'ether2',
        'poe-out': 'auto-on',
        'poe-out-status': 'powered-on',
        'poe-out-power': '14.5',
      },
    ];
    dist.state.tables['ip/neighbor'] = [
      { '.id': '*1', interface: 'ether3', identity: 'ap-01', address: '10.0.0.3' },
    ];
    dist.state.tables['interface/ethernet/poe'] = [
      {
        '.id': '*1',
        name: 'ether3',
        'poe-out': 'auto-on',
        'poe-out-status': 'powered-on',
        'poe-out-power': '6.2',
      },
    ];
    ap.state.tables['ip/neighbor'] = [];
    await Promise.all([core.start(), dist.start(), ap.start()]);
    const dir = makeTempDir('mcp-poe3-');
    const invFile = path.join(dir, 'poe3.yaml');
    fs.writeFileSync(
      invFile,
      [
        'routers:',
        `  - { router_id: core-sw, name: Core, host: "${core.origin}", username: "${core.username}", password_env: PW_C, role: CORE, tls_fingerprint_sha256: "${core.fingerprintSha256}" }`,
        `  - { router_id: dist-sw, name: Dist, host: "${dist.origin}", username: "${dist.username}", password_env: PW_D, role: ACCESS, tls_fingerprint_sha256: "${dist.fingerprintSha256}" }`,
        `  - { router_id: ap-01, name: AP, host: "${ap.origin}", username: "${ap.username}", password_env: PW_A, role: CAPSMAN, tls_fingerprint_sha256: "${ap.fingerprintSha256}" }`,
      ].join('\n'),
      { mode: 0o600 }
    );
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invFile,
      PW_C: core.password,
      PW_D: dist.password,
      PW_A: ap.password,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    try {
      const plan = await planPoeAwareUpgrade(inv, clients, {
        router_ids: ['core-sw', 'dist-sw', 'ap-01'],
      });
      const waves = plan.waves as { wave: number; role: string; router_ids: string[] }[];
      expect(waves).toHaveLength(3);
      expect(waves[0]?.router_ids).toEqual(['ap-01']);
      expect(waves[1]?.router_ids).toEqual(['dist-sw']);
      expect(waves[2]?.router_ids).toEqual(['core-sw']);

      // Cyclic PoE report terminates safely without hanging
      dist.state.tables['ip/neighbor'] = [
        { '.id': '*1', interface: 'ether3', identity: 'core-sw', address: '10.0.0.1' },
      ];
      const cyclicPlan = await planPoeAwareUpgrade(inv, clients, {
        router_ids: ['core-sw', 'dist-sw'],
      });
      expect((cyclicPlan.waves as unknown[]).length).toBeGreaterThanOrEqual(1);
    } finally {
      await clients.closeAll();
      await Promise.all([core.close(), dist.close(), ap.close()]);
    }
  });
});
