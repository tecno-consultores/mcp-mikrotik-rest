// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { parseRouterOsUptimeSeconds } from '../../src/mikrotik/normalizers.js';
import {
  HIGH_CARDINALITY_TABLES,
  ReadonlyGuardError,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
} from '../../src/mikrotik/readonlyGuard.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { exportFleetCompliance } from '../../src/services/complianceExport.js';
import {
  CveFeedCache,
  checkFleetCves,
  matchRouterVersionAgainstCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import { detectTrafficAnomalies } from '../../src/services/diagnostics/conntrack.js';
import { inspectInterfacesAndL1 } from '../../src/services/diagnostics/l1.js';
import { executeReadonlyQuery, getRouterLogs } from '../../src/services/diagnostics/logs.js';
import { run360Diagnostics, runLiveDiagnostic } from '../../src/services/diagnostics/probes.js';
import { checkSfpOpticalDdm } from '../../src/services/diagnostics/sfp.js';
import { getRouterTriageSnapshot } from '../../src/services/diagnostics/triage.js';
import { DocsIndexCache, searchMikrotikDocs } from '../../src/services/docsGrounding.js';
import { queryBgpLookingGlass } from '../../src/services/routing.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../src/services/topology.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 6: RouterOS v7 Domain Fidelity (Normalizers, Probes, L1/QSFP, High-Cardinality Guard, Conntrack, Topology & NVD)', () => {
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

  function makeSingleClient(mock: MockRouterOsServer, routerId = 'edge-01') {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: routerId,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    closables.push({ close: () => clients.closeAll() });
    return { inv, clients, client: clients.getClient(routerId) };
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

  it('parses decimal seconds and [Nd ]HH:MM:SS[.ms] uptimes in parseRouterOsUptimeSeconds', () => {
    expect(parseRouterOsUptimeSeconds('59.9s')).toBe(59);
    expect(parseRouterOsUptimeSeconds('14m32.4s')).toBe(872);
    expect(parseRouterOsUptimeSeconds('03:04:05')).toBe(11_045);
    expect(parseRouterOsUptimeSeconds('2d 03:04:05')).toBe(183_845);
    expect(parseRouterOsUptimeSeconds('2d 03:04:05.750')).toBe(183_845);
    expect(parseRouterOsUptimeSeconds('1w 2d 03:04:05')).toBe(788_645);
  });

  it('probes 4 independent MTU sizes (PPPoE 1492 passes 1472, fails 1500), unwraps [ipv6], rejects [ipv4], dedups traceroute, and performs CIDR LPM with ECMP stripping', async () => {
    const mock = await startMock();
    mock.state.tables['ip/route'] = [
      {
        '.id': '*1',
        'dst-address': '0.0.0.0/0',
        active: 'true',
        'immediate-gw': '203.0.113.1%ether-wan-default',
      },
      {
        '.id': '*2',
        'dst-address': '10.20.0.0/16',
        active: 'true',
        'immediate-gw': '192.0.2.1%ether-broad',
      },
      {
        '.id': '*3',
        'dst-address': '10.20.30.0/24',
        active: 'true',
        'immediate-gw': '192.0.2.10%ether-ecmp1,192.0.2.11%ether-ecmp2',
      },
    ];

    const pingSizesSent: number[] = [];
    const pingCountsSent: string[] = [];
    mock.customPostHandlers.set('ping', (body) => {
      const size = Number(body.size ?? 64);
      pingSizesSent.push(size);
      pingCountsSent.push(typeof body.count === 'string' ? body.count : '');
      if (size >= 1500) {
        return [
          { seq: '0', status: 'timeout' },
          { seq: '1', status: 'timeout' },
        ];
      }
      return [
        { seq: '0', host: String(body.address), size: String(size), time: '4.1ms' },
        { seq: '1', host: String(body.address), size: String(size), time: '4.5ms' },
      ];
    });

    mock.customPostHandlers.set('tool/traceroute', () => [
      { '.section': '0', address: '10.0.0.1', avg: '1.1ms' },
      { '.section': '0', address: '10.0.0.1', avg: '1.2ms' },
      { '.section': '1', address: '10.20.30.5', avg: '3.4ms' },
      { '.section': '1', address: '10.20.30.5', avg: '3.2ms' },
    ]);

    const { client } = makeSingleClient(mock);

    const diag = await run360Diagnostics(client, '10.20.30.5');
    expect(diag.resolved_egress_interface).toBe('ether-ecmp1');
    expect(pingSizesSent.toSorted((a, b) => a - b)).toEqual([64, 512, 1472, 1500]);
    expect(pingCountsSent.every((c) => c === '4')).toBe(true);
    const probes = diag.mtu_probes as Record<string, { received: number; packet_loss_pct: number }>;
    expect(probes.mtu_1472_df?.received).toBeGreaterThan(0);
    expect(probes.mtu_1472_df?.packet_loss_pct).toBe(0);
    expect(probes.mtu_1500_df?.packet_loss_pct).toBe(100);
    expect(diag.mtu_blackhole_detected).toBe(true);

    // IPv6 4-size probe + bracket unwrapping
    pingSizesSent.length = 0;
    const diagV6 = await run360Diagnostics(client, '[2001:db8::10]', 'wg0');
    expect(pingSizesSent.toSorted((a, b) => a - b)).toEqual([64, 512, 1452, 1500]);
    const probesV6 = diagV6.mtu_probes as Record<string, { received: number }>;
    expect(probesV6.mtu_1452_df?.received).toBeGreaterThan(0);

    const bracketV6Ping = await runLiveDiagnostic(client, {
      tool: 'ping',
      target: '[2001:db8::1]',
      ip_version: 'ipv6',
      count: 2,
    });
    expect((bracketV6Ping.summary as { received: number }).received).toBe(2);
    const lastPingReq = mock.requests.filter((r) => r.path === 'ping').at(-1);
    expect((lastPingReq?.body as Record<string, unknown> | undefined)?.address).toBe('2001:db8::1');

    // Reject [ipv4]
    await expect(
      runLiveDiagnostic(client, { tool: 'ping', target: '[192.0.2.1]', count: 2 })
    ).rejects.toThrow(McpError);

    // Deduplicated traceroute hops by .section
    const trace = await runLiveDiagnostic(client, { tool: 'traceroute', target: '10.20.30.5' });
    expect(trace.hop_count).toBe(2);
    expect((trace.hops as unknown[]).length).toBe(2);
  });

  it('batches L1 ethernet monitor before only_anomalies (RB5009 auto-neg) + traffic in 1 call, and reports QSFP worst-lane overload, max bias & empty SFP cage', async () => {
    const mock = await startMock();
    mock.state.tables.interface = [
      {
        '.id': '*1',
        name: 'ether1',
        running: 'true',
        disabled: 'false',
        mtu: '1500',
        l2mtu: '1598',
      },
      {
        '.id': '*2',
        name: 'ether2',
        running: 'true',
        disabled: 'false',
        mtu: '1500',
        l2mtu: '1598',
      },
    ];
    mock.state.tables['interface/ethernet'] = [
      {
        '.id': '*1',
        name: 'ether1',
        speed: '100Mbps',
        'auto-negotiation': 'yes',
        'rx-fcs-error': '0',
      },
      {
        '.id': '*2',
        name: 'ether2',
        speed: '1Gbps',
        'auto-negotiation': 'yes',
        'rx-fcs-error': '0',
      },
    ];

    let ethMonitorCalls = 0;
    let trafficMonitorCalls = 0;
    mock.customPostHandlers.set('interface/ethernet/monitor', (body) => {
      ethMonitorCalls += 1;
      const requested = (typeof body.numbers === 'string' ? body.numbers : '').split(',');
      return requested.map((name) => {
        if (name === 'ether1') {
          return { name: 'ether1', status: 'link-ok', rate: '1Gbps' };
        }
        if (name === 'ether2') {
          return { name: 'ether2', status: 'link-ok', rate: '100Mbps' };
        }
        if (name === 'qsfp28-1') {
          return {
            name: 'qsfp28-1',
            status: 'link-ok',
            'sfp-module-present': 'true',
            'sfp-rx-power': '-5.0,-5.2,1.5,-5.1',
            'sfp-tx-power': '-2.1,-2.2,-2.0,-2.3',
            'sfp-tx-bias-current': '32,33,95,31',
            'sfp-temperature': '41',
            'sfp-supply-voltage': '3.3',
          };
        }
        return {
          name,
          status: 'no-link',
          'sfp-module-present': 'false',
        };
      });
    });

    mock.customPostHandlers.set('interface/monitor-traffic', (body) => {
      trafficMonitorCalls += 1;
      return (typeof body.interface === 'string' ? body.interface : '').split(',').map((name) => ({
        name,
        'rx-bits-per-second': '1250000',
        'tx-bits-per-second': '2500000',
        'rx-packets-per-second': '120',
        'tx-packets-per-second': '240',
      }));
    });

    const { client } = makeSingleClient(mock);

    // only_anomalies: true MUST NOT falsely flag ether1 (1Gbps negotiated) and MUST discover ether2 (100Mbps negotiated)
    const l1 = await inspectInterfacesAndL1(client, {
      only_anomalies: true,
      include_traffic_sample: true,
    });
    expect(ethMonitorCalls).toBe(1);
    expect(trafficMonitorCalls).toBe(1);
    expect(l1.anomaly_count).toBe(1);
    expect(l1.interfaces.map((i) => i.name)).toEqual(['ether2']);
    expect(l1.interfaces[0]?.speed).toBe('100Mbps');
    expect(l1.interfaces[0]?.traffic_sample?.rx_bps).toBe(1_250_000);

    // QSFP 4-lane overload (+1.5 dBm on lane 3) + max bias (95 mA)
    const qsfp = await checkSfpOpticalDdm(client, 'qsfp28-1');
    expect(qsfp.readings[0]?.semaphore).toBe('CRITICAL');
    expect(qsfp.readings[0]?.bias_current_ma).toBe(95);
    expect(qsfp.readings[0]?.lanes_rx_power_dbm).toEqual([-5, -5.2, 1.5, -5.1]);

    // Empty SFP cage -> module_present: false, reason: MODULE_NOT_PRESENT
    const emptyCage = await checkSfpOpticalDdm(client, 'sfp-sfpplus2');
    expect(emptyCage.readings[0]?.supported).toBe(true);
    expect(emptyCage.readings[0]?.module_present).toBe(false);
    expect(emptyCage.readings[0]?.reason).toBe('MODULE_NOT_PRESENT');
    expect(emptyCage.readings[0]?.semaphore).toBe('NO_SIGNAL');
  });

  it('enforces readonlyGuard /print rejection, 11 high-cardinality tables, auto .proplist, required filters, logs topics array, and conntrack 6-field breakdown', async () => {
    const mock = await startMock();
    mock.state.tables.log = [
      { '.id': '*1', topics: 'bgp,error', message: 'BGP peer 192.0.2.1 down' },
      { '.id': '*2', topics: ['system', 'critical'], message: 'router rebooted' },
      { '.id': '*3', topics: 'dhcp,info', message: 'lease assigned' },
    ];
    mock.state.tables['ip/firewall/connection'] = [
      {
        '.id': '*1',
        'src-address': '198.51.100.10:50000',
        'dst-address': '203.0.113.20:443',
        protocol: 'tcp',
        'tcp-state': 'syn-sent',
        'orig-packets': '1200',
        'repl-packets': '300',
      },
      {
        '.id': '*2',
        'src-address': '198.51.100.11:51000',
        'dst-address': '203.0.113.20:53',
        protocol: 'udp',
        'orig-packets': '400',
        'repl-packets': '200',
      },
    ];

    expect(HIGH_CARDINALITY_TABLES.size).toBe(13);
    expect(HIGH_CARDINALITY_TABLES.has('routing/route')).toBe(true);
    expect(HIGH_CARDINALITY_TABLES.has('ipv6/firewall/connection')).toBe(true);
    expect(HIGH_CARDINALITY_TABLES.has('ipv6/firewall/address-list')).toBe(true);
    expect(HIGH_CARDINALITY_TABLES.has('interface/wifi/registration-table')).toBe(true);
    expect(() => assertReadonlyPathAllowed('ip/route/print')).toThrow(ReadonlyGuardError);
    expect(() => evaluateHighCardinalityPolicy('routing/route', undefined, 20)).toThrow(
      ReadonlyGuardError
    );
    expect(() => evaluateHighCardinalityPolicy('ip/firewall/connection', {}, 20)).toThrow(
      ReadonlyGuardError
    );

    const { inv, client } = makeSingleClient(mock);

    // ip/route without filters fails closed (REQ-304); with filters auto-injects .proplist
    await expect(executeReadonlyQuery(client, { ros_path: 'ip/route' })).rejects.toMatchObject({
      code: 'HIGH_CARDINALITY_FILTERS_REQUIRED',
    });
    await executeReadonlyQuery(client, { ros_path: 'ip/route', filters: { active: 'true' } });
    const routeReq = mock.requests.find((r) => r.path === 'ip/route/print');
    const routeProplist = (routeReq?.body as Record<string, unknown> | undefined)?.['.proplist'];
    expect(Array.isArray(routeProplist)).toBe(true);
    expect((routeProplist as string[]).length).toBeGreaterThan(0);

    // MCP mikrotik_query_readonly maps HIGH_CARDINALITY_FILTERS_REQUIRED -> InvalidParams (-32602)
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push({ close: () => bundle.close() });
    await expect(
      dispatchToolCall(bundle.ctx, 'mikrotik_query_readonly', {
        router_id: 'edge-01',
        ros_path: 'routing/route',
      })
    ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });

    // logs.ts accepts topics string | string[]
    const logsFiltered = await getRouterLogs(client, { topics: ['bgp', 'critical'] });
    expect(logsFiltered.total_matched).toBe(2);

    // conntrack 6-field projection + protocol_breakdown + tcp_state_breakdown
    const anomalies = await detectTrafficAnomalies(client, {
      threshold_packets: 1000,
      threshold_conns: 100,
    });
    const ctReq = mock.requests.find((r) => r.path === 'ip/firewall/connection/print');
    expect((ctReq?.body as Record<string, unknown> | undefined)?.['.proplist']).toEqual([
      'src-address',
      'dst-address',
      'protocol',
      'tcp-state',
      'orig-packets',
      'repl-packets',
      'orig-rate',
      'repl-rate',
    ]);
    expect(anomalies.protocol_breakdown).toEqual({ tcp: 1, udp: 1 });
    expect(anomalies.tcp_state_breakdown).toEqual({ 'syn-sent': 1 });
    const dstSpikes = anomalies.destination_spikes as Array<{ ip: string; packets: number }>;
    expect(dstSpikes[0]).toMatchObject({ ip: '203.0.113.20', packets: 2100 });
  });

  it('degrades triage logs/l1 gracefully, injects BGP looking-glass .proplist, dedups MNDP+LLDP+CDP links, and disambiguates duplicate MikroTik identities', async () => {
    const mock1 = await startMock({ identity: 'MikroTik' });
    const mock2 = await startMock({ identity: 'MikroTik' });

    // Duplicate MNDP + LLDP + CDP on same physical link
    mock1.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether1',
        identity: 'leaf-ap',
        address: '10.0.0.50',
        'mac-address': 'AA:BB:CC:11:22:33',
        board: 'cAP ax',
        discovered: 'mndp',
      },
      {
        '.id': '*2',
        interface: 'ether1',
        identity: 'leaf-ap',
        address: '10.0.0.50',
        'mac-address': 'aa:bb:cc:11:22:33',
        board: '',
        discovered: 'lldp',
      },
      {
        '.id': '*3',
        interface: 'ether1',
        identity: '',
        address: '10.0.0.50',
        'mac-address': 'AA:BB:CC:11:22:33',
        board: '',
        discovered: 'cdp',
      },
    ];

    const { inv, clients, client } = makeSingleClient(mock1, 'r1');

    // BGP looking glass injects .proplist
    await queryBgpLookingGlass(client, { query_type: 'route', prefix: '0.0.0.0/0' });
    const bgpRouteReq = mock1.requests.find((r) => r.path === 'routing/route/print');
    expect(
      Array.isArray((bgpRouteReq?.body as Record<string, unknown> | undefined)?.['.proplist'])
    ).toBe(true);

    // Topology deduplicates MNDP + LLDP + CDP to 1 edge preserving board 'cAP ax'
    const topo = await getL2Topology(inv, clients, { router_id: 'r1' });
    expect(topo.nodes[0]?.edges).toHaveLength(1);
    expect(topo.nodes[0]?.edges[0]?.neighbor_board).toBe('cAP ax');

    // Triage degrades log and interface failures into degraded_probes
    mock1.forcedStatusByPath.set('log/print', 403);
    mock1.forcedStatusByPath.set('interface/print', 500);
    const triage = await getRouterTriageSnapshot(client);
    const degraded = triage.degraded_probes as string[];
    expect(degraded).toContain('log');
    expect(degraded).toContain('interface/l1');

    // Disambiguate two routers both named "MikroTik" during planPoeAwareUpgrade
    mock1.forcedStatusByPath.clear();
    mock1.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether2',
        identity: 'MikroTik',
        address: '127.0.0.2',
        'mac-address': 'AA:BB:CC:00:00:02',
      },
    ];
    mock1.state.tables['interface/ethernet/poe'] = [
      {
        '.id': '*1',
        name: 'ether2',
        'poe-out': 'auto-on',
        'poe-out-status': 'powered-on',
        'poe-out-power': '12.5',
      },
    ];
    mock2.state.tables['ip/neighbor'] = [];
    mock2.state.tables['interface/ethernet/poe'] = [];

    const invFile = path.join(makeTempDir('mcp-dup-id-'), 'routers.yaml');
    fs.writeFileSync(
      invFile,
      [
        'routers:',
        '  - router_id: sw-core',
        '    name: sw-core',
        `    host: "${mock1.origin}"`,
        `    username: "${mock1.username}"`,
        '    password_env: DUP_PASS_1',
        '    role: CORE',
        `    tls_fingerprint_sha256: "${mock1.fingerprintSha256}"`,
        '  - router_id: ap-leaf',
        '    name: ap-leaf',
        `    host: "${mock2.origin}"`,
        `    username: "${mock2.username}"`,
        '    password_env: DUP_PASS_2',
        '    role: ACCESS',
        `    tls_fingerprint_sha256: "${mock2.fingerprintSha256}"`,
      ].join('\n'),
      { mode: 0o600 }
    );
    const dupEnv: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invFile,
      DUP_PASS_1: mock1.password,
      DUP_PASS_2: mock2.password,
    };
    const dupInv = loadFleetInventory(parseRuntimeEnv(dupEnv), dupEnv);
    const dupClients = new MikrotikClientRegistry(dupInv);
    closables.push({ close: () => dupClients.closeAll() });

    const plan = await planPoeAwareUpgrade(dupInv, dupClients, {
      router_ids: ['sw-core', 'ap-leaf'],
    });
    expect(plan.cycle_detected).toBe(false);
    const waves = plan.waves as Array<{ role: string; router_ids: string[] }>;
    expect(waves[0]?.router_ids).toEqual(['ap-leaf']);
    expect(waves[1]?.router_ids).toEqual(['sw-core']);
  });

  it('ignores CPE channel tokens, bounds unbounded-min CPE to same major version, deduplicates concurrent NVD/Docs fetches, and reuses routerosVersion in complianceExport', async () => {
    // 1. CPE channel token long-term ignored + major-version bound on unbounded-min ranges
    const nvdSample = {
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-90001',
            descriptions: [{ lang: 'en', value: 'Exact long-term channel match' }],
            metrics: {
              cvssMetricV31: [
                { type: 'Primary', cvssData: { baseScore: 8.1, baseSeverity: 'HIGH' } },
              ],
            },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:7.15.3:long-term:*:*:*:*:*:*',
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
            id: 'CVE-2026-90002',
            descriptions: [{ lang: 'en', value: 'Unbounded min v7 range must not match v6' }],
            metrics: {
              cvssMetricV31: [
                { type: 'Primary', cvssData: { baseScore: 7.5, baseSeverity: 'HIGH' } },
              ],
            },
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '7.12',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    };
    const parsed = parseNvdV2Response(nvdSample);
    const match7153 = matchRouterVersionAgainstCves('7.15.3 (long-term)', parsed);
    expect(match7153.matched_cves.map((c) => c.cve_id)).toEqual(['CVE-2026-90001']);
    expect(match7153.unanalyzed_cves).toEqual([]);

    const match648 = matchRouterVersionAgainstCves('6.48.6 (long-term)', parsed);
    expect(match648.matched_cves).toEqual([]);

    // 2. Concurrent inFlight deduplication in CveFeedCache & DocsIndexCache
    const mock = await startMock();
    const { inv, clients } = makeSingleClient(mock);

    let nvdFetches = 0;
    const delayedNvdFetch = (async () => {
      nvdFetches += 1;
      await new Promise((r) => setTimeout(r, 30));
      return new Response(JSON.stringify({ totalResults: 2, ...nvdSample }), { status: 200 });
    }) as typeof fetch;

    const cveCache = new CveFeedCache();
    await Promise.all([
      checkFleetCves(inv, clients, cveCache, { fetchFn: delayedNvdFetch }),
      checkFleetCves(inv, clients, cveCache, { fetchFn: delayedNvdFetch }),
    ]);
    expect(nvdFetches).toBe(1);

    let docsFetches = 0;
    const delayedDocsFetch = (async () => {
      docsFetches += 1;
      await new Promise((r) => setTimeout(r, 30));
      return new Response(
        '## Routing\n- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP): RouterOS v7 BGP guide\n',
        { status: 200 }
      );
    }) as typeof fetch;

    const docsCache = new DocsIndexCache();
    await Promise.all([
      searchMikrotikDocs(docsCache, { query: 'BGP' }, delayedDocsFetch),
      searchMikrotikDocs(docsCache, { query: 'BGP' }, delayedDocsFetch),
    ]);
    expect(docsFetches).toBe(1);

    // 3. exportFleetCompliance with offline_cve_only: false reuses routerosVersion without a 2nd system/resource GET
    mock.requests.length = 0;
    const res = await exportFleetCompliance(inv, clients, {
      format: 'sarif',
      offline_cve_only: false,
      cve_cache: cveCache,
      nvd_fetch_fn: delayedNvdFetch,
    });
    expect(res.routers_evaluated).toBe(1);
    const sysResGets = mock.requests.filter(
      (r) => r.method === 'GET' && r.path === 'system/resource'
    );
    expect(sysResGets).toHaveLength(1);
  });
});
