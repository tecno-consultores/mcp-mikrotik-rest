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
  parseMultiLaneNumbers,
  parseRouterOsClock,
  parseRouterOsUptimeSeconds,
  parseRouterOsVersion,
} from '../../src/mikrotik/normalizers.js';
import {
  SafeModeError,
  executeSafeModeMutation,
  prepareRollbackPlan,
} from '../../src/mikrotik/safeMode.js';
import { runCisAudit } from '../../src/services/cisAudit.js';
import { captureReadonlyRestSnapshot, diffRouterConfig } from '../../src/services/configDiff.js';
import {
  FleetStatusCache,
  checkSfpOpticalDdm,
  detectTrafficAnomalies,
  executeReadonlyQuery,
  getRouterTriageSnapshot,
  inspectInterfacesAndL1,
  inspectIspServices,
  profileRouterPerformance,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../src/services/diagnostics.js';
import {
  DocsIndexCache,
  extractReadableDocText,
  getMikrotikDocTopic,
  parseLlmsTxt,
  searchMikrotikDocs,
} from '../../src/services/docsGrounding.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { inspectRoutingDeep, queryBgpLookingGlass } from '../../src/services/routing.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../src/services/topology.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const openServers: MockRouterOsServer[] = [];
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startMock(opts?: ConstructorParameters<typeof MockRouterOsServer>[0]) {
  const srv = new MockRouterOsServer(opts);
  await srv.start();
  openServers.push(srv);
  return srv;
}

function makeRegistry(srv: MockRouterOsServer, allowWrites = false) {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: srv.origin,
    MIKROTIK_USERNAME: srv.username,
    MIKROTIK_PASSWORD: srv.password,
    MIKROTIK_TLS_FINGERPRINT_SHA256: srv.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: allowWrites ? 'true' : 'false',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const reg = new MikrotikClientRegistry(inv);
  return { inv, reg, client: reg.getClient('default') };
}

afterEach(async () => {
  while (openServers.length > 0) {
    await openServers.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Wave 2 P1 Real-World RouterOS v7 Semantics', () => {
  it('fixes normalizers for sub-second uptimes, calendar overflow, prereleases, and QSFP multi-lane parsing', () => {
    expect(parseRouterOsUptimeSeconds('500ms')).toBe(0);
    expect(parseRouterOsUptimeSeconds('250us')).toBe(0);
    expect(parseRouterOsUptimeSeconds('1d2h3m4s500ms')).toBe(86400 + 7200 + 180 + 4);
    expect(() => parseRouterOsClock('2026-02-30', '12:00:00')).toThrow(/out-of-range/);
    expect(() => parseRouterOsClock('2026-02-28', '25:00:00')).toThrow(/out-of-range/);
    expect(parseRouterOsVersion('7.18-rc1')).toMatchObject({
      major: 7,
      minor: 18,
      prereleaseKind: 'rc',
      prereleaseNum: 1,
    });
    expect(parseRouterOsVersion('7.19beta')).toMatchObject({
      major: 7,
      minor: 19,
      prereleaseKind: 'beta',
      prereleaseNum: 0,
    });
    expect(parseMultiLaneNumbers('-5.1,-5.4,-25.2,-5.8')).toEqual([-5.1, -5.4, -25.2, -5.8]);
    expect(parseMultiLaneNumbers(-4.5)).toEqual([-4.5]);
    expect(parseMultiLaneNumbers(null)).toEqual([]);
  });

  it('handles bridged PoE neighbors, isolates offline routers in fleet topology/upgrade, and reports PoE cycles + safety gate', async () => {
    const sw = await startMock({ identity: 'sw-poe' });
    sw.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'bridge-lan,ether1',
        identity: 'ap-remote',
        address: '10.10.0.50',
        'mac-address': 'AA:BB:CC:00:00:50',
      },
    ];
    const offlinePort = 1; // unreachable localhost port
    const invFile = path.join(makeTempDir('mcp-topo-p1-'), 'routers.yaml');
    fs.writeFileSync(
      invFile,
      [
        'routers:',
        `  - { router_id: sw-poe, name: sw-poe, host: "${sw.origin}", username: "${sw.username}", password_env: P_SW, role: ACCESS, tls_fingerprint_sha256: "${sw.fingerprintSha256}" }`,
        `  - { router_id: dead-rtr, name: dead-rtr, host: "https://127.0.0.1:${offlinePort}", username: "${sw.username}", password_env: P_SW, role: ACCESS, tls_fingerprint_sha256: "${sw.fingerprintSha256}" }`,
      ].join('\n'),
      { mode: 0o600 }
    );
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invFile,
      P_SW: sw.password,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    try {
      const topo = await getL2Topology(inv, reg, { include_poe: true });
      expect(topo.router_count).toBe(1);
      expect(topo.nodes[0]?.edges[0]?.poe_powered).toBe(true);
      expect(topo.unreachable_routers).toHaveLength(1);
      expect(topo.unreachable_routers?.[0]?.router_id).toBe('dead-rtr');

      const plan = await planPoeAwareUpgrade(inv, reg, {
        router_ids: ['sw-poe', 'sw-poe', 'dead-rtr'],
        safety_stop_threshold_percent: 25,
      });
      expect(plan.partial_plan).toBe(true);
      expect(plan.unreachable_routers).toHaveLength(1);
      expect((plan.routers as unknown[]).length).toBe(1);
      expect(plan.safety_gate).toMatchObject({
        threshold_percent: 25,
        halt_action: 'ABORT_NEXT_WAVES_IF_EXCEEDED',
      });
    } finally {
      await reg.closeAll();
    }
  });

  it('fixes L1 pre-slice anomaly filtering, renamed/QSFP/DAC SFP DDM, switch L3HW offload, and conntrack SYN floods', async () => {
    const srv = await startMock();
    // 35 interfaces where only port 35 has degraded speed & rx-error
    srv.state.tables.interface = Array.from({ length: 35 }, (_, idx) => ({
      '.id': `*${idx + 1}`,
      name: `ether${idx + 1}`,
      running: 'true',
      disabled: 'false',
      mtu: '1500',
      l2mtu: '1580',
      'link-downs': '0',
      'rx-drop': '0',
      'tx-drop': '0',
      'rx-error': idx === 34 ? '7' : '0',
      'tx-error': '0',
    }));
    srv.state.tables['interface/ethernet'] = [
      {
        '.id': '*1',
        name: 'UPLINK-ISP1',
        'default-name': 'sfp-sfpplus1',
        running: 'true',
        speed: '10Gbps',
      },
      {
        '.id': '*35',
        name: 'ether35',
        running: 'true',
        'auto-negotiation': 'no',
        speed: '100Mbps-full',
      },
    ];
    srv.state.tables['interface/ethernet/switch'] = [
      { '.id': '*1', name: 'switch1', 'l3-hw-offloading': 'true' },
    ];
    srv.state.tables['interface/ethernet/switch/port'] = [
      { '.id': '*1', name: 'ether1', 'l3-hw-offloading': 'true' },
      { '.id': '*2', name: 'ether2', 'l3-hw-offloading': 'true' },
    ];
    srv.state.singletons['ip/firewall/connection/tracking'] = {
      'total-entries': '500',
      'total-ip6-entries': '42',
      'max-entries': '65536',
    };
    srv.state.tables['ip/firewall/connection'] = [
      {
        '.id': '*1',
        'src-address': '198.51.100.77:55555',
        'dst-address': '203.0.113.10:80',
        'orig-packets': '2500',
        'repl-packets': '0',
      },
    ];
    const { reg, client } = makeRegistry(srv);
    try {
      const l1 = await inspectInterfacesAndL1(client, {
        only_anomalies: true,
        include_traffic_sample: false,
      });
      expect(l1.total_inspected).toBe(35);
      expect(l1.anomaly_count).toBe(1);
      expect(l1.interfaces[0]?.name).toBe('ether35');
      expect(l1.interfaces[0]?.anomalies).toContain('DEGRADED_SPEED:100Mbps-full');
      expect(l1.interfaces[0]?.anomalies).toContain('IO_ERRORS:rx=7,tx=0');

      const sfpRenamed = await checkSfpOpticalDdm(client);
      expect(sfpRenamed.readings[0]?.interface_name).toBe('UPLINK-ISP1');

      srv.forcedStatusByPath.set('interface/ethernet/monitor', 403);
      const sfp403 = await checkSfpOpticalDdm(client, 'UPLINK-ISP1');
      expect(sfp403.readings[0]?.reason).toBe('INSUFFICIENT_PERMISSIONS');
      srv.forcedStatusByPath.clear();

      srv.forcedStatusByPath.set('tool/profile', 403);
      const prof = await profileRouterPerformance(client, { include_profile: true });
      expect((prof.acceleration as Record<string, unknown>).l3hw_switch_enabled).toBe(true);
      expect((prof.acceleration as Record<string, unknown>).l3hw_offload_ports).toBe(2);
      expect((prof.profiler as Record<string, unknown>).skipped_reason).toBe(
        'PROFILER_UNAVAILABLE'
      );
      srv.forcedStatusByPath.clear();

      const anom = await detectTrafficAnomalies(client, { threshold_packets: 1000 });
      expect((anom.conntrack as Record<string, unknown>).total_ip6_entries).toBe(42);
      expect((anom.destination_spikes as { ip: string }[])[0]?.ip).toBe('203.0.113.10');

      srv.oversizedResponsePath = 'ip/firewall/connection/print';
      const huge = await detectTrafficAnomalies(client);
      expect(huge.sample_truncated_by_size_limit).toBe(true);
      srv.oversizedResponsePath = null;
    } finally {
      await reg.closeAll();
    }
  });

  it('fixes probes (MTU 1500, PPPoE egress, Torch 403 degradation, correlated logs), triage total BGP outage, passive inventory, ip/pool/used, singleton readonly query, and routing', async () => {
    const srv = await startMock();
    srv.state.tables['ip/route'] = [
      { '.id': '*1', 'dst-address': '0.0.0.0/0', 'immediate-gw': 'pppoe-out1', active: 'true' },
    ];
    srv.state.tables.log = [
      { '.id': '*1', topics: 'system,info', message: 'unrelated entry' },
      { '.id': '*2', topics: 'firewall,warning', message: 'drop to 203.0.113.55 on pppoe-out1' },
    ];
    srv.state.tables['routing/bgp/connection'] = [
      { '.id': '*1', name: 'up1', disabled: 'false' },
      { '.id': '*2', name: 'up2', disabled: 'false' },
    ];
    srv.state.tables['routing/bgp/session'] = [];
    srv.state.tables['queue/simple'] = Array.from({ length: 25 }, (_, i) => ({
      '.id': `*${i + 1}`,
      name: `q${i}`,
      dropped: '5/0',
    }));
    srv.state.tables['ip/pool/used'] = [
      { '.id': '*1', pool: 'dhcp_pool1', address: '10.10.0.100', info: 'AA:BB:CC:DD:EE:FF' },
    ];
    srv.state.tables['routing/route'] = [
      {
        '.id': '*1',
        'dst-address': '198.51.100.0/24',
        bgp: 'true',
        'bgp.communities': '65001:500',
        'belongs-to': 'bgp-peer-1',
      },
    ];
    srv.state.tables['routing/bgp/advertisements'] = [
      { '.id': '*1', dst: '203.0.113.0/24', peer: 'bgp-peer-1' },
    ];

    const { inv, reg, client } = makeRegistry(srv);
    try {
      srv.forcedStatusByPath.set('tool/torch', 403);
      const d360 = await run360Diagnostics(client, '203.0.113.55');
      expect(d360.resolved_egress_interface).toBe('pppoe-out1');
      expect((d360.mtu_probes as Record<string, unknown>).mtu_1500_df).toBeDefined();
      expect((d360.torch as Record<string, unknown>).unavailable_reason).toBeTruthy();
      expect(d360.log_correlation_mode).toBe('matched');
      expect(d360.correlated_logs).toHaveLength(1);
      srv.forcedStatusByPath.clear();

      const tr = await runLiveDiagnostic(client, {
        tool: 'traceroute',
        target: '1.1.1.1',
        count: 2,
      });
      expect(tr.hop_count).toBeGreaterThanOrEqual(1);

      const triage = await getRouterTriageSnapshot(client);
      expect(triage.alerts as string[]).toContain('BGP_PEERS_DOWN:2/2');
      expect(triage.qos_drops_count).toBe(25);
      expect(triage.qos_drops as unknown[]).toHaveLength(20);

      const passive = new FleetStatusCache().getPassiveSummary(inv);
      expect(passive[0]?.status).toBe('unknown');
      expect(passive[0]?.checked_at).toBeUndefined();

      const ipam = await inspectIspServices(client, 'ipam_pools');
      expect(ipam.pool_used_count).toBe(1);

      const singleton = await executeReadonlyQuery(client, { ros_path: 'system/identity' });
      expect(singleton.total_returned).toBe(1);

      const lg = await queryBgpLookingGlass(client, { prefix: '198.51.100.0/24' });
      expect(lg.total_returned).toBe(1);
      const lgAdv = await queryBgpLookingGlass(client, {
        query_type: 'advertised',
        prefix: '203.0.113.0/24',
        peer_session: 'bgp-peer-1',
      });
      expect(lgAdv.total_returned).toBe(1);

      srv.forcedStatusByPath.set('mpls/ldp/neighbor/print', 403);
      const deep = await inspectRoutingDeep(client);
      expect((deep.degraded_probes as { menu: string }[])[0]?.menu).toBe('mpls/ldp/neighbor');
    } finally {
      await reg.closeAll();
    }
  });

  it('enforces hardened CIS v7 rules (comma CIDRs, tls-version=any, ddns/smb auto, logging rule binding, BGP templates & output.filter-chain, OSPF simple, SNMP write-access, WiFi profiles)', async () => {
    const srv = await startMock({ version: '7.24beta1' });
    srv.state.tables.user = [
      { '.id': '*1', name: 'noc', disabled: 'false', address: '10.0.0.0/24,0.0.0.0/0' },
    ];
    srv.state.tables['ip/service'] = [
      {
        '.id': '*1',
        name: 'www-ssl',
        disabled: 'false',
        certificate: 'tls-cert',
        'tls-version': 'any',
        'available-from': '10.0.0.0/24',
      },
    ];
    srv.state.singletons['ip/cloud'] = { 'ddns-enabled': 'auto' };
    srv.state.singletons['ip/smb'] = { enabled: 'auto' };
    srv.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'info', action: 'memory', disabled: 'false' },
    ];
    srv.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'accept', disabled: 'false', dynamic: 'false' },
      { '.id': '*2', chain: 'input', action: 'drop', disabled: 'false', dynamic: 'false' },
      {
        '.id': '*3',
        chain: 'forward',
        action: 'drop',
        'connection-state': '!invalid',
        disabled: 'false',
        dynamic: 'false',
      },
    ];
    srv.state.tables['routing/bgp/template'] = [
      {
        '.id': '*1',
        name: 'isp-tpl',
        'use-bfd': 'true',
        'input.limit-process-routes-ipv4': '50000',
        'input.filter': 'in-isp',
        'output.filter-chain': 'out-isp',
      },
    ];
    srv.state.tables['routing/bgp/connection'] = [
      { '.id': '*1', name: 'peer1', disabled: 'false', templates: 'isp-tpl', 'tcp-md5-key': '' },
    ];
    srv.state.tables['routing/ospf/interface-template'] = [
      { '.id': '*1', interfaces: 'ether1', auth: 'simple', disabled: 'false' },
    ];
    srv.state.singletons.snmp = { enabled: 'true' };
    srv.state.tables['snmp/community'] = [
      {
        '.id': '*1',
        name: 'v3-rw',
        security: 'private',
        'write-access': 'true',
        addresses: '10.0.0.0/24',
      },
    ];
    srv.state.tables['interface/wifi/security'] = [
      {
        '.id': '*1',
        name: 'corp-sec',
        'authentication-types': 'wpa-psk,wpa2-psk',
        wps: 'disable',
        'management-protection': 'required',
        ft: 'false',
      },
    ];
    srv.state.tables['interface/wifi'] = [
      { '.id': '*1', name: 'wifi1', disabled: 'false', security: 'corp-sec' },
    ];

    const { reg, client } = makeRegistry(srv);
    try {
      const rep = await runCisAudit(client, 'all');
      const byId = (id: string) => rep.findings.find((f) => f.id === id)?.status;
      expect(byId('CIS-1.02')).toBe('FAIL');
      expect(byId('CIS-1.05')).toBe('FAIL');
      expect(byId('CIS-1.06')).toBe('PASS'); // 7.24beta1 recognizes available-from
      expect(byId('CIS-1.12')).toBe('FAIL');
      expect(byId('CIS-1.15')).toBe('FAIL'); // remote action unused by /system/logging
      expect(byId('CIS-1.16')).toBe('FAIL'); // shadowed by unscoped input accept
      expect(byId('CIS-2.05')).toBe('FAIL'); // explicit empty tcp-md5-key
      expect(byId('CIS-2.06')).toBe('PASS'); // inherited output.filter-chain from template
      expect(byId('CIS-2.07')).toBe('FAIL'); // OSPF simple auth rejected
      expect(byId('CIS-2.08')).toBe('FAIL'); // SNMP write-access=true rejected
      expect(byId('CIS-3.01')).toBe('FAIL'); // SMB auto rejected
      expect(byId('CIS-3.04')).toBe('FAIL'); // mixed wpa-psk,wpa2-psk via profile rejected
      expect(byId('CIS-3.05')).toBe('PASS'); // management-protection inherited from profile
      expect(byId('CIS-3.10')).toBe('FAIL'); // !invalid rejected
    } finally {
      await reg.closeAll();
    }
  });

  it('fixes configDiff ordering/4KiB-omitted/SNMP redaction, Confluence HTML docs stripping, and Safe Mode dotted keys/unset/408/429/disarm errors', async () => {
    const srv = await startMock();
    srv.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'accept', comment: 'rule-first' },
      { '.id': '*2', chain: 'input', action: 'drop', comment: 'rule-second' },
    ];
    const { inv, reg, client } = makeRegistry(srv, true);
    try {
      const snap1 = await captureReadonlyRestSnapshot(client);
      srv.state.tables['ip/firewall/filter'].reverse();
      const snap2 = await captureReadonlyRestSnapshot(client);
      expect(snap1).not.toBe(snap2);

      // Export file over 4KiB with omitted contents triggers TRUNCATED_4KIB_WARNING
      srv.state.tables.file = [];
      const origExport = srv.exportTruncate4k;
      srv.exportTruncate4k = true;
      const diffRes = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(diffRes.warnings as string[]).toContain('TRUNCATED_4KIB_WARNING');
      srv.exportTruncate4k = origExport;

      // Confluence HTML stripping + llms.txt parens + negative cache
      const html =
        '<!doctype html><html><head><style>body{color:red}</style></head><body><script>evil()</script><p>RouterOS &amp; BGP</p></body></html>';
      expect(extractReadableDocText(html)).toBe('RouterOS & BGP');
      const parsed = parseLlmsTxt(
        '## Routing\n- [BGP (v7)](https://manual.mikrotik.com/docs/spaces/ROS/pages/1/BGP+(v7)): Guide'
      );
      expect(parsed[0]?.url).toBe('https://manual.mikrotik.com/docs/spaces/ROS/pages/1/BGP+(v7)');
      const topic = await getMikrotikDocTopic(
        { doc_path_or_url: '/docs/spaces/ROS/pages/1/BGP' },
        () => Promise.resolve(new Response(html, { status: 200 }))
      );
      expect(topic.content).toBe('RouterOS & BGP');

      const docsCache = new DocsIndexCache();
      let docFetches = 0;
      const failDocFetch: typeof fetch = () => {
        docFetches += 1;
        return Promise.reject(new Error('offline'));
      };
      await searchMikrotikDocs(docsCache, { query: '  BGP  ' }, failDocFetch);
      await searchMikrotikDocs(docsCache, { query: 'OSPF' }, failDocFetch);
      expect(docFetches).toBe(1);

      // Safe Mode: dotted v7 key + unset on previously absent attribute + 408 preserves scheduler + disarm error wrapped
      srv.state.tables['routing/bgp/connection'] = [
        { '.id': '*9', name: 'peer1', disabled: 'false' },
      ];
      const plan = await prepareRollbackPlan(client, {
        rosPath: 'routing/bgp/connection/*9',
        httpMethod: 'PATCH',
        payload: { disabled: 'true', 'output.filter-chain': 'out-v7' },
        shortId: 'ab12cd34',
      });
      expect(plan.rollbackScript).toContain('disabled=no');
      expect(plan.rollbackScript).toContain('unset [find .id="*9"] output.filter-chain');

      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'PATCH',
          plan,
          shortId: 'ab12cd34',
          safemodeSeconds: 5,
        })
      ).rejects.toThrow(SafeModeError);

      srv.forcedStatusByPath.set('routing/bgp/connection/*9', 429);
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'PATCH',
          plan,
          shortId: 'rate4290',
          safemodeSeconds: 30,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
      expect(
        srv.state.tables['system/scheduler']?.some((s) => s.name === 'mcp-safemode-rate4290')
      ).toBe(true);
      srv.forcedStatusByPath.clear();

      // Multiple PPPoE sessions reported in reconnectPppoeSession
      srv.state.tables['ppp/active'] = [
        { '.id': '*1', name: 'user-dup', address: '100.64.0.1' },
        { '.id': '*2', name: 'user-dup', address: '100.64.0.2' },
      ];
      const planner = new MutationPlanner(inv, reg);
      const preview = await planner.reconnectPppoeSession({
        router_id: 'default',
        pppoe_username: 'user-dup',
        reason: 'stale session',
        confirm: false,
      });
      expect(preview.matching_sessions_count).toBe(2);
      expect(preview.additional_sessions_present).toBe(true);
    } finally {
      await reg.closeAll();
    }
  });

  it('covers QSFP multi-lane, Copper/DAC, L1 negotiated rate, 60-sample profile cap, IPv6 360/ICMP error ping, legacy wireless CIS, SNMP export redaction, and Safe Mode disarm failure', async () => {
    const srv = await startMock();
    // 1. QSFP multi-lane + Copper/DAC + L1 negotiated rate + 60-sample tool/profile
    srv.state.tables.interface = [
      { '.id': '*1', name: 'ether1', running: 'true', disabled: 'false', mtu: '1500' },
    ];
    srv.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether1', running: 'true', speed: '' },
    ];
    srv.customPostHandlers.set('interface/ethernet/monitor', (body) => {
      const num = typeof body.numbers === 'string' ? body.numbers : '';
      if (num === 'qsfp28-1') {
        return [
          {
            name: num,
            status: 'link-ok',
            'sfp-module-present': 'true',
            'sfp-rx-power': '-5.0,-5.1,-26.0,-5.2',
            'sfp-tx-power': '-2.0,-2.1,-2.2,-2.3',
            'sfp-tx-bias-current': '30,31,32,33',
          },
        ];
      }
      if (num === 'sfp-dac1') {
        return [{ name: num, status: 'link-ok', 'sfp-module-present': 'true' }];
      }
      return [{ name: num, status: 'link-ok', rate: '100Mbps-full' }];
    });
    srv.customPostHandlers.set('tool/profile', () =>
      Array.from({ length: 60 }, (_, i) => ({ name: `task-${i}`, usage: '1.0' }))
    );
    srv.customPostHandlers.set('ping', () => [
      { seq: '0', status: 'host unreachable', time: '2ms' },
      { seq: '1', time: '14ms' },
    ]);
    srv.customPostHandlers.set('tool/traceroute', () => [
      { hop: '1', address: '198.51.100.1', avg: '1ms' },
      { hop: '1', address: '198.51.100.1', avg: '1.2ms' },
      { hop: '2', address: '1.1.1.1', avg: '12ms' },
    ]);
    srv.state.tables['ipv6/route'] = [
      { '.id': '*1', 'dst-address': '::/0', gateway: 'wg0', active: 'true' },
    ];

    const { inv, reg, client } = makeRegistry(srv, true);
    try {
      const l1 = await inspectInterfacesAndL1(client, { include_traffic_sample: false });
      expect(l1.interfaces[0]?.speed).toBe('100Mbps-full');
      expect(l1.interfaces[0]?.anomalies).toContain('DEGRADED_SPEED:100Mbps-full');

      const qsfp = await checkSfpOpticalDdm(client, 'qsfp28-1');
      expect(qsfp.readings[0]?.semaphore).toBe('CRITICAL');
      expect(qsfp.readings[0]?.lanes_rx_power_dbm).toEqual([-5, -5.1, -26, -5.2]);

      const dac = await checkSfpOpticalDdm(client, 'sfp-dac1');
      expect(dac.readings[0]?.reason).toBe('COPPER_DAC_OR_NO_DDM');

      const prof = await profileRouterPerformance(client, { include_profile: true });
      const profiler = prof.profiler as { samples: unknown[]; samples_truncated?: boolean };
      expect(profiler.samples).toHaveLength(50);
      expect(profiler.samples_truncated).toBe(true);

      const pingRes = await runLiveDiagnostic(client, {
        tool: 'ping',
        target: '1.1.1.1',
        count: 2,
      });
      expect((pingRes.summary as { received: number }).received).toBe(1);

      const traceRes = await runLiveDiagnostic(client, {
        tool: 'traceroute',
        target: '1.1.1.1',
        count: 2,
      });
      expect(traceRes.hop_count).toBe(2);

      const d6 = await run360Diagnostics(client, '2001:db8::1');
      expect(d6.resolved_egress_interface).toBe('wg0');
      const torchReq = srv.requests.find((r) => r.path === 'tool/torch');
      expect(torchReq?.body).toMatchObject({ 'dst-address6': '2001:db8::1' });

      // 2. Legacy /interface/wireless CIS-3.04/3.05 fallback
      srv.state.tables['interface/wifi'] = [];
      srv.state.tables['interface/wireless'] = [
        {
          '.id': '*1',
          name: 'wlan1',
          disabled: 'false',
          'security-profile': 'corp',
          'wps-mode': 'disabled',
        },
      ];
      srv.state.tables['interface/wireless/security-profiles'] = [
        {
          '.id': '*1',
          name: 'corp',
          'authentication-types': 'wpa2-eap',
          'management-protection': 'required',
        },
      ];
      const legacyCis = await runCisAudit(client, 'corp');
      expect(legacyCis.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('PASS');
      expect(legacyCis.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');

      // 3. Export >4KiB omitted contents + SNMP community name redaction + serial number strip
      srv.customPostHandlers.set('export', (body) => {
        const fName = typeof body.file === 'string' ? body.file : 'export';
        srv.state.tables.file = [{ '.id': '*F99', name: `${fName}.rsc`, size: '8192' }];
        return [];
      });
      const omittedDiff = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(omittedDiff.warnings).toContain('EXPORT_CONTENTS_OMITTED_OVER_4KIB');

      srv.customPostHandlers.set('export', (body) => {
        const fName = typeof body.file === 'string' ? body.file : 'export';
        srv.state.tables.file = [
          {
            '.id': '*F98',
            name: `${fName}.rsc`,
            size: '180',
            contents:
              '# serial number = ABC123456\n/snmp community\nset [ find default=yes ] name=SecretCommStr1\nadd name="QuotedComm2" security=private\n',
          },
        ];
        return [];
      });
      const redactedDiff = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(String(redactedDiff.snapshot)).not.toContain('ABC123456');
      expect(String(redactedDiff.snapshot)).not.toContain('SecretCommStr1');
      expect(String(redactedDiff.snapshot)).not.toContain('QuotedComm2');

      // 4. Safe Mode blackhole bare-flag UPDATE rollback, invalid shortId, and disarm failure
      srv.state.tables['ip/route'] = [
        { '.id': '*7', 'dst-address': '192.0.2.0/24', blackhole: 'true' },
      ];
      const bhPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/route/*7',
        httpMethod: 'PATCH',
        payload: { blackhole: 'false' },
        shortId: 'bh123456',
      });
      expect(bhPlan.rollbackScript).toContain('blackhole');
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/firewall/address-list',
          httpMethod: 'PUT',
          payload: { list: 'test', address: '192.0.2.1' },
          shortId: 'bad id!',
        })
      ).rejects.toThrow(SafeModeError);

      srv.customPostHandlers.set('system/scheduler/add', () => ({ ret: '*S99' }));
      srv.forcedStatusByPath.set('system/scheduler/*S99', 500);
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'PATCH',
          plan: bhPlan,
          shortId: 'disarm01',
          safemodeSeconds: 30,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_DISARM_FAILED' });
      srv.forcedStatusByPath.clear();
      srv.customPostHandlers.clear();

      // 5. Triage degraded_probes & captureReadonlyRestSnapshot total failure
      srv.forcedStatusByPath.set('queue/tree/print', 500);
      const degradedTriage = await getRouterTriageSnapshot(client);
      expect(degradedTriage.degraded_probes).toContain('queue/tree');
      srv.forcedStatusByPath.clear();

      for (const m of [
        'system/identity',
        'interface/print',
        'ip/address/print',
        'ip/route/print',
        'ip/firewall/filter/print',
        'ip/firewall/nat/print',
        'ip/firewall/raw/print',
        'ip/service/print',
        'ip/dns',
        'system/ntp/client',
        'routing/bgp/connection/print',
        'routing/ospf/instance/print',
      ]) {
        srv.forcedStatusByPath.set(m, 500);
      }
      await expect(captureReadonlyRestSnapshot(client)).rejects.toThrow(
        /Failed to capture any REST configuration snapshot/
      );
    } finally {
      await reg.closeAll();
    }
  });

  it('covers remaining real-world degradation & fallback branches (singleton print obj, PoE monitor error, L1 rate fallback, CIS forward shadow & SNMP trap-target, conntrack 500, SFP 500, triage tracking 500, probes fallback)', async () => {
    const srv = await startMock();
    const { inv, reg, client } = makeRegistry(srv, true);
    try {
      // 1. Real RouterOS singleton POST /print returning plain object (not array) and empty {}
      srv.customPostHandlers.set('system/identity/print', () => ({ name: 'real-ros-singleton' }));
      const sgObj = await executeReadonlyQuery(client, { ros_path: 'system/identity' });
      expect(sgObj.total_returned).toBe(1);
      srv.customPostHandlers.set('system/identity/print', () => ({}));
      const sgEmpty = await executeReadonlyQuery(client, { ros_path: 'system/identity' });
      expect(sgEmpty.total_returned).toBe(0);
      srv.customPostHandlers.clear();

      // 2. Topology: empty PoE table + PoE monitor 500 graceful fallback + bracketed IPv6 self-loop
      srv.state.tables['interface/ethernet/poe'] = [];
      const topoEmptyPoe = await getL2Topology(inv, reg, { router_id: 'default' });
      expect(topoEmptyPoe.nodes[0]?.poe_supported).toBe(true);
      srv.state.tables['interface/ethernet/poe'] = [
        { '.id': '*1', name: 'ether1', 'poe-out-status': 'powered-on', 'poe-out-power': '8.5' },
      ];
      srv.forcedStatusByPath.set('interface/ethernet/poe/monitor', 500);
      const topoMonErr = await getL2Topology(inv, reg, { router_id: 'default' });
      expect(topoMonErr.nodes[0]?.edges[0]?.poe_powered).toBe(true);
      srv.forcedStatusByPath.clear();

      // 3. L1: ethernet/monitor 500 fallback + ethernet/print fallback
      srv.state.tables['interface/ethernet'] = [
        { '.id': '*1', name: 'ether1', running: 'true', speed: '' },
      ];
      srv.forcedStatusByPath.set('interface/ethernet/monitor', 500);
      const l1MonErr = await inspectInterfacesAndL1(client, {
        interface_names: ['ether1'],
        include_traffic_sample: false,
      });
      expect(l1MonErr.interfaces[0]?.speed).toBe('unknown');
      srv.forcedStatusByPath.clear();

      // 4. SFP 500 -> MONITOR_TIMEOUT_OR_ERROR and 404 -> UNSUPPORTED_ON_HARDWARE
      srv.forcedStatusByPath.set('interface/ethernet/monitor', 500);
      expect((await checkSfpOpticalDdm(client, 'sfp1')).readings[0]?.reason).toBe(
        'MONITOR_TIMEOUT_OR_ERROR'
      );
      srv.forcedStatusByPath.set('interface/ethernet/monitor', 404);
      expect((await checkSfpOpticalDdm(client, 'sfp1')).readings[0]?.reason).toBe(
        'UNSUPPORTED_ON_HARDWARE'
      );
      srv.forcedStatusByPath.clear();

      // 5. Conntrack non-size 500 rethrows; triage tracking 500 recorded in degraded_probes
      srv.forcedStatusByPath.set('ip/firewall/connection/print', 500);
      await expect(detectTrafficAnomalies(client)).rejects.toThrow();
      srv.forcedStatusByPath.clear();

      srv.forcedStatusByPath.set('ip/firewall/connection/tracking', 500);
      const trDeg = await getRouterTriageSnapshot(client);
      expect(trDeg.degraded_probes).toContain('ip/firewall/connection/tracking');
      srv.forcedStatusByPath.clear();

      // 6. Probes: empty routes + empty running interfaces -> resolved_egress_interface null + recent_fallback logs
      srv.state.tables['ip/route'] = [
        { '.id': '*1', 'dst-address': '0.0.0.0/0', 'immediate-gw': '192.0.2.1%', active: 'true' },
      ];
      srv.state.tables.interface = [];
      srv.state.tables.log = [{ '.id': '*1', topics: 'system,info', message: 'unrelated' }];
      const dNoIface = await run360Diagnostics(client, '198.51.100.99');
      expect(dNoIface.resolved_egress_interface).toBeNull();
      expect(dNoIface.log_correlation_mode).toBe('recent_fallback');

      // 7. CIS: forward invalid drop shadowed by unscoped accept + WiFi configuration profile + SNMP trap-target v3 + BGP IPv6 limit
      srv.state.tables['ip/firewall/filter'] = [
        { '.id': '*1', chain: 'forward', action: 'accept', disabled: 'false', dynamic: 'false' },
        {
          '.id': '*2',
          chain: 'forward',
          action: 'drop',
          'connection-state': 'invalid',
          disabled: 'false',
          dynamic: 'false',
        },
      ];
      srv.state.tables['interface/wifi/configuration'] = [
        { '.id': '*1', name: 'cfg1', security: 'sec1' },
      ];
      srv.state.tables['interface/wifi/security'] = [
        {
          '.id': '*1',
          name: 'sec1',
          'authentication-types': 'wpa3-psk',
          wps: 'disable',
          'management-protection': 'required',
          ft: 'false',
        },
      ];
      srv.state.tables['interface/wifi'] = [
        { '.id': '*1', name: 'wifi1', disabled: 'false', configuration: 'cfg1' },
      ];
      srv.state.singletons.snmp = {
        enabled: 'true',
        'trap-target': '10.10.0.50',
        'trap-version': '3',
      };
      srv.state.tables['snmp/community'] = [
        {
          '.id': '*1',
          name: 'ro-v3',
          security: 'private',
          'write-access': 'false',
          addresses: '10.10.0.0/24',
          'authentication-protocol': 'sha256',
          'encryption-protocol': 'aes-128',
        },
      ];
      srv.state.tables['routing/bgp/connection'] = [
        {
          '.id': '*1',
          name: 'v6-peer',
          disabled: 'false',
          'use-bfd': 'true',
          'input.limit-process-routes-ipv6': '10000',
          'input.filter': 'in6',
          'output.filter-chain': 'out6',
        },
      ];
      const cis = await runCisAudit(client, 'all');
      expect(cis.findings.find((f) => f.id === 'CIS-3.10')?.status).toBe('FAIL');
      expect(cis.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('PASS');
      expect(cis.findings.find((f) => f.id === 'CIS-2.08')?.status).toBe('PASS');
      expect(cis.findings.find((f) => f.id === 'CIS-2.05')?.status).toBe('WARN');

      // 8. Safe Mode: blackhole UPDATE when before lacks blackhole -> blackhole=no
      srv.state.tables['ip/route'] = [{ '.id': '*8', 'dst-address': '192.0.2.0/24' }];
      const bhUnsetPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/route/*8',
        httpMethod: 'PATCH',
        payload: { blackhole: 'true' },
        shortId: 'bhno0001',
      });
      expect(bhUnsetPlan.rollbackScript).toContain('blackhole=no');
    } finally {
      await reg.closeAll();
    }
  });
});
