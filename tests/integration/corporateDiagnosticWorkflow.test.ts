// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { stringify as stringifyYaml } from 'yaml';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { REDACTED_VALUE } from '../../src/security/redactor.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

interface ToolCallOutcome {
  readonly ok: boolean;
  readonly code?: number;
  readonly data: Record<string, unknown> | null;
  readonly rawText: string;
}

async function invokeTool(
  client: Client,
  name: string,
  args: Record<string, unknown>
): Promise<ToolCallOutcome> {
  try {
    const res = await client.callTool({ name, arguments: args });
    const rawText = (res.content as { text?: string }[] | undefined)?.[0]?.text ?? '';
    const data =
      (res.structuredContent as Record<string, unknown> | undefined) ??
      (rawText ? (JSON.parse(rawText) as Record<string, unknown>) : null);
    return { ok: !res.isError, data, rawText };
  } catch (err) {
    const mcpErr = err as { code?: number; message?: string };
    return {
      ok: false,
      ...(typeof mcpErr.code === 'number' ? { code: mcpErr.code } : {}),
      data: null,
      rawText: mcpErr.message ?? String(err),
    };
  }
}

function buildFleetYaml(
  dir: string,
  hq: MockRouterOsServer,
  caps: MockRouterOsServer
): { readonly yamlPath: string; readonly env: NodeJS.ProcessEnv } {
  const yamlPath = path.join(dir, 'corp-fleet.yaml');
  const content = stringifyYaml({
    routers: [
      {
        router_id: 'corp-hq',
        name: 'Corporate HQ Core',
        host: `https://${hq.host}`,
        port: hq.port,
        username: hq.username,
        password_env: 'CORP_TEST_PASS_HQ',
        role: 'CORP',
        allow_writes: false,
        tls_fingerprint_sha256: hq.fingerprintSha256,
        tags: ['hq', 'corp', 'wan'],
      },
      {
        router_id: 'caps-wifi',
        name: 'Corporate WiFi CAPsMAN',
        host: `https://${caps.host}`,
        port: caps.port,
        username: caps.username,
        password_env: 'CORP_TEST_PASS_CAPS',
        role: 'CAPSMAN',
        allow_writes: false,
        tls_fingerprint_sha256: caps.fingerprintSha256,
        tags: ['hq', 'wifi'],
      },
    ],
  });
  fs.writeFileSync(yamlPath, content, { mode: 0o600 });
  fs.chmodSync(yamlPath, 0o600);
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_INVENTORY_FILE: yamlPath,
    CORP_TEST_PASS_HQ: hq.password,
    CORP_TEST_PASS_CAPS: caps.password,
    MIKROTIK_ENABLE_MUTATIONS: 'false',
  };
  return { yamlPath, env };
}

async function openMcpClient(env: NodeJS.ProcessEnv) {
  const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true }), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const server = bundle.createMcpServer();
  const [cTx, sTx] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'corp-workflow-test', version: '1.0.0' });
  await Promise.all([server.connect(sTx), client.connect(cTx)]);
  return { bundle, client };
}

describe('Corporate Network Diagnostic Workflow Regression Suite', () => {
  let tmpDir: string;
  let hq: MockRouterOsServer;
  let caps: MockRouterOsServer;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-corp-workflow-'));
    fs.chmodSync(tmpDir, 0o700);
    hq = new MockRouterOsServer({
      identity: 'corp-hq.internal',
      version: '7.21.5 (long-term)',
      password: 'HqCorpUltraSecret!2026',
      chrMode: true,
    });
    caps = new MockRouterOsServer({
      identity: 'caps-wifi.internal',
      version: '7.25.2',
      password: 'CapsCorpUltraSecret!2026',
      boardName: 'CHR',
      chrMode: false,
    });
    await Promise.all([hq.start(), caps.start()]);
  });

  afterAll(async () => {
    await Promise.all([hq.close(), caps.close()]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('correlates multi-layer corporate faults across triage, L1, L2 self-loop filter, IPAM/VLAN, WireGuard, CAPsMAN, and Conntrack without false positives', async () => {
    // Inject realistic multi-layer corporate incident faults on corp-hq
    const wgSecretKey = 'SuperSecretWireGuardPrivKey0123456789ABCDEF=';
    hq.state.singletons['system/resource'] = {
      ...hq.state.singletons['system/resource'],
      'cpu-load': '88',
      'total-memory': '268435456',
      'free-memory': '42000000', // ~84.35% used
    };
    hq.state.tables['interface'] = [
      {
        '.id': '*1',
        name: 'ether1-wan',
        running: 'true',
        disabled: 'false',
        mtu: '1500',
        l2mtu: '1592',
        'link-downs': '3',
        'rx-drop': '12',
        'tx-drop': '0',
      },
      {
        '.id': '*2',
        name: 'ether2-lan',
        running: 'true',
        disabled: 'false',
        mtu: '1500',
        l2mtu: '1592',
        'link-downs': '0',
        'rx-drop': '0',
        'tx-drop': '0',
      },
    ];
    hq.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether1-wan', speed: '100Mbps', 'rx-fcs-error': '42' },
      { '.id': '*2', name: 'ether2-lan', speed: '1Gbps', 'rx-fcs-error': '0' },
    ];
    hq.state.tables['routing/bgp/session'] = [
      { '.id': '*1', name: 'isp-primary', established: 'true' },
      { '.id': '*2', name: 'isp-backup', established: 'false' },
    ];
    hq.state.tables['routing/ospf/neighbor'] = [
      { '.id': '*1', address: '10.10.0.2', state: 'Init' },
    ];
    hq.state.tables['routing/bfd/session'] = [
      { '.id': '*1', 'remote-address': '10.10.0.2', state: 'down' },
    ];
    hq.state.tables['queue/simple'] = [
      { '.id': '*1', name: 'voip-branch', dropped: '14/0', disabled: 'false' },
    ];
    hq.state.tables['log'] = [
      {
        '.id': '*0',
        time: '2026-12-06 08:00:01',
        topics: 'system,error,critical',
        message: 'router was rebooted without proper shutdown',
      },
    ];
    // Self-loop MNDP neighbor (same identity + host IP) + legitimate neighbor caps-wifi
    hq.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether2-lan',
        identity: 'corp-hq.internal',
        address: hq.host,
        'mac-address': '50:00:00:01:00:00',
        board: 'CHR',
      },
      {
        '.id': '*2',
        interface: 'ether2-lan',
        identity: 'caps-wifi.internal',
        address: '10.250.3.40',
        'mac-address': '50:00:00:13:00:00',
        board: 'CHR',
      },
    ];
    // Corporate DHCP servers, networks, pools, bridge VLANs, and WireGuard + peers
    hq.state.tables['ip/dhcp-server'] = [
      {
        '.id': '*1',
        name: 'dhcp-pcs',
        interface: 'bridge-corp',
        'address-pool': 'pool-pcs',
        disabled: 'false',
        invalid: 'false',
      },
      {
        '.id': '*2',
        name: 'dhcp-aps',
        interface: 'vlan20-aps',
        'address-pool': 'pool-aps',
        disabled: 'false',
        invalid: 'true',
      },
    ];
    hq.state.tables['ip/dhcp-server/network'] = [
      {
        '.id': '*1',
        address: '192.168.10.0/24',
        gateway: '192.168.10.1',
        'dns-server': '192.168.10.1',
      },
    ];
    hq.state.tables['interface/bridge'] = [
      {
        '.id': '*1',
        name: 'bridge-corp',
        'vlan-filtering': 'true',
        'dhcp-snooping': 'false',
      },
    ];
    hq.state.tables['interface/bridge/vlan'] = [
      {
        '.id': '*1',
        bridge: 'bridge-corp',
        'vlan-ids': '20',
        tagged: 'bridge-corp,ether2-lan',
      },
    ];
    hq.state.tables['interface/wireguard'] = [
      {
        '.id': '*A',
        name: 'wg-branch-vpn',
        'listen-port': '51820',
        'private-key': wgSecretKey,
        'public-key': 'PubKeyCorpHqAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        running: 'true',
      },
    ];
    hq.state.tables['interface/wireguard/peers'] = [
      {
        '.id': '*B',
        interface: 'wg-branch-vpn',
        'public-key': 'PubKeyBranchBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        'allowed-address': '10.99.0.0/24',
        'last-handshake': '3m10s',
        rx: '4096',
        tx: '2048',
      },
    ];
    // Conntrack: high utilization + broadcast 0.0.0.0/255.255.255.255 noise + real unicast spike
    hq.state.singletons['ip/firewall/connection/tracking'] = {
      'total-entries': '60000',
      'max-entries': '70000',
    };
    hq.state.tables['ip/firewall/connection'] = [
      {
        'src-address': '0.0.0.0:68',
        'dst-address': '255.255.255.255:67',
        protocol: 'udp',
        'orig-packets': '9500',
        'repl-packets': '0',
      },
      {
        'src-address': '10.20.30.99:55123',
        'dst-address': '198.51.100.50:443',
        protocol: 'tcp',
        'orig-packets': '4200',
        'repl-packets': '1800',
      },
    ];

    // CAPsMAN controller with zero local WiFi radios but active CAPsMAN + remote CAP + client
    caps.state.tables['interface/wifi'] = [];
    caps.state.singletons['interface/wifi/capsman'] = {
      enabled: 'yes',
      interfaces: 'ether2',
      'generated-certificate': 'WiFi-CAPsMAN-TEST',
    };
    caps.state.tables['interface/wifi/capsman/remote-cap'] = [
      { '.id': '*1', identity: 'ap-floor-1', address: '192.168.20.11', state: 'running' },
    ];
    caps.state.tables['interface/wifi/registration-table'] = [
      { '.id': '*1', interface: 'cap-wifi1', 'mac-address': 'AA:BB:CC:DD:EE:01', signal: '-61' },
    ];

    const { env } = buildFleetYaml(tmpDir, hq, caps);
    const { bundle, client } = await openMcpClient(env);
    const capturedOutputs: string[] = [];

    try {
      // Stage 1: Fleet discovery
      const fleet = await invokeTool(client, 'mikrotik_list_routers', {});
      expect(fleet.ok).toBe(true);
      capturedOutputs.push(fleet.rawText);
      expect(fleet.data?.total).toBe(2);

      // Stage 2: Triage snapshot surfaces all active alerts + total_inspected > anomaly_count
      const triage = await invokeTool(client, 'mikrotik_router_triage_snapshot', {
        router_id: 'corp-hq',
      });
      expect(triage.ok).toBe(true);
      capturedOutputs.push(triage.rawText);
      const alerts = triage.data?.alerts as string[];
      expect(alerts.some((a) => a.startsWith('HIGH_CPU_LOAD:'))).toBe(true);
      expect(alerts.some((a) => a.startsWith('HIGH_MEMORY_USAGE:'))).toBe(true);
      expect(alerts.some((a) => a.startsWith('CONNTRACK_SATURATION:'))).toBe(true);
      expect(alerts).toContain('BGP_PEERS_DOWN:1/2');
      expect(alerts).toContain('OSPF_NEIGHBORS_NOT_FULL:1/1');
      expect(alerts).toContain('BFD_SESSIONS_DOWN:1/1');
      expect(alerts).toContain('L1_ANOMALIES:1');
      expect(alerts).toContain('QOS_DROPS:1');
      expect(alerts).toContain('UNCLEAN_REBOOT_DETECTED');
      expect(alerts).toContain('CRITICAL_LOGS:1');
      const l1 = triage.data?.l1_anomalies as Record<string, unknown>;
      expect(l1.total_inspected).toBe(2);
      expect(l1.anomaly_count).toBe(1);
      expect(l1.total).toBe(1);

      // Stage 3: L2 topology eliminates self-loop while retaining caps-wifi
      const topo = await invokeTool(client, 'mikrotik_get_l2_topology', {
        router_id: 'corp-hq',
        include_poe: true,
      });
      expect(topo.ok).toBe(true);
      capturedOutputs.push(topo.rawText);
      const hqNode = (topo.data?.nodes as Record<string, unknown>[])[0]!;
      const edges = hqNode.edges as Record<string, unknown>[];
      expect(edges).toHaveLength(1);
      expect(edges[0]?.neighbor_identity).toBe('caps-wifi.internal');

      // Stage 4: Corporate IPAM (dhcp_servers + dhcp_networks), Switching (bridge_vlans), SD-WAN (wireguard_peers), CAPsMAN (wifi_rf)
      const ipam = await invokeTool(client, 'mikrotik_inspect_isp_services', {
        router_id: 'corp-hq',
        scope: 'ipam_pools',
      });
      expect(ipam.ok).toBe(true);
      capturedOutputs.push(ipam.rawText);
      expect(ipam.data?.dhcp_servers as unknown[]).toHaveLength(2);
      expect(ipam.data?.dhcp_networks as unknown[]).toHaveLength(1);

      const switching = await invokeTool(client, 'mikrotik_inspect_isp_services', {
        router_id: 'corp-hq',
        scope: 'switching_rogue_dhcp',
      });
      expect(switching.ok).toBe(true);
      capturedOutputs.push(switching.rawText);
      expect(switching.data?.bridge_vlans as unknown[]).toHaveLength(1);

      const sdwan = await invokeTool(client, 'mikrotik_inspect_isp_services', {
        router_id: 'corp-hq',
        scope: 'sdwan_tunnels',
      });
      expect(sdwan.ok).toBe(true);
      capturedOutputs.push(sdwan.rawText);
      const wgIfaces = sdwan.data?.wireguard_interfaces as Record<string, unknown>[];
      expect(wgIfaces[0]?.['private-key']).toBe(REDACTED_VALUE);
      expect(sdwan.data?.wireguard_peers as unknown[]).toHaveLength(1);

      const wifi = await invokeTool(client, 'mikrotik_inspect_isp_services', {
        router_id: 'caps-wifi',
        scope: 'wifi_rf',
      });
      expect(wifi.ok).toBe(true);
      capturedOutputs.push(wifi.rawText);
      expect(wifi.data?.supported).toBe(true);
      expect((wifi.data?.capsman as Record<string, unknown>)?.enabled).toBe('yes');
      expect(wifi.data?.remote_caps as unknown[]).toHaveLength(1);
      expect(wifi.data?.registration_table as unknown[]).toHaveLength(1);

      // Stage 5: Traffic anomalies filters 0.0.0.0/255.255.255.255 noise and detects real unicast spike
      const anom = await invokeTool(client, 'mikrotik_detect_traffic_anomalies', {
        router_id: 'corp-hq',
      });
      expect(anom.ok).toBe(true);
      capturedOutputs.push(anom.rawText);
      expect(anom.data?.ignored_broadcast_entries).toBe(1);
      const spikes = anom.data?.source_spikes as { ip: string }[];
      expect(spikes.map((s) => s.ip)).toEqual(['10.20.30.99']);

      // Zero secret leakage invariant across the entire diagnostic session
      const allOutput = capturedOutputs.join('\n');
      expect(allOutput).not.toContain(hq.password);
      expect(allOutput).not.toContain(caps.password);
      expect(allOutput).not.toContain(wgSecretKey);
    } finally {
      await client.close();
      await bundle.close();
    }
  });

  it('detects corporate VPN/WAN PMTUD MTU blackhole in mikrotik_run_360_diagnostics and clears on healthy path', async () => {
    const { env } = buildFleetYaml(tmpDir, hq, caps);
    const { bundle, client } = await openMcpClient(env);
    try {
      hq.pingDropSizeThreshold = 1400;
      const blackhole = await invokeTool(client, 'mikrotik_run_360_diagnostics', {
        router_id: 'corp-hq',
        target_ip: '198.51.100.10',
      });
      expect(blackhole.ok).toBe(true);
      expect(blackhole.data?.mtu_blackhole_detected).toBe(true);
      const probes = blackhole.data?.mtu_probes as Record<string, Record<string, number>>;
      expect(probes.mtu_64?.packet_loss_pct).toBe(0);
      expect(probes.mtu_1472_df?.packet_loss_pct).toBe(100);

      hq.pingDropSizeThreshold = null;
      const healthy = await invokeTool(client, 'mikrotik_run_360_diagnostics', {
        router_id: 'corp-hq',
        target_ip: '198.51.100.10',
      });
      expect(healthy.ok).toBe(true);
      expect(healthy.data?.mtu_blackhole_detected).toBe(false);
    } finally {
      hq.pingDropSizeThreshold = null;
      await client.close();
      await bundle.close();
    }
  });

  it('fails closed on HTTP 403 RBAC errors during corporate CIS audit without silently passing restricted checks', async () => {
    const { env } = buildFleetYaml(tmpDir, hq, caps);
    const { bundle, client } = await openMcpClient(env);
    try {
      hq.forcedStatusByPath.set('user/print', 403);
      const cis = await invokeTool(client, 'mikrotik_run_cis_audit', {
        router_id: 'corp-hq',
        profile: 'all',
      });
      expect(cis.ok).toBe(true);
      const summary = cis.data?.summary as Record<string, number>;
      expect(summary.fail_closed).toBeGreaterThanOrEqual(2);
      const findings = cis.data?.findings as { id: string; status: string }[];
      expect(findings.find((f) => f.id === 'CIS-1.01')?.status).toBe('FAIL_CLOSED');
      expect(findings.find((f) => f.id === 'CIS-3.01')?.status).toBe('PASS');
    } finally {
      hq.forcedStatusByPath.delete('user/print');
      await client.close();
      await bundle.close();
    }
  });

  it('survives a partial corporate branch outage cleanly during fleet discovery and CVE correlation', async () => {
    const offlineBranch = new MockRouterOsServer({ identity: 'branch-down' });
    await offlineBranch.start();
    const deadPort = offlineBranch.port;
    const deadFp = offlineBranch.fingerprintSha256;
    await offlineBranch.close();

    const yamlPath = path.join(tmpDir, 'partial-outage.yaml');
    fs.writeFileSync(
      yamlPath,
      stringifyYaml({
        routers: [
          {
            router_id: 'corp-hq',
            name: 'HQ Online',
            host: `https://${hq.host}`,
            port: hq.port,
            username: hq.username,
            password_env: 'CORP_TEST_PASS_HQ',
            role: 'CORP',
            allow_writes: false,
            tls_fingerprint_sha256: hq.fingerprintSha256,
          },
          {
            router_id: 'branch-down',
            name: 'Branch Offline',
            host: 'https://127.0.0.1',
            port: deadPort,
            username: 'mcp_cis',
            password_env: 'CORP_TEST_PASS_CAPS',
            role: 'ACCESS',
            allow_writes: false,
            tls_fingerprint_sha256: deadFp,
          },
        ],
      }),
      { mode: 0o600 }
    );
    fs.chmodSync(yamlPath, 0o600);
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: yamlPath,
      CORP_TEST_PASS_HQ: hq.password,
      CORP_TEST_PASS_CAPS: caps.password,
      MIKROTIK_ENABLE_MUTATIONS: 'false',
    };
    const { bundle, client } = await openMcpClient(env);
    try {
      const list = await invokeTool(client, 'mikrotik_list_routers', {});
      expect(list.ok).toBe(true);
      const items = list.data?.routers as { router_id: string; status: string }[];
      expect(items.find((r) => r.router_id === 'corp-hq')?.status).toBe('online');
      expect(items.find((r) => r.router_id === 'branch-down')?.status).toBe('offline');

      const cves = await invokeTool(client, 'mikrotik_check_fleet_cves', { offline_only: true });
      expect(cves.ok).toBe(true);
      const cveRouters = cves.data?.routers as { router_id: string; error?: string }[];
      expect(cveRouters.find((r) => r.router_id === 'corp-hq')?.error).toBeUndefined();
      expect(cveRouters.find((r) => r.router_id === 'branch-down')?.error).toBeTruthy();
    } finally {
      await client.close();
      await bundle.close();
    }
  });

  it('rejects mistyped user/LLM diagnostic params with -32602 and blocks mutations and secret-leaking WireGuard commands in read-only mode', async () => {
    const { env } = buildFleetYaml(tmpDir, hq, caps);
    const { bundle, client } = await openMcpClient(env);
    try {
      const badCalls: [string, Record<string, unknown>][] = [
        ['mikrotik_list_routers', { include_health: true }],
        ['mikrotik_inspect_interfaces_and_l1', { router_id: 'corp-hq', sample_traffic: true }],
        ['mikrotik_run_360_diagnostics', { router_id: 'corp-hq', target: '10.0.0.1' }],
        ['mikrotik_check_fleet_cves', { offline_seed_only: true }],
      ];
      for (const [tool, args] of badCalls) {
        const res = await invokeTool(client, tool, args);
        expect(res.ok).toBe(false);
        expect(res.code).toBe(-32602);
      }

      const wgLeakBlocked = await invokeTool(client, 'mikrotik_query_readonly', {
        router_id: 'corp-hq',
        ros_path: 'interface/wireguard/peers/show-client-config',
      });
      expect(wgLeakBlocked.ok).toBe(false);

      const writeBlocked = await invokeTool(client, 'mikrotik_plan_network_change', {
        router_id: 'corp-hq',
        ros_path: 'ip/firewall/address-list',
        http_method: 'PUT',
        payload: { list: 'BLOCK', address: '203.0.113.5' },
        justification: 'Must be blocked in read-only diagnostic mode',
      });
      expect(writeBlocked.ok).toBe(false);
    } finally {
      await client.close();
      await bundle.close();
    }
  });

  it('reports zero false triage alerts and zero traffic spikes on a clean healthy corporate router', async () => {
    const clean = new MockRouterOsServer({
      identity: 'corp-clean.internal',
      version: '7.21.5 (long-term)',
      chrMode: true,
    });
    await clean.start();
    try {
      clean.state.singletons['system/resource'] = {
        ...clean.state.singletons['system/resource'],
        'cpu-load': '12',
        'total-memory': '1073741824',
        'free-memory': '750000000',
      };
      clean.state.tables['interface'] = [
        {
          '.id': '*1',
          name: 'ether1',
          running: 'true',
          disabled: 'false',
          mtu: '1500',
          l2mtu: '1592',
          'link-downs': '0',
          'rx-drop': '0',
          'tx-drop': '0',
        },
      ];
      clean.state.tables['interface/ethernet'] = [
        { '.id': '*1', name: 'ether1', speed: '1Gbps', 'rx-fcs-error': '0' },
      ];
      clean.state.tables['routing/bgp/session'] = [
        { '.id': '*1', name: 'isp-up', established: 'true' },
      ];
      clean.state.tables['routing/ospf/neighbor'] = [
        { '.id': '*1', address: '10.0.0.2', state: 'Full' },
      ];
      clean.state.tables['routing/bfd/session'] = [
        { '.id': '*1', 'remote-address': '10.0.0.2', state: 'up' },
      ];
      clean.state.tables['queue/simple'] = [
        { '.id': '*1', name: 'corp-q', dropped: '0/0', disabled: 'false' },
      ];
      clean.state.tables['log'] = [
        { '.id': '*1', time: '2026-12-06 09:00:00', topics: 'system,info', message: 'all ok' },
      ];
      clean.state.singletons['ip/firewall/connection/tracking'] = {
        'total-entries': '50',
        'max-entries': '70000',
      };
      clean.state.tables['ip/firewall/connection'] = [
        {
          'src-address': '192.168.10.20:51234',
          'dst-address': '1.1.1.1:443',
          protocol: 'tcp',
          'orig-packets': '15',
          'repl-packets': '12',
        },
      ];

      const env: NodeJS.ProcessEnv = {
        MIKROTIK_HOST: clean.origin,
        MIKROTIK_USERNAME: clean.username,
        MIKROTIK_PASSWORD: clean.password,
        MIKROTIK_ROUTER_ID: 'corp-clean',
        MIKROTIK_TLS_FINGERPRINT_SHA256: clean.fingerprintSha256,
        MIKROTIK_ENABLE_MUTATIONS: 'false',
      };
      const { bundle, client } = await openMcpClient(env);
      try {
        const triage = await invokeTool(client, 'mikrotik_router_triage_snapshot', {
          router_id: 'corp-clean',
        });
        expect(triage.ok).toBe(true);
        expect(triage.data?.alerts).toEqual([]);
        expect((triage.data?.l1_anomalies as Record<string, unknown>)?.total_inspected).toBe(1);

        const anom = await invokeTool(client, 'mikrotik_detect_traffic_anomalies', {
          router_id: 'corp-clean',
        });
        expect(anom.ok).toBe(true);
        expect(anom.data?.source_spikes).toEqual([]);
        expect(anom.data?.destination_spikes).toEqual([]);
      } finally {
        await client.close();
        await bundle.close();
      }
    } finally {
      await clean.close();
    }
  });
});
