// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync, spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { runCisAudit } from '../../src/services/cis/evaluator.js';
import { getRouterHealth } from '../../src/services/diagnostics/health.js';
import { inspectInterfacesAndL1 } from '../../src/services/diagnostics/l1.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import {
  startTcpSyslogCollector,
  startUdpSyslogCollector,
} from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const CLI_DIST = path.resolve('dist/cli.js');
const tempDirs: string[] = [];
const closables: { close(): Promise<void> | void }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeEs256Jwt(payload: Record<string, unknown>, privateKey: crypto.KeyObject): string {
  const header = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .sign('sha256', Buffer.from(`${header}.${body}`, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64url');
  return `${header}.${body}.${sig}`;
}

function runDistCli(args: readonly string[], envOverrides: NodeJS.ProcessEnv = {}) {
  return spawnSync(process.execPath, [CLI_DIST, ...args], {
    encoding: 'utf8',
    timeout: 15_000,
    env: { ...process.env, ...envOverrides },
  });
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

describe('Wave 3 Real-World Suites, All 29/10/6 SDK Sweep, Spawned CLI, HTTP Drain/JWT, UDP+TCP Syslog & Capture Parity (REQ-312..REQ-313)', () => {
  it('REQ-312: spawns compiled dist/cli.js across all 9 subcommands, secret-flag exit 2, empty export-compliance exit 1, and PTY QA-CLI-TTY-01', () => {
    const fakeHome = makeTempDir('w3-cli-home-');
    const fakeWork = makeTempDir('w3-cli-work-');
    const baseEnv: NodeJS.ProcessEnv = {
      HOME: fakeHome,
      MIKROTIK_OFFLINE: 'true',
      MIKROTIK_HOST: '',
      MIKROTIK_INVENTORY_FILE: '',
    };

    // 1. Secret flags -> exit 2
    const secretFlag = runDistCli(['serve', '--password', 'should-reject'], baseEnv);
    expect(secretFlag.status).toBe(2);

    // 2. completion bash / zsh / fish
    for (const shell of ['bash', 'zsh', 'fish']) {
      const comp = runDistCli(['completion', shell], baseEnv);
      expect(comp.status).toBe(0);
      expect(comp.stdout).toContain('export-compliance');
    }

    // 3. init-inventory writes atomic 0600 YAML
    const invPath = path.join(fakeWork, 'routers.yaml');
    const initRes = runDistCli(['init-inventory', '--output', invPath], baseEnv);
    expect(initRes.status).toBe(0);
    expect(fs.statSync(invPath).mode & 0o777).toBe(0o600);

    // 4. install-skill + mcp-config + uninstall
    const skillRes = runDistCli(['install-skill', '--target', 'claude'], baseEnv);
    expect(skillRes.status).toBe(0);
    expect(
      fs.existsSync(path.join(fakeHome, '.claude', 'skills', 'mikrotik-noc-operator', 'SKILL.md'))
    ).toBe(true);

    const cfgRes = runDistCli(['mcp-config', '--client', 'claude-code', '--dry-run'], baseEnv);
    expect(cfgRes.status).toBe(0);
    expect(cfgRes.stdout).toContain('mikrotik-rest');

    const uninstRes = runDistCli(['uninstall', '--client', 'claude-code', '--no-backup'], baseEnv);
    expect(uninstRes.status).toBe(0);

    // 5. doctor --offline & upgrade --offline --dry-run
    const docRes = runDistCli(['doctor', '--offline'], baseEnv);
    expect(docRes.status).toBe(0);
    expect(docRes.stdout).toContain('Doctor Report');
    expect(docRes.stdout).toContain('skipped_offline');

    const upgRes = runDistCli(['upgrade', '--offline', '--dry-run', '--target', 'claude'], baseEnv);
    expect(upgRes.status).toBe(0);

    // 6. export-compliance --fail-on-critical on empty inventory -> exit 1
    const expEmpty = runDistCli(['export-compliance', '--fail-on-critical', '--offline'], baseEnv);
    expect(expEmpty.status).toBe(1);

    // 7. Real PTY QA-CLI-TTY-01 check (via util-linux `script`, or compiled dist/cli.js TTY fallback)
    const whichScript = spawnSync('sh', ['-c', 'command -v script'], { encoding: 'utf8' });
    if (whichScript.status === 0) {
      const ptyRes = execFileSync(
        'script',
        ['-qec', `${process.execPath} ${CLI_DIST}`, '/dev/null'],
        {
          encoding: 'utf8',
          timeout: 5_000,
          env: { ...process.env, ...baseEnv },
        }
      );
      expect(ptyRes).toContain('Usage:');
      expect(ptyRes).toContain('serve');
    } else {
      const ttyScript = [
        "import { pathToFileURL } from 'node:url';",
        "Object.defineProperty(process.stdin, 'isTTY', { value: true, configurable: true });",
        "Object.defineProperty(process.stdout, 'isTTY', { value: true, configurable: true });",
        'const mod = await import(pathToFileURL(process.env.CLI_DIST_PATH).href);',
        'await mod.runDirectCliEntrypoint([]);',
      ].join('\n');
      const ttyFallback = spawnSync(process.execPath, ['--input-type=module', '-e', ttyScript], {
        encoding: 'utf8',
        timeout: 5_000,
        env: { ...process.env, ...baseEnv, CLI_DIST_PATH: CLI_DIST },
      });
      expect(ttyFallback.status).toBe(0);
      expect(ttyFallback.stdout).toContain('Usage:');
      expect(ttyFallback.stdout).toContain('serve');
    }
  });

  it('REQ-312: drains in-flight HTTP request cleanly on shutdown, rejects expired/nbf ES256 JWT (401) & untrusted Origin (403), and binds IPv6 [::1]', async () => {
    const mock = new MockRouterOsServer({ version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);

    const keyPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pubKeyDir = makeTempDir('w3-jwt-pub-');
    const pubKeyPath = path.join(pubKeyDir, 'jwt-pub.pem');
    fs.writeFileSync(
      pubKeyPath,
      keyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      { mode: 0o600 }
    );
    const nowSec = Math.floor(Date.now() / 1000);
    const jwtIssuer = 'https://idp.noc.example';
    const jwtAudience = 'mcp-mikrotik-rest';
    const validJwt = makeEs256Jwt(
      {
        iss: jwtIssuer,
        aud: jwtAudience,
        sub: 'w3-ops',
        role: 'admin',
        scope: 'mikrotik:read mikrotik:audit mikrotik:mutate',
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
      keyPair.privateKey
    );
    const expiredJwt = makeEs256Jwt(
      {
        iss: jwtIssuer,
        aud: jwtAudience,
        sub: 'w3-ops',
        role: 'viewer',
        scope: 'mikrotik:read',
        iat: nowSec - 300,
        exp: nowSec - 120,
      },
      keyPair.privateKey
    );
    const futureNbfJwt = makeEs256Jwt(
      {
        iss: jwtIssuer,
        aud: jwtAudience,
        sub: 'w3-ops',
        role: 'viewer',
        scope: 'mikrotik:read',
        nbf: nowSec + 180,
        exp: nowSec + 600,
      },
      keyPair.privateKey
    );

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'w3-edge',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_OFFLINE: 'true',
      MCP_HTTP_HOST: '::1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_JWT_PUBKEY_PATH: pubKeyPath,
      MCP_HTTP_JWT_ISSUER: jwtIssuer,
      MCP_HTTP_JWT_AUDIENCE: jwtAudience,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true, httpPort: 0 }), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    const base = `http://[::1]:${srv.port}`;

    try {
      // 1. Expired JWT & future nbf JWT both rejected with 401 + Bearer challenge
      for (const badJwt of [expiredJwt, futureNbfJwt]) {
        const res = await fetch(`${base}/mcp`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${badJwt}`,
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
          },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        });
        expect(res.status).toBe(401);
        expect(res.headers.get('www-authenticate')).toContain('Bearer');
        await res.text();
      }

      // 2. Untrusted Origin rejected with 403
      const badOrigin = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          origin: 'https://evil-attacker.example',
          authorization: `Bearer ${validJwt}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      });
      expect(badOrigin.status).toBe(403);
      await badOrigin.text();

      // 3. In-flight HTTP request completes cleanly when server.close() drain starts mid-flight
      mock.forcedDelayByPath.set('system/resource', 250);
      const inFlight = fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${validJwt}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'w3-edge' } },
        }),
      });
      await new Promise((r) => setTimeout(r, 60));
      const closePromise = srv.close();
      const resp = await inFlight;
      expect(resp.status).toBe(200);
      const body = await resp.text();
      expect(body).toContain('7.18.2');
      await closePromise;
    } finally {
      mock.forcedDelayByPath.clear();
      await bundle.close();
    }
  });

  it('REQ-312: sweeps ALL 29 MCP tools, ALL 10 SOP prompts, and ALL 6 resources over real SDK InMemoryTransport', async () => {
    const mock = new MockRouterOsServer({ version: '7.18.2 (stable)' });
    mock.state.tables['interface/ethernet/monitor'] = [];
    mock.state.tables['system/package'] = [
      { '.id': '*1', name: 'routeros', version: '7.18.2', disabled: 'false' },
    ];
    mock.state.tables['ip/ipsec/profile'] = [];
    mock.state.tables['ip/ipsec/proposal'] = [];
    mock.state.tables['ip/ipsec/peer'] = [];
    mock.state.tables['ip/ipsec/policy'] = [];
    mock.state.tables['interface/wireguard/peers'] = [];
    mock.state.tables['tool/netwatch'] = [];
    mock.state.tables['routing/rpki/session'] = [];
    mock.state.tables['routing/bgp/evpn'] = [];
    mock.state.tables.container = [];
    await mock.start();
    closables.push(mock);

    const tmpDir = makeTempDir('w3-sdk-sweep-');
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'sweep-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_OFFLINE: 'false',
      MIKROTIK_BASELINES_DIR: tmpDir,
    };
    const mockDocsFetch: typeof fetch = async (input) => {
      let url: string;
      if (typeof input === 'string') {
        url = input;
      } else if (input instanceof URL) {
        url = input.toString();
      } else {
        url = input.url;
      }
      if (url.endsWith('/llms.txt')) {
        return new Response(
          '- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP): RouterOS v7 BGP guide\n',
          { status: 200, headers: { 'content-type': 'text/plain' } }
        );
      }
      return new Response(
        '<!doctype html><html><head><title>BGP</title></head><body><header>Nav</header><main><p>RouterOS v7 BGP routing reference.</p></main></body></html>',
        { status: 200, headers: { 'content-type': 'text/html' } }
      );
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, { externalFetchFn: mockDocsFetch });
    const server = bundle.createMcpServer({ transportMode: 'stdio' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'w3-sweep', version: '3.0.0' }, { capabilities: {} });
    closables.push({
      close: async () => {
        await Promise.all([client.close(), server.close(), bundle.close()]);
      },
    });

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const [listedTools, listedPrompts, listedResources] = await Promise.all([
      client.listTools(),
      client.listPrompts(),
      client.listResources(),
    ]);
    expect(listedTools.tools).toHaveLength(30);
    expect(listedPrompts.prompts).toHaveLength(10);
    expect(listedResources.resources).toHaveLength(6);

    // Sweep all 6 resources
    for (const res of listedResources.resources) {
      const read = await client.readResource({ uri: res.uri });
      expect(read.contents.length).toBeGreaterThan(0);
    }

    // Sweep all 10 SOP prompts
    const promptArgs: Record<string, Record<string, string>> = {
      sop_router_health_and_triage: { router_id: 'sweep-r1' },
      sop_wan_routing_bgp_ospf_instability: { router_id: 'sweep-r1' },
      sop_security_cis_audit_and_drift: { router_id: 'sweep-r1' },
      sop_safe_change_plan_and_safemode: { router_id: 'sweep-r1', change_goal: 'Add NTP' },
      sop_topology_l2_and_poe_upgrade_plan: { router_id: 'sweep-r1' },
      sop_cve_and_log_incident_response: { router_id: 'sweep-r1' },
      sop_mikrotik_docs_grounding: { topic_query: 'bgp' },
      sop_cpu_saturation_triage: { router_id: 'sweep-r1' },
      sop_cgnat_conntrack_exhaustion: { router_id: 'sweep-r1' },
      sop_radius_pppoe_and_mpls_diagnostics: { router_id: 'sweep-r1' },
    };
    for (const pr of listedPrompts.prompts) {
      const got = await client.getPrompt({
        name: pr.name,
        arguments: promptArgs[pr.name] ?? { router_id: 'sweep-r1' },
      });
      expect(got.messages.length).toBeGreaterThan(0);
    }

    // Sweep all 29 tools (25 RO + 4 Mut)
    const planRes = await client.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'sweep-r1',
        ros_path: 'ip/firewall/address-list',
        http_method: 'PUT',
        payload: { list: 'w3-sweep', address: '198.51.100.77' },
        justification: 'Wave 3 SDK 29-tool sweep',
      },
    });
    const planSc = planRes.structuredContent as { proposal_id: string; confirmation_code: string };
    expect(planRes.isError).not.toBe(true);
    expect(planRes.structuredContent).toBeDefined();
    expect(planSc.proposal_id).toBeTruthy();

    const cisRes = await client.callTool({
      name: 'mikrotik_run_cis_audit',
      arguments: { router_id: 'sweep-r1', profile: 'all' },
    });
    expect(cisRes.isError).not.toBe(true);
    expect(cisRes.structuredContent).toBeDefined();

    const toolCalls: readonly (readonly [string, Record<string, unknown>])[] = [
      ['mikrotik_list_routers', {}],
      ['mikrotik_get_router_health', { router_id: 'sweep-r1' }],
      ['mikrotik_check_sfp_optical_ddm', { router_id: 'sweep-r1' }],
      ['mikrotik_inspect_interfaces_and_l1', { router_id: 'sweep-r1' }],
      ['mikrotik_get_l2_topology', { router_id: 'sweep-r1' }],
      ['mikrotik_query_readonly', { router_id: 'sweep-r1', ros_path: 'ip/address' }],
      ['mikrotik_inspect_routing_bgp_ospf', { router_id: 'sweep-r1' }],
      ['mikrotik_query_bgp_looking_glass', { router_id: 'sweep-r1' }],
      ['mikrotik_inspect_routing_deep', { router_id: 'sweep-r1' }],
      ['mikrotik_run_live_diagnostic', { router_id: 'sweep-r1', tool: 'ping', target: '1.1.1.1' }],
      ['mikrotik_run_360_diagnostics', { router_id: 'sweep-r1', target_ip: '1.1.1.1' }],
      ['mikrotik_profile_router_performance', { router_id: 'sweep-r1' }],
      ['mikrotik_detect_traffic_anomalies', { router_id: 'sweep-r1' }],
      ['mikrotik_inspect_isp_services', { router_id: 'sweep-r1', scope: 'ppp_bras' }],
      ['mikrotik_get_router_logs', { router_id: 'sweep-r1' }],
      ['mikrotik_inspect_menu_schema', { router_id: 'sweep-r1', menu_path: 'ip/service' }],
      ['mikrotik_inspect_modern_v7', { router_id: 'sweep-r1', domain: 'certificates' }],
      ['mikrotik_check_fleet_cves', { router_id: 'sweep-r1', offline_only: true }],
      ['mikrotik_router_triage_snapshot', { router_id: 'sweep-r1' }],
      [
        'mikrotik_diff_config',
        {
          router_id: 'sweep-r1',
          baseline_file_path: 'sweep-r1.rsc',
          save_golden_snapshot: true,
          source: 'rest_snapshot',
        },
      ],
      ['mikrotik_search_docs', { query: 'bgp' }],
      [
        'mikrotik_get_doc_topic',
        { doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP' },
      ],
      [
        'mikrotik_export_compliance_sarif',
        { router_id: 'sweep-r1', format: 'sarif', offline_cve_only: true },
      ],
      ['mikrotik_plan_poe_aware_upgrade', { router_ids: ['sweep-r1'] }],
      [
        'mikrotik_plan_maintenance_waves',
        {
          router_ids: ['sweep-r1'],
          window_start_utc: '2026-12-31T22:00:00Z',
          window_duration_minutes: 60,
        },
      ],
      [
        'mikrotik_apply_planned_change',
        {
          proposal_id: planSc.proposal_id,
          confirmation_code: planSc.confirmation_code,
          dry_run: true,
        },
      ],
      [
        'mikrotik_reconnect_pppoe_session',
        { router_id: 'sweep-r1', pppoe_username: 'cust-pppoe-01', reason: 'Wave 3 SDK sweep' },
      ],
      [
        'mikrotik_plan_cis_remediation',
        { router_id: 'sweep-r1', profile: 'base', justification: 'Wave 3 SDK sweep' },
      ],
    ];

    const calledSet = new Set<string>(['mikrotik_plan_network_change', 'mikrotik_run_cis_audit']);
    for (const [name, args] of toolCalls) {
      calledSet.add(name);
      const res = await client.callTool({ name, arguments: args });
      expect(res.isError).not.toBe(true);
      expect(res.structuredContent).toBeDefined();
      expect((res.content as unknown[]).length).toBeGreaterThan(0);
      expect(JSON.stringify(res)).not.toContain(mock.password);
    }
    expect(calledSet.size).toBe(30);

    // Real >5 MiB conntrack response over MCP SDK passes outputSchema validation with warning & preserved IPv6 row
    mock.state.tables['ipv6/firewall/connection'] = [
      {
        'src-address': '[2001:db8::50]:44321',
        'dst-address': '[2001:db8::1]:443',
        protocol: 'tcp',
        'orig-packets': '10',
        'repl-packets': '10',
      },
    ];
    mock.customPostHandlers.set('ip/firewall/connection/print', () => [
      {
        'src-address': '10.0.0.1:1234',
        'dst-address': '10.0.0.2:443',
        protocol: 'tcp',
        pad: 'x'.repeat(5 * 1024 * 1024 + 4096),
      },
    ]);
    const truncRes = await client.callTool({
      name: 'mikrotik_detect_traffic_anomalies',
      arguments: { router_id: 'sweep-r1' },
    });
    mock.customPostHandlers.delete('ip/firewall/connection/print');
    expect(truncRes.isError).not.toBe(true);
    const truncSc = truncRes.structuredContent as Record<string, unknown>;
    expect(truncSc.sample_truncated_by_size_limit).toBe(true);
    expect(truncSc.warning).toBe('CONNTRACK_TRUNCATED_OVER_5MIB_UNDER_LOAD');
    expect(truncSc.sample_size).toBe(1);
  });

  it('REQ-312: delivers real UDP and TCP syslog packets from OR rules while blocking broken multi-severity AND rules', async () => {
    const mock = new MockRouterOsServer({ version: '7.18.2 (stable)' });
    mock.state.tables['system/logging/action'] = [];
    mock.state.tables['system/logging'] = [];
    await mock.start();
    closables.push(mock);

    const udpCollector = await startUdpSyslogCollector();
    closables.push(udpCollector);

    const tcpCollector = await startTcpSyslogCollector();
    closables.push(tcpCollector);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'syslog-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);
    const planner = new MutationPlanner(inv, bundle.ctx.clients);
    closables.push({ close: () => planner.close() });

    const planned = (await planner.planNetworkChange({
      router_id: 'syslog-r1',
      blueprint: {
        name: 'remote_syslog_siem',
        params: {
          action_name: 'siemor',
          remote_address: '198.51.100.55',
          remote_port: 514,
          topics: ['critical', 'error', 'account'],
          bsd_syslog: true,
        },
      },
      justification: 'Real UDP & TCP OR syslog delivery test',
    })) as { proposal_id: string; confirmation_code: string };

    await planner.applyPlannedChange({
      proposal_id: planned.proposal_id,
      confirmation_code: planned.confirmation_code,
      safemode_seconds: 60,
    });

    // Real UDP delivery (RFC3164)
    mock.setSyslogSinkOverride({ host: '127.0.0.1', port: udpCollector.port, protocol: 'udp' });
    await mock.emitSyslogEvent('critical,system', 'power supply failure');
    const udpReceived = await udpCollector.waitForCount(1, 2_000);
    expect(udpReceived).toHaveLength(1);
    expect(udpReceived[0]).toContain('power supply failure');

    // Real TCP delivery (RFC5424)
    const action = mock.state.tables['system/logging/action'].find((a) => a.name === 'siemor')!;
    action['remote-log-format'] = 'default';
    delete action['syslog-time-format'];
    mock.setSyslogSinkOverride({ host: '127.0.0.1', port: tcpCollector.port, protocol: 'tcp' });
    await mock.emitSyslogEvent('account,info', 'user login succeeded');
    const tcpReceived = await tcpCollector.waitForCount(1, 2_000);
    expect(tcpReceived).toHaveLength(1);
    expect(tcpReceived[0]).toContain('user login succeeded');

    // Broken single multi-severity AND rule delivers 0 packets on 'critical,system' while matching all 3 delivers sentinel
    mock.state.tables['system/logging'] = [
      { '.id': '*9', action: 'siemor', topics: 'critical,error,account', disabled: 'false' },
    ];
    await mock.emitSyslogEvent('critical,system', 'should not match broken AND rule');
    await mock.emitSyslogEvent('critical,error,account', 'sentinel all three topics');
    const afterAnd = await tcpCollector.waitForCount(2, 2_000);
    expect(afterAnd).toHaveLength(2);
    expect(afterAnd[1]).toContain('sentinel all three topics');
    expect(afterAnd.join('\n')).not.toContain('should not match broken AND rule');
  });

  it('REQ-312: validates expanded chr-7.18.2-nominal.json capture directly against MockRouterOsServer, getRouterHealth, runCisAudit, L1 & ConsoleSchemaInspector', async () => {
    const capturePath = path.resolve('tests/fixtures/routeros-v7-captures/chr-7.18.2-nominal.json');
    const capture = JSON.parse(fs.readFileSync(capturePath, 'utf8')) as {
      routeros_version: string;
      sanitized: boolean;
      endpoints: Record<string, unknown>;
    };
    expect(capture.sanitized).toBe(true);
    expect(capture.routeros_version).toBe('7.18.2 (stable)');

    const mock = new MockRouterOsServer({ chrMode: true, version: capture.routeros_version });
    for (const [ep, payload] of Object.entries(capture.endpoints)) {
      const clean = ep.replace(/^\/rest\//, '');
      if (clean === 'console/inspect') {
        mock.customPostHandlers.set('console/inspect', () => payload);
      } else if (Array.isArray(payload)) {
        mock.state.tables[clean] = payload as Record<string, unknown>[];
      } else if (typeof payload === 'object' && payload !== null) {
        mock.state.singletons[clean] = payload as Record<string, unknown>;
      }
    }
    await mock.start();
    closables.push(mock);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'chr-cap',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);
    const client = bundle.ctx.clients.getClient('chr-cap');

    const health = await getRouterHealth(client);
    expect(health.identity).toBe('lab-chr-edge-01');
    expect(health.routeros_version).toBe('7.18.2 (stable)');

    const cis = await runCisAudit(client, 'all');
    expect(cis.summary.total).toBe(36);
    expect(cis.summary.fail_closed).toBe(0);
    expect(cis.score).toBe(100);

    const l1 = await inspectInterfacesAndL1(client);
    expect(l1.total).toBe(1);
    expect(l1.interfaces[0]?.name).toBe('ether1');

    const inspector = new ConsoleSchemaInspector();
    const schema = await inspector.inspectMenu(client, 'ip/service', capture.routeros_version);
    expect(schema.attributes).toContain('address');
  });
});
