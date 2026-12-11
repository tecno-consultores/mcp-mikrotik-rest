// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { CLI_COMMAND_CATALOG } from '../../src/cli/commandCatalog.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import {
  parseExportComplianceArgs,
  runExportComplianceCli,
} from '../../src/cli/exportCompliance.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { TOOL_OUTPUT_SCHEMAS, getToolOutputSchema } from '../../src/mcp/outputSchemas.js';
import {
  MIKROTIK_RESOURCES,
  RESOURCE_URI_UI_CIS_SCORECARD,
  RESOURCE_URI_UI_TOPOLOGY,
} from '../../src/mcp/resources.js';
import {
  TOOLSET_PROFILES,
  getRequiredScopesForTool,
  isToolAllowedInProfile,
} from '../../src/mcp/toolProfiles.js';
import {
  ALL_TOOL_SPECS,
  MUTATION_TOOL_NAMES,
  READONLY_TOOL_SPECS,
  listExposedTools,
} from '../../src/mcp/tools.js';
import {
  WIDGET_CSP_POLICY,
  escapeHtml,
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../src/mcp/uiWidgets.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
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

function buildEnv(
  mock: MockRouterOsServer,
  enableMutations: boolean,
  extra: NodeJS.ProcessEnv = {}
): NodeJS.ProcessEnv {
  return {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'edge-01',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: enableMutations ? 'true' : 'false',
    ...extra,
  };
}

describe('MCP Protocol 2026: 29 Tools, outputSchemas, Profiles, Anti-XSS Widgets, Doctor Certs & CLI export-compliance', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'mcp2026-edge-01' });
    const in120Days = new Date(Date.now() + 120 * 86_400_000).toISOString();
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'router-tls',
        'common-name': 'edge-01.isp.local',
        issuer: 'CorpCA',
        'invalid-after': in120Days,
        expired: 'false',
        revoked: 'false',
        trusted: 'true',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    mock.state.tables['interface/wireguard/peers'] = [
      {
        '.id': '*W1',
        name: 'branch-peer',
        interface: 'wg0',
        'public-key': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        'allowed-address': '10.200.1.0/24',
        'last-handshake': '30s',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/ipsec/profile'] = [
      {
        '.id': '*P1',
        name: 'strong-ike2',
        'hash-algorithm': 'sha256',
        'enc-algorithm': 'aes-256',
        'dh-group': 'modp2048',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/ipsec/proposal'] = [
      {
        '.id': '*PR1',
        name: 'strong-prop',
        'auth-algorithms': 'sha256',
        'enc-algorithms': 'aes-256-gcm',
        'pfs-group': 'modp2048',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/ipsec/peer'] = [
      {
        '.id': '*PE1',
        name: 'hq-vpn',
        address: '203.0.113.50/32',
        'exchange-mode': 'ike2',
        disabled: 'false',
      },
    ];
    mock.state.tables['ip/ipsec/identity'] = [];
    mock.state.tables.container = [];
    mock.state.singletons['container/config'] = { 'registry-url': 'https://registry-1.docker.io' };
    mock.state.tables['tool/netwatch'] = [
      { '.id': '*NW1', name: 'gw-check', host: '1.1.1.1', type: 'icmp', status: 'up' },
    ];
    mock.state.tables['routing/bgp/evpn'] = [];
    mock.state.tables['routing/rpki'] = [];
    mock.customPostHandlers.set('console/inspect', (body) => {
      if (body.request === 'syntax') {
        return [{ symbol: 'servers', 'symbol-type': 'arg' }];
      }
      return [{ name: 'set', 'node-type': 'cmd' }];
    });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  it('registers exactly 29 tools (25 read-only + 4 mutation), 6 resources, 9 CLI commands, and strict outputSchemas', () => {
    expect(READONLY_TOOL_SPECS).toHaveLength(25);
    expect(ALL_TOOL_SPECS).toHaveLength(29);
    expect(MUTATION_TOOL_NAMES.size).toBe(4);
    expect(MIKROTIK_RESOURCES).toHaveLength(6);
    expect(CLI_COMMAND_CATALOG).toHaveLength(9);

    for (const spec of ALL_TOOL_SPECS) {
      const schema = getToolOutputSchema(spec.name);
      expect(schema.type).toBe('object');
      expect(schema.properties).toBeDefined();
      expect(spec.definition.outputSchema).toEqual(TOOL_OUTPUT_SCHEMAS[spec.name]);
      expect(spec.definition.annotations).toBeDefined();
      expect(TOOLSET_PROFILES.full.has(spec.name)).toBe(true);
    }
    expect(() => getToolOutputSchema('mikrotik_does_not_exist')).toThrow(/Missing outputSchema/);
    expect(getRequiredScopesForTool('mikrotik_export_compliance_sarif')).toEqual([
      'mikrotik:audit',
    ]);
    expect(getRequiredScopesForTool('mikrotik_plan_cis_remediation')).toEqual([
      'mikrotik:audit',
      'mikrotik:mutate',
    ]);
    expect(getRequiredScopesForTool('mikrotik_inspect_menu_schema')).toEqual(['mikrotik:read']);
  });

  it('invokes new v1.3.0 tools and extended input schemas via real MCP SDK Client with AJV outputSchema validation', async () => {
    const workDir = makeTempDir('mcp-2026-tools-');
    const baselinesDir = path.join(workDir, 'baselines');
    fs.mkdirSync(baselinesDir, { recursive: true });
    const sarifOut = path.join(baselinesDir, 'fleet.sarif');
    const bundleOut = path.join(baselinesDir, 'rosgrid.json');

    // Prepare signed Ed25519 baseline + SHA-256 verification
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubKeyPath = path.join(workDir, 'baseline-pub.pem');
    fs.writeFileSync(pubKeyPath, publicKey.export({ type: 'spki', format: 'pem' }), {
      mode: 0o600,
    });
    const baselinePath = path.join(baselinesDir, 'edge-01.rsc');
    const baselineBytes = Buffer.from('/system/identity\nset name=old-id\n', 'utf8');
    fs.writeFileSync(baselinePath, baselineBytes, { mode: 0o600 });
    const baselineSha256 = crypto.createHash('sha256').update(baselineBytes).digest('hex');
    const sig = crypto.sign(null, baselineBytes, privateKey);
    fs.writeFileSync(`${baselinePath}.sig`, sig.toString('base64'), { mode: 0o600 });

    const env = buildEnv(mock, true, {
      MIKROTIK_BASELINES_DIR: baselinesDir,
      MIKROTIK_BASELINE_PUBKEY_PATH: pubKeyPath,
    });
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, {
      externalFetchFn: async () => new Response('# Docs', { status: 200 }),
    });
    const server = bundle.createMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'mcp2026-client', version: '1.3.0' });
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      // Calling listTools caches AJV outputSchema validators inside the MCP SDK Client!
      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(29);
      for (const tool of listed.tools) {
        expect(tool.outputSchema?.type).toBe('object');
      }

      // 1. mikrotik_list_routers includes live circuit_breaker state
      const listRes = await client.callTool({ name: 'mikrotik_list_routers', arguments: {} });
      const listedRouters = (
        listRes.structuredContent as { routers: { circuit_breaker: { state: string } }[] }
      ).routers;
      expect(listedRouters[0]?.circuit_breaker.state).toBe('CLOSED');

      // 2. mikrotik_query_readonly supports offset & compact
      const queryRes = await client.callTool({
        name: 'mikrotik_query_readonly',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'ip/address',
          offset: 1,
          limit: 5,
          compact: true,
        },
      });
      const querySc = queryRes.structuredContent as {
        offset: number;
        compact: boolean;
        total_available: number;
      };
      expect(querySc.offset).toBe(1);
      expect(querySc.compact).toBe(true);
      expect(querySc.total_available).toBe(2);

      // 3. mikrotik_inspect_menu_schema (live console/inspect + static fallback on 403)
      const schemaRes = await client.callTool({
        name: 'mikrotik_inspect_menu_schema',
        arguments: { router_id: 'edge-01', menu_path: 'ip/dns' },
      });
      expect((schemaRes.structuredContent as { source: string }).source).toBe(
        'live_console_inspect'
      );

      // 4. mikrotik_inspect_modern_v7 across all 6 domains
      for (const domain of [
        'certificates',
        'wireguard_vpn',
        'ipsec_ikev2',
        'containers',
        'netwatch_v7',
        'bgp_evpn_rpki',
      ] as const) {
        const modRes = await client.callTool({
          name: 'mikrotik_inspect_modern_v7',
          arguments: { router_id: 'edge-01', domain },
        });
        expect((modRes.structuredContent as { status: string }).status).toBe('OK');
      }

      // 5. mikrotik_diff_config with expected_baseline_sha256 + Ed25519 pubkey + save_golden_snapshot
      const diffRes = await client.callTool({
        name: 'mikrotik_diff_config',
        arguments: {
          router_id: 'edge-01',
          baseline_file_path: 'edge-01.rsc',
          expected_baseline_sha256: baselineSha256,
        },
      });
      const diffSc = diffRes.structuredContent as {
        baseline_integrity: { sha256_verified: boolean; signature_verified: boolean };
      };
      expect(diffSc.baseline_integrity.sha256_verified).toBe(true);
      expect(diffSc.baseline_integrity.signature_verified).toBe(true);

      const saveRes = await client.callTool({
        name: 'mikrotik_diff_config',
        arguments: {
          router_id: 'edge-01',
          baseline_file_path: 'captured.rsc',
          save_golden_snapshot: true,
          write_sha256_sidecar: true,
        },
      });
      const saveSc = saveRes.structuredContent as { golden_snapshot_saved: boolean };
      expect(saveSc.golden_snapshot_saved).toBe(true);
      expect(fs.existsSync(path.join(baselinesDir, 'captured.rsc.sha256'))).toBe(true);

      // 6. mikrotik_export_compliance_sarif (both sarif & rosgrid-bundle + 0600 file)
      const sarifRes = await client.callTool({
        name: 'mikrotik_export_compliance_sarif',
        arguments: { format: 'sarif', output_file: sarifOut, offline_cve_only: true },
      });
      const sarifSc = sarifRes.structuredContent as {
        format: string;
        schema_version: string;
        written_path: string;
      };
      expect(sarifSc.format).toBe('sarif');
      expect(sarifSc.schema_version).toBe('2.1.0');
      expect(fs.statSync(sarifOut).mode & 0o777).toBe(0o600);

      const bundleRes = await client.callTool({
        name: 'mikrotik_export_compliance_sarif',
        arguments: {
          format: 'rosgrid-bundle',
          router_id: 'edge-01',
          output_file: bundleOut,
          offline_cve_only: true,
        },
      });
      expect((bundleRes.structuredContent as { format: string }).format).toBe('rosgrid-bundle');
      expect(fs.statSync(bundleOut).mode & 0o777).toBe(0o600);

      // 7. mikrotik_plan_network_change multi-step & blueprint + verify_ping_target
      const multiRes = await client.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-01',
          steps: [
            {
              ros_path: 'ip/firewall/address-list',
              http_method: 'PUT',
              payload: { list: 'TEST_MULTI', address: '198.51.100.77' },
            },
            {
              ros_path: 'ip/dns/set',
              http_method: 'POST',
              payload: { servers: '1.1.1.1,9.9.9.9' },
            },
          ],
          justification: 'Multi-step Safe Mode test',
          verify_ping_target: '1.1.1.1',
        },
      });
      const multiSc = multiRes.structuredContent as { plan_mode: string; steps_count: number };
      expect(multiSc.plan_mode).toBe('multi_step');
      expect(multiSc.steps_count).toBe(2);

      const bpRes = await client.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-01',
          blueprint: {
            name: 'dns_static_record',
            params: { name: 'router.internal', address: '10.10.0.1' },
          },
          justification: 'Blueprint test',
        },
      });
      const bpSc = bpRes.structuredContent as { blueprint: string };
      expect(bpSc.blueprint).toBe('dns_static_record');

      // Invalid plan mode returns JSON-RPC InvalidParams (-32602)
      await expect(
        client.callTool({
          name: 'mikrotik_plan_network_change',
          arguments: { router_id: 'edge-01', justification: 'missing mode' },
        })
      ).rejects.toThrow(/planning mode/i);

      // 8. mikrotik_plan_cis_remediation (both NO_ACTIONABLE_STEPS and PLANNED)
      const cisClean = await client.callTool({
        name: 'mikrotik_plan_cis_remediation',
        arguments: { router_id: 'edge-01', profile: 'base' },
      });
      expect((cisClean.structuredContent as { status: string }).status).toBe('NO_ACTIONABLE_STEPS');

      // Introduce a CIS failure (enable telnet) so remediation produces actionable steps
      const telnetRow = mock.state.tables['ip/service']!.find((r) => r.name === 'telnet')!;
      telnetRow.disabled = 'false';
      try {
        const cisRem = await client.callTool({
          name: 'mikrotik_plan_cis_remediation',
          arguments: {
            router_id: 'edge-01',
            profile: 'base',
            max_steps: 5,
            justification: 'Auto-remediate telnet',
          },
        });
        const remSc = cisRem.structuredContent as {
          status: string;
          actionable_steps_count: number;
          proposal_id?: string;
        };
        expect(remSc.status).toBe('PLANNED');
        expect(remSc.actionable_steps_count).toBeGreaterThanOrEqual(1);
        expect(remSc.proposal_id).toBeDefined();
      } finally {
        telnetRow.disabled = 'true';
      }
    } finally {
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('enforces MIKROTIK_TOOLSET_PROFILE filtering in tools/list and fail-closed blocking in tools/call', async () => {
    expect(isToolAllowedInProfile('mikrotik_run_cis_audit', 'secops-audit')).toBe(true);
    expect(isToolAllowedInProfile('mikrotik_run_cis_audit', 'noc-l1')).toBe(false);
    expect(isToolAllowedInProfile('mikrotik_inspect_routing_bgp_ospf', 'core-routing')).toBe(true);
    expect(isToolAllowedInProfile('mikrotik_inspect_isp_services', 'isp-bras')).toBe(true);
    expect(listExposedTools(false)).toHaveLength(25);
    expect(listExposedTools(true)).toHaveLength(29);

    const env = buildEnv(mock, true, { MIKROTIK_TOOLSET_PROFILE: 'noc-l1' });
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const server = bundle.createMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'profile-client', version: '1.0.0' });
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      const toolsRes = await client.listTools();
      const names = toolsRes.tools.map((t) => t.name);
      expect(names).toContain('mikrotik_get_router_health');
      expect(names).not.toContain('mikrotik_run_cis_audit');
      expect(names).not.toContain('mikrotik_plan_network_change');

      await expect(
        client.callTool({
          name: 'mikrotik_run_cis_audit',
          arguments: { router_id: 'edge-01' },
        })
      ).rejects.toThrow(/not enabled in active toolset profile 'noc-l1'/);
    } finally {
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('escapes all XSS payloads in mikrotik://ui/topology-l2 and mikrotik://ui/cis-scorecard with strict CSP', async () => {
    const xssPayload = '<script>alert("xss")</script>';
    const attrPayload = '"><svg/onload=alert(1)>';
    expect(escapeHtml(xssPayload)).toBe('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(escapeHtml("a&b'c")).toBe('a&amp;b&#39;c');
    expect(escapeHtml(42)).toBe('42');
    expect(escapeHtml(true)).toBe('true');
    expect(escapeHtml(null)).toBe('');

    // Pure renderer XSS & edge cases (empty/offline/WARN/CRITICAL)
    const emptyTopo = renderL2TopologyWidgetHtml({ scope: 'fleet', router_count: 0, nodes: [] });
    expect(emptyTopo).toContain(WIDGET_CSP_POLICY);
    expect(emptyTopo).toContain('No reachable MikroTik routers');

    const xssTopo = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 1,
      nodes: [
        {
          router_id: 'r1',
          identity: xssPayload,
          poe_supported: true,
          edges: [
            {
              source_router_id: 'r1',
              local_interface: 'ether1',
              neighbor_identity: attrPayload,
              neighbor_address: '10.0.0.2',
              neighbor_mac: 'AA:BB:CC:DD:EE:FF',
              neighbor_board: '<b>CRS</b>',
              poe_powered: true,
              poe_power_w: 15.2,
            },
          ],
        },
      ],
      unreachable_routers: [{ router_id: 'r2', error: '<img src=x onerror=alert(1)>' }],
    });
    expect(xssTopo).not.toContain('<script>alert');
    expect(xssTopo.match(/<script>/g)).toHaveLength(1);
    expect(xssTopo).not.toContain('<svg/onload');
    expect(xssTopo).not.toContain('<img src=x');
    expect(xssTopo).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(xssTopo).toContain('PoE 15.2W');

    const emptyCis = renderCisScorecardWidgetHtml([]);
    expect(emptyCis).toContain('No MikroTik routers visible');

    const xssCis = renderCisScorecardWidgetHtml([
      { router_id: 'r-off', name: xssPayload, status: 'offline', error: attrPayload },
    ]);
    expect(xssCis).not.toContain('<script>alert');
    expect(xssCis.match(/<script>/g)).toHaveLength(1);
    expect(xssCis).not.toContain('<svg/onload');
    expect(xssCis).toContain('&lt;script&gt;');

    // End-to-end via MCP readResource against mock router with XSS strings in identity & neighbor
    const origId = mock.state.singletons['system/identity']!.name;
    const origNeighbor = mock.state.tables['ip/neighbor']![0]!.identity;
    mock.state.singletons['system/identity']!.name = xssPayload;
    mock.state.tables['ip/neighbor']![0]!.identity = attrPayload;

    const env = buildEnv(mock, false);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const server = bundle.createMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'ui-widget-client', version: '1.0.0' });
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      const resources = await client.listResources();
      const uris = resources.resources.map((r) => r.uri);
      expect(uris).toContain(RESOURCE_URI_UI_TOPOLOGY);
      expect(uris).toContain(RESOURCE_URI_UI_CIS_SCORECARD);

      const topoWidget = await client.readResource({ uri: RESOURCE_URI_UI_TOPOLOGY });
      const topoHtml = (topoWidget.contents[0] as { text: string }).text;
      expect(topoWidget.contents[0]?.mimeType).toBe('text/html');
      expect(topoHtml).toContain(WIDGET_CSP_POLICY);
      expect(topoHtml).not.toContain('<script>alert');
      expect(topoHtml.match(/<script>/g)).toHaveLength(1);
      expect(topoHtml).not.toContain('<svg/onload');
      expect(topoHtml).toContain('&lt;script&gt;');

      const cisWidget = await client.readResource({ uri: RESOURCE_URI_UI_CIS_SCORECARD });
      const cisHtml = (cisWidget.contents[0] as { text: string }).text;
      expect(cisWidget.contents[0]?.mimeType).toBe('text/html');
      expect(cisHtml).toContain(WIDGET_CSP_POLICY);
      expect(cisHtml).not.toContain('<script>alert');
      expect(cisHtml.match(/<script>/g)).toHaveLength(1);
    } finally {
      mock.state.singletons['system/identity']!.name = origId;
      mock.state.tables['ip/neighbor']![0]!.identity = origNeighbor;
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('reports TLS /certificate expiry alerts (OK, WARN < 30d, CRITICAL < 7d, UNAVAILABLE) in doctor', async () => {
    const home = makeTempDir('mcp-doc-certs-');
    const env = buildEnv(mock, false);
    const origCerts = [...mock.state.tables.certificate!];

    try {
      // 1. WARN (< 30 days)
      const in15Days = new Date(Date.now() + 15 * 86_400_000).toISOString();
      mock.state.tables.certificate = [
        {
          '.id': '*C2',
          name: 'expiring-soon',
          'invalid-after': in15Days,
          expired: 'false',
          revoked: 'false',
          'key-type': 'rsa',
          'key-size': '2048',
        },
      ];
      const warnRes = await runDoctorCli(['--offline'], { homeDir: home, env });
      expect(warnRes.exitCode).toBe(0);
      expect(warnRes.output).toContain('tls_certs=WARN(');

      // 2. CRITICAL (< 7 days / expired)
      const in2Days = new Date(Date.now() + 2 * 86_400_000).toISOString();
      mock.state.tables.certificate = [
        {
          '.id': '*C3',
          name: 'critical-cert',
          'invalid-after': in2Days,
          expired: 'false',
          revoked: 'false',
          'key-type': 'rsa',
          'key-size': '2048',
        },
      ];
      const critJsonRes = await runDoctorCli(['--offline', '--json'], { homeDir: home, env });
      expect(critJsonRes.exitCode).toBe(0);
      const parsed = JSON.parse(critJsonRes.output);
      expect(parsed.routers[0].certificates.status).toBe('CRITICAL');
      expect(parsed.routers[0].certificates.critical).toBe(1);

      // 3. Best-effort UNAVAILABLE on HTTP 403
      mock.forcedStatusByPath.set('certificate/print', 403);
      const unavailRes = await runDoctorCli(['--offline', '--json'], { homeDir: home, env });
      expect(unavailRes.exitCode).toBe(0);
      expect(JSON.parse(unavailRes.output).routers[0].certificates.status).toBe('UNAVAILABLE');
    } finally {
      mock.forcedStatusByPath.delete('certificate/print');
      mock.state.tables.certificate = origCerts;
    }
  });

  it('executes 9th CLI subcommand export-compliance (SARIF & RoSGrid 0600 files, --fail-on-critical, arg validation)', async () => {
    const dir = makeTempDir('mcp-cli-export-');
    const sarifFile = path.join(dir, 'fleet.sarif');
    const bundleFile = path.join(dir, 'rosgrid-bundle.json');
    const env = buildEnv(mock, false);

    // Help & parser validation
    expect((await runCli(['export-compliance', '--help']))?.exitCode).toBe(0);
    expect(
      parseExportComplianceArgs([
        '--format',
        'rosgrid-bundle',
        '--output',
        bundleFile,
        '--router',
        'edge-01',
        '--profile',
        'base',
        '--online-cve',
        '--fail-on-critical',
      ])
    ).toEqual({
      format: 'rosgrid-bundle',
      output: bundleFile,
      routerId: 'edge-01',
      profile: 'base',
      onlineCve: true,
      failOnCritical: true,
    });
    expect((await runExportComplianceCli(['--format', 'xml'], { env })).exitCode).toBe(1);
    expect((await runExportComplianceCli(['--router', 'BAD!ID'], { env })).exitCode).toBe(1);
    expect((await runExportComplianceCli(['--profile', 'nope'], { env })).exitCode).toBe(1);
    expect((await runExportComplianceCli(['--unknown'], { env })).exitCode).toBe(1);

    // SARIF export to 0600 file via runCli dispatch
    const sarifOut = await runCli(
      ['export-compliance', '--format', 'sarif', '--output', sarifFile, '--router', 'edge-01'],
      { env }
    );
    expect(sarifOut?.exitCode).toBe(0);
    expect(sarifOut?.output).not.toContain(mock.password);
    expect(fs.statSync(sarifFile).mode & 0o777).toBe(0o600);
    const sarifDoc = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
    expect(sarifDoc.version).toBe('2.1.0');
    expect(sarifDoc.runs).toHaveLength(1);

    // RoSGrid bundle export to stdout (no --output)
    const stdoutBundle = await runExportComplianceCli(
      ['--format', 'rosgrid-bundle', '--profile', 'base'],
      { env }
    );
    expect(stdoutBundle.exitCode).toBe(0);
    expect(JSON.parse(stdoutBundle.output).schema_version).toBe('rosgrid-federation-bundle/v1');

    // --fail-on-critical triggers exit code 2 when critical certificate is present
    const origCerts = [...mock.state.tables.certificate!];
    mock.state.tables.certificate = [
      {
        '.id': '*CE',
        name: 'expired-tls',
        'invalid-after': '2020-01-01T00:00:00Z',
        expired: 'true',
        revoked: 'false',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    try {
      const failRes = await runExportComplianceCli(
        ['--format', 'sarif', '--output', bundleFile, '--fail-on-critical'],
        { env }
      );
      expect(failRes.exitCode).toBe(2);
      const summary = JSON.parse(failRes.output);
      expect(summary.critical_detected).toBe(true);
      expect(summary.summary.cert_critical_total).toBe(1);
    } finally {
      mock.state.tables.certificate = origCerts;
    }
  });
});
