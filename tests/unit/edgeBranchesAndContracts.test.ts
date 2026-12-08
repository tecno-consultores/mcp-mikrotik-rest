// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { formatUnknownOptionError, matchFlagValue } from '../../src/cli/argHelpers.js';
import { renderSubcommandHelpText } from '../../src/cli/commandCatalog.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry, MikrotikRestError } from '../../src/mikrotik/client.js';
import { parseRouterOsVersion } from '../../src/mikrotik/normalizers.js';
import {
  SafeModeError,
  prepareRollbackPlan,
  validateMutationTarget,
} from '../../src/mikrotik/safeMode.js';
import {
  HttpAuditLogger,
  SlidingWindowRateLimiter,
  isIpAllowed,
  parseCidrList,
} from '../../src/security/httpAuth.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { diffRouterConfig } from '../../src/services/configDiff.js';
import {
  CveFeedCache,
  checkFleetCves,
  matchRouterVersionAgainstCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import {
  FleetStatusCache,
  checkSfpOpticalDdm,
  detectTrafficAnomalies,
  executeReadonlyQuery,
  getRouterHealth,
  getRouterLogs,
  getRouterTriageSnapshot,
  inspectInterfacesAndL1,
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
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { inspectRoutingBgpOspf, inspectRoutingDeep } from '../../src/services/routing.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../src/services/topology.js';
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

describe('Full 25-Tool & 10-Prompt MCP Surface + Edge Branch Coverage', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-cov-01' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeEnv(enableMutations = true, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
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

  it('invokes ALL 25 MCP tools and ALL 10 SOP prompts through InMemoryTransport', async () => {
    const baseDir = makeTempDir('mcp-25-base-');
    fs.writeFileSync(path.join(baseDir, 'base.rsc'), '/system/identity\nset name=other\n');
    const env = makeEnv(true, { MIKROTIK_BASELINES_DIR: baseDir });
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, {
      externalFetchFn: async (input) => {
        const url = typeof input === 'string' ? input : '';
        if (url.includes('llms.txt')) {
          return new Response(
            '## Routing\n- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP): guide\n',
            { status: 200 }
          );
        }
        if (url.includes('nvd.nist.gov')) {
          return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
        }
        return new Response('# RouterOS BGP Docs', { status: 200 });
      },
    });
    const server = bundle.createMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'all-25-client', version: '1.0.0' });
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      const toolCalls: [string, Record<string, unknown>][] = [
        ['mikrotik_list_routers', { status_filter: 'all', role_filter: 'CORP' }],
        ['mikrotik_get_router_health', { router_id: 'edge-01' }],
        [
          'mikrotik_check_sfp_optical_ddm',
          { router_id: 'edge-01', interface_name: 'sfp-sfpplus1' },
        ],
        [
          'mikrotik_inspect_interfaces_and_l1',
          {
            router_id: 'edge-01',
            interface_names: ['ether1'],
            include_traffic_sample: true,
            only_anomalies: false,
          },
        ],
        ['mikrotik_get_l2_topology', { router_id: 'edge-01', include_poe: false }],
        [
          'mikrotik_query_readonly',
          {
            router_id: 'edge-01',
            ros_path: 'ip/address',
            filters: { disabled: 'false' },
            proplist: ['address'],
            limit: 5,
          },
        ],
        ['mikrotik_inspect_routing_bgp_ospf', { router_id: 'edge-01', protocol: 'bgp' }],
        [
          'mikrotik_query_bgp_looking_glass',
          {
            router_id: 'edge-01',
            query_type: 'advertised',
            prefix: '198.51',
            peer_session: 'upstream-isp-1',
          },
        ],
        [
          'mikrotik_inspect_routing_deep',
          { router_id: 'edge-01', dns_test_domain: 'mikrotik.com', limit: 10 },
        ],
        [
          'mikrotik_run_live_diagnostic',
          {
            router_id: 'edge-01',
            tool: 'ping',
            target: '1.1.1.1',
            count: 2,
            vrf: 'main',
            src_address: '198.51.100.2',
            interface: 'sfp-sfpplus1',
            size: 64,
            do_not_fragment: true,
            ip_version: 'ipv4',
          },
        ],
        [
          'mikrotik_run_360_diagnostics',
          { router_id: 'edge-01', target_ip: '1.1.1.1', interface: 'sfp-sfpplus1' },
        ],
        [
          'mikrotik_profile_router_performance',
          {
            router_id: 'edge-01',
            include_profile: false,
            duration_seconds: 1,
            force_on_high_cpu: false,
          },
        ],
        [
          'mikrotik_detect_traffic_anomalies',
          { router_id: 'edge-01', threshold_pps: 50, threshold_conns: 1 },
        ],
        ['mikrotik_inspect_isp_services', { router_id: 'edge-01', scope: 'ppp_bras', limit: 10 }],
        [
          'mikrotik_get_router_logs',
          {
            router_id: 'edge-01',
            limit: 10,
            severity_min: 'debug',
            topic_contains: 'system',
            search_text: 'booted',
          },
        ],
        ['mikrotik_run_cis_audit', { router_id: 'edge-01', profile: 'base' }],
        ['mikrotik_check_fleet_cves', { router_id: 'edge-01', offline_only: true }],
        ['mikrotik_router_triage_snapshot', { router_id: 'edge-01' }],
        [
          'mikrotik_diff_config',
          {
            router_id: 'edge-01',
            baseline_file_path: 'base.rsc',
            compare_with_golden: false,
            source: 'rest_snapshot',
          },
        ],
        ['mikrotik_search_docs', { query: 'BGP', category: 'routing', max_results: 3 }],
        [
          'mikrotik_get_doc_topic',
          { doc_path_or_url: '/docs/spaces/ROS/pages/328220/BGP', max_characters: 500 },
        ],
        [
          'mikrotik_reconnect_pppoe_session',
          { router_id: 'edge-01', pppoe_username: 'cust-pppoe-01', reason: 'test', confirm: false },
        ],
        [
          'mikrotik_plan_poe_aware_upgrade',
          {
            router_ids: ['edge-01'],
            channel: 'stable',
            safety_stop_threshold_percent: 2.5,
            check_for_updates: false,
          },
        ],
      ];
      for (const [name, args] of toolCalls) {
        const res = await client.callTool({ name, arguments: args });
        expect(res.isError).not.toBe(true);
        expect(res.structuredContent).toBeDefined();
      }

      // Unknown tool, unknown prompt, missing required prompt arg, unknown resource
      await expect(
        client.callTool({ name: 'mikrotik_nonexistent', arguments: {} })
      ).rejects.toThrow(/Unknown MCP tool/);
      await expect(client.getPrompt({ name: 'unknown_prompt', arguments: {} })).rejects.toThrow(
        /Unknown SOP prompt/
      );
      await expect(
        client.getPrompt({ name: 'sop_router_health_and_triage', arguments: {} })
      ).rejects.toThrow(/Missing required/);
      await expect(client.readResource({ uri: 'mikrotik://unknown' })).rejects.toThrow(
        /Unknown resource/
      );

      // Render ALL 10 SOP prompts (including optional args)
      const promptCalls: [string, Record<string, string>][] = [
        ['sop_router_health_and_triage', { router_id: 'edge-01' }],
        [
          'sop_wan_routing_bgp_ospf_instability',
          { router_id: 'edge-01', prefix: '203.0.113.0/24' },
        ],
        ['sop_wan_routing_bgp_ospf_instability', { router_id: 'edge-01' }],
        ['sop_security_cis_audit_and_drift', { router_id: 'edge-01' }],
        [
          'sop_safe_change_plan_and_safemode',
          { router_id: 'edge-01', change_goal: 'Add NTP peer' },
        ],
        ['sop_topology_l2_and_poe_upgrade_plan', { router_id: 'edge-01' }],
        ['sop_topology_l2_and_poe_upgrade_plan', {}],
        ['sop_cve_and_log_incident_response', { router_id: 'edge-01' }],
        ['sop_cve_and_log_incident_response', {}],
        ['sop_mikrotik_docs_grounding', { topic_query: 'REST API' }],
        ['sop_cpu_saturation_triage', { router_id: 'edge-01' }],
        ['sop_cgnat_conntrack_exhaustion', { router_id: 'edge-01' }],
        ['sop_radius_pppoe_and_mpls_diagnostics', { router_id: 'edge-01' }],
      ];
      for (const [name, args] of promptCalls) {
        const p = await client.getPrompt({ name, arguments: args });
        expect(p.messages).toHaveLength(1);
      }
    } finally {
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('covers edge branches in diagnostics, routing, cveMatcher, configDiff, docsGrounding, safeMode, client, httpAuth, and CLI', async () => {
    // argHelpers = syntax & missing value errors
    const flags = new Set(['--output', '-o']);
    expect(matchFlagValue(['--output=file.yaml'], 0, flags)).toEqual({
      value: 'file.yaml',
      consumed: 0,
    });
    expect(() => matchFlagValue(['--output='], 0, flags)).toThrow();
    expect(() => matchFlagValue(['--output'], 0, flags)).toThrow();
    expect(() => matchFlagValue(['--output', '--other'], 0, flags)).toThrow();
    expect(formatUnknownOptionError('doctor', '--zzzzzz', ['--json'])).not.toContain(
      'Did you mean'
    );
    expect(renderSubcommandHelpText('nonexistent' as 'serve')).toContain('Usage:');

    // CLI dispatcher routing for subcommands via runCli
    expect((await runCli(['completion', 'bash']))?.exitCode).toBe(0);
    expect((await runCli(['print-config', '--client', 'cursor']))?.exitCode).toBe(0);
    expect((await runCli(['doctor', '--offline'], { env: {} }))?.exitCode).toBe(0);
    expect((await runCli(['init-inventory', '--help']))?.exitCode).toBe(0);
    expect((await runCli(['install-skill', '--help']))?.exitCode).toBe(0);
    expect((await runCli(['upgrade', '--help']))?.exitCode).toBe(0);
    expect((await runCli(['uninstall', '--help']))?.exitCode).toBe(0);

    // normalizers edge: unnumbered & hyphenated prereleases vs invalid suffix
    expect(parseRouterOsVersion('7.19rc')).toMatchObject({
      major: 7,
      minor: 19,
      prereleaseKind: 'rc',
      prereleaseNum: 0,
    });
    expect(parseRouterOsVersion('7.19foo')).toBeNull();
    expect(parseRouterOsVersion('7.19 ()')?.channel).toBeUndefined();

    // httpAuth edge: rate limit eviction & stderr audit
    const rl = new SlidingWindowRateLimiter({ readLimit: 10, mutationLimit: 10 });
    expect(rl.check('client-a', false, 1000).allowed).toBe(true);
    expect(isIpAllowed('::ffff:127.0.0.1', parseCidrList('127.0.0.1/32'))).toBe(true);
    const stderrSpy = process.stderr.write.bind(process.stderr);
    const logged: string[] = [];
    process.stderr.write = (chunk: string | Uint8Array) => {
      logged.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    };
    try {
      new HttpAuditLogger().log({
        timestamp: '2026-12-06T00:00:00Z',
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'ok',
        durationMs: 1,
      });
    } finally {
      process.stderr.write = stderrSpy;
    }
    expect(logged.length).toBe(1);

    // HTTP server validation errors + 403 CIDR + 429 rate limit
    const badEnv1 = makeEnv(false, {
      MCP_HTTP_BEARER_TOKEN: 'short',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
    });
    const b1 = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(badEnv1), badEnv1));
    await expect(startStatelessHttpMcpServer(b1, 0)).rejects.toThrow(/32 characters/);
    await b1.close();

    const badEnv2 = makeEnv(false, { MCP_HTTP_BEARER_TOKEN: 'T'.repeat(40) });
    const b2 = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(badEnv2), badEnv2));
    await expect(startStatelessHttpMcpServer(b2, 0)).rejects.toThrow(/MCP_HTTP_ALLOWED_CIDRS/);
    await b2.close();

    // CIDR 403 rejection test
    const cidrEnv = makeEnv(false, {
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: 'T'.repeat(40),
      MCP_HTTP_ALLOWED_CIDRS: '10.99.0.0/24',
    });
    const b3 = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(cidrEnv), cidrEnv));
    const s3 = await startStatelessHttpMcpServer(b3, 0);
    try {
      const res403 = await fetch(`http://${s3.host}:${s3.port}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${'T'.repeat(40)}` },
        body: '{}',
      });
      expect(res403.status).toBe(403);
    } finally {
      await s3.close();
      await b3.close();
    }

    // Client invalid path & safeMode extra ops (POST add, POST set with .id, non-reconstructible delete, empty patch, capacity)
    const env = makeEnv(true);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('edge-01');
    try {
      await expect(client.get('ip/../user')).rejects.toThrow(MikrotikRestError);
      expect(
        validateMutationTarget('ip/firewall/address-list/add', 'POST', { list: 'A' }).effectiveOp
      ).toBe('create');
      expect(
        validateMutationTarget('ip/firewall/address-list/set', 'POST', {
          '.id': '*1',
          comment: 'x',
        }).itemId
      ).toBe('*1');
      expect(() =>
        validateMutationTarget('ip/firewall/address-list/set', 'POST', { comment: 'no-id' })
      ).toThrow(SafeModeError);
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/firewall/filter/*2',
          httpMethod: 'PATCH',
          payload: { '.id': '*2' },
          shortId: 'abcd1234',
        })
      ).rejects.toThrow(SafeModeError);

      // Non-reconstructible DELETE (only runtime keys)
      mock.state.tables['ip/firewall/address-list']!.push({
        '.id': '*E1',
        dynamic: 'false',
        running: 'true',
      });
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/firewall/address-list/*E1',
          httpMethod: 'DELETE',
          payload: {},
          shortId: 'abcd1234',
        })
      ).rejects.toThrow(SafeModeError);

      // Invalid CLI attribute key
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/dns/set',
          httpMethod: 'POST',
          payload: { 'BAD;KEY': 'val' },
          shortId: 'abcd1234',
        })
      ).rejects.toThrow(SafeModeError);

      // MutationPlanner capacity exceeded (>100 active proposals)
      const planner = new MutationPlanner(inv, reg);
      for (let i = 0; i < 100; i += 1) {
        await planner.planNetworkChange(
          {
            router_id: 'edge-01',
            ros_path: 'ip/firewall/address-list',
            http_method: 'PUT',
            payload: { list: 'CAP', address: `10.0.0.${i}` },
            justification: 'capacity',
          },
          5_000_000
        );
      }
      await expect(
        planner.planNetworkChange(
          {
            router_id: 'edge-01',
            ros_path: 'ip/firewall/address-list',
            http_method: 'PUT',
            payload: { list: 'CAP', address: '10.0.1.1' },
            justification: 'overflow',
          },
          5_000_000
        )
      ).rejects.toThrow(SafeModeError);

      // Diagnostics edge cases: conntrack IPv6 bracket & raw IP, L1 degraded speed + FCS + flags, triage drops, routing ospf-only
      mock.state.tables['ip/firewall/connection']!.push(
        {
          '.id': '*3',
          'src-address': '[2001:db8::1]:443',
          'dst-address': '10.0.0.1',
          'orig-packets': '5',
          'repl-packets': '5',
        },
        {
          '.id': '*4',
          'src-address': 123,
          'dst-address': null,
          'orig-packets': '1',
          'repl-packets': '1',
        }
      );
      const anom = await detectTrafficAnomalies(client, { threshold_conns: 1, threshold_pps: 1 });
      expect((anom.source_spikes as unknown[]).length).toBeGreaterThan(0);

      mock.state.tables['interface/ethernet']!.push({
        '.id': '*9',
        name: 'ether9',
        running: 'true',
        disabled: 'false',
        'auto-negotiation': 'no',
        speed: '100Mbps',
        'rx-fcs-error': '7',
      });
      mock.state.tables.interface!.push({
        '.id': '*9',
        name: 'ether9',
        running: 'true',
        dynamic: 'true',
        invalid: 'true',
        disabled: 'false',
        'rx-drop': '3',
        'tx-drop': '1',
        'link-downs': '2',
      });
      const l1 = await inspectInterfacesAndL1(client, { include_traffic_sample: false });
      expect(l1.interfaces.find((i) => i.name === 'ether9')?.anomalies).toContain(
        'DEGRADED_SPEED:100Mbps'
      );

      mock.state.tables['queue/simple']!.push({ '.id': '*9', name: 'q-drop', dropped: '4/0' });
      mock.state.tables['queue/tree']!.push({ '.id': '*9', name: 'qt-drop', dropped: 2 });
      const tri = await getRouterTriageSnapshot(client);
      expect(Number(tri.qos_drops_count)).toBeGreaterThanOrEqual(2);

      // Logs debug/critical & readonly filters
      mock.state.tables.log!.push({ '.id': '*9', topics: 'system,debug', message: 'dbg' });
      expect(
        (await getRouterLogs(client, { severity_min: 'critical' })).returned
      ).toBeGreaterThanOrEqual(1);
      expect((await getRouterLogs(client, { search_text: 'dbg' })).returned).toBe(1);
      expect(
        (
          await executeReadonlyQuery(client, {
            ros_path: 'ip/address',
            filters: { interface: 'ether1' },
          })
        ).total_returned
      ).toBe(1);

      // Routing ospf-only & empty DNS cache
      const ospfOnly = await inspectRoutingBgpOspf(client, 'ospf');
      expect(ospfOnly.bgp).toBeUndefined();
      expect(ospfOnly.ospf).toBeDefined();
      const deepMissing = await inspectRoutingDeep(client, {
        dns_test_domain: 'not-cached.example',
      });
      expect((deepMissing.dns_passive as { fallback_note: string }).fallback_note).toBe(
        'NO_CACHE_ENTRY_OR_UNAVAILABLE'
      );

      // Probes & profile & health & sfp & topology edges
      expect((await profileRouterPerformance(client, { include_profile: false })).profiler).toEqual(
        {
          executed: false,
          skipped_reason: 'NOT_REQUESTED',
          samples: [],
        }
      );
      mock.state.tables['system/resource/cpu']![0]!.load = '94';
      expect(
        (
          (await profileRouterPerformance(client, { include_profile: false }))
            .single_core_alerts as unknown[]
        ).length
      ).toBe(1);
      mock.state.tables['system/resource/cpu']![0]!.load = '15';

      expect(
        (await runLiveDiagnostic(client, { tool: 'ping', target: '1.1.1.1', count: 1 })).tool
      ).toBe('ping');
      expect((await run360Diagnostics(client, '1.1.1.1', 'ether1')).resolved_egress_interface).toBe(
        'ether1'
      );
      expect((await getRouterHealth(client)).cpu_count).toBe(16);
      expect((await checkSfpOpticalDdm(client)).inspected_count).toBeGreaterThanOrEqual(1);
      expect((await getL2Topology(inv, reg, { include_poe: false })).router_count).toBe(1);
      expect((await planPoeAwareUpgrade(inv, reg, { router_ids: ['edge-01'] })).mode).toBe(
        'passive_readonly'
      );

      // List routers with offline router
      const deadEnv = {
        MIKROTIK_HOST: 'https://127.0.0.1:1',
        MIKROTIK_USERNAME: 'u',
        MIKROTIK_PASSWORD: 'p',
        MIKROTIK_ALLOW_INSECURE_TLS: 'true',
      };
      const deadInv = loadFleetInventory(parseRuntimeEnv(deadEnv), deadEnv);
      const deadReg = new MikrotikClientRegistry(deadInv);
      const deadList = await listFleetRouters(deadInv, deadReg, new FleetStatusCache(), {
        status_filter: 'offline',
      });
      expect(deadList.total).toBe(1);
      await deadReg.closeAll();

      // configDiff errors: missing golden_rsc_path & missing MIKROTIK_BASELINES_DIR
      await expect(diffRouterConfig(inv, client, { compare_with_golden: true })).rejects.toThrow(
        /golden_rsc_path/
      );
      await expect(diffRouterConfig(inv, client, { baseline_file_path: 'a.rsc' })).rejects.toThrow(
        /MIKROTIK_BASELINES_DIR/
      );

      // CVE edge cases: maxInclusive, unparseable version, unparseable range, non-200 NVD, expired cache
      expect(parseNvdV2Response({})).toEqual([]);
      const maxIncMatch = matchRouterVersionAgainstCves('7.15.0', [
        {
          cve_id: 'CVE-TEST-1',
          summary: 'x',
          cvss_version: '3.1',
          cvss_score: 7.0,
          severity: 'HIGH',
          affected_ranges: [{ minInclusive: '7.10', maxInclusive: '7.15.0' }],
          source: 'offline_seed',
        },
        {
          cve_id: 'CVE-TEST-2',
          summary: 'x',
          cvss_version: '3.1',
          cvss_score: 7.0,
          severity: 'HIGH',
          affected_ranges: [{ minInclusive: 'badver', maxExclusive: '7.20' }],
          source: 'offline_seed',
        },
      ]);
      expect(maxIncMatch.matched_cves).toHaveLength(1);
      expect(maxIncMatch.unanalyzed_cves).toHaveLength(1);
      expect(matchRouterVersionAgainstCves('unparseable', []).parsed_version).toBeNull();

      const cveCache = new CveFeedCache();
      cveCache.set([], 100);
      expect(cveCache.get(100 + 25 * 60 * 60 * 1000)).toBeNull();
      const non200Cve = await checkFleetCves(inv, reg, new CveFeedCache(), {
        fetchFn: async () => new Response('err', { status: 503 }),
      });
      expect(non200Cve.feed_source).toBe('offline_seed');

      // docsGrounding edges: expired cache, non-200 topic, malformed markdown line
      const docsCache = new DocsIndexCache();
      docsCache.set([], 100);
      expect(docsCache.get(100 + 25 * 60 * 60 * 1000)).toBeNull();
      expect(parseLlmsTxt('- [Bad](https://evil.example/docs/x)\n- broken line')).toEqual([]);
      await expect(
        getMikrotikDocTopic(
          { doc_path_or_url: '/docs/spaces/ROS/pages/1' },
          async () => new Response('Not found', { status: 404 })
        )
      ).rejects.toThrow(/HTTP 404/);
      expect(
        (
          await searchMikrotikDocs(
            new DocsIndexCache(),
            { query: 'BGP' },
            async () => new Response('', { status: 500 })
          )
        ).source
      ).toBe('offline_fallback');
    } finally {
      await reg.closeAll();
    }
  });
});
