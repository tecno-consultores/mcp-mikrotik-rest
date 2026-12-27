// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { formatCliErrorOutput } from '../../src/cli/argHelpers.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry, MikrotikRestClient } from '../../src/mikrotik/client.js';
import {
  SafeModeError,
  escapeRouterOsCliValue,
  executeSafeModeMutation,
  prepareRollbackPlan,
  validateMutationTarget,
} from '../../src/mikrotik/safeMode.js';
import {
  SlidingWindowRateLimiter,
  isIpAllowed,
  parseCidrList,
} from '../../src/security/httpAuth.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { buildUnifiedDiff, diffRouterConfig } from '../../src/services/configDiff.js';
import {
  extractHighestPriorityCvss,
  matchRouterVersionAgainstCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import {
  checkSfpOpticalDdm,
  detectTrafficAnomalies,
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
import { inspectRoutingDeep, queryBgpLookingGlass } from '../../src/services/routing.js';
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

describe('Precision Branch Coverage Suite', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'prec-edge-01' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeEnv(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
    return {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      ...extra,
    };
  }

  it('covers DNS hostname SNI TOFU pin, default system CA pool, leading-slash paths, and Safe Mode extra verbs', async () => {
    // DNS hostname ("localhost") exercises SNI servername branch in client.ts
    const localhostEnv = makeEnv({ MIKROTIK_HOST: `https://localhost:${mock.port}` });
    const invLocal = loadFleetInventory(parseRuntimeEnv(localhostEnv), localhostEnv);
    const localClient = new MikrotikRestClient(
      invLocal.getRouter('edge-01'),
      invLocal.getCredentials('edge-01')
    );
    try {
      const id = await localClient.get<Record<string, unknown>>('/system/identity');
      expect(id.name).toBe('prec-edge-01');
      // Real RouterOS v7 POST /<singleton>/print returns plain object -> client.print() normalizes non-array to []
      const printed = await localClient.print('system/identity');
      expect(printed).toEqual([]);
      const addrPrinted = await localClient.print('ip/address');
      expect(addrPrinted.length).toBeGreaterThanOrEqual(1);
    } finally {
      await localClient.close();
    }

    // Default system_ca pool (rejects self-signed cert as expected)
    const sysCaEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
    };
    const invSys = loadFleetInventory(parseRuntimeEnv(sysCaEnv), sysCaEnv);
    const sysClient = new MikrotikRestClient(
      invSys.getRouter('default'),
      invSys.getCredentials('default')
    );
    try {
      await expect(sysClient.get('system/identity')).rejects.toThrow();
    } finally {
      await sysClient.close();
    }

    // SafeMode extra branches: numeric escape, leading/trailing slashes, 3x decode, PUT without comment, POST /add, comment-unsupported menu
    expect(escapeRouterOsCliValue(42)).toBe('42');
    expect(validateMutationTarget('/ip/dns/set/', 'POST', { servers: '1.1.1.1' }).menuPath).toBe(
      'ip/dns'
    );
    expect(() => validateMutationTarget('%252575ser', 'PUT', {})).toThrow(SafeModeError);
    expect(() => validateMutationTarget('ip/BAD!/set', 'POST', {})).toThrow(SafeModeError);
    expect(() => validateMutationTarget('ip/address/print', 'POST', {})).toThrow(SafeModeError);
    expect(
      validateMutationTarget('ip/firewall/filter', 'PATCH', { '.id': '*2', comment: 'a' }).itemId
    ).toBe('*2');

    const env = makeEnv();
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('edge-01');
    try {
      const planNoComment = await prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/address-list/add',
        httpMethod: 'POST',
        payload: { list: 'AUTO', address: '198.51.100.5' },
        shortId: '11223344',
      });
      expect(planNoComment.effectivePayload.comment).toBe('[mcp-sm:11223344]');
      const execRes = await executeSafeModeMutation(client, {
        httpMethod: 'POST',
        plan: planNoComment,
        shortId: '11223344',
        safemodeSeconds: 60,
      });
      expect(execRes.status).toBe('APPLIED_AND_VERIFIED');

      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/arp',
          httpMethod: 'PUT',
          payload: { address: '10.0.0.5' },
          shortId: '55667788',
        })
      ).rejects.toThrow(SafeModeError);
    } finally {
      await reg.closeAll();
    }
  });

  it('covers MCP SafeModeError details formatting + HTTP tools/call mutation rate-limit & trustProxy', async () => {
    const token = 'M'.repeat(40);
    const env = makeEnv({
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,10.50.0.0/16',
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
      MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
    });
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const server = bundle.createMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: 'prec-client', version: '1.0.0' });
    await Promise.all([server.connect(st), mcpClient.connect(ct)]);

    // Trigger SafeModeError with .details through MCP CallTool -> formatToolErrorResult includes details
    try {
      const planned = await mcpClient.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          justification: 'details test',
        },
      });
      const sc = planned.structuredContent as { proposal_id: string; confirmation_code: string };
      mock.simulateBlackoutOnPath = 'system/identity';
      const failed = await mcpClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: { proposal_id: sc.proposal_id, confirmation_code: sc.confirmation_code },
      });
      expect(failed.isError).toBe(true);
      expect((failed.structuredContent as { details?: unknown }).details).toBeDefined();
    } finally {
      mock.simulateBlackoutOnPath = null;
      mock.state.tables['system/scheduler'] = [];
      await mcpClient.close();
      await server.close();
    }

    // Stateless HTTP calling tools/call on mutation tool + trustProxy X-Forwarded-For + non-object params
    const started = await startStatelessHttpMcpServer(bundle, 0);
    const url = `http://${started.host}:${started.port}/mcp`;
    const headers = {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'x-forwarded-for': '10.50.1.25, 127.0.0.1',
    };
    try {
      const r1 = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'mikrotik_plan_poe_aware_upgrade',
            arguments: { router_ids: ['edge-01'] },
          },
        }),
      });
      expect(r1.status).toBe(200);

      // Mutation rate limit (15/min)
      let got429 = false;
      for (let i = 0; i < 16; i += 1) {
        const rm = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 10 + i,
            method: 'tools/call',
            params: { name: 'mikrotik_reconnect_pppoe_session', arguments: {} },
          }),
        });
        if (rm.status === 429) {
          got429 = true;
          break;
        }
      }
      expect(got429).toBe(true);

      // tools/call with non-object params
      const rBadParams = await fetch(url, {
        method: 'POST',
        headers: { ...headers, 'x-forwarded-for': '10.50.2.99' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: 'not-object',
        }),
      });
      expect(rBadParams.status).toBe(400);
    } finally {
      await started.close();
      await bundle.close();
    }
  });

  it('covers httpAuth IPv6 full-form + rate-limiter eviction, inventory edge options, CVE/docs/configDiff/routing/diagnostics/topology edges', async () => {
    // httpAuth full 8-group IPv6 + ::ffff:non-v4 + >10,000 eviction
    const v6Rules = parseCidrList('2001:0db8:0000:0000:0000:0000:0000:0001/128');
    expect(isIpAllowed('2001:0db8:0000:0000:0000:0000:0000:0001', v6Rules)).toBe(true);
    expect(isIpAllowed('::ffff:not-v4', v6Rules)).toBe(false);
    const bigRl = new SlidingWindowRateLimiter({ readLimit: 5, mutationLimit: 5 });
    for (let i = 0; i <= 10_005; i += 1) {
      bigRl.check(`ip-${i}`, false, 1000);
    }
    expect(bigRl.check('ip-new', false, 1000).allowed).toBe(true);

    // Inventory non-object / non-array JSON + fleet ca_cert_path/allow_insecure_tls/golden_rsc_path
    const dir = makeTempDir('mcp-prec-inv-');
    const strInv = path.join(dir, 'str.json');
    fs.writeFileSync(strInv, '"just-a-string"', { mode: 0o600 });
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: strInv }), {})
    ).toThrow();
    const badRoutersInv = path.join(dir, 'bad-r.json');
    fs.writeFileSync(badRoutersInv, JSON.stringify({ routers: 'not-array' }), { mode: 0o600 });
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: badRoutersInv }), {})
    ).toThrow();

    const richInv = path.join(dir, 'rich.json');
    fs.writeFileSync(
      richInv,
      JSON.stringify({
        routers: [
          {
            router_id: 'r-ca',
            name: 'CA Router',
            host: mock.origin,
            username: mock.username,
            password_env: 'PW_CA',
            ca_cert_path: mock.caCertPath,
            golden_rsc_path: 'golden.rsc',
          },
          {
            router_id: 'r-lab',
            name: 'Lab Router',
            host: mock.origin,
            username: mock.username,
            password_env: 'PW_CA',
            allow_insecure_tls: true,
          },
        ],
      }),
      { mode: 0o600 }
    );
    const loadedRich = loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: richInv }), {
      PW_CA: mock.password,
    });
    expect(loadedRich.getRouter('r-ca').tls_mode).toBe('ca_bundle');
    expect(loadedRich.getRouter('r-lab').tls_mode).toBe('insecure_lab');

    // CVE extra branches
    expect(extractHighestPriorityCvss({ cvssMetricV31: [{}] })).toEqual({
      cvss_version: '3.1',
      cvss_score: null,
      severity: 'UNKNOWN',
    });
    expect(
      parseNvdV2Response({
        vulnerabilities: [
          {
            cve: {
              id: 'CVE-X',
              descriptions: 'not-array',
              configurations: [
                { nodes: 'not-array' },
                { nodes: [{ cpeMatch: 'not-array' }, { cpeMatch: [null] }] },
              ],
            },
          },
        ],
      })
    ).toHaveLength(1);
    const rangeChecks = matchRouterVersionAgainstCves('7.20.0', [
      {
        cve_id: 'CVE-INC-NO',
        summary: 'x',
        cvss_version: '3.1',
        cvss_score: 5,
        severity: 'MEDIUM',
        affected_ranges: [{ maxInclusive: '7.15.0' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-MIN-ONLY',
        summary: 'x',
        cvss_version: '3.1',
        cvss_score: 5,
        severity: 'MEDIUM',
        affected_ranges: [{ minInclusive: '7.10.0' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-BAD-MAX',
        summary: 'x',
        cvss_version: '3.1',
        cvss_score: 5,
        severity: 'MEDIUM',
        affected_ranges: [{ maxExclusive: 'badver' }],
        source: 'offline_seed',
      },
    ]);
    expect(rangeChecks.matched_cves.map((c) => c.cve_id)).toEqual(['CVE-MIN-ONLY']);
    expect(rangeChecks.unanalyzed_cves.map((c) => c.cve_id)).toEqual(['CVE-BAD-MAX']);

    // docsGrounding extra branches
    expect(
      parseLlmsTxt(
        '- [OnlyLink](https://manual.mikrotik.com/docs/spaces/ROS/pages/1)\n- [NoClose]('
      )
    ).toHaveLength(1);
    const prefRes = await searchMikrotikDocs(
      new DocsIndexCache(),
      { query: 'Securing', category: 'nonexistent' },
      async () => {
        throw new Error('offline');
      }
    );
    expect(prefRes.total_returned).toBe(0);
    const prefHit = await searchMikrotikDocs(
      new DocsIndexCache(),
      { query: 'Securing' },
      async () => {
        throw new Error('offline');
      }
    );
    expect(prefHit.total_returned).toBeGreaterThanOrEqual(1);
    const shortTopic = await getMikrotikDocTopic(
      { doc_path_or_url: '/docs/spaces/ROS/pages/1', max_characters: 500 },
      async () => new Response('short content', { status: 200 })
    );
    expect(shortTopic.truncated).toBe(false);

    // configDiff extra branches (short export < 4KiB, asymmetric diff lengths)
    expect(buildUnifiedDiff('a', 'b', 'line1\nline2', 'line1').has_drift).toBe(true);
    expect(buildUnifiedDiff('a', 'b', 'line1', 'line1\nline2').has_drift).toBe(true);

    const env = makeEnv();
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('edge-01');
    try {
      mock.exportTruncate4k = false;
      const shortExp = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(shortExp.warnings).toEqual([]);

      // Routing edge cases (mismatching prefix/peer, gateway match, optional print errors)
      const lgMiss = await queryBgpLookingGlass(client, {
        prefix: '192.0.2.0/24',
        peer_session: '198.51.100.1',
      });
      expect(lgMiss.total_returned).toBe(0);
      mock.forcedStatusByPath.set('mpls/ldp/neighbor/print', 500);
      const deepFallback = await inspectRoutingDeep(client);
      expect(deepFallback.mpls_ldp_neighbors).toEqual([]);
      mock.forcedStatusByPath.clear();

      // Diagnostics edge cases: route without % in immediate-gw, conntrack sampled + unclosed [, profile missing fields, sfp empty monitor
      const savedRoutes = [...(mock.state.tables['ip/route'] ?? [])];
      mock.state.tables['ip/route'] = [
        { '.id': '*1', 'dst-address': '0.0.0.0/0', 'immediate-gw': '198.51.100.1', active: 'true' },
      ];
      const dNoPct = await run360Diagnostics(client, '1.1.1.1');
      expect(dNoPct.resolved_egress_interface).toBe('sfp-sfpplus1');
      mock.state.tables['ip/route'] = savedRoutes;

      mock.state.singletons['ip/firewall/connection/tracking'] = {
        'total-entries': '250000',
        'max-entries': '262144',
      };
      mock.state.tables['ip/firewall/connection']!.push({
        '.id': '*Z',
        'src-address': '[2001:db8::1',
        'dst-address': '1.1.1.1',
      });
      const satAnom = await detectTrafficAnomalies(client);
      expect((satAnom.conntrack as { saturation_alert: boolean }).saturation_alert).toBe(true);
      expect(satAnom.sampled).toBe(true);

      const savedCpu = [...(mock.state.tables['system/resource/cpu'] ?? [])];
      mock.state.tables['system/resource/cpu'] = [{}];
      const prof = await profileRouterPerformance(client, { include_profile: false });
      expect((prof.cores as { cpu: string }[])[0]?.cpu).toBe('cpu0');
      mock.state.tables['system/resource/cpu'] = savedCpu;

      expect(
        (await runLiveDiagnostic(client, { tool: 'ping', target: '1.1.1.1', count: 1 })).tool
      ).toBe('ping');
      expect((await checkSfpOpticalDdm(client, 'sfp-sfpplus1')).inspected_count).toBe(1);

      // Topology: row without name skipped & parent-only wave
      mock.state.tables['interface/ethernet/poe']!.push({
        '.id': '*9',
        'poe-out-status': 'powered-on',
      });
      expect((await getL2Topology(inv, reg)).router_count).toBe(1);
      const parentOnlyPlan = await planPoeAwareUpgrade(inv, reg, { router_ids: ['edge-01'] });
      expect((parentOnlyPlan.waves as { role: string }[])[0]?.role).toBe('poe_parents_and_core');
    } finally {
      await reg.closeAll();
    }
  });

  it('covers CLI doctor, mcp-config, upgrade, uninstall, and argHelpers edge branches', async () => {
    expect(formatCliErrorOutput('test', 'plain-err').output).toContain('plain-err');
    const home = makeTempDir('mcp-cli-prec-home-');
    const cwd = makeTempDir('mcp-cli-prec-cwd-');

    // Doctor: IDE config with @latest (no drift), non-mikrotik config ignored, npmjs non-string version, unknown flag
    fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: { 'mikrotik-rest': { args: ['-y', '@sinfallas/mcp-mikrotik-rest@latest'] } },
      })
    );
    fs.mkdirSync(path.join(home, '.gemini'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.gemini', 'settings.json'),
      JSON.stringify({ theme: 'dark' })
    );

    const docRes = await runDoctorCli(['--json'], {
      homeDir: home,
      platform: 'linux',
      env: {},
      fetchFn: async (input) => {
        const u = typeof input === 'string' ? input : '';
        if (u.includes('registry.npmjs.org')) {
          return new Response(JSON.stringify({ version: 12345 }), { status: 200 });
        }
        return new Response('ok', { status: 200 });
      },
    });
    const docJson = JSON.parse(docRes.output);
    expect(docJson.ide_configs[0].version_drift).toBe(false);
    expect(docJson.npmjs_latest).toBe('unavailable');
    expect((await runDoctorCli(['--bad-flag'], { homeDir: home })).exitCode).toBe(1);

    // Upgrade: non-existent _npx, file inside _npx, devDependencies in _npx
    expect(
      (await runUpgradeCli(['--cache-only', '--offline'], { homeDir: home, cwd })).exitCode
    ).toBe(0);
    const npxRoot = path.join(home, '.npm', '_npx');
    fs.mkdirSync(npxRoot, { recursive: true });
    fs.writeFileSync(path.join(npxRoot, 'not-a-dir'), 'x');
    const devHash = path.join(npxRoot, 'hash-dev');
    fs.mkdirSync(path.join(devHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(devHash, 'package.json'),
      JSON.stringify({
        dependencies: { '@sinfallas/mcp-mikrotik-rest': '1.0.0' },
        devDependencies: { vitest: '3.0.0' },
      })
    );
    expect(
      (await runUpgradeCli(['--cache-only', '--dry-run', '--offline'], { homeDir: home, cwd }))
        .exitCode
    ).toBe(0);

    // mcp-config: --print, --pin-version, idempotent 2nd codex & goose install, opencode merge, unknown flag
    expect(
      runMcpConfigCli(['--print', '--pin-version', '--client', 'antigravity'], { homeDir: home })
        .exitCode
    ).toBe(0);
    expect(runMcpConfigCli(['--install', '--client', 'codex'], { homeDir: home }).exitCode).toBe(0);
    expect(runMcpConfigCli(['--install', '--client', 'codex'], { homeDir: home }).exitCode).toBe(0);
    expect(runMcpConfigCli(['--install', '--client', 'goose'], { homeDir: home }).exitCode).toBe(0);
    expect(runMcpConfigCli(['--install', '--client', 'goose'], { homeDir: home }).exitCode).toBe(0);
    expect(runMcpConfigCli(['--install', '--client', 'opencode'], { homeDir: home }).exitCode).toBe(
      0
    );
    expect(runMcpConfigCli(['--unknown'], { homeDir: home }).exitCode).toBe(1);

    // uninstall: opencode mcp key cleaned, non-object mcpServers ignored, unknown flag
    fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: [] }));
    expect(
      runUninstallCli(['--scope', 'global', '--client', 'opencode'], {
        homeDir: home,
        cwd,
        platform: 'linux',
      }).exitCode
    ).toBe(0);
    expect(
      runUninstallCli(['--scope', 'global', '--client', 'cursor'], {
        homeDir: home,
        cwd,
        platform: 'linux',
      }).exitCode
    ).toBe(0);
    expect(runUninstallCli(['--unknown'], { homeDir: home, cwd }).exitCode).toBe(1);

    // runCli unknown command without close suggestion
    expect((await runCli(['zzzzzzzzzz']))?.exitCode).toBe(1);

    // installSkill auto fallback when empty home -> agents dir + initInventory ~/ expansion
    const emptyHome = makeTempDir('mcp-empty-home-');
    const { runInstallSkillCli } = await import('../../src/cli/installSkill.js');
    const { runInitInventoryCli } = await import('../../src/cli/initInventory.js');
    const autoFallback = runInstallSkillCli(['--target', 'auto', '--dry-run'], {
      homeDir: emptyHome,
      cwd,
    });
    expect(autoFallback.output).toContain('.agents');
    const tildeInit = runInitInventoryCli(['--output', '~/tilde-routers.yaml'], {
      homeDir: emptyHome,
      cwd,
    });
    expect(tildeInit.exitCode).toBe(0);
    expect(fs.existsSync(path.join(emptyHome, 'tilde-routers.yaml'))).toBe(true);

    // schemas.ts circular object + undefined rawArgs
    const { assertNoNullBytesDeep, parseStrictToolArgs } = await import('../../src/mcp/schemas.js');
    const { z } = await import('zod');
    const cyc: Record<string, unknown> = { ok: 'yes' };
    cyc.self = cyc;
    assertNoNullBytesDeep(cyc);
    expect(parseStrictToolArgs(z.object({}).strict(), undefined)).toEqual({});

    // CIS helpers non-string restriction & RouterOS 7.24 available-from only + 0 active users
    const { hasNonEmptyRestriction } = await import('../../src/services/cis/helpers.js');
    expect(hasNonEmptyRestriction(42)).toBe(false);
    expect(hasNonEmptyRestriction('::/0')).toBe(false);

    // Logs severity_min='error' matching error & non-matching info/debug
    const env = makeEnv();
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('edge-01');
    try {
      const { getRouterLogs, getRouterTriageSnapshot } =
        await import('../../src/services/diagnostics.js');
      mock.state.tables.log!.push({ '.id': '*E2', topics: 'firewall,error', message: 'fw err' });
      expect(
        (await getRouterLogs(client, { severity_min: 'error' })).returned
      ).toBeGreaterThanOrEqual(2);
      mock.state.tables['queue/simple']!.push({ '.id': '*Z1', name: 'q-nodrop' });
      mock.state.singletons['ip/firewall/connection/tracking'] = {};
      expect((await getRouterTriageSnapshot(client)).router_id).toBe('edge-01');

      // BGP Looking Glass gateway fallback & missing fields
      mock.state.tables['ip/route']!.push({ '.id': '*B9', bgp: 'true', gateway: '198.51.100.99' });
      const gwMatch = await queryBgpLookingGlass(client, { peer_session: '198.51.100.99' });
      expect(gwMatch.total_returned).toBe(1);

      // Logs missing topics/message + L1 missing name + CIS 7.24 available-from only + martian comment + wpa2-psk
      mock.state.tables.log!.push({ '.id': '*M0' });
      expect(
        (
          await getRouterLogs(client, {
            severity_min: 'warning',
            topic_contains: 'bgp',
            search_text: 'x',
          })
        ).returned
      ).toBe(0);
      const { inspectInterfacesAndL1 } = await import('../../src/services/diagnostics.js');
      const savedIface = [...(mock.state.tables.interface ?? [])];
      mock.state.tables.interface = [{ '.id': '*U1', running: 'false', disabled: 'false' }];
      expect(
        (await inspectInterfacesAndL1(client, { include_traffic_sample: false })).interfaces[0]
          ?.name
      ).toBe('unknown');
      mock.state.tables.interface = savedIface;

      const { runCisAudit } = await import('../../src/services/cisAudit.js');
      const savedSvc = [...(mock.state.tables['ip/service'] ?? [])];
      const savedRaw = [...(mock.state.tables['ip/firewall/raw'] ?? [])];
      const savedFilter = [...(mock.state.tables['ip/firewall/filter'] ?? [])];
      const savedWifi = [...(mock.state.tables['interface/wifi'] ?? [])];
      mock.state.tables['ip/service'] = [
        {
          '.id': '*1',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 'tls',
          address: '',
          'available-from': '10.10.0.0/24',
        },
      ];
      mock.state.tables['ip/firewall/raw'] = [];
      mock.state.tables['ip/firewall/filter'] = [
        ...savedFilter,
        {
          '.id': '*M9',
          chain: 'input',
          action: 'drop',
          'src-address-list': 'martians',
          comment: 'Drop martian packets',
          disabled: 'false',
          dynamic: 'false',
        },
      ];
      mock.state.tables['interface/wifi'] = [
        {
          '.id': '*W2',
          name: 'wifi2',
          disabled: 'false',
          'security.authentication-types': 'wpa2-psk',
          'security.wps': '',
          'security.management-protection': 'allowed',
          'security.ft': 'false',
        },
      ];
      const cisEdge = await runCisAudit(client, 'all');
      expect(cisEdge.findings.find((f) => f.id === 'CIS-1.06')?.status).toBe('PASS');
      expect(cisEdge.findings.find((f) => f.id === 'CIS-2.04')?.status).toBe('PASS');
      // Omitted/empty security.wps defaults to push-button (WPS enabled) in RouterOS v7 -> FAIL
      expect(cisEdge.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('FAIL');
      expect(cisEdge.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('PASS');
      mock.state.tables['ip/service'] = savedSvc;
      mock.state.tables['ip/firewall/raw'] = savedRaw;
      mock.state.tables['ip/firewall/filter'] = savedFilter;
      mock.state.tables['interface/wifi'] = savedWifi;
    } finally {
      await reg.closeAll();
    }
  });
});
