// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { diffRouterConfig } from '../../src/services/configDiff.js';
import { parseNvdV2Response } from '../../src/services/cveMatcher.js';
import {
  FleetStatusCache,
  checkSfpOpticalDdm,
  detectTrafficAnomalies,
  getRouterHealth,
  getRouterLogs,
  getRouterTriageSnapshot,
  inspectInterfacesAndL1,
  listFleetRouters,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../src/services/diagnostics.js';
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

describe('Branch Hardening Suite (Diagnostics, HTTP, CLI, Inventory, CVE)', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-hard-01' });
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
      ...extra,
    };
  }

  it('covers diagnostics fallback branches (empty ping, empty routes/interfaces, zero max-entries, missing fields)', async () => {
    const env = makeEnv();
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('edge-01');
    const savedResource = { ...mock.state.singletons['system/resource'] };
    const savedTracking = { ...mock.state.singletons['ip/firewall/connection/tracking'] };
    const savedRoutes = [...(mock.state.tables['ip/route'] ?? [])];
    const savedIfaces = [...(mock.state.tables.interface ?? [])];

    try {
      // Missing fields in health + 0 total memory
      mock.state.singletons['system/resource'] = { 'total-memory': '0', 'free-memory': '0' };
      const h = await getRouterHealth(client);
      expect(h.memory.used_pct).toBe(0);
      expect(h.routeros_version).toBe('unknown');

      // Zero max-entries in conntrack + triage
      mock.state.singletons['ip/firewall/connection/tracking'] = {
        'total-entries': '5',
        'max-entries': '0',
      };
      const anom = await detectTrafficAnomalies(client);
      expect((anom.conntrack as { utilization_pct: number }).utilization_pct).toBe(0);
      const tri = await getRouterTriageSnapshot(client);
      expect((tri.conntrack as { utilization_pct: number }).utilization_pct).toBe(0);

      // Empty ping count=0 -> 100% packet loss, null RTT
      const emptyPing = await runLiveDiagnostic(client, {
        tool: 'ping',
        target: '1.1.1.1',
        count: 0,
      });
      expect((emptyPing.summary as { packet_loss_pct: number }).packet_loss_pct).toBe(100);
      expect((emptyPing.summary as { rtt_avg_ms: number | null }).rtt_avg_ms).toBeNull();

      // Traceroute with vrf/src_address/interface
      const tr = await runLiveDiagnostic(client, {
        tool: 'traceroute',
        target: '1.1.1.1',
        vrf: 'main',
        src_address: '10.10.0.1',
        interface: 'ether1',
      });
      expect(tr.hop_count).toBe(2);

      // 360 diag fallback when routes are empty -> uses running interface, then when interfaces also empty -> null torch
      mock.state.tables['ip/route'] = [];
      const dFallbackIface = await run360Diagnostics(client, '1.1.1.1');
      expect(dFallbackIface.resolved_egress_interface).toBe('sfp-sfpplus1');

      mock.state.tables.interface = [];
      const dNoIface = await run360Diagnostics(client, '1.1.1.1');
      expect(dNoIface.resolved_egress_interface).toBeNull();
      expect((dNoIface.torch as { entries: unknown[] }).entries).toEqual([]);

      // SFP monitor error fallback & L1 monitor-traffic error fallback
      mock.forcedStatusByPath.set('interface/ethernet/monitor', 500);
      const sfpErr = await checkSfpOpticalDdm(client, 'sfp-sfpplus1');
      expect(sfpErr.readings[0]?.supported).toBe(false);
      mock.forcedStatusByPath.clear();

      mock.state.tables.interface = savedIfaces;
      mock.forcedStatusByPath.set('interface/monitor-traffic', 500);
      const l1NoTraffic = await inspectInterfacesAndL1(client, {
        interface_names: ['ether1'],
        include_traffic_sample: true,
      });
      expect(l1NoTraffic.interfaces[0]?.traffic_sample).toBeUndefined();
      mock.forcedStatusByPath.clear();

      // Logs info & filter mismatch branches
      expect(
        (await getRouterLogs(client, { severity_min: 'info', topic_contains: 'nonexistent' }))
          .returned
      ).toBe(0);
      expect((await getRouterLogs(client, { search_text: 'no-such-text' })).returned).toBe(0);

      // Fleet list role/tag non-match & cache hit on passive summary
      const statusCache = new FleetStatusCache();
      await listFleetRouters(inv, reg, statusCache, { status_filter: 'all' });
      expect(statusCache.getPassiveSummary(inv)[0]?.status).toBe('online');
      expect((await listFleetRouters(inv, reg, statusCache, { role_filter: 'BRAS' })).total).toBe(
        0
      );
      expect((await listFleetRouters(inv, reg, statusCache, { tag: 'missing-tag' })).total).toBe(0);

      // configDiff section unavailable fallback
      mock.forcedStatusByPath.set('ip/dns', 500);
      const snapErr = await diffRouterConfig(inv, client);
      expect(String(snapErr.snapshot)).toContain('# unavailable');
      mock.forcedStatusByPath.clear();
    } finally {
      mock.state.singletons['system/resource'] = savedResource;
      mock.state.singletons['ip/firewall/connection/tracking'] = savedTracking;
      mock.state.tables['ip/route'] = savedRoutes;
      mock.state.tables.interface = savedIfaces;
      await reg.closeAll();
    }
  });

  it('covers HTTP 429 rate-limit, 413 oversized payload, and doctor/upgrade/uninstall/inventory edge branches', async () => {
    // HTTP 429 + 413 test
    const token = 'R'.repeat(40);
    const httpEnv = makeEnv({
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    });
    const bundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(httpEnv), httpEnv)
    );
    const started = await startStatelessHttpMcpServer(bundle, 0);
    const url = `http://${started.host}:${started.port}/mcp`;
    const headers = {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    try {
      // 413 payload > 1 MiB
      const res413 = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ pad: 'X'.repeat(1_100_000) }),
      });
      expect(res413.status).toBe(413);

      // 429 rate limit (> 60 reads/min)
      let got429 = false;
      for (let i = 0; i < 62; i += 1) {
        const r = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify({ jsonrpc: '2.0', id: i, method: 'tools/list', params: {} }),
        });
        if (r.status === 429) {
          got429 = true;
          break;
        }
      }
      expect(got429).toBe(true);
    } finally {
      await started.close();
      await bundle.close();
    }

    // Doctor error branches: unreachable router, cis 403, fetch failures, corrupt IDE file
    const home = makeTempDir('mcp-hard-home-');
    const cwd = makeTempDir('mcp-hard-cwd-');
    fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
    fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), '{not-json');
    const docFail = await runDoctorCli(['--json'], {
      homeDir: home,
      platform: 'linux',
      env: {
        MIKROTIK_HOST: 'https://127.0.0.1:1',
        MIKROTIK_USERNAME: 'u',
        MIKROTIK_PASSWORD: 'p',
        MIKROTIK_ALLOW_INSECURE_TLS: 'true',
      },
      fetchFn: async () => new Response('err', { status: 500 }),
    });
    const docReport = JSON.parse(docFail.output);
    expect(docReport.routers[0].reachable).toBe(false);
    expect(docReport.docs_reachable).toBe(false);
    expect(docReport.npmjs_latest).toBe('unavailable');

    // Doctor fetch throwing & cis_policy_ready=false
    mock.forcedStatusByPath.set('ip/service/print', 403);
    const docThrow = await runDoctorCli([], {
      homeDir: home,
      platform: 'linux',
      env: makeEnv(),
      fetchFn: async () => {
        throw new Error('net down');
      },
    });
    expect(docThrow.output).toContain('cis_policy=false');
    mock.forcedStatusByPath.clear();

    // Upgrade with corrupt package.json and devDependencies in _npx
    const npxRoot = path.join(home, '.npm', '_npx');
    const badPkgHash = path.join(npxRoot, 'bad-json');
    fs.mkdirSync(path.join(badPkgHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'), {
      recursive: true,
    });
    fs.writeFileSync(path.join(badPkgHash, 'package.json'), '{corrupt');
    const noPkgHash = path.join(npxRoot, 'no-pkg');
    fs.mkdirSync(path.join(noPkgHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'), {
      recursive: true,
    });
    expect(
      (await runUpgradeCli(['--cache-only', '--dry-run', '--offline'], { homeDir: home, cwd }))
        .exitCode
    ).toBe(0);

    // Uninstall workspace-only, global-only, --no-backup, zed/opencode JSON, malformed JSON
    const zedPath = path.join(home, '.config', 'zed', 'settings.json');
    fs.mkdirSync(path.dirname(zedPath), { recursive: true });
    fs.writeFileSync(
      zedPath,
      JSON.stringify({ context_servers: { 'mikrotik-rest': { command: 'npx' } } })
    );
    expect(runUninstallCli(['--scope', 'workspace'], { homeDir: home, cwd }).exitCode).toBe(0);
    expect(
      runUninstallCli(['--scope', 'global', '--no-backup'], {
        homeDir: home,
        cwd,
        platform: 'linux',
      }).exitCode
    ).toBe(0);
    expect(
      JSON.parse(fs.readFileSync(zedPath, 'utf8')).context_servers['mikrotik-rest']
    ).toBeUndefined();

    // Inventory validation error branches
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({}), {
        MIKROTIK_HOST: 'https://192.0.2.1',
        MIKROTIK_USERNAME: 'u',
        MIKROTIK_PASSWORD: '',
      })
    ).toThrow(ConfigValidationError);
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({}), {
        MIKROTIK_HOST: 'https://192.0.2.1',
        MIKROTIK_USERNAME: 'u',
        MIKROTIK_PASSWORD: 'p',
        MIKROTIK_ROUTER_ID: 'BAD SLUG!',
      })
    ).toThrow(ConfigValidationError);
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({}), {
        MIKROTIK_HOST: 'https://192.0.2.1',
        MIKROTIK_USERNAME: 'u',
        MIKROTIK_PASSWORD: 'p',
        MIKROTIK_ROLE: 'UNKNOWN_ROLE',
      })
    ).toThrow(ConfigValidationError);

    // Skip perms check + invalid inventory schema
    const invBad = path.join(cwd, 'invalid-schema.json');
    fs.writeFileSync(invBad, JSON.stringify({ routers: [] }), { mode: 0o644 });
    expect(() =>
      loadFleetInventory(
        parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: invBad, MIKROTIK_SKIP_PERMS_CHECK: 'true' }),
        {}
      )
    ).toThrow(ConfigValidationError);

    // NVD non-mikrotik CPE + missing descriptions + non-en descriptions
    const nvdWeird = parseNvdV2Response({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-1',
            descriptions: [{ lang: 'es', value: 'solo es' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      { criteria: 'cpe:2.3:o:other:os' },
                      { criteria: 'cpe:2.3:o:mikrotik:routeros' },
                    ],
                  },
                ],
              },
            ],
          },
        },
        { cve: { descriptions: [] } },
      ],
    });
    expect(nvdWeird).toHaveLength(1);
    expect(nvdWeird[0]?.summary).toBe('No description available.');
  });
});
