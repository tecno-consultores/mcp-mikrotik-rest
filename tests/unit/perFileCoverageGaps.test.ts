// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { isDirectExecution, runCli, runDirectCliEntrypoint } from '../../src/cli.js';
import { runExportComplianceCli } from '../../src/cli/exportCompliance.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { listMikrotikResources, readMikrotikResource } from '../../src/mcp/resources.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../src/mcp/uiWidgets.js';
import {
  createMikrotikRuntimeBundle,
  startStatelessHttpMcpServer,
  startStdioMcpServer,
} from '../../src/server.js';
import { run360Diagnostics } from '../../src/services/diagnostics/probes.js';
import { getL2Topology } from '../../src/services/topology.js';
import { parseJsoncObject, stripJsoncComments } from '../../src/utils/jsonc.js';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  readPackageVersion,
  resolvePackageRoot,
} from '../../src/utils/version.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

function sendRawHttp(port: number, rawRequest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      sock.write(rawRequest);
    });
    const chunks: Buffer[] = [];
    sock.on('data', (c: Buffer) => chunks.push(c));
    sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    sock.on('error', reject);
  });
}

describe('Task 13: perFile coverage & real behavioral edge cases', () => {
  const tempDirs: string[] = [];
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeTmpDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  it('covers version.ts root fallbacks and jsonc.ts unterminated comments / parse errors', () => {
    const tmp = makeTmpDir('mcp-ver-');
    const nestedFile = path.join(tmp, 'deep', 'nested', 'sub', 'version.js');
    fs.mkdirSync(path.dirname(nestedFile), { recursive: true });
    fs.writeFileSync(nestedFile, '');
    expect(resolvePackageRoot(pathToFileURL(nestedFile).href)).toBe(tmp);

    fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ version: '' }));
    expect(readPackageVersion(tmp)).toBe('3.0.0');

    expect(stripJsoncComments('{"a": 1} /* unterminated')).toBe('{"a": 1} ');
    expect(() => parseJsoncObject('{ bad json', 'broken.jsonc')).toThrow(
      /Invalid JSONC in broken\.jsonc/
    );
  });

  it('validates MCP_HTTP_PUBLIC_URL and MCP_OTLP_HEADERS error branches in env.ts', () => {
    const parsed = parseRuntimeEnv({
      MCP_HTTP_PUBLIC_URL: 'https://mcp.example.net/v1/extra',
    });
    expect(parsed.http.publicUrl).toBe('https://mcp.example.net');

    expect(() => parseRuntimeEnv({ MCP_HTTP_PUBLIC_URL: 'not-a-valid-url' })).toThrow(
      ConfigValidationError
    );
    expect(() => parseRuntimeEnv({ MCP_HTTP_PUBLIC_URL: 'ftp://mcp.example.net' })).toThrow(
      ConfigValidationError
    );
    expect(() =>
      parseRuntimeEnv({ MCP_HTTP_PUBLIC_URL: 'https://user:pass@mcp.example.net' })
    ).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv({ MCP_OTLP_HEADERS: 'no-equals-sign' })).toThrow(
      ConfigValidationError
    );
    expect(() => parseRuntimeEnv({ MCP_OTLP_HEADERS: 'bad_header_name=val' })).toThrow(
      ConfigValidationError
    );
    expect(() => parseRuntimeEnv({ MCP_OTLP_HEADERS: 'x-valid=' })).toThrow(ConfigValidationError);
  });

  it('covers resources.ts unfiltered listing, offline scorecard redaction, and uiWidgets.ts branches', async () => {
    expect(listMikrotikResources().length).toBe(6);

    const env = {
      MIKROTIK_HOST: 'https://127.0.0.1:1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-offline-secret-123456',
      MIKROTIK_ROUTER_ID: 'dead-rtr',
      MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    };
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));
    closables.push(bundle);
    const offlineHtml = await readMikrotikResource(bundle.ctx, 'mikrotik://ui/cis-scorecard');
    const firstContent = offlineHtml.contents[0];
    const htmlText = firstContent && 'text' in firstContent ? firstContent.text : '';
    expect(htmlText).toContain('OFFLINE');
    expect(htmlText).not.toContain('fake-offline-secret-123456');

    // uiWidgets.ts L2 topology fallback branches
    const topoHtml = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 1,
      nodes: [
        {
          router_id: 'r-no-id',
          identity: '',
          poe_supported: true,
          edges: [
            {
              source_router_id: 'r-no-id',
              local_interface: 'ether1',
              neighbor_identity: '',
              neighbor_address: '',
              neighbor_mac: '',
              neighbor_board: '',
              poe_powered: true,
              poe_power_w: null,
            },
            {
              source_router_id: 'missing-src',
              local_interface: 'ether2',
              neighbor_identity: 'r-no-id',
              neighbor_address: '',
              neighbor_mac: '',
              neighbor_board: '',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
      ],
    });
    expect(topoHtml).toContain('[PoE]');
    expect(topoHtml).toContain('neighbor');

    // uiWidgets.ts CIS scorecard badge/cert/offline branches
    const scorecardHtml = renderCisScorecardWidgetHtml([
      {
        router_id: 'r-ok',
        name: 'OK Router',
        status: 'online',
        report: {
          router_id: 'r-ok',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 92,
          summary: {
            total: 1,
            applicable: 1,
            passed: 1,
            failed: 0,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
      {
        router_id: 'r-warn',
        name: 'Warn Router',
        status: 'online',
        certificates: {
          available: false,
          status: 'UNAVAILABLE',
          total: 0,
          ok: 0,
          warn: 0,
          critical: 0,
          expired: 0,
          expiring_soon: 0,
          soonest_expiry_days: null,
        },
        report: {
          router_id: 'r-warn',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 72,
          summary: {
            total: 1,
            applicable: 1,
            passed: 1,
            failed: 0,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
      {
        router_id: 'r-crit',
        name: 'Crit Router',
        status: 'online',
        report: {
          router_id: 'r-crit',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 40,
          summary: {
            total: 1,
            applicable: 1,
            passed: 0,
            failed: 1,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
      {
        router_id: 'r-down',
        name: 'Down Router',
        status: 'offline',
      },
    ]);
    expect(scorecardHtml).toContain('92%');
    expect(scorecardHtml).toContain('72%');
    expect(scorecardHtml).toContain('40%');
    expect(scorecardHtml).toContain('n/a');
    expect(scorecardHtml).toContain('unreachable');
  });

  it('covers diagnostics/security tool branches, topology identity-only dedup, and probes malformed routes', async () => {
    const mock = new MockRouterOsServer({ identity: 'cov-r1', boardName: 'CHR' });
    mock.state.singletons['system/routerboard'] = { routerboard: 'false' };
    mock.state.tables.certificate = [
      {
        '.id': '*1',
        name: 'router-tls',
        'common-name': 'cov-r1.local',
        'key-size': '2048',
        expired: 'false',
        revoked: 'false',
        'invalid-after': '2030-01-01 00:00:00',
        trusted: 'true',
      },
    ];
    mock.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether1',
        identity: 'peer-id-only',
        address: '',
        'mac-address': '',
      },
      {
        '.id': '*2',
        interface: 'ether1',
        identity: 'peer-id-only',
        address: '',
        'mac-address': '',
      },
    ];
    mock.state.tables['ip/route']!.push(
      { '.id': '*50', 'dst-address': '', gateway: 'ether1', active: 'true' },
      { '.id': '*51', 'dst-address': 'not-a-valid-cidr', gateway: 'ether1', active: 'true' }
    );
    await mock.start();
    closables.push(mock);

    const baselinesDir = makeTmpDir('mcp-base-');
    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'cov-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_BASELINES_DIR: baselinesDir,
    };
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));
    closables.push(bundle);

    // 1. diagnostics.ts: stale_handshake_seconds + missing schemaInspector fallback
    const ctxNoInspector = { ...bundle.ctx };
    delete (ctxNoInspector as { schemaInspector?: unknown }).schemaInspector;
    const schemaRes = await dispatchToolCall(ctxNoInspector, 'mikrotik_inspect_menu_schema', {
      router_id: 'cov-r1',
      menu_path: 'ip/address',
    });
    expect(schemaRes.structuredContent.router_id).toBe('cov-r1');

    const wgRes = await dispatchToolCall(bundle.ctx, 'mikrotik_inspect_modern_v7', {
      router_id: 'cov-r1',
      domain: 'wireguard_vpn',
      stale_handshake_seconds: 120,
    });
    expect(wgRes.structuredContent.domain).toBe('wireguard_vpn');

    // 2. security.ts: viewer lacking mikrotik:mutate rejected on export_file + default sarif export + output_file export
    const viewerCtx = {
      ...bundle.ctx,
      principal: {
        principalId: 'viewer-1',
        authMethod: 'scoped_token_env' as const,
        role: 'viewer' as const,
        scopes: new Set(['mikrotik:read', 'mikrotik:audit'] as const),
        toolsetProfile: 'full' as const,
      },
    };
    await expect(
      dispatchToolCall(viewerCtx, 'mikrotik_diff_config', {
        router_id: 'cov-r1',
        source: 'export_file',
      })
    ).rejects.toThrow(/lacks required scope 'mikrotik:mutate'/);

    const defaultSarif = await dispatchToolCall(bundle.ctx, 'mikrotik_export_compliance_sarif', {
      router_id: 'cov-r1',
      offline_cve_only: true,
    });
    expect(defaultSarif.structuredContent.format).toBe('sarif');

    const adminCtx = {
      ...bundle.ctx,
      externalFetchFn: vi.fn(
        async () => new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 })
      ),
      principal: {
        principalId: 'admin-1',
        authMethod: 'scoped_token_env' as const,
        role: 'admin' as const,
        scopes: new Set(['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate'] as const),
        toolsetProfile: 'full' as const,
      },
    };
    const fileSarif = await dispatchToolCall(adminCtx, 'mikrotik_export_compliance_sarif', {
      router_id: 'cov-r1',
      offline_cve_only: true,
      output_file: 'cov-export.sarif.json',
    });
    expect(fileSarif.structuredContent.format).toBe('sarif');
    expect(fs.existsSync(path.join(baselinesDir, 'cov-export.sarif.json'))).toBe(true);

    // 3. topology.ts: identity-only dedup key
    const topo = await getL2Topology(bundle.ctx.inventory, bundle.ctx.clients, {
      router_id: 'cov-r1',
      include_poe: true,
    });
    expect(topo.nodes[0]?.edges).toHaveLength(1);

    // 4. probes.ts: malformed/empty dst-address routes ignored safely during 360 LPM
    const diag = await run360Diagnostics(bundle.ctx.clients.getClient('cov-r1'), '198.51.100.1');
    expect(diag.target_ip).toBe('198.51.100.1');
  });

  it('covers exportCompliance.ts critical CVE detection (SARIF & bundle) and tilde expansion', async () => {
    const mock = new MockRouterOsServer({
      identity: 'comp-r1',
      version: '7.13.0 (stable)',
      boardName: 'CHR',
    });
    mock.state.singletons['system/routerboard'] = { routerboard: 'false' };
    mock.state.tables.certificate = [
      {
        '.id': '*1',
        name: 'router-tls',
        'common-name': 'comp-r1.local',
        'key-size': '2048',
        expired: 'false',
        revoked: 'false',
        'invalid-after': '2030-01-01 00:00:00',
        trusted: 'true',
      },
    ];
    await mock.start();
    closables.push(mock);

    const homeDir = makeTmpDir('mcp-exp-home-');
    const env = {
      HOME: homeDir,
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'comp-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };

    const criticalNvdFetch = (async () =>
      new Response(
        JSON.stringify({
          totalResults: 1,
          vulnerabilities: [
            {
              cve: {
                id: 'CVE-2026-99999',
                descriptions: [{ lang: 'en', value: 'Critical test advisory' }],
                metrics: {
                  cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }],
                },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                            versionStartIncluding: '7.13',
                            versionEndExcluding: '7.14',
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )) as unknown as typeof fetch;

    const sarifOut = await runExportComplianceCli(
      ['--format', 'sarif', '--online-cve', '--fail-on-critical', '--output', '~/comp.sarif.json'],
      { env, fetchFn: criticalNvdFetch }
    );
    expect(sarifOut.exitCode).toBe(2);
    expect(fs.existsSync(path.join(homeDir, 'comp.sarif.json'))).toBe(true);

    const bundleOut = await runExportComplianceCli(
      ['--format', 'rosgrid-bundle', '--online-cve', '--fail-on-critical'],
      { env, fetchFn: criticalNvdFetch }
    );
    expect(bundleOut.exitCode).toBe(2);

    // Exercise bare '~' expansion branch (writing to directory fails cleanly with exitCode 1)
    const bareTilde = await runExportComplianceCli(['--output', '~'], {
      env: { ...env, HOME: undefined, USERPROFILE: homeDir },
    });
    expect(bareTilde.exitCode).toBe(1);
  });

  it('covers upgrade.ts live fetchNpmjsLatestDefault branches, equal semver, and non-exclusive _npx dir', async () => {
    const tmpHome = makeTmpDir('mcp-upg-home-');
    const customCache = path.join(tmpHome, 'custom-npm');
    const sharedHash = path.join(customCache, '_npx', 'hash-other');
    const ourPkgDir = path.join(sharedHash, 'node_modules', ...PACKAGE_NAME.split('/'));
    fs.mkdirSync(ourPkgDir, { recursive: true });
    fs.writeFileSync(
      path.join(sharedHash, 'package.json'),
      JSON.stringify({ dependencies: { 'other-pkg': '1.0.0' } })
    );

    const okNewer = await runUpgradeCli(['--json'], {
      homeDir: tmpHome,
      env: { NPM_CONFIG_CACHE: customCache },
      fetchFn: (async () =>
        new Response(JSON.stringify({ version: '9.9.9' }), {
          status: 200,
        })) as unknown as typeof fetch,
    });
    expect(okNewer.exitCode).toBe(0);
    expect(JSON.parse(okNewer.output).update_available).toBe(true);

    const okSame = await runUpgradeCli(['--json'], {
      homeDir: tmpHome,
      fetchFn: (async () =>
        new Response(JSON.stringify({ version: PACKAGE_VERSION }), {
          status: 200,
        })) as unknown as typeof fetch,
    });
    expect(JSON.parse(okSame.output).update_available).toBe(false);

    const missingVer = await runUpgradeCli(['--json'], {
      homeDir: tmpHome,
      fetchFn: (async () =>
        new Response(JSON.stringify({}), { status: 200 })) as unknown as typeof fetch,
    });
    expect(JSON.parse(missingVer.output).latest_version).toBe('unavailable');

    const http500 = await runUpgradeCli(['--json'], {
      homeDir: tmpHome,
      fetchFn: (async () => new Response('err', { status: 500 })) as unknown as typeof fetch,
    });
    expect(JSON.parse(http500.output).latest_version).toBe('unavailable');

    const netErr = await runUpgradeCli(['--json'], {
      homeDir: tmpHome,
      fetchFn: (async () => {
        throw new Error('offline');
      }) as unknown as typeof fetch,
    });
    expect(JSON.parse(netErr.output).latest_version).toBe('unavailable');
  });

  it('covers server.ts stdio start, missing HTTP auth, strict Host parsing, pre-auth 429 & unexpected 500', async () => {
    const baseEnv = {
      MIKROTIK_HOST: 'https://192.0.2.1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-srv-password-123456',
      MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    };
    const stdioBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(baseEnv, { readOnly: true }), baseEnv)
    );
    closables.push(stdioBundle);
    const stdioSrv = await startStdioMcpServer(stdioBundle);
    await stdioSrv.close();

    // Missing HTTP auth fails closed
    await expect(startStatelessHttpMcpServer(stdioBundle, 0)).rejects.toThrow(
      /HTTP mode requires MCP_HTTP_BEARER_TOKEN/
    );

    // Public URL + strict Host header validation + unexpected 500 + pre-auth rate limit
    const token = crypto.randomBytes(24).toString('hex');
    const httpEnv = {
      ...baseEnv,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_PUBLIC_URL: 'https://mcp.example.net',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const httpBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(httpEnv, { readOnly: true, httpPort: 0 }), httpEnv)
    );
    closables.push(httpBundle);
    const started = await startStatelessHttpMcpServer(httpBundle, 0);
    closables.push(started);

    // REQ-204: loopback Host is rejected when MCP_HTTP_PUBLIC_URL is set without MCP_HTTP_ALLOWED_HOSTS
    const prmLoopbackDenied = await fetch(
      `http://127.0.0.1:${started.port}/.well-known/oauth-protected-resource`
    );
    expect(prmLoopbackDenied.status).toBe(400);

    const prmRaw = await sendRawHttp(
      started.port,
      'GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: mcp.example.net\r\nConnection: close\r\n\r\n'
    );
    expect(prmRaw.startsWith('HTTP/1.1 200')).toBe(true);
    const prmJson = JSON.parse(prmRaw.slice(prmRaw.indexOf('{'), prmRaw.lastIndexOf('}') + 1)) as {
      resource: string;
    };
    expect(prmJson.resource).toBe('https://mcp.example.net/mcp');

    for (const badHost of [
      'bad_host!',
      '127.0.0.1:99999',
      '127.0.0.1:abc',
      '[::1',
      '[notv6]:80',
      '[::1]:99999',
      '[::1]extra',
      'a:b:c',
      `${'a'.repeat(64)}.example`,
    ]) {
      const raw = await sendRawHttp(
        started.port,
        `GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: ${badHost}\r\nConnection: close\r\n\r\n`
      );
      expect(raw.startsWith('HTTP/1.1 400')).toBe(true);
    }

    const noHost = await sendRawHttp(
      started.port,
      'GET /.well-known/oauth-protected-resource HTTP/1.0\r\nConnection: close\r\n\r\n'
    );
    expect(noHost.startsWith('HTTP/1.1 400')).toBe(true);

    const blankHost = await sendRawHttp(
      started.port,
      'GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost:    \r\nConnection: close\r\n\r\n'
    );
    expect(blankHost.startsWith('HTTP/1.1 400')).toBe(true);

    // Non-public-URL loopback server accepts bracketed IPv6 Host (with/without port) and rejects external Host
    const strictLoopEnv = {
      ...baseEnv,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const strictBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(
        parseRuntimeEnv(strictLoopEnv, { readOnly: true, httpPort: 0 }),
        strictLoopEnv
      )
    );
    closables.push(strictBundle);
    const strictSrv = await startStatelessHttpMcpServer(strictBundle);
    closables.push(strictSrv);

    const v6Ok = await sendRawHttp(
      strictSrv.port,
      `GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: [::1]:${strictSrv.port}\r\nConnection: close\r\n\r\n`
    );
    expect(v6Ok.startsWith('HTTP/1.1 200')).toBe(true);

    const v6NoPort = await sendRawHttp(
      strictSrv.port,
      'GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n'
    );
    expect(v6NoPort.startsWith('HTTP/1.1 200')).toBe(true);

    const nonLoopHost = await sendRawHttp(
      strictSrv.port,
      'GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n'
    );
    expect(nonLoopHost.startsWith('HTTP/1.1 400')).toBe(true);

    // Trust-proxy server advertises https:// when X-Forwarded-Proto: https
    const proxyEnv = {
      ...strictLoopEnv,
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
      MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
      MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,10.0.0.0/8',
    };
    const proxyBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(proxyEnv, { readOnly: true, httpPort: 0 }), proxyEnv)
    );
    closables.push(proxyBundle);
    const proxySrv = await startStatelessHttpMcpServer(proxyBundle, 0);
    closables.push(proxySrv);
    const httpsPrm = await fetch(
      `http://127.0.0.1:${proxySrv.port}/.well-known/oauth-protected-resource`,
      {
        headers: { 'x-forwarded-for': '10.1.2.3', 'x-forwarded-proto': 'https' },
      }
    );
    expect(httpsPrm.status).toBe(200);
    const httpsPrmJson = (await httpsPrm.json()) as { resource: string };
    expect(httpsPrmJson.resource.startsWith('https://')).toBe(true);

    // Trigger unexpected 500 error in handler via throwing createMcpServer
    vi.spyOn(httpBundle, 'createMcpServer').mockImplementationOnce(() => {
      throw new Error('simulated internal crash');
    });
    const crashBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
    const crashRaw = await sendRawHttp(
      started.port,
      [
        'POST /mcp HTTP/1.1',
        'Host: mcp.example.net',
        `Authorization: Bearer ${token}`,
        'Content-Type: application/json',
        'Accept: application/json, text/event-stream',
        `Content-Length: ${Buffer.byteLength(crashBody)}`,
        'Connection: close',
        '',
        crashBody,
      ].join('\r\n')
    );
    expect(crashRaw.startsWith('HTTP/1.1 500')).toBe(true);
  });

  it('enforces pre-auth HTTP rate limit with 429 before Bearer authentication', async () => {
    const token = crypto.randomBytes(24).toString('hex');
    const httpEnv = {
      MIKROTIK_HOST: 'https://192.0.2.1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-srv-password-123456',
      MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const httpBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(httpEnv, { readOnly: true, httpPort: 0 }), httpEnv)
    );
    closables.push(httpBundle);
    const started = await startStatelessHttpMcpServer(httpBundle, 0);
    closables.push(started);

    let gotPreAuth429 = false;
    for (let i = 0; i < 130; i += 1) {
      const r = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      await r.text();
      if (r.status === 429) {
        gotPreAuth429 = true;
        break;
      }
    }
    expect(gotPreAuth429).toBe(true);
  });

  it('covers cli.ts direct execution helpers, serve transport launch/shutdown hooks, and direct entrypoint', async () => {
    expect(isDirectExecution('')).toBe(false);
    expect(isDirectExecution('/nonexistent/path/to/cli.js')).toBe(false);
    const selfPath = path.resolve(process.cwd(), 'src', 'cli.ts');
    expect(isDirectExecution(selfPath, pathToFileURL(selfPath).href)).toBe(true);
    expect(
      isDirectExecution('/nonexistent/same.js', pathToFileURL('/nonexistent/same.js').href)
    ).toBe(true);

    const shortVer = await runCli(['-v'], { isTTY: true });
    expect(shortVer?.exitCode).toBe(0);
    expect(shortVer?.output.trim()).toBe(PACKAGE_VERSION);

    const secretReject = await runCli(['--password', 'leak'], { isTTY: false });
    expect(secretReject?.exitCode).toBe(2);
    expect(secretReject?.isError).toBe(true);
    expect(secretReject?.output).toContain('Security Error:');
    expect(secretReject?.output).toContain('--password');

    const ttyFlagRes = await runCli(['--read-only'], { isTTY: true });
    expect(ttyFlagRes?.exitCode).toBe(0);
    expect(ttyFlagRes?.output).toContain('Usage:');

    // Direct CLI entrypoint: stdout, stderr/isError, null result, custom IO, and fatal throw
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);

    await runDirectCliEntrypoint(['--version']);
    expect(stdoutSpy).toHaveBeenCalledWith(expect.stringContaining(PACKAGE_VERSION));
    expect(exitSpy).toHaveBeenCalledWith(0);

    await runDirectCliEntrypoint(['nonexistent-subcommand-xyz']);
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('Unknown command'));
    expect(exitSpy).toHaveBeenCalledWith(1);

    const customOut: string[] = [];
    const customErr: string[] = [];
    const customCodes: number[] = [];
    await runDirectCliEntrypoint(['-v'], {
      stdout: (s) => customOut.push(s),
      stderr: (s) => customErr.push(s),
      exit: (c) => customCodes.push(c),
    });
    expect(customOut.join('').trim()).toBe(PACKAGE_VERSION);
    expect(customCodes).toEqual([0]);

    await runDirectCliEntrypoint(['nonexistent-subcommand-xyz'], {
      stdout: (s) => customOut.push(s),
      stderr: (s) => customErr.push(s),
      exit: (c) => customCodes.push(c),
    });
    expect(customErr.join('')).toContain('Unknown command');
    expect(customCodes).toEqual([0, 1]);

    exitSpy.mockClear();
    await runDirectCliEntrypoint([], { runner: async () => null });
    expect(exitSpy).not.toHaveBeenCalled();

    exitSpy.mockClear();
    await runDirectCliEntrypoint([], {
      runner: async () => {
        throw new Error('fatal boom');
      },
    });
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('Fatal error: fatal boom'));
    expect(exitSpy).toHaveBeenCalledWith(1);

    // Exercise serve transport launch & installShutdownHooks (HTTP + stdio) safely without emitting real OS signals
    const capturedSignals: Array<() => void> = [];
    const capturedStdinEnd: Array<() => void> = [];
    vi.spyOn(process, 'once').mockImplementation(((event: string, listener: () => void) => {
      if (event === 'SIGTERM' || event === 'SIGINT') {
        capturedSignals.push(listener);
      }
      return process;
    }) as never);
    vi.spyOn(process.stdin, 'once').mockImplementation(((event: string, listener: () => void) => {
      if (event === 'end') {
        capturedStdinEnd.push(listener);
      }
      return process.stdin;
    }) as never);

    const freePort = await new Promise<number>((resolve, reject) => {
      const s = net.createServer();
      s.once('error', reject);
      s.listen(0, '127.0.0.1', () => {
        const addr = s.address();
        const port = addr && typeof addr === 'object' ? addr.port : 0;
        s.close(() => resolve(port));
      });
    });
    const httpToken = crypto.randomBytes(24).toString('hex');
    const serveEnv = {
      MIKROTIK_HOST: 'https://192.0.2.1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-cli-serve-pass-123456',
      MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: String(freePort),
      MCP_HTTP_BEARER_TOKEN: httpToken,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    exitSpy.mockClear();
    const httpLaunch = await runCli(
      ['serve', '--transport', 'http', '--port', String(freePort), '--read-only'],
      { isTTY: false, env: serveEnv }
    );
    expect(httpLaunch).toBeNull();
    expect(capturedSignals.length).toBeGreaterThanOrEqual(2);
    capturedSignals[0]!();
    capturedSignals[1]!();
    await new Promise((r) => setTimeout(r, 40));
    expect(exitSpy).toHaveBeenCalledWith(0);

    exitSpy.mockClear();
    capturedSignals.length = 0;
    const stdioLaunch = await runCli(['serve', '--stdio', '--read-only'], {
      isTTY: false,
      env: serveEnv,
    });
    expect(stdioLaunch).toBeNull();
    expect(capturedSignals.length).toBeGreaterThanOrEqual(1);
    capturedSignals[0]!();
    for (const endFn of capturedStdinEnd) {
      endFn();
    }
    await new Promise((r) => setTimeout(r, 40));
    expect(exitSpy).toHaveBeenCalledWith(0);
  });
});
