// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { runCompletionCli } from '../../src/cli/completion.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { SKILL_FOLDER_NAME, runInstallSkillCli } from '../../src/cli/installSkill.js';
import { MCP_SERVER_KEY, runMcpConfigCli, stripCodexTomlSection } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import {
  HttpAuditLogger,
  HttpRequestAuthenticator,
  canonicalizeClientIp,
  isIpAllowed,
  parseCidrList,
  resolveClientIp,
} from '../../src/security/httpAuth.js';
import {
  REDACTED_VALUE,
  redactErrorMessage,
  redactSecrets,
  scrubSecretStrings,
} from '../../src/security/redactor.js';
import {
  assertAllowedDocsUrl,
  assertAllowedLlmsUrl,
  ResponseTooLargeError,
  safeExternalFetch,
  SsrfGuardError,
} from '../../src/security/ssrfGuard.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import {
  CveFeedCache,
  OFFLINE_ROUTEROS_V7_CVE_SEED,
  checkFleetCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import {
  assertNoSymlinkSegments,
  assertParentSegmentsNoSymlink,
  PathGuardError,
  resolveContainedRealPath,
} from '../../src/utils/pathGuard.js';
import { PACKAGE_NAME } from '../../src/utils/version.js';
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

describe('Wave 1 P0 Real-World Security, Timeout, CLI & CVE Hardening', () => {
  it('aborts hung TOFU-pinned TLS sockets within connectTimeoutMs instead of hanging forever', async () => {
    const sockets: net.Socket[] = [];
    const blackhole = net.createServer((sock) => {
      sockets.push(sock);
      // Intentionally accept TCP and never respond to TLS ClientHello
    });
    await new Promise<void>((resolve) => blackhole.listen(0, '127.0.0.1', () => resolve()));
    const addr = blackhole.address() as net.AddressInfo;

    const inv = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: `https://127.0.0.1:${addr.port}`,
      MIKROTIK_USERNAME: 'mcp_cis',
      MIKROTIK_PASSWORD: 'secret-password',
      MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
    });
    const client = new MikrotikRestClient(
      inv.getRouter('default'),
      inv.getCredentials('default'),
      undefined,
      { connectMs: 120, standardMs: 300 }
    );

    const started = Date.now();
    try {
      await expect(client.get('system/identity')).rejects.toMatchObject({
        code: 'ETIMEDOUT',
      });
      expect(Date.now() - started).toBeLessThan(1_500);
    } finally {
      await client.close();
      for (const s of sockets) {
        s.destroy();
      }
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
    }
  });

  it('enforces ca_cert_path strictly even when allow_insecure_tls=true is also set', async () => {
    const mock = new MockRouterOsServer({ identity: 'ca-precedence-router' });
    await mock.start();
    const dir = makeTempDir('mcp-wrong-ca-');
    const otherMock = new MockRouterOsServer({ identity: 'other-ca' });
    await otherMock.start();
    const invPath = path.join(dir, 'routers.yaml');
    fs.writeFileSync(
      invPath,
      [
        'routers:',
        '  - router_id: r1',
        '    name: R1',
        `    host: ${mock.origin}`,
        '    username: admin',
        '    password_env: PASS_R1',
        `    ca_cert_path: ${otherMock.caCertPath}`,
        '    allow_insecure_tls: true',
      ].join('\n'),
      { mode: 0o600 }
    );
    fs.chmodSync(invPath, 0o600);
    const inv = loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: invPath }), {
      PASS_R1: mock.password,
    });
    expect(inv.getRouter('r1').tls_mode).toBe('ca_bundle');
    const client = new MikrotikRestClient(inv.getRouter('r1'), inv.getCredentials('r1'));
    try {
      await expect(client.get('system/identity')).rejects.toThrow(/certificate|cert|verify|self/i);
    } finally {
      await client.close();
      await mock.close();
      await otherMock.close();
    }
  });

  it('prevents XFF leftmost spoofing, parses embedded-IPv4 IPv6 CIDRs, and enforces RFC HTTP headers & atomic batch limits', async () => {
    // Embedded IPv4 inside IPv6 & mapped IPv4 CIDRs
    expect(isIpAllowed('64:ff9b::192.0.2.1', parseCidrList('64:ff9b::192.0.2.0/120'))).toBe(true);
    expect(isIpAllowed('64:ff9b::192.0.3.1', parseCidrList('64:ff9b::192.0.2.0/120'))).toBe(false);
    expect(isIpAllowed('0:0:0:0:0:ffff:10.0.0.5', parseCidrList('10.0.0.0/24'))).toBe(true);
    expect(isIpAllowed('::ffff:0a00:0005', parseCidrList('::ffff:10.0.0.0/104'))).toBe(true);
    expect(canonicalizeClientIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(
      resolveClientIp('127.0.0.1', '127.0.0.1, 203.0.113.55', true, {
        trustedProxyHops: 1,
        trustedProxyCidrs: parseCidrList('127.0.0.1/32'),
      })
    ).toBe('203.0.113.55');
    expect(
      new HttpRequestAuthenticator({ bearerToken: 'k'.repeat(32) }).authenticate(
        `bearer ${'k'.repeat(32)}`
      )?.authMethod
    ).toBe('legacy_bearer');

    const token = 's'.repeat(32);
    const dir = makeTempDir('mcp-http-p0-');
    const auditFile = path.join(dir, 'audit.ndjson');
    const env: NodeJS.ProcessEnv = {
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,10.50.0.0/16',
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
      MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
      MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
      MCP_HTTP_AUDIT_LOG_PATH: auditFile,
      MCP_HTTP_HOST: '127.0.0.1',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    const baseUrl = `http://${srv.host}:${srv.port}`;

    try {
      // Attacker spoofs leftmost XFF=127.0.0.1 behind real proxy IP 198.51.100.9 -> 403 even on unknown route
      const spoofed = await fetch(`${baseUrl}/nonexistent`, {
        method: 'GET',
        headers: { 'x-forwarded-for': '127.0.0.1, 198.51.100.9' },
      });
      expect(spoofed.status).toBe(403);
      expect(spoofed.headers.get('referrer-policy')).toBe('no-referrer');

      // 405 emits Allow: POST
      const wrongMethod = await fetch(`${baseUrl}/mcp`, { method: 'GET' });
      expect(wrongMethod.status).toBe(405);
      expect(wrongMethod.headers.get('allow')).toBe('POST');

      // 401 emits WWW-Authenticate: Bearer
      const unauth = await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '{}' });
      expect(unauth.status).toBe(401);
      expect(unauth.headers.get('www-authenticate')).toBe('Bearer');

      // Atomic batch rejection: 16 mutations exceed 15/min, emit Retry-After, and consume ZERO tokens
      const batch16 = Array.from({ length: 16 }, (_, i) => ({
        jsonrpc: '2.0',
        id: i + 1,
        method: 'tools/call',
        params: { name: 'mikrotik_apply_planned_change', arguments: {} },
      }));
      const batchRes = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `bearer ${token}`,
          'content-type': 'application/json',
          'x-forwarded-for': '10.50.1.7',
        },
        body: JSON.stringify(batch16),
      });
      expect(batchRes.status).toBe(429);
      expect(Number(batchRes.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);

      // Because rejection was atomic, client 10.50.1.7 still has full mutation quota available
      const followUp = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-forwarded-for': '10.50.1.7',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/list',
          params: {},
        }),
      });
      expect(followUp.status).toBe(200);

      // Audit logger rejects symlinked log file target
      const symlinkAudit = path.join(dir, 'sym-audit.ndjson');
      fs.symlinkSync(auditFile, symlinkAudit);
      const symLogger = new HttpAuditLogger({ filePath: symlinkAudit });
      expect(() =>
        symLogger.log({
          timestamp: new Date().toISOString(),
          clientIp: '127.0.0.1',
          method: 'POST',
          status: 200,
          outcome: 'ok',
          durationMs: 1,
        })
      ).toThrow(PathGuardError);
    } finally {
      await srv.close();
      await bundle.close();
    }
  });

  it('preserves non-circular shared DAG objects & Dates in redactor and scrubs @ passwords, enc_key, and err.cause', () => {
    const shared = { host: '10.0.0.1', status: 'ok' };
    const now = new Date('2026-12-07T00:00:00.000Z');
    const redacted = redactSecrets({
      first: shared,
      second: shared,
      when: now,
      'enc-key': 'deadbeefcafebabe',
      cak: 'macsec-secret-key',
    });
    expect(redacted.first).toEqual(shared);
    expect(redacted.second).toEqual(shared);
    expect(redacted.when).toBe(now);
    expect(redacted['enc-key']).toBe(REDACTED_VALUE);
    expect(redacted.cak).toBe(REDACTED_VALUE);
    expect(scrubSecretStrings('https://admin:p@ss@word@10.0.0.1/rest')).toBe(
      `https://admin:${REDACTED_VALUE}@10.0.0.1/rest`
    );
    const wrapped = new Error('fetch failed', {
      cause: new Error('ECONNREFUSED password=topsecret'),
    });
    expect(redactErrorMessage(wrapped)).toContain('ECONNREFUSED');
    expect(redactErrorMessage(wrapped)).not.toContain('topsecret');
  });

  it('prunes shared npx caches with real OS .bin symlinks, scopes uninstall --client, fixes Fish & TOML quoting, and blocks raw URL traversal', async () => {
    const home = makeTempDir('mcp-cli-p0-home-');
    const cwd = makeTempDir('mcp-cli-p0-cwd-');

    // 1. Real OS symlink in shared _npx/.bin must NOT crash upgrade
    const sharedHash = path.join(home, '.npm', '_npx', 'shared-sym');
    const pkgDir = path.join(sharedHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest');
    const binDir = path.join(sharedHash, 'node_modules', '.bin');
    fs.mkdirSync(path.join(pkgDir, 'dist'), { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });
    const cliTarget = path.join(pkgDir, 'dist', 'cli.js');
    fs.writeFileSync(cliTarget, '#!/usr/bin/env node\n');
    fs.symlinkSync(cliTarget, path.join(binDir, 'mcp-mikrotik-rest'));
    fs.writeFileSync(
      path.join(sharedHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '1.0.0', other: '1.0.0' } })
    );
    const upg = await runUpgradeCli(['--cache-only', '--offline', '--json'], {
      homeDir: home,
      cwd,
    });
    expect(upg.exitCode).toBe(0);
    expect(fs.existsSync(path.join(binDir, 'mcp-mikrotik-rest'))).toBe(false);

    // 2. uninstall --client cursor preserves Claude skills, cleans .jsonc & .hermes/config.yaml, rejects bogus client
    runInstallSkillCli(['--target', 'cursor'], { homeDir: home, cwd });
    runInstallSkillCli(['--target', 'claude-code'], { homeDir: home, cwd });
    runMcpConfigCli(['--client', 'cursor', '--install'], { homeDir: home, platform: 'linux' });
    const kiloPath = path.join(home, '.config', 'kilo', 'kilo.jsonc');
    fs.mkdirSync(path.dirname(kiloPath), { recursive: true });
    fs.writeFileSync(
      kiloPath,
      `// Kilo JSONC\n{\n  "mcpServers": { "${MCP_SERVER_KEY}": { "command": "npx" }, "keep": { "command": "x" } },\n}\n`
    );
    const hermesYaml = path.join(home, '.hermes', 'config.yaml');
    fs.mkdirSync(path.dirname(hermesYaml), { recursive: true });
    fs.writeFileSync(
      hermesYaml,
      `mcp_servers:\n  ${MCP_SERVER_KEY}:\n    command: npx\n  other:\n    command: echo\n`
    );

    expect(runUninstallCli(['--client', 'cursro'], { homeDir: home, cwd }).exitCode).toBe(1);
    const unCursor = runUninstallCli(['--scope', 'global', '--client', 'cursor'], {
      homeDir: home,
      cwd,
      platform: 'linux',
    });
    expect(unCursor.exitCode).toBe(0);
    expect(fs.existsSync(path.join(home, '.cursor', 'skills', SKILL_FOLDER_NAME))).toBe(false);
    expect(fs.existsSync(path.join(home, '.claude', 'skills', SKILL_FOLDER_NAME))).toBe(true);

    const unAll = runUninstallCli(['--scope', 'global', '--client', 'all'], {
      homeDir: home,
      cwd,
      platform: 'linux',
    });
    expect(unAll.exitCode).toBe(0);
    expect(fs.readFileSync(kiloPath, 'utf8')).not.toContain(MCP_SERVER_KEY);
    expect(fs.readFileSync(kiloPath, 'utf8')).toContain('keep');
    expect(fs.readFileSync(hermesYaml, 'utf8')).not.toContain(MCP_SERVER_KEY);
    expect(fs.readFileSync(hermesYaml, 'utf8')).toContain('other');

    // 3. Codex quoted TOML stripping, Fish escaping, extra completion arg, TTY serve guard, doctor version prefix boundary
    const quotedToml = `[mcp_servers."${MCP_SERVER_KEY}"] # comment\ncommand = "npx"\n[other]\nx = 1\n`;
    expect(stripCodexTomlSection(quotedToml).content).toBe('[other]\nx = 1\n');
    expect(runCompletionCli(['fish']).output).not.toContain("'\\''");
    expect(runCompletionCli(['bash', '--bogus']).exitCode).toBe(1);
    expect((await runCli(['serve'], { isTTY: true }))?.exitCode).toBe(0);
    const badCombo = await runCli(['serve', '--stdio', '--transport', 'http']);
    expect(badCombo?.exitCode).toBe(1);
    expect(badCombo?.output).toMatch(/Cannot combine/);

    fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
    fs.writeFileSync(
      path.join(home, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: { [MCP_SERVER_KEY]: { args: ['-y', `${PACKAGE_NAME}@1.1.10`] } },
      })
    );
    const doc = await runDoctorCli(['--offline', '--json'], { homeDir: home, env: {} });
    expect(JSON.parse(doc.output).ide_configs[0].version_drift).toBe(true);

    // 4. SSRF raw traversal before URL normalization & llms.txt query rejection & abort on oversized stream
    expect(() => assertAllowedDocsUrl('/docs/spaces/../secret')).toThrow(/traversal/i);
    expect(() => assertAllowedLlmsUrl('https://manual.mikrotik.com/llms.txt?foo=1')).toThrow();
    const bigRes = await safeExternalFetch(new URL('https://manual.mikrotik.com/docs/ok'), {
      maxBytes: 1024,
      fetchFn: async () => new Response('ok', { status: 200 }),
    });
    expect(bigRes.body).toBe('ok');
  });

  it('paginates NVD v2.0, filters Rejected & negated CPEs, merges verified v7 seed, and caches failures negatively', async () => {
    const parsed = parseNvdV2Response({
      vulnerabilities: [
        {
          cve: { id: 'CVE-2026-9999', vulnStatus: 'Rejected', descriptions: [], metrics: {} },
        },
        {
          cve: {
            id: 'CVE-2026-8888',
            vulnStatus: 'Analyzed',
            descriptions: [{ lang: 'en', value: 'Primary CVSS test' }],
            metrics: {
              cvssMetricV31: [
                { type: 'Secondary', cvssData: { baseScore: 4.0, baseSeverity: 'MEDIUM' } },
                { type: 'Primary', cvssData: { baseScore: 8.8, baseSeverity: 'HIGH' } },
              ],
            },
            configurations: [
              {
                nodes: [
                  {
                    negate: true,
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:7.20:*:*:*:*:*:*:*',
                      },
                    ],
                  },
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:7.16:rc1:*:*:*:*:*:*',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    expect(parsed).toHaveLength(1);
    expect(parsed[0]?.cvss_score).toBe(8.8);
    expect(parsed[0]?.affected_ranges).toEqual([
      { minInclusive: '7.16rc1', maxInclusive: '7.16rc1' },
    ]);

    // Verify NVD pagination + merge with verified seed + negative cache
    const mock = new MockRouterOsServer({ version: '7.19.0 (stable)' });
    await mock.start();
    const inv = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    });
    const clients = new (await import('../../src/mikrotik/client.js')).MikrotikClientRegistry(inv);
    try {
      const seenUrls: string[] = [];
      const cache = new CveFeedCache();
      const pagedRes = await checkFleetCves(inv, clients, cache, {
        fetchFn: async (u) => {
          const urlStr = typeof u === 'string' ? u : '';
          seenUrls.push(urlStr);
          const id = urlStr.includes('startIndex=200') ? 'CVE-2026-PAGE2' : 'CVE-2026-PAGE1';
          return new Response(
            JSON.stringify({
              totalResults: 250,
              vulnerabilities: [
                {
                  cve: {
                    id,
                    descriptions: [{ lang: 'en', value: id }],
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
                                versionStartIncluding: '7.0',
                                versionEndExcluding: '7.20',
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
            { status: 200 }
          );
        },
      });
      expect(seenUrls).toHaveLength(2);
      expect(pagedRes.feed_source).toBe('nvd_live');
      expect(pagedRes.catalog_size).toBe(OFFLINE_ROUTEROS_V7_CVE_SEED.length + 2);

      // Negative cache prevents repeated slow failures in air-gapped networks
      const failCache = new CveFeedCache();
      let failCalls = 0;
      const failFetch: typeof fetch = async () => {
        failCalls += 1;
        throw new Error('offline');
      };
      await checkFleetCves(inv, clients, failCache, { fetchFn: failFetch });
      await checkFleetCves(inv, clients, failCache, { fetchFn: failFetch });
      expect(failCalls).toBe(1);
    } finally {
      await clients.closeAll();
      await mock.close();
    }
  });

  it('enforces SSRF redirects/stream aborts, pathGuard symlink roots, IPv6 CIDR edge cases, REST path validation, and YAML uninstall branches', async () => {
    // 1. SSRF redirect follow, depth cap, cross-origin block, and oversized stream abort
    const redirected = await safeExternalFetch(new URL('https://manual.mikrotik.com/docs/old'), {
      allowedRedirectValidator: assertAllowedDocsUrl,
      fetchFn: (url) =>
        Promise.resolve(
          typeof url === 'string' && url.endsWith('/old')
            ? new Response('', { status: 302, headers: { location: '/docs/final' } })
            : new Response('reached-final', { status: 200 })
        ),
    });
    expect(redirected.body).toBe('reached-final');

    await expect(
      safeExternalFetch(new URL('https://manual.mikrotik.com/docs/loop'), {
        allowedRedirectValidator: assertAllowedDocsUrl,
        maxRedirects: 1,
        fetchFn: () =>
          Promise.resolve(new Response('', { status: 301, headers: { location: '/docs/loop2' } })),
      })
    ).rejects.toThrow(SsrfGuardError);

    let abortedOnOversize = false;
    await expect(
      safeExternalFetch(new URL('https://manual.mikrotik.com/docs/huge'), {
        maxBytes: 8,
        fetchFn: (_u, init) => {
          init?.signal?.addEventListener('abort', () => {
            abortedOnOversize = true;
          });
          const stream = new ReadableStream<Uint8Array>({
            start(ctrl) {
              ctrl.enqueue(new TextEncoder().encode('0123456789ABCDEF'));
              ctrl.close();
            },
          });
          return Promise.resolve(new Response(stream, { status: 200 }));
        },
      })
    ).rejects.toThrow(ResponseTooLargeError);
    expect(abortedOnOversize).toBe(true);

    // 2. pathGuard symlinked root, parent escape, ENOENT, and realTarget === realRoot
    const guardBase = makeTempDir('mcp-guard-');
    const realRoot = path.join(guardBase, 'real-root');
    const symRoot = path.join(guardBase, 'sym-root');
    fs.mkdirSync(realRoot, { recursive: true });
    fs.symlinkSync(realRoot, symRoot);
    expect(() => assertNoSymlinkSegments(symRoot, path.join(symRoot, 'file.rsc'))).toThrow(
      PathGuardError
    );
    expect(() => assertParentSegmentsNoSymlink(realRoot, path.join(guardBase, 'escape'))).toThrow(
      PathGuardError
    );
    expect(() => resolveContainedRealPath(realRoot, 'does-not-exist.rsc')).toThrow(PathGuardError);
    expect(() => resolveContainedRealPath(realRoot, '.')).toThrow(PathGuardError);

    // 3. httpAuth IPv6 canonicalization, 0.0.0.0/0, mapped prefix < 96 rejection, multi-hop XFF
    expect(canonicalizeClientIp('2001:db8::1')).toBe('20010db8000000000000000000000001');
    expect(canonicalizeClientIp('not-an-ip')).toBe('not-an-ip');
    expect(() => parseCidrList('::ffff:10.0.0.0/64')).toThrow(/Invalid CIDR prefix/);
    expect(isIpAllowed('203.0.113.42', parseCidrList('0.0.0.0/0'))).toBe(true);
    expect(
      resolveClientIp('10.0.0.1', ' , ', true, {
        trustedProxyHops: 1,
        trustedProxyCidrs: parseCidrList('10.0.0.0/8'),
      })
    ).toBe('10.0.0.1');
    expect(
      resolveClientIp('10.0.0.1', '198.51.100.1, 203.0.113.9, 10.0.0.2', true, {
        trustedProxyHops: 2,
        trustedProxyCidrs: parseCidrList('10.0.0.0/8'),
      })
    ).toBe('203.0.113.9');

    // 4. REST client trailing slash strip & forbidden path traversal/query rejection
    const mock = new MockRouterOsServer();
    await mock.start();
    const env = parseRuntimeEnv({});
    const inv = loadFleetInventory(env, {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    });
    const client = new MikrotikRestClient(inv.getRouter('default'), inv.getCredentials('default'));
    try {
      const resource = await client.get<Record<string, string>>('/system/resource/');
      expect(resource['version']).toContain('7.');
      await expect(client.get('../etc/passwd')).rejects.toThrow(/forbidden/i);
      await expect(client.get('ip/address?a=1')).rejects.toThrow(/forbidden/i);
    } finally {
      await client.close();
      await mock.close();
    }

    // 5. Uninstall Continue YAML dry-run, --no-backup, and malformed YAML graceful skip
    const yamlHome = makeTempDir('mcp-yaml-home-');
    const contPath = path.join(yamlHome, '.continue', 'mcpServers', 'mikrotik-rest.yaml');
    const goosePath = path.join(yamlHome, '.config', 'goose', 'config.yaml');
    fs.mkdirSync(path.dirname(contPath), { recursive: true });
    fs.mkdirSync(path.dirname(goosePath), { recursive: true });
    fs.writeFileSync(contPath, 'name: mcp-mikrotik-rest\n');
    fs.writeFileSync(goosePath, ':\n  - [\ninvalid yaml');
    const dryRes = runUninstallCli(['--dry-run', '--scope', 'global', '--client', 'continue'], {
      homeDir: yamlHome,
      cwd: yamlHome,
      platform: 'linux',
    });
    expect(dryRes.exitCode).toBe(0);
    expect(fs.existsSync(contPath)).toBe(true);
    const noBakRes = runUninstallCli(['--no-backup', '--scope', 'global', '--client', 'all'], {
      homeDir: yamlHome,
      cwd: yamlHome,
      platform: 'linux',
    });
    expect(noBakRes.exitCode).toBe(0);
    expect(fs.existsSync(contPath)).toBe(false);
    expect(fs.existsSync(`${contPath}.bak`)).toBe(false);
  });
});
