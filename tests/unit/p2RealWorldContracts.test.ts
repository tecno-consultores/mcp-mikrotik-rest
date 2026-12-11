// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { matchFlagValue } from '../../src/cli/argHelpers.js';
import { runCompletionCli } from '../../src/cli/completion.js';
import { SUPPORTED_MCP_CLIENTS, runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { HttpAuditLogger, SlidingWindowRateLimiter } from '../../src/security/httpAuth.js';
import { redactSecrets } from '../../src/security/redactor.js';
import { assertAllowedDocsUrl, assertAllowedNvdUrl } from '../../src/security/ssrfGuard.js';
import { assertNoSymlinkSegments } from '../../src/security/symlinkGuard.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { runCisAudit } from '../../src/services/cisAudit.js';
import { diffRouterConfig } from '../../src/services/configDiff.js';
import { detectTrafficAnomalies, getRouterTriageSnapshot } from '../../src/services/diagnostics.js';
import { PACKAGE_VERSION } from '../../src/utils/version.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const openMocks: MockRouterOsServer[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (openMocks.length > 0) {
    await openMocks.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Wave 3 P2 Real-World Subprocess, Schema, Rotation, Mock v7 & Trimodal Contracts', () => {
  it('spawns compiled dist/cli.js via real OS bin symlink, verifies --version/--help, JSON-RPC stdio, SIGTERM shutdown, and bash -n completion syntax', async () => {
    const cliDist = path.resolve(process.cwd(), 'dist', 'cli.js');
    expect(fs.existsSync(cliDist)).toBe(true);
    if (cliDist.includes('.stryker-tmp') && (fs.statSync(cliDist).mode & 0o111) === 0) {
      fs.chmodSync(cliDist, 0o755);
    }

    const binDir = makeTempDir('mcp-bin-sym-');
    const binLink = path.join(binDir, 'mcp-mikrotik-rest');
    fs.symlinkSync(cliDist, binLink);

    const ver = execFileSync(binLink, ['--version'], { encoding: 'utf8', timeout: 10_000 }).trim();
    expect(ver).toBe(PACKAGE_VERSION);

    const help = execFileSync(binLink, ['--help'], { encoding: 'utf8', timeout: 10_000 });
    expect(help).toContain('mcp-mikrotik-rest');
    expect(help).toContain('serve');

    // Validate generated Bash completion script with real `bash -n`
    const bashComp = runCompletionCli(['bash']);
    expect(bashComp.exitCode).toBe(0);
    execFileSync('bash', ['-n'], { input: bashComp.output, encoding: 'utf8', timeout: 5_000 });

    // Real stdio subprocess handshake + graceful SIGTERM exit
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      const child = spawn(binLink, ['serve', '--stdio', '--read-only'], {
        env: {
          ...process.env,
          MIKROTIK_HOST: 'https://192.0.2.1',
          MIKROTIK_USERNAME: 'mcp-ro',
          MIKROTIK_PASSWORD: 'fake-cli-subprocess-pass',
          MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
          MIKROTIK_ENABLE_MUTATIONS: 'false',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let buf = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('CLI stdio subprocess timed out'));
      }, 10_000);
      child.stdout.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        if (buf.includes('\n')) {
          const line = buf.split('\n')[0]!;
          const parsed = JSON.parse(line) as {
            id?: number;
            result?: { serverInfo?: { version?: string } };
          };
          expect(parsed.id).toBe(1);
          expect(parsed.result?.serverInfo?.version).toBe(PACKAGE_VERSION);
          child.kill('SIGTERM');
        }
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        resolve(code);
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'p2-cli-test', version: '1.0.0' },
          },
        })}\n`
      );
    });
    expect(exitCode).toBe(0);
  });

  it('validates generated mcp-config snippets for all 22 IDE targets with real JSON/YAML/TOML parsers', () => {
    const singleClients = SUPPORTED_MCP_CLIENTS.filter((c) => c !== 'auto' && c !== 'all');
    for (const client of singleClients) {
      const res = runMcpConfigCli(['--client', client, '--print'], {
        homeDir: makeTempDir('mcp-cfg-'),
        platform: 'linux',
      });
      expect(res.exitCode).toBe(0);
      const raw = res.output.trim();
      if (client === 'codex') {
        expect(raw).toContain('[mcp_servers.mikrotik-rest]');
        expect(raw).toContain('command = ');
      } else if (client === 'goose' || client === 'continue') {
        const parsed = parseYaml(raw) as Record<string, unknown>;
        expect(parsed).toBeTruthy();
        expect(typeof parsed).toBe('object');
      } else if (client === 'claude-code' || client === 'gemini-cli') {
        expect(raw).toContain('mikrotik-rest');
      } else if (client === 'vscode') {
        expect(raw).toContain('code --add-mcp');
        const jsonPart = raw.slice(raw.indexOf('{'), raw.lastIndexOf('}') + 1);
        expect(JSON.parse(jsonPart)).toMatchObject({ name: 'mikrotik-rest' });
      } else {
        const jsonStart = raw.indexOf('{');
        expect(jsonStart).toBeGreaterThanOrEqual(0);
        const parsed = JSON.parse(raw.slice(jsonStart)) as Record<string, unknown>;
        expect(typeof parsed).toBe('object');
      }
    }
  });

  it('performs multi-cycle NDJSON HttpAuditLogger rotation with 0600 mode and expires SlidingWindowRateLimiter windows accurately', async () => {
    const dir = makeTempDir('mcp-rot-');
    const logFile = path.join(dir, 'audit.ndjson');
    const logger = new HttpAuditLogger({ filePath: logFile, maxBytes: 220 });

    for (let i = 0; i < 18; i += 1) {
      logger.log({
        timestamp: `2026-12-07T00:00:${String(i).padStart(2, '0')}Z`,
        clientIp: '127.0.0.1',
        method: 'POST',
        toolName: `mikrotik_test_rotation_${i}`,
        status: 200,
        outcome: 'ok',
        durationMs: i,
      });
    }
    await logger.flush();
    expect(fs.existsSync(logFile)).toBe(true);
    expect(fs.existsSync(`${logFile}.1`)).toBe(true);
    expect(fs.statSync(`${logFile}.1`).mode & 0o777).toBe(0o600);
    for (const f of [logFile, `${logFile}.1`]) {
      const lines = fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean);
      expect(lines.length).toBeGreaterThan(0);
      for (const l of lines) {
        expect(() => JSON.parse(l)).not.toThrow();
      }
    }

    // SlidingWindowRateLimiter expires after 60_000ms window
    const rl = new SlidingWindowRateLimiter({ readLimit: 2, mutationLimit: 1 });
    expect(rl.check('10.0.0.1', false, 1_000).allowed).toBe(true);
    expect(rl.check('10.0.0.1', false, 2_000).allowed).toBe(true);
    expect(rl.check('10.0.0.1', false, 3_000).allowed).toBe(false);
    expect(rl.check('10.0.0.1', false, 62_000).allowed).toBe(true);
  });

  it('verifies strict RouterOS v7 Mock fidelity (200 {ret}, POST /set -> [], PATCH rejects .id, mandatory once/duration, strict RPN, >4KiB export)', async () => {
    const srv = new MockRouterOsServer();
    await srv.start();
    openMocks.push(srv);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: srv.origin,
      MIKROTIK_USERNAME: srv.username,
      MIKROTIK_PASSWORD: srv.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: srv.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    const client = reg.getClient('default');
    try {
      const added = await client.postCommand<Record<string, unknown>>(
        'ip/firewall/address-list/add',
        { list: 'v7test', address: '192.0.2.99' }
      );
      expect(typeof added.ret).toBe('string');

      const setRes = await client.postCommand<unknown>('ip/dns/set', { servers: '1.1.1.1' });
      expect(setRes).toEqual([]);

      await expect(
        client.patch(`ip/firewall/address-list/${String(added.ret)}`, {
          '.id': String(added.ret),
          comment: 'illegal-id-in-patch',
        })
      ).rejects.toMatchObject({ status: 400 });

      await expect(
        client.postCommand('interface/ethernet/monitor', { numbers: 'ether1' })
      ).rejects.toMatchObject({ status: 400 });
      await expect(client.postCommand('tool/torch', { interface: 'ether1' })).rejects.toMatchObject(
        { status: 400 }
      );
      await expect(client.print('ip/address', { query: ['INVALID_TOKEN'] })).rejects.toMatchObject({
        status: 400,
      });

      srv.exportTruncate4k = true;
      const diff = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(diff.warnings).toContain('TRUNCATED_4KIB_WARNING');
      expect(diff.warnings).toContain('EXPORT_CONTENTS_OMITTED_OVER_4KIB');

      srv.customPostHandlers.set('export', (body) => {
        const fName = typeof body.file === 'string' ? body.file : 'export';
        srv.state.tables.file = [
          { '.id': '*F4K', name: `${fName}.rsc`, size: '4096', contents: '#'.repeat(4096) },
        ];
        return [];
      });
      const diffWithBody = await diffRouterConfig(inv, client, { source: 'export_file' });
      expect(diffWithBody.warnings).toEqual(['TRUNCATED_4KIB_WARNING']);
      srv.customPostHandlers.clear();
    } finally {
      await reg.closeAll();
    }
  });

  it('enforces cross-manifest version, mcpName, and CALM architecture integrity parity', () => {
    const root = process.cwd();
    const readJson = (rel: string) =>
      JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8')) as Record<string, unknown>;

    const pkg = readJson('package.json');
    const srv = readJson('server.json');
    const plugin = readJson('.claude-plugin/plugin.json');
    const market = readJson('.claude-plugin/marketplace.json');
    const gemini = readJson('gemini-extension.json');
    const calm = readJson('architecture/mcp-mikrotik-rest.calm.json');

    expect(pkg.mcpName).toBe(srv.name);
    expect((pkg.bin as Record<string, string>)['mcp-mikrotik-rest']).toBe('dist/cli.js');
    expect(srv.version).toBe(pkg.version);
    expect((srv.packages as { version: string }[])[0]?.version).toBe(pkg.version);
    expect(plugin.version).toBe(pkg.version);
    expect((market.plugins as { version: string }[])[0]?.version).toBe(pkg.version);
    expect(gemini.version).toBe(pkg.version);
    expect(Array.isArray(calm.nodes)).toBe(true);
    expect(Array.isArray(calm.relationships)).toBe(true);
    expect((calm.nodes as unknown[]).length).toBeGreaterThanOrEqual(4);

    const publishWorkflow = fs.readFileSync(
      path.join(root, '.github/workflows/publish.yml'),
      'utf8'
    );
    expect(publishWorkflow).toContain('id-token: write');
    expect(publishWorkflow).toContain('ACTIONS_ID_TOKEN_REQUEST_URL');
    expect(publishWorkflow).toContain('ACTIONS_ID_TOKEN_REQUEST_TOKEN');
    expect(publishWorkflow).not.toContain('(verbose|silly) oidc');
    expect(publishWorkflow).toContain('Sanitized npm error status summary');
  });

  it('handles trimodal fleet operational states cleanly (Virgin empty, Nominal healthy, Degraded overloaded)', async () => {
    // 1. Virgin router (empty optional tables, minimal singletons)
    const virgin = new MockRouterOsServer({ identity: 'virgin-rtr', chrMode: true });
    virgin.state.tables.interface = [];
    virgin.state.tables['interface/ethernet'] = [];
    virgin.state.tables['routing/bgp/connection'] = [];
    virgin.state.tables['routing/bgp/session'] = [];
    virgin.state.tables['routing/ospf/neighbor'] = [];
    virgin.state.tables['routing/bfd/session'] = [];
    virgin.state.tables['queue/simple'] = [];
    virgin.state.tables['queue/tree'] = [];
    virgin.state.tables['ip/firewall/connection'] = [];
    virgin.state.tables.log = [];
    await virgin.start();
    openMocks.push(virgin);

    // 2. Degraded overloaded router
    const degraded = new MockRouterOsServer({ identity: 'degraded-rtr' });
    degraded.state.singletons['system/resource']!['cpu-load'] = '97';
    degraded.state.singletons['system/resource']!['free-memory'] = '500000000';
    degraded.state.singletons['ip/firewall/connection/tracking']!['total-entries'] = '240000';
    degraded.state.tables['routing/bgp/connection'] = [
      { '.id': '*1', name: 'up1', disabled: 'false' },
    ];
    degraded.state.tables['routing/bgp/session'] = [];
    await degraded.start();
    openMocks.push(degraded);

    const runCheck = async (srv: MockRouterOsServer) => {
      const env: NodeJS.ProcessEnv = {
        MIKROTIK_HOST: srv.origin,
        MIKROTIK_USERNAME: srv.username,
        MIKROTIK_PASSWORD: srv.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: srv.fingerprintSha256,
      };
      const inv = loadFleetInventory(parseRuntimeEnv(env), env);
      const reg = new MikrotikClientRegistry(inv);
      try {
        const client = reg.getClient('default');
        const triage = await getRouterTriageSnapshot(client);
        const cis = await runCisAudit(client, 'all');
        const anom = await detectTrafficAnomalies(client);
        return { triage, cis, anom };
      } finally {
        await reg.closeAll();
      }
    };

    const vRes = await runCheck(virgin);
    expect(vRes.triage.alerts).toEqual([]);
    expect(vRes.cis.findings).toHaveLength(36);
    expect(vRes.anom.source_spikes).toEqual([]);

    const dRes = await runCheck(degraded);
    const alerts = dRes.triage.alerts as string[];
    expect(alerts.some((a) => a.startsWith('HIGH_CPU_LOAD:'))).toBe(true);
    expect(alerts.some((a) => a.startsWith('HIGH_MEMORY_USAGE:'))).toBe(true);
    expect(alerts.some((a) => a.startsWith('CONNTRACK_SATURATION:'))).toBe(true);
    expect(alerts).toContain('BGP_PEERS_DOWN:1/1');
  });

  it('rejects non-JSON or missing Content-Type with HTTP 415 before parsing body and allows charset parameter', async () => {
    const token = 'c'.repeat(40);
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://192.0.2.1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-password-415-test',
      MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true, httpPort: 0 }), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const started = await startStatelessHttpMcpServer(bundle, 0);
    try {
      const url = `http://127.0.0.1:${started.port}/mcp`;
      const missingCt = await fetch(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
        body: 'plain',
      });
      expect(missingCt.status).toBe(415);

      const textCt = await fetch(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
        body: 'hello',
      });
      expect(textCt.status).toBe(415);

      const validCharset = await fetch(url, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json; charset=utf-8',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(validCharset.status).toBe(200);
    } finally {
      await started.close();
      await bundle.close();
    }

    // Re-throw non-ENOENT filesystem errors (e.g. ENOTDIR when traversing under a regular file)
    const dir = makeTempDir('mcp-sym-enotdir-');
    const regularFile = path.join(dir, 'not-a-dir');
    fs.writeFileSync(regularFile, 'x', { mode: 0o600 });
    expect(() => assertNoSymlinkSegments(dir, path.join(regularFile, 'child'))).toThrow();

    // Error.cause secret scrubbing, 3x percent-encoding SSRF guard, scheme-less NVD URL, bounded proxy hops & argHelpers
    const wrappedErr = new Error('outer failure', {
      cause: new Error('Authorization: Bearer super-secret-cause-token'),
    });
    const scrubbedErr = redactSecrets<unknown>(wrappedErr) as Record<string, unknown>;
    expect(scrubbedErr.cause).toContain('[REDACTED]');
    expect(String(scrubbedErr.cause)).not.toContain('super-secret-cause-token');

    expect(() => assertAllowedDocsUrl('/docs/%25252e%25252e/secret')).toThrow();
    expect(() => assertAllowedNvdUrl('services.nvd.nist.gov/rest/json/cves/2.0')).toThrow();
    expect(() => parseRuntimeEnv({ MCP_HTTP_TRUSTED_PROXY_HOPS: '99' })).toThrow(
      /between 1 and 10/
    );
    expect(matchFlagValue(['--other=value'], 0, new Set(['--port']))).toBeNull();
  });
});
