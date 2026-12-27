// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { HttpAuditLogger, HttpRequestAuthenticator } from '../../src/security/httpAuth.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { startOtlpHttpCollector } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

function signRs256Jwt(privateKey: crypto.KeyObject, payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${header}.${body}`, 'ascii'), privateKey);
  return `${header}.${body}.${sig.toString('base64url')}`;
}

function sendRawHttp(opts: {
  readonly port: number;
  readonly method: string;
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}): Promise<{
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

describe('Task 5: HTTP Transport Security, RFC 9728, OIDC, Batch Limits, Chunked 413 & Elicitation operator_note', () => {
  const tempDirs: string[] = [];
  const closables: Array<{ close(): Promise<void> }> = [];

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('enforces strict Host validation (400), bracketed IPv6 RFC 9728 metadata, X-Forwarded-Proto https, and MCP_HTTP_PUBLIC_URL', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    const dir = makeTempDir('mcp-http-sec-');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pubPath = path.join(dir, 'jwt.pub');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });

    const baseEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TAGS: 'edge, prod-latam',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_JWT_PUBKEY_PATH: pubPath,
      MCP_HTTP_JWT_ISSUER: 'https://sso.isp.example',
      MCP_HTTP_JWT_AUDIENCE: 'mcp-mikrotik',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(baseEnv), baseEnv);
    expect(inv.getRouter('edge-01').tags).toEqual(['edge', 'prod-latam']);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push({ close: () => bundle.close() });
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(srv);

    // 1. Forged Host header -> 400
    const forged = await sendRawHttp({
      port: srv.port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource',
      headers: { host: 'evil.attacker.tld' },
    });
    expect(forged.status).toBe(400);

    // 2. Bracketed IPv6 Host -> valid bracketed RFC 9728 metadata URL + absolute WWW-Authenticate (Review Focus #2)
    const v6Meta = await sendRawHttp({
      port: srv.port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource/mcp',
      headers: { host: `[::1]:${srv.port}` },
    });
    expect(v6Meta.status).toBe(200);
    expect((JSON.parse(v6Meta.body) as { resource: string }).resource).toBe(
      `http://[::1]:${srv.port}/mcp`
    );

    const v6Challenge = await sendRawHttp({
      port: srv.port,
      method: 'POST',
      path: '/mcp',
      headers: { host: `[::1]:${srv.port}`, 'content-type': 'application/json' },
      body: '{}',
    });
    expect(v6Challenge.status).toBe(401);
    expect(v6Challenge.headers['www-authenticate']).toBe(
      `Bearer resource_metadata="http://[::1]:${srv.port}/.well-known/oauth-protected-resource"`
    );

    // 3a. OIDC JWT WITHOUT mikrotik:* scope is rejected fail-closed (401) even with mikrotik_role
    const oidcNoScopeJwt = signRs256Jwt(privateKey, {
      sub: 'alice-no-scope',
      iss: 'https://sso.isp.example',
      aud: 'mcp-mikrotik',
      scope: 'openid profile email',
      mikrotik_role: 'admin',
      exp: Math.floor(Date.now() / 1000) + 300,
    });
    const noScopeRes = await sendRawHttp({
      port: srv.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        host: `127.0.0.1:${srv.port}`,
        authorization: `Bearer ${oidcNoScopeJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(noScopeRes.status).toBe(401);

    // 3b. OIDC JWT with explicit mikrotik:* scopes + mikrotik_role: "admin" -> 200 OK
    const oidcJwt = signRs256Jwt(privateKey, {
      sub: 'alice-oidc',
      iss: 'https://sso.isp.example',
      aud: 'mcp-mikrotik',
      scope: 'openid profile email mikrotik:read mikrotik:audit mikrotik:mutate',
      mikrotik_role: 'admin',
      exp: Math.floor(Date.now() / 1000) + 300,
    });
    const oidcRes = await sendRawHttp({
      port: srv.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        host: `127.0.0.1:${srv.port}`,
        authorization: `Bearer ${oidcJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(oidcRes.status).toBe(200);

    // 4. JSON-RPC batch > 20 items -> 400 with -32600
    const batch25 = Array.from({ length: 25 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i + 1,
      method: 'tools/list',
      params: {},
    }));
    const batchRes = await sendRawHttp({
      port: srv.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        host: `127.0.0.1:${srv.port}`,
        authorization: `Bearer ${oidcJwt}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify(batch25),
    });
    expect(batchRes.status).toBe(400);
    expect(batchRes.body).toContain('-32600');

    // 5. Real chunked Transfer-Encoding > 1 MiB -> clean 413 JSON response without ECONNRESET
    const chunked413 = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port: srv.port,
          method: 'POST',
          path: '/mcp',
          headers: {
            host: `127.0.0.1:${srv.port}`,
            authorization: `Bearer ${oidcJwt}`,
            'content-type': 'application/json',
            'transfer-encoding': 'chunked',
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () =>
            resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
          );
        }
      );
      req.on('error', reject);
      const chunk = Buffer.alloc(128 * 1024, 'a');
      for (let i = 0; i < 10; i += 1) {
        if (!req.destroyed) {
          req.write(chunk);
        }
      }
      if (!req.destroyed) {
        req.end();
      }
    });
    expect(chunked413.status).toBe(413);
    expect(JSON.parse(chunked413.body)).toMatchObject({ error: 'Payload Too Large' });

    // 6. trustProxy: true + trusted proxy CIDR + explicit allowed hosts -> https:// metadata
    const proxyEnv: NodeJS.ProcessEnv = {
      ...baseEnv,
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_ALLOWED_HOSTS: 'mcp.isp.example',
      MCP_HTTP_ALLOWED_CIDRS: '0.0.0.0/0,::/0',
    };
    const proxyBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(proxyEnv), proxyEnv)
    );
    closables.push({ close: () => proxyBundle.close() });
    const proxySrv = await startStatelessHttpMcpServer(proxyBundle, 0);
    closables.push(proxySrv);
    const httpsMeta = await sendRawHttp({
      port: proxySrv.port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource',
      headers: {
        host: 'mcp.isp.example',
        'x-forwarded-proto': 'https',
        'x-forwarded-for': '203.0.113.10',
      },
    });
    expect(httpsMeta.status).toBe(200);
    expect((JSON.parse(httpsMeta.body) as { resource: string }).resource).toBe(
      'https://mcp.isp.example/mcp'
    );

    // 6b. Untrusted Host header rejected with 400 when MCP_HTTP_ALLOWED_HOSTS is configured
    const evilHostRes = await sendRawHttp({
      port: proxySrv.port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource',
      headers: {
        host: 'evil.example',
        'x-forwarded-proto': 'https',
        'x-forwarded-for': '203.0.113.10',
      },
    });
    expect(evilHostRes.status).toBe(400);
  });

  it('aborts hung HTTP MCP request at MCP_HTTP_REQUEST_TIMEOUT_MS=250, supports K8s symlinks & async HttpAuditLogger flush', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    const dir = makeTempDir('mcp-k8s-');
    // Kubernetes-style symlinked inventory & tokens.yaml with skipPermsCheck=true
    const realInv = path.join(dir, '..data-inv.yaml');
    fs.writeFileSync(
      realInv,
      [
        'routers:',
        '  - router_id: k8s-edge',
        '    name: k8s-edge',
        `    host: "${mock.origin}"`,
        `    username: "${mock.username}"`,
        '    password_env: K8S_ROUTER_PASS',
        '    role: EDGE_BGP',
        `    tls_fingerprint_sha256: "${mock.fingerprintSha256}"`,
      ].join('\n'),
      { mode: 0o644 }
    );
    const linkInv = path.join(dir, 'inventory.yaml');
    fs.symlinkSync(realInv, linkInv);

    const realTokens = path.join(dir, '..data-tokens.yaml');
    fs.writeFileSync(
      realTokens,
      [
        'tokens:',
        '  - principal_id: ops-inferred',
        '    token_env: K8S_OPS_TOKEN',
        '    scopes:',
        '      - mikrotik:read',
        '      - mikrotik:mutate',
      ].join('\n'),
      { mode: 0o644 }
    );
    const linkTokens = path.join(dir, 'tokens.yaml');
    fs.symlinkSync(realTokens, linkTokens);

    const prevK8sToken = process.env.K8S_OPS_TOKEN;
    process.env.K8S_OPS_TOKEN = 'fake-k8s-ops-token-0123456789abcdef';
    closables.push({
      close: async () => {
        if (prevK8sToken === undefined) {
          delete process.env.K8S_OPS_TOKEN;
        } else {
          process.env.K8S_OPS_TOKEN = prevK8sToken;
        }
      },
    });
    const k8sEnv: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: linkInv,
      MIKROTIK_SKIP_PERMS_CHECK: 'true',
      MIKROTIK_ALLOW_SYMLINKS: 'true',
      K8S_ROUTER_PASS: mock.password,
      K8S_OPS_TOKEN: 'fake-k8s-ops-token-0123456789abcdef',
      MCP_HTTP_SCOPED_TOKENS_FILE: linkTokens,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
      MCP_HTTP_REQUEST_TIMEOUT_MS: '250',
    };
    const cfg = parseRuntimeEnv(k8sEnv);
    expect(cfg.http.requestTimeoutMs).toBe(250);
    const inv = loadFleetInventory(cfg, k8sEnv);
    expect(inv.listRouters()[0]?.router_id).toBe('k8s-edge');

    const auth = new HttpRequestAuthenticator({
      scopedTokensFile: linkTokens,
      skipPermsCheck: true,
      allowSymlinks: true,
      env: k8sEnv,
    });
    const principal = auth.authenticate('Bearer fake-k8s-ops-token-0123456789abcdef');
    expect(principal?.role).toBe('operator');

    // Async audit logger with flush()
    const auditFile = path.join(dir, 'audit.jsonl');
    const logger = new HttpAuditLogger({ filePath: auditFile });
    logger.log({
      timestamp: new Date().toISOString(),
      clientIp: '127.0.0.1',
      method: 'POST',
      status: 200,
      outcome: 'ok',
      durationMs: 5,
    });
    await logger.flush();
    expect(fs.existsSync(auditFile)).toBe(true);
    expect(fs.statSync(auditFile).mode & 0o777).toBe(0o600);

    // Real 250ms HTTP request timeout abort backed by real delayed TLS socket (no leaked promise)
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push({ close: () => bundle.close() });
    mock.forcedDelayByPath.set('system/resource', 2_000);

    const srv = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(srv);

    const t0 = Date.now();
    const timedOut = await sendRawHttp({
      port: srv.port,
      method: 'POST',
      path: '/mcp',
      headers: {
        host: `127.0.0.1:${srv.port}`,
        authorization: 'Bearer fake-k8s-ops-token-0123456789abcdef',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 99,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'k8s-edge' } },
      }),
    });
    expect(timedOut.status).toBe(504);
    expect(Date.now() - t0).toBeLessThan(1_000);
  });

  it('preserves operator_note from MCP elicitation in ApplyPlannedChangeResult, audit log, and OTLP spans', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    const collector = await startOtlpHttpCollector();
    closables.push(collector);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_APPROVAL_MODE: 'elicitation-required',
      MCP_OTLP_ENDPOINT: collector.url,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push({ close: () => bundle.close() });

    const mcpServer = bundle.createMcpServer({ transportMode: 'stdio' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client(
      { name: 'elicit-note-client', version: '1.4.0' },
      { capabilities: { elicitation: { form: {} } } }
    );
    mcpClient.setRequestHandler(ElicitRequestSchema, () => ({
      action: 'accept' as const,
      content: { approve: true, operator_note: 'CHG-2026-4242 approved by NOC lead' },
    }));
    await Promise.all([mcpServer.connect(st), mcpClient.connect(ct)]);
    closables.push({
      close: async () => {
        await mcpClient.close();
        await mcpServer.close();
      },
    });

    const planRes = await mcpClient.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1,8.8.8.8' },
        justification: 'Update upstream DNS resolver',
      },
    });
    const planned = planRes.structuredContent as { proposal_id: string; confirmation_code: string };

    const applyRes = await mcpClient.callTool({
      name: 'mikrotik_apply_planned_change',
      arguments: {
        proposal_id: planned.proposal_id,
        confirmation_code: planned.confirmation_code,
        safemode_seconds: 60,
      },
    });
    const applied = applyRes.structuredContent as { status: string; operator_note?: string };
    expect(applied.status).toBe('APPLIED_AND_VERIFIED');
    expect(applied.operator_note).toBe('CHG-2026-4242 approved by NOC lead');

    await bundle.otlpRecorder.shutdown();
    const rawSpans = JSON.stringify(collector.batches);
    expect(rawSpans).toContain('CHG-2026-4242 approved by NOC lead');
  });
});
