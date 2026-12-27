// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import {
  createMikrotikRuntimeBundle,
  evaluateHealthzRequest,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import { startOtlpHttpCollector } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function reserveFreePort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = addr && typeof addr === 'object' ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

afterEach(async () => {
  while (closables.length > 0) {
    await closables.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Wave 5 Real-World Integration Contracts (/healthz, CLIENT_DISCONNECTED, TLS SNI, HTTP SIGTERM & 5 MCP tools)', () => {
  it('serves lightweight unauthenticated GET /healthz outside audit log & rate limiter, even when loopback is excluded from MCP_HTTP_ALLOWED_CIDRS', async () => {
    expect(evaluateHealthzRequest('GET', '127.0.0.1').status).toBe(200);
    expect(evaluateHealthzRequest('HEAD', '127.0.0.1').status).toBe(200);
    expect(evaluateHealthzRequest('POST', '127.0.0.1')).toMatchObject({
      status: 405,
      headers: { Allow: 'GET, HEAD' },
    });
    expect(evaluateHealthzRequest(undefined, '127.0.0.1').status).toBe(405);
    expect(evaluateHealthzRequest('GET', '198.51.100.44').status).toBe(403);

    const mock = new MockRouterOsServer({ identity: 'hz-r1' });
    await mock.start();
    closables.push(mock);

    const dir = makeTempDir('w5-healthz-');
    const auditPath = path.join(dir, 'audit.ndjson');
    const token = crypto.randomBytes(24).toString('hex');
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'hz-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      // Explicitly exclude 127.0.0.1/32 to verify /healthz stays healthy behind external-only CIDR policies
      MCP_HTTP_ALLOWED_CIDRS: '203.0.113.0/24',
      MCP_HTTP_AUDIT_LOG_PATH: auditPath,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(srv);

    // 130 rapid /healthz probes (> 120/min pre-auth limiter) must ALL return 200 without audit entries
    for (let i = 0; i < 130; i += 1) {
      const resp = await fetch(`http://127.0.0.1:${srv.port}/healthz`);
      expect(resp.status).toBe(200);
      if (i === 0) {
        expect(await resp.json()).toEqual({ status: 'ok' });
        expect(resp.headers.get('x-content-type-options')).toBe('nosniff');
      } else {
        await resp.text();
      }
    }
    const badMethod = await fetch(`http://127.0.0.1:${srv.port}/healthz`, { method: 'POST' });
    expect(badMethod.status).toBe(405);
    expect(badMethod.headers.get('allow')).toBe('GET, HEAD');

    await srv.close();
    expect(fs.existsSync(auditPath)).toBe(false);
  });

  it('connects over real TLS SNI using hostname localhost and handles real TCP CLIENT_DISCONNECTED preserving CLOSED/HALF_OPEN breaker state & finally cleanup', async () => {
    const mock = new MockRouterOsServer({ identity: 'sni-disc-r1', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);

    // 1. Real TLS SNI hostname ('localhost' is in MockRouterOsServer SAN)
    const sniEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: `https://localhost:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'sni-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: 'd'.repeat(40),
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(sniEnv), sniEnv);
    const sniClient = new MikrotikRestClient(inv.getRouter('sni-r1'), inv.getCredentials('sni-r1'));
    closables.push(sniClient);
    const ident = await sniClient.get<Record<string, unknown>>('system/identity');
    expect(ident.name).toBe('sni-disc-r1');

    // 2. Real TCP socket destruction mid-flight -> CLIENT_DISCONNECTED preserves CLOSED & HALF_OPEN
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(srv);
    const client = bundle.ctx.clients.getClient('sni-r1');

    const sendAndDestroySocket = async (rpcBody: Record<string, unknown>): Promise<void> => {
      const payload = JSON.stringify(rpcBody);
      await new Promise<void>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: srv.port }, () => {
          sock.write(
            [
              'POST /mcp HTTP/1.1',
              `Host: 127.0.0.1:${srv.port}`,
              `Authorization: Bearer ${'d'.repeat(40)}`,
              'Content-Type: application/json',
              'Accept: application/json, text/event-stream',
              `Content-Length: ${Buffer.byteLength(payload)}`,
              '',
              payload,
            ].join('\r\n')
          );
          setTimeout(() => {
            sock.destroy();
            resolve();
          }, 90);
        });
        sock.once('error', reject);
      });
    };

    // (a) CLOSED -> CLIENT_DISCONNECTED keeps CLOSED with 0 failures
    mock.forcedDelayByPath.set('ip/address/print', 600);
    await sendAndDestroySocket({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'mikrotik_query_readonly',
        arguments: { router_id: 'sni-r1', ros_path: 'ip/address' },
      },
    });
    await new Promise((r) => setTimeout(r, 150));
    expect(client.getCircuitSnapshot().state).toBe('CLOSED');
    expect(client.getCircuitSnapshot().consecutiveFailures).toBe(0);

    // (b) HALF_OPEN -> CLIENT_DISCONNECTED releases probe without prematurely closing breaker
    const breaker = (
      client as unknown as {
        circuitBreaker: {
          recordFailure(nowMs?: number): void;
          checkAllowance(nowMs?: number): { allowed: boolean };
          getSnapshot(nowMs?: number): { state: string };
        };
      }
    ).circuitBreaker;
    const baseTime = Date.now() - 60_000;
    for (let i = 0; i < 5; i += 1) {
      breaker.recordFailure(baseTime);
    }
    expect(client.getCircuitSnapshot().state).toBe('HALF_OPEN');

    await sendAndDestroySocket({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'mikrotik_query_readonly',
        arguments: { router_id: 'sni-r1', ros_path: 'ip/address' },
      },
    });
    await new Promise((r) => setTimeout(r, 150));
    // Must remain HALF_OPEN (NOT CLOSED) and probe slot must be released so a healthy call succeeds
    expect(client.getCircuitSnapshot().state).toBe('HALF_OPEN');
    mock.forcedDelayByPath.delete('ip/address/print');

    const recovered = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${'d'.repeat(40)}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'mikrotik_query_readonly',
          arguments: { router_id: 'sni-r1', ros_path: 'ip/address' },
        },
      }),
    });
    expect(recovered.status).toBe(200);
    await recovered.text();
    expect(client.getCircuitSnapshot().state).toBe('CLOSED');

    // (c) Real TCP disconnect during export_file after /rest/export still cleans temp .rsc file in finally
    mock.state.tables.file = [];
    mock.forcedDelayByPath.set('file/print', 600);
    await sendAndDestroySocket({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'mikrotik_diff_config',
        arguments: { router_id: 'sni-r1', source: 'export_file' },
      },
    });
    await new Promise((r) => setTimeout(r, 250));
    mock.forcedDelayByPath.delete('file/print');
    // finally block executed remove-by-name / file cleanup outside the aborted request AbortSignal
    expect(mock.requests.some((r) => r.path === 'export')).toBe(true);
    expect(mock.requests.some((r) => r.path === 'file/remove' || r.method === 'DELETE')).toBe(true);
  });

  it('gracefully shuts down real HTTP subprocess on SIGTERM (< 2s, exit 0, socket closed, OTLP & 0600 audit flushed)', async () => {
    const mock = new MockRouterOsServer({ identity: 'sigterm-r1', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);

    const otlp = await startOtlpHttpCollector();
    closables.push(otlp);

    const dir = makeTempDir('w5-sigterm-');
    const auditLogPath = path.join(dir, 'http-audit.ndjson');
    const port = await reserveFreePort();
    const token = crypto.randomBytes(24).toString('hex');

    const child = spawn(
      process.execPath,
      ['dist/cli.js', 'serve', '--transport', 'http', '--port', String(port), '--read-only'],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          MIKROTIK_HOST: mock.origin,
          MIKROTIK_USERNAME: mock.username,
          MIKROTIK_PASSWORD: mock.password,
          MIKROTIK_ROUTER_ID: 'sigterm-r1',
          MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
          MCP_HTTP_HOST: '127.0.0.1',
          MCP_HTTP_PORT: String(port),
          MCP_HTTP_BEARER_TOKEN: token,
          MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
          MCP_HTTP_AUDIT_LOG_PATH: auditLogPath,
          MCP_OTLP_ENDPOINT: otlp.url,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );

    try {
      // Wait for /healthz readiness
      let ready = false;
      const deadline = Date.now() + 8_000;
      while (Date.now() < deadline) {
        try {
          const r = await fetch(`http://127.0.0.1:${port}/healthz`);
          if (r.status === 200) {
            ready = true;
            break;
          }
        } catch {
          // retry until listening
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(ready).toBe(true);

      // Execute a real MCP call over TCP
      const callResp = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'sigterm-r1' } },
        }),
      });
      expect(callResp.status).toBe(200);
      expect(await callResp.text()).toContain('sigterm-r1');

      // Send SIGTERM and assert graceful exit 0 in < 2000ms
      const t0 = Date.now();
      const exitPromise = new Promise<number | null>((resolve) => {
        child.once('exit', (code) => resolve(code));
      });
      child.kill('SIGTERM');
      const exitCode = await exitPromise;
      const elapsedMs = Date.now() - t0;

      expect(exitCode).toBe(0);
      expect(elapsedMs).toBeLessThan(2_000);

      // TCP port must be closed
      await expect(fetch(`http://127.0.0.1:${port}/healthz`)).rejects.toThrow();

      // 0600 NDJSON audit log flushed to disk
      expect(fs.existsSync(auditLogPath)).toBe(true);
      expect(fs.statSync(auditLogPath).mode & 0o777).toBe(0o600);
      const auditContent = fs.readFileSync(auditLogPath, 'utf8');
      expect(auditContent).toContain('mikrotik_get_router_health');

      // OTLP spans flushed before exit
      expect(otlp.batches.length).toBeGreaterThanOrEqual(1);
    } finally {
      if (child.exitCode === null) {
        child.kill('SIGKILL');
      }
    }
  });

  it('exercises all 5 previously uncovered MCP tools end-to-end plus real CLI upgrade subprocess', async () => {
    const mock = new MockRouterOsServer({ identity: 'cov5-r1', version: '7.24.1 (stable)' });
    mock.state.tables['ppp/active'] = [
      {
        '.id': '*A1',
        name: 'cust-fiber-42',
        service: 'pppoe',
        'caller-id': 'AA:BB:CC:DD:EE:01',
        address: '100.64.10.42',
        uptime: '2h15m',
      },
    ];
    mock.state.tables.log = [
      {
        '.id': '*B1',
        time: '12:00:01',
        topics: 'bgp,error',
        message: 'BGP peer 198.51.100.1 down',
      },
      { '.id': '*B2', time: '12:00:02', topics: 'system,info', message: 'user logged in' },
    ];
    await mock.start();
    closables.push(mock);

    const mockDocsFetch: typeof fetch = async () =>
      new Response('<html><body><h1>BGP Guide</h1><p>RouterOS v7 BGP templates</p></body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'cov5-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, { externalFetchFn: mockDocsFetch });
    closables.push(bundle);

    // 1. mikrotik_check_sfp_optical_ddm
    const sfp = await dispatchToolCall(bundle.ctx, 'mikrotik_check_sfp_optical_ddm', {
      router_id: 'cov5-r1',
    });
    expect(sfp.structuredContent.router_id).toBe('cov5-r1');
    expect(Array.isArray(sfp.structuredContent.readings)).toBe(true);

    // 2. mikrotik_get_doc_topic
    const doc = await dispatchToolCall(bundle.ctx, 'mikrotik_get_doc_topic', {
      doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP',
    });
    expect(String(doc.structuredContent.content)).toContain('RouterOS v7 BGP templates');

    // 3. mikrotik_get_router_logs
    const logs = await dispatchToolCall(bundle.ctx, 'mikrotik_get_router_logs', {
      router_id: 'cov5-r1',
      topics: ['bgp', 'error'],
      limit: 10,
    });
    expect(logs.structuredContent.router_id).toBe('cov5-r1');
    expect(Array.isArray(logs.structuredContent.entries)).toBe(true);
    expect((logs.structuredContent.entries as unknown[]).length).toBeGreaterThanOrEqual(1);

    // 4. mikrotik_inspect_routing_deep
    const deep = await dispatchToolCall(bundle.ctx, 'mikrotik_inspect_routing_deep', {
      router_id: 'cov5-r1',
    });
    expect(deep.structuredContent.router_id).toBe('cov5-r1');

    // 5. mikrotik_reconnect_pppoe_session (preview + confirmed disconnect)
    const preview = await dispatchToolCall(bundle.ctx, 'mikrotik_reconnect_pppoe_session', {
      router_id: 'cov5-r1',
      pppoe_username: 'cust-fiber-42',
      reason: 'Stale subscriber session',
      confirm: false,
    });
    expect(preview.structuredContent.status).toBe('PREVIEW_ONLY');
    expect(mock.state.tables['ppp/active']).toHaveLength(1);

    const disconnected = await dispatchToolCall(bundle.ctx, 'mikrotik_reconnect_pppoe_session', {
      router_id: 'cov5-r1',
      pppoe_username: 'cust-fiber-42',
      reason: 'Stale subscriber session',
      confirm: true,
    });
    expect(disconnected.structuredContent.status).toBe('DISCONNECTED');
    expect(mock.state.tables['ppp/active']).toHaveLength(0);

    // 6. Real OS subprocess CLI `upgrade`
    const fakeHome = makeTempDir('w5-upgrade-home-');
    const upOut = execFileSync(
      process.execPath,
      ['dist/cli.js', 'upgrade', '--cache-only', '--offline', '--dry-run', '--json'],
      {
        cwd: process.cwd(),
        env: { ...process.env, HOME: fakeHome },
        encoding: 'utf8',
      }
    );
    const upJson = JSON.parse(upOut) as {
      dry_run: boolean;
      offline: boolean;
      latest_version: string;
    };
    expect(upJson.dry_run).toBe(true);
    expect(upJson.offline).toBe(true);
    expect(upJson.latest_version).toBe('skipped_offline');
  });
});
