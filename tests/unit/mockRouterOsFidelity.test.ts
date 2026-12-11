// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  startOtlpHttpCollector,
  startSlowTlsServer,
  startTcpSyslogCollector,
  startUdpSyslogCollector,
} from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

function basicAuthHeader(user: string, pass: string): string {
  const credentials = `${user}:${pass}`;
  return `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
}

async function rawHttpsJson(
  server: MockRouterOsServer,
  method: string,
  restPath: string,
  body?: unknown
): Promise<{ readonly status: number; readonly body: unknown }> {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      {
        hostname: server.host,
        port: server.port,
        path: `/rest/${restPath}`,
        method,
        ca: fs.readFileSync(server.caCertPath),
        headers: {
          authorization: basicAuthHeader(server.username, server.password),
          ...(payload !== undefined
            ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }
            : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = text;
          try {
            parsed = text ? JSON.parse(text) : null;
          } catch {
            // keep text
          }
          resolve({ status: res.statusCode ?? 0, body: parsed });
        });
      }
    );
    req.on('error', reject);
    if (payload !== undefined) {
      req.write(payload);
    }
    req.end();
  });
}

describe('MockRouterOsServer fidelity & real socket harnesses (Wave 0 Task 2)', () => {
  const serversToClose: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    while (serversToClose.length > 0) {
      const target = serversToClose.pop()!;
      await target.close();
    }
  });

  it('enforces strict RouterOS v7 REST semantics (rejects place-before on PUT, requires /rest/, rejects dynamic/name DELETE, returns plain singleton on /print, and throws on invalid rollback CLI)', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    serversToClose.push(mock);

    // Add a hex-letter ID *2A to test case sensitivity
    mock.state.tables['ip/firewall/filter']!.push({
      '.id': '*2A',
      chain: 'forward',
      action: 'accept',
      comment: 'uppercase-hex-rule',
    });

    // Real RouterOS v7 rejects place-before on PUT with HTTP 400 (must use POST /<menu>/add)
    const putPlaceBefore = await rawHttpsJson(mock, 'PUT', 'ip/firewall/filter', {
      chain: 'input',
      action: 'accept',
      comment: 'should-reject-on-put',
      'place-before': '*2',
    });
    expect(putPlaceBefore.status).toBe(400);
    expect(JSON.stringify(putPlaceBefore.body)).toContain('place-before');

    const postFirst = await rawHttpsJson(mock, 'POST', 'ip/firewall/filter/add', {
      chain: 'input',
      action: 'accept',
      comment: 'inserted-before-2',
      'place-before': '*2',
    });
    expect(postFirst.status).toBe(200);
    const tableAfterFirst = mock.state.tables['ip/firewall/filter']!;
    expect(tableAfterFirst[1]?.comment).toBe('inserted-before-2');
    expect(tableAfterFirst[1]?.['place-before']).toBeUndefined();
    expect(tableAfterFirst[2]?.['.id']).toBe('*2');

    const postRes = await rawHttpsJson(mock, 'POST', 'ip/firewall/filter/add', {
      chain: 'forward',
      action: 'drop',
      comment: 'post-before-2A',
      'place-before': '*2A',
    });
    expect(postRes.status).toBe(200);
    const idsAfterPost = mock.state.tables['ip/firewall/filter']!.map((r) => r['.id']);
    const idx2A = idsAfterPost.indexOf('*2A');
    expect(idx2A).toBeGreaterThan(0);
    expect(mock.state.tables['ip/firewall/filter']![idx2A - 1]?.comment).toBe('post-before-2A');

    // Missing ID -> HTTP 400 no such item
    const missingRes = await rawHttpsJson(mock, 'POST', 'ip/firewall/filter/add', {
      chain: 'input',
      action: 'accept',
      'place-before': '*999',
    });
    expect(missingRes.status).toBe(400);
    expect(JSON.stringify(missingRes.body)).toContain('no such item');

    // Lowercase *2a when *2A is stored -> HTTP 400 no such item
    const lowercaseRes = await rawHttpsJson(mock, 'POST', 'ip/firewall/filter/add', {
      chain: 'input',
      action: 'accept',
      'place-before': '*2a',
    });
    expect(lowercaseRes.status).toBe(400);
    expect(JSON.stringify(lowercaseRes.body)).toContain('no such item');

    // Singleton POST /<singleton>/print returns plain object (not wrapped array)
    const singletonPrint = await rawHttpsJson(mock, 'POST', 'system/identity/print', {});
    expect(singletonPrint.status).toBe(200);
    expect(Array.isArray(singletonPrint.body)).toBe(false);
    expect((singletonPrint.body as Record<string, unknown>).name).toBe('edge-01.isp.local');

    // Strict DELETE rejects dynamic='true' rows (400) and by-name lookups (404)
    mock.state.tables['ip/address']!.push({
      '.id': '*D9',
      address: '10.99.99.1/32',
      interface: 'lo',
      name: 'dyn-loopback',
      dynamic: 'true',
    });
    expect((await rawHttpsJson(mock, 'DELETE', 'ip/address/*D9')).status).toBe(400);
    expect((await rawHttpsJson(mock, 'DELETE', 'ip/address/dyn-loopback')).status).toBe(404);

    // Path without /rest/ prefix -> HTTP 404
    const noRestStatus = await new Promise<number>((resolve, reject) => {
      const req = https.request(
        {
          hostname: mock.host,
          port: mock.port,
          path: '/system/identity',
          method: 'GET',
          ca: fs.readFileSync(mock.caCertPath),
          headers: { authorization: basicAuthHeader(mock.username, mock.password) },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode ?? 0));
        }
      );
      req.on('error', reject);
      req.end();
    });
    expect(noRestStatus).toBe(404);

    // Invalid rollback CLI command or invalid place-before anchor throws instead of silent no-op
    mock.state.tables['system/scheduler'] = [
      { '.id': '*S1', name: 'bad-cli', 'on-event': ':do { not-a-valid-cli-stmt } on-error={}' },
    ];
    expect(() => mock.triggerDueSchedulers('bad-cli')).toThrow(/Invalid RouterOS CLI/);

    mock.state.tables['system/scheduler'] = [
      {
        '.id': '*S2',
        name: 'bad-anchor',
        'on-event':
          ':do { /ip/firewall/filter add chain="input" action="drop" place-before=*NOPE } on-error={}',
      },
    ];
    expect(() => mock.triggerDueSchedulers('bad-anchor')).toThrow(/Rollback CLI add failed/);
    mock.state.tables['system/scheduler'] = [];
  });

  it('rejects POST <singleton>/unset with HTTP 400 bad command name unset', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    serversToClose.push(mock);

    const singletons = [
      'ip/dns',
      'system/ntp/client',
      'ip/settings',
      'ip/ssh',
      'user/settings',
      'ip/proxy',
      'ip/socks',
      'tool/romon',
      'ip/neighbor/discovery-settings',
    ];
    for (const menu of singletons) {
      const res = await rawHttpsJson(mock, 'POST', `${menu}/unset`, { 'value-name': 'servers' });
      expect(res.status).toBe(400);
      expect(JSON.stringify(res.body)).toContain('bad command name unset');
    }
  });

  it('executes stored system/scheduler rollback CLI scripts via triggerDueSchedulers and disarms self', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    serversToClose.push(mock);

    // Simulate a created temporary rule + mutated rule *1 + deleted rule *3
    mock.state.tables['ip/firewall/filter']!.push({
      '.id': '*99',
      chain: 'input',
      action: 'accept',
      comment: 'temp-rule [mcp-sm:abc123]',
    });
    mock.state.tables['ip/firewall/filter']![0]!.comment = 'mutated-comment';
    // Remove *3
    mock.state.tables['ip/firewall/filter'] = mock.state.tables['ip/firewall/filter']!.filter(
      (r) => r['.id'] !== '*3'
    );

    mock.state.tables['system/scheduler']!.push({
      '.id': '*S1',
      name: 'mcp-sm-abc123',
      'on-event': [
        ':do { /ip/firewall/filter remove [find comment~"mcp-sm:abc123"] } on-error={}',
        ':do { /ip/firewall/filter add chain="input" action="drop" comment="Restored drop" place-before=*4 } on-error={}',
        ':do { /ip/firewall/filter set [find .id="*1"] comment="Allow established" } on-error={}',
        ':do { /ip/dns set allow-remote-requests=no } on-error={}',
        '/system/scheduler remove [find name="mcp-sm-abc123"]',
      ].join('; '),
    });

    const executed = mock.triggerDueSchedulers();
    expect(executed).toBe(1);

    // Self-disarming scheduler removed
    expect(mock.state.tables['system/scheduler']).toHaveLength(0);

    const rules = mock.state.tables['ip/firewall/filter'] ?? [];
    // Temp created rule removed
    expect(
      rules.some((r) => typeof r.comment === 'string' && r.comment.includes('mcp-sm:abc123'))
    ).toBe(false);
    // Rule *1 comment restored
    expect(rules.find((r) => r['.id'] === '*1')?.comment).toBe('Allow established');
    // Deleted rule re-inserted immediately before *4
    const idx4 = rules.findIndex((r) => r['.id'] === '*4');
    expect(idx4).toBeGreaterThan(0);
    expect(rules[idx4 - 1]?.comment).toBe('Restored drop');
    expect(rules[idx4 - 1]?.action).toBe('drop');
    // Singleton updated
    expect(mock.state.singletons['ip/dns']?.['allow-remote-requests']).toBe('no');
  });

  it('returns RouterOS v7 HTTP 500 std failure: not allowed (9) for policy-denied paths', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    serversToClose.push(mock);

    mock.setSimulatedPolicyDeniedPaths(['console/inspect']);
    const res = await rawHttpsJson(mock, 'POST', 'console/inspect', {
      request: 'syntax',
      path: 'ip,service',
    });
    expect(res.status).toBe(500);
    expect(res.body).toEqual({
      error: 500,
      message: 'Internal Server Error',
      detail: 'std failure: not allowed (9)',
    });
  });

  it('evaluates RPN < and > numeric comparison operators in /print .query', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    serversToClose.push(mock);

    const gtRes = await rawHttpsJson(mock, 'POST', 'ip/firewall/connection/print', {
      '.query': ['>orig-packets=50'],
    });
    expect(gtRes.status).toBe(200);
    expect(gtRes.body).toHaveLength(1);
    expect((gtRes.body as Array<Record<string, unknown>>)[0]?.['orig-packets']).toBe('120');

    const ltRes = await rawHttpsJson(mock, 'POST', 'ip/firewall/connection/print', {
      '.query': ['<orig-packets=50'],
    });
    expect(ltRes.status).toBe(200);
    expect(ltRes.body).toHaveLength(1);
    expect((ltRes.body as Array<Record<string, unknown>>)[0]?.['orig-packets']).toBe('25');
  });

  it('transfers real UDP and TCP syslog messages, OTLP HTTP batches, and slow TLS responses over loopback sockets', async () => {
    // 1. Real UDP syslog collector
    const udp = await startUdpSyslogCollector();
    serversToClose.push(udp);
    const udpClient = dgram.createSocket('udp4');
    const syslogPayload = '<134>Dec  8 12:00:00 edge-01 system,error,critical link down on ether1';
    await new Promise<void>((resolve, reject) => {
      udpClient.send(Buffer.from(syslogPayload, 'utf8'), udp.port, '127.0.0.1', (err) => {
        udpClient.close();
        if (err) reject(err);
        else resolve();
      });
    });
    const udpMsgs = await udp.waitForCount(1, 2000);
    expect(udpMsgs[0]).toBe(syslogPayload);

    // 2. Real TCP syslog collector
    const tcp = await startTcpSyslogCollector();
    serversToClose.push(tcp);
    await new Promise<void>((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: tcp.port }, () => {
        sock.write('<131>line-1\n<132>line-2\n');
        sock.end();
      });
      sock.on('error', reject);
      sock.on('close', () => resolve());
    });
    const tcpMsgs = await tcp.waitForCount(2, 2000);
    expect(tcpMsgs).toEqual(['<131>line-1', '<132>line-2']);

    // 3. Real OTLP HTTP collector
    const otlp = await startOtlpHttpCollector({ delayMs: 15, statusCode: 200 });
    serversToClose.push(otlp);
    const otlpRes = await fetch(otlp.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': 'fake-otlp-token-12345678' },
      body: JSON.stringify({ resourceSpans: [{ scopeSpans: [] }] }),
    });
    expect(otlpRes.status).toBe(200);
    expect(otlp.batches).toHaveLength(1);
    expect(otlp.headersSeen[0]?.['x-api-key']).toBe('fake-otlp-token-12345678');

    // 4. Real slow TLS server (headers & body_midstream)
    const slowHeaders = await startSlowTlsServer({ hangPhase: 'headers', delayMs: 120 });
    serversToClose.push(slowHeaders);
    expect(slowHeaders.fingerprintSha256).toMatch(/^[0-9a-f]{64}$/);
    const startH = Date.now();
    await new Promise<void>((resolve, reject) => {
      const req = https.get(
        {
          host: slowHeaders.host,
          port: slowHeaders.port,
          path: '/rest/system/identity',
          ca: slowHeaders.caCertPem,
        },
        (res) => {
          res.resume();
          res.on('end', resolve);
        }
      );
      req.on('error', reject);
    });
    expect(Date.now() - startH).toBeGreaterThanOrEqual(95);

    const slowBody = await startSlowTlsServer({ hangPhase: 'body_midstream', delayMs: 120 });
    serversToClose.push(slowBody);
    const startB = Date.now();
    const bodyText = await new Promise<string>((resolve, reject) => {
      const req = https.get(
        {
          host: slowBody.host,
          port: slowBody.port,
          path: '/rest/system/identity',
          ca: slowBody.caCertPem,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        }
      );
      req.on('error', reject);
    });
    expect(Date.now() - startB).toBeGreaterThanOrEqual(95);
    expect(JSON.parse(bodyText)).toEqual({ name: 'slow-tls-router' });
  });
});
