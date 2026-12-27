// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// QA-11X Layer 8 Load/Stress & Rate-Limit Resilience Benchmark (Offline Rule Zero Docker).

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

function makeCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-load-cert-'));
  const keyPath = path.join(dir, 'k.pem');
  const certPath = path.join(dir, 'c.pem');
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-keyout',
    keyPath,
    '-out',
    certPath,
    '-days',
    '1',
    '-nodes',
    '-subj',
    '/CN=127.0.0.1',
    '-addext',
    'subjectAltName=IP:127.0.0.1',
  ]);
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const fp = new crypto.X509Certificate(certPem).fingerprint256.replaceAll(':', '').toLowerCase();
  return { dir, certPem, keyPem, fp };
}

function parseMcpResponseBody(rawText, contentType) {
  if (contentType.includes('text/event-stream')) {
    const dataLine = rawText
      .split(/\r?\n/)
      .find((line) => line.startsWith('data:') && line.slice(5).trim().startsWith('{'));
    if (!dataLine) {
      throw new Error(`Missing JSON-RPC SSE data frame: ${rawText.slice(0, 160)}`);
    }
    return JSON.parse(dataLine.slice(5).trim());
  }
  return JSON.parse(rawText);
}

async function main() {
  const cert = makeCert();
  const expectedAuth = `Basic ${Buffer.from('mcp-ro:fake-load-pass-123456', 'utf8').toString('base64')}`;
  const mock = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
    if (req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 401, message: 'Unauthorized' }));
      return;
    }
    const clean = (req.url ?? '').replace(/^\/rest\//, '');
    if (clean === 'system/identity') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ name: 'load-rtr' }));
      return;
    }
    if (clean === 'system/resource') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          version: '7.24.1',
          'board-name': 'CHR',
          'architecture-name': 'x86_64',
          uptime: '1d',
          'cpu-count': '4',
          'cpu-load': '10',
          'free-memory': '500000000',
          'total-memory': '1000000000',
          'free-hdd-space': '50000000',
          'total-hdd-space': '100000000',
        })
      );
      return;
    }
    if (clean === 'certificate' || clean === 'certificate/print') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify([
          {
            '.id': '*1',
            name: 'load-tls',
            'common-name': 'load-rtr.example',
            issuer: 'CN=Root-CA',
            'key-type': 'rsa',
            'key-size': '2048',
            'expires-after': '180d',
            expired: 'false',
            revoked: 'false',
            trusted: 'true',
            ca: 'false',
          },
        ])
      );
      return;
    }
    if (
      clean === 'system/health' ||
      clean === 'system/package' ||
      clean === 'interface' ||
      clean === 'ip/service' ||
      clean === 'ip/service/print'
    ) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify([]));
      return;
    }
    if (clean === 'system/routerboard' || clean === 'system/clock') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({}));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 404 }));
  });
  await new Promise((r) => mock.listen(0, '127.0.0.1', r));
  const addr = mock.address();
  const token = crypto.randomBytes(24).toString('hex');
  const env = {
    MIKROTIK_HOST: `https://127.0.0.1:${addr.port}`,
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-load-pass-123456',
    MIKROTIK_ROUTER_ID: 'load-rtr',
    MIKROTIK_TLS_FINGERPRINT_SHA256: cert.fp,
    MIKROTIK_ENABLE_MUTATIONS: 'false',
    MCP_HTTP_HOST: '127.0.0.1',
    MCP_HTTP_PORT: '0',
    MCP_HTTP_BEARER_TOKEN: token,
    MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,10.0.0.0/8',
    MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
    MCP_HTTP_TRUST_PROXY: 'true',
    MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
    MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true, httpPort: 0 }), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const started = await startStatelessHttpMcpServer(bundle, 0);

  try {
    const endpoint = `http://127.0.0.1:${started.port}/mcp`;
    const latencies = [];
    let okCount = 0;
    let err5xx = 0;
    let payloadFailures = 0;

    // 0. Single warmup request so V8 JIT and TLS session setup do not skew steady-state p95
    const warmupResp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'x-forwarded-for': '10.1.0.250',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 0,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'load-rtr' } },
      }),
    });
    await warmupResp.text();

    // 1. Concurrent fan-out: 100 requests across 10 simulated clients (10 req/client < 60 RPM)
    const tasks = Array.from({ length: 100 }, (_, i) => async () => {
      const clientIp = `10.1.0.${(i % 10) + 1}`;
      const expectedId = i + 1;
      const t0 = Date.now();
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-forwarded-for': clientIp,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: expectedId,
          method: 'tools/call',
          params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'load-rtr' } },
        }),
      });
      latencies.push(Date.now() - t0);
      if (resp.status >= 500) err5xx += 1;
      const bodyText = await resp.text();
      if (resp.status === 200) {
        const parsed = parseMcpResponseBody(bodyText, resp.headers.get('content-type') ?? '');
        const sc = parsed?.result?.structuredContent;
        const payloadValid =
          parsed?.id === expectedId &&
          parsed?.error === undefined &&
          parsed?.result?.isError !== true &&
          sc?.router_id === 'load-rtr' &&
          sc?.certificates_summary?.available === true;
        if (payloadValid) {
          okCount += 1;
        } else {
          payloadFailures += 1;
        }
      }
    });
    for (let i = 0; i < tasks.length; i += 10) {
      await Promise.all(tasks.slice(i, i + 10).map((fn) => fn()));
    }

    latencies.sort((a, b) => a - b);
    const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;

    // 2. Single-client burst exceeding 60 RPM triggers 429 + Retry-After
    let got429 = false;
    let hasRetryAfter = false;
    for (let i = 0; i < 65; i += 1) {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-forwarded-for': '10.99.99.99',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 900 + i, method: 'tools/list', params: {} }),
      });
      await resp.text();
      if (resp.status === 429) {
        got429 = true;
        hasRetryAfter = Number(resp.headers.get('retry-after')) >= 1;
        break;
      }
    }

    const summary = {
      requests: 100,
      okCount,
      payloadFailures,
      err5xx,
      p95_ms: p95,
      got429,
      hasRetryAfter,
    };
    console.log('LOAD_TEST_SUMMARY:', JSON.stringify(summary));
    if (
      okCount !== 100 ||
      payloadFailures !== 0 ||
      err5xx !== 0 ||
      p95 > 500 ||
      !got429 ||
      !hasRetryAfter
    ) {
      throw new Error(`Load/Stress SLA failed: ${JSON.stringify(summary)}`);
    }
    console.log('✅ QA-11X Load/Stress & Rate-Limit Resilience PASSED');
  } finally {
    await started.close();
    await bundle.close();
    await new Promise((r) => mock.close(r));
    fs.rmSync(cert.dir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('LOAD_TEST_FAILED:', err.message);
  process.exit(1);
});
