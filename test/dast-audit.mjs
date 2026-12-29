// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// QA-11X Layer 9 Active DAST HTTP Security Audit:
// OWASP Headers, XFF & %zone CIDR Spoofing, 401 RFC 9728, 405/406/415,
// Content-Length + Chunked 413, Batch Cap 400 + RPM 429, Forged Host 400, Slowloris Timeout.

import * as crypto from 'node:crypto';
import * as http from 'node:http';
import * as net from 'node:net';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`DAST_FAILURE: ${msg}`);
  }
}

function writeOversizedChunks(req, isSettled) {
  const chunk = 'B'.repeat(64 * 1024);
  req.write('{"pad":"');
  for (let i = 0; i < 18; i += 1) {
    if (req.destroyed || isSettled()) break;
    req.write(chunk);
  }
  if (!req.destroyed && !isSettled()) {
    req.end('"}');
  }
}

function sendChunkedOversizedRequest(port, token) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let responseStatus = 0;
    const finishResolve = (status) => {
      if (!settled) {
        settled = true;
        resolve(status);
      }
    };
    const finishReject = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: '/mcp',
        method: 'POST',
        headers: {
          'x-forwarded-for': '10.50.1.9',
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'transfer-encoding': 'chunked',
        },
      },
      (res) => {
        responseStatus = res.statusCode ?? 0;
        res.resume();
        res.once('end', () => finishResolve(responseStatus));
        res.once('close', () => {
          if (responseStatus > 0) finishResolve(responseStatus);
        });
      }
    );
    req.on('error', (err) => {
      // Server may destroy socket after sending 413 while chunks are still writing
      if (responseStatus > 0) {
        finishResolve(responseStatus);
        return;
      }
      finishReject(err);
    });
    writeOversizedChunks(req, () => settled);
  });
}

function sendRawHttpRequest(port, rawPayload) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(rawPayload);
    });
    let data = '';
    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });
    socket.on('end', () => resolve(data));
    socket.on('close', () => resolve(data));
    socket.on('error', (err) => (data.length > 0 ? resolve(data) : reject(err)));
    socket.setTimeout(3000, () => {
      socket.destroy();
      resolve(data);
    });
  });
}

function sendSlowlorisDrip(port, token) {
  const t0 = Date.now();
  return new Promise((resolve) => {
    let connected = false;
    let clientTimedOut = false;
    let closedByServer = false;
    let resolved = false;
    let buf = '';
    const finish = () => {
      if (resolved) return;
      resolved = true;
      resolve({ elapsed: Date.now() - t0, buf, connected, clientTimedOut, closedByServer });
    };
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      connected = true;
      sock.write(
        [
          'POST /mcp HTTP/1.1',
          `Host: 127.0.0.1:${port}`,
          `Authorization: Bearer ${token}`,
          'Content-Type: application/json',
          'Accept: application/json, text/event-stream',
          'Content-Length: 10000',
          '',
          '{"',
        ].join('\r\n')
      );
    });
    sock.on('data', (c) => {
      buf += c.toString('utf8');
    });
    const onServerDrop = () => {
      closedByServer = connected && !clientTimedOut;
      finish();
    };
    sock.once('close', onServerDrop);
    sock.once('error', onServerDrop);
    sock.setTimeout(3000, () => {
      clientTimedOut = true;
      sock.destroy();
      finish();
    });
  });
}

async function runSlowlorisProbe(token) {
  const slowEnv = {
    MIKROTIK_HOST: 'https://192.0.2.1',
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-dast-secret-9999',
    MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    MIKROTIK_ENABLE_MUTATIONS: 'false',
    MCP_HTTP_HOST: '127.0.0.1',
    MCP_HTTP_PORT: '0',
    MCP_HTTP_BEARER_TOKEN: token,
    MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    MCP_HTTP_REQUEST_TIMEOUT_MS: '250',
  };
  const slowInv = loadFleetInventory(
    parseRuntimeEnv(slowEnv, { readOnly: true, httpPort: 0 }),
    slowEnv
  );
  const slowBundle = createMikrotikRuntimeBundle(slowInv);
  const slowSrv = await startStatelessHttpMcpServer(slowBundle, 0);
  try {
    // Send valid headers with Content-Length: 10000 but drip only 2 bytes -> server must abort at request timeout
    const rawResp = await sendSlowlorisDrip(slowSrv.port, token);
    const gotTimeoutHttp = rawResp.buf.includes('408') || rawResp.buf.includes('504');
    const gotCleanServerAbort = rawResp.buf === '' && rawResp.closedByServer;
    assert(
      rawResp.connected && !rawResp.clientTimedOut,
      `Slowloris probe failed to connect or hit client timeout: ${JSON.stringify(rawResp)}`
    );
    assert(
      rawResp.elapsed >= 150 && rawResp.elapsed < 2500 && !rawResp.buf.includes('200 OK'),
      `Slowloris probe did not terminate within timeout window: ${JSON.stringify(rawResp)}`
    );
    assert(
      gotTimeoutHttp || gotCleanServerAbort,
      `Slowloris probe returned unexpected HTTP response: ${JSON.stringify(rawResp)}`
    );
    // Verify immediate follow-up /healthz succeeds, confirming server stayed healthy while timing out slow client
    const healthResp = await fetch(`http://127.0.0.1:${slowSrv.port}/healthz`);
    assert(
      healthResp.status === 200,
      `Expected 200 on post-Slowloris /healthz, got ${healthResp.status}`
    );
    const healthJson = await healthResp.json();
    assert(
      healthJson?.status === 'ok',
      `Expected ok /healthz payload after Slowloris, got ${JSON.stringify(healthJson)}`
    );
  } finally {
    await slowSrv.close();
    await slowBundle.close();
  }
}

async function runIpv6ZoneSpoofProbe(token) {
  const v6Env = {
    MIKROTIK_HOST: 'https://192.0.2.1',
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-dast-secret-9999',
    MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    MIKROTIK_ENABLE_MUTATIONS: 'false',
    MCP_HTTP_HOST: '127.0.0.1',
    MCP_HTTP_PORT: '0',
    MCP_HTTP_BEARER_TOKEN: token,
    MCP_HTTP_ALLOWED_CIDRS: '::1/128',
    MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
    MCP_HTTP_TRUST_PROXY: 'true',
    MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
    MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(v6Env, { readOnly: true, httpPort: 0 }), v6Env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const srv = await startStatelessHttpMcpServer(bundle, 0);
  try {
    for (const spoofedIp of ['::1%eth0', '::1.99.99.99%eth0']) {
      const resp = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
        method: 'POST',
        headers: {
          'x-forwarded-for': spoofedIp,
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: '{}',
      });
      assert(
        resp.status === 403,
        `Expected 403 on %zone CIDR spoof '${spoofedIp}', got ${resp.status}`
      );
    }
  } finally {
    await srv.close();
    await bundle.close();
  }
}

async function runUntrustedProxyPeerProbe(token) {
  const peerEnv = {
    MIKROTIK_HOST: 'https://192.0.2.1',
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-dast-secret-9999',
    MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    MIKROTIK_ENABLE_MUTATIONS: 'false',
    MCP_HTTP_HOST: '127.0.0.1',
    MCP_HTTP_PORT: '0',
    MCP_HTTP_BEARER_TOKEN: token,
    MCP_HTTP_ALLOWED_CIDRS: '10.50.0.0/16',
    MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
    MCP_HTTP_TRUST_PROXY: 'true',
    MCP_HTTP_TRUSTED_PROXY_CIDRS: '198.51.100.1/32',
    MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
  };
  const inv = loadFleetInventory(
    parseRuntimeEnv(peerEnv, { readOnly: true, httpPort: 0 }),
    peerEnv
  );
  const bundle = createMikrotikRuntimeBundle(inv);
  const srv = await startStatelessHttpMcpServer(bundle, 0);
  try {
    // Connecting from 127.0.0.1 (NOT in TRUSTED_PROXY_CIDRS): XFF must be ignored -> 403
    const resp = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.2',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert(
      resp.status === 403,
      `Expected 403 when XFF comes from untrusted proxy peer, got ${resp.status}`
    );
  } finally {
    await srv.close();
    await bundle.close();
  }
}

async function main() {
  const token = crypto.randomBytes(24).toString('hex');
  const env = {
    MIKROTIK_HOST: 'https://192.0.2.1',
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-dast-secret-9999',
    MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    MIKROTIK_ENABLE_MUTATIONS: 'false',
    MCP_HTTP_HOST: '127.0.0.1',
    MCP_HTTP_PORT: '0',
    MCP_HTTP_BEARER_TOKEN: token,
    MCP_HTTP_ALLOWED_CIDRS: '10.50.0.0/16',
    MCP_HTTP_ALLOWED_HOSTS: '127.0.0.1,localhost',
    MCP_HTTP_TRUST_PROXY: 'true',
    MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
    MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true, httpPort: 0 }), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const started = await startStatelessHttpMcpServer(bundle, 0);

  try {
    const base = `http://127.0.0.1:${started.port}`;

    // 1. XFF left-side spoofing rejected BEFORE route/method disclosure (403)
    const spoof = await fetch(`${base}/nonexistent`, {
      method: 'GET',
      headers: { 'x-forwarded-for': '10.50.1.1, 198.51.100.77' },
    });
    assert(spoof.status === 403, `Expected 403 on XFF spoof before route, got ${spoof.status}`);
    assert(spoof.headers.get('referrer-policy') === 'no-referrer', 'Missing Referrer-Policy');
    assert(
      spoof.headers.get('x-content-type-options') === 'nosniff',
      'Missing X-Content-Type-Options'
    );
    assert(spoof.headers.get('x-frame-options') === 'DENY', 'Missing X-Frame-Options');

    // 2. Trusted rightmost hop + missing auth -> 401 + Bearer challenge & RFC 9728 PRM metadata
    const unauth = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '10.50.1.2', 'content-type': 'application/json' },
      body: '{}',
    });
    assert(unauth.status === 401, `Expected 401, got ${unauth.status}`);
    const wwwAuth = unauth.headers.get('www-authenticate') ?? '';
    assert(
      wwwAuth.startsWith('Bearer'),
      `Expected Bearer WWW-Authenticate header, got '${wwwAuth}'`
    );
    const prmResp = await fetch(`${base}/.well-known/oauth-protected-resource`, {
      method: 'GET',
      headers: { 'x-forwarded-for': '10.50.1.2' },
    });
    assert(prmResp.status === 200, `Expected 200 on RFC 9728 metadata, got ${prmResp.status}`);
    const prmJson = await prmResp.json();
    assert(
      typeof prmJson.resource === 'string' && prmJson.resource.startsWith('http://127.0.0.1:'),
      `Expected absolute RFC 9728 resource URL, got ${JSON.stringify(prmJson)}`
    );

    // 3. Wrong HTTP verb -> 405 + Allow: POST
    const wrongMethod = await fetch(`${base}/mcp`, {
      method: 'GET',
      headers: { 'x-forwarded-for': '10.50.1.2', authorization: `Bearer ${token}` },
    });
    assert(wrongMethod.status === 405, `Expected 405, got ${wrongMethod.status}`);
    assert(wrongMethod.headers.get('allow') === 'POST', 'Missing Allow: POST');

    // 4. Wrong Content-Type -> 415
    const badCt = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.2',
        authorization: `Bearer ${token}`,
        'content-type': 'text/plain',
      },
      body: 'hello',
    });
    assert(badCt.status === 415, `Expected 415, got ${badCt.status}`);

    // 5. Wrong Accept header -> 406
    const badAccept = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.2',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'text/plain',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert(badAccept.status === 406, `Expected 406 on Accept: text/plain, got ${badAccept.status}`);

    // 6. Oversized Content-Length payload (> 1 MiB) -> 413
    const huge = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.2',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ pad: 'A'.repeat(1_100_000) }),
    });
    assert(huge.status === 413, `Expected 413 on oversized body, got ${huge.status}`);

    // 7. Streaming Transfer-Encoding: chunked > 1 MiB -> 413
    const chunkedStatus = await sendChunkedOversizedRequest(started.port, token);
    assert(chunkedStatus === 413, `Expected 413 on chunked oversized body, got ${chunkedStatus}`);

    // 8. JSON-RPC batch > MAX_JSONRPC_BATCH_SIZE (20) -> 400
    const oversizeBatch = Array.from({ length: 25 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i + 1,
      method: 'tools/list',
      params: {},
    }));
    const batch400 = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.3',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify(oversizeBatch),
    });
    assert(batch400.status === 400, `Expected 400 on batch > 20, got ${batch400.status}`);

    // 9. Multi-batch RPM amplification (4 x 18 = 72 > 60 RPM) -> 429 + Retry-After
    const batch18 = Array.from({ length: 18 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i + 1,
      method: 'tools/list',
      params: {},
    }));
    let rlResp = null;
    for (let round = 0; round < 4; round += 1) {
      rlResp = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: {
          'x-forwarded-for': '10.50.1.3',
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify(batch18),
      });
      if (rlResp.status === 429) break;
    }
    assert(
      rlResp && rlResp.status === 429,
      `Expected 429 on RPM exhaustion, got ${rlResp?.status}`
    );
    assert(Number(rlResp.headers.get('retry-after')) >= 1, 'Missing Retry-After on 429');

    // 10. Forged malformed Host AND valid-syntax untrusted Host: evil.example -> 400
    for (const badHost of ['evil.example/injected', 'evil.example']) {
      const forgedHostResp = await sendRawHttpRequest(
        started.port,
        [
          'GET /.well-known/oauth-protected-resource HTTP/1.1',
          `Host: ${badHost}`,
          'X-Forwarded-For: 10.50.1.4',
          'Connection: close',
          '',
          '',
        ].join('\r\n')
      );
      assert(
        forgedHostResp.startsWith('HTTP/1.1 400'),
        `Expected 400 on untrusted Host '${badHost}', got: ${forgedHostResp.slice(0, 80)}`
      );
    }

    // 11. RFC 9728 OAuth protected resource metadata GET returns 200 with OWASP headers, POST returns 405
    const metaGet = await fetch(`${base}/.well-known/oauth-protected-resource`, {
      method: 'GET',
      headers: { 'x-forwarded-for': '10.50.1.4' },
    });
    assert(metaGet.status === 200, `Expected 200 on RFC 9728 GET, got ${metaGet.status}`);
    assert(
      metaGet.headers.get('x-content-type-options') === 'nosniff',
      'Missing nosniff on RFC 9728'
    );
    const metaText = await metaGet.text();
    assert(!metaText.includes(token), 'Bearer token leaked in RFC 9728 metadata');
    const metaPost = await fetch(`${base}/.well-known/oauth-protected-resource`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '10.50.1.4' },
    });
    assert(metaPost.status === 405, `Expected 405 on RFC 9728 POST, got ${metaPost.status}`);
    assert(metaPost.headers.get('allow') === 'GET', 'Missing Allow: GET on RFC 9728 405');

    // 12. Slowloris timeout + IPv6 %zone CIDR spoofing + Untrusted proxy peer XFF rejection
    await runSlowlorisProbe(token);
    await runIpv6ZoneSpoofProbe(token);
    await runUntrustedProxyPeerProbe(token);

    console.log('✅ QA-11X Active DAST HTTP Security Audit PASSED (14/14 OWASP probes verified)');
  } finally {
    await started.close();
    await bundle.close();
  }
}

main().catch((err) => {
  console.error('DAST_AUDIT_FAILED:', err.message);
  process.exit(1);
});
