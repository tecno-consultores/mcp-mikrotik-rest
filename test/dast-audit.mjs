// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// QA-11X Layer 9 Active DAST HTTP Security Audit (OWASP Headers, XFF Spoofing, 413/415/406/405/429 Batch).

import * as crypto from 'node:crypto';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`DAST_FAILURE: ${msg}`);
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
    MCP_HTTP_TRUST_PROXY: 'true',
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

    // 2. Trusted rightmost hop + missing auth -> 401 + WWW-Authenticate: Bearer
    const unauth = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '10.50.1.2', 'content-type': 'application/json' },
      body: '{}',
    });
    assert(unauth.status === 401, `Expected 401, got ${unauth.status}`);
    assert(unauth.headers.get('www-authenticate') === 'Bearer', 'Missing WWW-Authenticate: Bearer');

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

    // 5. Oversized payload (> 1 MiB) -> 413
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

    // 6. Batch rate-limit amplification (65 read items > 60 RPM) -> 429 + Retry-After
    const batch = Array.from({ length: 65 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i + 1,
      method: 'tools/list',
      params: {},
    }));
    const rlResp = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        'x-forwarded-for': '10.50.1.3',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify(batch),
    });
    assert(rlResp.status === 429, `Expected 429 on batch amplification, got ${rlResp.status}`);
    assert(Number(rlResp.headers.get('retry-after')) >= 1, 'Missing Retry-After on 429');

    // 7. RFC 9728 OAuth protected resource metadata GET returns 200 with OWASP headers, POST returns 405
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

    console.log('✅ QA-11X Active DAST HTTP Security Audit PASSED (7/7 OWASP probes verified)');
  } finally {
    await started.close();
    await bundle.close();
  }
}

main().catch((err) => {
  console.error('DAST_AUDIT_FAILED:', err.message);
  process.exit(1);
});
