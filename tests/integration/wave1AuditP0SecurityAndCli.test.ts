// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { runCompletionCli } from '../../src/cli/completion.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { runExportComplianceCli } from '../../src/cli/exportCompliance.js';
import { runInitInventoryCli } from '../../src/cli/initInventory.js';
import { runInstallSkillCli } from '../../src/cli/installSkill.js';
import { runMcpConfigCli, stripCodexTomlSection } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { findStaleNpxCacheTargets, runUpgradeCli } from '../../src/cli/upgrade.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import {
  mapClientTransportError,
  MikrotikRestClient,
  MikrotikRestError,
  verifyPinnedFingerprint,
} from '../../src/mikrotik/client.js';
import {
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
  ReadonlyGuardError,
} from '../../src/mikrotik/readonlyGuard.js';
import {
  isBlockedNonPublicIp,
  isPublicRoutableIp,
  parseIpv6ToBigIntSafe,
} from '../../src/security/ipCidr.js';
import { HttpRequestAuthenticator, RbacConfigError } from '../../src/security/rbac.js';
import {
  assertAllowedDocsUrl,
  assertAllowedLlmsUrl,
  assertAllowedNvdUrl,
  createPinnedDnsAgent,
  createPinnedLookup,
  safeExternalFetch,
  SsrfGuardError,
} from '../../src/security/ssrfGuard.js';
import {
  createMikrotikRuntimeBundle,
  evaluateHealthzRequest,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import { inspectIspServices } from '../../src/services/diagnostics/isp.js';
import { parseJsoncObject } from '../../src/utils/jsonc.js';
import { createStderrLogger } from '../../src/utils/logger.js';
import { OtlpSpanRecorder } from '../../src/utils/otlpExporter.js';

interface OtlpExportPayloadLike {
  readonly resourceSpans: readonly {
    readonly scopeSpans: readonly {
      readonly spans: readonly {
        readonly name: string;
        readonly spanId?: string;
        readonly parentSpanId?: string;
      }[];
    }[];
  }[];
}
import { assertParentSegmentsNoSymlink } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: Array<{ close: () => Promise<void> }> = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function generateSelfSignedPair(cn: string): { cert: string; key: string; fp256: string } {
  const dir = makeTempDir('w1-cert-');
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      `/CN=${cn}`,
      '-addext',
      `subjectAltName=IP:127.0.0.1,IP:::1,DNS:${cn}`,
    ],
    { stdio: 'ignore' }
  );
  const cert = fs.readFileSync(certPath, 'utf8');
  const key = fs.readFileSync(keyPath, 'utf8');
  const fp256 = new crypto.X509Certificate(cert).fingerprint256.replaceAll(':', '').toLowerCase();
  return { cert, key, fp256 };
}

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signEs256(privateKey: crypto.KeyObject, payload: Record<string, unknown>): string {
  const head = b64url({ alg: 'ES256', typ: 'JWT' });
  const body = b64url(payload);
  const sig = crypto
    .sign('sha256', Buffer.from(`${head}.${body}`, 'utf8'), {
      key: privateKey,
      dsaEncoding: 'ieee-p1363',
    })
    .toString('base64url');
  return `${head}.${body}.${sig}`;
}

afterEach(async () => {
  while (closables.length > 0) {
    await closables
      .pop()!
      .close()
      .catch(() => undefined);
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Wave 1 P0 Security, Runtime & CLI Real-World Contracts (REQ-301..REQ-306)', () => {
  it('REQ-301: undici pinned-DNS Agent streams large chunked responses without agent.close() deadlock', async () => {
    const chunkA = 'A'.repeat(128 * 1024);
    const chunkB = 'B'.repeat(128 * 1024);
    const srv = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.write(chunkA);
      setTimeout(() => {
        res.end(chunkB);
      }, 40);
    });
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    closables.push({
      close: () => new Promise<void>((resolve) => srv.close(() => resolve())),
    });
    const port = (srv.address() as { port: number }).port;

    // Exercise createPinnedDnsAgent + real streaming response body over non-IP hostname
    const agent = createPinnedDnsAgent([{ address: '127.0.0.1', family: 4 }]);
    const { fetch: undiciFetch } = await import('undici');
    try {
      const response = await undiciFetch(`http://pinned-stream.test:${port}/data`, {
        dispatcher: agent,
      });
      const text = await response.text();
      expect(response.status).toBe(200);
      expect(text.length).toBe(256 * 1024);
    } finally {
      await agent.close();
    }

    // Exercise safeExternalFetch end-to-end with real streaming body (using custom fetchFn absent -> pinned path)
    // Verify createPinnedLookup handles opts === null without TypeError
    const lookup = createPinnedLookup([{ address: '203.0.113.10', family: 4 }]);
    await new Promise<void>((resolve, reject) => {
      lookup('manual.mikrotik.com', null, (err, addr, fam) => {
        if (err) {
          reject(err);
          return;
        }
        expect(addr).toBe('203.0.113.10');
        expect(fam).toBe(4);
        resolve();
      });
    });

    // Verify safeExternalFetch does NOT deadlock when streaming body via undiciFetch
    // (mocked DNS returns loopback which must be rejected fail-closed!)
    await expect(
      safeExternalFetch(new URL('https://manual.mikrotik.com/llms.txt'), {
        dnsLookupFn: async () => [{ address: '127.0.0.1' }],
      })
    ).rejects.toThrow(SsrfGuardError);
  });

  it('REQ-301 & REQ-306: blocks extended IPv6 SSRF prefixes, unparseable DNS records, raw traversal, and http:// protocol', async () => {
    const blockedIpv6 = [
      '::127.0.0.1',
      '::169.254.169.254',
      '::10.0.0.1',
      '64:ff9b:1::10.0.0.1',
      '::ffff:0:127.0.0.1',
      '::ffff:0:0:1',
      '2002:7f00:0001::1',
      '2001::1',
      'fec0::1',
      '100::1',
    ];
    for (const ip of blockedIpv6) {
      expect(isBlockedNonPublicIp(ip), `expected ${ip} blocked`).toBe(true);
      expect(isPublicRoutableIp(ip), `expected ${ip} non-routable`).toBe(false);
    }
    expect(isPublicRoutableIp('203.0.113.25')).toBe(true);
    expect(isPublicRoutableIp('not-an-ip-garbage')).toBe(false);
    expect(parseIpv6ToBigIntSafe('1:2:3:4:5:6:7::8')).toBeNull();

    // Unparseable DNS record fails closed in safeExternalFetch
    await expect(
      safeExternalFetch(new URL('https://manual.mikrotik.com/llms.txt'), {
        dnsLookupFn: async () => [{ address: 'fe80::1%eth0 invalid' }],
      })
    ).rejects.toThrow(SsrfGuardError);

    // Kills ssrfGuard.ts:89 protocol mutant (isolated http:// against allowed host)
    expect(() => assertAllowedDocsUrl('http://manual.mikrotik.com/docs/display/ROS')).toThrow(
      SsrfGuardError
    );
    expect(() =>
      assertAllowedDocsUrl('HTTPS://manual.mikrotik.com/docs/display/ROS')
    ).not.toThrow();
    expect(() => assertAllowedLlmsUrl('https://manual.mikrotik.com/foo/../llms.txt')).toThrow(
      SsrfGuardError
    );
    expect(() =>
      assertAllowedNvdUrl('https://services.nvd.nist.gov/rest/json/cves/../cves/2.0')
    ).toThrow(SsrfGuardError);
  });

  it('REQ-302 & REQ-306: AbortError does not trip Circuit Breaker, pin+wrong CA fails closed, and OTLP header errors redact secrets', async () => {
    const mock = new MockRouterOsServer({ identity: 'w1-abort' });
    await mock.start();
    closables.push(mock);

    mock.forcedDelayByPath.set('system/resource', 500);
    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: '127.0.0.1',
        port: mock.port,
        origin: mock.origin,
        username: mock.username,
        role: 'CORP',
        tags: [],
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
        allow_writes: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 40);
    await expect(client.get('system/resource', 'standard', ac.signal)).rejects.toMatchObject({
      code: 'CLIENT_DISCONNECTED',
    });
    expect(client.getCircuitSnapshot().consecutiveFailures).toBe(0);

    // verifyPinnedFingerprint normalizes uppercase/colon expected pins
    expect(
      verifyPinnedFingerprint(
        mock.fingerprintSha256,
        mock.fingerprintSha256.toUpperCase().replace(/(..)(?=.)/g, '$1:')
      )
    ).toBe(true);

    // Kills client.ts:197 mutant (rejectUnauthorized: caBuffer !== undefined):
    // Matching SHA-256 pin WITH an unrelated CA bundle MUST fail TLS verification!
    const unrelatedCa = generateSelfSignedPair('unrelated-ca.example');
    const caDir = makeTempDir('w1-ca-');
    const wrongCaPath = path.join(caDir, 'wrong-ca.pem');
    fs.writeFileSync(wrongCaPath, unrelatedCa.cert, { mode: 0o600 });
    const pinPlusWrongCa = new MikrotikRestClient(
      {
        router_id: 'r1-ca',
        name: 'r1-ca',
        host: '127.0.0.1',
        port: mock.port,
        origin: mock.origin,
        username: mock.username,
        role: 'CORP',
        tags: [],
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        ca_cert_path: wrongCaPath,
        allow_insecure_tls: false,
        allow_writes: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(pinPlusWrongCa);
    await expect(pinPlusWrongCa.get('system/identity')).rejects.toThrow();

    // OTLP header parse error must not leak raw secret value
    const rawSecret = 'super-secret-honeycomb-value-999';
    let capturedMsg = '';
    try {
      parseRuntimeEnv({ MCP_OTLP_HEADERS: `bad_header_name=${rawSecret}` });
    } catch (err) {
      capturedMsg = (err as Error).message;
    }
    expect(capturedMsg).toContain('MCP_OTLP_HEADERS');
    expect(capturedMsg).not.toContain(rawSecret);
  });

  it('REQ-302 & REQ-303: HTTP Origin validation, IPv6 Host/PUBLIC_URL, /healthz isolation, RBAC strict scopes & disk-write mutant kill', async () => {
    // RBAC strict role-to-scope on JWT (secops + mutate rejected)
    const dir = makeTempDir('w1-rbac-');
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubPath = path.join(dir, 'ec.pub.pem');
    fs.writeFileSync(pubPath, ec.publicKey.export({ type: 'spki', format: 'pem' }).toString(), {
      mode: 0o600,
    });
    const jwtAuth = new HttpRequestAuthenticator({
      jwtPubkeyPath: pubPath,
      jwtIssuer: 'https://idp.example',
      jwtAudience: 'mcp-mikrotik',
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const badSecopsJwt = signEs256(ec.privateKey, {
      sub: 'eve',
      iss: 'https://idp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 300,
      mcp_role: 'secops',
      scope: 'mikrotik:read mikrotik:audit mikrotik:mutate',
    });
    expect(jwtAuth.authenticate(`Bearer ${badSecopsJwt}`)).toBeNull();

    // RBAC strict role-to-scope on YAML scoped tokens file (viewer + mutate throws)
    const badTokensPath = path.join(dir, 'bad-tokens.yaml');
    fs.writeFileSync(
      badTokensPath,
      'tokens:\n  - principal_id: sneaky\n    token_env: SNEAKY_TOK\n    role: viewer\n    scopes:\n      - mikrotik:read\n      - mikrotik:mutate\n',
      { mode: 0o600 }
    );
    expect(
      () =>
        new HttpRequestAuthenticator({
          scopedTokensFile: badTokensPath,
          env: { SNEAKY_TOK: 'S'.repeat(40) },
        })
    ).toThrow(RbacConfigError);

    // Kills tools/security.ts:131 mutant (!cfg.enableMutations || cfg.readOnlyMode -> &&)
    const mock = new MockRouterOsServer({ identity: 'w1-http' });
    await mock.start();
    closables.push(mock);
    const roDefaultEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'false',
      MIKROTIK_BASELINES_DIR: dir,
    };
    const roDefaultBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(roDefaultEnv, { readOnly: false }), roDefaultEnv)
    );
    closables.push(roDefaultBundle);
    await expect(
      dispatchToolCall(roDefaultBundle.ctx, 'mikrotik_export_compliance_sarif', {
        format: 'sarif',
        offline_cve_only: true,
        output_file: path.join(dir, 'out.sarif.json'),
      })
    ).rejects.toThrow(/WRITE_GATE_DENIED/);

    // HTTP server: Origin validation, /healthz GET/HEAD + zero OTLP spans, IPv6 PUBLIC_URL & injected env
    const receivedOtlp: OtlpExportPayloadLike[] = [];
    const otlpCollector = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        receivedOtlp.push(
          JSON.parse(Buffer.concat(chunks).toString('utf8')) as OtlpExportPayloadLike
        );
        res.writeHead(200);
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => otlpCollector.listen(0, '127.0.0.1', resolve));
    closables.push({
      close: () => new Promise<void>((resolve) => otlpCollector.close(() => resolve())),
    });
    const otlpPort = (otlpCollector.address() as { port: number }).port;

    const scopedPath = path.join(dir, 'scoped.yaml');
    fs.writeFileSync(
      scopedPath,
      'tokens:\n  - principal_id: ops-env\n    token_env: INJECTED_OPS_TOKEN\n    role: viewer\n',
      { mode: 0o600 }
    );
    const customEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MCP_HTTP_HOST: '::1',
      MCP_HTTP_PUBLIC_URL: 'https://[::1]:8443',
      MCP_HTTP_SCOPED_TOKENS_FILE: scopedPath,
      INJECTED_OPS_TOKEN: 'I'.repeat(40),
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_OTLP_ENDPOINT: `http://127.0.0.1:${otlpPort}/v1/traces`,
    };
    const httpBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(customEnv), customEnv)
    );
    closables.push(httpBundle);
    const started = await startStatelessHttpMcpServer(httpBundle, 0, customEnv);
    closables.push(started);

    // /healthz GET & HEAD return 200 and emit 0 OTLP spans; non-allowed private LAN IP gets 403
    expect(evaluateHealthzRequest('GET', '10.0.0.5', []).status).toBe(403);
    const hzGet = await fetch(`http://[::1]:${started.port}/healthz`, { method: 'GET' });
    expect(hzGet.status).toBe(200);
    const hzHead = await fetch(`http://[::1]:${started.port}/healthz`, { method: 'HEAD' });
    expect(hzHead.status).toBe(200);
    await httpBundle.otlpRecorder.flush();
    expect(receivedOtlp).toHaveLength(0);

    // Cross-origin & malformed Origin headers rejected with 403
    for (const badOrigin of [
      'https://evil.attacker.example',
      'not-a-valid-origin',
      'ftp://[::1]:8443',
      'https://user:pass@[::1]:8443',
      'https://[::1]:8443/path',
    ]) {
      const rejected = await fetch(`http://[::1]:${started.port}/mcp`, {
        method: 'POST',
        headers: {
          Origin: badOrigin,
          Authorization: `Bearer ${'I'.repeat(40)}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(rejected.status, `Origin=${badOrigin}`).toBe(403);
    }

    // Valid IPv6 Origin + injected env scoped token succeeds with 200
    const goodOrigin = await fetch(`http://[::1]:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        Origin: 'https://[::1]:8443',
        Authorization: `Bearer ${'I'.repeat(40)}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    expect(goodOrigin.status).toBe(200);

    // Bracketed IPv6 in MCP_HTTP_ALLOWED_HOSTS works and empty '[]' fails closed
    const allowedHostsEnv: NodeJS.ProcessEnv = {
      ...customEnv,
      MCP_HTTP_ALLOWED_HOSTS: '[::1],mcp.internal',
    };
    const ahBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(allowedHostsEnv), allowedHostsEnv)
    );
    closables.push(ahBundle);
    const ahSrv = await startStatelessHttpMcpServer(ahBundle, 0, allowedHostsEnv);
    closables.push(ahSrv);
    const ahRes = await fetch(`http://[::1]:${ahSrv.port}/mcp`, {
      method: 'POST',
      headers: {
        Origin: 'https://mcp.internal',
        Authorization: `Bearer ${'I'.repeat(40)}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} }),
    });
    expect(ahRes.status).toBe(200);

    const badHostsEnv: NodeJS.ProcessEnv = { ...customEnv, MCP_HTTP_ALLOWED_HOSTS: '[]' };
    const badHostsBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(badHostsEnv), badHostsEnv)
    );
    closables.push(badHostsBundle);
    await expect(startStatelessHttpMcpServer(badHostsBundle, 0, badHostsEnv)).rejects.toThrow(
      /invalid or control-character/
    );

    const badPortHostEnv: NodeJS.ProcessEnv = {
      ...customEnv,
      MCP_HTTP_ALLOWED_HOSTS: 'mcp.internal:8443',
    };
    const badPortHostBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(badPortHostEnv), badPortHostEnv)
    );
    closables.push(badPortHostBundle);
    await expect(startStatelessHttpMcpServer(badPortHostBundle, 0, badPortHostEnv)).rejects.toThrow(
      /bare hostname or IP without port/
    );

    // Missing Content-Type on POST /mcp returns 415
    const noCtRes = await fetch(`http://[::1]:${ahSrv.port}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${'I'.repeat(40)}`,
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list', params: {} }),
    });
    expect(noCtRes.status).toBe(415);

    // /healthz enforces dedicated 300 req/min rate limit returning 429 on 301st probe
    let lastHealthzStatus = 200;
    for (let i = 0; i < 301; i += 1) {
      const r = await fetch(`http://[::1]:${ahSrv.port}/healthz`, { method: 'HEAD' });
      lastHealthzStatus = r.status;
    }
    expect(lastHealthzStatus).toBe(429);

    // mapClientTransportError preserves status/statusCode & classifies HTTP 401/403 fail-closed
    const existingRestErr = new MikrotikRestError({
      code: 'ROUTEROS_HTTP_ERROR',
      status: 400,
      message: 'bad request',
      routerId: 'r1',
    });
    expect(mapClientTransportError(existingRestErr, 'r1')).toBe(existingRestErr);
    expect(mapClientTransportError({ status: 401, message: 'unauthorized' }, 'r1')).toMatchObject({
      code: 'ROUTEROS_HTTP_ERROR',
      status: 401,
    });
    expect(mapClientTransportError({ statusCode: 403, message: 'forbidden' }, 'r1')).toMatchObject({
      code: 'INSUFFICIENT_POLICY',
      status: 403,
    });
    expect(
      mapClientTransportError(new Error('proxy returned HTTP 403 denied'), 'r1')
    ).toMatchObject({ code: 'INSUFFICIENT_POLICY', status: 403 });
    expect(
      mapClientTransportError(Object.assign(new Error('boom'), { code: 'EPIPE' }), 'r1')
    ).toMatchObject({ code: 'EPIPE' });
    expect(mapClientTransportError(new Error('generic failure'), 'r1')).toMatchObject({
      code: 'TRANSPORT_ERROR',
    });

    // Signal propagation across print/put/patch/delete + pre-aborted MikrotikRestError reason
    const sigClient = new MikrotikRestClient(
      {
        router_id: 'r-sig',
        name: 'r-sig',
        host: '127.0.0.1',
        port: mock.port,
        origin: mock.origin,
        username: mock.username,
        role: 'CORP',
        tags: [],
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
        allow_writes: true,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(sigClient);
    const liveSig = new AbortController().signal;
    expect(await sigClient.print('ip/address', { signal: liveSig })).toBeInstanceOf(Array);
    const created = await sigClient.put<{ '.id'?: string; ret?: string }>(
      'ip/firewall/address-list',
      { list: 'sig-test', address: '203.0.113.5' },
      'standard',
      liveSig
    );
    const createdId = created['.id'] ?? created.ret ?? '*1';
    await sigClient.patch(
      `ip/firewall/address-list/${createdId}`,
      { comment: 'sig-updated' },
      'standard',
      liveSig
    );
    await sigClient.delete(`ip/firewall/address-list/${createdId}`, 'standard', liveSig);
    const preAborted = new AbortController();
    preAborted.abort(existingRestErr);
    await expect(sigClient.get('system/identity', 'standard', preAborted.signal)).rejects.toBe(
      existingRestErr
    );
  });

  it('REQ-304: readonlyGuard blocks credential tables & unfiltered ip/route, preserves BGP communities, isp.ts sends safe proplist, and skipPermsCheck stays symlink-safe', async () => {
    for (const p of [
      'ppp/secret',
      'radius',
      'ip/ipsec/identity',
      'ip/hotspot/user',
      'interface/wifi/security',
      'interface/wireless/security-profiles',
    ]) {
      expect(() => assertReadonlyPathAllowed(p)).toThrow(ReadonlyGuardError);
    }
    expect(() => evaluateHighCardinalityPolicy('ip/route', undefined)).toThrow(ReadonlyGuardError);
    expect(() => evaluateHighCardinalityPolicy('ipv6/route', {})).toThrow(ReadonlyGuardError);

    const capped = applyRowCapAndRedact(
      [{ 'bgp.communities': '65000:100', 'bgp.ext-communities': 'rt:65000:1', password: 'secret' }],
      10
    );
    expect(capped.items[0]?.['bgp.communities']).toBe('65000:100');
    expect(capped.items[0]?.['bgp.ext-communities']).toBe('rt:65000:1');
    expect(capped.items[0]?.password).toBe('[REDACTED]');

    // isp.ts ppp_bras sends explicit non-secret .proplist without password
    const mock = new MockRouterOsServer({ identity: 'w1-isp' });
    await mock.start();
    closables.push(mock);
    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: '127.0.0.1',
        port: mock.port,
        origin: mock.origin,
        username: mock.username,
        role: 'BRAS',
        tags: [],
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
        allow_writes: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);
    await inspectIspServices(client, 'ppp_bras', 10);
    const pppSecretReq = mock.requests.find((r) => r.path === 'ppp/secret/print');
    const proplist = (pppSecretReq?.body as Record<string, unknown> | undefined)?.['.proplist'] as
      string[] | undefined;
    expect(Array.isArray(proplist)).toBe(true);
    expect(proplist).not.toContain('password');

    // MIKROTIK_SKIP_PERMS_CHECK=true alone MUST STILL reject symlinked inventory
    const dir = makeTempDir('w1-sym-');
    const realInv = path.join(dir, 'real.yaml');
    const symInv = path.join(dir, 'sym.yaml');
    fs.writeFileSync(realInv, 'routers: []\n', { mode: 0o644 });
    fs.symlinkSync(realInv, symInv);
    const cfgNoSym = parseRuntimeEnv({
      MIKROTIK_INVENTORY_FILE: symInv,
      MIKROTIK_SKIP_PERMS_CHECK: 'true',
    });
    expect(() => loadFleetInventory(cfgNoSym, {})).toThrow(/non-symlink/);
  });

  it('REQ-305: OTLP stdio root span is non-cyclic, shutdown accounts droppedSpans, logger handles BigInt, and CLI _npx/Codex/Antigravity/uninstall/export/BOM/completions work', async () => {
    // 1. OTLP stdio root span must NOT have parentSpanId === spanId
    const exportedBatches: OtlpExportPayloadLike[] = [];
    const otlpRecorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      fetchFn: async (_url, init) => {
        const bodyText = typeof init?.body === 'string' ? init.body : '';
        exportedBatches.push(JSON.parse(bodyText) as OtlpExportPayloadLike);
        return new Response('{}', { status: 200 });
      },
    });
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://198.51.100.1',
      MIKROTIK_USERNAME: 'mcp',
      MIKROTIK_PASSWORD: 'FakePassword123!',
      MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
    };
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env), {
      otlpRecorder,
    });
    const mcpSrv = bundle.createMcpServer({ transportMode: 'stdio' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: 'w1-stdio-otlp', version: '1.0.0' });
    await Promise.all([mcpSrv.connect(st), mcpClient.connect(ct)]);
    await mcpClient.callTool({ name: 'mikrotik_search_docs', arguments: { query: 'BGP' } });
    await otlpRecorder.flush();
    await Promise.all([mcpClient.close(), mcpSrv.close(), bundle.close()]);

    const rootSpan = exportedBatches
      .flatMap((b) => b.resourceSpans)
      .flatMap((rs) => rs.scopeSpans)
      .flatMap((ss) => ss.spans)
      .find((s) => s.name === 'mcp.tools.call');
    expect(rootSpan).toBeDefined();
    expect(rootSpan?.parentSpanId).toBeUndefined();

    // Post-shutdown enqueue rejected + failed drain counts droppedSpans
    const failingRecorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      maxBatchSize: 1,
      fetchFn: async () => new Response('err', { status: 500 }),
    });
    failingRecorder.recordSpan({ name: 's1', startTimeMs: 1, endTimeMs: 2 });
    failingRecorder.recordSpan({ name: 's2', startTimeMs: 3, endTimeMs: 4 });
    await failingRecorder.shutdown();
    expect(failingRecorder.getStats().droppedSpans).toBe(2);
    expect(failingRecorder.recordSpan({ name: 'after', startTimeMs: 5, endTimeMs: 6 })).toBeNull();

    // Logger serializes BigInt without crashing
    const logged: string[] = [];
    const logger = createStderrLogger('info', (chunk) => logged.push(chunk));
    logger.info('bigint-test', { v6: 0x20010db800000001n });
    expect(logged[0]).toContain('2306139568115548161');

    // 2. upgrade excludes its own running _npx hash directory and validates --target before pruning
    const dir = makeTempDir('w1-cli-');
    const realHome = path.join(dir, 'real-home');
    const symHome = path.join(dir, 'sym-home');
    fs.mkdirSync(realHome, { recursive: true });
    fs.symlinkSync(realHome, symHome);
    const activeHashPkg = path.join(
      realHome,
      '.npm',
      '_npx',
      'activehash',
      'node_modules',
      '@sinfallas',
      'mcp-mikrotik-rest'
    );
    const staleHashPkg = path.join(
      realHome,
      '.npm',
      '_npx',
      'stalehash',
      'node_modules',
      '@sinfallas',
      'mcp-mikrotik-rest'
    );
    fs.mkdirSync(activeHashPkg, { recursive: true });
    fs.mkdirSync(staleHashPkg, { recursive: true });
    fs.writeFileSync(
      path.join(realHome, '.npm', '_npx', 'activehash', 'package.json'),
      JSON.stringify({ dependencies: { '@sinfallas/mcp-mikrotik-rest': '3.0.0' } })
    );
    fs.writeFileSync(
      path.join(realHome, '.npm', '_npx', 'stalehash', 'package.json'),
      JSON.stringify({ dependencies: { '@sinfallas/mcp-mikrotik-rest': '2.0.0' } })
    );
    const targets = findStaleNpxCacheTargets(realHome, undefined, activeHashPkg);
    expect(targets).toHaveLength(1);
    expect(targets[0]).toContain('stalehash');

    // Invalid --target fails BEFORE deleting stalehash
    const badUpgrade = await runUpgradeCli(['--offline', '--target', 'nonexistent_ide'], {
      homeDir: symHome,
      cwd: dir,
      activePackageRoot: activeHashPkg,
    });
    expect(badUpgrade.exitCode).toBe(1);
    expect(fs.existsSync(staleHashPkg)).toBe(true);

    // Valid upgrade from symlinked $HOME removes stalehash while keeping activeHashPkg intact
    const goodUpgrade = await runUpgradeCli(['--offline', '--target', 'agents'], {
      homeDir: symHome,
      cwd: dir,
      activePackageRoot: activeHashPkg,
    });
    expect(goodUpgrade.exitCode).toBe(0);
    expect(fs.existsSync(activeHashPkg)).toBe(true);
    expect(fs.existsSync(staleHashPkg)).toBe(false);

    // Human-readable upgrade text emits Upgrade Command when update_available=true
    const upgradeAvailText = await runUpgradeCli(['--cache-only', '--dry-run'], {
      homeDir: symHome,
      cwd: dir,
      currentVersion: '1.0.0',
      fetchLatestVersionFn: async () => '2.0.0',
    });
    expect(upgradeAvailText.exitCode).toBe(0);
    expect(upgradeAvailText.output).toContain('Upgrade Command:');

    // Upgrade propagates install-skill write failure cleanly when target file collides with dir
    const blockedDir = path.join(dir, 'blocked-skill-dir');
    fs.writeFileSync(blockedDir, 'not-a-dir');
    const failedSkillUpgrade = await runUpgradeCli(['--offline', '--target', blockedDir], {
      homeDir: symHome,
      cwd: dir,
      activePackageRoot: activeHashPkg,
    });
    expect(failedSkillUpgrade.exitCode).toBe(1);
    expect(failedSkillUpgrade.isError).toBe(true);

    // 3. Codex [[projects]] array-of-tables preserved by stripCodexTomlSection
    const codexToml = [
      '[mcp_servers.mikrotik-rest]',
      'command = "npx"',
      '',
      '[[projects]]',
      'name = "keep-me"',
      'path = "/srv/net"',
    ].join('\n');
    const stripped = stripCodexTomlSection(codexToml);
    expect(stripped.changed).toBe(true);
    expect(stripped.content).toContain('[[projects]]');
    expect(stripped.content).toContain('name = "keep-me"');

    // 4. Antigravity dual-path migration removes stale fallback copy so doctor --strict passes
    fs.mkdirSync(path.join(realHome, '.gemini', 'antigravity'), { recursive: true });
    const legacySkillDir = path.join(
      realHome,
      '.gemini',
      'config',
      'skills',
      'mikrotik-noc-operator'
    );
    fs.mkdirSync(legacySkillDir, { recursive: true });
    fs.writeFileSync(path.join(legacySkillDir, '.version'), '1.0.0\n');
    const installAg = runInstallSkillCli(['--target', 'antigravity'], {
      homeDir: symHome,
      cwd: dir,
    });
    expect(installAg.exitCode).toBe(0);
    expect(fs.existsSync(legacySkillDir)).toBe(false);

    // 5. uninstall --client cursor does NOT delete workspace .agents/skills/mikrotik-noc-operator
    const wsSkillDir = path.join(dir, '.agents', 'skills', 'mikrotik-noc-operator');
    fs.mkdirSync(wsSkillDir, { recursive: true });
    fs.writeFileSync(path.join(wsSkillDir, 'SKILL.md'), 'test');
    const uninst = runUninstallCli(['--client', 'cursor'], { homeDir: symHome, cwd: dir });
    expect(uninst.exitCode).toBe(0);
    expect(fs.existsSync(wsSkillDir)).toBe(true);

    // 6. export-compliance --fail-on-critical exits 1 on empty inventory
    const emptyExport = await runExportComplianceCli(['--fail-on-critical'], { env: {} });
    expect(emptyExport.exitCode).toBe(1);
    expect(emptyExport.output).toContain('Empty router inventory');

    // 7. mcp-config Hermes YAML fallback snippet + 0-byte JSON handling + BOM JSONC + init-inventory validation
    fs.mkdirSync(path.join(realHome, '.hermes'), { recursive: true });
    fs.writeFileSync(path.join(realHome, '.hermes', 'config.yaml'), 'model: x\n');
    const hermesPrint = runMcpConfigCli(['--client', 'hermes', '--print'], { homeDir: symHome });
    expect(hermesPrint.exitCode).toBe(0);
    expect(hermesPrint.output).toContain('mcp_servers:');

    const emptyCursorPath = path.join(realHome, '.cursor', 'mcp.json');
    fs.mkdirSync(path.dirname(emptyCursorPath), { recursive: true });
    fs.writeFileSync(emptyCursorPath, '');
    const cursorInstall = runMcpConfigCli(['--client', 'cursor', '--install'], {
      homeDir: symHome,
    });
    expect(cursorInstall.exitCode).toBe(0);

    expect(parseJsoncObject('\uFEFF{"ok": true}', 'bom.json')).toEqual({ ok: true });
    expect(runInitInventoryCli(['--output', '   '], { homeDir: symHome, cwd: dir }).exitCode).toBe(
      1
    );
    expect(() => assertParentSegmentsNoSymlink(symHome, symHome)).toThrow();

    // 8. Zsh/Fish completion parity & cli.ts forwards env to upgrade
    expect(runCompletionCli(['zsh']).output).toContain("'--version:");
    expect(runCompletionCli(['zsh']).output).toContain('--help -h');
    expect(runCompletionCli(['fish']).output).toContain("-l 'version'");
    const cliUpgradeRes = await runCli(['upgrade', '--cache-only', '--dry-run', '--json'], {
      env: { MIKROTIK_OFFLINE: 'true' },
    });
    expect(cliUpgradeRes?.exitCode).toBe(0);
    expect(cliUpgradeRes?.output).toContain('"skipped_offline"');

    // 9. doctor respects 1 MiB llms.txt cap and currentVersion
    const bigLlms = 'x'.repeat(400 * 1024);
    const docRes = await runDoctorCli(['--json'], {
      env: {},
      homeDir: realHome,
      cwd: dir,
      currentVersion: '9.9.9',
      fetchFn: async (url) => {
        let urlStr: string;
        if (typeof url === 'string') {
          urlStr = url;
        } else if (url instanceof URL) {
          urlStr = url.href;
        } else {
          urlStr = url.url;
        }
        return urlStr.includes('llms.txt')
          ? new Response(bigLlms, { status: 200 })
          : new Response(JSON.stringify({ version: '9.9.9' }), { status: 200 });
      },
    });
    const docJson = JSON.parse(docRes.output) as { docs_reachable: boolean; version: string };
    expect(docJson.docs_reachable).toBe(true);
    expect(docJson.version).toBe('9.9.9');
  });
});
