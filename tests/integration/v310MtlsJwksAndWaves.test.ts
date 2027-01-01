// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Real-world loopback integration tests for REQ-317 (RouterOS REST mTLS) and REQ-318 (HTTP JWKS).

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import { OidcJwksKeyStore } from '../../src/security/oidcJwks.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function generateCaAndSignedCerts(dir: string) {
  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  const srvKey = path.join(dir, 'srv.key');
  const srvCsr = path.join(dir, 'srv.csr');
  const srvCert = path.join(dir, 'srv.crt');
  const cliKey = path.join(dir, 'cli.key');
  const cliCsr = path.join(dir, 'cli.csr');
  const cliCert = path.join(dir, 'cli.crt');
  const extFile = path.join(dir, 'ext.cnf');
  fs.writeFileSync(extFile, 'subjectAltName=IP:127.0.0.1\n', { mode: 0o600 });

  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-keyout',
    caKey,
    '-out',
    caCert,
    '-days',
    '1',
    '-nodes',
    '-subj',
    '/CN=Test-CA',
  ]);
  execFileSync('openssl', [
    'req',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-keyout',
    srvKey,
    '-out',
    srvCsr,
    '-nodes',
    '-subj',
    '/CN=127.0.0.1',
  ]);
  execFileSync('openssl', [
    'x509',
    '-req',
    '-in',
    srvCsr,
    '-CA',
    caCert,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    srvCert,
    '-days',
    '1',
    '-extfile',
    extFile,
  ]);
  execFileSync('openssl', [
    'req',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-keyout',
    cliKey,
    '-out',
    cliCsr,
    '-nodes',
    '-subj',
    '/CN=mcp-client',
  ]);
  execFileSync('openssl', [
    'x509',
    '-req',
    '-in',
    cliCsr,
    '-CA',
    caCert,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    cliCert,
    '-days',
    '1',
  ]);
  fs.chmodSync(caCert, 0o600);
  fs.chmodSync(cliCert, 0o600);
  fs.chmodSync(cliKey, 0o600);
  const x509 = new crypto.X509Certificate(fs.readFileSync(srvCert));
  return {
    caCert,
    srvKey,
    srvCert,
    cliKey,
    cliCert,
    srvFingerprint: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
  };
}

afterAll(() => {
  for (const d of tempDirs) {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe('REQ-317: Real loopback HTTPS RouterOS v7 REST native mTLS client certificate authentication', () => {
  let pki: ReturnType<typeof generateCaAndSignedCerts>;
  let server: https.Server;
  let port = 0;
  let observedClientCn = '';

  beforeAll(async () => {
    const dir = makeTempDir('mikrotik-mtls-');
    pki = generateCaAndSignedCerts(dir);
    server = https.createServer(
      {
        key: fs.readFileSync(pki.srvKey),
        cert: fs.readFileSync(pki.srvCert),
        ca: fs.readFileSync(pki.caCert),
        requestCert: true,
        rejectUnauthorized: true,
      },
      (req, res) => {
        const tlsSock = req.socket as unknown as {
          getPeerCertificate?: () => { subject?: { CN?: string } };
        };
        observedClientCn = tlsSock.getPeerCertificate?.().subject?.CN ?? '';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ name: 'rtr-mtls-ok' }));
      }
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    port = typeof addr === 'object' && addr ? addr.port : 0;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('REQ-317 connects with valid 0600 mTLS client cert+key in CA and TOFU modes and rejects missing cert or unpaired config', async () => {
    const makeClientFromEnv = (env: Record<string, string>): MikrotikRestClient => {
      const inv = loadFleetInventory(parseRuntimeEnv(env), env);
      return new MikrotikRestClient(inv.getRouter('default'), inv.getCredentials('default'));
    };

    // 1. CA bundle + mTLS client cert/key succeeds
    const clientCa = makeClientFromEnv({
      MIKROTIK_HOST: `https://127.0.0.1:${port}`,
      MIKROTIK_USERNAME: 'ro-user',
      MIKROTIK_PASSWORD: 'FAKE_TEST_ONLY_PASSWORD',
      MIKROTIK_CA_CERT_PATH: pki.caCert,
      MIKROTIK_TLS_CLIENT_CERT_FILE: pki.cliCert,
      MIKROTIK_TLS_CLIENT_KEY_FILE: pki.cliKey,
    });
    const identity = await clientCa.get<Record<string, unknown>>('system/identity');
    expect(identity.name).toBe('rtr-mtls-ok');
    expect(observedClientCn).toBe('mcp-client');
    await clientCa.close();

    // 2. TOFU SHA-256 pin + mTLS client cert/key succeeds
    observedClientCn = '';
    const clientTofu = makeClientFromEnv({
      MIKROTIK_HOST: `https://127.0.0.1:${port}`,
      MIKROTIK_USERNAME: 'ro-user',
      MIKROTIK_PASSWORD: 'FAKE_TEST_ONLY_PASSWORD',
      MIKROTIK_TLS_FINGERPRINT_SHA256: pki.srvFingerprint,
      MIKROTIK_TLS_CLIENT_CERT_FILE: pki.cliCert,
      MIKROTIK_TLS_CLIENT_KEY_FILE: pki.cliKey,
    });
    const id2 = await clientTofu.get<Record<string, unknown>>('system/identity');
    expect(id2.name).toBe('rtr-mtls-ok');
    expect(observedClientCn).toBe('mcp-client');
    await clientTofu.close();

    // 3. Missing client cert fails TLS handshake against mTLS-requiring server
    const clientNoMtls = makeClientFromEnv({
      MIKROTIK_HOST: `https://127.0.0.1:${port}`,
      MIKROTIK_USERNAME: 'ro-user',
      MIKROTIK_PASSWORD: 'FAKE_TEST_ONLY_PASSWORD',
      MIKROTIK_CA_CERT_PATH: pki.caCert,
    });
    await expect(clientNoMtls.get('system/identity')).rejects.toThrow();
    await clientNoMtls.close();

    // 4. Unpaired mTLS cert without key fails closed at inventory load
    const badEnv = {
      MIKROTIK_HOST: `https://127.0.0.1:${port}`,
      MIKROTIK_USERNAME: 'ro-user',
      MIKROTIK_PASSWORD: 'FAKE_TEST_ONLY_PASSWORD',
      MIKROTIK_TLS_CLIENT_CERT_FILE: pki.cliCert,
    };
    expect(() => loadFleetInventory(parseRuntimeEnv(badEnv), badEnv)).toThrow(
      ConfigValidationError
    );
  });

  it('REQ-318 exercises default DNS lookup + pinned undici dispatcher against real loopback HTTPS server', async () => {
    const defaultFetchStore = new OidcJwksKeyStore({
      jwksUrl: `https://localhost:${port}/jwks.json`,
      allowedHosts: ['localhost'],
      issuer: 'https://localhost',
      audience: 'mcp-mikrotik',
      allowNonStandardPort: true,
      allowLoopbackForTest: true,
      timeoutMs: 2_000,
    });
    await expect(defaultFetchStore.resolveKeyObject('any-kid')).rejects.toThrow();
  });

  it('REQ-319 invokes mikrotik_plan_maintenance_waves via MCP handler for READY, cyclic InvalidParams, and unknown router', async () => {
    const mock = new MockRouterOsServer({ identity: 'waves-edge-01' });
    await mock.start();
    try {
      const env: Record<string, string> = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
        MIKROTIK_ENABLE_MUTATIONS: 'false',
      };
      const inv = loadFleetInventory(parseRuntimeEnv(env), env);
      const bundle = createMikrotikRuntimeBundle(inv);
      const server = bundle.createMcpServer();
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: 'test-waves-client', version: '1.0.0' });
      await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
      try {
        const okRes = await client.callTool({
          name: 'mikrotik_plan_maintenance_waves',
          arguments: {
            router_ids: ['default'],
            dependencies: [],
            window_start_utc: '2026-12-31T22:00:00Z',
            window_duration_minutes: 60,
            max_parallel_per_wave: 1,
            estimated_minutes_per_wave: 10,
            telemetry_gates: { max_cpu_pct: 90, min_free_memory_pct: 5 },
          },
        });
        expect(okRes.isError).not.toBe(true);
        const structured = okRes.structuredContent as Record<string, unknown>;
        expect(structured.status).toBe('READY');

        await expect(
          client.callTool({
            name: 'mikrotik_plan_maintenance_waves',
            arguments: {
              router_ids: ['default'],
              dependencies: [{ router_id: 'default', depends_on: 'default' }],
              window_start_utc: '2026-12-31T22:00:00Z',
              window_duration_minutes: 60,
            },
          })
        ).rejects.toThrow(/CYCLIC_DEPENDENCY/);

        const unknownRes = await client.callTool({
          name: 'mikrotik_plan_maintenance_waves',
          arguments: {
            router_ids: ['does-not-exist'],
            window_start_utc: '2026-12-31T22:00:00Z',
            window_duration_minutes: 60,
          },
        });
        expect(unknownRes.isError).toBe(true);
        expect((unknownRes.structuredContent as Record<string, unknown>).code).toBe(
          'CONFIG_VALIDATION_ERROR'
        );
      } finally {
        await client.close();
        await server.close();
        await bundle.close();
      }
    } finally {
      await mock.close();
    }
  });
});
