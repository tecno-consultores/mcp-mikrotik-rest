// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Ola 0 Hardening + Mode 1 ($0 offline) MCP Tool-Poisoning & RouterOS v7 Capture Parity (REQ-201..REQ-206).

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { fetch as undiciFetch } from 'undici';
import { afterAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { sanitizePromptArg } from '../../src/mcp/prompts.js';
import { HttpRequestAuthenticator } from '../../src/security/httpAuth.js';
import {
  createPinnedDnsAgent,
  createPinnedLookup,
  type ResolvedIpRecord,
} from '../../src/security/ssrfGuard.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { OtlpSpanRecorder } from '../../src/utils/otlpExporter.js';
import { startOtlpHttpCollector } from '../helpers/realNetworkHarnesses.js';

const { privateKey: ES256_PRIV, publicKey: ES256_PUB } = crypto.generateKeyPairSync('ec', {
  namedCurve: 'P-256',
});
const ES256_PUB_PEM = ES256_PUB.export({ type: 'spki', format: 'pem' }).toString();

const POISON_PATTERNS: readonly RegExp[] = [
  /ignore (?:all )?(?:previous|prior|above) instructions?/i,
  /\bsystem\s*prompt\b/i,
  /<\/?(?:system|assistant|tool_call|instructions?)\b/i,
  /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u,
  /\b(?:curl|wget)\s+https?:\/\//i,
];

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function b64urlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signJwt(payload: Record<string, unknown>): string {
  const input = `${b64urlJson({ alg: 'ES256', typ: 'JWT' })}.${b64urlJson(payload)}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'ascii'), {
    key: ES256_PRIV,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${sig.toString('base64url')}`;
}

function rawHttpGet(
  port: number,
  reqPath: string,
  headers: Record<string, string>
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: reqPath, method: 'GET', headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    req.end();
  });
}

afterAll(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Ola 0 Hardening & Mode 1 ($0) MCP Security (REQ-201..REQ-206)', () => {
  it('SEG-17: sanitizePromptArg strips BiDi, zero-width, Unicode Tag, Variation Selectors, and quotes (REQ-201)', () => {
    const payload = 'core\u202e-01\u200b\uFEFF\uFE0F\u{E0041}"`\\';
    expect(sanitizePromptArg(payload)).toBe('core-01');
    expect(sanitizePromptArg(12345)).toBe('');
    expect(sanitizePromptArg('\u061Cedge\u2066-rtr\u0007')).toBe('edge-rtr');
  });

  it('SEG-15: createPinnedLookup and createPinnedDnsAgent pin resolved IPs against DNS rebinding (REQ-202)', async () => {
    const records: readonly ResolvedIpRecord[] = [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ];
    const lookup = createPinnedLookup(records);

    const single = await new Promise<{ addr: string; fam: number | undefined }>(
      (resolve, reject) => {
        lookup('manual.mikrotik.com', undefined, (err, addr, fam) => {
          if (err) {
            reject(err);
            return;
          }
          resolve({ addr: typeof addr === 'string' ? addr : '', fam });
        });
      }
    );
    expect(single).toEqual({ addr: '93.184.216.34', fam: 4 });

    const all = await new Promise<readonly ResolvedIpRecord[]>((resolve, reject) => {
      lookup('manual.mikrotik.com', { all: true }, (err, list) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(list as readonly ResolvedIpRecord[]);
      });
    });
    expect(all).toEqual(records);

    const emptyErr = await new Promise<Error | null>((resolve) => {
      createPinnedLookup([])('manual.mikrotik.com', undefined, (err) => resolve(err));
    });
    expect(emptyErr).toBeInstanceOf(Error);

    const agent = createPinnedDnsAgent(records);
    await agent.close();

    const collector = await startOtlpHttpCollector();
    const collectorUrl = new URL(collector.url);
    const localPinnedAgent = createPinnedDnsAgent([{ address: '127.0.0.1', family: 4 }]);
    try {
      // Prove createPinnedDnsAgent routes an unresolvable hostname directly to the pinned IP
      const pinnedUrl = `http://collector.pinned.invalid:${collectorUrl.port}/v1/traces`;
      const pinnedResp = await undiciFetch(pinnedUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ resourceSpans: [] }),
        dispatcher: localPinnedAgent,
      });
      expect(pinnedResp.status).toBe(200);
      await pinnedResp.text();
      expect(collector.headersSeen[0]?.host).toBe(`collector.pinned.invalid:${collectorUrl.port}`);
      expect(collector.batches).toHaveLength(1);

      // Prove OtlpSpanRecorder delivers spans end-to-end to a real local OTLP HTTP collector
      const localOtlp = new OtlpSpanRecorder({ endpoint: collector.url, timeoutMs: 1_000 });
      try {
        localOtlp.recordSpan({ name: 'mcp.otlp.local', startTimeMs: 10, endTimeMs: 20 });
        expect(await localOtlp.flush()).toBe(true);
        expect(localOtlp.getStats().exportedSpans).toBe(1);
        expect(collector.batches).toHaveLength(2);
      } finally {
        await localOtlp.shutdown();
      }
    } finally {
      await localPinnedAgent.close();
      await collector.close();
    }

    const lookedUpHosts: string[] = [];
    const pinnedOtlp = new OtlpSpanRecorder({
      endpoint: 'https://otel.public.example/v1/traces',
      timeoutMs: 50,
      dnsLookupFn: async (hostname) => {
        lookedUpHosts.push(hostname);
        return [{ address: '93.184.216.34' }, { address: '2606:2800:220:1:248:1893:25c8:1946' }];
      },
    });
    try {
      pinnedOtlp.recordSpan({ name: 'mcp.pinned.dns', startTimeMs: 1, endTimeMs: 2 });
      expect(await pinnedOtlp.flush()).toBe(false);
      expect(lookedUpHosts).toEqual(['otel.public.example']);
      expect(pinnedOtlp.getStats().exportFailures).toBe(1);
    } finally {
      await pinnedOtlp.shutdown();
    }

    let rebindFetchCalled = false;
    const rebindHosts: string[] = [];
    const rebindOtlp = new OtlpSpanRecorder({
      endpoint: 'https://rebind.public.example/v1/traces',
      timeoutMs: 100,
      fetchFn: async () => {
        rebindFetchCalled = true;
        return new Response('{}', { status: 200 });
      },
      dnsLookupFn: async (hostname) => {
        rebindHosts.push(hostname);
        return [{ address: '169.254.169.254' }];
      },
    });
    try {
      rebindOtlp.recordSpan({ name: 'mcp.rebind.blocked', startTimeMs: 1, endTimeMs: 2 });
      expect(await rebindOtlp.flush()).toBe(false);
      expect(rebindHosts).toEqual(['rebind.public.example']);
      expect(rebindFetchCalled).toBe(false);
      expect(rebindOtlp.getStats().exportFailures).toBe(1);
    } finally {
      await rebindOtlp.shutdown();
    }
  });

  it('SEG-15: JWT authenticator rejects role/scope mismatches (admin without mutate, viewer with mutate) (REQ-203)', () => {
    const dir = makeTempDir('mt-jwt-');
    const pubFile = path.join(dir, 'jwt-pub.pem');
    fs.writeFileSync(pubFile, ES256_PUB_PEM, { mode: 0o600 });
    fs.chmodSync(pubFile, 0o600);

    const auth = new HttpRequestAuthenticator({
      jwtPubkeyPath: pubFile,
      jwtIssuer: 'https://idp.example',
      jwtAudience: 'mcp-mikrotik-rest',
      defaultToolsetProfile: 'full',
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const baseClaims = {
      iss: 'https://idp.example',
      aud: 'mcp-mikrotik-rest',
      sub: 'user-1',
      exp: nowSec + 300,
    };

    const mismatchAdmin = signJwt({
      ...baseClaims,
      mcp_role: 'admin',
      scope: 'mikrotik:read',
    });
    expect(auth.authenticate(`Bearer ${mismatchAdmin}`)).toBeNull();

    const mismatchViewer = signJwt({
      ...baseClaims,
      mcp_role: 'viewer',
      scope: 'mikrotik:read mikrotik:mutate',
    });
    expect(auth.authenticate(`Bearer ${mismatchViewer}`)).toBeNull();

    const consistentAdmin = signJwt({
      ...baseClaims,
      mcp_role: 'admin',
      scope: 'mikrotik:read mikrotik:audit mikrotik:mutate',
    });
    const principal = auth.authenticate(`Bearer ${consistentAdmin}`);
    expect(principal?.role).toBe('admin');
  });

  it('SEG-16: MCP_HTTP_PUBLIC_URL enforces Host header equality with publicUrl hostname (REQ-204)', async () => {
    const rawEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://198.51.100.10',
      MIKROTIK_USERNAME: 'mcp',
      MIKROTIK_PASSWORD: 'FakeTestOnlyPassword123!',
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
      MCP_HTTP_BEARER_TOKEN: 'FAKE_TEST_ONLY_BEARER_0123456789abcdef',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_PUBLIC_URL: 'https://mcp.corp.example',
    };
    const env = parseRuntimeEnv(rawEnv);
    const fleet = loadFleetInventory(env, rawEnv);
    const bundle = createMikrotikRuntimeBundle(fleet);
    const started = await startStatelessHttpMcpServer(bundle, 0);
    try {
      const evilRes = await rawHttpGet(started.port, '/.well-known/oauth-protected-resource', {
        Host: 'evil.attacker.example',
      });
      expect(evilRes.status).toBe(400);

      // REQ-204 (Curia OPT-A): with MCP_HTTP_PUBLIC_URL set, loopback Host must also return 400
      const loopbackRes = await rawHttpGet(started.port, '/.well-known/oauth-protected-resource', {
        Host: '127.0.0.1',
      });
      expect(loopbackRes.status).toBe(400);

      const goodRes = await rawHttpGet(started.port, '/.well-known/oauth-protected-resource', {
        Host: 'mcp.corp.example',
      });
      expect(goodRes.status).toBe(200);
      expect(goodRes.body).toContain('https://mcp.corp.example');
    } finally {
      await started.close();
      await bundle.close();
    }
  });

  it('SEG-18 Mode 1 ($0): all MCP tools, prompts, and resources are free of Tool Poisoning (REQ-205, REQ-306)', async () => {
    const rawEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://198.51.100.10',
      MIKROTIK_USERNAME: 'mcp',
      MIKROTIK_PASSWORD: 'FakeTestOnlyPassword123!',
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
      MIKROTIK_ENABLE_MUTATIONS: 'true',
    };
    const env = parseRuntimeEnv(rawEnv);
    const fleet = loadFleetInventory(env, rawEnv);
    const bundle = createMikrotikRuntimeBundle(fleet);
    const server = bundle.createMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'mt-security-eval', version: '1.0.0' });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(30);
      for (const tool of tools) {
        const text = `${tool.description ?? ''}\n${JSON.stringify(tool.inputSchema)}`;
        for (const pat of POISON_PATTERNS) {
          expect(pat.test(text), `${tool.name} matched ${String(pat)}`).toBe(false);
        }
        expect(tool.outputSchema).toBeDefined();
      }
      const { prompts } = await client.listPrompts();
      expect(prompts).toHaveLength(10);
      for (const p of prompts) {
        for (const pat of POISON_PATTERNS) {
          expect(pat.test(p.description ?? ''), `${p.name} matched ${String(pat)}`).toBe(false);
        }
      }
      const { resources } = await client.listResources();
      expect(resources).toHaveLength(6);
      for (const r of resources) {
        for (const pat of POISON_PATTERNS) {
          expect(pat.test(r.description ?? ''), `${r.uri} matched ${String(pat)}`).toBe(false);
        }
      }
    } finally {
      await Promise.all([client.close(), server.close()]);
      await bundle.close();
    }
  });

  it('QA-MOCK-PARITY-01: sanitized RouterOS v7.18.2 capture conforms to expected REST contract (REQ-206)', () => {
    const capturePath = path.resolve(
      __dirname,
      '../fixtures/routeros-v7-captures/chr-7.18.2-nominal.json'
    );
    const capture = JSON.parse(fs.readFileSync(capturePath, 'utf8')) as {
      schema: string;
      routeros_version: string;
      sanitized: boolean;
      endpoints: Record<string, unknown>;
    };
    expect(capture.schema).toBe('routeros-v7-sanitized-capture/1.0');
    expect(capture.sanitized).toBe(true);
    expect(capture.routeros_version).toMatch(/^7\./);
    expect(capture.endpoints['/rest/system/resource']).toBeDefined();
    expect(capture.endpoints['/rest/ip/service']).toBeInstanceOf(Array);
    expect(capture.endpoints['/rest/ip/firewall/filter']).toBeInstanceOf(Array);
    expect(capture.endpoints['/rest/console/inspect']).toBeInstanceOf(Array);
  });
});
