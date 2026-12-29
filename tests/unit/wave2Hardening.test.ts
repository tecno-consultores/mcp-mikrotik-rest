// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { WIDGET_CSP_POLICY, renderL2TopologyWidgetHtml } from '../../src/mcp/uiWidgets.js';
import { MikrotikRestClient, MikrotikRestError } from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import { HttpAuditLogger, SlidingWindowRateLimiter } from '../../src/security/httpAuth.js';
import {
  canonicalizeClientIp,
  canonicalizeRateLimitIp,
  isBlockedNonPublicIp,
  isIpAllowed,
  isLocalhostHostname,
  isLoopbackOrUnspecifiedIp,
  parseCidrList,
} from '../../src/security/ipCidr.js';
import { SsrfGuardError, safeExternalFetch } from '../../src/security/ssrfGuard.js';
import {
  copyFileAtomic0600Sync,
  readFileSecureBufferSync,
  writeFileAtomic0600Sync,
} from '../../src/security/symlinkGuard.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { isValidNonLoopbackSyslogTarget } from '../../src/services/changeBlueprints.js';
import {
  OtlpSpanRecorder,
  parseW3cTraceparent,
  validateOtlpEndpoint,
} from '../../src/utils/otlpExporter.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function postHttpWithHost(
  port: number,
  headers: Record<string, string>,
  body: string
): Promise<{ readonly status: number; readonly body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: '/mcp',
        method: 'POST',
        headers: { ...headers, 'content-length': Buffer.byteLength(body) },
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
    req.end(body);
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Wave 2 security hardening — shared ipCidr, SSRF, symlinkGuard & syslog targets', () => {
  it('classifies IPv4, IPv6, IPv4-mapped, NAT64, multicast, ULA, link-local, and localhost ranges accurately', () => {
    expect(isLocalhostHostname('LOCALHOST')).toBe(true);
    expect(isLocalhostHostname('api.localhost')).toBe(true);
    expect(isLocalhostHostname('example.com')).toBe(false);

    // Loopback / unspecified across IPv4, IPv6, NAT64, IPv4-mapped, and localhost
    for (const addr of [
      '127.0.0.1',
      '127.255.0.1',
      '0.0.0.0',
      '0.1.2.3',
      '::',
      '::1',
      '0::1',
      '[::1]',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '64:ff9b::127.0.0.1',
      '64:ff9b::0.0.0.1',
      'sub.localhost',
    ]) {
      expect(isLoopbackOrUnspecifiedIp(addr)).toBe(true);
    }
    expect(isLoopbackOrUnspecifiedIp('203.0.113.10')).toBe(false);
    expect(isLoopbackOrUnspecifiedIp('2001:db8::1')).toBe(false);
    expect(isLoopbackOrUnspecifiedIp('64:ff9b::198.51.100.1')).toBe(false);
    expect(isLoopbackOrUnspecifiedIp('syslog.corp.example')).toBe(false);

    // Non-public IP blocking for SSRF / OTLP
    for (const blocked of [
      '10.0.0.1',
      '172.16.0.1',
      '172.31.255.254',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.1',
      '100.127.255.254',
      '224.0.0.1',
      '255.255.255.255',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1',
      'ff02::1',
      '::ffff:169.254.169.254',
      '64:ff9b::169.254.169.254',
      '64:ff9b::10.0.0.1',
      'localhost',
      'foo.localhost',
    ]) {
      expect(isBlockedNonPublicIp(blocked)).toBe(true);
    }
    for (const pub of [
      '1.1.1.1',
      '8.8.8.8',
      '172.15.0.1',
      '172.32.0.1',
      '192.167.1.1',
      '100.63.0.1',
      '100.128.0.1',
      '2606:4700:4700::1111',
      '64:ff9b::1.1.1.1',
      'not-an-ip.example',
    ]) {
      expect(isBlockedNonPublicIp(pub)).toBe(false);
    }

    // Syslog blueprint target delegates to ipCidr
    expect(isValidNonLoopbackSyslogTarget('0::1')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('::ffff:7f00:1')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('sub.localhost')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('10.20.30.40')).toBe(true);

    // Rate-limit /64 IPv6 bucket canonicalization prevents rotation bypass
    expect(canonicalizeRateLimitIp('2001:db8:abcd:1234::1')).toBe(
      canonicalizeRateLimitIp('2001:db8:abcd:1234:ffff::99')
    );
    expect(canonicalizeRateLimitIp('2001:db8:abcd:1235::1')).not.toBe(
      canonicalizeRateLimitIp('2001:db8:abcd:1234::1')
    );
    expect(canonicalizeRateLimitIp('::ffff:203.0.113.5')).toBe('203.0.113.5');
    expect(canonicalizeRateLimitIp('not-an-ip')).toBe('not-an-ip');
    expect(canonicalizeClientIp('2001:db8::1')).toHaveLength(32);

    // CIDR parsing edge cases (IPv6 /0, malformed segments, custom label)
    expect(isIpAllowed('2606:4700::1', parseCidrList('::/0'))).toBe(true);
    expect(() => parseCidrList('2001:db8::1::2/64')).toThrow(/Invalid CIDR/);
    expect(() => parseCidrList('2001:db8:zzzz::1/64')).toThrow(/Invalid CIDR/);
    expect(() => parseCidrList('10.0.0.1/24', 'CUSTOM_VAR')).not.toThrow();
    expect(() => parseCidrList('', 'CUSTOM_VAR')).toThrow(/CUSTOM_VAR/);
  });

  it('enforces post-DNS SSRF check, safe redirect parsing, body cancel, and strips sensitive headers on 3xx', async () => {
    const seenHeaders: Record<string, string>[] = [];
    let bodyCancelled = false;
    const redirectFetch = vi
      .fn<typeof fetch>()
      .mockImplementationOnce(async (_url, init) => {
        seenHeaders.push(Object.fromEntries(new Headers(init?.headers).entries()));
        const stream = new ReadableStream({
          cancel() {
            bodyCancelled = true;
          },
        });
        return new Response(stream, {
          status: 302,
          headers: { location: 'https://second.example/final' },
        });
      })
      .mockImplementationOnce(async (_url, init) => {
        seenHeaders.push(Object.fromEntries(new Headers(init?.headers).entries()));
        return new Response('ok-body', { status: 200 });
      });

    const res = await safeExternalFetch(new URL('https://first.example/start'), {
      fetchFn: redirectFetch,
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      headers: {
        Authorization: 'Bearer super-secret',
        Cookie: 'sid=abc',
        'X-Custom': 'keep-me',
      },
      allowedRedirectValidator: (next) => new URL(next),
    });
    expect(res).toEqual({ status: 200, body: 'ok-body' });
    expect(bodyCancelled).toBe(true);
    expect(seenHeaders[0]?.authorization).toBe('Bearer super-secret');
    expect(seenHeaders[1]?.authorization).toBeUndefined();
    expect(seenHeaders[1]?.cookie).toBeUndefined();
    expect(seenHeaders[1]?.['x-custom']).toBe('keep-me');

    // DNS rebinding to private / NAT64 / failure rejected before fetch
    await expect(
      safeExternalFetch(new URL('https://rebind.example/data'), {
        fetchFn: vi.fn<typeof fetch>(),
        dnsLookupFn: async () => [{ address: '169.254.169.254' }],
      })
    ).rejects.toThrow(SsrfGuardError);

    await expect(
      safeExternalFetch(new URL('https://nxdomain.example/data'), {
        fetchFn: vi.fn<typeof fetch>(),
        dnsLookupFn: async () => {
          throw new Error('ENOTFOUND');
        },
      })
    ).rejects.toThrow(SsrfGuardError);

    // Malformed redirect Location throws SsrfGuardError instead of TypeError
    const badLocFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response('', { status: 302, headers: { location: 'http://[::1' } }));
    await expect(
      safeExternalFetch(new URL('https://first.example/bad'), {
        fetchFn: badLocFetch,
        allowedRedirectValidator: (next) => new URL(next),
      })
    ).rejects.toThrow(SsrfGuardError);
  });

  it('hardens atomic file writes, symlink O_NOFOLLOW reads, and CA PEM permissions', async () => {
    const dir = makeTempDir('mcp-w2-sym-');
    const target = path.join(dir, 'secret.conf');
    const backup = path.join(dir, 'secret.conf.bak');
    writeFileAtomic0600Sync(target, 'alpha=1\n');
    expect(fs.statSync(target).mode & 0o777).toBe(0o600);

    copyFileAtomic0600Sync(target, backup);
    expect(fs.readFileSync(backup, 'utf8')).toBe('alpha=1\n');
    expect(fs.statSync(backup).mode & 0o777).toBe(0o600);

    // Buffer write path & atomic temp cleanup when rename fails on directory target
    const binFile = path.join(dir, 'bin.dat');
    writeFileAtomic0600Sync(binFile, Buffer.from('bin-data'));
    expect(fs.readFileSync(binFile, 'utf8')).toBe('bin-data');
    expect(() => writeFileAtomic0600Sync(dir, 'cannot-overwrite-dir')).toThrow();
    expect(fs.readdirSync(dir).filter((f) => f.endsWith('.tmp'))).toHaveLength(0);

    // Read secure rejects symlinks, directories, missing files, and insecure modes
    const sym = path.join(dir, 'link.conf');
    fs.symlinkSync(target, sym);
    expect(() =>
      readFileSecureBufferSync(sym, {
        label: 'test',
        makeError: (m) => new Error(m),
      })
    ).toThrow(/regular non-symlink file/);

    expect(() =>
      readFileSecureBufferSync(dir, {
        label: 'test',
        makeError: (m) => new Error(m),
      })
    ).toThrow(/regular non-symlink file/);

    expect(() =>
      readFileSecureBufferSync(dir, {
        label: 'test',
        allowSymlinks: true,
        makeError: (m) => new Error(m),
      })
    ).toThrow(/regular file/);

    expect(() =>
      readFileSecureBufferSync(path.join(dir, 'missing.conf'), {
        label: 'test',
        makeError: (m) => new Error(m),
      })
    ).toThrow(/Cannot read test file/);

    const loose = path.join(dir, 'loose.pem');
    fs.writeFileSync(loose, 'CERT', { mode: 0o664 });
    fs.chmodSync(loose, 0o664);
    expect(() =>
      readFileSecureBufferSync(loose, {
        label: 'CA certificate',
        forbiddenModeMask: 0o022,
        makeError: (m) => new Error(m),
      })
    ).toThrow(/Insecure CA certificate permissions/);

    // MikrotikRestClient rejects world-writable CA cert PEM unless skipPermsCheck=true
    const mock = new MockRouterOsServer();
    await mock.start();
    try {
      const badCa = path.join(dir, 'bad-ca.pem');
      fs.copyFileSync(mock.caCertPath, badCa);
      fs.chmodSync(badCa, 0o666);
      const env = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_CA_CERT_PATH: badCa,
      };
      const inv = loadFleetInventory(parseRuntimeEnv(env), env);
      expect(
        () => new MikrotikRestClient(inv.getRouter('default'), inv.getCredentials('default'))
      ).toThrow(MikrotikRestError);
    } finally {
      await mock.close();
    }
  });
});

describe('Wave 2 security hardening — HTTP fail-closed startup, IPv6 rate limit, audit backpressure, OTLP ALS & widgets', () => {
  it('enforces fail-closed HTTP startup for proxy CIDRs, non-loopback origins, and audit logger backpressure', async () => {
    const token = 'Z'.repeat(40);
    const makeBundle = (extra: NodeJS.ProcessEnv) => {
      const env: NodeJS.ProcessEnv = {
        MCP_HTTP_BEARER_TOKEN: token,
        MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
        ...extra,
      };
      return createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));
    };

    const b1 = makeBundle({ MCP_HTTP_TRUST_PROXY: 'true' });
    await expect(startStatelessHttpMcpServer(b1, 0)).rejects.toThrow(
      /MCP_HTTP_TRUSTED_PROXY_CIDRS/
    );
    await b1.close();

    const b2 = makeBundle({
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
    });
    await expect(startStatelessHttpMcpServer(b2, 0)).rejects.toThrow(/MCP_HTTP_PUBLIC_URL/);
    await b2.close();

    const b3 = makeBundle({ MCP_HTTP_HOST: '0.0.0.0' });
    await expect(startStatelessHttpMcpServer(b3, 0)).rejects.toThrow(/MCP_HTTP_PUBLIC_URL/);
    await b3.close();

    const b4 = makeBundle({ MCP_HTTP_HOST: '0.0.0.0', MCP_HTTP_ALLOWED_HOSTS: ' , ' });
    await expect(startStatelessHttpMcpServer(b4, 0)).rejects.toThrow(/MCP_HTTP_ALLOWED_HOSTS/);
    await b4.close();

    // IPv6 /64 rate-limit grouping blocks distinct host IDs in the same /64
    const rl = new SlidingWindowRateLimiter({ readLimit: 2, mutationLimit: 1, windowMs: 60_000 });
    expect(rl.check('2001:db8:1:2::1', false, 1000).allowed).toBe(true);
    expect(rl.check('2001:db8:1:2::2', false, 1001).allowed).toBe(true);
    expect(rl.check('2001:db8:1:2::3', false, 1002).allowed).toBe(false);

    // Bounded audit queue drops overflow cleanly and logs stderr on write failure
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const dir = makeTempDir('mcp-w2-audit-');
    const auditLogger = new HttpAuditLogger({ filePath: path.join(dir, 'audit.ndjson') });
    for (let i = 0; i < 1030; i += 1) {
      auditLogger.log({
        timestamp: new Date().toISOString(),
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'ok',
        durationMs: 1,
      });
    }
    expect(auditLogger.getDroppedWriteCount()).toBeGreaterThan(0);
    await auditLogger.flush();

    // Directory path as audit file triggers write failure path safely
    const badAuditDir = path.join(dir, 'not-a-file');
    fs.mkdirSync(badAuditDir);
    const badLogger = new HttpAuditLogger({ filePath: badAuditDir });
    badLogger.log({
      timestamp: new Date().toISOString(),
      clientIp: '127.0.0.1',
      method: 'POST',
      status: 200,
      outcome: 'ok',
      durationMs: 1,
    });
    await badLogger.flush();
    expect(stderrSpy).toHaveBeenCalled();

    // safeAuditLog prevents server crash if audit file becomes a symlink mid-request
    // + W3C traceparent propagates from HTTP request -> tools/call span
    const symTarget = path.join(dir, 'real.ndjson');
    const symAudit = path.join(dir, 'live-audit.ndjson');
    fs.writeFileSync(symTarget, '');
    const httpSpans: Record<string, unknown>[] = [];
    const httpRecorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      fetchFn: async (_url, init) => {
        if (typeof init?.body === 'string') {
          const parsedBody = JSON.parse(init.body) as {
            resourceSpans: { scopeSpans: { spans: Record<string, unknown>[] }[] }[];
          };
          httpSpans.push(...(parsedBody.resourceSpans[0]?.scopeSpans[0]?.spans ?? []));
        }
        return new Response('{}', { status: 200 });
      },
    });
    const b5Env: NodeJS.ProcessEnv = {
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
      MCP_HTTP_AUDIT_LOG_PATH: symAudit,
      MCP_HTTP_TRUST_PROXY: 'true',
      MCP_HTTP_TRUSTED_PROXY_CIDRS: '10.99.0.0/16',
      MCP_HTTP_PUBLIC_URL: 'https://mcp.public.example',
    };
    const b5 = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(b5Env), b5Env), {
      otlpRecorder: httpRecorder,
    });
    const srv = await startStatelessHttpMcpServer(b5, 0);
    try {
      fs.symlinkSync(symTarget, symAudit);
      // REQ-204: when MCP_HTTP_PUBLIC_URL is set without MCP_HTTP_ALLOWED_HOSTS, loopback Host is rejected
      const loopbackDenied = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 0,
          method: 'tools/call',
          params: { name: 'mikrotik_list_routers', arguments: {} },
        }),
      });
      expect(loopbackDenied.status).toBe(400);

      const res = await postHttpWithHost(
        srv.port,
        {
          host: 'mcp.public.example',
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-forwarded-for': '203.0.113.99',
          'x-forwarded-proto': 'https',
          traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
        },
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'mikrotik_list_routers', arguments: {} },
        })
      );
      expect(res.status).toBe(200);
      const resRead = await postHttpWithHost(
        srv.port,
        {
          host: 'mcp.public.example',
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
        },
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'resources/read',
          params: { uri: 'mikrotik://fleet/routers' },
        })
      );
      expect(resRead.status).toBe(200);
    } finally {
      await srv.close();
      await b5.close();
    }
    const toolSpan = httpSpans.find((s) => s.name === 'mcp.tools.call');
    const reqSpan = httpSpans.find(
      (s) => s.name === 'mcp.http.request' && s.spanId === toolSpan?.parentSpanId
    );
    expect(reqSpan?.traceId).toBe('4bf92f3577b34da6a3ce929d0e0e4736');
    expect(reqSpan?.parentSpanId).toBe('00f067aa0ba902b7');
    expect(toolSpan?.traceId).toBe('4bf92f3577b34da6a3ce929d0e0e4736');
    expect(toolSpan?.parentSpanId).toBe(reqSpan?.spanId);
  });

  it('validates OTLP IPv6/CIDR/DNS SSRF, W3C traceparent ALS propagation, droppedSpans on failure, consoleInspect no-cache unknown, and widget CSP', async () => {
    expect(() => validateOtlpEndpoint('https://127.0.0.2:4318/v1/traces')).toThrow();
    expect(() => validateOtlpEndpoint('https://[::ffff:169.254.169.254]/v1/traces')).toThrow();
    expect(() => validateOtlpEndpoint('https://[64:ff9b::10.0.0.1]/v1/traces')).toThrow();
    expect(() => validateOtlpEndpoint('https://[fe80::1]/v1/traces')).toThrow();
    expect(() => validateOtlpEndpoint('https://[fd00::1]/v1/traces')).toThrow();
    expect(() => validateOtlpEndpoint('https://collector.localhost/v1/traces')).toThrow();
    expect(validateOtlpEndpoint('http://127.0.0.1:4318/v1/traces')).toContain('127.0.0.1');
    expect(validateOtlpEndpoint('http://[::1]:4318/v1/traces')).toContain('[::1]');

    // W3C traceparent parsing + ALS parent propagation
    const parsed = parseW3cTraceparent('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01');
    expect(parsed).toEqual({
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: '00f067aa0ba902b7',
    });
    expect(parseW3cTraceparent('invalid')).toBeNull();
    expect(
      parseW3cTraceparent('00-00000000000000000000000000000000-00f067aa0ba902b7-01')
    ).toBeNull();
    expect(
      parseW3cTraceparent('00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01')
    ).toBeNull();

    const batches: { resourceSpans: { scopeSpans: { spans: Record<string, unknown>[] }[] }[] }[] =
      [];
    const recorder = new OtlpSpanRecorder({
      endpoint: 'https://otlp.public.example/v1/traces',
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (_url, init) => {
        if (typeof init?.body === 'string') {
          batches.push(JSON.parse(init.body));
        }
        return new Response('{}', { status: 200 });
      },
    });
    const root = recorder.startSpan('http.root', {}, 'server', parsed);
    root.runInContext(() => {
      const child = recorder.startSpan('rest.child', {}, 'client');
      child.end({ status: 'ok' });
    });
    root.end({ status: 'ok' });
    await recorder.shutdown();

    const spans = batches[0]?.resourceSpans[0]?.scopeSpans[0]?.spans ?? [];
    const rootSpan = spans.find((s) => s.name === 'http.root');
    const childSpan = spans.find((s) => s.name === 'rest.child');
    expect(rootSpan?.traceId).toBe(parsed?.traceId);
    expect(rootSpan?.parentSpanId).toBe(parsed?.spanId);
    expect(childSpan?.traceId).toBe(parsed?.traceId);
    expect(childSpan?.parentSpanId).toBe(rootSpan?.spanId);

    // DNS rebinding failure increments exportFailures AND droppedSpans
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const rebindRec = new OtlpSpanRecorder({
      endpoint: 'https://rebind-otlp.example/v1/traces',
      dnsLookupFn: async () => [{ address: '10.0.0.5' }],
      fetchFn: vi.fn<typeof fetch>(),
    });
    rebindRec.recordSpan({ name: 'test.drop', startTimeMs: 1, endTimeMs: 2 });
    expect(await rebindRec.flush()).toBe(false);
    expect(rebindRec.getStats().droppedSpans).toBe(1);
    expect(rebindRec.getStats().exportFailures).toBe(1);
    expect(stderrSpy).toHaveBeenCalled();
    await rebindRec.shutdown();

    // ConsoleSchemaInspector never caches version 'unknown'
    const inspector = new ConsoleSchemaInspector();
    let getCalls = 0;
    const fakeClient = {
      router: { router_id: 'r-unknown' },
      get: async () => {
        getCalls += 1;
        throw new Error('transient failure');
      },
      postCommand: async () => [{ type: 'arg', name: 'comment' }],
    } as unknown as MikrotikRestClient;
    const r1 = await inspector.inspectMenu(fakeClient, 'ip/dns');
    const r2 = await inspector.inspectMenu(fakeClient, 'ip/dns');
    expect(r1.routeros_version).toBe('unknown');
    expect(r2.routeros_version).toBe('unknown');
    expect(getCalls).toBe(2);

    // Widget CSP & postMessage origin check
    expect(WIDGET_CSP_POLICY).toContain("base-uri 'none'");
    expect(WIDGET_CSP_POLICY).toContain("form-action 'none'");
    const html = renderL2TopologyWidgetHtml({ scope: 'test', router_count: 0, nodes: [] });
    expect(html).toContain('d.referrer');
    expect(html).not.toContain('postMessage({type:"mcp-ui-refresh",uri:uri},"*")');
  });
});
