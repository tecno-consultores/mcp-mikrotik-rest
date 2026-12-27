// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  findSubcommandSpec,
  levenshteinDistance,
  renderMainHelpText,
  renderSubcommandHelpText,
  suggestClosestToken,
} from '../../src/cli/commandCatalog.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { findStaleNpxCacheTargets, runUpgradeCli } from '../../src/cli/upgrade.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import { mapClientTransportError, MikrotikRestClient } from '../../src/mikrotik/client.js';
import {
  HttpAuditLogger,
  resolveClientIp,
  SlidingWindowRateLimiter,
} from '../../src/security/httpAuth.js';
import { parseCidrList } from '../../src/security/ipCidr.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import {
  createMikrotikRuntimeBundle,
  evaluateHealthzRequest,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import { buildUnifiedDiff, diffRouterConfig } from '../../src/services/configDiff.js';
import { run360Diagnostics, runLiveDiagnostic } from '../../src/services/diagnostics/probes.js';
import { inspectModernRouterOsV7 } from '../../src/services/modernV7.js';
import {
  inspectRoutingBgpOspf,
  inspectRoutingDeep,
  queryBgpLookingGlass,
} from '../../src/services/routing.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../src/services/topology.js';
import { OtlpSpanRecorder } from '../../src/utils/otlpExporter.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> | void }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  while (closables.length > 0) {
    const item = closables.pop();
    if (item) {
      await item.close();
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeViewerPrincipal(id = 'alice-viewer'): ScopedPrincipal {
  return {
    principalId: id,
    role: 'viewer',
    authMethod: 'scoped_token_env',
    scopes: new Set(['mikrotik:read', 'mikrotik:audit']),
    toolsetProfile: 'full',
  };
}

function makeAdminPrincipal(id = 'bob-admin'): ScopedPrincipal {
  return {
    principalId: id,
    role: 'admin',
    authMethod: 'scoped_token_env',
    scopes: new Set(['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate']),
    toolsetProfile: 'full',
  };
}

describe('Wave 3 Core Mutation Hardening — Security, Auth, OTLP, Catalog & Client (REQ-313)', () => {
  it('kills security.ts tool gate, pubkey forwarding, written_path & cert common_name mutants', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'tls-no-cn',
        'invalid-after': '2030-01-01 00:00:00',
        'key-size': '2048',
        trusted: 'true',
      },
      {
        '.id': '*C2',
        name: 'tls-with-cn',
        'common-name': 'edge.example.net',
        'invalid-after': '2020-01-01 00:00:00',
        'key-size': '1024',
        trusted: 'true',
      },
    ];

    const baselinesDir = makeTempDir('w3-sec-base-');
    const pubPath = path.join(baselinesDir, 'pub.pem');
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }).toString(), {
      mode: 0o600,
    });

    const baseEnv = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_OFFLINE: 'true',
    };

    const envDisabled = { ...baseEnv, MIKROTIK_ENABLE_MUTATIONS: 'false' };
    const bundleDisabled = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(envDisabled), envDisabled)
    );
    closables.push(bundleDisabled);

    await expect(
      dispatchToolCall(bundleDisabled.ctx, 'mikrotik_diff_config', {
        router_id: 'default',
        save_golden_snapshot: true,
      })
    ).rejects.toThrow(/WRITE_GATE_DENIED/);

    await expect(
      dispatchToolCall(bundleDisabled.ctx, 'mikrotik_export_compliance_sarif', {
        output_file: 'out.sarif',
        offline_cve_only: true,
      })
    ).rejects.toThrow(/WRITE_GATE_DENIED/);

    const envEnabled = { ...baseEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' };
    const cfgMutReadOnly = {
      ...parseRuntimeEnv(envEnabled),
      enableMutations: true,
      readOnlyMode: true,
    };
    const bundleReadOnly = createMikrotikRuntimeBundle(
      loadFleetInventory(cfgMutReadOnly, envEnabled)
    );
    closables.push(bundleReadOnly);
    await expect(
      dispatchToolCall(bundleReadOnly.ctx, 'mikrotik_diff_config', {
        router_id: 'default',
        save_golden_snapshot: true,
      })
    ).rejects.toThrow(/WRITE_GATE_DENIED/);

    const bundleNoBase = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(envEnabled), envEnabled)
    );
    closables.push(bundleNoBase);
    await expect(
      dispatchToolCall(
        { ...bundleNoBase.ctx, principal: makeViewerPrincipal('alice-sec') },
        'mikrotik_diff_config',
        { router_id: 'default', source: 'export_file' }
      )
    ).rejects.toThrow(/Principal 'alice-sec' lacks required scope 'mikrotik:mutate'/);

    await expect(
      dispatchToolCall(
        { ...bundleNoBase.ctx, principal: makeAdminPrincipal() },
        'mikrotik_export_compliance_sarif',
        { output_file: 'out.sarif', offline_cve_only: true }
      )
    ).rejects.toThrow(/EXPORT_DIR_NOT_CONFIGURED|MIKROTIK_BASELINES_DIR/);

    const noFileRes = await dispatchToolCall(bundleNoBase.ctx, 'mikrotik_export_compliance_sarif', {
      offline_cve_only: true,
    });
    expect('written_path' in noFileRes.structuredContent).toBe(false);

    const envWithBase = {
      ...baseEnv,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_BASELINES_DIR: baselinesDir,
      MIKROTIK_BASELINE_PUBKEY_PATH: pubPath,
    };
    const bundleWithBase = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(envWithBase), envWithBase)
    );
    closables.push(bundleWithBase);
    const withFileRes = await dispatchToolCall(
      { ...bundleWithBase.ctx, principal: makeAdminPrincipal() },
      'mikrotik_export_compliance_sarif',
      { output_file: 'fleet.sarif', offline_cve_only: true }
    );
    expect(withFileRes.structuredContent.written_path).toBe(path.join(baselinesDir, 'fleet.sarif'));
    expect(fs.existsSync(path.join(baselinesDir, 'fleet.sarif'))).toBe(true);

    // Baseline verification picks up baselinePubkeyPath when configured and fails closed without .sig
    const goldenPath = path.join(baselinesDir, 'default.rsc');
    fs.writeFileSync(goldenPath, '/system identity\nset name=lab\n', { mode: 0o600 });
    await expect(
      dispatchToolCall(bundleWithBase.ctx, 'mikrotik_diff_config', {
        router_id: 'default',
        baseline_file_path: 'default.rsc',
      })
    ).rejects.toThrow(/BASELINE_SIGNATURE_INVALID|signature/i);
  });

  it('kills SlidingWindowRateLimiter eviction, exact cutoff, empty/mixed batch & HttpAuditLogger mutants', async () => {
    const limiter = new SlidingWindowRateLimiter({
      readLimit: 2,
      mutationLimit: 1,
      windowMs: 1_000,
    });

    // Empty batch -> allowed with readLimit remaining and resetAtMs = now + windowMs
    const emptyRes = limiter.checkBatch('198.51.100.1', [], 5_000);
    expect(emptyRes).toEqual({ allowed: true, remaining: 2, resetAtMs: 6_000 });

    // Exact cutoff boundary: ts === cutoff (now - windowMs) must expire
    expect(limiter.check('198.51.100.2', true, 10_000).allowed).toBe(true);
    expect(limiter.check('198.51.100.2', true, 10_999).allowed).toBe(false);
    const atBoundary = limiter.check('198.51.100.2', true, 11_000);
    expect(atBoundary.allowed).toBe(true);
    expect(atBoundary.remaining).toBe(0);
    expect(atBoundary.resetAtMs).toBe(12_000);

    // Mixed batch: returns mutation remaining and accurate deniedIndex
    const mixedOk = limiter.checkBatch('198.51.100.3', [false, true], 20_000);
    expect(mixedOk).toEqual({ allowed: true, remaining: 0, resetAtMs: 21_000 });
    const mixedMutDenied = limiter.checkBatch('198.51.100.3', [false, true], 20_100);
    expect(mixedMutDenied.allowed).toBe(false);
    expect(mixedMutDenied.deniedIndex).toBe(1);
    const mixedReadDenied = limiter.checkBatch('198.51.100.3', [true, false, false], 20_100);
    expect(mixedReadDenied.allowed).toBe(false);
    expect(mixedReadDenied.deniedIndex).toBe(1);

    // Eviction at MAX_TRACKED_RATE_CLIENTS (10_000)
    const evictLimiter = new SlidingWindowRateLimiter({
      readLimit: 1,
      mutationLimit: 1,
      windowMs: 60_000,
    });
    for (let i = 0; i < 10_000; i += 1) {
      const a = Math.floor(i / 256);
      const b = i % 256;
      expect(evictLimiter.check(`10.0.${a}.${b}`, false, 1000).allowed).toBe(true);
    }
    // Re-checking existing client #0 at size 10_000 must NOT evict it
    expect(evictLimiter.check('10.0.0.0', false, 1001).allowed).toBe(false);
    // Adding 10_001st unique client evicts oldest ('10.0.0.0')
    expect(evictLimiter.check('10.1.0.1', false, 1002).allowed).toBe(true);
    expect(evictLimiter.check('10.1.0.1', false, 1003).allowed).toBe(false);
    expect(evictLimiter.check('10.0.0.0', false, 1004).allowed).toBe(true);

    // resolveClientIp edge cases
    expect(resolveClientIp(undefined, undefined, false)).toBe('');
    expect(resolveClientIp('  127.0.0.1  ', '203.0.113.9', false)).toBe('127.0.0.1');
    const trusted = parseCidrList('127.0.0.1/32');
    expect(
      resolveClientIp('127.0.0.1', '198.51.100.5, 203.0.113.9', true, {
        trustedProxyHops: 1,
        trustedProxyCidrs: trusted,
      })
    ).toBe('203.0.113.9');
    expect(
      resolveClientIp('198.51.100.1', '203.0.113.9', true, {
        trustedProxyHops: 1,
        trustedProxyCidrs: trusted,
      })
    ).toBe('198.51.100.1');
    expect(
      resolveClientIp('127.0.0.1', ' , , ', true, {
        trustedProxyHops: 1,
        trustedProxyCidrs: trusted,
      })
    ).toBe('127.0.0.1');

    // HttpAuditLogger: exact pendingWrites decrement, exact rotation boundary, async error & 60s throttle
    const dir = makeTempDir('w3-audit-');
    const sampleEvent = {
      timestamp: '2026-12-27T00:00:00.000Z',
      clientIp: '127.0.0.1',
      method: 'POST',
      status: 200,
      outcome: 'ok',
      durationMs: 1,
    };
    const exactLineBytes = Buffer.byteLength(`${JSON.stringify(sampleEvent)}\n`, 'utf8');
    const logPath = path.join(dir, 'audit.ndjson');
    const okLogger = new HttpAuditLogger({
      filePath: logPath,
      maxBytes: exactLineBytes * 2,
      maxPendingWrites: 1,
    });
    okLogger.log(sampleEvent);
    await okLogger.flush();
    // If .finally failed to decrement pendingWrites, this 2nd write would be dropped
    okLogger.log(sampleEvent);
    await okLogger.flush();
    expect(okLogger.getDroppedWriteCount()).toBe(0);
    expect(fs.existsSync(`${logPath}.1`)).toBe(true);
    expect(fs.statSync(`${logPath}.1`).mode & 0o777).toBe(0o600);

    // Force async write failure (0500 read-only parent directory passes lstatSync, fails open with EACCES) + verify 10s stderr throttle
    const roDir = path.join(dir, 'ro-parent');
    fs.mkdirSync(roDir, { mode: 0o500 });
    closables.push({
      close: () => {
        if (fs.existsSync(roDir)) {
          fs.chmodSync(roDir, 0o700);
        }
      },
    });
    const stderrWrites: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      stderrWrites.push(String(chunk));
      return true;
    });
    let fakeNow = 1_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => fakeNow);

    const failLogger = new HttpAuditLogger({ filePath: path.join(roDir, 'sub.ndjson') });
    failLogger.log(sampleEvent);
    await failLogger.flush();
    expect(failLogger.getDroppedWriteCount()).toBe(1);
    expect(stderrWrites.length).toBe(1);
    expect(stderrWrites[0]).toContain('HttpAuditLogger write failed');

    // Within 10s window: droppedWrites increments to 2, stderr suppressed
    fakeNow += 9_999;
    failLogger.log(sampleEvent);
    await failLogger.flush();
    expect(failLogger.getDroppedWriteCount()).toBe(2);
    expect(stderrWrites.length).toBe(1);

    // At >= 10s window: stderr fires again
    fakeNow += 1;
    failLogger.log(sampleEvent);
    await failLogger.flush();
    expect(failLogger.getDroppedWriteCount()).toBe(3);
    expect(stderrWrites.length).toBe(2);
  });

  it('kills commandCatalog.ts formatting, alias, subcommand & Levenshtein mutants', () => {
    const mainHelp = renderMainHelpText();
    expect(mainHelp).toContain('Usage: mcp-mikrotik-rest <command> [options]');
    expect(mainHelp).toContain('npx -y @sinfallas/mcp-mikrotik-rest [command] [options]');
    expect(mainHelp).toContain('  mcp-config       ');
    expect(mainHelp).toContain('(aliases: print-config)');
    expect(mainHelp).not.toMatch(/serve\s+.*\(aliases:/);
    expect(mainHelp).toContain('Global Options:');
    expect(mainHelp).toContain('Security Note: Never pass secrets via CLI flags');
    expect(mainHelp.endsWith('\n')).toBe(true);

    const subHelp = renderSubcommandHelpText('mcp-config');
    expect(subHelp).toContain('Usage: mcp-mikrotik-rest mcp-config ');
    expect(subHelp).toContain('Options:\n');
    expect(subHelp).toContain('  -c, --client <client>');

    const compHelp = renderSubcommandHelpText('completion');
    expect(compHelp).toContain('Usage: mcp-mikrotik-rest completion <bash|zsh|fish>');
    expect(compHelp).toContain('  -h, --help');

    // Unknown command falls back to main help
    expect(renderSubcommandHelpText('nonexistent' as never)).toBe(mainHelp);
    expect(findSubcommandSpec('print-config')?.name).toBe('mcp-config');
    expect(findSubcommandSpec('serve')?.name).toBe('serve');
    expect(findSubcommandSpec('missing')).toBeUndefined();

    expect(levenshteinDistance('kitten', 'sitting')).toBe(3);
    expect(levenshteinDistance('serve', 'serve')).toBe(0);
    expect(suggestClosestToken('clade-code', ['claude-code', 'cursor'], 1)).toBe('claude-code');
    expect(suggestClosestToken('zzzzzz', ['claude-code', 'cursor'], 2)).toBeUndefined();
  });

  it('kills OtlpSpanRecorder custom header sanitization, DNS blocking, warn throttle & shutdown mutants', async () => {
    const sentRequests: { url: string; headers: Record<string, string>; body: string }[] = [];
    const customFetch: typeof fetch = async (input, init) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      let url = '';
      if (typeof input === 'string') {
        url = input;
      } else if (input instanceof URL) {
        url = input.href;
      } else {
        url = input.url;
      }
      const body = typeof init?.body === 'string' ? init.body : '';
      sentRequests.push({ url, headers, body });
      return new Response('{}', { status: 200 });
    };

    const recorder = new OtlpSpanRecorder({
      endpoint: 'https://otel.example.net/v1/traces',
      headers: {
        'Content-Type': 'text/plain',
        '  X-Api-Key ': '  tok-123 ',
        'Bad\r\nHeader': 'evil',
        'X-Bad-Val': 'ok\ninjected',
        '   ': 'empty-key',
        'X-Empty': '   ',
      },
      fetchFn: customFetch,
      dnsLookupFn: async () => [{ address: '198.51.100.44' }],
      flushIntervalMs: 60_000,
    });

    const active = recorder.startSpan('mcp.test', { 'mcp.tool.name': 'mikrotik_list_routers' });
    expect(active.end({ status: 'ok' })).not.toBeNull();
    // Second end() is idempotent no-op
    expect(active.end({ status: 'ok' })).toBeNull();

    expect(await recorder.flush()).toBe(true);
    expect(sentRequests.length).toBe(1);
    expect(sentRequests[0]?.headers['content-type']).toBe('application/json');
    expect(sentRequests[0]?.headers['x-api-key']).toBe('tok-123');
    expect(Object.keys(sentRequests[0]?.headers ?? {}).sort((a, b) => a.localeCompare(b))).toEqual([
      'content-type',
      'x-api-key',
    ]);

    await recorder.shutdown();
    expect(recorder.recordSpan({ name: 'after', startTimeMs: 1, endTimeMs: 2 })).toBeNull();
    expect(recorder.startSpan('after').end()).toBeNull();

    // DNS blocked + 60s error warning throttle
    const warns: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      warns.push(String(chunk));
      return true;
    });
    let now = 2_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    const blockedFetch = vi.fn<typeof fetch>();
    const blockedRec = new OtlpSpanRecorder({
      endpoint: 'https://otel-priv.example.net/v1/traces',
      fetchFn: blockedFetch,
      dnsLookupFn: async () => [{ address: '10.0.0.5' }],
      flushIntervalMs: 60_000,
    });
    blockedRec.recordSpan({ name: 's1', startTimeMs: 1, endTimeMs: 2 });
    expect(await blockedRec.flush()).toBe(false);
    expect(blockedFetch).not.toHaveBeenCalled();
    expect(blockedRec.getStats().droppedSpans).toBe(1);
    expect(warns.length).toBe(1);
    expect(warns[0]).toContain('OTLP span batch dropped');

    now += 9_999;
    blockedRec.recordSpan({ name: 's2', startTimeMs: 1, endTimeMs: 2 });
    expect(await blockedRec.flush()).toBe(false);
    expect(blockedRec.getStats().droppedSpans).toBe(2);
    expect(warns.length).toBe(1);

    now += 1;
    blockedRec.recordSpan({ name: 's3', startTimeMs: 1, endTimeMs: 2 });
    expect(await blockedRec.flush()).toBe(false);
    expect(blockedRec.getStats().droppedSpans).toBe(3);
    expect(warns.length).toBe(2);
    await blockedRec.shutdown();
  });

  it('kills client.ts transport error mapping, buildRestPath & hardware-optional mutants', async () => {
    const err401 = mapClientTransportError({ status: 401, message: 'denied' }, 'r1');
    expect(err401.status).toBe(401);
    expect(err401.code).toBe('ROUTEROS_HTTP_ERROR');

    const err403 = mapClientTransportError({ statusCode: 403, message: 'forbidden' }, 'r1');
    expect(err403.status).toBe(403);
    expect(err403.code).toBe('INSUFFICIENT_POLICY');

    const errMsg401 = mapClientTransportError(new Error('upstream HTTP 401 unauthorized'), 'r1');
    expect(errMsg401.status).toBe(401);

    const errInvalidStatus = mapClientTransportError({ status: 999, code: '' }, 'r1');
    expect(errInvalidStatus.status).toBeUndefined();
    expect(errInvalidStatus.code).toBe('TRANSPORT_ERROR');

    const errCustomCode = mapClientTransportError({ code: 'ECONNRESET', message: 'reset' }, 'r1');
    expect(errCustomCode.code).toBe('ECONNRESET');
    expect(mapClientTransportError(err401, 'r1')).toBe(err401);

    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    mock.forcedStatusByPath.set('custom/403-policy', 403);
    mock.forcedStatusByPath.set('custom/404-hw', 404);
    mock.forcedStatusByPath.set('custom/502-err', 502);

    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: mock.host,
        port: mock.port,
        origin: `https://${mock.host}:${mock.port}`,
        username: mock.username,
        role: 'CORP',
        tags: [],
        allow_writes: false,
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    await expect(client.get('system/identity?inject=1')).rejects.toMatchObject({
      code: 'INVALID_REST_PATH',
    });
    await expect(client.get('custom/403-policy')).rejects.toMatchObject({
      code: 'INSUFFICIENT_POLICY',
      status: 403,
    });
    const hwMissing = await client.getHardwareOptional('custom/404-hw');
    expect(hwMissing.supported).toBe(false);
    await expect(client.getHardwareOptional('custom/502-err')).rejects.toMatchObject({
      status: 502,
    });
  });

  it('kills routing.ts, topology.ts, configDiff.ts, modernV7.ts, probes.ts, upgrade.ts & uninstall.ts mutants', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    mock.state.tables['routing/bgp/session'] = [
      { '.id': '*1', name: 'isp-a', established: 'true' },
      { '.id': '*2', name: 'isp-b', established: 'false' },
    ];
    mock.state.tables['routing/bgp/connection'] = [{ '.id': '*1', name: 'isp-a' }];
    mock.state.tables['routing/ospf/neighbor'] = [{ '.id': '*1', address: '192.0.2.2' }];
    mock.state.tables['routing/ospf/instance'] = [{ '.id': '*1', name: 'default' }];
    mock.state.tables['routing/route'] = [];
    mock.state.tables['ip/route'] = [
      {
        '.id': '*R1',
        'dst-address': '0.0.0.0/0',
        gateway: '198.51.100.1%ether1',
        active: 'true',
        bgp: 'true',
        peer: 'isp-a',
      },
      {
        '.id': '*R2',
        'dst-address': '203.0.113.0/24',
        'immediate-gw': '198.51.100.2%sfp-wan@main',
        active: 'true',
        bgp: 'true',
        'belongs-to': 'bgp-isp-b',
      },
    ];
    mock.state.tables['routing/bgp/advertisements'] = [
      { '.id': '*A1', peer: 'isp-a', prefix: '198.51.100.0/24', gateway: '198.51.100.1' },
      { '.id': '*A2', peer: 'isp-b', prefix: '203.0.113.0/24', gateway: '203.0.113.1' },
    ];
    mock.forcedStatusByPath.set('mpls/ldp/neighbor/print', 404);
    mock.state.tables['ip/dns/cache'] = [];

    const client = new MikrotikRestClient(
      {
        router_id: 'edge-1',
        name: 'edge-1',
        host: mock.host,
        port: mock.port,
        origin: `https://${mock.host}:${mock.port}`,
        username: mock.username,
        role: 'EDGE_BGP',
        tags: [],
        allow_writes: false,
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    // routing.ts
    const bgpOnly = await inspectRoutingBgpOspf(client, 'bgp');
    expect(bgpOnly.ospf).toBeUndefined();
    expect((bgpOnly.bgp as { established_count: number }).established_count).toBe(1);
    const ospfOnly = await inspectRoutingBgpOspf(client, 'ospf');
    expect(ospfOnly.bgp).toBeUndefined();
    expect((ospfOnly.ospf as { neighbors_count: number }).neighbors_count).toBe(1);

    // Looking glass fallback vs prefix no-fallback + advertised with/without peer_session
    const lgFallback = await queryBgpLookingGlass(client, { query_type: 'route' });
    expect(lgFallback.total_returned).toBe(2);
    const lgPrefixNoFallback = await queryBgpLookingGlass(client, {
      query_type: 'route',
      prefix: '192.0.2.0/24',
    });
    expect(lgPrefixNoFallback.total_returned).toBe(0);
    const lgAdvAll = await queryBgpLookingGlass(client, { query_type: 'advertised' });
    expect(lgAdvAll.total_returned).toBe(2);
    const lgAdvPeer = await queryBgpLookingGlass(client, {
      query_type: 'advertised',
      peer_session: 'isp-a',
    });
    expect(lgAdvPeer.total_returned).toBe(1);

    const deepMin = await inspectRoutingDeep(client, {
      limit: 0,
      dns_test_domain: 'example.net',
    });
    expect(deepMin.limit).toBe(1);
    expect((deepMin.dns_passive as { fallback_note: string }).fallback_note).toBe(
      'NO_CACHE_ENTRY_OR_UNAVAILABLE'
    );
    expect(
      (deepMin.degraded_probes as { menu: string }[]).some((d) => d.menu === 'mpls/ldp/neighbor')
    ).toBe(true);
    const deepMax = await inspectRoutingDeep(client, { limit: 999 });
    expect(deepMax.limit).toBe(100);

    // topology.ts: self-loop filter, bridge edge dedup, unknown PoE load, duplicate identity lookup
    mock.state.singletons['system/identity'] = { name: 'sw-core' };
    mock.state.tables['ip/neighbor'] = [
      {
        '.id': '*N0',
        interface: 'ether1',
        identity: 'sw-core',
        address: mock.host,
        'mac-address': 'AA:BB:CC:00:00:01',
      },
      {
        '.id': '*N1',
        interface: 'bridge,ether2',
        identity: 'ap-1',
        address: '198.51.100.20',
        'mac-address': 'AA:BB:CC:00:00:02',
      },
      {
        '.id': '*N2',
        interface: 'ether2',
        identity: '',
        address: '',
        'mac-address': 'AA:BB:CC:00:00:02',
      },
    ];
    mock.state.tables['interface/ethernet/poe'] = [
      {
        '.id': '*P1',
        name: 'ether2',
        'poe-out': 'auto-on',
        'poe-out-status': 'powered-on',
        'poe-out-power': '8.5',
      },
      {
        '.id': '*P2',
        name: 'ether3',
        'poe-out': 'auto-on',
        'poe-out-status': 'waiting-for-load',
        'poe-out-power': '4.2',
      },
    ];
    mock.state.singletons['system/package/update'] = {};

    const topoEnv = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_ROUTER_ID: 'edge-1',
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_OFFLINE: 'true',
    };
    const topoBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(topoEnv), topoEnv)
    );
    closables.push(topoBundle);

    const topoNoPoe = await getL2Topology(topoBundle.ctx.inventory, topoBundle.ctx.clients, {
      include_poe: false,
    });
    expect(topoNoPoe.nodes[0]?.poe_supported).toBe(false);
    expect(topoNoPoe.nodes[0]?.edges.length).toBe(1);

    const topoWithPoe = await getL2Topology(topoBundle.ctx.inventory, topoBundle.ctx.clients, {
      include_poe: true,
    });
    expect(topoWithPoe.nodes[0]?.edges.length).toBe(1);
    expect(topoWithPoe.nodes[0]?.edges[0]?.poe_powered).toBe(true);

    const plan = await planPoeAwareUpgrade(topoBundle.ctx.inventory, topoBundle.ctx.clients, {
      router_ids: ['edge-1'],
      channel: 'long-term',
      check_for_updates: false,
    });
    expect(plan.unknown_poe_load_parents).toEqual(['edge-1']);
    const probed = (
      plan.routers as {
        installed_version: string;
        latest_version: string;
        channel_mismatch: boolean;
      }[]
    )[0];
    expect(probed?.installed_version).toBe('unknown');
    expect(probed?.latest_version).toBe('unknown');
    expect(probed?.channel_mismatch).toBe(true);

    // configDiff.ts: LCS prefix/suffix, header normalization, MAX_LCS_CELLS linear fallback, Ed25519 invalid sig length
    expect(
      buildUnifiedDiff(
        'base',
        'curr',
        '/ip/firewall/filter\nadd action=accept\n',
        '/ip firewall filter\nadd action=accept\n'
      )
    ).toEqual({ has_drift: false, unified_diff: '' });
    const lcsDiff = buildUnifiedDiff('a', 'b', 'h\nx\ny\nt', 'h\nz\ny\nw\nt');
    expect(lcsDiff.has_drift).toBe(true);
    expect(lcsDiff.unified_diff).toContain('-x');
    expect(lcsDiff.unified_diff).toContain('+z');
    expect(lcsDiff.unified_diff).toContain('+w');
    const bigA = Array.from({ length: 505 }, (_, i) => `old-${i}`).join('\n');
    const bigB = Array.from({ length: 505 }, (_, i) => `new-${i}`).join('\n');
    const bigDiff = buildUnifiedDiff('bigA', 'bigB', bigA, bigB);
    expect(bigDiff.has_drift).toBe(true);
    expect(bigDiff.unified_diff).toContain('-old-0');
    expect(bigDiff.unified_diff).toContain('+new-504');

    const diffDir = makeTempDir('w3-diff-');
    const baseFile = path.join(diffDir, 'base.rsc');
    fs.writeFileSync(baseFile, '/system identity\nset name=sw-core\n', { mode: 0o600 });
    fs.writeFileSync(`${baseFile}.sig`, Buffer.from('too-short').toString('base64'), {
      mode: 0o600,
    });
    const { publicKey: diffPub } = crypto.generateKeyPairSync('ed25519');
    const diffPubPath = path.join(diffDir, 'pub.pem');
    fs.writeFileSync(diffPubPath, diffPub.export({ type: 'spki', format: 'pem' }).toString(), {
      mode: 0o600,
    });
    const diffEnv = {
      ...topoEnv,
      MIKROTIK_BASELINES_DIR: diffDir,
      MIKROTIK_BASELINE_PUBKEY_PATH: diffPubPath,
    };
    const diffInv = loadFleetInventory(parseRuntimeEnv(diffEnv), diffEnv);
    await expect(
      diffRouterConfig(diffInv, client, {
        baseline_file_path: 'base.rsc',
        baselinePubkeyPath: diffPubPath,
      })
    ).rejects.toMatchObject({ code: 'BASELINE_SIGNATURE_INVALID' });

    // modernV7.ts: adjacent non-overlapping vs overlapping CIDRs, exact handshake threshold, IPsec mode=main
    mock.state.tables['interface/wireguard'] = [{ '.id': '*W1', name: 'wg0', disabled: 'false' }];
    mock.state.tables['interface/wireguard/peers'] = [
      {
        '.id': '*P1',
        name: 'peer-ok',
        interface: 'wg0',
        'allowed-address': '10.10.0.0/25, 2001:db8::/64',
        'last-handshake': '3m',
        disabled: 'false',
      },
      {
        '.id': '*P2',
        name: 'peer-adj',
        interface: 'wg0',
        'allowed-address': '10.10.0.128/25, 10.10.0.0/24, 1.2.3.4/33, 1.2.3.4/abc, ',
        'last-handshake': '00:00:00.0',
        disabled: 'false',
      },
      {
        '.id': '*P3',
        'allowed-address': '10.20.0.0/24',
        'last-handshake': 'not-a-duration',
        disabled: 'false',
      },
      {
        '.id': '*P4',
        name: 'peer-disabled',
        interface: 'wg0',
        'allowed-address': '10.10.0.0/24',
        'last-handshake': 'never',
        disabled: 'true',
      },
    ];
    const wgRes = await inspectModernRouterOsV7(client, 'edge-1', 'wireguard_vpn', {
      staleHandshakeSeconds: 180,
      nowMs: Number.NaN,
    });
    const wgFindings = wgRes.findings as { type: string; peer?: string; interface?: string }[];
    // peer-ok at exactly 180s (3m) is NOT stale; peer-adj at 00:00:00.0 is NOT stale; peer-disabled skipped; P3 has invalid duration -> stale with interface='unknown'
    const staleFindings = wgFindings.filter((f) => f.type === 'STALE_HANDSHAKE');
    expect(staleFindings.length).toBe(1);
    expect(staleFindings[0]?.interface).toBe('unknown');
    expect(wgFindings.some((f) => f.type === 'OVERLAPPING_ALLOWED_ADDRESS')).toBe(true);

    // Negative / NaN staleHandshakeSeconds falls back to default 180s; 0s flags 3m peer too
    const wgZero = await inspectModernRouterOsV7(client, 'edge-1', 'wireguard_vpn', {
      staleHandshakeSeconds: 0,
      nowMs: 1_700_000_000_000,
    });
    expect(wgZero.inspected_at).toBe(new Date(1_700_000_000_000).toISOString());
    expect(
      (wgZero.findings as { type: string }[]).filter((f) => f.type === 'STALE_HANDSHAKE').length
    ).toBe(2);
    const wgNeg = await inspectModernRouterOsV7(client, 'edge-1', 'wireguard_vpn', {
      staleHandshakeSeconds: -5,
    });
    expect(
      (wgNeg.findings as { type: string }[]).filter((f) => f.type === 'STALE_HANDSHAKE').length
    ).toBe(1);

    mock.state.tables['ip/ipsec/profile'] = [
      { '.id': '*I1', name: 'p1', 'enc-algorithm': 'aes-256' },
    ];
    mock.state.tables['ip/ipsec/proposal'] = [
      { '.id': '*PR1', name: 'pr1', 'enc-algorithms': 'aes-256-gcm', 'pfs-group': 'modp2048' },
    ];
    mock.state.tables['ip/ipsec/peer'] = [
      { '.id': '*PE1', name: 'legacy-ike1', 'exchange-mode': 'main', disabled: 'false' },
    ];
    mock.state.tables['ip/ipsec/policy'] = [];
    mock.state.tables['ip/ipsec/active-peers'] = [];
    const ipsecRes = await inspectModernRouterOsV7(client, 'edge-1', 'ipsec_ikev2');
    expect(
      (ipsecRes.findings as { type: string }[]).some((f) => f.type === 'LEGACY_IKEV1_EXCHANGE')
    ).toBe(true);

    // probes.ts: LPM picks /24 over /0, strips @vrf from immediate-gw, ping status & 360 blackhole
    mock.state.tables.log = [
      { '.id': '*L1', topics: 'route,info', message: 'reach 203.0.113.5 via sfp-wan' },
      { '.id': '*L2', topics: 'system,info', message: 'unrelated entry' },
    ];
    const diag360 = await run360Diagnostics(client, '203.0.113.5');
    expect(diag360.resolved_egress_interface).toBe('sfp-wan');
    expect((diag360.correlated_logs as unknown[]).length).toBe(1);
    const pingRes = await runLiveDiagnostic(client, {
      tool: 'ping',
      target: '203.0.113.5',
      count: 2,
    });
    expect((pingRes.summary as { packet_loss_pct: number }).packet_loss_pct).toBe(0);

    // upgrade.ts: findStaleNpxCacheTargets exclusive vs shared (extra devDependencies) vs active vs malformed
    const npxTmp = makeTempDir('w3-npx-');
    const npxRoot = path.join(npxTmp, 'cache', '_npx');
    const exclHash = path.join(npxRoot, 'hash-exclusive');
    const exclPkg = path.join(exclHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest');
    fs.mkdirSync(exclPkg, { recursive: true });
    fs.writeFileSync(
      path.join(exclHash, 'package.json'),
      JSON.stringify({ dependencies: { '@sinfallas/mcp-mikrotik-rest': '2.1.0' } })
    );

    const sharedHash = path.join(npxRoot, 'hash-shared-dev');
    const sharedPkg = path.join(sharedHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest');
    const sharedBin = path.join(sharedHash, 'node_modules', '.bin', 'mcp-mikrotik-rest');
    fs.mkdirSync(sharedPkg, { recursive: true });
    fs.mkdirSync(path.dirname(sharedBin), { recursive: true });
    fs.writeFileSync(sharedBin, '#!/bin/sh\n');
    fs.writeFileSync(
      path.join(sharedHash, 'package.json'),
      JSON.stringify({
        dependencies: { '@sinfallas/mcp-mikrotik-rest': '2.1.0' },
        devDependencies: { vitest: '1.0.0' },
      })
    );

    const activeHash = path.join(npxRoot, 'hash-active');
    const activePkg = path.join(activeHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest');
    fs.mkdirSync(activePkg, { recursive: true });
    fs.writeFileSync(path.join(npxRoot, 'not-a-dir.txt'), 'ignore');

    const targets = findStaleNpxCacheTargets(npxTmp, ` ${path.join(npxTmp, 'cache')} `, activePkg);
    expect(targets).toContain(exclHash);
    expect(targets).toContain(sharedPkg);
    expect(targets).toContain(sharedBin);
    expect(targets).not.toContain(sharedHash);
    expect(targets).not.toContain(activePkg);

    const upDry = await runUpgradeCli(['--offline', '--dry-run', '--cache-only', '--json'], {
      homeDir: npxTmp,
      env: { npm_config_cache: path.join(npxTmp, 'cache'), MIKROTIK_OFFLINE: 'true' },
      activePackageRoot: activePkg,
    });
    expect(upDry.exitCode).toBe(0);
    expect(fs.existsSync(exclHash)).toBe(true);

    // uninstall.ts: Hermes YAML + Claude JSONC + --no-backup vs backup
    const uHome = makeTempDir('w3-uninst-home-');
    const uCwd = makeTempDir('w3-uninst-cwd-');
    const hermesDir = path.join(uHome, '.hermes');
    fs.mkdirSync(hermesDir, { recursive: true });
    const hermesYaml = path.join(hermesDir, 'config.yaml');
    fs.writeFileSync(
      hermesYaml,
      'mcp_servers:\n  mikrotik-rest:\n    command: npx\n  other:\n    command: echo\n'
    );
    const uninstDry = runUninstallCli(['--client', 'hermes', '--dry-run', '--json'], {
      homeDir: uHome,
      cwd: uCwd,
    });
    expect(uninstDry.exitCode).toBe(0);
    expect(fs.readFileSync(hermesYaml, 'utf8')).toContain('mikrotik-rest');

    const uninstReal = runUninstallCli(['--client', 'hermes', '--no-backup', '--json'], {
      homeDir: uHome,
      cwd: uCwd,
    });
    expect(uninstReal.exitCode).toBe(0);
    expect(fs.readFileSync(hermesYaml, 'utf8')).not.toContain('mikrotik-rest');
    expect(fs.readFileSync(hermesYaml, 'utf8')).toContain('other');
    expect(fs.existsSync(`${hermesYaml}.bak`)).toBe(false);
  });

  it('kills server.ts healthz, HTTP error status, conditional mutation bucket & Host/Origin mutants', async () => {
    // evaluateHealthzRequest exact status, headers, loopback & allowedCidrs
    expect(evaluateHealthzRequest('GET', '127.0.0.1')).toEqual({
      status: 200,
      body: { status: 'ok' },
    });
    expect(evaluateHealthzRequest('HEAD', '::1')).toEqual({
      status: 200,
      body: { status: 'ok' },
    });
    expect(evaluateHealthzRequest('POST', '127.0.0.1')).toEqual({
      status: 405,
      body: { error: 'Method Not Allowed' },
      headers: { Allow: 'GET, HEAD' },
    });
    expect(evaluateHealthzRequest('GET', '203.0.113.5')).toMatchObject({ status: 403 });
    expect(evaluateHealthzRequest('GET', '203.0.113.5', parseCidrList('203.0.113.0/24'))).toEqual({
      status: 200,
      body: { status: 'ok' },
    });

    // Live stateless HTTP server: 404, 405 Allow:POST, 401 WWW-Authenticate, 415, 400 bad Host, conditional mutating rate-limit buckets, HEAD /healthz
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    const token = 'w3-server-mut-test-bearer-token-0123456789abcdef';
    const httpEnv = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_OFFLINE: 'true',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '3000',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const runtimeCfg = parseRuntimeEnv(httpEnv);
    const inv = loadFleetInventory(runtimeCfg, httpEnv);
    const bundle = createMikrotikRuntimeBundle(inv);
    const srv = await startStatelessHttpMcpServer(bundle, 0, httpEnv);
    closables.push(srv);
    closables.push(bundle);

    const base = `http://127.0.0.1:${srv.port}`;
    const hHead = await fetch(`${base}/healthz`, { method: 'HEAD' });
    expect(hHead.status).toBe(200);
    expect(await hHead.text()).toBe('');

    const hPost = await fetch(`${base}/healthz`, { method: 'POST' });
    expect(hPost.status).toBe(405);
    expect(hPost.headers.get('allow')).toBe('GET, HEAD');

    const r404 = await fetch(`${base}/unknown`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: '{}',
    });
    expect(r404.status).toBe(404);

    const r405 = await fetch(`${base}/mcp`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(r405.status).toBe(405);
    expect(r405.headers.get('allow')).toBe('POST');

    const r401 = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    expect(r401.status).toBe(401);
    expect(r401.headers.get('www-authenticate')).toBe('Bearer');

    const r415 = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain' },
      body: '{}',
    });
    expect(r415.status).toBe(415);

    const r403Origin = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(r403Origin.status).toBe(403);

    // Conditional mutating tools count against the 15/min mutation bucket (not the 60/min read bucket)
    const condTools = [
      {
        name: 'mikrotik_diff_config',
        arguments: { router_id: 'default', save_golden_snapshot: true },
      },
      { name: 'mikrotik_export_compliance_sarif', arguments: { output_file: 'out.sarif' } },
      {
        name: 'mikrotik_plan_poe_aware_upgrade',
        arguments: { router_ids: ['default'], check_for_updates: true },
      },
    ];
    const condMutBatch = Array.from({ length: 16 }, (_, idx) => {
      const spec = condTools[idx % condTools.length]!;
      return {
        jsonrpc: '2.0',
        id: idx + 1,
        method: 'tools/call',
        params: spec,
      };
    });
    const r429CondMut = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(condMutBatch),
    });
    expect(r429CondMut.status).toBe(429);
    expect(Number(r429CondMut.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
  });
});
