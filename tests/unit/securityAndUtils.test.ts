// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runExportComplianceCli } from '../../src/cli/exportCompliance.js';
import { runInitInventoryCli } from '../../src/cli/initInventory.js';
import { runInstallSkillCli } from '../../src/cli/installSkill.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { sanitizePromptArg } from '../../src/mcp/prompts.js';
import { parseRouterOsUptimeSeconds } from '../../src/mikrotik/normalizers.js';
import { writeComplianceExportFile } from '../../src/services/complianceExport.js';
import { saveGoldenSnapshot } from '../../src/services/configDiff.js';
import {
  HttpAuditLogger,
  HttpRequestAuthenticator,
  SlidingWindowRateLimiter,
  isIpAllowed,
  parseCidrList,
  resolveClientIp,
} from '../../src/security/httpAuth.js';
import {
  BGP_COMMUNITY_ALLOWLIST,
  REDACTED_VALUE,
  SECRET_KEY_SUBSTRINGS,
  hasControlCharacters,
  isSecretKey,
  normalizeSecretKey,
  redactErrorMessage,
  redactSecrets,
  scrubSecretStrings,
} from '../../src/security/redactor.js';
import {
  MIKROTIK_LLMS_TXT_URL,
  NVD_CVE_API_URL,
  ResponseTooLargeError,
  SsrfGuardError,
  assertAllowedDocsUrl,
  assertAllowedLlmsUrl,
  assertAllowedNvdUrl,
  createPinnedLookup,
  safeExternalFetch,
} from '../../src/security/ssrfGuard.js';
import {
  ANTIGRAVITY_FALLBACK_REL,
  detectInstalledMcpClients,
  getDoctorIdeMcpTargets,
  resolveActiveJsonClientRelPath,
  resolveClaudeDesktopRel,
  resolveClineRel,
  resolveDevinRel,
  resolveGooseRel,
  resolveJsonClientRelPath,
  resolveKiloCodeRel,
  resolveRooCodeRel,
  resolveVsCodeRel,
  resolveZedRel,
} from '../../src/utils/ideConfigPaths.js';
import { createStderrLogger } from '../../src/utils/logger.js';
import {
  PathGuardError,
  assertNoNullByte,
  assertNoSymlinkSegments,
  assertParentSegmentsNoSymlink,
  assertSafeTargetPath,
  resolveCanonicalSymlinkTarget,
  copyFileAtomic0600Sync,
  isPathInsideRoot,
  resolveContainedRealPath,
  resolveSymlinkBoundary,
} from '../../src/utils/pathGuard.js';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  getPackageRootDir,
  readPackageVersion,
} from '../../src/utils/version.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function expectPathGuardError(fn: () => unknown, expectedMessage: string): void {
  try {
    fn();
    expect.unreachable(`Expected PathGuardError: ${expectedMessage}`);
  } catch (err) {
    expect(err).toBeInstanceOf(PathGuardError);
    expect((err as PathGuardError).code).toBe('PATH_GUARD_VIOLATION');
    expect((err as PathGuardError).message).toBe(expectedMessage);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('security/redactor', () => {
  it('redacts all 27 secret key substrings plus token-bounded cak with NFKC and hyphen normalization', () => {
    expect(SECRET_KEY_SUBSTRINGS).toHaveLength(27);
    expect(normalizeSecretKey('tcp-md5-key')).toBe('tcp_md5_key');
    expect(normalizeSecretKey('ＰＡＳＳＷＯＲＤ')).toBe('password');
    for (const sub of SECRET_KEY_SUBSTRINGS) {
      expect(isSecretKey(sub)).toBe(true);
      expect(isSecretKey(`my-${sub.replaceAll('_', '-')}-field`)).toBe(true);
    }
    expect(isSecretKey('snmp-community')).toBe(true);
    expect(isSecretKey('bgp-community')).toBe(true);
    expect(isSecretKey('bgp-communities', BGP_COMMUNITY_ALLOWLIST)).toBe(false);
    expect(isSecretKey('ext-communities', BGP_COMMUNITY_ALLOWLIST)).toBe(false);
  });

  it('scrubs inline tokens, basic auth, and secret key-value patterns in strings', () => {
    const raw =
      'Authorization: Bearer eyJhbGci.secret.tok Basic dXNlcjpwYXNz password="my secret" tcp-md5-key=abc123 host=10.0.0.1';
    const scrubbed = scrubSecretStrings(raw);
    expect(scrubbed).not.toContain('eyJhbGci');
    expect(scrubbed).not.toContain('dXNlcjpwYXNz');
    expect(scrubbed).not.toContain('my secret');
    expect(scrubbed).not.toContain('abc123');
    expect(scrubbed).toContain('host=10.0.0.1');
    expect(scrubbed).toContain(REDACTED_VALUE);
  });

  it('redacts deeply nested objects, arrays, Errors, and circular references', () => {
    const circular: Record<string, unknown> = {
      name: 'edge-01',
      'tcp-md5-key': 'supersecret',
      nested: [{ passphrase: 'hidden', safe: 42 }],
    };
    circular.self = circular;
    const redacted = redactSecrets(circular);
    expect(redacted['tcp-md5-key']).toBe(REDACTED_VALUE);
    expect((redacted.nested as Record<string, unknown>[])[0]?.passphrase).toBe(REDACTED_VALUE);
    expect((redacted.nested as Record<string, unknown>[])[0]?.safe).toBe(42);
    expect(redacted.self).toBe('[Circular]');

    const err = Object.assign(new Error('Failed with Bearer secret12345'), { code: 'E_FAIL' });
    const redactedErr = redactSecrets(err) as unknown as Record<string, unknown>;
    expect(redactedErr.code).toBe('E_FAIL');
    expect(String(redactedErr.message)).not.toContain('secret12345');
    expect(redactErrorMessage(err)).toContain(REDACTED_VALUE);
    expect(redactErrorMessage('plain password=abc')).toContain(REDACTED_VALUE);
    expect(hasControlCharacters('abc\x00def')).toBe(true);
    expect(hasControlCharacters('abc\x7f')).toBe(true);
    expect(hasControlCharacters('clean-text-123')).toBe(false);
  });

  it('enforces redactor boundary conditions, allowlist overrides, non-string Error codes, and regex edges', () => {
    // Allowlist override on a key that matches SECRET_KEY_SUBSTRINGS ('community')
    const customAllowlist = new Set(['bgp_community']);
    expect(isSecretKey('bgp-community')).toBe(true);
    expect(isSecretKey('bgp-community', customAllowlist)).toBe(false);
    const allowlisted = redactSecrets(
      { 'bgp-community': '65001:100', community: 'snmp-public' },
      { allowlistKeys: customAllowlist }
    );
    expect(allowlisted['bgp-community']).toBe('65001:100');
    expect(allowlisted.community).toBe(REDACTED_VALUE);

    // Control character boundary values: 0x00, 0x1f -> true; 0x20, 0x7e -> false; 0x7f -> true
    expect(hasControlCharacters('')).toBe(false);
    expect(hasControlCharacters('\x1f')).toBe(true);
    expect(hasControlCharacters(' ')).toBe(false);
    expect(hasControlCharacters('~')).toBe(false);
    expect(hasControlCharacters('\x7f')).toBe(true);

    // Error objects without string code must omit code property completely
    const plainErr = redactSecrets(new Error('plain failure')) as unknown as Record<
      string,
      unknown
    >;
    expect(Object.hasOwn(plainErr, 'code')).toBe(false);
    const numCodeErr = redactSecrets(
      Object.assign(new Error('num failure'), { code: 500 })
    ) as unknown as Record<string, unknown>;
    expect(Object.hasOwn(numCodeErr, 'code')).toBe(false);

    // URL creds (http & https), auth schemes, quoted/bare KV delimiter boundaries, primitives
    expect(scrubSecretStrings('http://user:pw123@10.0.0.1/path')).toBe(
      'http://user:[REDACTED]@10.0.0.1/path'
    );
    expect(scrubSecretStrings('HTTPS://ops:pw456@router.local/rest')).toBe(
      'HTTPS://ops:[REDACTED]@router.local/rest'
    );
    expect(scrubSecretStrings('Authorization: Digest opaqueVal99 ok=1')).toBe(
      'Authorization: [REDACTED] ok=1'
    );
    expect(scrubSecretStrings('Authorization=Token tokVal88 host=1.1.1.1')).toBe(
      'Authorization=[REDACTED] host=1.1.1.1'
    );
    expect(scrubSecretStrings('token=abc123,next=ok;secret=xyz789')).toBe(
      'token=[REDACTED],next=ok;secret=[REDACTED]'
    );
    expect(scrubSecretStrings('password="" secret=\'\' host="ok"')).toBe(
      'password=[REDACTED] secret=[REDACTED] host="ok"'
    );
    expect(scrubSecretStrings('password : "escaped \\"val\\"" api-key = \'it\\\'s\'')).toBe(
      'password : [REDACTED] api-key = [REDACTED]'
    );
    expect(
      scrubSecretStrings('{"password": "my \\"secret\\"", "api-key":"tok99", "host": "10.0.0.1"}')
    ).toBe('{"password": "[REDACTED]", "api-key":"[REDACTED]", "host": "10.0.0.1"}');
    expect(redactSecrets(null)).toBeNull();
    expect(redactSecrets(undefined)).toBeUndefined();
    expect(redactSecrets(42)).toBe(42);
    expect(redactSecrets(true)).toBe(true);
  });

  it('redacts camelCase secret keys, Buffer/Uint8Array, PEM private keys, cookies, and non-HTTP URL credentials while preserving tcp-syncookies (CONS-05)', () => {
    const obj = redactSecrets(
      {
        apiKey: 'ak-123',
        nvdApiKey: 'nvd-456',
        privateKey: 'pk-789',
        presharedKey: 'psk-000',
        signingKey: 'sig-111',
        tlsKey: 'tls-222',
        sshKey: 'ssh-333',
        authCookie: 'sess=secret',
        'Set-Cookie': 'sid=xyz; HttpOnly',
        'tcp-syncookies': 'true',
        bgpCommunity: '65001:100',
        rawBuf: Buffer.from('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----', 'utf8'),
        rawBytes: new Uint8Array([1, 2, 3]),
      },
      { allowlistKeys: new Set(['bgp_community']) }
    );
    expect(obj.apiKey).toBe(REDACTED_VALUE);
    expect(obj.nvdApiKey).toBe(REDACTED_VALUE);
    expect(obj.privateKey).toBe(REDACTED_VALUE);
    expect(obj.presharedKey).toBe(REDACTED_VALUE);
    expect(obj.signingKey).toBe(REDACTED_VALUE);
    expect(obj.tlsKey).toBe(REDACTED_VALUE);
    expect(obj.sshKey).toBe(REDACTED_VALUE);
    expect(obj.authCookie).toBe(REDACTED_VALUE);
    expect(obj['Set-Cookie']).toBe(REDACTED_VALUE);
    expect(obj['tcp-syncookies']).toBe('true');
    expect(obj.bgpCommunity).toBe('65001:100');
    expect(obj.rawBuf).toBe(REDACTED_VALUE);
    expect(obj.rawBytes).toBe(REDACTED_VALUE);

    expect(scrubSecretStrings('ftp://admin:s3cr3t@10.0.0.1/file')).toBe(
      'ftp://admin:[REDACTED]@10.0.0.1/file'
    );
    expect(scrubSecretStrings('postgres://db:p4ss@db.internal:5432/app')).toBe(
      'postgres://db:[REDACTED]@db.internal:5432/app'
    );
    expect(scrubSecretStrings('Cookie: session=abc; csrf=xyz\nHost: example.com')).toBe(
      'Cookie: [REDACTED]\nHost: example.com'
    );
    expect(scrubSecretStrings('Set-Cookie: sid=999; Secure; HttpOnly')).toBe(
      'Set-Cookie: [REDACTED]'
    );
    expect(
      scrubSecretStrings(
        'key=-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI...\n-----END EC PRIVATE KEY----- done'
      )
    ).toBe('key=[REDACTED] done');
  });
});

describe('security/ssrfGuard', () => {
  it('validates allowed MikroTik docs, llms.txt, and NVD URLs', () => {
    expect(assertAllowedDocsUrl('/docs/spaces/ROS/pages/123').toString()).toBe(
      'https://manual.mikrotik.com/docs/spaces/ROS/pages/123'
    );
    expect(assertAllowedDocsUrl('docs/spaces/ROS/pages/123').hostname).toBe('manual.mikrotik.com');
    expect(assertAllowedDocsUrl('https://manual.mikrotik.com:443/docs/spaces/ROS').pathname).toBe(
      '/docs/spaces/ROS'
    );
    expect(assertAllowedLlmsUrl().toString()).toBe(MIKROTIK_LLMS_TXT_URL);
    expect(assertAllowedNvdUrl(`${NVD_CVE_API_URL}?keywordSearch=MikroTik`).hostname).toBe(
      'services.nvd.nist.gov'
    );
  });

  it('blocks SSRF bypass vectors', () => {
    const blockedDocs = [
      '',
      'http://manual.mikrotik.com/docs/x',
      'https://169.254.169.254/docs/x',
      'https://evil.example/docs/x',
      'https://manual.mikrotik.com@evil.example/docs/x',
      'https://user:pass@manual.mikrotik.com/docs/x',
      'https://manual.mikrotik.com:8443/docs/x',
      'https://manual.mikrotik.com/not-docs/x',
      'https://manual.mikrotik.com/docs/../admin',
      'https://manual.mikrotik.com/docs/%252e%252e/admin',
      'https://manual.mikrotik.com/docs/%ZZ',
      'https://manual.mikrotik.com/docs/a\\b',
      'https://manual.mikrotik.com/docs/a\x00b',
      'https://manual.mikrotik.com/docs/%0a',
      'https://[invalid',
    ];
    for (const candidate of blockedDocs) {
      expect(() => assertAllowedDocsUrl(candidate)).toThrow(SsrfGuardError);
    }
    expect(() => assertAllowedLlmsUrl('https://manual.mikrotik.com/other.txt')).toThrow(
      SsrfGuardError
    );
    expect(() => assertAllowedNvdUrl('https://services.nvd.nist.gov/rest/json/other')).toThrow(
      SsrfGuardError
    );
  });

  it('enforces safeExternalFetch byte cap and redirect:error', async () => {
    const okFetch: typeof fetch = async (_input, init) => {
      expect(init?.redirect).toBe('error');
      return new Response('hello world', { status: 200 });
    };
    const res = await safeExternalFetch(assertAllowedLlmsUrl(), { fetchFn: okFetch });
    expect(res).toEqual({ status: 200, body: 'hello world' });

    const emptyFetch: typeof fetch = async () => new Response(null, { status: 204 });
    expect(await safeExternalFetch(assertAllowedLlmsUrl(), { fetchFn: emptyFetch })).toEqual({
      status: 204,
      body: '',
    });

    const hugeFetch: typeof fetch = async () => new Response('X'.repeat(2048), { status: 200 });
    await expect(
      safeExternalFetch(assertAllowedLlmsUrl(), { maxBytes: 128, fetchFn: hugeFetch })
    ).rejects.toThrow(ResponseTooLargeError);
  });

  it('selects requested IPv4/IPv6 family in createPinnedLookup while honoring all:true and fallback', () => {
    const v4 = { address: '198.51.100.10', family: 4 as const };
    const v6 = { address: '2001:db8::10', family: 6 as const };
    const runLookup = (
      records: readonly { readonly address: string; readonly family: 4 | 6 }[],
      opts: Parameters<ReturnType<typeof createPinnedLookup>>[1]
    ) => {
      let captured: {
        err: NodeJS.ErrnoException | null;
        address: string | readonly { readonly address: string; readonly family: 4 | 6 }[];
        family?: number;
      } = { err: null, address: '' };
      createPinnedLookup(records)('manual.mikrotik.com', opts, (err, address, family) => {
        captured = family !== undefined ? { err, address, family } : { err, address };
      });
      return captured;
    };

    expect(runLookup([v4, v6], 6)).toEqual({ err: null, address: v6.address, family: 6 });
    expect(runLookup([v4, v6], { family: 6 })).toEqual({
      err: null,
      address: v6.address,
      family: 6,
    });
    expect(runLookup([v6, v4], 4)).toEqual({ err: null, address: v4.address, family: 4 });
    expect(runLookup([v6, v4], { family: 4 })).toEqual({
      err: null,
      address: v4.address,
      family: 4,
    });
    expect(runLookup([v4, v6], { all: true, family: 6 })).toEqual({ err: null, address: [v4, v6] });
    expect(runLookup([v4, v6], undefined)).toEqual({ err: null, address: v4.address, family: 4 });
    expect(runLookup([v4, v6], { family: 0 })).toEqual({
      err: null,
      address: v4.address,
      family: 4,
    });
    expect(runLookup([v4], { family: 6 })).toEqual({ err: null, address: v4.address, family: 4 });
    const emptyRes = runLookup([], undefined);
    expect(emptyRes.err).toBeInstanceOf(Error);
  });
});

describe('security/httpAuth', () => {
  it('validates IPv4, IPv6, and IPv4-mapped CIDR allowlists', () => {
    const rules = parseCidrList('127.0.0.1/32, 10.0.0.0/8, ::1/128, fc00::/7, 0.0.0.0/0');
    expect(isIpAllowed('127.0.0.1', rules)).toBe(true);
    expect(isIpAllowed('::ffff:127.0.0.1', rules)).toBe(true);
    expect(isIpAllowed('10.20.30.40', rules)).toBe(true);
    expect(isIpAllowed('::1', rules)).toBe(true);
    expect(isIpAllowed('fd12:3456::1', rules)).toBe(true);
    expect(isIpAllowed('not-an-ip', rules)).toBe(false);

    const strictRules = parseCidrList('127.0.0.1, ::1');
    expect(isIpAllowed('127.0.0.1', strictRules)).toBe(true);
    expect(isIpAllowed('192.168.1.5', strictRules)).toBe(false);
    expect(isIpAllowed('2001:db8::1', strictRules)).toBe(false);

    expect(() => parseCidrList('')).toThrow();
    expect(() => parseCidrList('invalid-ip/24')).toThrow();
    expect(() => parseCidrList('10.0.0.1/99')).toThrow();
    expect(() => parseCidrList('::1/129')).toThrow();
  });

  it('validates client IP proxy trust and constant-time Bearer token', () => {
    const trustedLoopback = parseCidrList('127.0.0.1/32');
    expect(resolveClientIp('127.0.0.1', '203.0.113.5, 10.0.0.1', false)).toBe('127.0.0.1');
    expect(resolveClientIp('127.0.0.1', '203.0.113.5, 10.0.0.1', true)).toBe('127.0.0.1');
    expect(
      resolveClientIp('127.0.0.1', '203.0.113.5, 10.0.0.1', true, {
        trustedProxyCidrs: trustedLoopback,
      })
    ).toBe('10.0.0.1');
    expect(
      resolveClientIp('127.0.0.1', '203.0.113.5, 10.0.0.1', true, {
        trustedProxyHops: 2,
        trustedProxyCidrs: trustedLoopback,
      })
    ).toBe('203.0.113.5');
    expect(
      resolveClientIp('198.51.100.9', '203.0.113.5, 10.0.0.1', true, {
        trustedProxyCidrs: trustedLoopback,
      })
    ).toBe('198.51.100.9');
    expect(resolveClientIp('127.0.0.1', '   ', true, { trustedProxyCidrs: trustedLoopback })).toBe(
      '127.0.0.1'
    );
    expect(resolveClientIp(undefined, undefined, false)).toBe('');

    const token = 'a'.repeat(40);
    const auth = new HttpRequestAuthenticator({ bearerToken: token });
    expect(auth.authenticate(`Bearer ${token}`)?.authMethod).toBe('legacy_bearer');
    expect(auth.authenticate(`Bearer ${'b'.repeat(40)}`)).toBeNull();
    expect(auth.authenticate(`Basic ${token}`)).toBeNull();
    expect(auth.authenticate(undefined)).toBeNull();
    expect(() => new HttpRequestAuthenticator({ bearerToken: 'short' })).toThrow(
      /at least 32 characters/
    );
  });

  it('enforces differentiated sliding-window rate limits and rotating audit logs', async () => {
    const rl = new SlidingWindowRateLimiter({ readLimit: 2, mutationLimit: 1, windowMs: 1000 });
    expect(rl.check('127.0.0.1', false, 100).allowed).toBe(true);
    expect(rl.check('127.0.0.1', false, 200).allowed).toBe(true);
    expect(rl.check('127.0.0.1', false, 300).allowed).toBe(false);
    expect(rl.check('127.0.0.1', false, 1500).allowed).toBe(true);
    expect(rl.check('127.0.0.1', true, 1500).allowed).toBe(true);
    expect(rl.check('127.0.0.1', true, 1600).allowed).toBe(false);

    const dir = makeTempDir('mcp-audit-');
    const logPath = path.join(dir, 'audit.ndjson');
    const logger = new HttpAuditLogger({ filePath: logPath, maxBytes: 120 });
    logger.log({
      timestamp: '2026-12-06T00:00:00Z',
      clientIp: '127.0.0.1',
      method: 'POST',
      toolName: 'mikrotik_list_routers',
      status: 200,
      outcome: 'Bearer secret123',
      durationMs: 5,
    });
    logger.log({
      timestamp: '2026-12-06T00:00:01Z',
      clientIp: '127.0.0.1',
      method: 'POST',
      status: 200,
      outcome: 'ok',
      durationMs: 2,
    });
    await logger.flush();
    expect(fs.existsSync(`${logPath}.1`)).toBe(true);
    const rotated = fs.readFileSync(`${logPath}.1`, 'utf8');
    expect(rotated).not.toContain('secret123');
    expect(rotated).toContain(REDACTED_VALUE);
  });

  it('rejects external ancestor symlinks in HttpAuditLogger before creating directories (R3-P1-001)', async () => {
    const extBase = makeTempDir('mcp-audit-ext-');
    const realTarget = path.join(extBase, 'real-dir');
    fs.mkdirSync(realTarget);
    const symAncestor = path.join(extBase, 'sym-ancestor');
    fs.symlinkSync(realTarget, symAncestor);

    const auditPath = path.join(symAncestor, 'nested', 'audit.ndjson');
    const logger = new HttpAuditLogger({ filePath: auditPath });
    expect(() =>
      logger.log({
        timestamp: '2026-12-29T20:00:00Z',
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'ok',
        durationMs: 1,
      })
    ).toThrow(PathGuardError);
    await logger.flush();
    expect(fs.existsSync(path.join(realTarget, 'nested'))).toBe(false);
  });
});

describe('utils (logger, version, pathGuard, ideConfigPaths)', () => {
  it('writes redacted JSON strictly to writer respecting log levels', () => {
    const chunks: string[] = [];
    const logger = createStderrLogger('warn', (c) => chunks.push(c));
    logger.debug('ignored');
    logger.info('ignored');
    logger.warn('warning Bearer tok123', { password: 'leak' });
    logger.error('fatal');
    expect(chunks).toHaveLength(2);
    expect(chunks[0]).not.toContain('tok123');
    expect(chunks[0]).not.toContain('leak');
    expect(chunks[0]).toContain(REDACTED_VALUE);
  });

  it('reads package version and guards symlinks & traversal', () => {
    expect(PACKAGE_NAME).toBe('@sinfallas/mcp-mikrotik-rest');
    expect(PACKAGE_VERSION).toBe(readPackageVersion());
    expect(fs.existsSync(path.join(getPackageRootDir(), 'package.json'))).toBe(true);

    const root = makeTempDir('mcp-pathguard-');
    const sub = path.join(root, 'sub');
    fs.mkdirSync(sub);
    const file = path.join(sub, 'golden.rsc');
    fs.writeFileSync(file, '/ip dns\n');
    const outside = makeTempDir('mcp-outside-');
    const outsideFile = path.join(outside, 'secret.txt');
    fs.writeFileSync(outsideFile, 'secret');
    const sym = path.join(root, 'evil-link.rsc');
    fs.symlinkSync(outsideFile, sym);
    const danglingSym = path.join(root, 'dangling-link.json');
    fs.symlinkSync(path.join(outside, 'nonexistent-victim.json'), danglingSym);

    expect(isPathInsideRoot(root, file)).toBe(true);
    expect(isPathInsideRoot(root, outsideFile)).toBe(false);
    expect(resolveContainedRealPath(root, 'sub/golden.rsc')).toBe(fs.realpathSync(file));
    expect(() => resolveContainedRealPath(root, '../escape.rsc')).toThrow(PathGuardError);
    expect(() => resolveContainedRealPath(root, 'evil-link.rsc')).toThrow(PathGuardError);
    expect(() => assertNoSymlinkSegments(root, sym)).toThrow(PathGuardError);
    expect(() => assertNoSymlinkSegments(root, danglingSym)).toThrow(PathGuardError);
    expect(() => assertNoSymlinkSegments(root, outsideFile)).toThrow(PathGuardError);
    expect(() => assertNoNullByte('bad\x00path')).toThrow(PathGuardError);
    assertNoSymlinkSegments(root, root);
    assertNoSymlinkSegments(root, path.join(root, 'nonexistent', 'file.txt'));
  });

  it('enforces exact pathGuard parent-symlink checks, boundary errors, and self-root symlink rejection', () => {
    const root = makeTempDir('mcp-pathguard-strict-');
    const realRoot = fs.realpathSync(root);
    const sub = path.join(root, 'sub');
    fs.mkdirSync(sub);
    const file = path.join(sub, 'golden.rsc');
    fs.writeFileSync(file, '/ip dns\n');

    const outside = makeTempDir('mcp-outside-strict-');
    const outsideFile = path.join(outside, 'secret.txt');
    fs.writeFileSync(outsideFile, 'secret');

    const symFile = path.join(root, 'evil-link.rsc');
    fs.symlinkSync(outsideFile, symFile);
    const symDir = path.join(root, 'sym-dir');
    fs.symlinkSync(outside, symDir);
    const selfRootLink = path.join(root, 'self-root');
    fs.symlinkSync(root, selfRootLink);

    // assertParentSegmentsNoSymlink: target === root has parent outside root and must succeed
    expect(() => assertParentSegmentsNoSymlink(root, root)).not.toThrow();
    expect(() => assertParentSegmentsNoSymlink(root, file)).not.toThrow();
    expect(() => assertParentSegmentsNoSymlink(root, symFile)).not.toThrow();
    expectPathGuardError(
      () => assertParentSegmentsNoSymlink(root, outsideFile),
      `Path '${outsideFile}' escapes root '${root}'.`
    );
    const nestedUnderSymDir = path.join(symDir, 'child.rsc');
    expectPathGuardError(
      () => assertParentSegmentsNoSymlink(root, nestedUnderSymDir),
      `Symlink segment detected at '${path.resolve(symDir)}'.`
    );
    expectPathGuardError(
      () => assertParentSegmentsNoSymlink(`${root}\0`, file),
      'Path contains NUL byte.'
    );
    expectPathGuardError(
      () => assertParentSegmentsNoSymlink(root, `${file}\0`),
      'Path contains NUL byte.'
    );

    // resolveContainedRealPath: exact error messages across root, traversal, ENOENT, and symlink cases
    expect(resolveContainedRealPath(root, 'sub/golden.rsc')).toBe(fs.realpathSync(file));
    const missingRoot = path.join(root, 'no-such-root');
    expectPathGuardError(
      () => resolveContainedRealPath(missingRoot, 'golden.rsc'),
      'Cannot resolve baselines root inside baselines directory.'
    );
    expectPathGuardError(
      () => resolveContainedRealPath(root, 'missing.rsc'),
      "Cannot resolve 'missing.rsc' inside baselines directory."
    );
    expectPathGuardError(
      () => resolveContainedRealPath(root, '.'),
      "Path '.' escapes baselines directory."
    );
    const relOutside = path.relative(realRoot, fs.realpathSync(outsideFile));
    expectPathGuardError(
      () => resolveContainedRealPath(root, relOutside),
      `Path '${relOutside}' escapes baselines directory.`
    );
    expectPathGuardError(
      () => resolveContainedRealPath(root, 'evil-link.rsc'),
      "Resolved symlink 'evil-link.rsc' escapes baselines directory."
    );
    expectPathGuardError(
      () => resolveContainedRealPath(root, 'self-root'),
      "Resolved symlink 'self-root' escapes baselines directory."
    );
  });

  it('resolves cross-platform IDE paths and detects installed clients', () => {
    for (const platform of ['linux', 'darwin', 'win32'] as const) {
      expect(resolveClaudeDesktopRel(platform)).toContain('claude_desktop_config.json');
      expect(resolveVsCodeRel(platform)).toContain('mcp.json');
      expect(resolveZedRel(platform)).toContain('settings.json');
      expect(resolveClineRel(platform)).toContain('cline_mcp_settings.json');
      expect(resolveRooCodeRel(platform)).toContain('mcp_settings.json');
      expect(resolveKiloCodeRel(platform)).toContain('mcp_settings.json');
      expect(resolveDevinRel(platform)).toContain('mcp_config.json');
      expect(resolveGooseRel(platform)).toContain('config.yaml');
      expect(resolveJsonClientRelPath('cursor', platform)).toContain('mcp.json');
      expect(getDoctorIdeMcpTargets(platform).length).toBeGreaterThanOrEqual(21);
    }

    const fakeHome = makeTempDir('mcp-home-');
    fs.mkdirSync(path.join(fakeHome, '.gemini', 'config'), { recursive: true });
    fs.writeFileSync(path.join(fakeHome, ANTIGRAVITY_FALLBACK_REL), '{}');
    fs.mkdirSync(path.join(fakeHome, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.claude'), { recursive: true });

    expect(resolveActiveJsonClientRelPath('antigravity', fakeHome, 'linux')).toBe(
      ANTIGRAVITY_FALLBACK_REL
    );
    const detected = detectInstalledMcpClients(fakeHome, 'linux');
    expect(detected).toContain('antigravity');
    expect(detected).toContain('cursor');
    expect(detected).toContain('claude-code');
  });

  it('hardens redactor against __proto__, copyFileAtomic0600Sync against symlinks, prompt C1/LS/PS stripping, external ancestor symlinks, and gemini-cli auto-detect', () => {
    // 1. redactSecrets must never pollute prototype when input contains own "__proto__" from JSON.parse
    const parsedProto = JSON.parse('{"__proto__":{"polluted":true},"password":"raw"}') as Record<
      string,
      unknown
    >;
    const redactedProto = redactSecrets(parsedProto);
    expect(Object.getPrototypeOf(redactedProto)).toBe(Object.prototype);
    expect('polluted' in redactedProto).toBe(false);
    expect(Object.hasOwn(redactedProto, '__proto__')).toBe(true);
    expect(redactedProto.password).toBe(REDACTED_VALUE);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    // 2. copyFileAtomic0600Sync rejects symlinked source via O_NOFOLLOW + fstat.isFile()
    const symDir = makeTempDir('mcp-copy-sym-');
    const realSrc = path.join(symDir, 'real.txt');
    const symSrc = path.join(symDir, 'link.txt');
    const destCopy = path.join(symDir, 'dest.txt');
    fs.writeFileSync(realSrc, 'secret-data', { mode: 0o600 });
    fs.symlinkSync(realSrc, symSrc);
    expect(() => copyFileAtomic0600Sync(symSrc, destCopy)).toThrow(PathGuardError);
    expect(fs.existsSync(destCopy)).toBe(false);

    // 3. sanitizePromptArg strips C1 controls (U+0085/U+009B) and Unicode LS/PS (U+2028/U+2029)
    expect(sanitizePromptArg('edge\u0085\u009b-01\u2028\u2029ok')).toBe('edge-01ok');

    // 4. initInventory & installSkill reject external ancestor symlinks outside both homeDir and cwd
    const isoHome = makeTempDir('mcp-iso-home-');
    const isoCwd = makeTempDir('mcp-iso-cwd-');
    const extBase = makeTempDir('mcp-iso-ext-');
    const realExtTarget = path.join(extBase, 'real-dir');
    fs.mkdirSync(realExtTarget);
    const extSymlink = path.join(extBase, 'sym-ancestor');
    fs.symlinkSync(realExtTarget, extSymlink);

    const symOutPath = path.join(extSymlink, 'nested', 'routers.yaml');
    const invSymRes = runInitInventoryCli(['--output', symOutPath], {
      homeDir: isoHome,
      cwd: isoCwd,
    });
    expect(invSymRes.exitCode).toBe(1);
    expect(invSymRes.output).toMatch(/Symlink segment detected/);
    expect(fs.existsSync(path.join(realExtTarget, 'nested', 'routers.yaml'))).toBe(false);

    const symSkillTarget = path.join(extSymlink, 'nested-skills');
    const skillSymRes = runInstallSkillCli(['--target', symSkillTarget], {
      homeDir: isoHome,
      cwd: isoCwd,
    });
    expect(skillSymRes.exitCode).toBe(1);
    expect(skillSymRes.output).toMatch(/Symlink segment detected/);
    expect(fs.existsSync(path.join(realExtTarget, 'nested-skills'))).toBe(false);

    // 5. installSkill --target auto ignores gemini-cli on Antigravity-only ~/.gemini (requires settings.json)
    const agHome = makeTempDir('mcp-ag-only-home-');
    fs.mkdirSync(path.join(agHome, '.gemini', 'antigravity'), { recursive: true });
    fs.mkdirSync(path.join(agHome, '.gemini', 'config'), { recursive: true });
    const agOnlyAuto = runInstallSkillCli(['--target', 'auto', '--dry-run', '--json'], {
      homeDir: agHome,
      cwd: isoCwd,
    });
    expect(agOnlyAuto.exitCode).toBe(0);
    const agOnlyParsed = JSON.parse(agOnlyAuto.output) as { installed: { target: string }[] };
    const agOnlyTargets = agOnlyParsed.installed.map((item) => item.target);
    expect(agOnlyTargets).toContain('antigravity');
    expect(agOnlyTargets).not.toContain('gemini-cli');

    const settingsPath = path.join(agHome, '.gemini', 'settings.json');
    fs.mkdirSync(settingsPath);
    const dirSettingsAuto = runInstallSkillCli(['--target', 'auto', '--dry-run', '--json'], {
      homeDir: agHome,
      cwd: isoCwd,
    });
    expect(dirSettingsAuto.exitCode).toBe(0);
    const dirSettingsTargets = (
      JSON.parse(dirSettingsAuto.output) as { installed: { target: string }[] }
    ).installed.map((item) => item.target);
    expect(dirSettingsTargets).not.toContain('gemini-cli');
    fs.rmSync(settingsPath, { recursive: true, force: true });

    fs.writeFileSync(settingsPath, '{}', { mode: 0o600 });
    const withGeminiAuto = runInstallSkillCli(['--target', 'auto', '--dry-run', '--json'], {
      homeDir: agHome,
      cwd: isoCwd,
    });
    expect(withGeminiAuto.exitCode).toBe(0);
    const withGeminiParsed = JSON.parse(withGeminiAuto.output) as {
      installed: { target: string }[];
    };
    const withGeminiTargets = withGeminiParsed.installed.map((item) => item.target);
    expect(withGeminiTargets).toContain('antigravity');
    expect(withGeminiTargets).toContain('gemini-cli');
  });

  it('resolves closest symlink boundary, honors inventory env.HOME/control-char checks, falls back on empty exportCompliance HOME, and parses glued RouterOS uptimes', async () => {
    const homeDir = makeTempDir('mcp-r3-home-');
    const cwd = path.join(homeDir, 'workspace');
    fs.mkdirSync(cwd);
    expect(resolveSymlinkBoundary(path.join(cwd, 'out.yaml'), { homeDir, cwd })).toBe(
      fs.realpathSync(cwd)
    );
    expect(resolveSymlinkBoundary(path.join(homeDir, 'out.yaml'), { homeDir, cwd })).toBe(
      fs.realpathSync(homeDir)
    );
    expect(resolveSymlinkBoundary(path.join(os.tmpdir(), 'outside-leaf.log'))).toBe(
      fs.realpathSync(os.tmpdir())
    );
    const fsRoot = path.parse(homeDir).root;
    const outsideRootPath = path.join(fsRoot, 'nonexistent-boundary', 'a.log');
    expect(resolveSymlinkBoundary(outsideRootPath, { homeDir, cwd })).toBe(fsRoot);
    expect(() => resolveSymlinkBoundary('bad\0path')).toThrow(PathGuardError);
    expect(() => assertParentSegmentsNoSymlink(homeDir, homeDir)).not.toThrow();

    // inventory.ts: env.HOME tilde expansion + control-char-only rejection before trim()
    const invDir = makeTempDir('mcp-r3-inv-');
    const invFile = path.join(invDir, 'routers.json');
    fs.writeFileSync(
      invFile,
      JSON.stringify({
        routers: [
          {
            router_id: 'edge-01',
            name: 'Edge 01',
            host: 'https://192.0.2.10',
            username: 'mcp-ro',
            password_env: 'R3_PASS',
            ca_cert_path: '~/certs/ca.pem',
            golden_rsc_path: '~/golden/edge-01.rsc',
          },
        ],
      }),
      { mode: 0o600 }
    );
    const fleetEnv: NodeJS.ProcessEnv = {
      HOME: homeDir,
      MIKROTIK_INVENTORY_FILE: invFile,
      R3_PASS: 'fake-r3-pass-1234',
    };
    const fleetInv = loadFleetInventory(parseRuntimeEnv(fleetEnv), fleetEnv);
    expect(fleetInv.getRouter('edge-01').ca_cert_path).toBe(path.join(homeDir, 'certs', 'ca.pem'));
    expect(fleetInv.getRouter('edge-01').golden_rsc_path).toBe(
      path.join(homeDir, 'golden', 'edge-01.rsc')
    );

    const badInvFile = path.join(invDir, 'bad-ctrl.json');
    fs.writeFileSync(
      badInvFile,
      JSON.stringify({
        routers: [
          {
            router_id: 'edge-01',
            name: 'Edge 01',
            host: 'https://192.0.2.10',
            username: 'mcp-ro',
            password_env: 'R3_PASS',
            ca_cert_path: '\n',
          },
        ],
      }),
      { mode: 0o600 }
    );
    const badFleetEnv: NodeJS.ProcessEnv = {
      HOME: homeDir,
      MIKROTIK_INVENTORY_FILE: badInvFile,
      R3_PASS: 'fake-r3-pass-1234',
    };
    expect(() => loadFleetInventory(parseRuntimeEnv(badFleetEnv), badFleetEnv)).toThrow(
      ConfigValidationError
    );

    const singleBase: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://192.0.2.11',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-r3-pass-1234',
    };
    const singleWin = loadFleetInventory(parseRuntimeEnv(singleBase), {
      ...singleBase,
      HOME: '',
      USERPROFILE: homeDir,
      MIKROTIK_CA_CERT_PATH: '~/win-ca.pem',
    });
    expect(singleWin.getRouter('default').ca_cert_path).toBe(path.join(homeDir, 'win-ca.pem'));

    const singleOsHome = loadFleetInventory(parseRuntimeEnv(singleBase), {
      ...singleBase,
      MIKROTIK_CA_CERT_PATH: '~/os-ca.pem',
    });
    expect(singleOsHome.getRouter('default').ca_cert_path).toBe(
      path.join(os.homedir(), 'os-ca.pem')
    );

    const singleBlank = loadFleetInventory(parseRuntimeEnv(singleBase), {
      ...singleBase,
      MIKROTIK_CA_CERT_PATH: '   ',
    });
    expect(singleBlank.getRouter('default').ca_cert_path).toBeUndefined();

    expect(() =>
      loadFleetInventory(parseRuntimeEnv(singleBase), {
        ...singleBase,
        MIKROTIK_CA_CERT_PATH: '\n',
      })
    ).toThrow(ConfigValidationError);

    // exportCompliance.ts: empty env.HOME falls back to USERPROFILE / os.homedir()
    const expHome = makeTempDir('mcp-r3-exp-');
    const expRes = await runExportComplianceCli(['--output', '~/compliance.sarif'], {
      env: { HOME: '', USERPROFILE: expHome },
    });
    expect(expRes.exitCode).toBe(0);
    expect(fs.existsSync(path.join(expHome, 'compliance.sarif'))).toBe(true);

    const absSarif = path.join(expHome, 'abs.sarif');
    const expFallbackRes = await runExportComplianceCli(['--output', absSarif], {
      env: { HOME: '', USERPROFILE: '' },
    });
    expect(expFallbackRes.exitCode).toBe(0);
    expect(fs.existsSync(absSarif)).toBe(true);

    // normalizers.ts: glued day/week+HMS uptimes alongside spaced/fractional/invalid inputs
    expect(parseRouterOsUptimeSeconds('1d02:03:04')).toBe(93784);
    expect(parseRouterOsUptimeSeconds('2w1d02:03:04')).toBe(1303384);
    expect(parseRouterOsUptimeSeconds('1d02:03:04.75')).toBe(93784);
    expect(parseRouterOsUptimeSeconds('1d 02:03:04')).toBe(93784);
    expect(parseRouterOsUptimeSeconds('02:03:04')).toBe(7384);
    expect(parseRouterOsUptimeSeconds('1234:01:02')).toBe(0);
    expect(parseRouterOsUptimeSeconds('invalid:uptime')).toBe(0);
  });

  it('supports symlinked trusted roots ($HOME, tmpDir, baselines root) while blocking symlinks below them (REQ-305)', async () => {
    const baseDir = makeTempDir('mcp-r4-symlink-roots-');
    const realHome = path.join(baseDir, 'real-home');
    const linkHome = path.join(baseDir, 'link-home');
    const realTmp = path.join(baseDir, 'real-tmp');
    const linkTmp = path.join(baseDir, 'link-tmp');
    const outsideDir = path.join(baseDir, 'outside');
    fs.mkdirSync(realHome, { recursive: true });
    fs.mkdirSync(realTmp, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(realHome, linkHome);
    fs.symlinkSync(realTmp, linkTmp);

    // Exact match on symlinked trusted root + symlinked tmpDir rebasing
    const exactMatch = resolveCanonicalSymlinkTarget(linkHome, { homeDir: linkHome });
    expect(exactMatch).toEqual({
      boundary: fs.realpathSync(realHome),
      targetPath: fs.realpathSync(realHome),
    });
    expect(() => assertSafeTargetPath(linkHome, { homeDir: linkHome })).not.toThrow();
    expect(() =>
      assertSafeTargetPath(path.join(linkTmp, 'sub', 'out.log'), { tmpDir: linkTmp })
    ).not.toThrow();

    const evilSubInTmp = path.join(realTmp, 'evil-sub');
    fs.symlinkSync(outsideDir, evilSubInTmp);
    expect(() =>
      assertSafeTargetPath(path.join(linkTmp, 'evil-sub', 'out.log'), { tmpDir: linkTmp })
    ).toThrow(PathGuardError);

    // HttpAuditLogger works when process.env.HOME is a symlink, and rejects nested symlinks
    const prevHome = process.env.HOME;
    process.env.HOME = linkHome;
    try {
      const auditPath = path.join(linkHome, 'logs', 'http-audit.ndjson');
      const logger = new HttpAuditLogger({ filePath: auditPath });
      logger.log({
        timestamp: '2026-12-29T00:00:00.000Z',
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'allowed',
        durationMs: 3,
      });
      await logger.flush();
      expect(logger.getDroppedWriteCount()).toBe(0);
      const written = fs.readFileSync(path.join(realHome, 'logs', 'http-audit.ndjson'), 'utf8');
      expect(written).toContain('"outcome":"allowed"');

      const evilAuditDir = path.join(realHome, 'logs', 'evil-dir');
      fs.symlinkSync(outsideDir, evilAuditDir);
      const blockedLogger = new HttpAuditLogger({
        filePath: path.join(linkHome, 'logs', 'evil-dir', 'http-audit.ndjson'),
      });
      expect(() =>
        blockedLogger.log({
          timestamp: '2026-12-29T00:00:00.000Z',
          clientIp: '127.0.0.1',
          method: 'POST',
          status: 200,
          outcome: 'allowed',
          durationMs: 1,
        })
      ).toThrow(PathGuardError);
    } finally {
      if (prevHome === undefined) {
        delete process.env.HOME;
      } else {
        process.env.HOME = prevHome;
      }
    }

    // init-inventory & install-skill accept explicit paths under symlinked homeDir while blocking nested symlinks
    const invOut = path.join(linkHome, 'cfg', 'routers.yaml');
    const initRes = runInitInventoryCli(['--output', invOut], {
      homeDir: linkHome,
      cwd: realHome,
    });
    expect(initRes.exitCode).toBe(0);
    expect(fs.existsSync(path.join(realHome, 'cfg', 'routers.yaml'))).toBe(true);

    const evilSkillParent = path.join(realHome, 'evil-skills');
    fs.symlinkSync(outsideDir, evilSkillParent);
    const blockedInit = runInitInventoryCli(
      ['--output', path.join(linkHome, 'evil-skills', 'routers.yaml')],
      { homeDir: linkHome, cwd: realHome }
    );
    expect(blockedInit.exitCode).toBe(1);

    const skillRes = runInstallSkillCli(['--target', path.join(linkHome, 'custom-skills')], {
      homeDir: linkHome,
      cwd: realHome,
    });
    expect(skillRes.exitCode).toBe(0);
    expect(
      fs.existsSync(path.join(realHome, 'custom-skills', 'mikrotik-noc-operator', 'SKILL.md'))
    ).toBe(true);

    const blockedSkill = runInstallSkillCli(['--target', path.join(linkHome, 'evil-skills')], {
      homeDir: linkHome,
      cwd: realHome,
    });
    expect(blockedSkill.exitCode).toBe(1);

    // resolveContainedRealPath supports symlinked baselines root + lexical child path while blocking escapes
    const realBaselines = path.join(realHome, 'baselines');
    fs.mkdirSync(realBaselines, { recursive: true });
    const goldenFile = path.join(realBaselines, 'edge-01.rsc');
    fs.writeFileSync(goldenFile, '/system identity set name=edge-01\n', { mode: 0o600 });
    const outsideFile = path.join(outsideDir, 'secret.rsc');
    fs.writeFileSync(outsideFile, '/user add name=secret\n', { mode: 0o600 });
    const escapeSymlink = path.join(realBaselines, 'escape.rsc');
    fs.symlinkSync(outsideFile, escapeSymlink);

    const linkBaselines = path.join(linkHome, 'baselines');
    expect(resolveContainedRealPath(linkBaselines, path.join(linkBaselines, 'edge-01.rsc'))).toBe(
      fs.realpathSync(goldenFile)
    );
    expect(() =>
      resolveContainedRealPath(linkBaselines, path.join(linkBaselines, 'escape.rsc'))
    ).toThrow(PathGuardError);
    expect(() =>
      resolveContainedRealPath(
        linkBaselines,
        path.join(linkBaselines, '..', 'outside', 'secret.rsc')
      )
    ).toThrow(PathGuardError);
    expect(() => resolveContainedRealPath(linkBaselines, linkBaselines)).toThrow(PathGuardError);

    // Round 5 hardening proofs:
    // 1) HttpAuditLogger rejects raw <symlink>/.. traversal & linkHome/.. escape without touching outside dir
    const safeDir = path.join(baseDir, 'safe');
    const outsideSub = path.join(outsideDir, 'sub');
    fs.mkdirSync(safeDir, { recursive: true });
    fs.mkdirSync(outsideSub, { recursive: true });
    const symInSafe = path.join(safeDir, 'sym');
    fs.symlinkSync(outsideSub, symInSafe);
    const traversalLogger = new HttpAuditLogger({
      filePath: `${symInSafe}/../newdir/pwned.ndjson`,
    });
    expect(() =>
      traversalLogger.log({
        timestamp: '2026-12-29T00:00:00.000Z',
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'allowed',
        durationMs: 1,
      })
    ).toThrow(PathGuardError);
    expect(fs.existsSync(path.join(outsideDir, 'newdir', 'pwned.ndjson'))).toBe(false);

    const escapeHomeLogger = new HttpAuditLogger({
      filePath: `${linkHome}/../escaped.ndjson`,
    });
    expect(() =>
      escapeHomeLogger.log({
        timestamp: '2026-12-29T00:00:00.000Z',
        clientIp: '127.0.0.1',
        method: 'POST',
        status: 200,
        outcome: 'allowed',
        durationMs: 1,
      })
    ).toThrow(PathGuardError);

    // 2) Sibling-prefix collision (link-home-evil vs link-home) MUST NOT match linkHome
    const linkHomeEvil = path.join(baseDir, 'link-home-evil');
    fs.symlinkSync(outsideDir, linkHomeEvil);
    expect(() =>
      assertSafeTargetPath(path.join(linkHomeEvil, 'audit.ndjson'), { homeDir: linkHome })
    ).toThrow(PathGuardError);

    // 3) init-inventory --output <linkHome> --force fails cleanly without replacing symlink
    const clobberRes = runInitInventoryCli(['--output', linkHome, '--force'], {
      homeDir: linkHome,
      cwd: realHome,
    });
    expect(clobberRes.exitCode).toBe(1);
    expect(fs.lstatSync(linkHome).isSymbolicLink()).toBe(true);

    // 4) saveGoldenSnapshot supports symlinked MIKROTIK_BASELINES_DIR + lexical child path
    const savedGolden = saveGoldenSnapshot({
      baselinesDir: linkBaselines,
      targetPath: path.join(linkBaselines, 'saved-r5.rsc'),
      content: '/system identity set name=r5\n',
    });
    expect(savedGolden.path).toBe(path.join(fs.realpathSync(realBaselines), 'saved-r5.rsc'));
    expect(fs.existsSync(path.join(realBaselines, 'saved-r5.rsc'))).toBe(true);

    // 5) writeComplianceExportFile & export-compliance support symlinked $HOME (root & subdir), symlinked cwd, and symlinked baseDir
    const realCwd = path.join(baseDir, 'real-cwd');
    const linkCwd = path.join(baseDir, 'link-cwd');
    fs.mkdirSync(realCwd, { recursive: true });
    fs.symlinkSync(realCwd, linkCwd);
    const subInHome = path.join(realHome, 'sub-export');
    fs.mkdirSync(subInHome, { recursive: true });

    const prevHomeExport = process.env.HOME;
    const prevPwd = process.env.PWD;
    process.env.HOME = linkHome;
    const cwdSpy = vi.spyOn(process, 'cwd').mockReturnValue(fs.realpathSync(realCwd));
    process.env.PWD = linkCwd;
    try {
      const rootHomeExport = writeComplianceExportFile(
        path.join(linkHome, 'direct-home.sarif'),
        '{"root":true}\n'
      );
      expect(fs.existsSync(rootHomeExport.path)).toBe(true);

      const subHomeExport = writeComplianceExportFile(
        path.join(linkHome, 'sub-export', 'nested.sarif'),
        '{"sub":true}\n'
      );
      expect(fs.existsSync(subHomeExport.path)).toBe(true);

      const cliHomeExport = await runExportComplianceCli(['--output', '~/cli-home.sarif'], {
        env: { HOME: linkHome },
      });
      expect(cliHomeExport.exitCode).toBe(0);
      expect(fs.existsSync(path.join(realHome, 'cli-home.sarif'))).toBe(true);

      const cwdExport = writeComplianceExportFile(
        path.join(linkCwd, 'cwd.sarif'),
        '{"cwd":true}\n'
      );
      expect(fs.existsSync(cwdExport.path)).toBe(true);

      // Spoofed PWD pointing elsewhere MUST NOT be trusted as a symlink boundary
      process.env.PWD = linkHomeEvil;
      expect(() =>
        assertSafeTargetPath(path.join(linkHomeEvil, 'spoofed.sarif'), { cwd: process.cwd() })
      ).toThrow(PathGuardError);
    } finally {
      cwdSpy.mockRestore();
      if (prevPwd === undefined) {
        delete process.env.PWD;
      } else {
        process.env.PWD = prevPwd;
      }
      if (prevHomeExport === undefined) {
        delete process.env.HOME;
      } else {
        process.env.HOME = prevHomeExport;
      }
    }

    const baseDirLexicalExport = writeComplianceExportFile(
      path.join(linkBaselines, 'fleet-r5.sarif'),
      '{"base":true}\n',
      { baseDir: linkBaselines }
    );
    expect(baseDirLexicalExport.path).toBe(
      path.join(fs.realpathSync(realBaselines), 'fleet-r5.sarif')
    );
    expect(() =>
      writeComplianceExportFile(linkBaselines, '{}', { baseDir: linkBaselines })
    ).toThrow(PathGuardError);

    // 6) upgrade preserves raw symlinked homeDir/cwd when delegating to install-skill
    const upgradeRes = await runUpgradeCli(
      ['--target', path.join(linkHome, 'upgrade-skills'), '--offline'],
      { homeDir: linkHome, cwd: linkCwd }
    );
    expect(upgradeRes.exitCode).toBe(0);
    expect(
      fs.existsSync(path.join(realHome, 'upgrade-skills', 'mikrotik-noc-operator', 'SKILL.md'))
    ).toBe(true);
  });
});
