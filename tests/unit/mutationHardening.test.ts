// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  ConfigValidationError,
  assertNoControlChars,
  normalizeSha256Fingerprint,
  parsePortNumber,
  parseRouterHostPort,
  parseRuntimeEnv,
  parseStrictEnvBoolean,
} from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import {
  addSecondsToRouterOsClock,
  compareRouterOsVersions,
  parseRouterOsBool,
  parseRouterOsClock,
  parseRouterOsNumber,
  parseRouterOsUptimeSeconds,
  parseRouterOsVersion,
} from '../../src/mikrotik/normalizers.js';
import {
  ReadonlyGuardError,
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
} from '../../src/mikrotik/readonlyGuard.js';
import {
  SafeModeError,
  escapeRouterOsCliValue,
  executeSafeModeMutation,
  prepareRollbackPlan,
  validateMutationTarget,
} from '../../src/mikrotik/safeMode.js';
import {
  HttpRequestAuthenticator,
  SlidingWindowRateLimiter,
  isIpAllowed,
  parseCidrList,
  resolveClientIp,
} from '../../src/security/httpAuth.js';
import {
  BGP_COMMUNITY_ALLOWLIST,
  REDACTED_VALUE,
  redactErrorMessage,
  redactSecrets,
  scrubSecretStrings,
} from '../../src/security/redactor.js';
import {
  ResponseTooLargeError,
  SsrfGuardError,
  assertAllowedDocsUrl,
  assertAllowedLlmsUrl,
  assertAllowedNvdUrl,
  safeExternalFetch,
} from '../../src/security/ssrfGuard.js';
import { computeCisScore, runCisAudit } from '../../src/services/cis/evaluator.js';
import type { CisDirectiveFinding } from '../../src/services/cis/types.js';
import {
  CveFeedCache,
  OFFLINE_ROUTEROS_V7_CVE_SEED,
  checkFleetCves,
  extractHighestPriorityCvss,
  matchRouterVersionAgainstCves,
  parseNvdV2Response,
} from '../../src/services/cveMatcher.js';
import { PACKAGE_VERSION } from '../../src/utils/version.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

function expectErrorDetails(
  fn: () => unknown,
  expected: { readonly name: string; readonly code: string; readonly msgContains: string }
): void {
  try {
    fn();
    expect.unreachable(`Expected error ${expected.name} (${expected.code})`);
  } catch (err) {
    expect(err).toBeInstanceOf(Error);
    const e = err as Error & { code?: string };
    expect(e.name).toBe(expected.name);
    expect(e.code).toBe(expected.code);
    expect(e.message).toContain(expected.msgContains);
  }
}

function buildMockRegistry(mock: MockRouterOsServer, routerId = 'r1') {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: routerId,
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
  };
  const inventory = loadFleetInventory(parseRuntimeEnv(env), env);
  const clients = new MikrotikClientRegistry(inventory);
  return { inventory, clients, client: clients.getClient(routerId) };
}

describe('Mutation Hardening: env.ts', () => {
  it('verifies ConfigValidationError metadata, control chars, boolean and port boundaries', () => {
    expectErrorDetails(() => assertNoControlChars('bad\u0000val', 'FIELD_X'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'FIELD_X must not contain NUL or control characters.',
    });
    expect(parseStrictEnvBoolean('', true, 'FLAG')).toBe(true);
    expect(parseStrictEnvBoolean(undefined, false, 'FLAG')).toBe(false);
    expectErrorDetails(() => parseStrictEnvBoolean('yes', false, 'FLAG_B'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'FLAG_B must be strictly "true" or "false" (received "yes").',
    });
    expect(parsePortNumber(1, 'PORT')).toBe(1);
    expect(parsePortNumber(65535, 'PORT')).toBe(65535);
    expect(parsePortNumber('443', 'PORT')).toBe(443);
    expectErrorDetails(() => parsePortNumber(0, 'PORT_LOW'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'PORT_LOW must be an integer between 1 and 65535.',
    });
    expectErrorDetails(() => parsePortNumber(65536, 'PORT_HI'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'PORT_HI must be an integer between 1 and 65535.',
    });
  });

  it('verifies fingerprint normalization and router host/port rejections', () => {
    const fp = normalizeSha256Fingerprint(`  ${'AB:'.repeat(31)}CD  `, 'FP');
    expect(fp).toBe(`${'ab'.repeat(31)}cd`);
    expectErrorDetails(() => normalizeSha256Fingerprint('zzzz', 'MY_FP'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'MY_FP must be a valid 64-hex SHA-256 fingerprint.',
    });
    expect(parseRouterHostPort('  10.0.0.1  ')).toEqual({
      host: '10.0.0.1',
      port: 443,
      origin: 'https://10.0.0.1:443',
    });
    expectErrorDetails(() => parseRouterHostPort('http://10.0.0.1'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'Only HTTPS scheme is allowed',
    });
    expectErrorDetails(() => parseRouterHostPort('https://[::1'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: "Invalid RouterOS host format: 'https://[::1'",
    });
    expectErrorDetails(() => parseRouterHostPort('https://10.0.0.1/extra'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'must not include path, query, or fragment',
    });
    expectErrorDetails(() => parseRouterHostPort('https://10.0.0.1?q=1'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'must not include path, query, or fragment',
    });
    expectErrorDetails(() => parseRouterHostPort('https://10.0.0.1#frag'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'must not include path, query, or fragment',
    });
    expectErrorDetails(() => parseRouterHostPort('https://user@10.0.0.1'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'must not embed userinfo credentials',
    });
    expectErrorDetails(() => parseRouterHostPort('https://:pass@10.0.0.1'), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'must not embed userinfo credentials',
    });
    expectErrorDetails(() => parseRouterHostPort('https://10.0.0.1:8443', 443), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'Conflicting ports: host URL specifies 8443 while port setting specifies 443.',
    });
    expectErrorDetails(() => parseRouterHostPort('https://10.0.0.1:443', 8443), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'Conflicting ports: host URL specifies 443 while port setting specifies 8443.',
    });
    expect(parseRouterHostPort('https://10.0.0.1:443', 443).port).toBe(443);
  });

  it('verifies parseRuntimeEnv defaults, trimming, LOG_LEVEL, and auditMaxBytes boundaries', () => {
    const def = parseRuntimeEnv({});
    expect(def.logLevel).toBe('info');
    expect(def.http.host).toBe('127.0.0.1');
    expect(def.http.port).toBe(3000);
    expect(def.http.auditMaxBytes).toBe(10 * 1024 * 1024);
    expect(def.http.bearerToken).toBeUndefined();
    expect(def.inventoryFile).toBeUndefined();

    const custom = parseRuntimeEnv(
      {
        MCP_HTTP_HOST: '  10.1.2.3  ',
        MCP_HTTP_PORT: '8080',
        MCP_HTTP_AUDIT_MAX_BYTES: '1024',
        MCP_HTTP_BEARER_TOKEN: '   ',
      },
      { httpPort: 9090 }
    );
    expect(custom.http.host).toBe('10.1.2.3');
    expect(custom.http.port).toBe(9090);
    expect(custom.http.auditMaxBytes).toBe(1024);
    expect(custom.http.bearerToken).toBeUndefined();

    expect(parseRuntimeEnv({ MCP_HTTP_PORT: '4444' }).http.port).toBe(4444);

    expectErrorDetails(() => parseRuntimeEnv({ LOG_LEVEL: 'verbose' }), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'LOG_LEVEL must be one of error|warn|info|debug.',
    });
    expectErrorDetails(() => parseRuntimeEnv({ MCP_HTTP_AUDIT_MAX_BYTES: '1023' }), {
      name: 'ConfigValidationError',
      code: 'CONFIG_VALIDATION_ERROR',
      msgContains: 'MCP_HTTP_AUDIT_MAX_BYTES must be an integer >= 1024.',
    });
    expect(new ConfigValidationError('x')).toBeInstanceOf(ConfigValidationError);
  });
});

describe('Mutation Hardening: redactor.ts & ssrfGuard.ts', () => {
  it('verifies REDACTED_VALUE, allowlist, regex patterns, and Error redaction', () => {
    expect(REDACTED_VALUE).toBe('[REDACTED]');
    expect([...BGP_COMMUNITY_ALLOWLIST].sort((a, b) => a.localeCompare(b))).toEqual([
      'bgp_communities',
      'bgp_community',
      'bgp_ext_communities',
      'bgp_large_communities',
      'communities',
      'ext_communities',
      'large_communities',
    ]);
    expect(scrubSecretStrings('Basic dXNlcjpwYXNz==')).toBe('Basic [REDACTED]');
    expect(scrubSecretStrings('Bearer eyJhbGciOi.payload.sig=')).toBe('Bearer [REDACTED]');
    expect(scrubSecretStrings('Authorization: secretToken123')).toBe('Authorization: [REDACTED]');
    expect(scrubSecretStrings('Authorization=secretToken456')).toBe('Authorization=[REDACTED]');
    expect(scrubSecretStrings('Authorization: ApiKey myKey99 host=10.0.0.1')).toBe(
      'Authorization: [REDACTED] host=10.0.0.1'
    );
    expect(scrubSecretStrings('https://admin:TopSecret123@192.168.88.1/rest')).toBe(
      'https://admin:[REDACTED]@192.168.88.1/rest'
    );
    expect(scrubSecretStrings('password="a\\"b\\"c" host=10.0.0.1')).toBe(
      'password=[REDACTED] host=10.0.0.1'
    );
    expect(scrubSecretStrings("secret='a\\'b' ok=1")).toBe('secret=[REDACTED] ok=1');
    expect(scrubSecretStrings('authentication-private-key-passphrase=longSecret99')).toBe(
      'authentication-private-key-passphrase=[REDACTED]'
    );
    expect(scrubSecretStrings('password: s1, token = "s2", secret=\'s3\'')).toBe(
      'password: [REDACTED], token = [REDACTED], secret=[REDACTED]'
    );
    expect(scrubSecretStrings('host: 10.0.0.1, label = "plain"')).toBe(
      'host: 10.0.0.1, label = "plain"'
    );
    expect(scrubSecretStrings('authorization : lowerCaseVal')).toBe('authorization : [REDACTED]');
    expect(scrubSecretStrings('Bearer tok_1.2~3+4/5-6==')).toBe('Bearer [REDACTED]');
    expect(scrubSecretStrings('Basic AZaz09+/==')).toBe('Basic [REDACTED]');

    const errWithCode = Object.assign(new Error('Bearer secret999 failed'), {
      code: 'AUTH_ERR',
    });
    expect(redactErrorMessage(errWithCode)).toBe('Bearer [REDACTED] failed');
    expect(redactErrorMessage('Basic dXNlcjpwYXNz')).toBe('Basic [REDACTED]');

    const wrapped = redactSecrets(
      {
        err: errWithCode,
        plainErr: new Error('plain err'),
        bgp_communities: ['65001:100'],
        communities: ['65001:200'],
        community: 'private-snmp',
      },
      { allowlistKeys: BGP_COMMUNITY_ALLOWLIST }
    ) as Record<string, unknown>;
    expect(wrapped.bgp_communities).toEqual(['65001:100']);
    expect(wrapped.communities).toEqual(['65001:200']);
    expect(wrapped.community).toBe('[REDACTED]');
    expect(wrapped.err).toEqual({
      name: 'Error',
      message: 'Bearer [REDACTED] failed',
      code: 'AUTH_ERR',
    });
    expect(wrapped.plainErr).toEqual({ name: 'Error', message: 'plain err' });
  });

  it('verifies SSRF guard error codes, edge rejections, byte cap boundary, and fetch headers', async () => {
    expectErrorDetails(() => assertAllowedDocsUrl(''), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'forbidden control characters or backslashes',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://manual.mikrotik.com/docs/%E0%A4%A'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Malformed percent-encoding',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://manual.mikrotik.com/docs/%252e/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Path traversal detected',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://:pass@manual.mikrotik.com/docs/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Userinfo is forbidden',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://user@manual.mikrotik.com/docs/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Userinfo is forbidden',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://manual.mikrotik.com:8443/docs/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Only standard HTTPS port 443 is permitted.',
    });
    expect(assertAllowedDocsUrl('  https://manual.mikrotik.com:443/docs/bgp  ').pathname).toBe(
      '/docs/bgp'
    );
    expectErrorDetails(() => assertAllowedDocsUrl('http://manual.mikrotik.com/docs/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Only HTTPS protocol is permitted',
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://1.1.1.1/docs/bgp'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: "Host '1.1.1.1' is not on the external allowlist.",
    });
    expectErrorDetails(() => assertAllowedDocsUrl('https://manual.mikrotik.com/other'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'must reside under /docs/',
    });
    expectErrorDetails(() => assertAllowedLlmsUrl('https://manual.mikrotik.com/other'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Only /llms.txt is permitted',
    });
    expectErrorDetails(() => assertAllowedNvdUrl('https://services.nvd.nist.gov/wrong'), {
      name: 'SsrfGuardError',
      code: 'SSRF_BLOCKED',
      msgContains: 'Only /rest/json/cves/2.0 is permitted',
    });

    let seenMethod = '';
    let seenUa = '';
    const exactOk = await safeExternalFetch(new URL('https://manual.mikrotik.com/docs/bgp'), {
      maxBytes: 4,
      fetchFn: async (_input, init) => {
        seenMethod = String(init?.method ?? '');
        seenUa = String((init?.headers as Record<string, string>)['user-agent'] ?? '');
        return new Response('1234', { status: 200 });
      },
    });
    expect(exactOk.body).toBe('1234');
    expect(seenMethod).toBe('GET');
    expect(seenUa).toBe(`mcp-mikrotik-rest/${PACKAGE_VERSION}`);

    await expect(
      safeExternalFetch(new URL('https://manual.mikrotik.com/docs/bgp'), {
        maxBytes: 4,
        fetchFn: async () => new Response('12345', { status: 200 }),
      })
    ).rejects.toMatchObject({
      name: 'ResponseTooLargeError',
      code: 'RESPONSE_TOO_LARGE',
      message: 'Response exceeded maximum allowed size of 4 bytes.',
    });
    expect(new SsrfGuardError('x')).toBeInstanceOf(SsrfGuardError);
    expect(new ResponseTooLargeError(10)).toBeInstanceOf(ResponseTooLargeError);
  });
});

describe('Mutation Hardening: httpAuth.ts', () => {
  it('verifies full IPv6, IPv4-mapped IPv6, /0 CIDR, invalid CIDRs, proxy headers, and bearer length', () => {
    const rules = parseCidrList(' 2001:db8:0:0:0:0:0:1/128 , 10.0.0.0/8 , 0.0.0.0/0 ');
    expect(isIpAllowed('2001:db8:0:0:0:0:0:1', rules)).toBe(true);
    expect(isIpAllowed('::ffff:10.1.2.3', rules)).toBe(true);
    expect(isIpAllowed('2001:db8::2', parseCidrList('2001:db8::/32'))).toBe(true);
    expect(isIpAllowed('2001:db9::1', parseCidrList('2001:db8::/32'))).toBe(false);
    expect(isIpAllowed('::ffff:192.168.1.1', parseCidrList('192.168.1.0/24'))).toBe(true);
    expect(isIpAllowed('198.51.100.9', parseCidrList('0.0.0.0/0'))).toBe(true);

    expect(() => parseCidrList(' , , ')).toThrow('must contain at least one valid CIDR entry');
    expect(() => parseCidrList('10.0.0.1/33')).toThrow(
      "Invalid CIDR prefix length in '10.0.0.1/33'"
    );
    expect(() => parseCidrList('10.0.0.1/-1')).toThrow(
      "Invalid CIDR prefix length in '10.0.0.1/-1'"
    );
    expect(() => parseCidrList('127.0.0.1/')).toThrow("Invalid CIDR prefix length in '127.0.0.1/'");
    expect(() => parseCidrList('127.0.0.1/ ')).toThrow(
      "Invalid CIDR prefix length in '127.0.0.1/'"
    );
    expect(() => parseCidrList('127.0.0.1/0x10')).toThrow(
      "Invalid CIDR prefix length in '127.0.0.1/0x10'"
    );
    expect(() => parseCidrList('127.0.0.1/32/extra')).toThrow(
      "Invalid CIDR syntax: '127.0.0.1/32/extra'"
    );
    expect(() => parseCidrList('not-an-ip/24')).toThrow("Invalid CIDR IP address: 'not-an-ip/24'");

    const trustedLoopback = parseCidrList('127.0.0.1/32');
    expect(
      resolveClientIp(' 127.0.0.1 ', undefined, true, { trustedProxyCidrs: trustedLoopback })
    ).toBe('127.0.0.1');
    expect(
      resolveClientIp(' 127.0.0.1 ', '  , 10.0.0.2', true, { trustedProxyCidrs: trustedLoopback })
    ).toBe('10.0.0.2');
    expect(
      resolveClientIp(' 127.0.0.1 ', ' 10.9.9.9 , 10.0.0.2 ', true, {
        trustedProxyCidrs: trustedLoopback,
      })
    ).toBe('10.0.0.2');
    expect(
      resolveClientIp(' 127.0.0.1 ', ' 10.9.9.9 , 10.0.0.2 ', true, {
        trustedProxyHops: 2,
        trustedProxyCidrs: trustedLoopback,
      })
    ).toBe('10.9.9.9');

    const exact32 = 'a'.repeat(32);
    const short31 = 'a'.repeat(31);
    const auth32 = new HttpRequestAuthenticator({ bearerToken: exact32 });
    expect(() => new HttpRequestAuthenticator({ bearerToken: short31 })).toThrow(
      /at least 32 characters/
    );
    expect(auth32.authenticate(`Bearer ${exact32}`)?.principalId).toBe('legacy-bearer-admin');
    expect(auth32.authenticate(`Token ${exact32}`)).toBeNull();
  });

  it('verifies SlidingWindowRateLimiter math, separate read/mut buckets, cutoff, and eviction', () => {
    const limiter = new SlidingWindowRateLimiter({
      windowMs: 1000,
      readLimit: 2,
      mutationLimit: 1,
    });
    expect(limiter.check('c1', false, 5000)).toEqual({
      allowed: true,
      remaining: 1,
      resetAtMs: 6000,
    });
    expect(limiter.check('c1', false, 5100)).toEqual({
      allowed: true,
      remaining: 0,
      resetAtMs: 6100,
    });
    expect(limiter.check('c1', false, 5200)).toEqual({
      allowed: false,
      remaining: 0,
      resetAtMs: 6000,
    });
    expect(limiter.check('c1', true, 5200).allowed).toBe(true);
    expect(limiter.check('c1', true, 5200).allowed).toBe(false);
    expect(limiter.check('c1', false, 6000).allowed).toBe(true);

    const big = new SlidingWindowRateLimiter({
      windowMs: 60_000,
      readLimit: 1,
      mutationLimit: 1,
    });
    for (let i = 0; i < 10_002; i += 1) {
      big.check(`ip-${i}`, false, 1000);
    }
    expect(big.check('ip-0', false, 1000).allowed).toBe(true);
  });
});

describe('Mutation Hardening: normalizers.ts & readonlyGuard.ts', () => {
  it('verifies normalizer boundary parsing, version comparison, and legacy clock formats', () => {
    expect(parseRouterOsBool(' TRUE ')).toBe(true);
    expect(parseRouterOsNumber(' 1,234 ')).toBe(1234);
    expect(parseRouterOsUptimeSeconds('10d9h0m5s')).toBe(10 * 86400 + 9 * 3600 + 5);
    expect(parseRouterOsUptimeSeconds('0s')).toBe(0);

    expect(parseRouterOsVersion(' 7.13 ')).toMatchObject({
      major: 7,
      minor: 13,
      patch: 0,
      prereleaseKind: 'stable',
      prereleaseNum: 0,
    });
    expect(parseRouterOsVersion('7.16.2 ( long-term )')).toMatchObject({
      major: 7,
      minor: 16,
      patch: 2,
      channel: 'long-term',
    });
    expect(parseRouterOsVersion('7')).toBeNull();
    expect(parseRouterOsVersion('7.1.2.3')).toBeNull();
    expect(parseRouterOsVersion('7.ab')).toBeNull();
    expect(parseRouterOsVersion('7.16 (unclosed')).toBeNull();
    expect(parseRouterOsVersion('7.16alpha12')).toMatchObject({
      prereleaseKind: 'alpha',
      prereleaseNum: 12,
    });

    const v6 = parseRouterOsVersion('6.49.10')!;
    const v7160 = parseRouterOsVersion('7.16.0')!;
    const v7162 = parseRouterOsVersion('7.16.2')!;
    const v716rc1 = parseRouterOsVersion('7.16rc1')!;
    const v716rc2 = parseRouterOsVersion('7.16rc2')!;
    expect(compareRouterOsVersions(v6, v7160)).toBe(-1);
    expect(compareRouterOsVersions(v7162, v7160)).toBe(1);
    expect(compareRouterOsVersions(v716rc1, v716rc2)).toBe(-1);

    const legacy = parseRouterOsClock('  jan/01/2026  ', '  23:59:30  ');
    expect(legacy.format).toBe('legacy');
    expect(addSecondsToRouterOsClock(legacy, 60)).toEqual({
      startDate: 'jan/02/2026',
      startTime: '00:00:30',
    });
    expect(() => parseRouterOsClock('xyz/01/2026', '10:00:00')).toThrow(
      "Unsupported RouterOS clock date format: 'xyz/01/2026'"
    );
    expect(() => parseRouterOsClock('2026-01-01', '99:99')).toThrow(
      "Unsupported RouterOS clock time format: '99:99'"
    );
  });

  it('verifies ReadonlyGuardError codes, messages, percent-decoding, and row cap boundaries', () => {
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/%ZZ'), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'Malformed percent-encoding',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/address?x=1'), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'forbidden control or delimiter characters',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('   '), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'non-empty canonical RouterOS path',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip//address'), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'non-empty canonical RouterOS path',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/./address'), {
      name: 'ReadonlyGuardError',
      code: 'PATH_TRAVERSAL',
      msgContains: 'Path traversal segment detected',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/%25252e%25252e/user'), {
      name: 'ReadonlyGuardError',
      code: 'PATH_TRAVERSAL',
      msgContains: 'Path traversal segment detected',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('rest/ip/address'), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'Do not include "rest/" prefix',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/Bad_Path'), {
      name: 'ReadonlyGuardError',
      code: 'INVALID_PATH',
      msgContains: 'does not match strict',
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('user/active'), {
      name: 'ReadonlyGuardError',
      code: 'DENYLISTED_PATH',
      msgContains: "ros_path 'user/active' is blocked",
    });
    expectErrorDetails(() => assertReadonlyPathAllowed('ip/address/add'), {
      name: 'ReadonlyGuardError',
      code: 'MUTATING_VERB_BLOCKED',
      msgContains: 'contains a blocked mutating command',
    });
    expect(assertReadonlyPathAllowed('  /ip/address/  ')).toBe('ip/address');

    expectErrorDetails(() => evaluateHighCardinalityPolicy('ip/route', {}, 10), {
      name: 'ReadonlyGuardError',
      code: 'HIGH_CARDINALITY_FILTERS_REQUIRED',
      msgContains: "High-cardinality table 'ip/route' requires at least one entry in 'filters'",
    });
    expect(evaluateHighCardinalityPolicy('ip/arp', {}, 10)).toMatchObject({
      highCardinality: true,
      effectiveLimit: 10,
      hasFilters: false,
    });
    expect(
      evaluateHighCardinalityPolicy('ip/route', { dst: '0.0.0.0/0' }, 5).defaultProplist?.length
    ).toBeGreaterThan(0);
    expect(evaluateHighCardinalityPolicy('ip/route', { dst: '0.0.0.0/0' }, 5)).toMatchObject({
      highCardinality: true,
      effectiveLimit: 5,
      hasFilters: true,
    });

    expect(applyRowCapAndRedact([{ a: 1 }, { a: 2 }], 2)).toEqual({
      items: [{ a: 1 }, { a: 2 }],
      totalReturned: 2,
      truncated: false,
    });
    expect(applyRowCapAndRedact([{ a: 1 }, { a: 2 }], 1)).toEqual({
      items: [{ a: 1 }],
      totalReturned: 1,
      truncated: true,
    });
    expect(new ReadonlyGuardError('X', 'm')).toBeInstanceOf(ReadonlyGuardError);
  });
});

describe('Mutation Hardening: safeMode.ts', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'sm-mut.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  it('verifies SafeModeError codes and messages across target validation and escaping', () => {
    expect(escapeRouterOsCliValue(42)).toBe('42');
    expectErrorDetails(() => escapeRouterOsCliValue('bad\nline'), {
      name: 'SafeModeError',
      code: 'CLI_INJECTION_BLOCKED',
      msgContains: 'must not contain NUL, CR, LF',
    });
    expectErrorDetails(() => validateMutationTarget('ip/%ZZ', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'Malformed percent-encoding',
    });
    expectErrorDetails(() => validateMutationTarget('ip/address?x=1', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'contains forbidden characters',
    });
    expectErrorDetails(() => validateMutationTarget('ip/address#f', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'contains forbidden characters',
    });
    expectErrorDetails(() => validateMutationTarget('ip\\address', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'contains forbidden characters',
    });
    expectErrorDetails(() => validateMutationTarget('ip/./address', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'PATH_TRAVERSAL',
      msgContains: 'Invalid or traversal segment',
    });
    expectErrorDetails(() => validateMutationTarget('ip//address', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'PATH_TRAVERSAL',
      msgContains: 'Invalid or traversal segment',
    });
    expectErrorDetails(() => validateMutationTarget('ip/rest', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'Omit "rest/" prefix',
    });
    expectErrorDetails(() => validateMutationTarget('user/group', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'DESTRUCTIVE_PATH_BLOCKED',
      msgContains: "Mutation path 'user/group' is permanently blocked",
    });
    expectErrorDetails(() => validateMutationTarget('ip/Bad_Menu', 'PUT', {}), {
      name: 'SafeModeError',
      code: 'INVALID_MUTATION_PATH',
      msgContains: 'Invalid RouterOS menu segment',
    });
    expectErrorDetails(() => validateMutationTarget('ip/address', 'POST', {}), {
      name: 'SafeModeError',
      code: 'INVALID_POST_COMMAND',
      msgContains: 'Bare POST /rest/<menu> is unsupported',
    });
    expectErrorDetails(() => validateMutationTarget('ip/address/set', 'POST', {}), {
      name: 'SafeModeError',
      code: 'MISSING_ITEM_ID',
      msgContains: 'requires payload[".id"]',
    });
    expectErrorDetails(
      () => validateMutationTarget('ip/address/set', 'POST', { '.id': 'not-hex' }),
      {
        name: 'SafeModeError',
        code: 'INVALID_ITEM_ID',
        msgContains: 'must match',
      }
    );
    expectErrorDetails(() => validateMutationTarget('ip/address', 'PATCH', {}), {
      name: 'SafeModeError',
      code: 'MISSING_ITEM_ID',
      msgContains: "UPDATE on 'ip/address' requires a RouterOS .id",
    });
    expect(validateMutationTarget('  ///ip/address/add///  ', 'POST', {})).toMatchObject({
      menuPath: 'ip/address',
      effectiveOp: 'create',
      isSingleton: false,
      restPath: 'ip/address/add',
    });
    expect(validateMutationTarget('ip/address', 'PUT', {})).toMatchObject({
      menuPath: 'ip/address',
      effectiveOp: 'create',
      isSingleton: false,
      restPath: 'ip/address',
    });
    expect(new SafeModeError('E', 'msg', { a: 1 }).details).toEqual({ a: 1 });
  });

  it('verifies rollback script construction errors and comment merging', async () => {
    const { client, clients } = buildMockRegistry(mock, 'sm-mut');
    try {
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'system/logging',
          httpMethod: 'PUT',
          payload: { topics: 'info' },
          shortId: 'ab12cd34',
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'COMMENT_MARKER_UNSUPPORTED',
      });

      const createdWithComment = await prepareRollbackPlan(client, {
        rosPath: 'ip/address',
        httpMethod: 'PUT',
        payload: { address: '10.9.9.1/32', interface: 'bridge', comment: '  NOC  ' },
        shortId: 'ab12cd34',
      });
      expect(createdWithComment.effectivePayload.comment).toBe('NOC [mcp-sm:ab12cd34]');
      expect(createdWithComment.rollbackScript).toContain('[find comment~"mcp-sm:ab12cd34\\\\]"]');

      expectErrorDetails(() => escapeRouterOsCliValue({ nested: true }), {
        name: 'SafeModeError',
        code: 'CLI_INJECTION_BLOCKED',
        msgContains: 'primitive scalars',
      });
      expectErrorDetails(
        () => validateMutationTarget('ip/address/*1', 'PATCH', { '.id': '*2', comment: 'x' }),
        {
          name: 'SafeModeError',
          code: 'CONFLICTING_ITEM_ID',
          msgContains: 'Conflicting RouterOS .id',
        }
      );

      // PATCH strips .id from effectivePayload so RouterOS v7 REST does not reject body
      const patchFromBody = await prepareRollbackPlan(client, {
        rosPath: 'ip/address',
        httpMethod: 'PATCH',
        payload: { '.id': '*1', comment: 'Clean body' },
        shortId: 'ab12cd34',
      });
      expect(patchFromBody.effectivePayload).toEqual({ comment: 'Clean body' });

      // Definitive HTTP 4xx rejection during apply disarms the rollback scheduler
      mock.forcedStatusByPath.set('ip/address/*1', 400);
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'PATCH',
          plan: patchFromBody,
          shortId: 'ab12cd34',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'ROUTEROS_HTTP_ERROR', status: 400 });
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
      mock.forcedStatusByPath.clear();

      // Network blackout DURING apply preserves rollback scheduler & throws SAFE_MODE_ROLLBACK_TRIGGERED
      mock.simulateBlackoutOnPath = 'ip/address/*1';
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'PATCH',
          plan: patchFromBody,
          shortId: 'bb22cc33',
          safemodeSeconds: 45,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
      });
      expect(mock.state.tables['system/scheduler']!.length).toBeGreaterThanOrEqual(1);
      mock.simulateBlackoutOnPath = null;
      mock.state.tables['system/scheduler'] = [];

      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/address/*1',
          httpMethod: 'PATCH',
          payload: { '.id': '*1' },
          shortId: 'ab12cd34',
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'EMPTY_MUTATION_PAYLOAD',
      });

      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ip/address/*1',
          httpMethod: 'PATCH',
          payload: { 'BAD KEY!': 'x' },
          shortId: 'ab12cd34',
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'CLI_INJECTION_BLOCKED',
      });
    } finally {
      await clients.closeAll();
    }
  });
});

describe('Mutation Hardening: cis/evaluator.ts & cveMatcher.ts', () => {
  it('verifies computeCisScore exact math and unknown version fallback', async () => {
    const mk = (id: string, status: CisDirectiveFinding['status']): CisDirectiveFinding => ({
      id,
      category: 'base',
      title: id,
      status,
      reason: 'test',
      remediation: '',
      evidence: [],
    });
    const result = computeCisScore([
      mk('1', 'PASS'),
      mk('2', 'PASS'),
      mk('3', 'WARN'),
      mk('4', 'FAIL'),
      mk('5', 'FAIL_CLOSED'),
      mk('6', 'EXEMPT_CHR'),
      mk('7', 'NOT_APPLICABLE'),
    ]);
    expect(result).toEqual({
      score: 50,
      summary: {
        total: 7,
        applicable: 5,
        passed: 2,
        warned: 1,
        failed: 1,
        fail_closed: 1,
        exempt_or_na: 2,
      },
    });
    expect(computeCisScore([mk('1', 'EXEMPT_CHR')]).score).toBe(100);

    const mock = new MockRouterOsServer({ identity: 'cis-eval.local' });
    await mock.start();
    const { client, clients, inventory } = buildMockRegistry(mock, 'cis-eval');
    try {
      mock.state.singletons['system/resource'] = {
        ...mock.state.singletons['system/resource'],
        version: 123,
      };
      const defaultReport = await runCisAudit(client);
      expect(defaultReport.profile).toBe('all');
      expect(defaultReport.routeros_version).toBe('unknown');
      expect(defaultReport.findings.length).toBe(36);

      const cveRes = await checkFleetCves(inventory, clients, new CveFeedCache(), {
        router_id: 'cis-eval',
        offline_only: true,
      });
      const routers = cveRes.routers as {
        routeros_version: string;
        unanalyzed_cves: unknown[];
      }[];
      expect(routers[0]?.routeros_version).toBe('unknown');
      expect(routers[0]?.unanalyzed_cves.length).toBe(5);
    } finally {
      await clients.closeAll();
      await mock.close();
    }
  });

  it('verifies OFFLINE_ROUTEROS_V7_CVE_SEED catalog, NVD cache TTL boundary, CVSS, and CPE matching', () => {
    expect(OFFLINE_ROUTEROS_V7_CVE_SEED).toEqual([
      {
        cve_id: 'CVE-2023-30799',
        summary:
          'MikroTik RouterOS privilege escalation from admin to super-admin via WinBox/HTTP.',
        cvss_version: '3.1',
        cvss_score: 9.1,
        severity: 'CRITICAL',
        affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.7' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-2023-32154',
        summary:
          'MikroTik RouterOS IPv6 Router Advertisement (RADVD) memory corruption vulnerability.',
        cvss_version: '3.1',
        cvss_score: 7.5,
        severity: 'HIGH',
        affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.9.1' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-2024-54772',
        summary:
          'MikroTik RouterOS WinBox unauthenticated account enumeration via timing/response discrepancy.',
        cvss_version: '3.1',
        cvss_score: 5.3,
        severity: 'MEDIUM',
        affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.18' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-2025-10948',
        summary:
          'MikroTik RouterOS REST API (libjson.so parse_json_element) remote buffer overflow vulnerability.',
        cvss_version: '4.0',
        cvss_score: 7.4,
        severity: 'HIGH',
        affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20.1' }],
        source: 'offline_seed',
      },
      {
        cve_id: 'CVE-2026-39042',
        summary:
          'MikroTik RouterOS IPC (libumsg.so unflatten) integer overflow remote denial of service.',
        cvss_version: '3.1',
        cvss_score: 7.5,
        severity: 'HIGH',
        affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.21.4' }],
        source: 'offline_seed',
      },
    ]);

    const cache = new CveFeedCache();
    cache.set(OFFLINE_ROUTEROS_V7_CVE_SEED, 1_000_000);
    const dayMs = 24 * 60 * 60 * 1000;
    expect(cache.get(1_000_000 + dayMs - 1)).toEqual(OFFLINE_ROUTEROS_V7_CVE_SEED);
    expect(cache.get(1_000_000 + dayMs)).toBeNull();

    expect(extractHighestPriorityCvss({})).toEqual({
      cvss_version: 'unknown',
      cvss_score: null,
      severity: 'UNKNOWN',
    });
    expect(
      extractHighestPriorityCvss({
        cvssMetricV2: [{ cvssData: { baseScore: 6.4 }, baseSeverity: 'medium' }],
      })
    ).toEqual({ cvss_version: '2.0', cvss_score: 6.4, severity: 'MEDIUM' });
    expect(extractHighestPriorityCvss({ cvssMetricV31: [{ cvssData: {} }] })).toEqual({
      cvss_version: '3.1',
      cvss_score: null,
      severity: 'UNKNOWN',
    });

    const parsed = parseNvdV2Response({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-0001',
            descriptions: null,
            metrics: {},
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      null,
                      { criteria: 'cpe:2.3:o:other:os:*', versionStartIncluding: '1.0' },
                      {
                        criteria: 'cpe:2.3:o:mikrotik:routeros:*',
                        versionStartIncluding: '7.14',
                        versionEndIncluding: '7.16',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-0002',
            descriptions: [{ lang: 'es', value: 'solo espanol' }],
            metrics: {},
            configurations: 'not-array',
          },
        },
      ],
    });
    expect(parsed[0]).toMatchObject({
      cve_id: 'CVE-2026-0001',
      summary: 'No description available.',
      source: 'nvd_live',
      affected_ranges: [{ minInclusive: '7.14', maxInclusive: '7.16' }],
    });
    expect(parsed[1]?.summary).toBe('No description available.');
    expect(parsed[1]?.affected_ranges).toEqual([]);

    expect(matchRouterVersionAgainstCves('7.14', parsed).matched_cves.map((c) => c.cve_id)).toEqual(
      ['CVE-2026-0001']
    );
    expect(matchRouterVersionAgainstCves('7.16', parsed).matched_cves.map((c) => c.cve_id)).toEqual(
      ['CVE-2026-0001']
    );
    expect(
      matchRouterVersionAgainstCves('7.21.4', OFFLINE_ROUTEROS_V7_CVE_SEED).matched_cves
    ).toEqual([]);
    expect(
      matchRouterVersionAgainstCves('7.18.2', OFFLINE_ROUTEROS_V7_CVE_SEED).matched_cves.map(
        (c) => c.cve_id
      )
    ).toEqual(['CVE-2025-10948', 'CVE-2026-39042']);
    expect(
      matchRouterVersionAgainstCves('not-a-version', OFFLINE_ROUTEROS_V7_CVE_SEED)
    ).toMatchObject({
      parsed_version: null,
      matched_cves: [],
      unanalyzed_cves: [
        { cve_id: 'CVE-2023-30799', reason: 'UNPARSEABLE_ROUTER_VERSION' },
        { cve_id: 'CVE-2023-32154', reason: 'UNPARSEABLE_ROUTER_VERSION' },
        { cve_id: 'CVE-2024-54772', reason: 'UNPARSEABLE_ROUTER_VERSION' },
        { cve_id: 'CVE-2025-10948', reason: 'UNPARSEABLE_ROUTER_VERSION' },
        { cve_id: 'CVE-2026-39042', reason: 'UNPARSEABLE_ROUTER_VERSION' },
      ],
    });

    // NVD v2.0 vulnerable=false, exact CPE version, and versionStartExcluding
    const advancedNvd = parseNvdV2Response({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-EXACT',
            descriptions: [{ lang: 'en', value: 'Exact CPE match + non-vulnerable platform' }],
            metrics: {},
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: false,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                        versionStartIncluding: '7.0',
                        versionEndExcluding: '7.99',
                      },
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:7.14.2:*:*:*:*:*:*:*',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-STARTEXC',
            descriptions: [{ lang: 'en', value: 'versionStartExcluding check' }],
            metrics: {},
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                        versionStartExcluding: '7.10',
                        versionEndExcluding: '7.14',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    expect(
      matchRouterVersionAgainstCves('7.14.2', advancedNvd).matched_cves.map((c) => c.cve_id)
    ).toEqual(['CVE-2026-EXACT']);
    expect(matchRouterVersionAgainstCves('7.14.3', advancedNvd).matched_cves).toEqual([]);
    expect(matchRouterVersionAgainstCves('7.10', advancedNvd).matched_cves).toEqual([]);
    expect(
      matchRouterVersionAgainstCves('7.10.1', advancedNvd).matched_cves.map((c) => c.cve_id)
    ).toEqual(['CVE-2026-STARTEXC']);
  });
});
