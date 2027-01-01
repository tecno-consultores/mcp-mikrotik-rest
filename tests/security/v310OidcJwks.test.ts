// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Security tests for REQ-318 (SSRF-pinned dynamic OIDC/JWKS key rotation & HttpRequestAuthenticator).

import * as crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import {
  OidcJwksKeyStore,
  validateJwksUrl,
  type JwksFetchFn,
} from '../../src/security/oidcJwks.js';
import { HttpRequestAuthenticator, RbacConfigError } from '../../src/security/rbac.js';
import { ResponseTooLargeError, SsrfGuardError } from '../../src/security/ssrfGuard.js';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signEs256(
  privateKey: crypto.KeyObject,
  kid: string,
  payload: Record<string, unknown>
): string {
  const input = `${b64url({ alg: 'ES256', typ: 'JWT', kid })}.${b64url(payload)}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'ascii'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${sig.toString('base64url')}`;
}

function exportEcJwk(
  publicKey: crypto.KeyObject,
  kid: string,
  extra: Record<string, unknown> = {}
) {
  return {
    ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    kid,
    use: 'sig',
    alg: 'ES256',
    ...extra,
  };
}

describe('REQ-318: OIDC/JWKS SSRF-pinned validation, key rotation, cooldown, and offline fail-closed', () => {
  it('REQ-318 validates JWKS URLs strictly against HTTPS, traversal, userinfo, port, and explicit allowlist', () => {
    const ok = validateJwksUrl('  https://idp.example.com:443/.well-known/jwks.json?v=1#h  ', [
      '  IDP.EXAMPLE.COM  ',
      '   ',
      'bad\nhost',
    ]);
    expect(ok.hostname).toBe('idp.example.com');

    expect(() => validateJwksUrl('', ['idp.example.com'])).toThrow(
      /control characters or backslashes/
    );
    expect(() =>
      validateJwksUrl('https://idp.example.com/\njwks.json', ['idp.example.com'])
    ).toThrow(/control characters or backslashes/);
    expect(() => validateJwksUrl('http://idp.example.com/jwks.json', ['idp.example.com'])).toThrow(
      /must use HTTPS/
    );
    expect(() =>
      validateJwksUrl('https://user@idp.example.com/jwks.json', ['idp.example.com'])
    ).toThrow(/Userinfo is forbidden/);
    expect(() =>
      validateJwksUrl('https://:pass@idp.example.com/jwks.json', ['idp.example.com'])
    ).toThrow(/Userinfo is forbidden/);
    expect(() =>
      validateJwksUrl('https://idp.example.com:8443/jwks.json', ['idp.example.com'])
    ).toThrow(/port 443/);
    expect(() =>
      validateJwksUrl('https://idp.example.com/a/../jwks.json', ['idp.example.com'])
    ).toThrow(/Path traversal/);
    expect(() =>
      validateJwksUrl('https://idp.example.com/./jwks.json', ['idp.example.com'])
    ).toThrow(/Path traversal/);
    expect(() =>
      validateJwksUrl('https://idp.example.com/jwks\\evil', ['idp.example.com'])
    ).toThrow(/control characters or backslashes/);
    expect(() =>
      validateJwksUrl('https://evil.example.com/jwks.json', ['idp.example.com'])
    ).toThrow(/not on the configured allowlist/);
    expect(() => validateJwksUrl('https://idp.example.com/jwks.json', [])).toThrow(
      /not on the configured allowlist/
    );
    expect(() => validateJwksUrl('https://bad\nhost/jwks.json', ['bad\nhost'])).toThrow(
      SsrfGuardError
    );
    expect(() => validateJwksUrl('https://idp.example.com/jwks.json', ['  ', 'bad\nhost'])).toThrow(
      /not on the configured allowlist/
    );
  });

  it('REQ-318 supports dynamic kid rotation, in-flight deduplication, unknown-kid cooldown, and stale-if-error', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    let activeKeys = [exportEcJwk(k1.publicKey, 'kid-1')];
    let fetchCount = 0;
    let failRemote = false;
    let now = 1_770_000_000_000;

    const fetchFn: JwksFetchFn = async () => {
      fetchCount += 1;
      if (failRemote) {
        return { ok: false, status: 503, text: async () => 'unavailable' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ keys: activeKeys }) };
    };

    const store = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 60,
      refreshCooldownMs: 30_000,
      nowMs: () => now,
      fetchFn,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    // Deduplicated concurrent fetch
    const [a, b] = await Promise.all([
      store.resolveKeyObject('kid-1'),
      store.resolveKeyObject('kid-1'),
    ]);
    expect(a).not.toBeNull();
    expect(b).not.toBeNull();
    expect(fetchCount).toBe(1);

    // Unknown kid triggers refresh once, then negative cooldown blocks repeated hammering
    expect(await store.resolveKeyObject('kid-missing')).toBeNull();
    expect(fetchCount).toBe(2);
    expect(await store.resolveKeyObject('kid-missing')).toBeNull();
    expect(fetchCount).toBe(2);

    // Key rotation to kid-2 succeeds on cache miss refresh
    activeKeys = [exportEcJwk(k2.publicKey, 'kid-2')];
    const rotated = await store.resolveKeyObject('kid-2');
    expect(rotated).not.toBeNull();
    expect(fetchCount).toBe(3);

    // Stale-if-error preserves cached kid-2 on transient 503 after TTL expiry
    now += 120_000;
    failRemote = true;
    const staleKey = await store.resolveKeyObject('kid-2');
    expect(staleKey).not.toBeNull();
    expect(fetchCount).toBe(4);
  });

  it('REQ-318 fails closed on offlineMode, non-public DNS, oversized response, and weak/incompatible JWK', async () => {
    const offlineStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      offlineMode: true,
    });
    await expect(offlineStore.resolveKeyObject('kid-1')).rejects.toThrow(SsrfGuardError);

    const ssrfStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      dnsLookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(ssrfStore.resolveKeyObject('kid-1')).rejects.toThrow(SsrfGuardError);

    const bigStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(2048) }),
    });
    await expect(bigStore.resolveKeyObject('kid-1')).rejects.toThrow(ResponseTooLargeError);

    const kEnc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const badUseStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({ keys: [exportEcJwk(kEnc.publicKey, 'k-enc', { use: 'enc' })] }),
      }),
    });
    expect(await badUseStore.resolveKeyObject('k-enc')).toBeNull();
  });

  it('REQ-318 integrates dynamic JWKS into HttpRequestAuthenticator.authenticateAsync and parseRuntimeEnv', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nowMs = 1_770_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const token = signEs256(k1.privateKey, 'rot-1', {
      iss: 'https://idp.example.com',
      aud: 'mcp-mikrotik',
      sub: 'noc-jwks-user',
      mcp_role: 'secops',
      scope: 'mikrotik:read mikrotik:audit',
      exp: nowSec + 300,
    });

    const auth = new HttpRequestAuthenticator({
      jwtJwksUrl: 'https://idp.example.com/jwks.json',
      jwtJwksAllowedHosts: ['idp.example.com'],
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-mikrotik',
      jwtJwksAlg: 'ES256',
      nowMs: () => nowMs,
      jwksDnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      jwksFetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'rot-1')] }),
      }),
    });
    expect(auth.isConfigured).toBe(true);
    expect(auth.hasJwksVerifier).toBe(true);
    const principal = await auth.authenticateAsync(`Bearer ${token}`, nowMs);
    expect(principal?.principalId).toBe('noc-jwks-user');
    expect(principal?.authMethod).toBe('jwt_jwks');
    expect(principal?.role).toBe('secops');
    expect(auth.getOAuthProtectedResourceMetadata('https://mcp.example.com/mcp')).toMatchObject({
      authorization_servers: ['https://idp.example.com'],
      resource_signing_alg_values_supported: ['ES256'],
    });

    expect(
      () =>
        new HttpRequestAuthenticator({
          jwtJwksUrl: 'https://idp.example.com/jwks.json',
          jwtIssuer: 'https://idp.example.com',
          jwtAudience: 'mcp-mikrotik',
        })
    ).toThrow(RbacConfigError);

    const envCfg = parseRuntimeEnv({
      MCP_HTTP_JWT_JWKS_URL: 'https://idp.example.com/jwks.json',
      MCP_HTTP_JWT_JWKS_ALLOWED_HOSTS: 'idp.example.com,auth.example.com',
      MCP_HTTP_JWT_JWKS_TTL_SECONDS: '120',
      MCP_HTTP_JWT_JWKS_ALG: 'RS256',
    });
    expect(envCfg.http.jwtJwksUrl).toBe('https://idp.example.com/jwks.json');
    expect(envCfg.http.jwtJwksAllowedHosts).toEqual(['idp.example.com', 'auth.example.com']);
    expect(envCfg.http.jwtJwksTtlSeconds).toBe(120);
    expect(envCfg.http.jwtJwksAlg).toBe('RS256');

    expect(() => parseRuntimeEnv({ MCP_HTTP_JWT_JWKS_ALG: 'HS256' })).toThrow(
      ConfigValidationError
    );
    expect(() => parseRuntimeEnv({ MCP_HTTP_JWT_JWKS_TTL_SECONDS: '99999' })).toThrow(
      ConfigValidationError
    );
  });

  it('REQ-318 covers URL edge cases, RS256/weak keys, ReadableStream caps, IPv6 loopback, and cooldown eviction', async () => {
    expect(validateJwksUrl('https://idp.example.com', ['idp.example.com']).pathname).toBe('/');
    expect(
      validateJwksUrl('https://idp.example.com:8443/jwks.json', ['idp.example.com'], true).port
    ).toBe('8443');
    expect(() =>
      validateJwksUrl('https://idp.example.com/%E0%A4%A/jwks.json', ['idp.example.com'])
    ).toThrow(SsrfGuardError);
    expect(() =>
      validateJwksUrl('https://idp.example.com/%5Cjwks.json', ['idp.example.com'])
    ).toThrow(SsrfGuardError);
    expect(() => validateJwksUrl('not-a-url', ['idp.example.com'])).toThrow(SsrfGuardError);
    expect(() => validateJwksUrl('https://[::1', ['idp.example.com'])).toThrow(SsrfGuardError);

    // RS256 strong key + single-key without kid + ReadableStream body
    const rsaKey = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaJwk = {
      ...(rsaKey.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'rsa-1',
      use: 'sig',
      alg: 'RS256',
    };
    const makeStream = (payload: string) =>
      new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(new TextEncoder().encode(payload));
          ctrl.close();
        },
      });
    let streamPayload = JSON.stringify({ keys: [rsaJwk] });
    const rsaStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      expectedAlg: 'RS256',
      allowLoopbackForTest: true,
      maxResponseBytes: 4096,
      dnsLookupFn: async () => [{ address: '::1' }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        body: makeStream(streamPayload),
        text: async () => streamPayload,
      }),
    });
    expect(await rsaStore.resolveKeyObject()).not.toBeNull();

    // Oversized ReadableStream rejects with ResponseTooLargeError
    streamPayload = 'x'.repeat(8192);
    const oversizedStreamStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        body: makeStream(streamPayload),
        text: async () => streamPayload,
      }),
    });
    await expect(oversizedStreamStore.resolveKeyObject('k')).rejects.toThrow(ResponseTooLargeError);

    // Empty DNS records -> SsrfGuardError
    const emptyDnsStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      dnsLookupFn: async () => [],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(emptyDnsStore.resolveKeyObject('k')).rejects.toThrow(SsrfGuardError);

    // Weak EC curve (P-384), mismatched alg, malformed JWK, non-object JSON, multi-key without kid
    const weakEc = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const goodEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const bodyText = JSON.stringify({
      keys: [
        exportEcJwk(weakEc.publicKey, 'weak-ec'),
        exportEcJwk(goodEc.publicKey, 'wrong-alg', { alg: 'RS256' }),
        { kid: 'malformed', kty: 'EC', use: 'sig', alg: 'ES256' },
        exportEcJwk(goodEc.publicKey, 'good-1'),
      ],
    });
    let now = 1_770_000_000_000;
    let shouldThrowNetwork = false;
    const edgeStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      cacheTtlSeconds: 10,
      refreshCooldownMs: 5_000,
      nowMs: () => now,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => {
        if (shouldThrowNetwork) {
          throw new Error('ECONNRESET');
        }
        return { ok: true, status: 200, text: async () => bodyText };
      },
    });
    expect(await edgeStore.resolveKeyObject('weak-ec')).toBeNull();
    expect(await edgeStore.resolveKeyObject('wrong-alg')).toBeNull();
    expect(await edgeStore.resolveKeyObject('malformed')).toBeNull();
    expect(await edgeStore.resolveKeyObject()).toBeNull();
    expect(await edgeStore.resolveKeyObject('good-1')).not.toBeNull();

    // Evict unknownKidCooldown past 64 entries and expire cooldown
    for (let i = 0; i < 66; i += 1) {
      expect(await edgeStore.resolveKeyObject(`miss-${i}`)).toBeNull();
    }
    now += 6_000;
    expect(await edgeStore.resolveKeyObject('miss-65')).toBeNull();

    // Transient network throw after TTL falls back to stale cache, then failure cooldown blocks immediate retry
    now += 20_000;
    shouldThrowNetwork = true;
    expect(await edgeStore.resolveKeyObject('good-1')).not.toBeNull();
    expect(await edgeStore.resolveKeyObject('good-1')).not.toBeNull();
    expect(await edgeStore.resolveKeyObject('fresh-miss')).toBeNull();

    // Non-object JSON ("null") parses to empty keys safely
    const nullJsonStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'null' }),
    });
    expect(await nullJsonStore.resolveKeyObject('any')).toBeNull();
  });

  it('REQ-318 enforces exact byte/TTL/cooldown/stale boundaries, RSA-1024 rejection, mixed DNS block, and fetch redirect:error', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk1 = exportEcJwk(k1.publicKey, 'b-1');
    const seenInits: { redirect: string; aborted: boolean }[] = [];
    let now = 1_770_000_000_000;
    let fetches = 0;
    let dnsRecords: { address: string; family?: number }[] = [
      { address: '93.184.216.34', family: 4 },
    ];
    let mode: 'ok' | 'http500' | 'oversize' | 'emptyKeys' | 'ssrf' = 'ok';
    const exact1024 = JSON.stringify({ keys: [jwk1] });
    const padded1024 = exact1024.padEnd(1024, ' ');

    const store = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      cacheTtlSeconds: 0, // clamps to 1s
      refreshCooldownMs: 1_000,
      staleIfErrorMs: 5_000,
      maxResponseBytes: 100, // clamps to 1024
      timeoutMs: 10, // clamps to 250
      nowMs: () => now,
      dnsLookupFn: async () => dnsRecords,
      fetchFn: async (_url, init) => {
        fetches += 1;
        seenInits.push({ redirect: init.redirect, aborted: init.signal.aborted });
        if (mode === 'http500') {
          return { ok: false, status: 500, text: async () => 'err' };
        }
        if (mode === 'oversize') {
          return { ok: true, status: 200, text: async () => ' '.repeat(1025) };
        }
        if (mode === 'emptyKeys') {
          return { ok: true, status: 200, text: async () => '{"keys":[]}' };
        }
        return { ok: true, status: 200, text: async () => padded1024 };
      },
    });

    // Exact 1024-byte text passes (clamped minResponseBytes=1024) & redirect:'error' verified
    expect(await store.resolveKeyObject('b-1')).not.toBeNull();
    expect(seenInits[0]).toEqual({ redirect: 'error', aborted: false });
    expect(fetches).toBe(1);

    // Exact TTL boundary: now === expiresAtMs (1000ms) MUST trigger refresh
    now += 1_000;
    expect(await store.resolveKeyObject('b-1')).not.toBeNull();
    expect(fetches).toBe(2);

    // Empty compatible keys falls back to stale cache and activates cooldown
    now += 1_000;
    mode = 'emptyKeys';
    expect(await store.resolveKeyObject('b-1')).not.toBeNull();
    expect(fetches).toBe(3);

    // During failure cooldown (< 1000ms), no remote fetch is attempted
    now += 500;
    expect(await store.resolveKeyObject('b-1')).not.toBeNull();
    expect(fetches).toBe(3);

    // Exact failure cooldown boundary (1000ms elapsed) allows retry
    now += 500;
    mode = 'oversize';
    await expect(store.resolveKeyObject('b-1')).rejects.toThrow(ResponseTooLargeError);
    expect(fetches).toBe(4);

    // Security block (SSRF / mixed public+private DNS) MUST NOT fall back to stale cache
    now += 1_000;
    dnsRecords = [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.1', family: 4 },
    ];
    mode = 'ok';
    await expect(store.resolveKeyObject('b-1')).rejects.toThrow(/blocked non-public IP/);

    // Past staleUntilMs (1000 + 5000 = 6000ms from last commit at t+1000 -> t+7000) returns null on 500
    dnsRecords = [{ address: '93.184.216.34', family: 4 }];
    mode = 'http500';
    now += 10_000;
    expect(await store.resolveKeyObject('b-1')).toBeNull();

    // Weak RSA 1024-bit and EC key under RS256 expectedAlg are rejected
    // eslint-disable-next-line sonarjs/no-weak-keys -- Intentional weak 1024-bit RSA fixture to verify REQ-318 rejects <2048-bit JWKs
    const weakRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
    const weakRsaJwk = {
      ...(weakRsa.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
      kid: 'rsa-weak',
      use: 'sig',
      alg: 'RS256',
    };
    const ecAsRsaJwk = exportEcJwk(k1.publicKey, 'ec-under-rsa', { alg: 'RS256' });
    const rs256Store = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      expectedAlg: 'RS256',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [weakRsaJwk, ecAsRsaJwk] }),
      }),
    });
    expect(await rs256Store.resolveKeyObject('rsa-weak')).toBeNull();
    expect(await rs256Store.resolveKeyObject('ec-under-rsa')).toBeNull();

    // Loopback 127.0.0.1 rejected when allowLoopbackForTest=false, accepted when true, 10.0.0.1 always rejected
    const denyLb = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => exact1024 }),
    });
    await expect(denyLb.resolveKeyObject('b-1')).rejects.toThrow(/blocked non-public IP/);

    const allowLb = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      allowLoopbackForTest: true,
      dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => exact1024 }),
    });
    expect(await allowLb.resolveKeyObject('b-1')).not.toBeNull();

    const denyPrivEvenWithLb = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      allowLoopbackForTest: true,
      dnsLookupFn: async () => [{ address: '10.0.0.1', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => exact1024 }),
    });
    await expect(denyPrivEvenWithLb.resolveKeyObject('b-1')).rejects.toThrow(
      /blocked non-public IP/
    );

    // Offline mode error text contains OFFLINE_MODE_ACTIVE
    const offStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      offlineMode: true,
    });
    await expect(offStore.resolveKeyObject('b-1')).rejects.toThrow(/OFFLINE_MODE_ACTIVE/);

    // Exact ReadableStream 1024-byte cap succeeds
    const exactStream = new ReadableStream<Uint8Array>({
      start(ctrl) {
        ctrl.enqueue(new TextEncoder().encode(padded1024));
        ctrl.close();
      },
    });
    const streamOkStore = new OidcJwksKeyStore({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-mikrotik',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        body: exactStream,
        text: async () => '',
      }),
    });
    expect(await streamOkStore.resolveKeyObject('b-1')).not.toBeNull();
  });
});
