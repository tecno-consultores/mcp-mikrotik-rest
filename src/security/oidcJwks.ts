// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as net from 'node:net';
import { fetch as undiciFetch, type Dispatcher } from 'undici';
import { isPublicRoutableIp } from './ipCidr.js';
import { hasControlCharacters } from './redactor.js';
import { createPinnedDnsAgent, ResponseTooLargeError, SsrfGuardError } from './ssrfGuard.js';

export type JwksSupportedAlg = 'ES256' | 'RS256';

export interface JwksFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly body?: ReadableStream<Uint8Array> | null;
  readonly text: () => Promise<string>;
}

export type JwksFetchFn = (
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect: 'error';
    readonly dispatcher?: Dispatcher;
  }
) => Promise<JwksFetchResponse>;

export type JwksDnsLookupFn = (
  hostname: string
) => Promise<readonly { readonly address: string; readonly family?: number }[]>;

export interface OidcJwksOptions {
  readonly jwksUrl: string;
  readonly allowedHosts: readonly string[];
  readonly issuer: string;
  readonly audience: string;
  readonly expectedAlg?: JwksSupportedAlg;
  readonly offlineMode?: boolean;
  readonly allowNonStandardPort?: boolean;
  readonly allowLoopbackForTest?: boolean;
  readonly cacheTtlSeconds?: number;
  readonly refreshCooldownMs?: number;
  readonly staleIfErrorMs?: number;
  readonly maxResponseBytes?: number;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly fetchFn?: JwksFetchFn;
  readonly dnsLookupFn?: JwksDnsLookupFn;
}

export interface JwkKeyEntry {
  readonly kid?: string;
  readonly kty?: string;
  readonly use?: string;
  readonly alg?: string;
  readonly [key: string]: unknown;
}

interface CachedJwks {
  readonly expiresAtMs: number;
  readonly staleUntilMs: number;
  readonly keys: readonly JwkKeyEntry[];
}

const MAX_CACHE_TTL_SECONDS = 3600;
const DEFAULT_CACHE_TTL_SECONDS = 300;
const DEFAULT_REFRESH_COOLDOWN_MS = 30_000;
const DEFAULT_STALE_IF_ERROR_MS = 15 * 60_000;
const DEFAULT_MAX_JWKS_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_UNKNOWN_KID_ENTRIES = 64;
const MIN_RSA_MODULUS_BITS = 2048;
const ALLOWED_EC_CURVES: ReadonlySet<string> = new Set(['prime256v1', 'P-256', 'secp256r1']);

function defaultJwksFetch(
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect: 'error';
    readonly dispatcher?: Dispatcher;
  }
): Promise<JwksFetchResponse> {
  return undiciFetch(url, {
    method: 'GET',
    redirect: init.redirect,
    signal: init.signal,
    ...(init.dispatcher ? { dispatcher: init.dispatcher } : {}),
  });
}

function defaultDnsLookup(
  hostname: string
): Promise<readonly { readonly address: string; readonly family: number }[]> {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function normalizeAllowedHosts(raw: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const host of raw) {
    const clean = host.trim().toLowerCase();
    if (clean.length > 0 && !hasControlCharacters(clean)) {
      out.add(clean);
    }
  }
  return out;
}

function assertCleanUrlInput(rawUrl: string): void {
  if (rawUrl.length === 0 || hasControlCharacters(rawUrl) || rawUrl.includes('\\')) {
    throw new SsrfGuardError('OIDC JWKS URL contains forbidden control characters or backslashes.');
  }
}

function assertNoPathTraversal(pathname: string): void {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname).normalize('NFKC');
  } catch {
    throw new SsrfGuardError('Malformed percent-encoding in OIDC JWKS URL.');
  }
  if (decoded.includes('\\') || hasControlCharacters(decoded)) {
    throw new SsrfGuardError('OIDC JWKS URL path contains forbidden characters.');
  }
  if (decoded.split('/').some((seg) => seg === '.' || seg === '..')) {
    throw new SsrfGuardError('Path traversal detected in OIDC JWKS URL.');
  }
}

function extractRawUrlPath(rawUrl: string): string {
  const schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd === -1) {
    return rawUrl;
  }
  const pathStart = rawUrl.indexOf('/', schemeEnd + 3);
  if (pathStart === -1) {
    return '/';
  }
  return rawUrl.slice(pathStart).split(/[?#]/, 1)[0] ?? '/';
}

function parseJwksHttpsUrl(trimmed: string): URL {
  try {
    return new URL(trimmed);
  } catch {
    throw new SsrfGuardError('Invalid OIDC JWKS URL.');
  }
}

function assertJwksPort(parsed: URL, allowNonStandardPort: boolean): void {
  if (allowNonStandardPort || parsed.port === '' || parsed.port === '443') {
    return;
  }
  throw new SsrfGuardError('Only standard HTTPS port 443 is permitted for OIDC JWKS URLs.');
}

function assertJwksSchemeAndUserinfo(parsed: URL): void {
  if (parsed.protocol !== 'https:') {
    throw new SsrfGuardError('OIDC JWKS URL must use HTTPS.');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfGuardError('Userinfo is forbidden in OIDC JWKS URLs.');
  }
}

function assertJwksHostAllowed(parsed: URL, allowedHosts: readonly string[]): void {
  const allowset = normalizeAllowedHosts(allowedHosts);
  const host = parsed.hostname.toLowerCase();
  if (allowset.size === 0 || !allowset.has(host)) {
    throw new SsrfGuardError(`OIDC JWKS host '${host}' is not on the configured allowlist.`);
  }
}

export function validateJwksUrl(
  rawUrl: string,
  allowedHosts: readonly string[],
  allowNonStandardPort: boolean = false
): URL {
  const trimmed = rawUrl.trim();
  assertCleanUrlInput(trimmed);
  assertNoPathTraversal(extractRawUrlPath(trimmed));
  const parsed = parseJwksHttpsUrl(trimmed);
  assertJwksSchemeAndUserinfo(parsed);
  assertJwksPort(parsed, allowNonStandardPort);
  assertNoPathTraversal(parsed.pathname);
  assertJwksHostAllowed(parsed, allowedHosts);
  return parsed;
}

function isStrongEcKey(key: crypto.KeyObject): boolean {
  const curve = key.asymmetricKeyDetails?.namedCurve ?? '';
  return key.asymmetricKeyType === 'ec' && ALLOWED_EC_CURVES.has(curve);
}

function isStrongRsaKey(key: crypto.KeyObject): boolean {
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  return key.asymmetricKeyType === 'rsa' && bits >= MIN_RSA_MODULUS_BITS;
}

function isStrongJwksPublicKey(key: crypto.KeyObject, expectedAlg: JwksSupportedAlg): boolean {
  return expectedAlg === 'ES256' ? isStrongEcKey(key) : isStrongRsaKey(key);
}

function isJwkCompatible(jwk: JwkKeyEntry, expectedAlg: JwksSupportedAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== expectedAlg) {
    return false;
  }
  return true;
}

function toVerifiedKeyObject(
  jwk: JwkKeyEntry,
  expectedAlg: JwksSupportedAlg
): crypto.KeyObject | null {
  if (!isJwkCompatible(jwk, expectedAlg)) {
    return null;
  }
  try {
    const key = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    return isStrongJwksPublicKey(key, expectedAlg) ? key : null;
  } catch {
    return null;
  }
}

function selectJwkByKid(keys: readonly JwkKeyEntry[], kid?: string): JwkKeyEntry | null {
  if (kid !== undefined) {
    return keys.find((k) => k.kid === kid) ?? null;
  }
  return keys.length === 1 ? (keys[0] ?? null) : null;
}

function parseJwksJson(raw: string): readonly JwkKeyEntry[] {
  const parsed: unknown = JSON.parse(raw);
  if (parsed === null || typeof parsed !== 'object') {
    return [];
  }
  const keys = (parsed as Record<string, unknown>).keys;
  return Array.isArray(keys) ? (keys as JwkKeyEntry[]) : [];
}

async function readStreamWithinCap(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  const iterable = body as unknown as AsyncIterable<Uint8Array>;
  for await (const chunk of iterable) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      controller.abort();
      throw new ResponseTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJwksBoundedText(
  res: JwksFetchResponse,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (res.body !== undefined && res.body !== null) {
    return readStreamWithinCap(res.body, maxBytes, controller);
  }
  const raw = await res.text();
  if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
    throw new ResponseTooLargeError(maxBytes);
  }
  return raw;
}

function isLoopbackAddress(address: string): boolean {
  return address === '127.0.0.1' || address === '::1';
}

function toPinnedRecord(record: { readonly address: string; readonly family?: number }) {
  const family: 4 | 6 = record.family === 6 || net.isIPv6(record.address) ? 6 : 4;
  return { address: record.address, family };
}

async function resolvePinnedJwksRecords(
  hostname: string,
  lookupFn: JwksDnsLookupFn,
  allowLoopbackForTest: boolean
): Promise<readonly { readonly address: string; readonly family: 4 | 6 }[]> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  const records = await lookupFn(cleanHost);
  if (records.length === 0) {
    throw new SsrfGuardError(`DNS returned no records for OIDC JWKS host '${cleanHost}'.`);
  }
  const allAllowed = records.every(
    (r) => isPublicRoutableIp(r.address) || (allowLoopbackForTest && isLoopbackAddress(r.address))
  );
  if (!allAllowed) {
    throw new SsrfGuardError(
      `OIDC JWKS host '${cleanHost}' resolved to a blocked non-public IP address.`
    );
  }
  return records.map(toPinnedRecord);
}

function clampTtlMs(rawSeconds?: number): number {
  const sec = rawSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
  return Math.min(Math.max(1, Math.trunc(sec)), MAX_CACHE_TTL_SECONDS) * 1000;
}

export class OidcJwksKeyStore {
  private readonly parsedUrl: URL;
  private readonly expectedAlg: JwksSupportedAlg;
  private readonly offlineMode: boolean;
  private readonly allowLoopbackForTest: boolean;
  private readonly cacheTtlMs: number;
  private readonly refreshCooldownMs: number;
  private readonly staleIfErrorMs: number;
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: JwksFetchFn;
  private readonly dnsLookupFn: JwksDnsLookupFn;
  private readonly usesDefaultFetch: boolean;
  readonly issuer: string;
  readonly audience: string;
  private cache: CachedJwks | null = null;
  private inFlightFetch: Promise<readonly JwkKeyEntry[]> | null = null;
  private lastFailureMs = -Infinity;
  private readonly unknownKidCooldown = new Map<string, number>();

  constructor(options: OidcJwksOptions) {
    this.parsedUrl = validateJwksUrl(
      options.jwksUrl,
      options.allowedHosts,
      options.allowNonStandardPort === true
    );
    this.issuer = options.issuer;
    this.audience = options.audience;
    this.expectedAlg = options.expectedAlg ?? 'ES256';
    this.offlineMode = options.offlineMode === true;
    this.allowLoopbackForTest = options.allowLoopbackForTest === true;
    this.cacheTtlMs = clampTtlMs(options.cacheTtlSeconds);
    const bounds = resolveJwksBounds(options);
    this.refreshCooldownMs = bounds.refreshCooldownMs;
    this.staleIfErrorMs = bounds.staleIfErrorMs;
    this.maxResponseBytes = bounds.maxResponseBytes;
    this.timeoutMs = bounds.timeoutMs;
    this.nowMs = options.nowMs ?? Date.now;
    this.usesDefaultFetch = options.fetchFn === undefined;
    this.fetchFn = options.fetchFn ?? defaultJwksFetch;
    this.dnsLookupFn = options.dnsLookupFn ?? defaultDnsLookup;
  }

  get algorithm(): JwksSupportedAlg {
    return this.expectedAlg;
  }

  private getUsableStaleKeys(): readonly JwkKeyEntry[] {
    return this.cache !== null && this.nowMs() <= this.cache.staleUntilMs ? this.cache.keys : [];
  }

  private isInFailureCooldown(): boolean {
    return this.nowMs() - this.lastFailureMs < this.refreshCooldownMs;
  }

  private isKidInCooldown(kid: string): boolean {
    const failedAt = this.unknownKidCooldown.get(kid);
    if (failedAt === undefined) {
      return false;
    }
    if (this.nowMs() - failedAt < this.refreshCooldownMs) {
      return true;
    }
    this.unknownKidCooldown.delete(kid);
    return false;
  }

  private recordUnknownKid(kid: string): void {
    if (this.unknownKidCooldown.size >= MAX_UNKNOWN_KID_ENTRIES) {
      const oldest = this.unknownKidCooldown.keys().next().value;
      if (oldest !== undefined) {
        this.unknownKidCooldown.delete(oldest);
      }
    }
    this.unknownKidCooldown.set(kid, this.nowMs());
  }

  private commitKeys(keys: readonly JwkKeyEntry[]): readonly JwkKeyEntry[] {
    const usable = keys.filter((k) => isJwkCompatible(k, this.expectedAlg));
    if (usable.length === 0) {
      this.lastFailureMs = this.nowMs();
      return this.getUsableStaleKeys();
    }
    const now = this.nowMs();
    this.cache = {
      expiresAtMs: now + this.cacheTtlMs,
      staleUntilMs: now + this.cacheTtlMs + this.staleIfErrorMs,
      keys: usable,
    };
    return usable;
  }

  private handleFetchFailure(err: unknown): readonly JwkKeyEntry[] {
    this.lastFailureMs = this.nowMs();
    const isSecurityBlock = err instanceof SsrfGuardError || err instanceof ResponseTooLargeError;
    const stale = this.getUsableStaleKeys();
    if (!isSecurityBlock && stale.length > 0) {
      return stale;
    }
    throw err;
  }

  private async invokePinnedFetch(
    signal: AbortSignal,
    records: readonly { readonly address: string; readonly family: 4 | 6 }[]
  ): Promise<JwksFetchResponse> {
    if (!this.usesDefaultFetch) {
      return this.fetchFn(this.parsedUrl.toString(), { signal, redirect: 'error' });
    }
    const dispatcher = createPinnedDnsAgent(records);
    try {
      return await this.fetchFn(this.parsedUrl.toString(), {
        signal,
        redirect: 'error',
        dispatcher,
      });
    } finally {
      void dispatcher.close().catch(() => undefined);
    }
  }

  private async downloadKeys(): Promise<readonly JwkKeyEntry[]> {
    if (this.offlineMode) {
      throw new SsrfGuardError('OFFLINE_MODE_ACTIVE: Remote OIDC JWKS fetch disabled offline.');
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const records = await resolvePinnedJwksRecords(
        this.parsedUrl.hostname,
        this.dnsLookupFn,
        this.allowLoopbackForTest
      );
      const res = await this.invokePinnedFetch(controller.signal, records);
      if (!res.ok) {
        this.lastFailureMs = this.nowMs();
        return this.getUsableStaleKeys();
      }
      const raw = await readJwksBoundedText(res, this.maxResponseBytes, controller);
      return this.commitKeys(parseJwksJson(raw));
    } catch (err) {
      return this.handleFetchFailure(err);
    } finally {
      clearTimeout(timer);
    }
  }

  private fetchRemoteKeysDeduped(): Promise<readonly JwkKeyEntry[]> {
    if (this.inFlightFetch !== null) {
      return this.inFlightFetch;
    }
    const task = this.downloadKeys().finally(() => {
      this.inFlightFetch = null;
    });
    this.inFlightFetch = task;
    return task;
  }

  private async loadKeys(): Promise<{
    readonly keys: readonly JwkKeyEntry[];
    readonly fromCache: boolean;
  }> {
    if (this.cache !== null && this.nowMs() < this.cache.expiresAtMs) {
      return { keys: this.cache.keys, fromCache: true };
    }
    if (this.isInFailureCooldown()) {
      return { keys: this.getUsableStaleKeys(), fromCache: true };
    }
    return { keys: await this.fetchRemoteKeysDeduped(), fromCache: false };
  }

  private async refreshForUnknownKid(kid: string): Promise<JwkKeyEntry | null> {
    if (this.isInFailureCooldown() || this.isKidInCooldown(kid)) {
      return selectJwkByKid(this.getUsableStaleKeys(), kid);
    }
    const keys = await this.fetchRemoteKeysDeduped();
    const match = selectJwkByKid(keys, kid);
    if (match === null) {
      this.recordUnknownKid(kid);
    }
    return match;
  }

  private async resolveMissingKid(kid: string, fromCache: boolean): Promise<JwkKeyEntry | null> {
    if (fromCache) {
      return this.refreshForUnknownKid(kid);
    }
    this.recordUnknownKid(kid);
    return null;
  }

  async resolveKeyObject(kid?: string): Promise<crypto.KeyObject | null> {
    const loaded = await this.loadKeys();
    let match = selectJwkByKid(loaded.keys, kid);
    if (match === null && kid !== undefined) {
      match = await this.resolveMissingKid(kid, loaded.fromCache);
    }
    return match === null ? null : toVerifiedKeyObject(match, this.expectedAlg);
  }
}

function resolveJwksBounds(options: OidcJwksOptions): {
  readonly refreshCooldownMs: number;
  readonly staleIfErrorMs: number;
  readonly maxResponseBytes: number;
  readonly timeoutMs: number;
} {
  return {
    refreshCooldownMs: Math.max(0, options.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS),
    staleIfErrorMs: Math.max(0, options.staleIfErrorMs ?? DEFAULT_STALE_IF_ERROR_MS),
    maxResponseBytes: Math.max(1024, options.maxResponseBytes ?? DEFAULT_MAX_JWKS_BYTES),
    timeoutMs: Math.max(250, options.timeoutMs ?? DEFAULT_TIMEOUT_MS),
  };
}
