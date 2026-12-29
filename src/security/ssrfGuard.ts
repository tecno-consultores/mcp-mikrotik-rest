// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns';
import { createRequire } from 'node:module';
import * as net from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import { isPublicRoutableIp } from './ipCidr.js';
import { hasControlCharacters } from './redactor.js';

const requirePkg = createRequire(import.meta.url);
const pkgJson = requirePkg('../../package.json') as { readonly version?: unknown };
const PKG_VERSION =
  typeof pkgJson.version === 'string' && pkgJson.version.trim() !== ''
    ? pkgJson.version.trim()
    : '0.0.0';
const DEFAULT_USER_AGENT = `mcp-mikrotik-rest/${PKG_VERSION}`;

export const MIKROTIK_DOCS_ORIGIN = 'https://manual.mikrotik.com';
export const MIKROTIK_LLMS_TXT_URL = 'https://manual.mikrotik.com/llms.txt';
export const NVD_CVE_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const NPM_REGISTRY_ORIGIN = 'https://registry.npmjs.org';
export const NPM_PACKAGE_LATEST_PATH = '/@sinfallas/mcp-mikrotik-rest/latest';
export const NPM_PACKAGE_LATEST_URL = `${NPM_REGISTRY_ORIGIN}${NPM_PACKAGE_LATEST_PATH}`;
export const MAX_NPM_REGISTRY_BYTES = 64 * 1024;

const DEFAULT_EXTERNAL_TIMEOUT_MS = 10_000;
const DEFAULT_EXTERNAL_MAX_BYTES = 1024 * 1024;

export class SsrfGuardError extends Error {
  readonly code = 'SSRF_BLOCKED';
  constructor(message: string) {
    super(message);
    this.name = 'SsrfGuardError';
  }
}

export class ResponseTooLargeError extends Error {
  readonly code = 'RESPONSE_TOO_LARGE';
  constructor(maxBytes: number) {
    super(`Response exceeded maximum allowed size of ${maxBytes} bytes.`);
    this.name = 'ResponseTooLargeError';
  }
}

function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new SsrfGuardError('Malformed percent-encoding in external URL.');
  }
}

function decodeUpToThreeTimes(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodeOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function assertCleanInput(raw: string): void {
  if (raw.length === 0 || hasControlCharacters(raw) || raw.includes('\\')) {
    throw new SsrfGuardError('External URL contains forbidden control characters or backslashes.');
  }
}

function assertNoTraversal(pathname: string): void {
  const decoded = decodeUpToThreeTimes(pathname).normalize('NFKC');
  if (decoded.includes('\\') || hasControlCharacters(decoded)) {
    throw new SsrfGuardError('External URL path contains forbidden characters.');
  }
  const segments = decoded.split('/');
  if (segments.some((seg) => seg === '.' || seg === '..')) {
    throw new SsrfGuardError('Path traversal detected in external URL.');
  }
}

function assertNoCredentialsOrNonDefaultPort(parsed: URL): void {
  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfGuardError('Userinfo is forbidden in external URLs.');
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    throw new SsrfGuardError('Only standard HTTPS port 443 is permitted.');
  }
}

function assertSafeHttpsHost(parsed: URL, allowedHost: string): void {
  if (parsed.protocol !== 'https:') {
    throw new SsrfGuardError('Only HTTPS protocol is permitted for external requests.');
  }
  assertNoCredentialsOrNonDefaultPort(parsed);
  const host = parsed.hostname.toLowerCase();
  if (net.isIP(host) !== 0 || host !== allowedHost) {
    throw new SsrfGuardError(`Host '${host}' is not on the external allowlist.`);
  }
}

function buildDocsCandidateUrl(docPathOrUrl: string): string {
  const trimmed = docPathOrUrl.trim();
  assertCleanInput(trimmed);
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    return trimmed;
  }
  let cleanRel = trimmed;
  while (cleanRel.startsWith('/')) {
    cleanRel = cleanRel.slice(1);
  }
  return `${MIKROTIK_DOCS_ORIGIN}/${cleanRel}`;
}

function parseUrlOrThrow(candidate: string, label: string): URL {
  try {
    return new URL(candidate);
  } catch {
    throw new SsrfGuardError(`Invalid ${label}.`);
  }
}

function extractRawPathBeforeNormalization(candidate: string): string {
  const schemeIdx = candidate.indexOf('://');
  if (schemeIdx === -1) {
    return candidate.split(/[?#]/, 1)[0] ?? candidate;
  }
  const pathStart = candidate.indexOf('/', schemeIdx + 3);
  if (pathStart === -1) {
    return '/';
  }
  return candidate.slice(pathStart).split(/[?#]/, 1)[0] ?? '/';
}

export function assertAllowedDocsUrl(docPathOrUrl: string): URL {
  const candidate = buildDocsCandidateUrl(docPathOrUrl);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate, 'MikroTik documentation URL');
  assertSafeHttpsHost(parsed, 'manual.mikrotik.com');
  assertNoTraversal(parsed.pathname);
  if (!parsed.pathname.startsWith('/docs/')) {
    throw new SsrfGuardError('Documentation URL must reside under /docs/.');
  }
  return parsed;
}

export function assertAllowedLlmsUrl(rawUrl: string = MIKROTIK_LLMS_TXT_URL): URL {
  const candidate = rawUrl.trim();
  assertCleanInput(candidate);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate, 'llms.txt URL');
  assertSafeHttpsHost(parsed, 'manual.mikrotik.com');
  if (parsed.pathname !== '/llms.txt' || parsed.search !== '' || parsed.hash !== '') {
    throw new SsrfGuardError('Only /llms.txt is permitted on manual.mikrotik.com index fetch.');
  }
  return parsed;
}

export function assertAllowedNvdUrl(rawUrl: string): URL {
  const candidate = rawUrl.trim();
  assertCleanInput(candidate);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate, 'NIST NVD URL');
  assertSafeHttpsHost(parsed, 'services.nvd.nist.gov');
  assertNoTraversal(parsed.pathname);
  if (parsed.pathname !== '/rest/json/cves/2.0') {
    throw new SsrfGuardError('Only /rest/json/cves/2.0 is permitted on services.nvd.nist.gov.');
  }
  return parsed;
}

function isExactNpmPackageLatestUrl(parsed: URL): boolean {
  return parsed.pathname === NPM_PACKAGE_LATEST_PATH && parsed.search === '' && parsed.hash === '';
}

export function assertAllowedNpmRegistryUrl(rawUrl: string = NPM_PACKAGE_LATEST_URL): URL {
  const candidate = rawUrl.trim();
  assertCleanInput(candidate);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate, 'npm registry URL');
  assertSafeHttpsHost(parsed, 'registry.npmjs.org');
  if (!isExactNpmPackageLatestUrl(parsed)) {
    throw new SsrfGuardError(
      `External URL '${parsed.origin}${parsed.pathname}' is outside the npm registry allowlist.`
    );
  }
  return parsed;
}

export type DnsLookupAllFn = (hostname: string) => Promise<readonly { readonly address: string }[]>;

export interface SafeExternalFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly allowedRedirectValidator?: (nextUrl: string) => URL;
  readonly maxRedirects?: number;
}

const SENSITIVE_REDIRECT_HEADERS = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'apikey',
  'proxy-authorization',
]);

async function defaultDnsLookupAll(
  hostname: string
): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true });
}

function shouldSkipDnsLookup(options: SafeExternalFetchOptions): boolean {
  return options.fetchFn !== undefined && options.dnsLookupFn === undefined;
}

function hasBlockedResolvedRecord(records: readonly { readonly address: string }[]): boolean {
  return records.length === 0 || records.some((r) => !isPublicRoutableIp(r.address));
}

export interface ResolvedIpRecord {
  readonly address: string;
  readonly family: 4 | 6;
}

function toResolvedIpRecord(raw: { readonly address: string }): ResolvedIpRecord {
  return { address: raw.address, family: net.isIPv6(raw.address) ? 6 : 4 };
}

async function resolvePublicDnsRecords(
  url: URL,
  options: SafeExternalFetchOptions
): Promise<readonly ResolvedIpRecord[]> {
  if (shouldSkipDnsLookup(options)) {
    return [];
  }
  const lookup = options.dnsLookupFn ?? defaultDnsLookupAll;
  const records = await lookup(url.hostname).catch(() => {
    throw new SsrfGuardError(`DNS resolution failed for external host '${url.hostname}'.`);
  });
  if (hasBlockedResolvedRecord(records)) {
    throw new SsrfGuardError(
      `DNS resolved '${url.hostname}' to a blocked private/reserved IP address.`
    );
  }
  return records.map(toResolvedIpRecord);
}

type PinnedLookupOptions =
  { readonly all?: boolean; readonly family?: number | string } | number | null | undefined;

function parseRequestedFamily(raw: unknown): 4 | 6 | undefined {
  if (raw === 4 || raw === 6) {
    return raw;
  }
  return undefined;
}

function extractRequestedIpFamily(opts: PinnedLookupOptions): 4 | 6 | undefined {
  if (typeof opts === 'number') {
    return parseRequestedFamily(opts);
  }
  return parseRequestedFamily(opts?.family);
}

function isLookupAllOptions(opts: PinnedLookupOptions): boolean {
  return typeof opts === 'object' && opts !== null && opts.all === true;
}

function selectPinnedRecord(
  records: readonly ResolvedIpRecord[],
  first: ResolvedIpRecord,
  opts: PinnedLookupOptions
): ResolvedIpRecord {
  const requestedFamily = extractRequestedIpFamily(opts);
  if (requestedFamily === undefined) {
    return first;
  }
  return records.find((r) => r.family === requestedFamily) ?? first;
}

export function createPinnedLookup(
  records: readonly ResolvedIpRecord[]
): (
  hostname: string,
  options: PinnedLookupOptions,
  callback: (
    err: NodeJS.ErrnoException | null,
    address: string | readonly ResolvedIpRecord[],
    family?: number
  ) => void
) => void {
  const first = records[0];
  return (_host, opts, cb) => {
    if (!first) {
      cb(new Error('No pinned DNS records available'), '');
      return;
    }
    if (isLookupAllOptions(opts)) {
      cb(null, [...records]);
      return;
    }
    const chosen = selectPinnedRecord(records, first, opts);
    cb(null, chosen.address, chosen.family);
  };
}

export function createPinnedDnsAgent(records: readonly ResolvedIpRecord[]): Agent {
  const lookup = createPinnedLookup(records);
  const connectOpts: { lookup: typeof lookup } = { lookup };
  return new Agent({
    connect: connectOpts as unknown as NonNullable<Agent.Options['connect']>,
  });
}

function stripSensitiveRedirectHeaders(
  headers: Readonly<Record<string, string>> | undefined
): Readonly<Record<string, string>> | undefined {
  if (!headers) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!SENSITIVE_REDIRECT_HEADERS.has(k.toLowerCase())) {
      out[k] = v;
    }
  }
  return out;
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (!response.body) {
    return '';
  }
  const chunks: Buffer[] = [];
  let total = 0;
  const iterable = response.body as unknown as AsyncIterable<Uint8Array>;
  for await (const chunk of iterable) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      controller.abort();
      await response.body.cancel().catch(() => undefined);
      throw new ResponseTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function getRedirectLocation(response: Response): string | null {
  return isRedirectStatus(response.status) ? (response.headers?.get('location') ?? null) : null;
}

function resolveNextRedirectUrl(
  response: Response,
  currentUrl: URL,
  options: SafeExternalFetchOptions,
  redirectsLeft: number
): URL | null {
  const location = getRedirectLocation(response);
  if (!location || !options.allowedRedirectValidator) {
    return null;
  }
  if (redirectsLeft <= 0) {
    throw new SsrfGuardError('Maximum redirect depth exceeded for external URL.');
  }
  let candidate: string;
  try {
    candidate = new URL(location, currentUrl).toString();
  } catch {
    throw new SsrfGuardError('Invalid redirect Location header.');
  }
  return options.allowedRedirectValidator(candidate);
}

function buildRedirectOptions(options: SafeExternalFetchOptions): SafeExternalFetchOptions {
  const cleanedHeaders = stripSensitiveRedirectHeaders(options.headers);
  return {
    ...options,
    ...(cleanedHeaders ? { headers: cleanedHeaders } : {}),
  };
}

function buildFetchInit(options: SafeExternalFetchOptions, signal: AbortSignal): RequestInit {
  return {
    method: 'GET',
    redirect: options.allowedRedirectValidator ? 'manual' : 'error',
    signal,
    headers: { 'user-agent': DEFAULT_USER_AGENT, ...options.headers },
  };
}

function createOptionalPinnedAgent(
  options: SafeExternalFetchOptions,
  records: readonly ResolvedIpRecord[]
): Agent | undefined {
  return options.fetchFn === undefined && records.length > 0
    ? createPinnedDnsAgent(records)
    : undefined;
}

async function performPinnedOrCustomFetch(
  url: URL,
  options: SafeExternalFetchOptions,
  signal: AbortSignal,
  agent: Agent | undefined
): Promise<Response> {
  const init = buildFetchInit(options, signal);
  if (agent === undefined) {
    const fetchImpl = options.fetchFn ?? fetch;
    return fetchImpl(url.toString(), init);
  }
  return undiciFetch(url.toString(), {
    method: 'GET',
    redirect: options.allowedRedirectValidator ? 'manual' : 'error',
    signal,
    headers: init.headers as Record<string, string>,
    dispatcher: agent,
  });
}

async function executeExternalRequest(
  url: URL,
  options: SafeExternalFetchOptions,
  controller: AbortController,
  redirectsLeft: number
): Promise<{ readonly status: number; readonly body: string }> {
  const records = await resolvePublicDnsRecords(url, options);
  const agent = createOptionalPinnedAgent(options, records);
  let nextUrl: URL | null = null;
  try {
    const response = await performPinnedOrCustomFetch(url, options, controller.signal, agent);
    nextUrl = resolveNextRedirectUrl(response, url, options, redirectsLeft);
    if (nextUrl) {
      await response.body?.cancel().catch(() => undefined);
    } else {
      const body = await readBoundedText(
        response,
        options.maxBytes ?? DEFAULT_EXTERNAL_MAX_BYTES,
        controller
      );
      return { status: response.status, body };
    }
  } finally {
    await agent?.close().catch(() => undefined);
  }
  return executeExternalRequest(
    nextUrl,
    buildRedirectOptions(options),
    controller,
    redirectsLeft - 1
  );
}

export async function safeExternalFetch(
  url: URL,
  options: SafeExternalFetchOptions = {}
): Promise<{ readonly status: number; readonly body: string }> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_EXTERNAL_TIMEOUT_MS;
  const maxRedirects = options.maxRedirects ?? (options.allowedRedirectValidator ? 1 : 0);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await executeExternalRequest(url, options, controller, maxRedirects);
  } finally {
    clearTimeout(timer);
  }
}
