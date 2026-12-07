// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { createRequire } from 'node:module';
import * as net from 'node:net';
import { hasControlCharacters } from './redactor.js';

const requirePkg = createRequire(import.meta.url);
const pkgMeta = requirePkg('../../package.json') as { readonly version: string };
const DEFAULT_USER_AGENT = `mcp-mikrotik-rest/${pkgMeta.version}`;

export const MIKROTIK_DOCS_ORIGIN = 'https://manual.mikrotik.com';
export const MIKROTIK_LLMS_TXT_URL = 'https://manual.mikrotik.com/llms.txt';
export const NVD_CVE_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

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
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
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
  assertCleanInput(rawUrl);
  const parsed = parseUrlOrThrow(rawUrl, 'llms.txt URL');
  assertSafeHttpsHost(parsed, 'manual.mikrotik.com');
  if (parsed.pathname !== '/llms.txt' || parsed.search !== '' || parsed.hash !== '') {
    throw new SsrfGuardError('Only /llms.txt is permitted on manual.mikrotik.com index fetch.');
  }
  return parsed;
}

export function assertAllowedNvdUrl(rawUrl: string): URL {
  assertCleanInput(rawUrl);
  const parsed = parseUrlOrThrow(rawUrl, 'NIST NVD URL');
  assertSafeHttpsHost(parsed, 'services.nvd.nist.gov');
  assertNoTraversal(parsed.pathname);
  if (parsed.pathname !== '/rest/json/cves/2.0') {
    throw new SsrfGuardError('Only /rest/json/cves/2.0 is permitted on services.nvd.nist.gov.');
  }
  return parsed;
}

export interface SafeExternalFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly fetchFn?: typeof fetch;
  readonly allowedRedirectValidator?: (nextUrl: string) => URL;
  readonly maxRedirects?: number;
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
  return options.allowedRedirectValidator(new URL(location, currentUrl).toString());
}

async function executeExternalRequest(
  url: URL,
  options: SafeExternalFetchOptions,
  controller: AbortController,
  redirectsLeft: number
): Promise<{ readonly status: number; readonly body: string }> {
  const fetchImpl = options.fetchFn ?? fetch;
  const maxBytes = options.maxBytes ?? DEFAULT_EXTERNAL_MAX_BYTES;
  const redirectMode: 'manual' | 'error' = options.allowedRedirectValidator ? 'manual' : 'error';
  const response = await fetchImpl(url.toString(), {
    method: 'GET',
    redirect: redirectMode,
    signal: controller.signal,
    headers: { 'user-agent': DEFAULT_USER_AGENT, ...options.headers },
  });
  const nextUrl = resolveNextRedirectUrl(response, url, options, redirectsLeft);
  if (nextUrl) {
    return executeExternalRequest(nextUrl, options, controller, redirectsLeft - 1);
  }
  const body = await readBoundedText(response, maxBytes, controller);
  return { status: response.status, body };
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
