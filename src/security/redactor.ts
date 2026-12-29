// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const REDACTED_VALUE = '[REDACTED]';

export const SECRET_KEY_SUBSTRINGS: readonly string[] = Object.freeze([
  'password',
  'passphrase',
  'secret',
  'private_key',
  'preshared_key',
  'pre_shared_key',
  'tcp_md5_key',
  'auth_key',
  'enc_key',
  'encryption_key',
  'static_key',
  'wpa_pre_shared_key',
  'wpa2_pre_shared_key',
  'wpa_key',
  'api_key',
  'master_key',
  'shared_key',
  'signing_key',
  'md5_key',
  'hmac_key',
  'tls_key',
  'ssh_key',
  'psk',
  'token',
  'community',
  'authorization',
  'jwt',
]);

export const BGP_COMMUNITY_ALLOWLIST: ReadonlySet<string> = new Set([
  'bgp_community',
  'bgp_communities',
  'bgp_ext_communities',
  'bgp_large_communities',
  'communities',
  'ext_communities',
  'large_communities',
]);

export interface RedactOptions {
  readonly allowlistKeys?: ReadonlySet<string>;
}

const BOUNDED_SECRET_TOKEN_RE = /(?:^|_)(?:cak|cookie|set_cookie|pass|passwd)(?:$|_)/;
const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const COOKIE_HEADER_RE = /\b((?:set-)?cookie\s*[:=]\s*)[^\r\n]{1,4096}/gi;
const URL_CREDS_RE = /([a-z][a-z0-9+.-]{0,15}:\/\/[^/\s:@]{0,128}:)[^\s/?#"']{1,512}@/gi;
const BEARER_RE = /\b(Bearer)\s+[^\s"',;]+/gi;
const BASIC_RE = /\b(Basic)\s+[a-z0-9+/]+=*/gi;
const AUTH_SCHEME_KV_RE = /\b(authorization\s*[:=]\s*)(?:Bearer|Basic|Token|ApiKey|Digest)\s+\S+/gi;
const AUTH_KV_RE = /\b(authorization\s*[:=]\s*)\S+/gi;
const JSON_STRING_KV_RE = /"([A-Za-z][A-Za-z0-9_.-]{1,127})"(\s*:\s*)"(?:[^"\\]|\\.)*"/g;
const JSON_NUMERIC_KV_RE = /"([A-Za-z][A-Za-z0-9_.-]{1,127})"(\s*:\s*)(-?[0-9.]+)(?=\s*[,}\]])/g;
const DOUBLE_QUOTED_KV_RE = /\b([A-Za-z][A-Za-z0-9_.-]{1,127})(\s*[:=]\s*)"(?:[^"\\]|\\.)*"/g;
const SINGLE_QUOTED_KV_RE = /\b([A-Za-z][A-Za-z0-9_.-]{1,127})(\s*[:=]\s*)'(?:[^'\\]|\\.)*'/g;
const BARE_KV_RE = /\b([A-Za-z][A-Za-z0-9_.-]{1,127})(\s*[:=]\s*)[^\s,;]+/g;

export function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      return true;
    }
  }
  return false;
}

export function normalizeSecretKey(key: string): string {
  return key
    .normalize('NFKC')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replaceAll('-', '_')
    .replaceAll('.', '_')
    .toLowerCase();
}

export function isSecretKey(key: string, allowlist?: ReadonlySet<string>): boolean {
  const normalized = normalizeSecretKey(key);
  if (allowlist?.has(normalized)) {
    return false;
  }
  return (
    BOUNDED_SECRET_TOKEN_RE.test(normalized) ||
    SECRET_KEY_SUBSTRINGS.some((needle) => normalized.includes(needle))
  );
}

function replaceIfSecretKv(fullMatch: string, key: string, sep: string): string {
  return isSecretKey(key) ? `${key}${sep}${REDACTED_VALUE}` : fullMatch;
}

function replaceIfSecretJsonKv(fullMatch: string, key: string, sep: string): string {
  return isSecretKey(key) ? `"${key}"${sep}"${REDACTED_VALUE}"` : fullMatch;
}

function replaceIfSecretJsonNumericKv(
  fullMatch: string,
  key: string,
  sep: string,
  rawNum: string
): string {
  if (!Number.isFinite(Number(rawNum))) {
    return fullMatch;
  }
  return replaceIfSecretJsonKv(fullMatch, key, sep);
}

export function scrubSecretStrings(input: string): string {
  return input
    .replace(PEM_PRIVATE_KEY_RE, REDACTED_VALUE)
    .replace(URL_CREDS_RE, `$1${REDACTED_VALUE}@`)
    .replace(COOKIE_HEADER_RE, `$1${REDACTED_VALUE}`)
    .replace(BEARER_RE, `$1 ${REDACTED_VALUE}`)
    .replace(BASIC_RE, `$1 ${REDACTED_VALUE}`)
    .replace(AUTH_SCHEME_KV_RE, `$1${REDACTED_VALUE}`)
    .replace(AUTH_KV_RE, `$1${REDACTED_VALUE}`)
    .replace(JSON_STRING_KV_RE, (match, key: string, sep: string) =>
      replaceIfSecretJsonKv(match, key, sep)
    )
    .replace(JSON_NUMERIC_KV_RE, (match, key: string, sep: string, rawNum: string) =>
      replaceIfSecretJsonNumericKv(match, key, sep, rawNum)
    )
    .replace(DOUBLE_QUOTED_KV_RE, (match, key: string, sep: string) =>
      replaceIfSecretKv(match, key, sep)
    )
    .replace(SINGLE_QUOTED_KV_RE, (match, key: string, sep: string) =>
      replaceIfSecretKv(match, key, sep)
    )
    .replace(BARE_KV_RE, (match, key: string, sep: string) => replaceIfSecretKv(match, key, sep));
}

function redactPlainObject(
  input: Record<string, unknown>,
  seen: WeakSet<object>,
  options?: RedactOptions
): Record<string, unknown> {
  const output: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(input)) {
    const redacted = isSecretKey(key, options?.allowlistKeys)
      ? REDACTED_VALUE
      : redactInner(val, seen, options);
    Object.defineProperty(output, key, {
      value: redacted,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return output;
}

function isPreservedNonPlainObject(value: object): boolean {
  return value instanceof Date || value instanceof RegExp;
}

function isBinaryBufferView(value: object): boolean {
  return Buffer.isBuffer(value) || ArrayBuffer.isView(value) || value instanceof ArrayBuffer;
}

function redactErrorObject(err: Error): Record<string, unknown> {
  const record: Record<string, unknown> = {
    name: err.name,
    message: scrubSecretStrings(err.message),
  };
  const code = (err as { code?: unknown }).code;
  if (typeof code === 'string') {
    record.code = code;
  }
  const cause = (err as { cause?: unknown }).cause;
  if (cause !== undefined) {
    record.cause = redactErrorMessage(cause);
  }
  return record;
}

function redactSet(
  input: Set<unknown>,
  seen: WeakSet<object>,
  options?: RedactOptions
): Set<unknown> {
  const out = new Set<unknown>();
  for (const item of input) {
    out.add(redactInner(item, seen, options));
  }
  return out;
}

function isSecretMapKey(key: unknown, allowlist?: ReadonlySet<string>): boolean {
  return typeof key === 'string' && key.length > 0 && isSecretKey(key, allowlist);
}

function redactMap(
  input: Map<unknown, unknown>,
  seen: WeakSet<object>,
  options?: RedactOptions
): Map<unknown, unknown> {
  const out = new Map<unknown, unknown>();
  for (const [k, v] of input.entries()) {
    const redactedVal = isSecretMapKey(k, options?.allowlistKeys)
      ? REDACTED_VALUE
      : redactInner(v, seen, options);
    out.set(k, redactedVal);
  }
  return out;
}

function redactUrlInstance(input: URL, options?: RedactOptions): URL {
  const clone = new URL(input.href);
  if (clone.password.length > 0) {
    clone.password = REDACTED_VALUE;
  }
  for (const key of [...clone.searchParams.keys()]) {
    if (isSecretKey(key, options?.allowlistKeys)) {
      clone.searchParams.set(key, REDACTED_VALUE);
    }
  }
  return clone;
}

function dispatchPreservedOrPlainObject(
  value: object,
  seen: WeakSet<object>,
  options?: RedactOptions
): unknown {
  if (isBinaryBufferView(value)) {
    return REDACTED_VALUE;
  }
  if (isPreservedNonPlainObject(value)) {
    return value;
  }
  return redactPlainObject(value as Record<string, unknown>, seen, options);
}

function dispatchSpecialObject(
  value: object,
  seen: WeakSet<object>,
  options?: RedactOptions
): unknown {
  if (value instanceof Set) {
    return redactSet(value, seen, options);
  }
  if (value instanceof Map) {
    return redactMap(value, seen, options);
  }
  if (value instanceof URL) {
    return redactUrlInstance(value, options);
  }
  return dispatchPreservedOrPlainObject(value, seen, options);
}

function dispatchRedactObject(
  value: object,
  seen: WeakSet<object>,
  options?: RedactOptions
): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactInner(item, seen, options));
  }
  if (value instanceof Error) {
    return redactErrorObject(value);
  }
  return dispatchSpecialObject(value, seen, options);
}

function redactObject(value: object, seen: WeakSet<object>, options?: RedactOptions): unknown {
  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);
  try {
    return dispatchRedactObject(value, seen, options);
  } finally {
    seen.delete(value);
  }
}

function redactInner(value: unknown, seen: WeakSet<object>, options?: RedactOptions): unknown {
  if (typeof value === 'string') {
    return scrubSecretStrings(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  return redactObject(value, seen, options);
}

export function redactSecrets<T>(value: T, options?: RedactOptions): T {
  return redactInner(value, new WeakSet<object>(), options) as T;
}

function extractCauseText(cause: unknown): string {
  if (cause instanceof Error) {
    return cause.message;
  }
  return typeof cause === 'string' ? cause : '';
}

function formatErrorCauseSuffix(cause: unknown): string {
  const raw = extractCauseText(cause);
  const cleaned = raw.length > 0 ? scrubSecretStrings(raw).trim() : '';
  return cleaned.length > 0 ? ` (${cleaned})` : '';
}

export function redactErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    const base = scrubSecretStrings(err.message);
    const suffix = formatErrorCauseSuffix((err as { cause?: unknown }).cause);
    return `${base}${suffix}`;
  }
  return scrubSecretStrings(String(err));
}
