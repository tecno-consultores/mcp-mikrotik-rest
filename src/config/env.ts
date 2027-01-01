// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as os from 'node:os';
import * as path from 'node:path';
import { z } from 'zod';
import {
  APPROVAL_MODES,
  TOOLSET_PROFILE_NAMES,
  type ApprovalMode,
  type ToolsetProfileName,
} from '../security/rbac.js';
import { hasControlCharacters } from '../security/redactor.js';
import type { LogLevel } from '../utils/logger.js';
import { validateOtlpEndpoint } from '../utils/otlpExporter.js';

export const ROUTER_ROLES = ['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'] as const;
export type RouterRole = (typeof ROUTER_ROLES)[number];

export const ROUTER_ID_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const ENV_VAR_NAME_REGEX = /^[A-Z_][A-Z0-9_]*$/;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export class ConfigValidationError extends Error {
  readonly code = 'CONFIG_VALIDATION_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'ConfigValidationError';
  }
}

export function assertNoControlChars(value: string, label: string): string {
  if (hasControlCharacters(value)) {
    throw new ConfigValidationError(`${label} must not contain NUL or control characters.`);
  }
  return value;
}

const OFFLINE_FALSE_VALUES = new Set(['', 'false', '0']);
const OFFLINE_TRUE_VALUES = new Set(['true', '1']);

export function parseOfflineEnvFlag(raw: string | undefined): boolean {
  if (raw === undefined || OFFLINE_FALSE_VALUES.has(raw)) {
    return false;
  }
  if (OFFLINE_TRUE_VALUES.has(raw)) {
    return true;
  }
  throw new ConfigValidationError(
    `MIKROTIK_OFFLINE must be "true", "false", "1", or "0" (received "${raw}").`
  );
}

export function parseStrictEnvBoolean(
  raw: string | undefined,
  defaultValue: boolean,
  name: string
): boolean {
  if (raw === undefined || raw === '') {
    return defaultValue;
  }
  if (raw === 'true') {
    return true;
  }
  if (raw === 'false') {
    return false;
  }
  throw new ConfigValidationError(
    `${name} must be strictly "true" or "false" (received "${raw}").`
  );
}

function assertValidPortRange(num: number, name: string): number {
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw new ConfigValidationError(`${name} must be an integer between 1 and 65535.`);
  }
  return num;
}

const DIGITS_ONLY_RE = /^\d+$/;

function parseStrictDigitString(raw: string): number {
  const trimmed = raw.trim();
  return DIGITS_ONLY_RE.test(trimmed) ? Number(trimmed) : Number.NaN;
}

export function parsePortNumber(
  raw: string | number | undefined,
  name: string
): number | undefined {
  if (raw === undefined || raw === '') {
    return undefined;
  }
  const num = typeof raw === 'number' ? raw : parseStrictDigitString(raw);
  return assertValidPortRange(num, name);
}

export function normalizeSha256Fingerprint(raw: string, label: string): string {
  assertNoControlChars(raw, label);
  const cleaned = raw.replaceAll(':', '').replaceAll(/\s+/g, '').toLowerCase();
  if (!SHA256_HEX_REGEX.test(cleaned)) {
    throw new ConfigValidationError(`${label} must be a valid 64-hex SHA-256 fingerprint.`);
  }
  return cleaned;
}

function parseHttpsUrl(raw: string): URL {
  assertNoControlChars(raw, 'MIKROTIK_HOST');
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower.includes('://') && !lower.startsWith('https://')) {
    throw new ConfigValidationError('Only HTTPS scheme is allowed for MikroTik RouterOS hosts.');
  }
  const candidate = lower.startsWith('https://') ? trimmed : `https://${trimmed}`;
  try {
    return new URL(candidate);
  } catch {
    throw new ConfigValidationError(`Invalid RouterOS host format: '${trimmed}'.`);
  }
}

function assertNoPathOrQuery(parsed: URL): void {
  const hasExtraPath = parsed.pathname !== '/' && parsed.pathname !== '';
  if (parsed.search !== '' || parsed.hash !== '' || hasExtraPath) {
    throw new ConfigValidationError('RouterOS host must not include path, query, or fragment.');
  }
}

function assertCleanRouterUrl(parsed: URL): void {
  if (parsed.username !== '' || parsed.password !== '') {
    throw new ConfigValidationError('RouterOS host must not embed userinfo credentials.');
  }
  assertNoPathOrQuery(parsed);
}

function assertPortsConsistent(embedded: number | undefined, explicit: number | undefined): void {
  if (embedded !== undefined && explicit !== undefined && embedded !== explicit) {
    throw new ConfigValidationError(
      `Conflicting ports: host URL specifies ${embedded} while port setting specifies ${explicit}.`
    );
  }
}

const EXPLICIT_DEFAULT_HTTPS_PORT_RE = /:443\/?$/;

function extractEmbeddedPort(hostRaw: string, embeddedPortStr: string): number | undefined {
  if (embeddedPortStr !== '') {
    return parsePortNumber(embeddedPortStr, 'MIKROTIK_HOST port');
  }
  return EXPLICIT_DEFAULT_HTTPS_PORT_RE.test(hostRaw.trim()) ? 443 : undefined;
}

function resolveEffectivePort(
  hostRaw: string,
  embeddedPortStr: string,
  explicitPort?: number
): number {
  const embeddedPort = extractEmbeddedPort(hostRaw, embeddedPortStr);
  assertPortsConsistent(embeddedPort, explicitPort);
  return embeddedPort ?? explicitPort ?? 443;
}

export function parseRouterHostPort(
  hostRaw: string,
  portRaw?: string | number
): { readonly host: string; readonly port: number; readonly origin: string } {
  const parsed = parseHttpsUrl(hostRaw);
  assertCleanRouterUrl(parsed);
  const explicitPort = parsePortNumber(portRaw, 'port');
  const port = resolveEffectivePort(hostRaw, parsed.port, explicitPort);
  const host = parsed.hostname;
  return { host, port, origin: `https://${host}:${port}` };
}

const LOG_LEVEL_SCHEMA = z.enum(['error', 'warn', 'info', 'debug']);
const APPROVAL_MODE_SCHEMA = z.enum(APPROVAL_MODES);
const TOOLSET_PROFILE_SCHEMA = z.enum(TOOLSET_PROFILE_NAMES);

export interface HttpRuntimeConfig {
  readonly host: string;
  readonly port: number;
  readonly publicUrl?: string;
  readonly requestTimeoutMs: number;
  readonly bearerToken?: string;
  readonly scopedTokensFile?: string;
  readonly jwtPubkeyPath?: string;
  readonly jwtJwksUrl?: string;
  readonly jwtJwksAllowedHosts?: readonly string[];
  readonly jwtJwksTtlSeconds?: number;
  readonly jwtJwksAlg?: 'ES256' | 'RS256';
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
  readonly allowedCidrs?: string;
  readonly allowedHosts?: string;
  readonly trustProxy: boolean;
  readonly trustedProxyCidrs?: string;
  readonly trustedProxyHops: number;
  readonly auditLogPath?: string;
  readonly auditMaxBytes: number;
}

export interface RuntimeEnvConfig {
  readonly enableMutations: boolean;
  readonly readOnlyMode: boolean;
  readonly offline: boolean;
  readonly approvalMode: ApprovalMode;
  readonly toolsetProfile: ToolsetProfileName;
  readonly inventoryFile?: string;
  readonly skipPermsCheck: boolean;
  readonly allowSymlinks: boolean;
  readonly baselinesDir?: string;
  readonly baselinePubkeyPath?: string;
  readonly nvdApiKey?: string;
  readonly logLevel: LogLevel;
  readonly otlpEndpoint?: string;
  readonly otlpHeaders?: Readonly<Record<string, string>>;
  readonly http: HttpRuntimeConfig;
}

function parseLogLevel(raw: string | undefined): LogLevel {
  if (!raw) {
    return 'info';
  }
  const parsed = LOG_LEVEL_SCHEMA.safeParse(raw);
  if (!parsed.success) {
    throw new ConfigValidationError('LOG_LEVEL must be one of error|warn|info|debug.');
  }
  return parsed.data;
}

function parseApprovalMode(raw: string | undefined): ApprovalMode {
  if (!raw) {
    return 'auto';
  }
  const parsed = APPROVAL_MODE_SCHEMA.safeParse(raw.trim());
  if (!parsed.success) {
    throw new ConfigValidationError(
      'MIKROTIK_APPROVAL_MODE must be one of auto|elicitation-required|code-only.'
    );
  }
  return parsed.data;
}

function parseToolsetProfile(raw: string | undefined): ToolsetProfileName {
  if (!raw) {
    return 'full';
  }
  const parsed = TOOLSET_PROFILE_SCHEMA.safeParse(raw.trim());
  if (!parsed.success) {
    throw new ConfigValidationError(
      'MIKROTIK_TOOLSET_PROFILE must be one of full|noc-l1|isp-bras|core-routing|secops-audit.'
    );
  }
  return parsed.data;
}

function isNonEmptyOtlpRaw(raw: string | undefined): raw is string {
  return raw !== undefined && (hasControlCharacters(raw) || raw.trim() !== '');
}

const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;

function parseOtlpHeaderPair(rawPair: string): readonly [string, string] {
  const eqIdx = rawPair.indexOf('=');
  if (eqIdx <= 0) {
    throw new ConfigValidationError('Invalid MCP_OTLP_HEADERS entry; expected key=value.');
  }
  const key = rawPair.slice(0, eqIdx).trim().toLowerCase();
  const value = rawPair.slice(eqIdx + 1).trim();
  if (!HEADER_NAME_RE.test(key) || value.length === 0) {
    throw new ConfigValidationError('Invalid MCP_OTLP_HEADERS header name or empty value.');
  }
  return [key, value];
}

function isBlankOptionalValue(raw: string | undefined): boolean {
  return raw === undefined || (!hasControlCharacters(raw) && raw.trim() === '');
}

function parseOptionalOtlpHeaders(
  raw: string | undefined
): Readonly<Record<string, string>> | undefined {
  if (isBlankOptionalValue(raw)) {
    return undefined;
  }
  assertNoControlChars(raw!, 'MCP_OTLP_HEADERS');
  const pairs = raw!
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  const out: Record<string, string> = {};
  for (const part of pairs) {
    const [key, value] = parseOtlpHeaderPair(part);
    out[key] = value;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseUrlOrThrow(cleaned: string): URL {
  try {
    return new URL(cleaned);
  } catch {
    throw new ConfigValidationError(`Invalid MCP_HTTP_PUBLIC_URL '${cleaned}'.`);
  }
}

function isValidPublicHttpUrl(parsed: URL): boolean {
  const validScheme = parsed.protocol === 'https:' || parsed.protocol === 'http:';
  return validScheme && parsed.username === '' && parsed.password === '';
}

function parseOptionalPublicUrl(raw: string | undefined): string | undefined {
  const cleaned = parseOptionalClean(raw, 'MCP_HTTP_PUBLIC_URL');
  if (cleaned === undefined) {
    return undefined;
  }
  const parsed = parseUrlOrThrow(cleaned);
  if (!isValidPublicHttpUrl(parsed)) {
    throw new ConfigValidationError(
      'MCP_HTTP_PUBLIC_URL must use http(s):// without embedded credentials.'
    );
  }
  return parsed.origin;
}

function parseOptionalOtlpEndpoint(raw: string | undefined): string | undefined {
  if (!isNonEmptyOtlpRaw(raw)) {
    return undefined;
  }
  try {
    return validateOtlpEndpoint(raw);
  } catch (err) {
    throw new ConfigValidationError((err as Error).message);
  }
}

function isInRange(val: number, min: number, max: number): boolean {
  return Number.isInteger(val) && val >= min && val <= max;
}

function parseBoundedInt(
  raw: string | undefined,
  bounds: { readonly defaultValue: number; readonly min: number; readonly max: number },
  name: string
): number {
  if (raw === undefined || raw === '') {
    return bounds.defaultValue;
  }
  const parsed = parseStrictDigitString(raw);
  if (!isInRange(parsed, bounds.min, bounds.max)) {
    throw new ConfigValidationError(
      `${name} must be an integer between ${bounds.min} and ${bounds.max}.`
    );
  }
  return parsed;
}

function parsePositiveInt(raw: string | undefined, defaultValue: number, name: string): number {
  if (raw === undefined || raw === '') {
    return defaultValue;
  }
  const parsed = parseStrictDigitString(raw);
  if (!Number.isInteger(parsed) || parsed < 1024) {
    throw new ConfigValidationError(`${name} must be an integer >= 1024.`);
  }
  return parsed;
}

function parseOptionalClean(raw: string | undefined, name: string): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  assertNoControlChars(raw, name);
  const trimmed = raw.trim();
  return trimmed === '' ? undefined : trimmed;
}

export function expandLeadingTilde(rawPath: string, homeDir: string = os.homedir()): string {
  if (rawPath === '~' || rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(homeDir, rawPath.slice(2));
  }
  return rawPath;
}

function resolveEnvHomeDir(env: NodeJS.ProcessEnv): string {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function parseOptionalPath(
  raw: string | undefined,
  name: string,
  env: NodeJS.ProcessEnv = process.env
): string | undefined {
  const cleaned = parseOptionalClean(raw, name);
  return cleaned !== undefined ? expandLeadingTilde(cleaned, resolveEnvHomeDir(env)) : undefined;
}

function optionalProp<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value !== undefined ? ({ [key]: value } as Partial<Record<K, V>>) : {};
}

interface HttpAuthEnvFields {
  readonly scopedTokensFile?: string;
  readonly jwtPubkeyPath?: string;
  readonly jwtJwksUrl?: string;
  readonly jwtJwksAllowedHosts?: readonly string[];
  readonly jwtJwksTtlSeconds?: number;
  readonly jwtJwksAlg?: 'ES256' | 'RS256';
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
}

function parseOptionalCsvList(
  raw: string | undefined,
  name: string
): readonly string[] | undefined {
  const cleaned = parseOptionalClean(raw, name);
  if (cleaned === undefined) {
    return undefined;
  }
  const items = cleaned
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return items.length > 0 ? items : undefined;
}

function parseOptionalJwksAlg(raw: string | undefined): 'ES256' | 'RS256' | undefined {
  const cleaned = parseOptionalClean(raw, 'MCP_HTTP_JWT_JWKS_ALG');
  if (cleaned === undefined) {
    return undefined;
  }
  if (cleaned !== 'ES256' && cleaned !== 'RS256') {
    throw new ConfigValidationError(
      `MCP_HTTP_JWT_JWKS_ALG must be "ES256" or "RS256" (received "${cleaned}").`
    );
  }
  return cleaned;
}

function parseOptionalJwksTtl(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === '') {
    return undefined;
  }
  return parseBoundedInt(
    raw,
    { defaultValue: 300, min: 1, max: 3600 },
    'MCP_HTTP_JWT_JWKS_TTL_SECONDS'
  );
}

function parseHttpAuthFields(env: NodeJS.ProcessEnv): HttpAuthEnvFields {
  return {
    ...optionalProp(
      'scopedTokensFile',
      parseOptionalPath(env.MCP_HTTP_SCOPED_TOKENS_FILE, 'MCP_HTTP_SCOPED_TOKENS_FILE', env)
    ),
    ...optionalProp(
      'jwtPubkeyPath',
      parseOptionalPath(env.MCP_HTTP_JWT_PUBKEY_PATH, 'MCP_HTTP_JWT_PUBKEY_PATH', env)
    ),
    ...optionalProp(
      'jwtJwksUrl',
      parseOptionalClean(env.MCP_HTTP_JWT_JWKS_URL, 'MCP_HTTP_JWT_JWKS_URL')
    ),
    ...optionalProp(
      'jwtJwksAllowedHosts',
      parseOptionalCsvList(env.MCP_HTTP_JWT_JWKS_ALLOWED_HOSTS, 'MCP_HTTP_JWT_JWKS_ALLOWED_HOSTS')
    ),
    ...optionalProp('jwtJwksTtlSeconds', parseOptionalJwksTtl(env.MCP_HTTP_JWT_JWKS_TTL_SECONDS)),
    ...optionalProp('jwtJwksAlg', parseOptionalJwksAlg(env.MCP_HTTP_JWT_JWKS_ALG)),
    ...optionalProp(
      'jwtIssuer',
      parseOptionalClean(env.MCP_HTTP_JWT_ISSUER, 'MCP_HTTP_JWT_ISSUER')
    ),
    ...optionalProp(
      'jwtAudience',
      parseOptionalClean(env.MCP_HTTP_JWT_AUDIENCE, 'MCP_HTTP_JWT_AUDIENCE')
    ),
  };
}

function parseHttpConfig(
  env: NodeJS.ProcessEnv,
  authFields: HttpAuthEnvFields,
  cliPort?: number
): HttpRuntimeConfig {
  const host = parseOptionalClean(env.MCP_HTTP_HOST, 'MCP_HTTP_HOST') ?? '127.0.0.1';
  const port = cliPort ?? parsePortNumber(env.MCP_HTTP_PORT, 'MCP_HTTP_PORT') ?? 3000;
  const publicUrl = parseOptionalPublicUrl(env.MCP_HTTP_PUBLIC_URL);
  const requestTimeoutMs = parseBoundedInt(
    env.MCP_HTTP_REQUEST_TIMEOUT_MS,
    { defaultValue: 60_000, min: 100, max: 300_000 },
    'MCP_HTTP_REQUEST_TIMEOUT_MS'
  );
  const bearerToken = parseOptionalClean(env.MCP_HTTP_BEARER_TOKEN, 'MCP_HTTP_BEARER_TOKEN');
  const allowedCidrs = parseOptionalClean(env.MCP_HTTP_ALLOWED_CIDRS, 'MCP_HTTP_ALLOWED_CIDRS');
  const allowedHosts = parseOptionalClean(env.MCP_HTTP_ALLOWED_HOSTS, 'MCP_HTTP_ALLOWED_HOSTS');
  const trustedProxyCidrs = parseOptionalClean(
    env.MCP_HTTP_TRUSTED_PROXY_CIDRS,
    'MCP_HTTP_TRUSTED_PROXY_CIDRS'
  );
  const auditLogPath = parseOptionalPath(
    env.MCP_HTTP_AUDIT_LOG_PATH,
    'MCP_HTTP_AUDIT_LOG_PATH',
    env
  );
  return {
    host,
    port,
    ...optionalProp('publicUrl', publicUrl),
    requestTimeoutMs,
    ...optionalProp('bearerToken', bearerToken),
    ...optionalProp('scopedTokensFile', authFields.scopedTokensFile),
    ...optionalProp('jwtPubkeyPath', authFields.jwtPubkeyPath),
    ...optionalProp('jwtJwksUrl', authFields.jwtJwksUrl),
    ...optionalProp('jwtJwksAllowedHosts', authFields.jwtJwksAllowedHosts),
    ...optionalProp('jwtJwksTtlSeconds', authFields.jwtJwksTtlSeconds),
    ...optionalProp('jwtJwksAlg', authFields.jwtJwksAlg),
    ...optionalProp('jwtIssuer', authFields.jwtIssuer),
    ...optionalProp('jwtAudience', authFields.jwtAudience),
    ...optionalProp('allowedCidrs', allowedCidrs),
    ...optionalProp('allowedHosts', allowedHosts),
    trustProxy: parseStrictEnvBoolean(env.MCP_HTTP_TRUST_PROXY, false, 'MCP_HTTP_TRUST_PROXY'),
    ...optionalProp('trustedProxyCidrs', trustedProxyCidrs),
    trustedProxyHops: parseBoundedInt(
      env.MCP_HTTP_TRUSTED_PROXY_HOPS,
      { defaultValue: 1, min: 1, max: 10 },
      'MCP_HTTP_TRUSTED_PROXY_HOPS'
    ),
    ...optionalProp('auditLogPath', auditLogPath),
    auditMaxBytes: parsePositiveInt(
      env.MCP_HTTP_AUDIT_MAX_BYTES,
      10 * 1024 * 1024,
      'MCP_HTTP_AUDIT_MAX_BYTES'
    ),
  };
}

export function parseRuntimeEnv(
  env: NodeJS.ProcessEnv = process.env,
  cliOptions: { readonly readOnly?: boolean; readonly httpPort?: number } = {}
): RuntimeEnvConfig {
  const readOnlyMode = cliOptions.readOnly === true;
  const rawEnableMutations = parseStrictEnvBoolean(
    env.MIKROTIK_ENABLE_MUTATIONS,
    false,
    'MIKROTIK_ENABLE_MUTATIONS'
  );
  const httpAuth = parseHttpAuthFields(env);
  return {
    enableMutations: rawEnableMutations && !readOnlyMode,
    readOnlyMode,
    offline: parseOfflineEnvFlag(env.MIKROTIK_OFFLINE),
    approvalMode: parseApprovalMode(env.MIKROTIK_APPROVAL_MODE),
    toolsetProfile: parseToolsetProfile(env.MIKROTIK_TOOLSET_PROFILE),
    ...optionalProp(
      'inventoryFile',
      parseOptionalPath(env.MIKROTIK_INVENTORY_FILE, 'MIKROTIK_INVENTORY_FILE', env)
    ),
    skipPermsCheck: parseStrictEnvBoolean(
      env.MIKROTIK_SKIP_PERMS_CHECK,
      false,
      'MIKROTIK_SKIP_PERMS_CHECK'
    ),
    allowSymlinks: parseStrictEnvBoolean(
      env.MIKROTIK_ALLOW_SYMLINKS,
      false,
      'MIKROTIK_ALLOW_SYMLINKS'
    ),
    ...optionalProp(
      'baselinesDir',
      parseOptionalPath(env.MIKROTIK_BASELINES_DIR, 'MIKROTIK_BASELINES_DIR', env)
    ),
    ...optionalProp(
      'baselinePubkeyPath',
      parseOptionalPath(env.MIKROTIK_BASELINE_PUBKEY_PATH, 'MIKROTIK_BASELINE_PUBKEY_PATH', env)
    ),
    ...optionalProp('nvdApiKey', parseOptionalClean(env.NVD_API_KEY, 'NVD_API_KEY')),
    logLevel: parseLogLevel(env.LOG_LEVEL),
    ...optionalProp('otlpEndpoint', parseOptionalOtlpEndpoint(env.MCP_OTLP_ENDPOINT)),
    ...optionalProp('otlpHeaders', parseOptionalOtlpHeaders(env.MCP_OTLP_HEADERS)),
    http: parseHttpConfig(env, httpAuth, cliOptions.httpPort),
  };
}
