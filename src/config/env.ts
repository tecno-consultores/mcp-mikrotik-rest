// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as os from 'node:os';
import * as path from 'node:path';
import { z } from 'zod';
import { hasControlCharacters } from '../security/redactor.js';
import type { LogLevel } from '../utils/logger.js';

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

export interface HttpRuntimeConfig {
  readonly host: string;
  readonly port: number;
  readonly bearerToken?: string;
  readonly allowedCidrs?: string;
  readonly trustProxy: boolean;
  readonly trustedProxyHops: number;
  readonly auditLogPath?: string;
  readonly auditMaxBytes: number;
}

export interface RuntimeEnvConfig {
  readonly enableMutations: boolean;
  readonly readOnlyMode: boolean;
  readonly inventoryFile?: string;
  readonly skipPermsCheck: boolean;
  readonly baselinesDir?: string;
  readonly nvdApiKey?: string;
  readonly logLevel: LogLevel;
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
  if (raw === undefined || raw.trim() === '') {
    return undefined;
  }
  return assertNoControlChars(raw.trim(), name);
}

export function expandLeadingTilde(rawPath: string, homeDir: string = os.homedir()): string {
  if (rawPath === '~' || rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(homeDir, rawPath.slice(2));
  }
  return rawPath;
}

function parseOptionalPath(raw: string | undefined, name: string): string | undefined {
  const cleaned = parseOptionalClean(raw, name);
  return cleaned !== undefined ? expandLeadingTilde(cleaned) : undefined;
}

function optionalProp<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value !== undefined ? ({ [key]: value } as Partial<Record<K, V>>) : {};
}

function parseHttpConfig(env: NodeJS.ProcessEnv, cliPort?: number): HttpRuntimeConfig {
  const host = parseOptionalClean(env.MCP_HTTP_HOST, 'MCP_HTTP_HOST') ?? '127.0.0.1';
  const port = cliPort ?? parsePortNumber(env.MCP_HTTP_PORT, 'MCP_HTTP_PORT') ?? 3000;
  const bearerToken = parseOptionalClean(env.MCP_HTTP_BEARER_TOKEN, 'MCP_HTTP_BEARER_TOKEN');
  const allowedCidrs = parseOptionalClean(env.MCP_HTTP_ALLOWED_CIDRS, 'MCP_HTTP_ALLOWED_CIDRS');
  const auditLogPath = parseOptionalPath(env.MCP_HTTP_AUDIT_LOG_PATH, 'MCP_HTTP_AUDIT_LOG_PATH');
  return {
    host,
    port,
    ...optionalProp('bearerToken', bearerToken),
    ...optionalProp('allowedCidrs', allowedCidrs),
    trustProxy: parseStrictEnvBoolean(env.MCP_HTTP_TRUST_PROXY, false, 'MCP_HTTP_TRUST_PROXY'),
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
  return {
    enableMutations: rawEnableMutations && !readOnlyMode,
    readOnlyMode,
    ...optionalProp(
      'inventoryFile',
      parseOptionalPath(env.MIKROTIK_INVENTORY_FILE, 'MIKROTIK_INVENTORY_FILE')
    ),
    skipPermsCheck: parseStrictEnvBoolean(
      env.MIKROTIK_SKIP_PERMS_CHECK,
      false,
      'MIKROTIK_SKIP_PERMS_CHECK'
    ),
    ...optionalProp(
      'baselinesDir',
      parseOptionalPath(env.MIKROTIK_BASELINES_DIR, 'MIKROTIK_BASELINES_DIR')
    ),
    ...optionalProp('nvdApiKey', parseOptionalClean(env.NVD_API_KEY, 'NVD_API_KEY')),
    logLevel: parseLogLevel(env.LOG_LEVEL),
    http: parseHttpConfig(env, cliOptions.httpPort),
  };
}
