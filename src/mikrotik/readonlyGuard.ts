// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { hasControlCharacters, redactSecrets } from '../security/redactor.js';

export const DENYLISTED_READONLY_PATHS: readonly string[] = Object.freeze([
  'user',
  'certificate',
  'file',
  'snmp/community',
  'container/envs',
  'ip/ipsec/key',
  'ip/ipsec/installed-sa',
  'system/script',
  'system/scheduler',
  'system/license',
  'system/reset-configuration',
  'system/reboot',
  'system/shutdown',
  'system/backup',
  'system/package',
  'system/routerboard/settings',
  'disk/format-drive',
  'ip/ssh',
  'ip/cloud',
  'ip/service',
  'tool/fetch',
  'tool/sniffer',
  'tool/e-mail',
  'tool/user-manager',
  'tool/sms',
  'tool/bandwidth-test',
  'tool/flood-ping',
  'tool/traffic-generator',
  'tool/mac-scan',
  'tool/ping-speed',
  'import',
  'export',
  'console',
  'system/console',
]);

export const MUTATING_EXACT_VERBS: ReadonlySet<string> = new Set([
  'add',
  'set',
  'remove',
  'enable',
  'disable',
  'reset',
  'run',
  'install',
  'load',
  'save',
  'export',
  'import',
  'upgrade',
  'downgrade',
  'reboot',
  'shutdown',
  'flush',
  'clear',
  'start',
  'stop',
  'kill',
  'disconnect',
  'reconnect',
  'send',
  'sign',
  'release',
  'renew',
  'cancel',
  'make-static',
  'reset-counters',
  'force-update',
  'check-for-updates',
  'format-drive',
  'wg-import',
  'show-client-config',
]);

export const MUTATING_VERB_PREFIXES: readonly string[] = Object.freeze([
  'add-',
  'set-',
  'remove-',
  'delete-',
  'reset-',
  'clear-',
  'flush-',
  'enable-',
  'disable-',
  'format-',
  'import-',
  'export-',
]);

export const HIGH_CARDINALITY_TABLES: ReadonlySet<string> = new Set([
  'ip/route',
  'ipv6/route',
  'ip/firewall/connection',
  'ppp/active',
  'ip/arp',
  'ipv6/neighbor',
  'ip/dhcp-server/lease',
  'interface/bridge/host',
  'ip/firewall/address-list',
]);

const VALID_SEGMENT_RE = /^[a-z0-9-]+$/;
const MAX_HIGH_CARDINALITY_LIMIT = 100;
const DEFAULT_READONLY_LIMIT = 50;

export class ReadonlyGuardError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ReadonlyGuardError';
    this.code = code;
  }
}

function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new ReadonlyGuardError('INVALID_PATH', 'Malformed percent-encoding in ros_path.');
  }
}

function decodeUpToThree(raw: string): string {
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

function hasForbiddenDelimiter(value: string): boolean {
  return (
    hasControlCharacters(value) ||
    value.includes('\\') ||
    value.includes('?') ||
    value.includes('#')
  );
}

function assertCleanRawAndDecoded(raw: string, decoded: string): void {
  if (hasForbiddenDelimiter(raw) || hasForbiddenDelimiter(decoded)) {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'ros_path contains forbidden control or delimiter characters.'
    );
  }
  const trimmed = decoded.trim();
  if (trimmed === '' || trimmed.includes('//')) {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'ros_path must be a non-empty canonical RouterOS path.'
    );
  }
}

function trimEdgeSlashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === '/') {
    start += 1;
  }
  while (end > start && value[end - 1] === '/') {
    end -= 1;
  }
  return value.slice(start, end);
}

function assertValidSegments(segments: readonly string[]): void {
  if (segments.some((seg) => seg === '.' || seg === '..' || seg === '')) {
    throw new ReadonlyGuardError('PATH_TRAVERSAL', 'Path traversal segment detected in ros_path.');
  }
  if (segments[0] === 'rest' || segments.at(-1) === 'rest') {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'Do not include "rest/" prefix or suffix in ros_path.'
    );
  }
  if (!segments.every((seg) => VALID_SEGMENT_RE.test(seg))) {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'ros_path does not match strict ^[a-z0-9-]+(?:/[a-z0-9-]+)*$.'
    );
  }
}

export function normalizeReadonlyPath(rawPath: string): string {
  const decoded = decodeUpToThree(rawPath).normalize('NFKC');
  assertCleanRawAndDecoded(rawPath, decoded);
  const candidate = trimEdgeSlashes(decoded.trim());
  assertValidSegments(candidate.split('/'));
  return candidate;
}

function assertNotDenylisted(normalizedPath: string): void {
  const blocked = DENYLISTED_READONLY_PATHS.some(
    (entry) => normalizedPath === entry || normalizedPath.startsWith(`${entry}/`)
  );
  if (blocked) {
    throw new ReadonlyGuardError(
      'DENYLISTED_PATH',
      `ros_path '${normalizedPath}' is blocked by the read-only security denylist.`
    );
  }
}

function isMutatingSegment(segment: string): boolean {
  if (MUTATING_EXACT_VERBS.has(segment)) {
    return true;
  }
  return MUTATING_VERB_PREFIXES.some((prefix) => segment.startsWith(prefix));
}

function assertNoMutatingVerb(normalizedPath: string): void {
  if (normalizedPath.split('/').some(isMutatingSegment)) {
    throw new ReadonlyGuardError(
      'MUTATING_VERB_BLOCKED',
      `ros_path '${normalizedPath}' contains a blocked mutating command or prefix.`
    );
  }
}

export function assertReadonlyPathAllowed(rawPath: string): string {
  const normalized = normalizeReadonlyPath(rawPath);
  assertNotDenylisted(normalized);
  assertNoMutatingVerb(normalized);
  return normalized;
}

export interface HighCardinalityPolicy {
  readonly highCardinality: boolean;
  readonly effectiveLimit: number;
  readonly hasFilters: boolean;
}

export function evaluateHighCardinalityPolicy(
  normalizedPath: string,
  filters: Record<string, string> | undefined,
  requestedLimit?: number
): HighCardinalityPolicy {
  const highCardinality = HIGH_CARDINALITY_TABLES.has(normalizedPath);
  const hasFilters = filters !== undefined && Object.keys(filters).length > 0;
  const baseLimit =
    requestedLimit !== undefined && Number.isFinite(requestedLimit)
      ? Math.trunc(requestedLimit)
      : DEFAULT_READONLY_LIMIT;
  const effectiveLimit = Math.min(Math.max(1, baseLimit), MAX_HIGH_CARDINALITY_LIMIT);
  return { highCardinality, effectiveLimit, hasFilters };
}

export function applyRowCapAndRedact<T>(
  rows: readonly T[],
  effectiveLimit: number
): { readonly items: T[]; readonly totalReturned: number; readonly truncated: boolean } {
  const truncated = rows.length > effectiveLimit;
  const sliced = truncated ? rows.slice(0, effectiveLimit) : [...rows];
  const redacted = redactSecrets(sliced);
  return { items: redacted, totalReturned: redacted.length, truncated };
}

export const VOLATILE_READONLY_COUNTER_KEYS: ReadonlySet<string> = new Set([
  'bytes',
  'packets',
  'rx-byte',
  'tx-byte',
  'rx-packet',
  'tx-packet',
  'rx-bits-per-second',
  'tx-bits-per-second',
  'rx-packets-per-second',
  'tx-packets-per-second',
  'fp-rx-byte',
  'fp-tx-byte',
  'fp-rx-packet',
  'fp-tx-packet',
  'rx-drop',
  'tx-drop',
  'rx-error',
  'tx-error',
  'rx-queue-drop',
  'tx-queue-drop',
  'orig-bytes',
  'repl-bytes',
  'orig-packets',
  'repl-packets',
  'orig-fasttrack-bytes',
  'repl-fasttrack-bytes',
  'orig-fasttrack-packets',
  'repl-fasttrack-packets',
  'orig-rate',
  'repl-rate',
  'rate',
  'packet-rate',
  'queued-bytes',
  'queued-packets',
  'dropped',
  'total-bytes',
  'total-packets',
  'total-queued-bytes',
  'total-queued-packets',
  'total-dropped',
  'total-rate',
  'total-packet-rate',
  'rx',
  'tx',
  'last-link-up-time',
  'last-link-down-time',
  'link-downs',
  'last-seen',
  'last-handshake',
  'last-logged-in',
  'last-started',
  'creation-time',
  'expires-after',
  'uptime',
  'run-count',
  'cache-used',
  'freq-drift',
  'system-offset',
  'synced-stratum',
]);

function stripRowVolatileCounters(row: Record<string, unknown>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (!VOLATILE_READONLY_COUNTER_KEYS.has(key)) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

export function stripVolatileReadonlyCounters(
  rows: readonly Record<string, unknown>[]
): Record<string, unknown>[] {
  return rows.map(stripRowVolatileCounters);
}
