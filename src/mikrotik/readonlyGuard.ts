// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  BGP_COMMUNITY_ALLOWLIST,
  hasControlCharacters,
  redactSecrets,
} from '../security/redactor.js';

export const DENYLISTED_READONLY_PATHS: readonly string[] = Object.freeze([
  'user',
  'certificate',
  'file',
  'snmp/community',
  'container/envs',
  'ip/ipsec/key',
  'ip/ipsec/identity',
  'ip/ipsec/installed-sa',
  'ppp/secret',
  'radius',
  'ip/hotspot/user',
  'interface/wifi/security',
  'interface/wireless/security-profiles',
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
  'user-manager',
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
  'move',
  'unset',
  'delete',
  'create',
  'restore',
  'power-cycle',
  'blink',
  'comment',
  'wol',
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
  'routing/route',
  'ip/firewall/connection',
  'ipv6/firewall/connection',
  'ppp/active',
  'ip/arp',
  'ipv6/neighbor',
  'ip/dhcp-server/lease',
  'interface/bridge/host',
  'ip/firewall/address-list',
  'ipv6/firewall/address-list',
  'interface/wifi/registration-table',
]);

export const FILTER_REQUIRED_HIGH_CARDINALITY_TABLES: ReadonlySet<string> = new Set([
  'ip/route',
  'ipv6/route',
  'routing/route',
  'ip/firewall/connection',
  'ipv6/firewall/connection',
]);

export const DEFAULT_HIGH_CARDINALITY_PROPLISTS: Readonly<Record<string, readonly string[]>> =
  Object.freeze({
    'ip/route': Object.freeze([
      '.id',
      'dst-address',
      'gateway',
      'distance',
      'active',
      'dynamic',
      'routing-table',
      'comment',
    ]),
    'ipv6/route': Object.freeze([
      '.id',
      'dst-address',
      'gateway',
      'distance',
      'active',
      'dynamic',
      'routing-table',
      'comment',
    ]),
    'routing/route': Object.freeze([
      '.id',
      'afi',
      'dst-address',
      'gateway',
      'distance',
      'active',
      'routing-table',
      'belongs-to',
    ]),
    'ip/firewall/connection': Object.freeze([
      '.id',
      'protocol',
      'src-address',
      'dst-address',
      'tcp-state',
      'timeout',
      'orig-packets',
      'repl-packets',
    ]),
    'ipv6/firewall/connection': Object.freeze([
      '.id',
      'protocol',
      'src-address',
      'dst-address',
      'tcp-state',
      'timeout',
      'orig-packets',
      'repl-packets',
    ]),
    'ppp/active': Object.freeze(['.id', 'name', 'service', 'address', 'caller-id', 'uptime']),
    'ip/arp': Object.freeze(['.id', 'address', 'mac-address', 'interface', 'status', 'dynamic']),
    'ipv6/neighbor': Object.freeze(['.id', 'address', 'mac-address', 'interface', 'status']),
    'ip/dhcp-server/lease': Object.freeze([
      '.id',
      'address',
      'mac-address',
      'host-name',
      'status',
      'server',
      'dynamic',
    ]),
    'interface/bridge/host': Object.freeze([
      '.id',
      'mac-address',
      'interface',
      'bridge',
      'vid',
      'dynamic',
    ]),
    'ip/firewall/address-list': Object.freeze([
      '.id',
      'list',
      'address',
      'dynamic',
      'timeout',
      'disabled',
      'comment',
    ]),
    'ipv6/firewall/address-list': Object.freeze([
      '.id',
      'list',
      'address',
      'dynamic',
      'timeout',
      'disabled',
      'comment',
    ]),
    'interface/wifi/registration-table': Object.freeze([
      '.id',
      'interface',
      'mac-address',
      'ssid',
      'signal',
      'uptime',
    ]),
  });

const VALID_SEGMENT_RE = /^[a-z0-9-]+$/;
const MAX_HIGH_CARDINALITY_LIMIT = 100;
const DEFAULT_READONLY_LIMIT = 50;
export const MAX_READONLY_OFFSET = 10_000;
export const MAX_READONLY_GROUP_BY_LEN = 64;
const READONLY_GROUP_BY_BODY_RE = /^[a-z0-9.-]+$/;
const READONLY_GROUP_BY_BAD_EDGES_RE = /^[.-]|[.-]$|[.-]{2}/;

export class ReadonlyGuardError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ReadonlyGuardError';
    this.code = code;
  }
}

export function isValidReadonlyGroupBy(raw: string): boolean {
  const body = raw.startsWith('.') ? raw.slice(1) : raw;
  return (
    raw.length <= MAX_READONLY_GROUP_BY_LEN &&
    READONLY_GROUP_BY_BODY_RE.test(body) &&
    !READONLY_GROUP_BY_BAD_EDGES_RE.test(body)
  );
}

export function validateReadonlyGroupBy(raw: string): string {
  if (hasControlCharacters(raw)) {
    throw new ReadonlyGuardError(
      'INVALID_GROUP_BY',
      'group_by must not contain control characters.'
    );
  }
  if (!isValidReadonlyGroupBy(raw)) {
    throw new ReadonlyGuardError(
      'INVALID_GROUP_BY',
      'group_by must be 1..64 chars matching ^\\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$.'
    );
  }
  return raw;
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

function assertNoReservedEndpoints(segments: readonly string[]): void {
  if (segments[0] === 'rest' || segments.at(-1) === 'rest') {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'Do not include "rest/" prefix or suffix in ros_path.'
    );
  }
  if (segments.at(-1) === 'print') {
    throw new ReadonlyGuardError(
      'INVALID_PATH',
      'Do not include trailing "/print" in ros_path; the server appends /print automatically.'
    );
  }
}

function assertValidSegments(segments: readonly string[]): void {
  if (segments.some((seg) => seg === '.' || seg === '..' || seg === '')) {
    throw new ReadonlyGuardError('PATH_TRAVERSAL', 'Path traversal segment detected in ros_path.');
  }
  assertNoReservedEndpoints(segments);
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
  readonly defaultProplist?: readonly string[];
}

function resolveEffectiveRowLimit(requestedLimit: number | undefined): number {
  const baseLimit =
    requestedLimit !== undefined && Number.isFinite(requestedLimit)
      ? Math.trunc(requestedLimit)
      : DEFAULT_READONLY_LIMIT;
  return Math.min(Math.max(1, baseLimit), MAX_HIGH_CARDINALITY_LIMIT);
}

function lookupDefaultProplist(normalizedPath: string): readonly string[] | undefined {
  return Object.hasOwn(DEFAULT_HIGH_CARDINALITY_PROPLISTS, normalizedPath)
    ? DEFAULT_HIGH_CARDINALITY_PROPLISTS[normalizedPath]
    : undefined;
}

export function evaluateHighCardinalityPolicy(
  normalizedPath: string,
  filters: Record<string, string> | undefined,
  requestedLimit?: number
): HighCardinalityPolicy {
  const highCardinality = HIGH_CARDINALITY_TABLES.has(normalizedPath);
  const hasFilters = filters !== undefined && Object.keys(filters).length > 0;
  if (FILTER_REQUIRED_HIGH_CARDINALITY_TABLES.has(normalizedPath) && !hasFilters) {
    throw new ReadonlyGuardError(
      'HIGH_CARDINALITY_FILTERS_REQUIRED',
      `High-cardinality table '${normalizedPath}' requires at least one entry in 'filters' to prevent router OOM.`
    );
  }
  const defaultProplist = lookupDefaultProplist(normalizedPath);
  return {
    highCardinality,
    effectiveLimit: resolveEffectiveRowLimit(requestedLimit),
    hasFilters,
    ...(defaultProplist !== undefined ? { defaultProplist } : {}),
  };
}

export function applyRowCapAndRedact<T>(
  rows: readonly T[],
  effectiveLimit: number
): { readonly items: T[]; readonly totalReturned: number; readonly truncated: boolean } {
  const truncated = rows.length > effectiveLimit;
  const sliced = truncated ? rows.slice(0, effectiveLimit) : [...rows];
  const redacted = redactSecrets(sliced, { allowlistKeys: BGP_COMMUNITY_ALLOWLIST });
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
