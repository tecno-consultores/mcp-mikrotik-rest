// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { MikrotikRestError } from '../../mikrotik/client.js';
import {
  compareRouterOsVersions,
  parseRouterOsBool,
  parseRouterOsVersion,
  type ParsedRouterOsVersion,
} from '../../mikrotik/normalizers.js';
import { REDACTED_VALUE, redactErrorMessage, redactSecrets } from '../../security/redactor.js';
import type { CisDirectiveFinding, CisDirectiveMeta, CisDirectiveStatus } from './types.js';

export const CIS_METADATA_ALLOWLIST: ReadonlySet<string> = new Set([
  'minimum_password_length',
  'password_authentication',
  'allow_empty_password',
  'always_allow_password_login',
]);

const ROS_7_24: ParsedRouterOsVersion = {
  major: 7,
  minor: 24,
  patch: 0,
  prereleaseKind: 'alpha',
  prereleaseNum: 0,
  raw: '7.24alpha0',
};

export function isChrHardware(resource: Record<string, unknown>): boolean {
  const board = readStr(resource, 'board-name').toLowerCase();
  const arch = readStr(resource, 'architecture-name').toLowerCase();
  const virtualBoard = board.includes('chr') || board.includes('x86');
  return virtualBoard || arch === 'x86_64' || arch === 'x86';
}

export function isVersionAtLeast724(rawVersion: unknown): {
  readonly version: ParsedRouterOsVersion | null;
  readonly atLeast724: boolean;
} {
  const version = typeof rawVersion === 'string' ? parseRouterOsVersion(rawVersion) : null;
  const atLeast724 = version !== null && compareRouterOsVersions(version, ROS_7_24) >= 0;
  return { version, atLeast724 };
}

export function getFindingFullEvidence(
  finding: CisDirectiveFinding
): readonly Record<string, unknown>[] {
  return finding.rawEvidence ?? finding.evidence;
}

export function makeFinding(
  meta: CisDirectiveMeta,
  status: CisDirectiveStatus,
  reason: string,
  evidence: readonly Record<string, unknown>[] = []
): CisDirectiveFinding {
  const fullRedacted = redactSecrets(evidence, { allowlistKeys: CIS_METADATA_ALLOWLIST });
  const finding: CisDirectiveFinding = {
    id: meta.id,
    category: meta.category,
    title: meta.title,
    status,
    reason,
    remediation: meta.remediation,
    evidence: fullRedacted.slice(0, 10),
  };
  Object.defineProperty(finding, 'rawEvidence', {
    value: fullRedacted,
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return finding;
}

const POLICY_HINT = 'Grant RouterOS policy "read,policy,rest-api" to evaluate this directive.';

function isInsufficientPolicyError(err: unknown): err is MikrotikRestError {
  return (
    err instanceof MikrotikRestError && (err.status === 403 || err.code === 'INSUFFICIENT_POLICY')
  );
}

export function makeFailClosedFinding(meta: CisDirectiveMeta, err: unknown): CisDirectiveFinding {
  const errMsg = redactErrorMessage(err);
  if (isInsufficientPolicyError(err)) {
    const httpPart = err.status !== undefined ? `HTTP ${err.status}` : 'policy denied';
    return {
      id: meta.id,
      category: meta.category,
      title: meta.title,
      status: 'FAIL_CLOSED',
      reason: `INSUFFICIENT_POLICY: ${httpPart} querying RouterOS menu (${errMsg})`,
      remediation: `${meta.remediation} ${POLICY_HINT}`,
      evidence: [],
    };
  }
  return {
    id: meta.id,
    category: meta.category,
    title: meta.title,
    status: 'FAIL_CLOSED',
    reason: `ERROR_FAIL_CLOSED: ${errMsg}`,
    remediation: meta.remediation,
    evidence: [],
  };
}

export function isNonDynamicActive(row: Record<string, unknown>): boolean {
  return (
    !parseRouterOsBool(row.dynamic) &&
    !parseRouterOsBool(row.disabled) &&
    !parseRouterOsBool(row.invalid)
  );
}

const OPTIONAL_IPV6_UNSUPPORTED = new Set([400, 404, 501]);

export interface OptionalIpv6FirewallState {
  readonly active: boolean;
  readonly rules: readonly Record<string, unknown>[];
}

function isIpv6UnsupportedErr(err: unknown): boolean {
  return (
    err instanceof MikrotikRestError &&
    err.status !== undefined &&
    OPTIONAL_IPV6_UNSUPPORTED.has(err.status)
  );
}

function isGlobalIpv6String(addr: string): boolean {
  return addr.length > 0 && !addr.startsWith('fe80:') && !addr.startsWith('::1');
}

function isActiveGlobalIpv6Address(row: Record<string, unknown>): boolean {
  if (parseRouterOsBool(row.disabled) || parseRouterOsBool(row.invalid)) {
    return false;
  }
  const rawAddr = typeof row.address === 'string' ? row.address.trim().toLowerCase() : '';
  return isGlobalIpv6String(rawAddr);
}

async function tryPrintOptionalIpv6(
  client: { print: <T>(menu: string) => Promise<T[]> },
  menu: string
): Promise<readonly Record<string, unknown>[] | null> {
  try {
    const rows = await client.print<Record<string, unknown>>(menu);
    return Array.isArray(rows) ? rows : null;
  } catch (err) {
    if (isIpv6UnsupportedErr(err)) {
      return null;
    }
    throw err;
  }
}

export async function probeActiveIpv6Firewall(client: {
  print: <T>(menu: string) => Promise<T[]>;
}): Promise<OptionalIpv6FirewallState> {
  const v6Rules = await tryPrintOptionalIpv6(client, 'ipv6/firewall/filter');
  if (v6Rules === null) {
    return { active: false, rules: [] };
  }
  if (v6Rules.length > 0) {
    return { active: true, rules: v6Rules };
  }
  const v6Addrs = await tryPrintOptionalIpv6(client, 'ipv6/address');
  const hasGlobal = v6Addrs !== null && v6Addrs.some(isActiveGlobalIpv6Address);
  return { active: hasGlobal, rules: v6Rules };
}

export function isEnabledOrAuto(value: unknown): boolean {
  if (parseRouterOsBool(value)) {
    return true;
  }
  return typeof value === 'string' && value.trim().toLowerCase() === 'auto';
}

export function scrubSnmpCommunityEvidence(
  rows: readonly Record<string, unknown>[]
): Record<string, unknown>[] {
  return rows.map((row) => redactSecrets({ ...row, name: REDACTED_VALUE }));
}

const WILDCARD_ZERO_PREFIX_RE = /\/0+$/;

function isWildcardCidrToken(token: string): boolean {
  return token === '0.0.0.0' || token === '::' || WILDCARD_ZERO_PREFIX_RE.test(token);
}

const SPLIT_IPV4_HIGH_HALF = `${['128', '0', '0', '0'].join('.')}/1`;
const SPLIT_IPV6_HIGH_HALF = `${'8000'}::/1`;

function isSplitDefaultWildcard(tokens: readonly string[]): boolean {
  const set = new Set(tokens.map((t) => t.toLowerCase()));
  return (
    (set.has('0.0.0.0/1') && set.has(SPLIT_IPV4_HIGH_HALF)) ||
    (set.has('::/1') && set.has(SPLIT_IPV6_HIGH_HALF))
  );
}

export function hasNonEmptyRestriction(value: unknown): boolean {
  if (typeof value !== 'string') {
    return false;
  }
  const tokens = value
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (tokens.length === 0 || isSplitDefaultWildcard(tokens)) {
    return false;
  }
  return !tokens.some(isWildcardCidrToken);
}

export function readStr(row: Record<string, unknown>, key: string): string {
  const val = row[key];
  return typeof val === 'string' ? val.trim() : '';
}

function isEmptyAttrValue(value: unknown): boolean {
  return typeof value === 'string' && value.trim().length === 0;
}

function shouldAssignMergedAttr(
  target: Record<string, unknown>,
  key: string,
  value: unknown
): boolean {
  if (value === undefined || value === null) {
    return false;
  }
  return !isEmptyAttrValue(value) || !Object.hasOwn(target, key);
}

export function mergeNonEmptyAttrs(
  target: Record<string, unknown>,
  source: Record<string, unknown> | undefined
): void {
  if (!source) {
    return;
  }
  for (const [key, value] of Object.entries(source)) {
    if (shouldAssignMergedAttr(target, key, value)) {
      target[key] = value;
    }
  }
}
