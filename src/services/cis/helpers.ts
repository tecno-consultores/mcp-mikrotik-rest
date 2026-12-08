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

export function makeFailClosedFinding(meta: CisDirectiveMeta, err: unknown): CisDirectiveFinding {
  const isForbidden = err instanceof MikrotikRestError && err.status === 403;
  const reason = isForbidden
    ? `INSUFFICIENT_POLICY: HTTP 403 querying RouterOS menu (${redactErrorMessage(err)})`
    : `ERROR_FAIL_CLOSED: ${redactErrorMessage(err)}`;
  const remediation = isForbidden
    ? `${meta.remediation} Grant RouterOS policy "read,policy,rest-api" to evaluate this directive.`
    : meta.remediation;
  return {
    id: meta.id,
    category: meta.category,
    title: meta.title,
    status: 'FAIL_CLOSED',
    reason,
    remediation,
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

function isWildcardCidrToken(token: string): boolean {
  return token === '0.0.0.0/0' || token === '::/0' || token.endsWith('/0');
}

export function hasNonEmptyRestriction(value: unknown): boolean {
  if (typeof value !== 'string') {
    return false;
  }
  const tokens = value
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (tokens.length === 0) {
    return false;
  }
  return !tokens.some(isWildcardCidrToken);
}

export function readStr(row: Record<string, unknown>, key: string): string {
  const val = row[key];
  return typeof val === 'string' ? val.trim() : '';
}
