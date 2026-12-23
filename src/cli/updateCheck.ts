// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { redactErrorMessage } from '../security/redactor.js';
import {
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  assertAllowedNpmRegistryUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
  type SafeExternalFetchOptions,
} from '../security/ssrfGuard.js';
import { PACKAGE_VERSION } from '../utils/version.js';

export interface UpdateCheckResult {
  readonly status: 'up_to_date' | 'update_available' | 'error' | 'skipped_offline';
  readonly current_version: string;
  readonly latest_version?: string;
  readonly update_available: boolean;
  readonly upgrade_command?: string;
  readonly error?: string;
}

export interface ProbeUpdateOptions {
  readonly offline: boolean;
  readonly currentVersion?: string;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly fetchLatestVersionFn?: () => Promise<string>;
}

const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
export const RECOMMENDED_UPGRADE_COMMAND = 'npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade';

export function parseStrictSemver(raw: string): readonly [number, number, number] | null {
  const match = STRICT_SEMVER_RE.exec(raw.trim());
  if (match === null) {
    return null;
  }
  return [
    Number.parseInt(match[1]!, 10),
    Number.parseInt(match[2]!, 10),
    Number.parseInt(match[3]!, 10),
  ];
}

function compareSemverTuples(
  latest: readonly [number, number, number],
  current: readonly [number, number, number]
): number {
  for (let i = 0; i < 3; i += 1) {
    const diff = latest[i]! - current[i]!;
    if (diff !== 0) {
      return diff;
    }
  }
  return 0;
}

export function isNewerSemver(latest: string, current: string): boolean {
  const latestTuple = parseStrictSemver(latest);
  const currentTuple = parseStrictSemver(current);
  if (latestTuple === null || currentTuple === null) {
    return false;
  }
  return compareSemverTuples(latestTuple, currentTuple) > 0;
}

function buildUpdateError(currentVersion: string, err: unknown): UpdateCheckResult {
  return {
    status: 'error',
    current_version: currentVersion,
    update_available: false,
    error: redactErrorMessage(err).slice(0, 200),
  };
}

function buildUpdateComparison(currentVersion: string, latestVersion: string): UpdateCheckResult {
  if (isNewerSemver(latestVersion, currentVersion)) {
    return {
      status: 'update_available',
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    };
  }
  return {
    status: 'up_to_date',
    current_version: currentVersion,
    latest_version: latestVersion,
    update_available: false,
  };
}

function parseJsonRecord(body: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === 'object' && parsed !== null
      ? (parsed as Readonly<Record<string, unknown>>)
      : null;
  } catch {
    return null;
  }
}

function extractValidSemverField(body: string): string | null {
  const record = parseJsonRecord(body);
  const version = record?.version;
  if (typeof version !== 'string' || parseStrictSemver(version) === null) {
    return null;
  }
  return version.trim();
}

function buildNpmFetchOptions(opts: ProbeUpdateOptions): SafeExternalFetchOptions {
  return {
    timeoutMs: 5_000,
    maxBytes: MAX_NPM_REGISTRY_BYTES,
    headers: { accept: 'application/json' },
    allowedRedirectValidator: assertAllowedNpmRegistryUrl,
    ...(opts.fetchFn !== undefined ? { fetchFn: opts.fetchFn } : {}),
    ...(opts.dnsLookupFn !== undefined ? { dnsLookupFn: opts.dnsLookupFn } : {}),
  };
}

function evaluateNpmRegistryResponse(
  currentVersion: string,
  status: number,
  body: string
): UpdateCheckResult {
  if (status !== 200) {
    return buildUpdateError(currentVersion, `npm registry returned HTTP ${status}`);
  }
  const latestVersion = extractValidSemverField(body);
  if (latestVersion === null) {
    return buildUpdateError(currentVersion, 'Invalid npm registry version metadata.');
  }
  return buildUpdateComparison(currentVersion, latestVersion);
}

async function resolveCustomLatest(
  currentVersion: string,
  fn: () => Promise<string>
): Promise<UpdateCheckResult> {
  const latest = (await fn()).trim();
  if (parseStrictSemver(latest) === null) {
    return buildUpdateError(currentVersion, 'Invalid npm registry version metadata.');
  }
  return buildUpdateComparison(currentVersion, latest);
}

export async function probeNpmUpdateCheck(opts: ProbeUpdateOptions): Promise<UpdateCheckResult> {
  const currentVersion = opts.currentVersion ?? PACKAGE_VERSION;
  if (opts.offline) {
    return { status: 'skipped_offline', current_version: currentVersion, update_available: false };
  }
  try {
    if (opts.fetchLatestVersionFn !== undefined) {
      return await resolveCustomLatest(currentVersion, opts.fetchLatestVersionFn);
    }
    const res = await safeExternalFetch(
      assertAllowedNpmRegistryUrl(NPM_PACKAGE_LATEST_URL),
      buildNpmFetchOptions(opts)
    );
    return evaluateNpmRegistryResponse(currentVersion, res.status, res.body);
  } catch (err) {
    return buildUpdateError(currentVersion, err);
  }
}

export function toLegacyLatestVersionString(check: UpdateCheckResult): string {
  if (check.status === 'skipped_offline') {
    return 'skipped_offline';
  }
  return check.latest_version ?? 'unavailable';
}
