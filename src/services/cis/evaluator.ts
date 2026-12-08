// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type {
  HardwareOptionalResult,
  MikrotikRestClient,
  PrintQueryOptions,
  TimeoutTier,
} from '../../mikrotik/client.js';
import {
  CIS_BASE_CATALOG,
  CIS_CORP_CATALOG,
  CIS_ISP_CATALOG,
  FULL_CIS_CATALOG,
} from './catalog.js';
import { isChrHardware, isVersionAtLeast724, makeFailClosedFinding } from './helpers.js';
import { BASE_RULE_EVALUATORS } from './rulesBase.js';
import { CORP_RULE_EVALUATORS } from './rulesCorp.js';
import { ISP_RULE_EVALUATORS } from './rulesIsp.js';
import type {
  CisAuditContext,
  CisDirectiveFinding,
  CisDirectiveMeta,
  CisProfile,
  CisRuleEvaluator,
} from './types.js';

const ALL_EVALUATORS: Readonly<Record<string, CisRuleEvaluator>> = {
  ...BASE_RULE_EVALUATORS,
  ...ISP_RULE_EVALUATORS,
  ...CORP_RULE_EVALUATORS,
};

const PROFILE_CATALOGS: Readonly<Record<CisProfile, readonly CisDirectiveMeta[]>> = {
  all: FULL_CIS_CATALOG,
  base: CIS_BASE_CATALOG,
  isp: CIS_ISP_CATALOG,
  corp: CIS_CORP_CATALOG,
};

export interface CisAuditReport {
  readonly router_id: string;
  readonly profile: CisProfile;
  readonly routeros_version: string;
  readonly is_chr: boolean;
  readonly score: number;
  readonly summary: {
    readonly total: number;
    readonly applicable: number;
    readonly passed: number;
    readonly warned: number;
    readonly failed: number;
    readonly fail_closed: number;
    readonly exempt_or_na: number;
  };
  readonly findings: readonly CisDirectiveFinding[];
}

async function evaluateSingleDirective(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const fn = ALL_EVALUATORS[meta.id];
  if (!fn) {
    return makeFailClosedFinding(meta, new Error(`Missing CIS evaluator for ${meta.id}`));
  }
  try {
    return await fn(ctx, meta);
  } catch (err) {
    return makeFailClosedFinding(meta, err);
  }
}

const OVERLAPPING_CORP_IDS_WHEN_210_PRESENT: ReadonlySet<string> = new Set([
  'CIS-3.02',
  'CIS-3.03',
]);

function deduplicateScoreFindings(
  findings: readonly CisDirectiveFinding[]
): readonly CisDirectiveFinding[] {
  const hasCis210 = findings.some((f) => f.id === 'CIS-2.10');
  if (!hasCis210) {
    return findings;
  }
  return findings.filter((f) => !OVERLAPPING_CORP_IDS_WHEN_210_PRESENT.has(f.id));
}

function calculateEarnedPercentage(findings: readonly CisDirectiveFinding[]): number {
  const passed = findings.filter((f) => f.status === 'PASS').length;
  const warned = findings.filter((f) => f.status === 'WARN').length;
  const exemptOrNa = findings.filter(
    (f) => f.status === 'EXEMPT_CHR' || f.status === 'NOT_APPLICABLE'
  ).length;
  const applicable = findings.length - exemptOrNa;
  const earned = passed + warned * 0.5;
  return applicable > 0 ? Math.round((earned / applicable) * 100) : 100;
}

export function computeCisScore(findings: readonly CisDirectiveFinding[]): {
  readonly score: number;
  readonly summary: CisAuditReport['summary'];
} {
  const passed = findings.filter((f) => f.status === 'PASS').length;
  const warned = findings.filter((f) => f.status === 'WARN').length;
  const failed = findings.filter((f) => f.status === 'FAIL').length;
  const failClosed = findings.filter((f) => f.status === 'FAIL_CLOSED').length;
  const exemptOrNa = findings.filter(
    (f) => f.status === 'EXEMPT_CHR' || f.status === 'NOT_APPLICABLE'
  ).length;
  const applicable = findings.length - exemptOrNa;
  const score = calculateEarnedPercentage(deduplicateScoreFindings(findings));
  return {
    score,
    summary: {
      total: findings.length,
      applicable,
      passed,
      warned,
      failed,
      fail_closed: failClosed,
      exempt_or_na: exemptOrNa,
    },
  };
}

function normalizeAuditMenuPath(menuPath: string): string {
  let clean = menuPath;
  while (clean.startsWith('/')) {
    clean = clean.slice(1);
  }
  return clean;
}

function toCanonicalList(items?: readonly string[]): readonly string[] {
  return items && items.length > 0 ? items : [];
}

function buildPrintCacheKey(menuPath: string, options: PrintQueryOptions = {}): string {
  const cleanPath = normalizeAuditMenuPath(menuPath);
  const tier = options.timeoutTier ?? 'standard';
  const parts = [toCanonicalList(options.proplist), toCanonicalList(options.query)];
  return `print:${cleanPath}:${tier}:${JSON.stringify(parts)}`;
}

function memoizeAuditRead<T>(
  cache: Map<string, Promise<unknown>>,
  key: string,
  load: () => Promise<T>
): Promise<T> {
  const existing = cache.get(key);
  if (existing !== undefined) {
    return existing as Promise<T>;
  }
  const pending = load();
  cache.set(key, pending);
  return pending;
}

export function createMemoizedAuditClient(client: MikrotikRestClient): MikrotikRestClient {
  const cache = new Map<string, Promise<unknown>>();
  return Object.assign(Object.create(client) as MikrotikRestClient, {
    get: <T = unknown>(menuPath: string, timeoutTier?: TimeoutTier): Promise<T> =>
      memoizeAuditRead(
        cache,
        `get:${normalizeAuditMenuPath(menuPath)}:${timeoutTier ?? 'standard'}`,
        () => client.get<T>(menuPath, timeoutTier)
      ),
    getHardwareOptional: <T = unknown>(
      menuPath: string,
      timeoutTier?: TimeoutTier
    ): Promise<HardwareOptionalResult<T>> =>
      memoizeAuditRead(
        cache,
        `hw:${normalizeAuditMenuPath(menuPath)}:${timeoutTier ?? 'standard'}`,
        () => client.getHardwareOptional<T>(menuPath, timeoutTier)
      ),
    print: <T = Record<string, unknown>>(
      menuPath: string,
      options?: PrintQueryOptions
    ): Promise<T[]> =>
      memoizeAuditRead(cache, buildPrintCacheKey(menuPath, options), () =>
        client.print<T>(menuPath, options)
      ),
  });
}

export async function runCisAudit(
  client: MikrotikRestClient,
  profile: CisProfile = 'all'
): Promise<CisAuditReport> {
  const auditClient = createMemoizedAuditClient(client);
  const resource = await auditClient.get<Record<string, unknown>>('system/resource');
  const { version, atLeast724 } = isVersionAtLeast724(resource.version);
  const ctx: CisAuditContext = {
    client: auditClient,
    isChr: isChrHardware(resource),
    isAtLeast724: atLeast724,
    version,
    resource,
  };
  const directives = PROFILE_CATALOGS[profile];
  const findings = await Promise.all(directives.map((meta) => evaluateSingleDirective(ctx, meta)));
  const { score, summary } = computeCisScore(findings);
  return {
    router_id: client.router.router_id,
    profile,
    routeros_version: typeof resource.version === 'string' ? resource.version : 'unknown',
    is_chr: ctx.isChr,
    score,
    summary,
    findings,
  };
}
