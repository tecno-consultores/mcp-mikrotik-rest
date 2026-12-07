// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import {
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
} from '../../mikrotik/readonlyGuard.js';
import { redactSecrets } from '../../security/redactor.js';

export type LogSeverity = 'debug' | 'info' | 'warning' | 'error' | 'critical';

const SEVERITY_RANK: Readonly<Record<LogSeverity, number>> = {
  debug: 0,
  info: 1,
  warning: 2,
  error: 3,
  critical: 4,
};

export interface RouterLogsFilter {
  readonly limit?: number;
  readonly severity_min?: LogSeverity;
  readonly topic_contains?: string;
  readonly search_text?: string;
}

function inferLogSeverityRank(topics: string): number {
  const lower = topics.toLowerCase();
  if (lower.includes('critical')) {
    return SEVERITY_RANK.critical;
  }
  if (lower.includes('error')) {
    return SEVERITY_RANK.error;
  }
  if (lower.includes('warning')) {
    return SEVERITY_RANK.warning;
  }
  return lower.includes('debug') ? SEVERITY_RANK.debug : SEVERITY_RANK.info;
}

function containsCaseInsensitive(haystack: unknown, needle: string | undefined): boolean {
  if (!needle) {
    return true;
  }
  const str = typeof haystack === 'string' ? haystack : '';
  return str.toLowerCase().includes(needle.toLowerCase());
}

function matchesLogText(row: Record<string, unknown>, filter: RouterLogsFilter): boolean {
  return (
    containsCaseInsensitive(row.topics, filter.topic_contains) &&
    containsCaseInsensitive(row.message, filter.search_text)
  );
}

function matchesLogRow(row: Record<string, unknown>, filter: RouterLogsFilter): boolean {
  if (filter.severity_min) {
    const topics = typeof row.topics === 'string' ? row.topics : '';
    if (inferLogSeverityRank(topics) < SEVERITY_RANK[filter.severity_min]) {
      return false;
    }
  }
  return matchesLogText(row, filter);
}

export async function getRouterLogs(
  client: MikrotikRestClient,
  filter: RouterLogsFilter = {}
): Promise<{
  readonly router_id: string;
  readonly total_matched: number;
  readonly returned: number;
  readonly entries: readonly Record<string, unknown>[];
}> {
  const limit = Math.min(Math.max(1, filter.limit ?? 50), 500);
  const raw = await client.print<Record<string, unknown>>('log');
  const matched = raw.filter((row) => matchesLogRow(row, filter));
  const recent = matched.slice(-limit);
  return {
    router_id: client.router.router_id,
    total_matched: matched.length,
    returned: recent.length,
    entries: redactSecrets(recent),
  };
}

export interface ReadonlyQueryParams {
  readonly ros_path: string;
  readonly filters?: Record<string, string>;
  readonly proplist?: readonly string[];
  readonly limit?: number;
}

function buildRpnQueryFromFilters(filters: Record<string, string> | undefined): string[] {
  if (!filters) {
    return [];
  }
  return Object.entries(filters).map(([k, v]) => `=${k}=${v}`);
}

function normalizePrintRows(raw: unknown): Record<string, unknown>[] {
  if (Array.isArray(raw)) {
    return raw as Record<string, unknown>[];
  }
  if (typeof raw === 'object' && raw !== null && Object.keys(raw).length > 0) {
    return [raw as Record<string, unknown>];
  }
  return [];
}

function buildPrintBody(
  proplist: readonly string[] | undefined,
  query: readonly string[]
): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  if (proplist?.length) {
    body['.proplist'] = [...proplist];
  }
  if (query.length > 0) {
    body['.query'] = [...query];
  }
  return body;
}

export async function executeReadonlyQuery(
  client: MikrotikRestClient,
  params: ReadonlyQueryParams
): Promise<Record<string, unknown>> {
  const normalizedPath = assertReadonlyPathAllowed(params.ros_path);
  const policy = evaluateHighCardinalityPolicy(normalizedPath, params.filters, params.limit);
  const query = buildRpnQueryFromFilters(params.filters);
  const raw = await client.postCommand<unknown>(
    `${normalizedPath}/print`,
    buildPrintBody(params.proplist, query)
  );
  const rows = normalizePrintRows(raw);
  const capped = applyRowCapAndRedact(rows, policy.effectiveLimit);
  return {
    router_id: client.router.router_id,
    ros_path: normalizedPath,
    high_cardinality_table: policy.highCardinality,
    total_returned: capped.totalReturned,
    truncated: capped.truncated,
    items: capped.items,
  };
}
