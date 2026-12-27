// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import {
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
  stripVolatileReadonlyCounters,
} from '../../mikrotik/readonlyGuard.js';
import { redactSecrets } from '../../security/redactor.js';

export type LogSeverity = 'debug' | 'info' | 'warning' | 'error' | 'critical';

const SEVERITY_RANK: ReadonlyMap<LogSeverity, number> = new Map<LogSeverity, number>([
  ['debug', 0],
  ['info', 1],
  ['warning', 2],
  ['error', 3],
  ['critical', 4],
]);

export interface RouterLogsFilter {
  readonly limit?: number;
  readonly severity_min?: LogSeverity;
  readonly topic_contains?: string;
  readonly topics?: string | readonly string[];
  readonly search_text?: string;
}

function normalizeTopicsString(rawTopics: unknown): string {
  if (typeof rawTopics === 'string') {
    return rawTopics;
  }
  if (Array.isArray(rawTopics)) {
    return rawTopics.filter((t): t is string => typeof t === 'string').join(',');
  }
  return '';
}

const SEVERITY_TOKENS: readonly (readonly [string, number])[] = Object.freeze([
  ['critical', 4],
  ['error', 3],
  ['warning', 2],
  ['debug', 0],
]);

function splitTopicTokenSet(topicsText: string): Set<string> {
  return new Set(
    topicsText
      .toLowerCase()
      .split(',')
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
  );
}

function inferLogSeverityRank(topics: string): number {
  const tokenSet = splitTopicTokenSet(topics);
  const matched = SEVERITY_TOKENS.find(([token]) => tokenSet.has(token));
  return matched ? matched[1] : 1;
}

function containsCaseInsensitive(haystack: unknown, needle: string | undefined): boolean {
  if (!needle) {
    return true;
  }
  const str = typeof haystack === 'string' ? haystack : '';
  return str.toLowerCase().includes(needle.toLowerCase());
}

function normalizeTopicQueryTokens(topics: string | readonly string[] | undefined): string[] {
  if (topics === undefined) {
    return [];
  }
  const list = typeof topics === 'string' ? topics.split(',') : topics;
  return list.map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0);
}

function matchesTopicsFilter(
  topicsText: string,
  topics: string | readonly string[] | undefined
): boolean {
  const wanted = normalizeTopicQueryTokens(topics);
  if (wanted.length === 0) {
    return true;
  }
  const tokenSet = splitTopicTokenSet(topicsText);
  return wanted.some((token) => tokenSet.has(token));
}

function matchesLogText(
  row: Record<string, unknown>,
  topicsText: string,
  filter: RouterLogsFilter
): boolean {
  return (
    containsCaseInsensitive(topicsText, filter.topic_contains) &&
    matchesTopicsFilter(topicsText, filter.topics) &&
    containsCaseInsensitive(row.message, filter.search_text)
  );
}

function matchesLogRow(row: Record<string, unknown>, filter: RouterLogsFilter): boolean {
  const topicsText = normalizeTopicsString(row.topics);
  const minRank = filter.severity_min ? SEVERITY_RANK.get(filter.severity_min) : undefined;
  if (minRank !== undefined && inferLogSeverityRank(topicsText) < minRank) {
    return false;
  }
  return matchesLogText(row, topicsText, filter);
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
  const redactedRows = redactSecrets(raw);
  const matched = redactedRows.filter((row) => matchesLogRow(row, filter));
  const recent = matched.slice(-limit);
  return {
    router_id: client.router.router_id,
    total_matched: matched.length,
    returned: recent.length,
    entries: recent,
  };
}

export interface ReadonlyQueryParams {
  readonly ros_path: string;
  readonly filters?: Record<string, string>;
  readonly proplist?: readonly string[];
  readonly limit?: number;
  readonly offset?: number;
  readonly compact?: boolean;
}

const WIDE_ROW_KEY_THRESHOLD = 8;

function normalizeOffset(rawOffset: number | undefined): number {
  if (rawOffset === undefined || !Number.isFinite(rawOffset)) {
    return 0;
  }
  return Math.max(0, Math.trunc(rawOffset));
}

function maxRowFieldCount(rows: readonly Record<string, unknown>[]): number {
  return rows.reduce((max, row) => Math.max(max, Object.keys(row).length), 0);
}

function buildProplistHint(
  proplist: readonly string[] | undefined,
  rows: readonly Record<string, unknown>[]
): string | undefined {
  if (proplist?.length) {
    return undefined;
  }
  const maxKeys = maxRowFieldCount(rows);
  if (maxKeys < WIDE_ROW_KEY_THRESHOLD) {
    return undefined;
  }
  return `Rows have ${maxKeys} fields; pass "proplist" or "compact": true to reduce payload size.`;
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

function resolveEffectiveProplist(
  requested: readonly string[] | undefined,
  defaultProplist: readonly string[] | undefined
): readonly string[] | undefined {
  return requested?.length ? requested : defaultProplist;
}

export async function executeReadonlyQuery(
  client: MikrotikRestClient,
  params: ReadonlyQueryParams
): Promise<Record<string, unknown>> {
  const normalizedPath = assertReadonlyPathAllowed(params.ros_path);
  const policy = evaluateHighCardinalityPolicy(normalizedPath, params.filters, params.limit);
  const query = buildRpnQueryFromFilters(params.filters);
  const effectiveProplist = resolveEffectiveProplist(params.proplist, policy.defaultProplist);
  const raw = await client.postCommand<unknown>(
    `${normalizedPath}/print`,
    buildPrintBody(effectiveProplist, query),
    policy.highCardinality ? 'diagnostic' : 'standard'
  );
  const rows = normalizePrintRows(raw);
  const offset = normalizeOffset(params.offset);
  const pagedRows = offset > 0 ? rows.slice(offset) : rows;
  const capped = applyRowCapAndRedact(pagedRows, policy.effectiveLimit);
  const compactEnabled = params.compact === true;
  const items = compactEnabled ? stripVolatileReadonlyCounters(capped.items) : capped.items;
  const proplistHint = buildProplistHint(effectiveProplist, items);
  return {
    router_id: client.router.router_id,
    ros_path: normalizedPath,
    high_cardinality_table: policy.highCardinality,
    compact: compactEnabled,
    total_available: rows.length,
    offset,
    returned_count: items.length,
    total_returned: items.length,
    has_more: offset + items.length < rows.length,
    truncated: capped.truncated,
    ...(proplistHint !== undefined ? { proplist_hint: proplistHint } : {}),
    items,
  };
}
