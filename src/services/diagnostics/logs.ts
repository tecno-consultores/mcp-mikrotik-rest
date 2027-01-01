// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import {
  MAX_READONLY_OFFSET,
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
  stripVolatileReadonlyCounters,
  validateReadonlyGroupBy,
  type HighCardinalityPolicy,
} from '../../mikrotik/readonlyGuard.js';
import { BGP_COMMUNITY_ALLOWLIST, redactSecrets } from '../../security/redactor.js';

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
  readonly group_by?: string;
}

export interface ReadonlyQueryGroup {
  readonly value: string;
  readonly count: number;
}

interface PaginationGuidanceInput {
  readonly hasMore: boolean;
  readonly offset: number;
  readonly returnedCount: number;
  readonly totalCount: number;
  readonly totalRows: number;
  readonly grouped: boolean;
}

interface ReadonlyQueryContext {
  readonly routerId: string;
  readonly rosPath: string;
  readonly policy: HighCardinalityPolicy;
  readonly compactEnabled: boolean;
  readonly offset: number;
  readonly rows: readonly Record<string, unknown>[];
}

const WIDE_ROW_KEY_THRESHOLD = 8;
const EMPTY_GROUP_VALUE = '(empty)';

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

function resolveGroupedProplist(
  requested: readonly string[] | undefined,
  groupBy: string
): readonly string[] {
  if (!requested?.length) {
    return [groupBy];
  }
  return requested.includes(groupBy) ? requested : [...requested, groupBy];
}

function resolveQueryProplist(
  requested: readonly string[] | undefined,
  defaultProplist: readonly string[] | undefined,
  groupBy: string | undefined
): readonly string[] | undefined {
  if (groupBy !== undefined) {
    return resolveGroupedProplist(requested, groupBy);
  }
  return resolveEffectiveProplist(requested, defaultProplist);
}

function formatNonEmptyGroupValue(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return JSON.stringify(value);
}

function normalizeGroupValue(value: unknown): string {
  if (value === undefined || value === null || value === '') {
    return EMPTY_GROUP_VALUE;
  }
  return formatNonEmptyGroupValue(value);
}

function extractRedactedGroupValue(row: Record<string, unknown>, groupBy: string): string {
  const raw = Object.hasOwn(row, groupBy) ? row[groupBy] : undefined;
  const wrapped = Object.create(null) as Record<string, unknown>;
  wrapped[groupBy] = raw;
  const redacted = redactSecrets(wrapped, { allowlistKeys: BGP_COMMUNITY_ALLOWLIST });
  return normalizeGroupValue(redacted[groupBy]);
}

function compareGroupEntries(a: ReadonlyQueryGroup, b: ReadonlyQueryGroup): number {
  if (b.count !== a.count) {
    return b.count - a.count;
  }
  return a.value < b.value ? -1 : 1;
}

function aggregateRowsByField(
  rows: readonly Record<string, unknown>[],
  groupBy: string
): ReadonlyQueryGroup[] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const value = extractRedactedGroupValue(row, groupBy);
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([value, count]) => ({ value, count }))
    .sort(compareGroupEntries);
}

function buildPaginationHint(
  args: PaginationGuidanceInput,
  nextOffset: number | undefined
): string {
  const subject = args.grouped
    ? `${args.returnedCount} of ${args.totalCount} groups from ${args.totalRows} rows`
    : `${args.returnedCount} of ${args.totalCount} rows`;
  const narrowTip = args.grouped ? 'filters' : 'filters, proplist, or group_by';
  if (nextOffset !== undefined) {
    return `Showing ${subject} (offset ${args.offset}). Call again with offset=${nextOffset} for the next page, or narrow results with ${narrowTip}.`;
  }
  return `Showing ${subject} (offset ${args.offset}). Next offset exceeds max offset (${MAX_READONLY_OFFSET}); narrow results with ${narrowTip}.`;
}

function buildPaginationGuidance(args: PaginationGuidanceInput): Record<string, unknown> {
  if (!args.hasMore) {
    return {};
  }
  const candidateNext = args.offset + args.returnedCount;
  const nextOffset = candidateNext <= MAX_READONLY_OFFSET ? candidateNext : undefined;
  return {
    ...(nextOffset !== undefined ? { next_offset: nextOffset } : {}),
    pagination_hint: buildPaginationHint(args, nextOffset),
  };
}

function buildGroupedQueryResponse(
  ctx: ReadonlyQueryContext,
  groupBy: string
): Record<string, unknown> {
  const allGroups = aggregateRowsByField(ctx.rows, groupBy);
  const pagedGroups = allGroups.slice(ctx.offset);
  const hasMore = pagedGroups.length > ctx.policy.effectiveLimit;
  const groups = pagedGroups.slice(0, ctx.policy.effectiveLimit);
  const pagination = buildPaginationGuidance({
    hasMore,
    offset: ctx.offset,
    returnedCount: groups.length,
    totalCount: allGroups.length,
    totalRows: ctx.rows.length,
    grouped: true,
  });
  return {
    router_id: ctx.routerId,
    ros_path: ctx.rosPath,
    high_cardinality_table: ctx.policy.highCardinality,
    compact: ctx.compactEnabled,
    total_available: ctx.rows.length,
    offset: ctx.offset,
    returned_count: groups.length,
    total_returned: groups.length,
    has_more: hasMore,
    truncated: hasMore,
    ...pagination,
    group_by: groupBy,
    total_groups: allGroups.length,
    groups,
    items: [],
  };
}

function buildRowQueryResponse(
  ctx: ReadonlyQueryContext,
  effectiveProplist: readonly string[] | undefined
): Record<string, unknown> {
  const pagedRows = ctx.offset > 0 ? ctx.rows.slice(ctx.offset) : ctx.rows;
  const capped = applyRowCapAndRedact(pagedRows, ctx.policy.effectiveLimit);
  const items = ctx.compactEnabled ? stripVolatileReadonlyCounters(capped.items) : capped.items;
  const hasMore = ctx.offset + items.length < ctx.rows.length;
  const pagination = buildPaginationGuidance({
    hasMore,
    offset: ctx.offset,
    returnedCount: items.length,
    totalCount: ctx.rows.length,
    totalRows: ctx.rows.length,
    grouped: false,
  });
  const proplistHint = buildProplistHint(effectiveProplist, items);
  return {
    router_id: ctx.routerId,
    ros_path: ctx.rosPath,
    high_cardinality_table: ctx.policy.highCardinality,
    compact: ctx.compactEnabled,
    total_available: ctx.rows.length,
    offset: ctx.offset,
    returned_count: items.length,
    total_returned: items.length,
    has_more: hasMore,
    truncated: capped.truncated,
    ...pagination,
    ...(proplistHint !== undefined ? { proplist_hint: proplistHint } : {}),
    items,
  };
}

export async function executeReadonlyQuery(
  client: MikrotikRestClient,
  params: ReadonlyQueryParams
): Promise<Record<string, unknown>> {
  const normalizedPath = assertReadonlyPathAllowed(params.ros_path);
  const groupBy =
    params.group_by !== undefined ? validateReadonlyGroupBy(params.group_by) : undefined;
  const policy = evaluateHighCardinalityPolicy(normalizedPath, params.filters, params.limit);
  const query = buildRpnQueryFromFilters(params.filters);
  const effectiveProplist = resolveQueryProplist(params.proplist, policy.defaultProplist, groupBy);
  const raw = await client.postCommand<unknown>(
    `${normalizedPath}/print`,
    buildPrintBody(effectiveProplist, query),
    policy.highCardinality ? 'diagnostic' : 'standard'
  );
  const ctx: ReadonlyQueryContext = {
    routerId: client.router.router_id,
    rosPath: normalizedPath,
    policy,
    compactEnabled: params.compact === true,
    offset: normalizeOffset(params.offset),
    rows: normalizePrintRows(raw),
  };
  return groupBy !== undefined
    ? buildGroupedQueryResponse(ctx, groupBy)
    : buildRowQueryResponse(ctx, effectiveProplist);
}
