// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry } from '../mikrotik/client.js';
import {
  compareRouterOsVersions,
  parseRouterOsVersion,
  type ParsedRouterOsVersion,
} from '../mikrotik/normalizers.js';
import { redactErrorMessage } from '../security/redactor.js';
import { NVD_CVE_API_URL, assertAllowedNvdUrl, safeExternalFetch } from '../security/ssrfGuard.js';

export interface CveRangeSpec {
  readonly minInclusive?: string;
  readonly minExclusive?: string;
  readonly maxExclusive?: string;
  readonly maxInclusive?: string;
}

export interface NormalizedCveRecord {
  readonly cve_id: string;
  readonly summary: string;
  readonly cvss_version: '4.0' | '3.1' | '3.0' | '2.0' | 'unknown';
  readonly cvss_score: number | null;
  readonly severity: string;
  readonly affected_ranges: readonly CveRangeSpec[];
  readonly source: 'nvd_live' | 'offline_seed';
}

export const OFFLINE_ROUTEROS_V7_CVE_SEED: readonly NormalizedCveRecord[] = Object.freeze([
  {
    cve_id: 'CVE-2023-30799',
    summary: 'MikroTik RouterOS privilege escalation from admin to super-admin via WinBox/HTTP.',
    cvss_version: '3.1',
    cvss_score: 9.1,
    severity: 'CRITICAL',
    affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.7' }],
    source: 'offline_seed',
  },
  {
    cve_id: 'CVE-2023-32154',
    summary: 'MikroTik RouterOS IPv6 Router Advertisement (RADVD) memory corruption vulnerability.',
    cvss_version: '3.1',
    cvss_score: 7.5,
    severity: 'HIGH',
    affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.9.1' }],
    source: 'offline_seed',
  },
  {
    cve_id: 'CVE-2024-54772',
    summary:
      'MikroTik RouterOS WinBox unauthenticated account enumeration via timing/response discrepancy.',
    cvss_version: '3.1',
    cvss_score: 5.3,
    severity: 'MEDIUM',
    affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.18' }],
    source: 'offline_seed',
  },
  {
    cve_id: 'CVE-2025-10948',
    summary:
      'MikroTik RouterOS REST API (libjson.so parse_json_element) remote buffer overflow vulnerability.',
    cvss_version: '4.0',
    cvss_score: 7.4,
    severity: 'HIGH',
    affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20.1' }],
    source: 'offline_seed',
  },
  {
    cve_id: 'CVE-2026-39042',
    summary:
      'MikroTik RouterOS IPC (libumsg.so unflatten) integer overflow remote denial of service.',
    cvss_version: '3.1',
    cvss_score: 7.5,
    severity: 'HIGH',
    affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.21.4' }],
    source: 'offline_seed',
  },
]);

const NVD_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const NEGATIVE_CACHE_TTL_MS = 5 * 60 * 1000;
const NVD_PAGE_SIZE = 200;
const MAX_NVD_PAGES = 10;
const CVE_PROBE_CONCURRENCY = 5;
const CPE_CHANNEL_TOKENS: ReadonlySet<string> = new Set([
  'stable',
  'long-term',
  'long_term',
  'ltr',
  'testing',
  'development',
]);

interface CachedNvdFeed {
  readonly fetchedAtMs: number;
  readonly records: readonly NormalizedCveRecord[];
}

export interface LoadedCveCatalog {
  readonly source: 'nvd_live' | 'nvd_cache' | 'offline_seed';
  readonly records: readonly NormalizedCveRecord[];
}

export class CveFeedCache {
  private entry: CachedNvdFeed | null = null;
  private lastFailureMs: number | null = null;
  private inFlight: Promise<LoadedCveCatalog> | null = null;

  get(nowMs: number = Date.now()): readonly NormalizedCveRecord[] | null {
    if (!this.entry) {
      return null;
    }
    return nowMs - this.entry.fetchedAtMs < NVD_CACHE_TTL_MS ? this.entry.records : null;
  }

  set(records: readonly NormalizedCveRecord[], nowMs: number = Date.now()): void {
    this.entry = { fetchedAtMs: nowMs, records };
    this.lastFailureMs = null;
  }

  isNegativelyCached(nowMs: number = Date.now()): boolean {
    return this.lastFailureMs !== null && nowMs - this.lastFailureMs < NEGATIVE_CACHE_TTL_MS;
  }

  markFailure(nowMs: number = Date.now()): void {
    this.lastFailureMs = nowMs;
  }

  runInFlight(loader: () => Promise<LoadedCveCatalog>): Promise<LoadedCveCatalog> {
    if (this.inFlight !== null) {
      return this.inFlight;
    }
    const task = loader().finally(() => {
      this.inFlight = null;
    });
    this.inFlight = task;
    return task;
  }
}

interface CvssSelection {
  readonly cvss_version: NormalizedCveRecord['cvss_version'];
  readonly cvss_score: number | null;
  readonly severity: string;
}

function readCvssSeverity(data: { baseSeverity?: unknown } | undefined, fallback: unknown): string {
  const raw = data?.baseSeverity ?? fallback;
  return typeof raw === 'string' ? raw.toUpperCase() : 'UNKNOWN';
}

function parseCvssEntry(
  rawEntry: unknown,
  version: NormalizedCveRecord['cvss_version']
): CvssSelection {
  const entry = rawEntry as {
    cvssData?: { baseScore?: unknown; baseSeverity?: unknown };
    baseSeverity?: unknown;
  };
  const data = entry?.cvssData;
  const score = typeof data?.baseScore === 'number' ? data.baseScore : null;
  return {
    cvss_version: version,
    cvss_score: score,
    severity: readCvssSeverity(data, entry?.baseSeverity),
  };
}

function pickPrimaryCvssEntry(list: readonly unknown[]): unknown {
  const primary = list.find(
    (item) =>
      typeof item === 'object' && item !== null && (item as { type?: unknown }).type === 'Primary'
  );
  return primary ?? list[0];
}

function readCvssMetricList(
  metrics: Record<string, unknown>,
  key: string,
  version: NormalizedCveRecord['cvss_version']
): CvssSelection | null {
  const list = metrics[key];
  if (!Array.isArray(list) || list.length === 0) {
    return null;
  }
  return parseCvssEntry(pickPrimaryCvssEntry(list), version);
}

export function extractHighestPriorityCvss(metrics: unknown): CvssSelection {
  if (typeof metrics !== 'object' || metrics === null) {
    return { cvss_version: 'unknown', cvss_score: null, severity: 'UNKNOWN' };
  }
  const rec = metrics as Record<string, unknown>;
  const order: readonly [string, NormalizedCveRecord['cvss_version']][] = [
    ['cvssMetricV40', '4.0'],
    ['cvssMetricV31', '3.1'],
    ['cvssMetricV30', '3.0'],
    ['cvssMetricV2', '2.0'],
  ];
  for (const [key, version] of order) {
    const found = readCvssMetricList(rec, key, version);
    if (found) {
      return found;
    }
  }
  return { cvss_version: 'unknown', cvss_score: null, severity: 'UNKNOWN' };
}

function optStr(record: Record<string, unknown>, key: string): string | undefined {
  const val = record[key];
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function assignIfDefined(
  target: Record<string, string>,
  key: string,
  val: string | undefined
): void {
  if (val !== undefined) {
    target[key] = val;
  }
}

function isRealCpeToken(token: string | undefined): token is string {
  return Boolean(token && token !== '*' && token !== '-');
}

function extractExactCpeVersion(criteria: string): string | undefined {
  const parts = criteria.split(':');
  const ver = parts[5];
  if (!isRealCpeToken(ver)) {
    return undefined;
  }
  const update = parts[6];
  if (!isRealCpeToken(update) || CPE_CHANNEL_TOKENS.has(update.toLowerCase())) {
    return ver;
  }
  return `${ver}${update}`;
}

function buildRangeSpec(bounds: {
  readonly minInc: string | undefined;
  readonly minExc: string | undefined;
  readonly maxExc: string | undefined;
  readonly maxInc: string | undefined;
}): CveRangeSpec | null {
  const out: Record<string, string> = {};
  assignIfDefined(out, 'minInclusive', bounds.minInc);
  assignIfDefined(out, 'minExclusive', bounds.minExc);
  assignIfDefined(out, 'maxExclusive', bounds.maxExc);
  assignIfDefined(out, 'maxInclusive', bounds.maxInc);
  return Object.keys(out).length > 0 ? out : null;
}

function extractRangeOrExactVersion(
  match: Record<string, unknown>,
  criteria: string
): CveRangeSpec | null {
  const ranged = buildRangeSpec({
    minInc: optStr(match, 'versionStartIncluding'),
    minExc: optStr(match, 'versionStartExcluding'),
    maxExc: optStr(match, 'versionEndExcluding'),
    maxInc: optStr(match, 'versionEndIncluding'),
  });
  if (ranged) {
    return ranged;
  }
  const exact = extractExactCpeVersion(criteria);
  return exact ? { minInclusive: exact, maxInclusive: exact } : null;
}

function extractCpeRangesFromMatch(match: Record<string, unknown>): CveRangeSpec | null {
  if (match.vulnerable === false) {
    return null;
  }
  const criteria = (optStr(match, 'criteria') ?? '').toLowerCase();
  return criteria.includes('mikrotik:routeros')
    ? extractRangeOrExactVersion(match, criteria)
    : null;
}

function pushMatchIfValid(rawMatch: unknown, ranges: CveRangeSpec[]): void {
  if (typeof rawMatch !== 'object' || rawMatch === null) {
    return;
  }
  const range = extractCpeRangesFromMatch(rawMatch as Record<string, unknown>);
  if (range) {
    ranges.push(range);
  }
}

function collectMatchArray(matches: unknown, ranges: CveRangeSpec[]): void {
  if (!Array.isArray(matches)) {
    return;
  }
  for (const m of matches) {
    pushMatchIfValid(m, ranges);
  }
}

function collectSingleNode(node: unknown, ranges: CveRangeSpec[]): void {
  const rec = node as { negate?: unknown; cpeMatch?: unknown; children?: unknown } | null;
  if (!rec || rec.negate === true) {
    return;
  }
  collectMatchArray(rec.cpeMatch, ranges);
  if (Array.isArray(rec.children)) {
    collectRangesFromNodes(rec.children, ranges);
  }
}

function collectRangesFromNodes(nodes: readonly unknown[], ranges: CveRangeSpec[]): void {
  for (const node of nodes) {
    collectSingleNode(node, ranges);
  }
}

function collectCpeRanges(configurations: unknown): CveRangeSpec[] {
  if (!Array.isArray(configurations)) {
    return [];
  }
  const ranges: CveRangeSpec[] = [];
  for (const cfg of configurations) {
    const nodes = (cfg as { nodes?: unknown })?.nodes;
    if (Array.isArray(nodes)) {
      collectRangesFromNodes(nodes, ranges);
    }
  }
  return ranges;
}

function parseNvdDescription(descriptions: unknown): string {
  if (!Array.isArray(descriptions)) {
    return 'No description available.';
  }
  const en = descriptions.find(
    (d) => typeof d === 'object' && d !== null && (d as { lang?: unknown }).lang === 'en'
  ) as { value?: unknown } | undefined;
  return typeof en?.value === 'string' ? en.value : 'No description available.';
}

function parseSingleNvdVulnerability(item: unknown): NormalizedCveRecord | null {
  const cve = (item as { cve?: Record<string, unknown> })?.cve;
  if (!cve || typeof cve.id !== 'string' || cve.vulnStatus === 'Rejected') {
    return null;
  }
  return {
    cve_id: cve.id,
    summary: parseNvdDescription(cve.descriptions),
    ...extractHighestPriorityCvss(cve.metrics),
    affected_ranges: collectCpeRanges(cve.configurations),
    source: 'nvd_live',
  };
}

export function parseNvdV2Response(rawJson: unknown): NormalizedCveRecord[] {
  const vulns = (rawJson as { vulnerabilities?: unknown })?.vulnerabilities;
  if (!Array.isArray(vulns)) {
    return [];
  }
  return vulns
    .map(parseSingleNvdVulnerability)
    .filter((rec): rec is NormalizedCveRecord => rec !== null);
}

function compareMinBound(
  ver: ParsedRouterOsVersion,
  rawBound: string,
  inclusive: boolean
): boolean | null {
  const minVer = parseRouterOsVersion(rawBound);
  if (!minVer) {
    return null;
  }
  const cmp = compareRouterOsVersions(ver, minVer);
  return inclusive ? cmp >= 0 : cmp > 0;
}

function versionSatisfiesMin(ver: ParsedRouterOsVersion, range: CveRangeSpec): boolean | null {
  if (range.minInclusive) {
    return compareMinBound(ver, range.minInclusive, true);
  }
  if (range.minExclusive) {
    return compareMinBound(ver, range.minExclusive, false);
  }
  return matchesMajorForUnboundedMin(ver, range);
}

function compareMaxBound(
  ver: ParsedRouterOsVersion,
  rawBound: string,
  inclusive: boolean
): boolean | null {
  const maxVer = parseRouterOsVersion(rawBound);
  if (!maxVer) {
    return null;
  }
  const cmp = compareRouterOsVersions(ver, maxVer);
  return inclusive ? cmp <= 0 : cmp < 0;
}

function versionSatisfiesMax(ver: ParsedRouterOsVersion, range: CveRangeSpec): boolean | null {
  if (range.maxExclusive) {
    return compareMaxBound(ver, range.maxExclusive, false);
  }
  if (range.maxInclusive) {
    return compareMaxBound(ver, range.maxInclusive, true);
  }
  return true;
}

function matchesMajorForUnboundedMin(ver: ParsedRouterOsVersion, range: CveRangeSpec): boolean {
  const rawMax = range.maxExclusive ?? range.maxInclusive;
  const maxVer = rawMax !== undefined ? parseRouterOsVersion(rawMax) : null;
  return maxVer === null || ver.major === maxVer.major;
}

function evaluateRangeMatch(
  ver: ParsedRouterOsVersion,
  range: CveRangeSpec
): 'match' | 'no_match' | 'unanalyzable' {
  const minOk = versionSatisfiesMin(ver, range);
  const maxOk = versionSatisfiesMax(ver, range);
  if (minOk === null || maxOk === null) {
    return 'unanalyzable';
  }
  return minOk && maxOk ? 'match' : 'no_match';
}

export function matchRouterVersionAgainstCves(
  rawVersion: string,
  catalog: readonly NormalizedCveRecord[]
): {
  readonly parsed_version: ParsedRouterOsVersion | null;
  readonly matched_cves: readonly NormalizedCveRecord[];
  readonly unanalyzed_cves: readonly { readonly cve_id: string; readonly reason: string }[];
} {
  const parsed = parseRouterOsVersion(rawVersion);
  if (!parsed) {
    return {
      parsed_version: null,
      matched_cves: [],
      unanalyzed_cves: catalog.map((c) => ({
        cve_id: c.cve_id,
        reason: 'UNPARSEABLE_ROUTER_VERSION',
      })),
    };
  }
  return classifyCvesForVersion(parsed, catalog);
}

function classifyCvesForVersion(
  parsed: ParsedRouterOsVersion,
  catalog: readonly NormalizedCveRecord[]
): {
  readonly parsed_version: ParsedRouterOsVersion;
  readonly matched_cves: readonly NormalizedCveRecord[];
  readonly unanalyzed_cves: readonly { readonly cve_id: string; readonly reason: string }[];
} {
  const matched: NormalizedCveRecord[] = [];
  const unanalyzed: { readonly cve_id: string; readonly reason: string }[] = [];
  for (const cve of catalog) {
    classifySingleCve(parsed, cve, matched, unanalyzed);
  }
  return { parsed_version: parsed, matched_cves: matched, unanalyzed_cves: unanalyzed };
}

function classifySingleCve(
  parsed: ParsedRouterOsVersion,
  cve: NormalizedCveRecord,
  matched: NormalizedCveRecord[],
  unanalyzed: { readonly cve_id: string; readonly reason: string }[]
): void {
  if (cve.affected_ranges.length === 0) {
    unanalyzed.push({ cve_id: cve.cve_id, reason: 'NO_STRUCTURED_CPE_RANGE' });
    return;
  }
  const outcomes = cve.affected_ranges.map((r) => evaluateRangeMatch(parsed, r));
  if (outcomes.includes('match')) {
    matched.push(cve);
    return;
  }
  if (outcomes.includes('unanalyzable')) {
    unanalyzed.push({ cve_id: cve.cve_id, reason: 'UNPARSEABLE_CPE_RANGE' });
  }
}

function buildNvdRequestHeaders(nvdApiKey: string | undefined): Record<string, string> {
  return nvdApiKey ? { apiKey: nvdApiKey } : {};
}

function parseNvdPageSummary(
  body: string,
  startIndex: number
): {
  readonly records: NormalizedCveRecord[];
  readonly rawCount: number;
  readonly totalResults: number;
} {
  const parsed = JSON.parse(body) as { totalResults?: unknown; vulnerabilities?: unknown };
  const rawCount = Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities.length : 0;
  const records = parseNvdV2Response(parsed);
  const totalResults =
    typeof parsed.totalResults === 'number' ? parsed.totalResults : startIndex + rawCount;
  return { records, rawCount, totalResults };
}

async function fetchNvdPage(
  startIndex: number,
  options: { readonly nvdApiKey?: string; readonly fetchFn?: typeof fetch }
): Promise<{
  readonly records: NormalizedCveRecord[];
  readonly rawCount: number;
  readonly totalResults: number;
}> {
  const url = assertAllowedNvdUrl(
    `${NVD_CVE_API_URL}?keywordSearch=MikroTik+RouterOS&resultsPerPage=${NVD_PAGE_SIZE}&startIndex=${startIndex}`
  );
  const res = await safeExternalFetch(url, {
    timeoutMs: 10_000,
    maxBytes: 2 * 1024 * 1024,
    headers: buildNvdRequestHeaders(options.nvdApiKey),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  if (res.status !== 200) {
    throw new Error(`NIST NVD API returned HTTP ${res.status}`);
  }
  return parseNvdPageSummary(res.body, startIndex);
}

function resolveCvssFallback(
  live: NormalizedCveRecord,
  seed: NormalizedCveRecord
): Pick<NormalizedCveRecord, 'cvss_version' | 'cvss_score' | 'severity'> {
  return {
    cvss_version: live.cvss_version === 'unknown' ? seed.cvss_version : live.cvss_version,
    cvss_score: live.cvss_score ?? seed.cvss_score,
    severity: live.severity === 'UNKNOWN' ? seed.severity : live.severity,
  };
}

function mergeSingleLiveWithSeed(
  live: NormalizedCveRecord,
  seed: NormalizedCveRecord | undefined
): NormalizedCveRecord {
  if (!seed) {
    return live;
  }
  const affectedRanges =
    live.affected_ranges.length > 0 ? live.affected_ranges : seed.affected_ranges;
  return {
    ...live,
    affected_ranges: affectedRanges,
    ...resolveCvssFallback(live, seed),
  };
}

function mergeWithOfflineSeed(
  liveRecords: readonly NormalizedCveRecord[]
): readonly NormalizedCveRecord[] {
  const byId = new Map<string, NormalizedCveRecord>();
  for (const seed of OFFLINE_ROUTEROS_V7_CVE_SEED) {
    byId.set(seed.cve_id, seed);
  }
  for (const live of liveRecords) {
    byId.set(live.cve_id, mergeSingleLiveWithSeed(live, byId.get(live.cve_id)));
  }
  return Array.from(byId.values());
}

async function fetchLiveNvdCves(options: {
  readonly nvdApiKey?: string;
  readonly fetchFn?: typeof fetch;
}): Promise<readonly NormalizedCveRecord[]> {
  const collected: NormalizedCveRecord[] = [];
  let startIndex = 0;
  for (let page = 0; page < MAX_NVD_PAGES; page += 1) {
    const { records, rawCount, totalResults } = await fetchNvdPage(startIndex, options);
    collected.push(...records);
    startIndex += rawCount;
    if (rawCount === 0 || startIndex >= totalResults) {
      break;
    }
  }
  return collected;
}

async function fetchAndCacheLiveFeed(options: {
  readonly cache: CveFeedCache;
  readonly nvdApiKey?: string;
  readonly fetchFn?: typeof fetch;
}): Promise<{
  readonly source: 'nvd_live' | 'offline_seed';
  readonly records: readonly NormalizedCveRecord[];
}> {
  if (options.cache.isNegativelyCached()) {
    return { source: 'offline_seed', records: OFFLINE_ROUTEROS_V7_CVE_SEED };
  }
  try {
    const live = await fetchLiveNvdCves(options);
    if (live.length > 0) {
      const merged = mergeWithOfflineSeed(live);
      options.cache.set(merged);
      return { source: 'nvd_live', records: merged };
    }
    options.cache.markFailure();
  } catch {
    options.cache.markFailure();
  }
  return { source: 'offline_seed', records: OFFLINE_ROUTEROS_V7_CVE_SEED };
}

export async function loadCveCatalog(options: {
  readonly offlineOnly: boolean;
  readonly cache: CveFeedCache;
  readonly nvdApiKey?: string;
  readonly fetchFn?: typeof fetch;
}): Promise<LoadedCveCatalog> {
  if (options.offlineOnly) {
    return { source: 'offline_seed', records: OFFLINE_ROUTEROS_V7_CVE_SEED };
  }
  const cached = options.cache.get();
  if (cached) {
    return { source: 'nvd_cache', records: cached };
  }
  return options.cache.runInFlight(() => fetchAndCacheLiveFeed(options));
}

async function evaluateRouterCves(
  id: string,
  clients: MikrotikClientRegistry,
  catalog: readonly NormalizedCveRecord[]
): Promise<Record<string, unknown>> {
  try {
    const res = await clients.getClient(id).get<Record<string, unknown>>('system/resource');
    const rawVersion = typeof res.version === 'string' ? res.version : 'unknown';
    const match = matchRouterVersionAgainstCves(rawVersion, catalog);
    return { router_id: id, routeros_version: rawVersion, ...match };
  } catch (err) {
    return {
      router_id: id,
      status: 'offline',
      routeros_version: 'unknown',
      error: redactErrorMessage(err),
      matched_cves: [],
      unanalyzed_cves: [],
    };
  }
}

async function evaluateFleetWithBoundedConcurrency(
  targetIds: readonly string[],
  clients: MikrotikClientRegistry,
  catalog: readonly NormalizedCveRecord[]
): Promise<Record<string, unknown>[]> {
  const results: Record<string, unknown>[] = [];
  for (let i = 0; i < targetIds.length; i += CVE_PROBE_CONCURRENCY) {
    const batch = targetIds.slice(i, i + CVE_PROBE_CONCURRENCY);
    const batchRes = await Promise.all(batch.map((id) => evaluateRouterCves(id, clients, catalog)));
    results.push(...batchRes);
  }
  return results;
}

function resolveCveTargetIds(
  inventory: FleetInventory,
  routerId: string | undefined
): readonly string[] {
  return routerId
    ? [inventory.getRouter(routerId).router_id]
    : inventory.listRouters().map((r) => r.router_id);
}

export async function checkFleetCves(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  cache: CveFeedCache,
  options: {
    readonly router_id?: string;
    readonly offline_only?: boolean;
    readonly fetchFn?: typeof fetch;
  } = {}
): Promise<Record<string, unknown>> {
  const targetIds = resolveCveTargetIds(inventory, options.router_id);
  const feed = await loadCveCatalog({
    offlineOnly: options.offline_only === true || inventory.runtimeConfig.offline,
    cache,
    ...(inventory.runtimeConfig.nvdApiKey ? { nvdApiKey: inventory.runtimeConfig.nvdApiKey } : {}),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const routers = await evaluateFleetWithBoundedConcurrency(targetIds, clients, feed.records);
  return {
    feed_source: feed.source,
    catalog_size: feed.records.length,
    routers,
  };
}
