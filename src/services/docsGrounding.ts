// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  MIKROTIK_LLMS_TXT_URL,
  assertAllowedDocsUrl,
  assertAllowedLlmsUrl,
  safeExternalFetch,
} from '../security/ssrfGuard.js';

export interface DocIndexEntry {
  readonly title: string;
  readonly url: string;
  readonly category: string;
  readonly summary: string;
}

export const OFFLINE_MIKROTIK_DOCS_INDEX: readonly DocIndexEntry[] = Object.freeze([
  {
    title: 'REST API',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/47579162/REST+API',
    category: 'management',
    summary:
      'RouterOS v7 HTTPS REST API endpoints, HTTP verbs PUT/PATCH/DELETE/POST, .proplist and .query RPN syntax.',
  },
  {
    title: 'BGP',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP',
    category: 'routing',
    summary:
      'RouterOS v7 BGP connection templates, sessions, filters, communities, and BFD integration.',
  },
  {
    title: 'OSPF',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328206/OSPF',
    category: 'routing',
    summary:
      'RouterOS v7 OSPF instances, areas, interface templates, authentication, and neighbor state.',
  },
  {
    title: 'Routing Filters',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/74678285/Route+Selection+and+Filters',
    category: 'routing',
    summary: 'RouterOS v7 rule-based routing filter syntax for BGP and OSPF.',
  },
  {
    title: 'Firewall Filter',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/48660574/Filter',
    category: 'security',
    summary: 'Input, forward, output chains, connection-state tracking, and FastTrack rules.',
  },
  {
    title: 'Securing Your Router',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328353/Securing+your+router',
    category: 'security',
    summary:
      'Hardening MikroTik services, SSH strong-crypto, MAC server restrictions, and protected-routerboot.',
  },
  {
    title: 'Scheduler',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328238/Scheduler',
    category: 'automation',
    summary:
      'RouterOS /system/scheduler policy masks, start-date/start-time, and on-event scripts.',
  },
  {
    title: 'PoE-Out',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/19136718/PoE-Out',
    category: 'hardware',
    summary: 'PoE-out auto-on, forced-on hazards, power budgets, and voltage monitoring.',
  },
  {
    title: 'SFP and Optical Interfaces',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/220233794/MikroTik+wired+interface+compatibility',
    category: 'hardware',
    summary: 'SFP/SFP+/QSFP optical transceiver DDM telemetry and interface compatibility.',
  },
  {
    title: 'Bridging and Switching',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328068/Bridging+and+Switching',
    category: 'switching',
    summary: 'VLAN filtering, DHCP snooping, L3 hardware offloading, and bridge host tables.',
  },
  {
    title: 'PPPoE',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/2031625/PPPoE',
    category: 'isp',
    summary: 'PPPoE server BRAS sessions, RADIUS accounting, and active session management.',
  },
  {
    title: 'WiFi',
    url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/224559120/WiFi',
    category: 'wireless',
    summary: 'RouterOS v7 wifiwave2/WiFi security WPA3, management-protection, and CAPsMAN.',
  },
]);

const DOCS_INDEX_TTL_MS = 24 * 60 * 60 * 1000;
const DOCS_NEGATIVE_TTL_MS = 5 * 60 * 1000;
const DOCS_URL_PREFIX = 'https://manual.mikrotik.com/docs/';

interface LoadedDocsIndex {
  readonly source: 'live' | 'cache' | 'offline_fallback';
  readonly items: readonly DocIndexEntry[];
}

export class DocsIndexCache {
  private entry: { readonly fetchedAtMs: number; readonly items: readonly DocIndexEntry[] } | null =
    null;
  private lastFailureMs: number | null = null;
  private inFlight: Promise<LoadedDocsIndex> | null = null;

  get(nowMs: number = Date.now()): readonly DocIndexEntry[] | null {
    if (!this.entry) {
      return null;
    }
    return nowMs - this.entry.fetchedAtMs < DOCS_INDEX_TTL_MS ? this.entry.items : null;
  }

  set(items: readonly DocIndexEntry[], nowMs: number = Date.now()): void {
    this.entry = { fetchedAtMs: nowMs, items };
    this.lastFailureMs = null;
  }

  isInNegativeCooldown(nowMs: number = Date.now()): boolean {
    return this.lastFailureMs !== null && nowMs - this.lastFailureMs < DOCS_NEGATIVE_TTL_MS;
  }

  recordFailure(nowMs: number = Date.now()): void {
    this.lastFailureMs = nowMs;
  }

  runInFlight(loader: () => Promise<LoadedDocsIndex>): Promise<LoadedDocsIndex> {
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

const PAREN_DELTA: Readonly<Record<string, number>> = { '(': 1, ')': -1 };

function findBalancedCloseParen(line: string, urlStart: number): number {
  let depth = 0;
  for (let i = urlStart; i < line.length; i += 1) {
    depth += PAREN_DELTA[line[i] ?? ''] ?? 0;
    if (depth < 0) {
      return i;
    }
  }
  return -1;
}

function extractLinkBounds(line: string): { closeBracket: number; closeParen: number } | null {
  if (!line.startsWith('- [')) {
    return null;
  }
  const closeBracket = line.indexOf('](');
  if (closeBracket <= 0) {
    return null;
  }
  const closeParen = findBalancedCloseParen(line, closeBracket + 2);
  return closeParen > closeBracket ? { closeBracket, closeParen } : null;
}

function parseMarkdownDocLine(line: string, category: string): DocIndexEntry | null {
  const bounds = extractLinkBounds(line);
  if (!bounds) {
    return null;
  }
  const url = line.slice(bounds.closeBracket + 2, bounds.closeParen).trim();
  if (!url.startsWith(DOCS_URL_PREFIX)) {
    return null;
  }
  const tail = line.slice(bounds.closeParen + 1).trim();
  const summary = tail.startsWith(':') ? tail.slice(1).trim() : '';
  return { title: line.slice(3, bounds.closeBracket).trim(), url, category, summary };
}

export function parseLlmsTxt(rawText: string): DocIndexEntry[] {
  const entries: DocIndexEntry[] = [];
  let currentCategory = 'general';
  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('## ')) {
      currentCategory = line.slice(3).trim().toLowerCase();
      continue;
    }
    const parsed = parseMarkdownDocLine(line, currentCategory);
    if (parsed) {
      entries.push(parsed);
    }
  }
  return entries;
}

function scoreTitleMatch(titleLower: string, queryLower: string): number {
  if (titleLower === queryLower) {
    return 100;
  }
  return titleLower.startsWith(queryLower) ? 60 : 0;
}

function scoreTokenHits(titleLower: string, hay: string, tokens: readonly string[]): number {
  let score = 0;
  for (const token of tokens) {
    if (!hay.includes(token)) {
      continue;
    }
    score += titleLower.includes(token) ? 20 : 10;
  }
  return score;
}

function scoreEntry(entry: DocIndexEntry, queryLower: string, tokens: readonly string[]): number {
  const titleLower = entry.title.toLowerCase();
  const hay = `${titleLower} ${entry.category.toLowerCase()} ${entry.summary.toLowerCase()}`;
  return scoreTitleMatch(titleLower, queryLower) + scoreTokenHits(titleLower, hay, tokens);
}

function rankDocs(
  entries: readonly DocIndexEntry[],
  query: string,
  category: string | undefined,
  maxResults: number
): DocIndexEntry[] {
  const queryLower = query.trim().toLowerCase();
  if (queryLower.length === 0) {
    return [];
  }
  const tokens = queryLower.split(/\s+/).filter((t) => t.length > 0);
  const catLower = category?.trim().toLowerCase();
  return entries
    .filter((e) => !catLower || e.category.toLowerCase().includes(catLower))
    .map((entry) => ({ entry, score: scoreEntry(entry, queryLower, tokens) }))
    .filter((x) => x.score > 0)
    .toSorted((a, b) => b.score - a.score)
    .slice(0, maxResults)
    .map((x) => x.entry);
}

async function fetchLiveDocsIndex(fetchFn?: typeof fetch): Promise<DocIndexEntry[]> {
  try {
    const url = assertAllowedLlmsUrl(MIKROTIK_LLMS_TXT_URL);
    const res = await safeExternalFetch(url, {
      timeoutMs: 10_000,
      maxBytes: 1024 * 1024,
      ...(fetchFn ? { fetchFn } : {}),
    });
    return res.status === 200 ? parseLlmsTxt(res.body) : [];
  } catch {
    return [];
  }
}

async function fetchAndCacheDocsIndex(
  cache: DocsIndexCache,
  fetchFn?: typeof fetch
): Promise<LoadedDocsIndex> {
  const live = await fetchLiveDocsIndex(fetchFn);
  if (live.length > 0) {
    cache.set(live);
    return { source: 'live', items: live };
  }
  cache.recordFailure();
  return { source: 'offline_fallback', items: OFFLINE_MIKROTIK_DOCS_INDEX };
}

async function loadDocsIndex(
  cache: DocsIndexCache,
  fetchFn?: typeof fetch,
  offline = false
): Promise<LoadedDocsIndex> {
  if (offline) {
    return { source: 'offline_fallback', items: OFFLINE_MIKROTIK_DOCS_INDEX };
  }
  const cached = cache.get();
  if (cached) {
    return { source: 'cache', items: cached };
  }
  if (cache.isInNegativeCooldown()) {
    return { source: 'offline_fallback', items: OFFLINE_MIKROTIK_DOCS_INDEX };
  }
  return cache.runInFlight(() => fetchAndCacheDocsIndex(cache, fetchFn));
}

export async function searchMikrotikDocs(
  cache: DocsIndexCache,
  params: {
    readonly query: string;
    readonly category?: string;
    readonly max_results?: number;
    readonly offline?: boolean;
  },
  fetchFn?: typeof fetch
): Promise<Record<string, unknown>> {
  const cleanQuery = params.query.trim();
  const maxResults = Math.min(Math.max(1, params.max_results ?? 5), 10);
  const loaded = await loadDocsIndex(cache, fetchFn, params.offline === true);
  const results = rankDocs(loaded.items, cleanQuery, params.category, maxResults);
  return {
    query: cleanQuery,
    source: loaded.source,
    total_returned: results.length,
    results,
  };
}

const HTML_TAG_BOUNDARY_CHARS: ReadonlySet<string> = new Set([
  '>',
  '/',
  ' ',
  '\t',
  '\n',
  '\r',
  '\f',
]);

function findHtmlOpenTagStart(lower: string, openToken: string): number {
  let cursor = 0;
  while (true) {
    const idx = lower.indexOf(openToken, cursor);
    if (idx === -1) {
      return -1;
    }
    if (HTML_TAG_BOUNDARY_CHARS.has(lower.charAt(idx + openToken.length))) {
      return idx;
    }
    cursor = idx + openToken.length;
  }
}

function stripPairedHtmlBlock(text: string, tagName: string): string {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  let out = text;
  while (true) {
    const lower = out.toLowerCase();
    const start = findHtmlOpenTagStart(lower, openToken);
    if (start === -1) {
      return out;
    }
    const end = lower.indexOf(closeToken, start);
    if (end === -1) {
      return out.slice(0, start);
    }
    out = `${out.slice(0, start)} ${out.slice(end + closeToken.length)}`;
  }
}

function stripAllHtmlTags(html: string): string {
  const parts: string[] = [];
  let inTag = false;
  for (const ch of html) {
    if (ch === '<') {
      inTag = true;
      parts.push(' ');
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      parts.push(ch);
    }
  }
  return parts.join('');
}

function stripHtmlComments(text: string): string {
  let out = text;
  while (true) {
    const start = out.indexOf('<!--');
    if (start === -1) {
      return out;
    }
    const end = out.indexOf('-->', start + 4);
    if (end === -1) {
      return out.slice(0, start);
    }
    out = `${out.slice(0, start)} ${out.slice(end + 3)}`;
  }
}

function decodeBasicHtmlEntities(text: string): string {
  return text
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&amp;', '&');
}

function looksLikeHtmlDocument(raw: string): boolean {
  const head = raw.trimStart().slice(0, 64).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html') || head.includes('<head');
}

export function extractReadableDocText(rawBody: string): string {
  if (!looksLikeHtmlDocument(rawBody)) {
    return rawBody;
  }
  let cleaned = stripHtmlComments(rawBody);
  cleaned = stripPairedHtmlBlock(cleaned, 'head');
  cleaned = stripPairedHtmlBlock(cleaned, 'script');
  cleaned = stripPairedHtmlBlock(cleaned, 'style');
  cleaned = cleaned.replaceAll('</p>', '\n').replaceAll('</div>', '\n').replaceAll('</li>', '\n');
  const decoded = decodeBasicHtmlEntities(stripAllHtmlTags(cleaned));
  return decoded
    .split(/\r?\n/)
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .filter((line) => line.length > 0)
    .join('\n');
}

function assertDocsOnline(offline: boolean | undefined): void {
  if (offline === true) {
    throw new Error(
      'OFFLINE_MODE_ACTIVE: External MikroTik documentation fetches are disabled when MIKROTIK_OFFLINE is enabled.'
    );
  }
}

export async function getMikrotikDocTopic(
  params: {
    readonly doc_path_or_url: string;
    readonly max_characters?: number;
    readonly offline?: boolean;
  },
  fetchFn?: typeof fetch
): Promise<Record<string, unknown>> {
  assertDocsOnline(params.offline);
  const url = assertAllowedDocsUrl(params.doc_path_or_url);
  const maxChars = Math.min(Math.max(256, params.max_characters ?? 8000), 32_000);
  const res = await safeExternalFetch(url, {
    timeoutMs: 10_000,
    maxBytes: 1024 * 1024,
    allowedRedirectValidator: assertAllowedDocsUrl,
    maxRedirects: 1,
    ...(fetchFn ? { fetchFn } : {}),
  });
  if (res.status !== 200) {
    throw new Error(`MikroTik documentation returned HTTP ${res.status} for ${url.toString()}`);
  }
  const readable = extractReadableDocText(res.body);
  const truncated = readable.length > maxChars;
  const content = truncated ? readable.slice(0, maxChars) : readable;
  return {
    url: url.toString(),
    truncated,
    character_count: content.length,
    content,
  };
}
