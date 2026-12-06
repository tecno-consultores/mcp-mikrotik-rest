// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export function parseRouterOsBool(value: unknown): boolean {
  if (typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'string') {
    const lower = value.trim().toLowerCase();
    return lower === 'true' || lower === 'yes';
  }
  return false;
}

function parseNumberString(raw: string): number | null {
  const trimmed = raw.trim().replaceAll(',', '');
  const cleaned = trimmed.endsWith('%') ? trimmed.slice(0, -1) : trimmed;
  if (cleaned === '') {
    return null;
  }
  const parsed = Number(cleaned);
  return Number.isFinite(parsed) ? parsed : null;
}

export function parseRouterOsNumber(value: unknown): number | null {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  return typeof value === 'string' ? parseNumberString(value) : null;
}

const UPTIME_UNIT_SECONDS: Readonly<Record<string, number>> = {
  w: 604_800,
  d: 86_400,
  h: 3_600,
  m: 60,
  s: 1,
};

function isAsciiDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

function consumeUptimeChar(ch: string, state: { total: number; numBuf: string }): void {
  if (isAsciiDigit(ch)) {
    state.numBuf += ch;
    return;
  }
  const mult = UPTIME_UNIT_SECONDS[ch] ?? 0;
  if (mult > 0 && state.numBuf.length > 0) {
    state.total += Number.parseInt(state.numBuf, 10) * mult;
  }
  state.numBuf = '';
}

export function parseRouterOsUptimeSeconds(raw: string): number {
  const state = { total: 0, numBuf: '' };
  for (const ch of raw.toLowerCase()) {
    consumeUptimeChar(ch, state);
  }
  return state.total;
}

export type RouterOsPrereleaseKind = 'alpha' | 'beta' | 'rc' | 'stable';

export interface ParsedRouterOsVersion {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prereleaseKind: RouterOsPrereleaseKind;
  readonly prereleaseNum: number;
  readonly channel?: string;
  readonly raw: string;
}

const PRERELEASE_RANK: Readonly<Record<RouterOsPrereleaseKind, number>> = {
  alpha: 0,
  beta: 1,
  rc: 2,
  stable: 3,
};

const SINGLE_PART_RE = /^\d{1,3}$/;
const PRERELEASE_SUFFIX_RE = /^(alpha|beta|rc)(\d{1,3})$/i;

function isValidNumericVersion(numeric: string): boolean {
  const parts = numeric.split('.');
  return (parts.length === 2 || parts.length === 3) && parts.every((p) => SINGLE_PART_RE.test(p));
}

function splitVersionAndChannel(raw: string): { core: string; channel?: string } {
  const trimmed = raw.trim();
  const parenStart = trimmed.indexOf('(');
  if (parenStart === -1 || !trimmed.endsWith(')')) {
    return { core: trimmed };
  }
  const core = trimmed.slice(0, parenStart).trim();
  const channel = trimmed.slice(parenStart + 1, -1).trim();
  return channel.length > 0 ? { core, channel } : { core };
}

function splitCorePrerelease(core: string): { numeric: string; suffix: string } {
  const idx = core.search(/[a-z]/i);
  if (idx === -1) {
    return { numeric: core, suffix: '' };
  }
  return { numeric: core.slice(0, idx), suffix: core.slice(idx) };
}

function parsePrereleasePart(suffix: string): {
  kind: RouterOsPrereleaseKind;
  num: number;
} | null {
  if (suffix === '') {
    return { kind: 'stable', num: 0 };
  }
  const match = PRERELEASE_SUFFIX_RE.exec(suffix);
  if (!match) {
    return null;
  }
  const kind = (match[1] ?? 'rc').toLowerCase() as RouterOsPrereleaseKind;
  return { kind, num: parseIntOrZero(match[2]) };
}

function parseIntOrZero(raw: string | undefined): number {
  return raw ? Number.parseInt(raw, 10) : 0;
}

export function parseRouterOsVersion(raw: string): ParsedRouterOsVersion | null {
  const { core, channel } = splitVersionAndChannel(raw);
  const { numeric, suffix } = splitCorePrerelease(core);
  const pre = parsePrereleasePart(suffix);
  if (!isValidNumericVersion(numeric) || !pre) {
    return null;
  }
  const parts = numeric.split('.');
  return {
    major: parseIntOrZero(parts[0]),
    minor: parseIntOrZero(parts[1]),
    patch: parseIntOrZero(parts[2]),
    prereleaseKind: pre.kind,
    prereleaseNum: pre.num,
    ...(channel !== undefined ? { channel } : {}),
    raw,
  };
}

function comparePair(left: number, right: number): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

export function compareRouterOsVersions(
  a: ParsedRouterOsVersion,
  b: ParsedRouterOsVersion
): number {
  const fields: readonly [number, number][] = [
    [a.major, b.major],
    [a.minor, b.minor],
    [a.patch, b.patch],
    [PRERELEASE_RANK[a.prereleaseKind], PRERELEASE_RANK[b.prereleaseKind]],
    [a.prereleaseNum, b.prereleaseNum],
  ];
  for (const [left, right] of fields) {
    const cmp = comparePair(left, right);
    if (cmp !== 0) {
      return cmp;
    }
  }
  return 0;
}

const LEGACY_MONTHS: Readonly<Record<string, number>> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const LEGACY_DATE_RE = /^([a-z]{3})\/(\d{2})\/(\d{4})$/i;
const TIME_RE = /^(\d{2}):(\d{2}):(\d{2})$/;

export interface RouterOsClockDateTime {
  readonly epochMs: number;
  readonly format: 'iso' | 'legacy';
}

interface DateParts {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly format: 'iso' | 'legacy';
}

function tryParseIsoDate(trimmed: string): DateParts | null {
  const iso = ISO_DATE_RE.exec(trimmed);
  if (!iso) {
    return null;
  }
  return {
    year: parseIntOrZero(iso[1]),
    month: parseIntOrZero(iso[2]) - 1,
    day: parseIntOrZero(iso[3]),
    format: 'iso',
  };
}

function tryParseLegacyDate(trimmed: string): DateParts | null {
  const legacy = LEGACY_DATE_RE.exec(trimmed);
  const monthIdx = legacy ? LEGACY_MONTHS[(legacy[1] ?? '').toLowerCase()] : undefined;
  if (!legacy || monthIdx === undefined) {
    return null;
  }
  return {
    year: parseIntOrZero(legacy[3]),
    month: monthIdx,
    day: parseIntOrZero(legacy[2]),
    format: 'legacy',
  };
}

function parseDateParts(dateStr: string): DateParts {
  const trimmed = dateStr.trim();
  const parsed = tryParseIsoDate(trimmed) ?? tryParseLegacyDate(trimmed);
  if (!parsed) {
    throw new Error(`Unsupported RouterOS clock date format: '${dateStr}'`);
  }
  return parsed;
}

export function parseRouterOsClock(dateStr: string, timeStr: string): RouterOsClockDateTime {
  const dateParts = parseDateParts(dateStr);
  const timeMatch = TIME_RE.exec(timeStr.trim());
  if (!timeMatch) {
    throw new Error(`Unsupported RouterOS clock time format: '${timeStr}'`);
  }
  const epochMs = Date.UTC(
    dateParts.year,
    dateParts.month,
    dateParts.day,
    parseIntOrZero(timeMatch[1]),
    parseIntOrZero(timeMatch[2]),
    parseIntOrZero(timeMatch[3])
  );
  return { epochMs, format: dateParts.format };
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

const MONTH_NAMES = [
  'jan',
  'feb',
  'mar',
  'apr',
  'may',
  'jun',
  'jul',
  'aug',
  'sep',
  'oct',
  'nov',
  'dec',
] as const;

export function addSecondsToRouterOsClock(
  clock: RouterOsClockDateTime,
  seconds: number
): { readonly startDate: string; readonly startTime: string } {
  const target = new Date(clock.epochMs + seconds * 1000);
  const year = target.getUTCFullYear();
  const monthIdx = target.getUTCMonth();
  const day = pad2(target.getUTCDate());
  const startDate =
    clock.format === 'iso'
      ? `${year}-${pad2(monthIdx + 1)}-${day}`
      : `${MONTH_NAMES[monthIdx] ?? 'jan'}/${day}/${year}`;
  const startTime = `${pad2(target.getUTCHours())}:${pad2(target.getUTCMinutes())}:${pad2(target.getUTCSeconds())}`;
  return { startDate, startTime };
}
