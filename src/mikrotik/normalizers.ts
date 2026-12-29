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

function isAsciiLetter(ch: string): boolean {
  return ch >= 'a' && ch <= 'z';
}

function flushUptimeToken(state: { total: number; numBuf: string; unitBuf: string }): void {
  const mult = UPTIME_UNIT_SECONDS[state.unitBuf] ?? 0;
  if (mult > 0 && state.numBuf.length > 0) {
    const val = Number.parseFloat(state.numBuf);
    if (Number.isFinite(val)) {
      state.total += Math.trunc(val * mult);
    }
  }
  state.numBuf = '';
  state.unitBuf = '';
}

function consumeUptimeDigitOrDot(
  ch: string,
  state: { total: number; numBuf: string; unitBuf: string }
): void {
  if (state.unitBuf.length > 0) {
    flushUptimeToken(state);
  }
  if (ch !== '.' || !state.numBuf.includes('.')) {
    state.numBuf += ch;
  }
}

function consumeUptimeChar(
  ch: string,
  state: { total: number; numBuf: string; unitBuf: string }
): void {
  if (isAsciiDigit(ch) || ch === '.') {
    consumeUptimeDigitOrDot(ch, state);
    return;
  }
  if (isAsciiLetter(ch)) {
    state.unitBuf += ch;
    return;
  }
  flushUptimeToken(state);
}

function parseUnitDurationSeconds(lower: string): number {
  const state = { total: 0, numBuf: '', unitBuf: '' };
  for (const ch of lower) {
    consumeUptimeChar(ch, state);
  }
  flushUptimeToken(state);
  return state.total;
}

const TWO_DIGIT_RE = /^\d{2}$/;
const FRAC_DIGITS_RE = /^\d{1,9}$/;

function parseSecondsToken(rawSeconds: string): number | null {
  const dotIdx = rawSeconds.indexOf('.');
  const whole = dotIdx === -1 ? rawSeconds : rawSeconds.slice(0, dotIdx);
  if (!TWO_DIGIT_RE.test(whole)) {
    return null;
  }
  if (dotIdx !== -1 && !FRAC_DIGITS_RE.test(rawSeconds.slice(dotIdx + 1))) {
    return null;
  }
  return Number(whole);
}

function findHoursStartIndex(text: string, colonIdx: number): number {
  let start = colonIdx;
  while (start > 0 && isAsciiDigit(text.charAt(start - 1))) {
    start -= 1;
  }
  const len = colonIdx - start;
  if (len < 1 || len > 3) {
    return -1;
  }
  return start;
}

function findTrailingHmsBounds(
  text: string
): { readonly hStart: number; readonly prevColon: number; readonly lastColon: number } | null {
  const lastColon = text.lastIndexOf(':');
  const prevColon = lastColon > 0 ? text.lastIndexOf(':', lastColon - 1) : -1;
  if (prevColon <= 0) {
    return null;
  }
  const hStart = findHoursStartIndex(text, prevColon);
  return hStart === -1 ? null : { hStart, prevColon, lastColon };
}

function parseColonUptimeSeconds(trimmedLower: string): number {
  const bounds = findTrailingHmsBounds(trimmedLower);
  if (!bounds) {
    return parseUnitDurationSeconds(trimmedLower);
  }
  const mm = trimmedLower.slice(bounds.prevColon + 1, bounds.lastColon);
  const secs = parseSecondsToken(trimmedLower.slice(bounds.lastColon + 1));
  if (!TWO_DIGIT_RE.test(mm) || secs === null) {
    return parseUnitDurationSeconds(trimmedLower);
  }
  const hours = Number(trimmedLower.slice(bounds.hStart, bounds.prevColon));
  const prefix = trimmedLower.slice(0, bounds.hStart);
  return parseUnitDurationSeconds(prefix) + hours * 3600 + Number(mm) * 60 + secs;
}

export function parseRouterOsUptimeSeconds(raw: unknown): number {
  if (typeof raw !== 'string') {
    return 0;
  }
  const lower = raw.trim().toLowerCase();
  if (lower.length === 0) {
    return 0;
  }
  return lower.includes(':') ? parseColonUptimeSeconds(lower) : parseUnitDurationSeconds(lower);
}

export function parseMultiLaneNumbers(value: unknown): number[] {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? [value] : [];
  }
  if (Array.isArray(value)) {
    return value
      .map((item) => parseRouterOsNumber(item))
      .filter((num): num is number => num !== null);
  }
  if (typeof value !== 'string') {
    return [];
  }
  return value
    .split(/[,;]/)
    .map(parseNumberString)
    .filter((num): num is number => num !== null);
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
const PRERELEASE_KINDS: readonly RouterOsPrereleaseKind[] = ['alpha', 'beta', 'rc'];

function matchPrereleaseKind(lower: string): RouterOsPrereleaseKind | undefined {
  return PRERELEASE_KINDS.find((k) => lower.startsWith(k));
}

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
  const rawNum = core.slice(0, idx);
  const numeric = rawNum.endsWith('-') ? rawNum.slice(0, -1) : rawNum;
  return { numeric, suffix: core.slice(idx) };
}

function parsePrereleasePart(suffix: string): {
  kind: RouterOsPrereleaseKind;
  num: number;
} | null {
  if (suffix === '') {
    return { kind: 'stable', num: 0 };
  }
  const lower = suffix.toLowerCase();
  const kind = matchPrereleaseKind(lower);
  if (!kind) {
    return null;
  }
  const rest = lower.slice(kind.length);
  if (rest !== '' && !SINGLE_PART_RE.test(rest)) {
    return null;
  }
  return { kind, num: parseIntOrZero(rest) };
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

function isSameUtcDate(d: Date, dateParts: DateParts): boolean {
  return (
    d.getUTCFullYear() === dateParts.year &&
    d.getUTCMonth() === dateParts.month &&
    d.getUTCDate() === dateParts.day
  );
}

function isValidClockTime(time: {
  readonly hour: number;
  readonly minute: number;
  readonly second: number;
}): boolean {
  return time.hour <= 23 && time.minute <= 59 && time.second <= 59;
}

function assertValidCalendarDateTime(
  dateParts: DateParts,
  time: { readonly hour: number; readonly minute: number; readonly second: number },
  epochMs: number
): void {
  if (!isSameUtcDate(new Date(epochMs), dateParts) || !isValidClockTime(time)) {
    throw new Error('RouterOS clock date/time contains out-of-range calendar fields.');
  }
}

export function parseRouterOsClock(dateStr: string, timeStr: string): RouterOsClockDateTime {
  const dateParts = parseDateParts(dateStr);
  const timeMatch = TIME_RE.exec(timeStr.trim());
  if (!timeMatch) {
    throw new Error(`Unsupported RouterOS clock time format: '${timeStr}'`);
  }
  const hour = parseIntOrZero(timeMatch[1]);
  const minute = parseIntOrZero(timeMatch[2]);
  const second = parseIntOrZero(timeMatch[3]);
  const epochMs = Date.UTC(dateParts.year, dateParts.month, dateParts.day, hour, minute, second);
  assertValidCalendarDateTime(dateParts, { hour, minute, second }, epochMs);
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
