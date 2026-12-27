// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

type StripState = {
  index: number;
  inString: boolean;
  out: string;
};

function advanceStringChar(raw: string, st: StripState): void {
  const ch = raw[st.index]!;
  if (ch === '\\' && st.index + 1 < raw.length) {
    st.out += raw.slice(st.index, st.index + 2);
    st.index += 2;
    return;
  }
  st.out += ch;
  st.index += 1;
  if (ch === '"') {
    st.inString = false;
  }
}

function skipLineComment(raw: string, start: number): number {
  let idx = start + 2;
  while (idx < raw.length && raw[idx] !== '\n' && raw[idx] !== '\r') {
    idx += 1;
  }
  return idx;
}

function skipBlockComment(raw: string, st: StripState): void {
  const endIdx = raw.indexOf('*/', st.index + 2);
  const sliceEnd = endIdx === -1 ? raw.length : endIdx;
  const commentBody = raw.slice(st.index + 2, sliceEnd);
  st.out += commentBody.replaceAll(/[^\n]/g, '');
  st.index = endIdx === -1 ? raw.length : endIdx + 2;
}

function tryConsumeComment(raw: string, st: StripState): boolean {
  const pair = raw.slice(st.index, st.index + 2);
  if (pair === '//') {
    st.index = skipLineComment(raw, st.index);
    return true;
  }
  if (pair === '/*') {
    skipBlockComment(raw, st);
    return true;
  }
  return false;
}

function advanceNormalCommentChar(raw: string, st: StripState): void {
  if (tryConsumeComment(raw, st)) {
    return;
  }
  const ch = raw[st.index]!;
  st.out += ch;
  st.index += 1;
  if (ch === '"') {
    st.inString = true;
  }
}

function stripCommentsOnly(raw: string): string {
  const st: StripState = { index: 0, inString: false, out: '' };
  while (st.index < raw.length) {
    if (st.inString) {
      advanceStringChar(raw, st);
    } else {
      advanceNormalCommentChar(raw, st);
    }
  }
  return st.out;
}

function isTrailingCommaAt(raw: string, commaIdx: number): boolean {
  let j = commaIdx + 1;
  while (j < raw.length && /\s/.test(raw[j]!)) {
    j += 1;
  }
  const ch = raw[j];
  return ch === '}' || ch === ']';
}

function advanceTrailingCommaChar(raw: string, st: StripState): void {
  const ch = raw[st.index]!;
  if (ch === ',' && isTrailingCommaAt(raw, st.index)) {
    st.index += 1;
    return;
  }
  st.out += ch;
  st.index += 1;
  if (ch === '"') {
    st.inString = true;
  }
}

function stripTrailingCommasOutsideStrings(raw: string): string {
  const st: StripState = { index: 0, inString: false, out: '' };
  while (st.index < raw.length) {
    if (st.inString) {
      advanceStringChar(raw, st);
    } else {
      advanceTrailingCommaChar(raw, st);
    }
  }
  return st.out;
}

export function stripJsoncComments(raw: string): string {
  const withoutBom = raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
  return stripTrailingCommasOutsideStrings(stripCommentsOnly(withoutBom));
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

export function parseJsoncObject(raw: string, label: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripJsoncComments(raw));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSONC in ${label}: ${msg}`);
  }
  if (!isPlainRecord(parsed)) {
    throw new Error(`Invalid JSONC object in ${label}: expected top-level object.`);
  }
  return parsed;
}
