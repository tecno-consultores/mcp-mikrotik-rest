// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsNumber } from '../mikrotik/normalizers.js';
import { REDACTED_VALUE, redactSecrets, scrubSecretStrings } from '../security/redactor.js';
import { resolveContainedRealPath } from '../utils/pathGuard.js';
import { WriteGateDeniedError } from './topology.js';

export type ConfigDiffSource = 'rest_snapshot' | 'export_file';

export interface DiffConfigParams {
  readonly baseline_file_path?: string;
  readonly compare_with_golden?: boolean;
  readonly source?: ConfigDiffSource;
}

const EXPORT_TRUNCATION_THRESHOLD_BYTES = 4096;

const VOLATILE_SNAPSHOT_KEYS: ReadonlySet<string> = new Set([
  '.id',
  'rx-byte',
  'tx-byte',
  'rx-packet',
  'tx-packet',
  'fp-rx-byte',
  'fp-tx-byte',
  'fp-rx-packet',
  'fp-tx-packet',
  'rx-drop',
  'tx-drop',
  'rx-error',
  'tx-error',
  'rx-queue-drop',
  'tx-queue-drop',
  'bytes',
  'packets',
  'cache-used',
  'freq-drift',
  'system-offset',
  'synced-stratum',
  'last-link-up-time',
  'last-link-down-time',
  'link-downs',
  'uptime',
  'creation-time',
  'last-seen',
  'expires-after',
  'active',
  'inactive',
  'running',
  'complete',
  'invalid',
  'dynamic-servers',
  'synced-server',
  'immediate-gw',
  'last-started',
  'run-count',
]);

const ORDERED_SNAPSHOT_MENUS: ReadonlySet<string> = new Set([
  'ip/firewall/filter',
  'ip/firewall/nat',
  'ip/firewall/raw',
]);

function isStaticSnapshotRow(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const dyn = (value as Record<string, unknown>).dynamic;
  return dyn !== 'true' && dyn !== true;
}

function formatSingleRow(row: Record<string, unknown>): string {
  const redacted = redactSecrets(row);
  const entries = Object.entries(redacted)
    .filter(([k]) => !VOLATILE_SNAPSHOT_KEYS.has(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`);
  return entries.join(' ');
}

function renderSection(title: string, data: unknown): string {
  const lines = [`/${title}`];
  if (Array.isArray(data)) {
    const renderedRows = data.filter(isStaticSnapshotRow).map((r) => `add ${formatSingleRow(r)}`);
    const orderedRows = ORDERED_SNAPSHOT_MENUS.has(title)
      ? renderedRows
      : renderedRows.toSorted((a, b) => a.localeCompare(b));
    lines.push(...orderedRows);
  } else if (typeof data === 'object' && data !== null) {
    lines.push(`set ${formatSingleRow(data as Record<string, unknown>)}`);
  }
  return lines.join('\n');
}

const SNAPSHOT_SECTIONS: readonly {
  readonly menu: string;
  readonly kind: 'singleton' | 'table';
}[] = [
  { menu: 'system/identity', kind: 'singleton' },
  { menu: 'interface', kind: 'table' },
  { menu: 'ip/address', kind: 'table' },
  { menu: 'ip/route', kind: 'table' },
  { menu: 'ip/firewall/filter', kind: 'table' },
  { menu: 'ip/firewall/nat', kind: 'table' },
  { menu: 'ip/firewall/raw', kind: 'table' },
  { menu: 'ip/service', kind: 'table' },
  { menu: 'ip/dns', kind: 'singleton' },
  { menu: 'system/ntp/client', kind: 'singleton' },
  { menu: 'routing/bgp/connection', kind: 'table' },
  { menu: 'routing/ospf/instance', kind: 'table' },
];

async function fetchSnapshotSection(
  client: MikrotikRestClient,
  spec: { readonly menu: string; readonly kind: 'singleton' | 'table' }
): Promise<{ readonly ok: boolean; readonly text: string }> {
  try {
    const data =
      spec.kind === 'singleton'
        ? await client.get<Record<string, unknown>>(spec.menu)
        : await client.print<Record<string, unknown>>(spec.menu);
    return { ok: true, text: renderSection(spec.menu, data) };
  } catch {
    return { ok: false, text: `/${spec.menu}\n# unavailable` };
  }
}

export async function captureReadonlyRestSnapshot(client: MikrotikRestClient): Promise<string> {
  const results = await Promise.all(
    SNAPSHOT_SECTIONS.map((spec) => fetchSnapshotSection(client, spec))
  );
  if (results.every((r) => !r.ok)) {
    throw new Error(
      `Failed to capture any REST configuration snapshot section from router '${client.router.router_id}'.`
    );
  }
  return scrubSecretStrings(results.map((r) => r.text).join('\n\n'));
}

const SNMP_NAME_QUOTED_RE = /(\bname=)"[^"]*"/g;
const SNMP_NAME_UNQUOTED_RE = /(\bname=)[^\s]+/g;

function redactSnmpCommunityLine(line: string, inSnmpCommunity: boolean): string {
  if (!inSnmpCommunity) {
    return line;
  }
  if (line.includes('name="')) {
    return line.replace(SNMP_NAME_QUOTED_RE, `$1"${REDACTED_VALUE}"`);
  }
  return line.replace(SNMP_NAME_UNQUOTED_RE, `$1${REDACTED_VALUE}`);
}

function isVolatileExportComment(trimmed: string): boolean {
  if (trimmed.startsWith('# software id =') || trimmed.startsWith('# serial number =')) {
    return true;
  }
  return trimmed.startsWith('# ') && trimmed.includes(' by RouterOS ');
}

function stripVolatileExportHeaders(rawRsc: string): string {
  const out: string[] = [];
  let inSnmpCommunity = false;
  for (const line of rawRsc.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (isVolatileExportComment(trimmed)) {
      continue;
    }
    if (trimmed.startsWith('/')) {
      inSnmpCommunity = trimmed.startsWith('/snmp community');
    }
    out.push(redactSnmpCommunityLine(line, inSnmpCommunity));
  }
  return scrubSecretStrings(out.join('\n').trim());
}

async function deleteTempExportFile(
  client: MikrotikRestClient,
  fileId: string | undefined
): Promise<void> {
  if (!fileId) {
    return;
  }
  try {
    await client.delete(`file/${fileId}`);
  } catch {
    // Best-effort cleanup in finally block
  }
}

function buildExportWarnings(rawContents: string, reportedSize: number | null): readonly string[] {
  const contentBytes = Buffer.byteLength(rawContents, 'utf8');
  const effectiveSize = Math.max(contentBytes, reportedSize ?? 0);
  if (effectiveSize < EXPORT_TRUNCATION_THRESHOLD_BYTES) {
    return [];
  }
  return rawContents.length === 0
    ? ['TRUNCATED_4KIB_WARNING', 'EXPORT_CONTENTS_OMITTED_OVER_4KIB']
    : ['TRUNCATED_4KIB_WARNING'];
}

function readOptionalString(
  entry: Record<string, unknown> | undefined,
  key: string
): string | undefined {
  const val = entry?.[key];
  return typeof val === 'string' ? val : undefined;
}

function parseExportedFileEntry(entry: Record<string, unknown> | undefined): {
  readonly fileId?: string;
  readonly rawContents: string;
  readonly warnings: readonly string[];
} {
  const rawContents = readOptionalString(entry, 'contents') ?? '';
  const warnings = buildExportWarnings(rawContents, parseRouterOsNumber(entry?.size));
  const fileId = readOptionalString(entry, '.id');
  return fileId ? { fileId, rawContents, warnings } : { rawContents, warnings };
}

async function captureExportFileSnapshot(
  inventory: FleetInventory,
  client: MikrotikRestClient
): Promise<{ readonly snapshot: string; readonly warnings: readonly string[] }> {
  if (!inventory.canMutateRouter(client.router.router_id)) {
    throw new WriteGateDeniedError(
      `source="export_file" writes temporary flash files and requires MIKROTIK_ENABLE_MUTATIONS=true and router allow_writes=true for '${client.router.router_id}'.`
    );
  }
  const ephemeralBase = `mcp-diff-${crypto.randomBytes(6).toString('hex')}`;
  let fileId: string | undefined;
  try {
    await client.postCommand('export', { file: ephemeralBase }, 'diagnostic');
    const files = await client.print<Record<string, unknown>>('file', {
      query: [`=name=${ephemeralBase}.rsc`, `=name=flash/${ephemeralBase}.rsc`, '#|'],
    });
    if (files.length === 0) {
      throw new Error(
        `Export file '${ephemeralBase}.rsc' not found on router '${client.router.router_id}'; verify ftp/write policy.`
      );
    }
    const parsed = parseExportedFileEntry(files[0]);
    fileId = parsed.fileId;
    return { snapshot: stripVolatileExportHeaders(parsed.rawContents), warnings: parsed.warnings };
  } finally {
    await deleteTempExportFile(client, fileId);
  }
}

const MAX_LCS_CELLS = 250_000;
const DIFF_CONTEXT_LINES = 3;

interface DiffOp {
  readonly kind: ' ' | '-' | '+';
  readonly line: string;
}

function findCommonPrefixLen(a: readonly string[], b: readonly string[]): number {
  const limit = Math.min(a.length, b.length);
  let i = 0;
  while (i < limit && a[i] === b[i]) {
    i += 1;
  }
  return i;
}

function findCommonSuffixLen(
  a: readonly string[],
  b: readonly string[],
  prefixLen: number
): number {
  const maxSuffix = Math.min(a.length - prefixLen, b.length - prefixLen);
  let s = 0;
  while (s < maxSuffix && a[a.length - 1 - s] === b[b.length - 1 - s]) {
    s += 1;
  }
  return s;
}

function computeLcsCell(
  same: boolean,
  nextRow: Int32Array,
  currRow: Int32Array,
  j: number
): number {
  if (same) {
    return (nextRow[j + 1] ?? 0) + 1;
  }
  return Math.max(nextRow[j] ?? 0, currRow[j + 1] ?? 0);
}

function fillLcsRow(
  dp: readonly Int32Array[],
  lineA: string,
  b: readonly string[],
  i: number
): void {
  const curr = dp[i]!;
  const next = dp[i + 1]!;
  for (let j = b.length - 1; j >= 0; j -= 1) {
    curr[j] = computeLcsCell(lineA === b[j], next, curr, j);
  }
}

function computeLcsTable(a: readonly string[], b: readonly string[]): Int32Array[] {
  const dp = Array.from({ length: a.length + 1 }, () => new Int32Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i -= 1) {
    fillLcsRow(dp, a[i]!, b, i);
  }
  return dp;
}

function dpCell(dp: readonly Int32Array[], row: number, col: number): number {
  return dp[row]?.[col] ?? 0;
}

function isDeletionStep(
  dp: readonly Int32Array[],
  pos: { readonly i: number; readonly j: number },
  aLen: number,
  bLen: number
): boolean {
  if (pos.i >= aLen) {
    return false;
  }
  if (pos.j >= bLen) {
    return true;
  }
  return dpCell(dp, pos.i + 1, pos.j) >= dpCell(dp, pos.i, pos.j + 1);
}

function nextLcsOp(
  dp: readonly Int32Array[],
  a: readonly string[],
  b: readonly string[],
  pos: { i: number; j: number }
): DiffOp {
  if (pos.i < a.length && pos.j < b.length && a[pos.i] === b[pos.j]) {
    const line = a[pos.i]!;
    pos.i += 1;
    pos.j += 1;
    return { kind: ' ', line };
  }
  if (isDeletionStep(dp, pos, a.length, b.length)) {
    const line = a[pos.i]!;
    pos.i += 1;
    return { kind: '-', line };
  }
  const line = b[pos.j]!;
  pos.j += 1;
  return { kind: '+', line };
}

function computeMidDiffOps(midA: readonly string[], midB: readonly string[]): DiffOp[] {
  if (midA.length * midB.length > MAX_LCS_CELLS) {
    return [
      ...midA.map((line): DiffOp => ({ kind: '-', line })),
      ...midB.map((line): DiffOp => ({ kind: '+', line })),
    ];
  }
  const dp = computeLcsTable(midA, midB);
  const ops: DiffOp[] = [];
  const pos = { i: 0, j: 0 };
  while (pos.i < midA.length || pos.j < midB.length) {
    ops.push(nextLcsOp(dp, midA, midB, pos));
  }
  return ops;
}

export function buildUnifiedDiff(
  baselineName: string,
  currentName: string,
  baselineText: string,
  currentText: string
): { readonly has_drift: boolean; readonly unified_diff: string } {
  const baseLines = baselineText.split(/\r?\n/);
  const currLines = currentText.split(/\r?\n/);
  const prefixLen = findCommonPrefixLen(baseLines, currLines);
  const suffixLen = findCommonSuffixLen(baseLines, currLines, prefixLen);
  const midA = baseLines.slice(prefixLen, baseLines.length - suffixLen);
  const midB = currLines.slice(prefixLen, currLines.length - suffixLen);
  if (midA.length === 0 && midB.length === 0) {
    return { has_drift: false, unified_diff: '' };
  }
  const ctxBefore = baseLines.slice(Math.max(0, prefixLen - DIFF_CONTEXT_LINES), prefixLen);
  const ctxAfter = baseLines.slice(
    baseLines.length - suffixLen,
    baseLines.length - suffixLen + DIFF_CONTEXT_LINES
  );
  const hunkStart = prefixLen - ctxBefore.length + 1;
  const oldCount = ctxBefore.length + midA.length + ctxAfter.length;
  const newCount = ctxBefore.length + midB.length + ctxAfter.length;
  const bodyOps = computeMidDiffOps(midA, midB).map((op) => `${op.kind}${op.line}`);
  const lines = [
    `--- ${baselineName}`,
    `+++ ${currentName}`,
    `@@ -${hunkStart},${oldCount} +${hunkStart},${newCount} @@`,
    ...ctxBefore.map((line) => ` ${line}`),
    ...bodyOps,
    ...ctxAfter.map((line) => ` ${line}`),
  ];
  return { has_drift: true, unified_diff: lines.join('\n') };
}

function resolveBaselineCandidate(
  inventory: FleetInventory,
  routerId: string,
  params: DiffConfigParams
): string | undefined {
  if (params.baseline_file_path) {
    return params.baseline_file_path;
  }
  if (params.compare_with_golden) {
    const golden = inventory.getRouter(routerId).golden_rsc_path;
    if (!golden) {
      throw new Error(`Router '${routerId}' does not have golden_rsc_path configured.`);
    }
    return golden;
  }
  return undefined;
}

function loadBaselineFile(
  baselinesDir: string | undefined,
  candidate: string
): {
  readonly path: string;
  readonly content: string;
} {
  if (!baselinesDir) {
    throw new Error('MIKROTIK_BASELINES_DIR must be configured to compare against baseline files.');
  }
  const safePath = resolveContainedRealPath(baselinesDir, candidate);
  return { path: safePath, content: stripVolatileExportHeaders(fs.readFileSync(safePath, 'utf8')) };
}

export async function diffRouterConfig(
  inventory: FleetInventory,
  client: MikrotikRestClient,
  params: DiffConfigParams = {}
): Promise<Record<string, unknown>> {
  const source: ConfigDiffSource = params.source ?? 'rest_snapshot';
  const captured =
    source === 'export_file'
      ? await captureExportFileSnapshot(inventory, client)
      : { snapshot: await captureReadonlyRestSnapshot(client), warnings: [] };
  const candidate = resolveBaselineCandidate(inventory, client.router.router_id, params);
  if (!candidate) {
    return {
      router_id: client.router.router_id,
      source,
      baseline_compared: false,
      has_drift: false,
      diff: null,
      warnings: captured.warnings,
      snapshot: captured.snapshot,
    };
  }
  const baseline = loadBaselineFile(inventory.runtimeConfig.baselinesDir, candidate);
  const diff = buildUnifiedDiff(
    baseline.path,
    `${client.router.router_id}:${source}`,
    baseline.content,
    captured.snapshot
  );
  return {
    router_id: client.router.router_id,
    source,
    baseline_compared: true,
    baseline_path: baseline.path,
    has_drift: diff.has_drift,
    diff: diff.unified_diff,
    warnings: captured.warnings,
  };
}
