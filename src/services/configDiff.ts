// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { FleetInventory } from '../config/inventory.js';
import {
  runWithoutRequestAbortSignal,
  type MikrotikRestClient,
  type PrintQueryOptions,
} from '../mikrotik/client.js';
import { parseRouterOsNumber } from '../mikrotik/normalizers.js';
import { REDACTED_VALUE, redactSecrets, scrubSecretStrings } from '../security/redactor.js';
import {
  PathGuardError,
  assertNoNullByte,
  assertNoSymlinkSegments,
  isPathInsideRoot,
  readFileSecureBufferSync,
  resolveContainedRealPath,
  writeFileAtomic0600Sync,
} from '../utils/pathGuard.js';
import { WriteGateDeniedError } from './topology.js';

export type ConfigDiffSource = 'rest_snapshot' | 'export_file';

export type BaselineIntegrityErrorCode =
  | 'BASELINE_DIGEST_MISMATCH'
  | 'BASELINE_SIGNATURE_INVALID'
  | 'BASELINE_PARTIAL_SNAPSHOT'
  | 'BASELINE_SIGNED_OVERWRITE_BLOCKED'
  | 'BASELINE_FORBIDDEN_TARGET_EXTENSION';

export class BaselineIntegrityError extends Error {
  readonly code: BaselineIntegrityErrorCode;

  constructor(code: BaselineIntegrityErrorCode, message: string) {
    super(message);
    this.name = 'BaselineIntegrityError';
    this.code = code;
  }
}

export interface BaselineIntegrityStatus {
  readonly sha256_verified: boolean;
  readonly signature_verified: boolean;
}

export interface SaveGoldenSnapshotOptions {
  readonly baselinesDir: string;
  readonly targetPath: string;
  readonly content: string;
  readonly warnings?: readonly string[];
  readonly writeSha256Sidecar?: boolean;
  readonly allowPartialSnapshot?: boolean;
  readonly forceOverwriteSigned?: boolean;
}

export interface SavedGoldenSnapshotResult {
  readonly path: string;
  readonly sha256: string;
  readonly mode: '0600';
  readonly sha256_sidecar_path?: string;
  readonly warnings?: readonly string[];
}

export interface DiffConfigParams {
  readonly baseline_file_path?: string;
  readonly compare_with_golden?: boolean;
  readonly source?: ConfigDiffSource;
  readonly expectedBaselineSha256?: string;
  readonly expected_baseline_sha256?: string;
  readonly baselinePubkeyPath?: string;
  readonly baseline_pubkey_path?: string;
  readonly save_golden_snapshot?: boolean;
  readonly write_sha256_sidecar?: boolean;
  readonly allow_partial_snapshot?: boolean;
  readonly force_overwrite_signed?: boolean;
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

function formatRouterOsSectionHeader(menu: string): string {
  return `/${menu.replaceAll('/', ' ')}`;
}

function renderSection(title: string, data: unknown): string {
  const lines = [formatRouterOsSectionHeader(title)];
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

const STATIC_ROUTE_SNAPSHOT_PROPLIST: readonly string[] = Object.freeze([
  'dst-address',
  'gateway',
  'routing-table',
  'distance',
  'scope',
  'target-scope',
  'blackhole',
  'disabled',
  'comment',
  'vrf-interface',
  'pref-src',
  'check-gateway',
]);

interface SnapshotSectionSpec {
  readonly menu: string;
  readonly kind: 'singleton' | 'table';
  readonly printOptions?: PrintQueryOptions;
}

const SNAPSHOT_SECTIONS: readonly SnapshotSectionSpec[] = [
  { menu: 'system/identity', kind: 'singleton' },
  { menu: 'interface', kind: 'table' },
  { menu: 'ip/address', kind: 'table' },
  {
    menu: 'ip/route',
    kind: 'table',
    printOptions: { query: ['=static=true'], proplist: STATIC_ROUTE_SNAPSHOT_PROPLIST },
  },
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
  spec: SnapshotSectionSpec
): Promise<{ readonly menu: string; readonly ok: boolean; readonly text: string }> {
  try {
    const data =
      spec.kind === 'singleton'
        ? await client.get<Record<string, unknown>>(spec.menu)
        : await client.print<Record<string, unknown>>(spec.menu, spec.printOptions);
    return { menu: spec.menu, ok: true, text: renderSection(spec.menu, data) };
  } catch {
    return {
      menu: spec.menu,
      ok: false,
      text: `${formatRouterOsSectionHeader(spec.menu)}\n# unavailable`,
    };
  }
}

async function captureReadonlyRestSnapshotDetailed(
  client: MikrotikRestClient
): Promise<{ readonly snapshot: string; readonly warnings: readonly string[] }> {
  const results = await Promise.all(
    SNAPSHOT_SECTIONS.map((spec) => fetchSnapshotSection(client, spec))
  );
  if (results.every((r) => !r.ok)) {
    throw new Error(
      `Failed to capture any REST configuration snapshot section from router '${client.router.router_id}'.`
    );
  }
  const warnings = results
    .filter((r) => !r.ok)
    .map((r) => `SNAPSHOT_SECTION_UNAVAILABLE:${r.menu}`);
  return {
    snapshot: scrubSecretStrings(results.map((r) => r.text).join('\n\n')),
    warnings,
  };
}

export async function captureReadonlyRestSnapshot(client: MikrotikRestClient): Promise<string> {
  return (await captureReadonlyRestSnapshotDetailed(client)).snapshot;
}

const SNMP_NAME_TOKEN_RE = /(\bname=)("(?:[^"\\]|\\.)*"|\S+)/g;

function replaceSnmpNameToken(_match: string, prefix: string, value: string): string {
  return value.startsWith('"') ? `${prefix}"${REDACTED_VALUE}"` : `${prefix}${REDACTED_VALUE}`;
}

function redactSnmpCommunityLine(line: string, inSnmpCommunity: boolean): string {
  if (!inSnmpCommunity) {
    return line;
  }
  return line.replace(SNMP_NAME_TOKEN_RE, replaceSnmpNameToken);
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

async function removeTempExportByName(
  client: MikrotikRestClient,
  ephemeralBase: string
): Promise<void> {
  for (const name of [`${ephemeralBase}.rsc`, `flash/${ephemeralBase}.rsc`]) {
    try {
      await client.postCommand('file/remove', { numbers: name });
      return;
    } catch {
      // Try alternate flash/ prefix
    }
  }
}

async function deleteTempExportFile(
  client: MikrotikRestClient,
  fileId: string | undefined,
  ephemeralBase: string
): Promise<void> {
  await runWithoutRequestAbortSignal(async () => {
    if (fileId) {
      try {
        await client.delete(`file/${fileId}`);
        return;
      } catch {
        // Fall through to remove-by-name cleanup
      }
    }
    await removeTempExportByName(client, ephemeralBase);
  });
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
    await deleteTempExportFile(client, fileId, ephemeralBase);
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

function normalizeRscSectionHeaderLine(line: string): string {
  const trimmed = line.trim();
  if (!trimmed.startsWith('/') || trimmed.includes('=')) {
    return line;
  }
  return `/${trimmed.slice(1).replaceAll('/', ' ').replace(/\s+/g, ' ').trim()}`;
}

export function buildUnifiedDiff(
  baselineName: string,
  currentName: string,
  baselineText: string,
  currentText: string
): { readonly has_drift: boolean; readonly unified_diff: string } {
  const baseLines = baselineText.split(/\r?\n/).map(normalizeRscSectionHeaderLine);
  const currLines = currentText.split(/\r?\n/).map(normalizeRscSectionHeaderLine);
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

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const ED25519_SIG_BYTES = 64;
const BASE64_ED25519_RE = /^[A-Za-z0-9+/]{86}(?:==)?$/;

interface BaselineIntegrityOptions {
  readonly expectedSha256?: string;
  readonly pubkeyPath?: string;
  readonly allowSymlinks?: boolean;
  readonly skipPermsCheck?: boolean;
}

interface LoadedBaseline {
  readonly path: string;
  readonly content: string;
  readonly sha256: string;
  readonly integrity: BaselineIntegrityStatus;
}

interface CapturedSnapshot {
  readonly snapshot: string;
  readonly warnings: readonly string[];
}

function lstatOrNullOnEnoent(
  filePath: string,
  errorCode: BaselineIntegrityErrorCode,
  label: string
): fs.Stats | null {
  try {
    return fs.lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw new BaselineIntegrityError(errorCode, `Cannot inspect ${label} at '${filePath}'.`);
  }
}

function tryLstatRegularFile(
  filePath: string,
  errorCode: BaselineIntegrityErrorCode,
  label: string
): fs.Stats | null {
  const stat = lstatOrNullOnEnoent(filePath, errorCode, label);
  if (stat === null) {
    return null;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new BaselineIntegrityError(
      errorCode,
      `${label} at '${filePath}' must be a regular non-symlink file.`
    );
  }
  return stat;
}

function normalizeExpectedSha256(raw: string): string {
  const cleaned = raw.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(cleaned)) {
    throw new BaselineIntegrityError(
      'BASELINE_DIGEST_MISMATCH',
      'Expected baseline SHA-256 digest must be a 64-character hex string.'
    );
  }
  return cleaned;
}

function assertSha256Equal(actualHex: string, expectedHex: string, sourceLabel: string): void {
  const a = Buffer.from(actualHex, 'ascii');
  const b = Buffer.from(expectedHex, 'ascii');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new BaselineIntegrityError(
      'BASELINE_DIGEST_MISMATCH',
      `Baseline SHA-256 digest mismatch against ${sourceLabel}.`
    );
  }
}

function parseSha256SidecarText(rawText: string): string {
  const firstLine = rawText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  const firstToken = firstLine ? firstLine.split(/\s+/)[0] : undefined;
  if (!firstToken || !SHA256_HEX_RE.test(firstToken.toLowerCase())) {
    throw new BaselineIntegrityError(
      'BASELINE_DIGEST_MISMATCH',
      'Companion .sha256 sidecar file is malformed.'
    );
  }
  return firstToken.toLowerCase();
}

function verifyBaselineSha256(
  baselinePath: string,
  actualSha256: string,
  expectedOption: string | undefined
): boolean {
  let verified = false;
  if (expectedOption !== undefined) {
    assertSha256Equal(actualSha256, normalizeExpectedSha256(expectedOption), 'expected SHA-256');
    verified = true;
  }
  const sidecarPath = `${baselinePath}.sha256`;
  const sidecarStat = tryLstatRegularFile(
    sidecarPath,
    'BASELINE_DIGEST_MISMATCH',
    'baseline .sha256 sidecar'
  );
  if (sidecarStat !== null) {
    const sidecarText = readFileSecureBufferSync(sidecarPath, {
      label: 'baseline .sha256 sidecar',
      makeError: (message) => new BaselineIntegrityError('BASELINE_DIGEST_MISMATCH', message),
    }).toString('utf8');
    const expectedFromSidecar = parseSha256SidecarText(sidecarText);
    assertSha256Equal(actualSha256, expectedFromSidecar, 'companion .sha256 sidecar');
    verified = true;
  }
  return verified;
}

function parseEd25519PublicKeyPem(pemText: string, pubkeyPath: string): crypto.KeyObject {
  if (pemText.includes('PRIVATE KEY')) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      `Baseline verification key '${pubkeyPath}' must be a public key, not a private key.`
    );
  }
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey(pemText);
  } catch {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      `Invalid PEM public key at '${pubkeyPath}'.`
    );
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      `Baseline public key '${pubkeyPath}' must be Ed25519.`
    );
  }
  return key;
}

function loadEd25519PublicKey(
  pubkeyPath: string,
  readOpts: BaselineIntegrityOptions
): crypto.KeyObject {
  const pem = readFileSecureBufferSync(pubkeyPath, {
    label: 'baseline Ed25519 public key',
    allowSymlinks: readOpts.allowSymlinks === true,
    forbiddenModeMask: 0o022,
    skipPermsCheck: readOpts.skipPermsCheck === true,
    makeError: (message) => new BaselineIntegrityError('BASELINE_SIGNATURE_INVALID', message),
  }).toString('utf8');
  return parseEd25519PublicKeyPem(pem, pubkeyPath);
}

function padBase64Ed25519(cleaned: string): string {
  return cleaned.length === 86 ? `${cleaned}==` : cleaned;
}

function decodeBase64Ed25519Signature(rawSig: Buffer): Buffer {
  const cleaned = rawSig.toString('utf8').replaceAll(/\s+/g, '');
  if (!BASE64_ED25519_RE.test(cleaned)) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      'Baseline .sig file is not a valid raw 64-byte or base64 Ed25519 signature.'
    );
  }
  const padded = padBase64Ed25519(cleaned);
  const decoded = Buffer.from(padded, 'base64');
  if (decoded.length !== ED25519_SIG_BYTES || decoded.toString('base64') !== padded) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      'Baseline .sig base64 payload does not decode to a valid 64-byte Ed25519 signature.'
    );
  }
  return decoded;
}

function readSignatureBytes(sigPath: string): Buffer {
  const stat = tryLstatRegularFile(sigPath, 'BASELINE_SIGNATURE_INVALID', 'baseline .sig file');
  if (stat === null) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      `Required detached signature '${sigPath}' is missing.`
    );
  }
  const raw = readFileSecureBufferSync(sigPath, {
    label: 'baseline .sig file',
    makeError: (message) => new BaselineIntegrityError('BASELINE_SIGNATURE_INVALID', message),
  });
  return raw.length === ED25519_SIG_BYTES ? raw : decodeBase64Ed25519Signature(raw);
}

function verifyBaselineEd25519Signature(
  baselinePath: string,
  baselineBytes: Buffer,
  integrityOptions: BaselineIntegrityOptions
): boolean {
  if (!integrityOptions.pubkeyPath) {
    return false;
  }
  const publicKey = loadEd25519PublicKey(integrityOptions.pubkeyPath, integrityOptions);
  const sigBytes = readSignatureBytes(`${baselinePath}.sig`);
  if (!crypto.verify(null, baselineBytes, publicKey, sigBytes)) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNATURE_INVALID',
      `Ed25519 signature verification failed for baseline '${baselinePath}'.`
    );
  }
  return true;
}

function resolveBaselinesRoot(baselinesDir: string): string {
  assertNoNullByte(baselinesDir);
  try {
    return fs.realpathSync(path.resolve(baselinesDir));
  } catch {
    throw new PathGuardError('Cannot resolve baselines root directory.');
  }
}

interface ContainedWriteTarget {
  readonly realRoot: string;
  readonly resolvedTarget: string;
}

function assertNotExistingDirectory(filePath: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw err;
  }
  if (stat.isDirectory()) {
    throw new PathGuardError(`Target golden snapshot path '${filePath}' is a directory.`);
  }
}

function validateContainedWriteTarget(
  baselinesDir: string,
  targetPath: string
): ContainedWriteTarget {
  assertNoNullByte(targetPath);
  const realRoot = resolveBaselinesRoot(baselinesDir);
  const resolvedTarget = path.resolve(realRoot, targetPath);
  if (!isPathInsideRoot(realRoot, resolvedTarget) || resolvedTarget === realRoot) {
    throw new PathGuardError(`Path '${targetPath}' escapes baselines directory.`);
  }
  assertNoSymlinkSegments(realRoot, resolvedTarget);
  return { realRoot, resolvedTarget };
}

function ensureContainedParentDir(target: ContainedWriteTarget, rawTargetPath: string): void {
  const parentDir = path.dirname(target.resolvedTarget);
  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  const realParent = fs.realpathSync(parentDir);
  if (!isPathInsideRoot(target.realRoot, realParent)) {
    throw new PathGuardError(
      `Parent directory for '${rawTargetPath}' escapes baselines directory.`
    );
  }
}

function writeAtomicSecureFile0600(targetPath: string, bytes: Buffer): void {
  assertNotExistingDirectory(targetPath);
  writeFileAtomic0600Sync(targetPath, bytes);
}

function pathExistsNoFollow(filePath: string): boolean {
  try {
    fs.lstatSync(filePath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

function syncGoldenSha256Sidecar(
  realRoot: string,
  resolvedTarget: string,
  sha256: string,
  writeSha256Sidecar?: boolean
): string | undefined {
  const sidecarPath = `${resolvedTarget}.sha256`;
  const sidecarExists = pathExistsNoFollow(sidecarPath);
  if (writeSha256Sidecar === false) {
    if (sidecarExists) {
      assertNoSymlinkSegments(realRoot, sidecarPath);
      fs.unlinkSync(sidecarPath);
    }
    return undefined;
  }
  if (writeSha256Sidecar !== true && !sidecarExists) {
    return undefined;
  }
  assertNoSymlinkSegments(realRoot, sidecarPath);
  const sidecarLine = `${sha256}  ${path.basename(resolvedTarget)}\n`;
  writeAtomicSecureFile0600(sidecarPath, Buffer.from(sidecarLine, 'utf8'));
  return sidecarPath;
}

function collectGoldenSaveWarnings(resolvedTarget: string): readonly string[] {
  if (pathExistsNoFollow(`${resolvedTarget}.sig`)) {
    return [
      'STALE_DETACHED_SIGNATURE: Existing detached .sig file must be re-signed for the updated golden snapshot.',
    ];
  }
  return [];
}

function hasTruncatedOrIncompleteSnapshot(options: SaveGoldenSnapshotOptions): boolean {
  if (options.content.trim().length === 0 || options.content.includes('\n# unavailable')) {
    return true;
  }
  const warns = options.warnings ?? [];
  return (
    warns.includes('TRUNCATED_4KIB_WARNING') || warns.includes('EXPORT_CONTENTS_OMITTED_OVER_4KIB')
  );
}

const FORBIDDEN_GOLDEN_EXTENSIONS: readonly string[] = ['.sig', '.sha256', '.pem', '.pub', '.key'];

function assertSafeGoldenTargetExtension(resolvedTarget: string): void {
  const baseName = path.basename(resolvedTarget).toLowerCase();
  const matched = FORBIDDEN_GOLDEN_EXTENSIONS.find((ext) => baseName.endsWith(ext));
  if (matched !== undefined) {
    throw new BaselineIntegrityError(
      'BASELINE_FORBIDDEN_TARGET_EXTENSION',
      `Refusing to write golden snapshot to forbidden sidecar/key file extension '${matched}'.`
    );
  }
}

function assertGoldenSnapshotGuards(
  resolvedTarget: string,
  options: SaveGoldenSnapshotOptions
): void {
  assertSafeGoldenTargetExtension(resolvedTarget);
  if (options.allowPartialSnapshot !== true && hasTruncatedOrIncompleteSnapshot(options)) {
    throw new BaselineIntegrityError(
      'BASELINE_PARTIAL_SNAPSHOT',
      'Refusing to overwrite golden snapshot with empty, truncated (>4 KiB), or partial (# unavailable) snapshot; pass allow_partial_snapshot=true to override.'
    );
  }
  if (options.forceOverwriteSigned !== true && pathExistsNoFollow(`${resolvedTarget}.sig`)) {
    throw new BaselineIntegrityError(
      'BASELINE_SIGNED_OVERWRITE_BLOCKED',
      `Refusing to overwrite signed golden snapshot '${path.basename(resolvedTarget)}' while detached .sig exists; pass force_overwrite_signed=true to override.`
    );
  }
}

export function saveGoldenSnapshot(options: SaveGoldenSnapshotOptions): SavedGoldenSnapshotResult {
  const target = validateContainedWriteTarget(options.baselinesDir, options.targetPath);
  assertGoldenSnapshotGuards(target.resolvedTarget, options);
  ensureContainedParentDir(target, options.targetPath);
  const bytes = Buffer.from(options.content, 'utf8');
  writeAtomicSecureFile0600(target.resolvedTarget, bytes);
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
  const sha256SidecarPath = syncGoldenSha256Sidecar(
    target.realRoot,
    target.resolvedTarget,
    sha256,
    options.writeSha256Sidecar
  );
  const warnings = collectGoldenSaveWarnings(target.resolvedTarget);
  return {
    path: target.resolvedTarget,
    sha256,
    mode: '0600',
    ...(sha256SidecarPath !== undefined ? { sha256_sidecar_path: sha256SidecarPath } : {}),
    ...(warnings.length > 0 ? { warnings } : {}),
  };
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

function resolvePubkeyPath(
  inventory: FleetInventory,
  params: DiffConfigParams
): string | undefined {
  return (
    params.baselinePubkeyPath ??
    params.baseline_pubkey_path ??
    inventory.runtimeConfig.baselinePubkeyPath
  );
}

function resolveIntegrityOptions(
  inventory: FleetInventory,
  params: DiffConfigParams
): BaselineIntegrityOptions {
  const expectedSha256 = params.expectedBaselineSha256 ?? params.expected_baseline_sha256;
  const pubkeyPath = resolvePubkeyPath(inventory, params);
  return {
    ...(expectedSha256 !== undefined ? { expectedSha256 } : {}),
    ...(pubkeyPath !== undefined ? { pubkeyPath } : {}),
    allowSymlinks: inventory.runtimeConfig.allowSymlinks,
    skipPermsCheck: inventory.runtimeConfig.skipPermsCheck,
  };
}

function loadBaselineFile(
  baselinesDir: string | undefined,
  candidate: string,
  integrityOptions: BaselineIntegrityOptions = {}
): LoadedBaseline {
  if (!baselinesDir) {
    throw new Error('MIKROTIK_BASELINES_DIR must be configured to compare against baseline files.');
  }
  const safePath = resolveContainedRealPath(baselinesDir, candidate);
  const rawBytes = readFileSecureBufferSync(safePath, {
    label: 'baseline file',
    makeError: (message) => new BaselineIntegrityError('BASELINE_DIGEST_MISMATCH', message),
  });
  const sha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');
  const sha256Verified = verifyBaselineSha256(safePath, sha256, integrityOptions.expectedSha256);
  const signatureVerified = verifyBaselineEd25519Signature(safePath, rawBytes, integrityOptions);
  return {
    path: safePath,
    content: stripVolatileExportHeaders(rawBytes.toString('utf8')),
    sha256,
    integrity: { sha256_verified: sha256Verified, signature_verified: signatureVerified },
  };
}

function resolveSaveTargetPath(
  inventory: FleetInventory,
  routerId: string,
  params: DiffConfigParams
): string {
  const target = params.baseline_file_path ?? inventory.getRouter(routerId).golden_rsc_path;
  if (!target) {
    throw new Error(
      `Router '${routerId}' needs golden_rsc_path or baseline_file_path to save golden snapshot.`
    );
  }
  return target;
}

function buildSaveGoldenOptions(
  baselinesDir: string,
  targetPath: string,
  captured: CapturedSnapshot,
  params: DiffConfigParams
): SaveGoldenSnapshotOptions {
  return {
    baselinesDir,
    targetPath,
    content: captured.snapshot,
    ...(captured.warnings.length > 0 ? { warnings: captured.warnings } : {}),
    ...(params.write_sha256_sidecar !== undefined
      ? { writeSha256Sidecar: params.write_sha256_sidecar }
      : {}),
    ...(params.allow_partial_snapshot !== undefined
      ? { allowPartialSnapshot: params.allow_partial_snapshot }
      : {}),
    ...(params.force_overwrite_signed !== undefined
      ? { forceOverwriteSigned: params.force_overwrite_signed }
      : {}),
  };
}

function saveRouterGoldenSnapshot(
  inventory: FleetInventory,
  routerId: string,
  params: DiffConfigParams,
  captured: CapturedSnapshot
): SavedGoldenSnapshotResult {
  if (!inventory.canMutateRouter(routerId)) {
    throw new WriteGateDeniedError(
      `save_golden_snapshot=true requires MIKROTIK_ENABLE_MUTATIONS=true and router allow_writes=true for '${routerId}'.`
    );
  }
  const baselinesDir = inventory.runtimeConfig.baselinesDir;
  if (!baselinesDir) {
    throw new Error('MIKROTIK_BASELINES_DIR must be configured to save golden snapshots.');
  }
  const targetPath = resolveSaveTargetPath(inventory, routerId, params);
  return saveGoldenSnapshot(buildSaveGoldenOptions(baselinesDir, targetPath, captured, params));
}

function buildSavedSnapshotResponse(
  routerId: string,
  source: ConfigDiffSource,
  captured: CapturedSnapshot,
  saved: SavedGoldenSnapshotResult
): Record<string, unknown> {
  return {
    router_id: routerId,
    source,
    baseline_compared: false,
    has_drift: false,
    diff: null,
    warnings: [...captured.warnings, ...(saved.warnings ?? [])],
    snapshot: captured.snapshot,
    golden_snapshot_saved: true,
    saved_golden_path: saved.path,
    saved_golden_sha256: saved.sha256,
    ...(saved.sha256_sidecar_path ? { saved_sha256_sidecar_path: saved.sha256_sidecar_path } : {}),
  };
}

async function captureConfigSnapshot(
  inventory: FleetInventory,
  client: MikrotikRestClient,
  source: ConfigDiffSource
): Promise<CapturedSnapshot> {
  if (source === 'export_file') {
    return captureExportFileSnapshot(inventory, client);
  }
  return captureReadonlyRestSnapshotDetailed(client);
}

export async function diffRouterConfig(
  inventory: FleetInventory,
  client: MikrotikRestClient,
  params: DiffConfigParams = {}
): Promise<Record<string, unknown>> {
  const source: ConfigDiffSource = params.source ?? 'rest_snapshot';
  const captured = await captureConfigSnapshot(inventory, client, source);
  if (params.save_golden_snapshot === true) {
    const saved = saveRouterGoldenSnapshot(inventory, client.router.router_id, params, captured);
    return buildSavedSnapshotResponse(client.router.router_id, source, captured, saved);
  }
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
  const baseline = loadBaselineFile(
    inventory.runtimeConfig.baselinesDir,
    candidate,
    resolveIntegrityOptions(inventory, params)
  );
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
    baseline_sha256: baseline.sha256,
    baseline_integrity: baseline.integrity,
    has_drift: diff.has_drift,
    diff: diff.unified_diff,
    warnings: captured.warnings,
  };
}
