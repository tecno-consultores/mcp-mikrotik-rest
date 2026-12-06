// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikRestClient } from '../mikrotik/client.js';
import { redactSecrets, scrubSecretStrings } from '../security/redactor.js';
import { resolveContainedRealPath } from '../utils/pathGuard.js';
import { WriteGateDeniedError } from './topology.js';

export type ConfigDiffSource = 'rest_snapshot' | 'export_file';

export interface DiffConfigParams {
  readonly baseline_file_path?: string;
  readonly compare_with_golden?: boolean;
  readonly source?: ConfigDiffSource;
}

const EXPORT_TRUNCATION_THRESHOLD_BYTES = 4096;

function formatSingleRow(row: Record<string, unknown>): string {
  const redacted = redactSecrets(row);
  const entries = Object.entries(redacted)
    .filter(([k]) => k !== '.id')
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`);
  return entries.join(' ');
}

function renderSection(title: string, data: unknown): string {
  const lines = [`/${title}`];
  if (Array.isArray(data)) {
    const renderedRows = data
      .filter((r): r is Record<string, unknown> => typeof r === 'object' && r !== null)
      .map((r) => `add ${formatSingleRow(r)}`)
      .sort((a, b) => a.localeCompare(b));
    lines.push(...renderedRows);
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
): Promise<string> {
  try {
    const data =
      spec.kind === 'singleton'
        ? await client.get<Record<string, unknown>>(spec.menu)
        : await client.print<Record<string, unknown>>(spec.menu);
    return renderSection(spec.menu, data);
  } catch {
    return `/${spec.menu}\n# unavailable`;
  }
}

export async function captureReadonlyRestSnapshot(client: MikrotikRestClient): Promise<string> {
  const blocks = await Promise.all(
    SNAPSHOT_SECTIONS.map((spec) => fetchSnapshotSection(client, spec))
  );
  return scrubSecretStrings(blocks.join('\n\n'));
}

function stripVolatileExportHeaders(rawRsc: string): string {
  const lines = rawRsc.split(/\r?\n/);
  const filtered = lines.filter((line) => {
    const trimmed = line.trim();
    if (trimmed.startsWith('# software id =')) {
      return false;
    }
    return !(trimmed.startsWith('# ') && trimmed.includes(' by RouterOS '));
  });
  return scrubSecretStrings(filtered.join('\n').trim());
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

function buildExportWarnings(rawContents: string): readonly string[] {
  return Buffer.byteLength(rawContents, 'utf8') >= EXPORT_TRUNCATION_THRESHOLD_BYTES
    ? ['TRUNCATED_4KIB_WARNING']
    : [];
}

function parseExportedFileEntry(entry: Record<string, unknown> | undefined): {
  readonly fileId?: string;
  readonly rawContents: string;
  readonly warnings: readonly string[];
} {
  const rawContents = typeof entry?.contents === 'string' ? entry.contents : '';
  const warnings = buildExportWarnings(rawContents);
  if (typeof entry?.['.id'] === 'string') {
    return { fileId: entry['.id'], rawContents, warnings };
  }
  return { rawContents, warnings };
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
      query: [`=name=${ephemeralBase}.rsc`],
    });
    const parsed = parseExportedFileEntry(files[0]);
    fileId = parsed.fileId;
    return { snapshot: stripVolatileExportHeaders(parsed.rawContents), warnings: parsed.warnings };
  } finally {
    await deleteTempExportFile(client, fileId);
  }
}

function appendLineDiff(
  diffLines: string[],
  a: string | undefined,
  b: string | undefined
): boolean {
  if (a === b) {
    return false;
  }
  if (a !== undefined) {
    diffLines.push(`-${a}`);
  }
  if (b !== undefined) {
    diffLines.push(`+${b}`);
  }
  return true;
}

export function buildUnifiedDiff(
  baselineName: string,
  currentName: string,
  baselineText: string,
  currentText: string
): { readonly has_drift: boolean; readonly unified_diff: string } {
  const baseLines = baselineText.split(/\r?\n/);
  const currLines = currentText.split(/\r?\n/);
  const diffLines: string[] = [`--- ${baselineName}`, `+++ ${currentName}`];
  const maxLen = Math.max(baseLines.length, currLines.length);
  let hasDrift = false;
  for (let i = 0; i < maxLen; i += 1) {
    if (appendLineDiff(diffLines, baseLines[i], currLines[i])) {
      hasDrift = true;
    }
  }
  return { has_drift: hasDrift, unified_diff: hasDrift ? diffLines.join('\n') : '' };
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
