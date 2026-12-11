// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as os from 'node:os';
import * as path from 'node:path';
import { ROUTER_ID_REGEX, parseRuntimeEnv } from '../config/env.js';
import { loadFleetInventory } from '../config/inventory.js';
import { auditCertificatesForCompliance } from '../mcp/tools/security.js';
import { MikrotikClientRegistry } from '../mikrotik/client.js';
import { redactSecrets } from '../security/redactor.js';
import type { CisProfile } from '../services/cis/types.js';
import {
  exportFleetCompliance,
  type ComplianceExportFormat,
  type ComplianceExportResult,
} from '../services/complianceExport.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';

const FORMAT_FLAGS = new Set(['--format', '-f']);
const OUTPUT_FLAGS = new Set(['--output', '-o']);
const ROUTER_FLAGS = new Set(['--router', '-r']);
const PROFILE_FLAGS = new Set(['--profile']);

const KNOWN_FLAGS = [
  '--format',
  '-f',
  '--output',
  '-o',
  '--router',
  '-r',
  '--profile',
  '--online-cve',
  '--fail-on-critical',
  '--help',
  '-h',
] as const;

const VALID_CIS_PROFILES: ReadonlySet<string> = new Set(['all', 'base', 'isp', 'corp']);

export interface ParsedExportComplianceArgs {
  format: ComplianceExportFormat;
  output?: string;
  routerId?: string;
  profile: CisProfile;
  onlineCve: boolean;
  failOnCritical: boolean;
}

function parseFormatValue(val: string): ComplianceExportFormat {
  if (val === 'sarif' || val === 'rosgrid-bundle') {
    return val;
  }
  throw new Error(`Invalid --format '${val}'. Expected 'sarif' or 'rosgrid-bundle'.`);
}

function parseProfileValue(val: string): CisProfile {
  if (VALID_CIS_PROFILES.has(val)) {
    return val as CisProfile;
  }
  throw new Error(`Invalid --profile '${val}'. Expected all|base|isp|corp.`);
}

function parseRouterValue(val: string): string {
  if (!ROUTER_ID_REGEX.test(val)) {
    throw new Error(`Invalid --router '${val}': must match ^[a-z0-9][a-z0-9_-]{0,63}$.`);
  }
  return val;
}

function applyBoolFlag(arg: string, state: ParsedExportComplianceArgs): boolean {
  if (arg === '--online-cve') {
    state.onlineCve = true;
    return true;
  }
  if (arg === '--fail-on-critical') {
    state.failOnCritical = true;
    return true;
  }
  return false;
}

function applyPrimaryValueFlag(
  args: readonly string[],
  index: number,
  state: ParsedExportComplianceArgs
): number | null {
  const fmt = matchFlagValue(args, index, FORMAT_FLAGS);
  if (fmt) {
    state.format = parseFormatValue(fmt.value);
    return fmt.consumed;
  }
  const out = matchFlagValue(args, index, OUTPUT_FLAGS);
  if (out) {
    state.output = out.value;
    return out.consumed;
  }
  return null;
}

function applySecondaryValueFlag(
  args: readonly string[],
  index: number,
  state: ParsedExportComplianceArgs
): number | null {
  const router = matchFlagValue(args, index, ROUTER_FLAGS);
  if (router) {
    state.routerId = parseRouterValue(router.value);
    return router.consumed;
  }
  const profile = matchFlagValue(args, index, PROFILE_FLAGS);
  if (profile) {
    state.profile = parseProfileValue(profile.value);
    return profile.consumed;
  }
  return null;
}

function applyExportToken(
  args: readonly string[],
  index: number,
  state: ParsedExportComplianceArgs
): number {
  const arg = args[index] ?? '';
  if (applyBoolFlag(arg, state)) {
    return 0;
  }
  const consumed =
    applyPrimaryValueFlag(args, index, state) ?? applySecondaryValueFlag(args, index, state);
  if (consumed !== null) {
    return consumed;
  }
  throw new Error(formatUnknownOptionError('export-compliance', arg, KNOWN_FLAGS));
}

export function parseExportComplianceArgs(args: readonly string[]): ParsedExportComplianceArgs {
  const state: ParsedExportComplianceArgs = {
    format: 'sarif',
    profile: 'all',
    onlineCve: false,
    failOnCritical: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    i += applyExportToken(args, i, state);
  }
  return state;
}

function isCriticalSeverityValue(val: unknown): boolean {
  return typeof val === 'string' && val.toUpperCase() === 'CRITICAL';
}

function isCriticalSarifResult(item: unknown): boolean {
  const props = (item as { properties?: Record<string, unknown> } | null)?.properties;
  return props?.domain === 'cve' && isCriticalSeverityValue(props.severity);
}

function hasCriticalSarifCve(doc: Record<string, unknown>): boolean {
  const runs = Array.isArray(doc.runs) ? (doc.runs as Record<string, unknown>[]) : [];
  const results = Array.isArray(runs[0]?.results) ? (runs[0].results as unknown[]) : [];
  return results.some(isCriticalSarifResult);
}

function hasCriticalRouterCve(router: unknown): boolean {
  const cves = (router as { cves?: { matched_cves?: unknown[] } } | null)?.cves?.matched_cves;
  if (!Array.isArray(cves)) {
    return false;
  }
  return cves.some((c) => isCriticalSeverityValue((c as { severity?: unknown } | null)?.severity));
}

function hasCriticalBundleCve(doc: Record<string, unknown>): boolean {
  const routers = Array.isArray(doc.routers) ? doc.routers : [];
  return routers.some(hasCriticalRouterCve);
}

export function hasCriticalComplianceFinding(result: ComplianceExportResult): boolean {
  if (
    result.summary.routers_offline > 0 ||
    result.summary.cert_critical_total > 0 ||
    result.summary.cis_failed_total > 0
  ) {
    return true;
  }
  return result.format === 'sarif'
    ? hasCriticalSarifCve(result.document)
    : hasCriticalBundleCve(result.document);
}

function formatComplianceCliOutput(
  result: ComplianceExportResult,
  failOnCritical: boolean
): CliCommandOutput {
  const criticalDetected = hasCriticalComplianceFinding(result);
  const exitCode = failOnCritical && criticalDetected ? 2 : 0;
  if (result.written_path !== undefined) {
    const summaryPayload = redactSecrets({
      format: result.format,
      schema_version: result.schema_version,
      generated_at: result.generated_at,
      written_path: result.written_path,
      mode: '0600',
      sha256_digest: result.sha256_digest,
      routers_evaluated: result.routers_evaluated,
      findings_count: result.findings_count,
      summary: result.summary,
      critical_detected: criticalDetected,
    });
    return { exitCode, output: `${JSON.stringify(summaryPayload, null, 2)}\n` };
  }
  return { exitCode, output: `${result.serialized_json}\n` };
}

function resolveHomeDirectory(env: NodeJS.ProcessEnv): string {
  return env.HOME ?? env.USERPROFILE ?? os.homedir();
}

function expandLeadingTilde(filePath: string, env: NodeJS.ProcessEnv): string {
  if (filePath === '~') {
    return resolveHomeDirectory(env);
  }
  if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
    return path.join(resolveHomeDirectory(env), filePath.slice(2));
  }
  return filePath;
}

function buildCliExportOptions(
  parsed: ParsedExportComplianceArgs,
  env: NodeJS.ProcessEnv,
  fetchFn?: typeof fetch
): Parameters<typeof exportFleetCompliance>[2] {
  const expandedOutput =
    parsed.output !== undefined ? expandLeadingTilde(parsed.output, env) : undefined;
  return {
    format: parsed.format,
    cis_profile: parsed.profile,
    offline_cve_only: !parsed.onlineCve,
    auditCertificates: auditCertificatesForCompliance,
    ...(parsed.routerId !== undefined ? { router_id: parsed.routerId } : {}),
    ...(expandedOutput !== undefined ? { output_path: expandedOutput } : {}),
    ...(fetchFn ? { nvd_fetch_fn: fetchFn } : {}),
  };
}

async function executeExportCompliance(
  args: readonly string[],
  deps: { readonly env?: NodeJS.ProcessEnv; readonly fetchFn?: typeof fetch }
): Promise<CliCommandOutput> {
  const parsed = parseExportComplianceArgs(args);
  const env = deps.env ?? process.env;
  const inventory = loadFleetInventory(parseRuntimeEnv(env), env);
  const clients = new MikrotikClientRegistry(inventory);
  try {
    const result = await exportFleetCompliance(
      inventory,
      clients,
      buildCliExportOptions(parsed, env, deps.fetchFn)
    );
    return formatComplianceCliOutput(result, parsed.failOnCritical);
  } finally {
    await clients.closeAll();
  }
}

export async function runExportComplianceCli(
  args: readonly string[],
  deps: { readonly env?: NodeJS.ProcessEnv; readonly fetchFn?: typeof fetch } = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('export-compliance') };
  }
  try {
    return await executeExportCompliance(args, deps);
  } catch (err) {
    return formatCliErrorOutput('export-compliance', err);
  }
}
