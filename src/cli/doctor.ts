// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseRuntimeEnv } from '../config/env.js';
import { loadFleetInventory, type FleetInventory } from '../config/inventory.js';
import { MikrotikClientRegistry } from '../mikrotik/client.js';
import { compareRouterOsVersions, parseRouterOsVersion } from '../mikrotik/normalizers.js';
import { redactErrorMessage } from '../security/redactor.js';
import {
  MIKROTIK_LLMS_TXT_URL,
  assertAllowedLlmsUrl,
  safeExternalFetch,
} from '../security/ssrfGuard.js';
import {
  getBestEffortCertificatesSummary,
  type CertificatesHealthSummary,
} from '../services/certLifecycle.js';
import { getDoctorIdeMcpTargets } from '../utils/ideConfigPaths.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';
import {
  GLOBAL_SKILL_TARGET_REL_DIRS,
  SKILL_FOLDER_NAME,
  SKILL_VERSION_STAMP_FILE,
} from './installSkill.js';
import { MCP_SERVER_KEY } from './mcpConfig.js';
import { findStaleNpxCacheTargets } from './upgrade.js';

const KNOWN_FLAGS = ['--offline', '--json', '--help', '-h'] as const;
const MIN_ROUTEROS_VERSION = {
  major: 7,
  minor: 13,
  patch: 0,
  prereleaseKind: 'stable' as const,
  prereleaseNum: 0,
  raw: '7.13.0',
};

export interface DoctorCertificateSummary {
  readonly status: CertificatesHealthSummary['status'];
  readonly total: number;
  readonly warn: number;
  readonly critical: number;
  readonly expired: number;
  readonly expiring_soon: number;
  readonly soonest_expiry_days: number | null;
}

export interface DoctorCheckResult {
  readonly router_id: string;
  readonly reachable: boolean;
  readonly routeros_version?: string;
  readonly meets_min_713: boolean;
  readonly cis_policy_ready: boolean;
  readonly certificates?: DoctorCertificateSummary;
  readonly error?: string;
}

export interface DoctorReport {
  readonly package: string;
  readonly version: string;
  readonly binary_origin: 'npx-cache' | 'global-bin' | 'local-workspace';
  readonly offline: boolean;
  readonly inventory_mode: string;
  readonly inventory_valid: boolean;
  readonly inventory_error?: string;
  readonly routers: readonly DoctorCheckResult[];
  readonly docs_reachable: boolean | 'skipped_offline';
  readonly npx_cache_entries: number;
  readonly ide_configs: readonly {
    readonly client: string;
    readonly path: string;
    readonly version_drift: boolean;
  }[];
  readonly skill_stamps: readonly {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[];
  readonly npmjs_latest: string;
}

function parseDoctorArgs(
  args: readonly string[],
  env: NodeJS.ProcessEnv
): {
  readonly offline: boolean;
  readonly json: boolean;
} {
  let offline = env.MIKROTIK_OFFLINE === '1';
  let json = false;
  for (const arg of args) {
    if (arg === '--offline') {
      offline = true;
    } else if (arg === '--json') {
      json = true;
    } else {
      throw new Error(formatUnknownOptionError('doctor', arg, KNOWN_FLAGS));
    }
  }
  return { offline, json };
}

function resolveRealExecPath(execPath: string): string {
  try {
    return fs.realpathSync(execPath);
  } catch {
    return execPath;
  }
}

export function detectBinaryOrigin(
  execPath: string = process.argv[1] ?? ''
): DoctorReport['binary_origin'] {
  const resolved = resolveRealExecPath(execPath);
  if (resolved.includes('_npx')) {
    return 'npx-cache';
  }
  if (resolved.includes('node_modules')) {
    return 'global-bin';
  }
  return 'local-workspace';
}

function inspectIdeConfigs(
  homeDir: string,
  platform: NodeJS.Platform
): DoctorReport['ide_configs'] {
  return getDoctorIdeMcpTargets(platform)
    .flatMap((target) =>
      target.relPaths.map((rel) => inspectSingleIdeFile(target.client, path.join(homeDir, rel)))
    )
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null);
}

const PIN_BOUNDARY_CHARS = new Set(['"', "'", ' ', '\t', '\r', '\n', ',', ']', ')', '}']);

function hasExactPinToken(text: string, needle: string): boolean {
  let idx = text.indexOf(needle);
  while (idx !== -1) {
    const nextChar = text[idx + needle.length];
    if (nextChar === undefined || PIN_BOUNDARY_CHARS.has(nextChar)) {
      return true;
    }
    idx = text.indexOf(needle, idx + 1);
  }
  return false;
}

function hasCurrentOrLatestPin(text: string): boolean {
  return (
    hasExactPinToken(text, `${PACKAGE_NAME}@${PACKAGE_VERSION}`) ||
    hasExactPinToken(text, `${PACKAGE_NAME}@latest`)
  );
}

function inspectSingleIdeFile(
  client: string,
  fullPath: string
): { readonly client: string; readonly path: string; readonly version_drift: boolean } | null {
  if (!fs.existsSync(fullPath)) {
    return null;
  }
  try {
    const text = fs.readFileSync(fullPath, 'utf8');
    if (!text.includes(MCP_SERVER_KEY) && !text.includes(PACKAGE_NAME)) {
      return null;
    }
    return { client, path: fullPath, version_drift: !hasCurrentOrLatestPin(text) };
  } catch {
    return null;
  }
}

function readSkillStampSafe(stampPath: string): string | null {
  try {
    return fs.existsSync(stampPath) ? fs.readFileSync(stampPath, 'utf8').trim() : null;
  } catch {
    return null;
  }
}

function inspectSkillStamps(homeDir: string): DoctorReport['skill_stamps'] {
  const stamps: {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[] = [];
  for (const [target, relDir] of Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS)) {
    const stampPath = path.join(homeDir, relDir, SKILL_FOLDER_NAME, SKILL_VERSION_STAMP_FILE);
    const installed = readSkillStampSafe(stampPath);
    if (installed === null) {
      continue;
    }
    stamps.push({ target, installed_version: installed, drift: installed !== PACKAGE_VERSION });
  }
  return stamps;
}

function toDoctorCertSummary(cert: CertificatesHealthSummary): DoctorCertificateSummary {
  return {
    status: cert.status,
    total: cert.total,
    warn: cert.warn,
    critical: cert.critical,
    expired: cert.expired,
    expiring_soon: cert.expiring_soon,
    soonest_expiry_days: cert.soonest_expiry_days,
  };
}

async function checkSingleRouterDoctor(
  routerId: string,
  clients: MikrotikClientRegistry
): Promise<DoctorCheckResult> {
  try {
    const client = clients.getClient(routerId);
    const res = await client.get<Record<string, unknown>>('system/resource');
    const verStr = typeof res.version === 'string' ? res.version : 'unknown';
    const parsed = parseRouterOsVersion(verStr);
    const meetsMin = parsed !== null && compareRouterOsVersions(parsed, MIN_ROUTEROS_VERSION) >= 0;
    const [cisReady, certSummary] = await Promise.all([
      checkCisPolicyReady(client),
      getBestEffortCertificatesSummary(client, routerId),
    ]);
    return {
      router_id: routerId,
      reachable: true,
      routeros_version: verStr,
      meets_min_713: meetsMin,
      cis_policy_ready: cisReady,
      certificates: toDoctorCertSummary(certSummary),
    };
  } catch (err) {
    return {
      router_id: routerId,
      reachable: false,
      meets_min_713: false,
      cis_policy_ready: false,
      error: redactErrorMessage(err),
    };
  }
}

async function checkCisPolicyReady(
  client: ReturnType<MikrotikClientRegistry['getClient']>
): Promise<boolean> {
  try {
    await client.print('ip/service');
    return true;
  } catch {
    return false;
  }
}

async function checkDocsReachability(
  offline: boolean,
  fetchFn?: typeof fetch
): Promise<boolean | 'skipped_offline'> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    const res = await safeExternalFetch(assertAllowedLlmsUrl(MIKROTIK_LLMS_TXT_URL), {
      timeoutMs: 5_000,
      maxBytes: 256 * 1024,
      ...(fetchFn ? { fetchFn } : {}),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function fetchNpmjsLatestVersion(fetchFn?: typeof fetch): Promise<string> {
  const url = new URL(`https://registry.npmjs.org/${encodeURIComponent(PACKAGE_NAME)}/latest`);
  const res = await safeExternalFetch(url, {
    timeoutMs: 5_000,
    maxBytes: 256 * 1024,
    ...(fetchFn ? { fetchFn } : {}),
  });
  if (res.status !== 200) {
    return 'unavailable';
  }
  const json = JSON.parse(res.body) as { version?: unknown };
  return typeof json.version === 'string' ? json.version : 'unavailable';
}

async function checkNpmjsLatest(offline: boolean, fetchFn?: typeof fetch): Promise<string> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    return await fetchNpmjsLatestVersion(fetchFn);
  } catch {
    return 'unavailable';
  }
}

function tryLoadInventory(env: NodeJS.ProcessEnv): {
  readonly inventory?: FleetInventory;
  readonly error?: string;
} {
  try {
    const cfg = parseRuntimeEnv(env);
    return { inventory: loadFleetInventory(cfg, env) };
  } catch (err) {
    return { error: redactErrorMessage(err) };
  }
}

const DOCTOR_PROBE_CONCURRENCY = 5;

async function probeDoctorRouters(
  inventory: FleetInventory | undefined
): Promise<DoctorCheckResult[]> {
  if (!inventory) {
    return [];
  }
  const clients = new MikrotikClientRegistry(inventory);
  try {
    const routers = inventory.listRouters();
    const results: DoctorCheckResult[] = [];
    for (let i = 0; i < routers.length; i += DOCTOR_PROBE_CONCURRENCY) {
      const batch = routers.slice(i, i + DOCTOR_PROBE_CONCURRENCY);
      const batchRes = await Promise.all(
        batch.map((r) => checkSingleRouterDoctor(r.router_id, clients))
      );
      results.push(...batchRes);
    }
    return results;
  } finally {
    await clients.closeAll();
  }
}

function formatCertAlertDetail(certs: DoctorCertificateSummary): string {
  const soonest =
    certs.soonest_expiry_days !== null ? `,soonest=${certs.soonest_expiry_days}d` : '';
  return ` tls_certs=${certs.status}(critical=${certs.critical},warn=${certs.warn}${soonest})`;
}

function formatDoctorCertSuffix(certs: DoctorCertificateSummary | undefined): string {
  if (!certs) {
    return '';
  }
  if (certs.status === 'WARN' || certs.status === 'CRITICAL') {
    return formatCertAlertDetail(certs);
  }
  return ` tls_certs=${certs.status}`;
}

function formatDoctorRouterLine(r: DoctorCheckResult): string {
  const routerErr = r.error ? ` error="${r.error}"` : '';
  const certSuffix = formatDoctorCertSuffix(r.certificates);
  return `  - router ${r.router_id}: reachable=${r.reachable} version=${r.routeros_version ?? 'n/a'} >=7.13=${r.meets_min_713} cis_policy=${r.cis_policy_ready}${certSuffix}${routerErr}`;
}

function formatDoctorText(report: DoctorReport): string {
  const errSuffix = report.inventory_error ? ` (${report.inventory_error})` : '';
  const lines = [
    `${report.package} v${report.version} Doctor Report`,
    `  Binary Origin:   ${report.binary_origin}`,
    `  Inventory:       mode=${report.inventory_mode} valid=${report.inventory_valid}${errSuffix}`,
    `  Routers Probed:  ${report.routers.length}`,
    `  Docs Reachable:  ${String(report.docs_reachable)}`,
    `  NPX Caches:      ${report.npx_cache_entries}`,
    `  IDE Configs:     ${report.ide_configs.length}`,
    `  Skill Stamps:    ${report.skill_stamps.length}`,
    `  npmjs Latest:    ${report.npmjs_latest}`,
    ...report.routers.map(formatDoctorRouterLine),
  ];
  return `${lines.join('\n')}\n`;
}

function countStaleNpxCachesSafe(homeDir: string): number {
  try {
    return findStaleNpxCacheTargets(homeDir).length;
  } catch {
    return 0;
  }
}

async function buildDoctorReport(
  offline: boolean,
  deps: {
    readonly env: NodeJS.ProcessEnv;
    readonly homeDir: string;
    readonly platform: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  }
): Promise<DoctorReport> {
  const loaded = tryLoadInventory(deps.env);
  const [routers, docsReachable, npmjsLatest] = await Promise.all([
    probeDoctorRouters(loaded.inventory),
    checkDocsReachability(offline, deps.fetchFn),
    checkNpmjsLatest(offline, deps.fetchFn),
  ]);
  return {
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    binary_origin: detectBinaryOrigin(),
    offline,
    inventory_mode: loaded.inventory?.sourceMode ?? 'error',
    inventory_valid: loaded.inventory !== undefined,
    ...(loaded.error ? { inventory_error: loaded.error } : {}),
    routers,
    docs_reachable: docsReachable,
    npx_cache_entries: countStaleNpxCachesSafe(deps.homeDir),
    ide_configs: inspectIdeConfigs(deps.homeDir, deps.platform),
    skill_stamps: inspectSkillStamps(deps.homeDir),
    npmjs_latest: npmjsLatest,
  };
}

function formatDoctorCommandOutput(report: DoctorReport, json: boolean): CliCommandOutput {
  const output = json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorText(report);
  if (report.inventory_valid) {
    return { exitCode: 0, output };
  }
  return json ? { exitCode: 1, output } : { exitCode: 1, output, isError: true };
}

async function executeDoctor(
  args: readonly string[],
  deps: {
    readonly env?: NodeJS.ProcessEnv;
    readonly homeDir?: string;
    readonly platform?: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  }
): Promise<CliCommandOutput> {
  const env = deps.env ?? process.env;
  const parsed = parseDoctorArgs(args, env);
  const report = await buildDoctorReport(parsed.offline, {
    env,
    homeDir: deps.homeDir ?? os.homedir(),
    platform: deps.platform ?? process.platform,
    ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
  });
  return formatDoctorCommandOutput(report, parsed.json);
}

export async function runDoctorCli(
  args: readonly string[],
  deps: {
    readonly env?: NodeJS.ProcessEnv;
    readonly homeDir?: string;
    readonly platform?: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  } = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('doctor') };
  }
  try {
    return await executeDoctor(args, deps);
  } catch (err) {
    return formatCliErrorOutput('doctor', err);
  }
}
