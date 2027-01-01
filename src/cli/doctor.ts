// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseOfflineEnvFlag, parseRuntimeEnv } from '../config/env.js';
import { loadFleetInventory, type FleetInventory } from '../config/inventory.js';
import { MikrotikClientRegistry } from '../mikrotik/client.js';
import { compareRouterOsVersions, parseRouterOsVersion } from '../mikrotik/normalizers.js';
import { APPROVAL_MODES, type ApprovalMode } from '../security/rbac.js';
import { redactErrorMessage } from '../security/redactor.js';
import {
  MIKROTIK_LLMS_TXT_URL,
  assertAllowedLlmsUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';
import {
  getBestEffortCertificatesSummary,
  type CertificatesHealthSummary,
} from '../services/certLifecycle.js';
import { getDoctorIdeMcpTargets } from '../utils/ideConfigPaths.js';
import { MCP_REGISTRY_NAME, PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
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
  expandGlobalSkillRelDirs,
} from './installSkill.js';
import { MCP_SERVER_KEY } from './mcpConfig.js';
import {
  probeNpmUpdateCheck,
  toLegacyLatestVersionString,
  type UpdateCheckResult,
} from './updateCheck.js';
import { findStaleNpxCacheTargets } from './upgrade.js';

const KNOWN_FLAGS = ['--offline', '--strict', '--json', '--help', '-h'] as const;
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
  readonly mcp_registry_name: string;
  readonly version: string;
  readonly binary_origin: 'npx-cache' | 'global-bin' | 'local-workspace';
  readonly offline: boolean;
  readonly strict: boolean;
  readonly inventory_mode: string;
  readonly inventory_valid: boolean;
  readonly inventory_error?: string;
  readonly approval_mode: ApprovalMode | 'invalid';
  readonly approval_hint?: string;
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
  readonly update_check: UpdateCheckResult;
}

function applyDoctorFlag(
  arg: string,
  state: { offline: boolean; strict: boolean; json: boolean }
): void {
  const map = new Map<string, () => void>([
    [
      '--offline',
      () => {
        state.offline = true;
      },
    ],
    [
      '--strict',
      () => {
        state.strict = true;
      },
    ],
    [
      '--json',
      () => {
        state.json = true;
      },
    ],
  ]);
  const fn = map.get(arg);
  if (!fn) {
    throw new Error(formatUnknownOptionError('doctor', arg, KNOWN_FLAGS));
  }
  fn();
}

function parseDoctorArgs(
  args: readonly string[],
  env: NodeJS.ProcessEnv
): {
  readonly offline: boolean;
  readonly strict: boolean;
  readonly json: boolean;
} {
  const state = {
    offline: parseOfflineEnvFlag(env.MIKROTIK_OFFLINE),
    strict: false,
    json: false,
  };
  for (const arg of args) {
    applyDoctorFlag(arg, state);
  }
  return state;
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
  platform: NodeJS.Platform,
  currentVersion: string
): DoctorReport['ide_configs'] {
  return getDoctorIdeMcpTargets(platform)
    .flatMap((target) =>
      target.relPaths.map((rel) =>
        inspectSingleIdeFile(target.client, path.join(homeDir, rel), currentVersion)
      )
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

function hasCurrentOrLatestPin(text: string, currentVersion: string): boolean {
  return (
    hasExactPinToken(text, `${PACKAGE_NAME}@${currentVersion}`) ||
    hasExactPinToken(text, `${PACKAGE_NAME}@latest`)
  );
}

function inspectSingleIdeFile(
  client: string,
  fullPath: string,
  currentVersion: string
): { readonly client: string; readonly path: string; readonly version_drift: boolean } | null {
  if (!fs.existsSync(fullPath)) {
    return null;
  }
  try {
    const text = fs.readFileSync(fullPath, 'utf8');
    if (!text.includes(MCP_SERVER_KEY) && !text.includes(PACKAGE_NAME)) {
      return null;
    }
    return { client, path: fullPath, version_drift: !hasCurrentOrLatestPin(text, currentVersion) };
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

function collectTargetSkillStamps(
  homeDir: string,
  target: string,
  relDir: string,
  currentVersion: string
): { readonly target: string; readonly installed_version: string; readonly drift: boolean }[] {
  const found: {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[] = [];
  for (const candidateRel of expandGlobalSkillRelDirs(target, relDir)) {
    const stampPath = path.join(homeDir, candidateRel, SKILL_FOLDER_NAME, SKILL_VERSION_STAMP_FILE);
    const installed = readSkillStampSafe(stampPath);
    if (installed !== null) {
      found.push({ target, installed_version: installed, drift: installed !== currentVersion });
    }
  }
  return found;
}

function inspectSkillStamps(
  homeDir: string,
  cwd: string,
  currentVersion: string
): DoctorReport['skill_stamps'] {
  const stamps: {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[] = [];
  const wsStampPath = path.join(
    cwd,
    '.agents',
    'skills',
    SKILL_FOLDER_NAME,
    SKILL_VERSION_STAMP_FILE
  );
  const wsInstalled = readSkillStampSafe(wsStampPath);
  if (wsInstalled !== null) {
    stamps.push({
      target: 'workspace',
      installed_version: wsInstalled,
      drift: wsInstalled !== currentVersion,
    });
  }
  for (const [target, relDir] of Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS)) {
    stamps.push(...collectTargetSkillStamps(homeDir, target, relDir, currentVersion));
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
    await Promise.all([client.print('ip/service'), client.get('user/settings')]);
    return true;
  } catch {
    return false;
  }
}

async function checkDocsReachability(
  offline: boolean,
  fetchFn?: typeof fetch,
  dnsLookupFn?: DnsLookupAllFn
): Promise<boolean | 'skipped_offline'> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    const res = await safeExternalFetch(assertAllowedLlmsUrl(MIKROTIK_LLMS_TXT_URL), {
      timeoutMs: 5_000,
      maxBytes: 1024 * 1024,
      ...(fetchFn ? { fetchFn } : {}),
      ...(dnsLookupFn ? { dnsLookupFn } : {}),
    });
    return res.status === 200;
  } catch {
    return false;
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

function formatDoctorIdeLine(cfg: DoctorReport['ide_configs'][number]): string {
  return `  - ide ${cfg.client}: ${cfg.path} version_drift=${cfg.version_drift}`;
}

function formatDoctorSkillLine(stamp: DoctorReport['skill_stamps'][number]): string {
  return `  - skill ${stamp.target}: installed=${stamp.installed_version} drift=${stamp.drift}`;
}

function formatUpdateCheckLine(check: UpdateCheckResult): string {
  const suffix = check.upgrade_command ? ` (run: ${check.upgrade_command})` : '';
  return `  Update Check:    ${check.status}${suffix}`;
}

const VALID_DOCTOR_APPROVAL_MODES: ReadonlySet<string> = new Set(APPROVAL_MODES);

const DOCTOR_HEADLESS_APPROVAL_HINT =
  'Mutations are enabled with MIKROTIK_APPROVAL_MODE=auto. If your stdio MCP host does not render interactive elicitation modals (e.g., headless/daemon CLI), configure MIKROTIK_APPROVAL_MODE=code-only.';

function resolveDoctorApprovalMode(
  inventory: FleetInventory | undefined,
  env: NodeJS.ProcessEnv
): ApprovalMode | 'invalid' {
  if (inventory !== undefined) {
    return inventory.runtimeConfig.approvalMode;
  }
  const raw = env.MIKROTIK_APPROVAL_MODE?.trim().toLowerCase();
  if (!raw) {
    return 'auto';
  }
  return VALID_DOCTOR_APPROVAL_MODES.has(raw) ? (raw as ApprovalMode) : 'invalid';
}

function resolveDoctorApprovalHint(
  inventory: FleetInventory | undefined,
  approvalMode: ApprovalMode | 'invalid'
): string | undefined {
  if (inventory?.runtimeConfig.enableMutations === true && approvalMode === 'auto') {
    return DOCTOR_HEADLESS_APPROVAL_HINT;
  }
  return undefined;
}

function buildDoctorApprovalFields(
  inventory: FleetInventory | undefined,
  env: NodeJS.ProcessEnv
): { readonly approval_mode: ApprovalMode | 'invalid'; readonly approval_hint?: string } {
  const approvalMode = resolveDoctorApprovalMode(inventory, env);
  const approvalHint = resolveDoctorApprovalHint(inventory, approvalMode);
  return {
    approval_mode: approvalMode,
    ...(approvalHint ? { approval_hint: approvalHint } : {}),
  };
}

function formatDoctorText(report: DoctorReport): string {
  const errSuffix = report.inventory_error ? ` (${report.inventory_error})` : '';
  const hintLines = report.approval_hint ? [`  Approval Hint:   ${report.approval_hint}`] : [];
  const lines = [
    `${report.package} v${report.version} Doctor Report`,
    `  Binary Origin:   ${report.binary_origin}`,
    `  Inventory:       mode=${report.inventory_mode} valid=${report.inventory_valid}${errSuffix}`,
    `  Approval Mode:   ${report.approval_mode}`,
    ...hintLines,
    `  Routers Probed:  ${report.routers.length}`,
    `  Docs Reachable:  ${String(report.docs_reachable)}`,
    `  NPX Caches:      ${report.npx_cache_entries}`,
    `  IDE Configs:     ${report.ide_configs.length}`,
    `  Skill Stamps:    ${report.skill_stamps.length}`,
    `  npmjs Latest:    ${report.npmjs_latest}`,
    formatUpdateCheckLine(report.update_check),
    ...report.routers.map(formatDoctorRouterLine),
    ...report.ide_configs.map(formatDoctorIdeLine),
    ...report.skill_stamps.map(formatDoctorSkillLine),
  ];
  return `${lines.join('\n')}\n`;
}

function countStaleNpxCachesSafe(
  homeDir: string,
  env: NodeJS.ProcessEnv,
  hasExplicitEnv: boolean,
  hasExplicitHome: boolean
): number {
  try {
    const customCache =
      !hasExplicitEnv && hasExplicitHome
        ? undefined
        : (env.npm_config_cache ?? env.NPM_CONFIG_CACHE);
    return findStaleNpxCacheTargets(homeDir, customCache).length;
  } catch {
    return 0;
  }
}

export interface DoctorCliDeps {
  readonly env?: NodeJS.ProcessEnv;
  readonly homeDir?: string;
  readonly cwd?: string;
  readonly platform?: NodeJS.Platform;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly currentVersion?: string;
}

interface ResolvedDoctorDeps {
  readonly env: NodeJS.ProcessEnv;
  readonly homeDir: string;
  readonly cwd: string;
  readonly platform: NodeJS.Platform;
  readonly hasExplicitEnv: boolean;
  readonly hasExplicitHome: boolean;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly currentVersion?: string;
}

function buildUpdateProbeOptions(offline: boolean, deps: ResolvedDoctorDeps) {
  return {
    offline,
    ...(deps.currentVersion !== undefined ? { currentVersion: deps.currentVersion } : {}),
    ...(deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {}),
    ...(deps.dnsLookupFn !== undefined ? { dnsLookupFn: deps.dnsLookupFn } : {}),
  };
}

async function buildDoctorReport(
  opts: { readonly offline: boolean; readonly strict: boolean },
  deps: ResolvedDoctorDeps
): Promise<DoctorReport> {
  const currentVersion = deps.currentVersion ?? PACKAGE_VERSION;
  const loaded = tryLoadInventory(deps.env);
  const [routers, docsReachable, updateCheck] = await Promise.all([
    probeDoctorRouters(loaded.inventory),
    checkDocsReachability(opts.offline, deps.fetchFn, deps.dnsLookupFn),
    probeNpmUpdateCheck(buildUpdateProbeOptions(opts.offline, deps)),
  ]);
  return {
    package: PACKAGE_NAME,
    mcp_registry_name: MCP_REGISTRY_NAME,
    version: currentVersion,
    binary_origin: detectBinaryOrigin(),
    offline: opts.offline,
    strict: opts.strict,
    inventory_mode: loaded.inventory?.sourceMode ?? 'error',
    inventory_valid: loaded.inventory !== undefined,
    ...(loaded.error ? { inventory_error: loaded.error } : {}),
    ...buildDoctorApprovalFields(loaded.inventory, deps.env),
    routers,
    docs_reachable: docsReachable,
    npx_cache_entries: countStaleNpxCachesSafe(
      deps.homeDir,
      deps.env,
      deps.hasExplicitEnv,
      deps.hasExplicitHome
    ),
    ide_configs: inspectIdeConfigs(deps.homeDir, deps.platform, currentVersion),
    skill_stamps: inspectSkillStamps(deps.homeDir, deps.cwd, currentVersion),
    npmjs_latest: toLegacyLatestVersionString(updateCheck),
    update_check: updateCheck,
  };
}

function hasRouterHealthFailure(routers: readonly DoctorCheckResult[]): boolean {
  return routers.some((r) => !r.reachable || !r.meets_min_713 || !r.cis_policy_ready);
}

function hasStrictDoctorFailure(report: DoctorReport): boolean {
  if (report.inventory_mode === 'empty') {
    return true;
  }
  if (report.routers.some((r) => r.certificates?.status === 'CRITICAL')) {
    return true;
  }
  return (
    report.ide_configs.some((c) => c.version_drift) || report.skill_stamps.some((s) => s.drift)
  );
}

function isDoctorReportHealthy(report: DoctorReport): boolean {
  if (!report.inventory_valid || hasRouterHealthFailure(report.routers)) {
    return false;
  }
  return !report.strict || !hasStrictDoctorFailure(report);
}

function formatDoctorCommandOutput(report: DoctorReport, json: boolean): CliCommandOutput {
  const output = json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorText(report);
  if (isDoctorReportHealthy(report)) {
    return { exitCode: 0, output };
  }
  return json ? { exitCode: 1, output } : { exitCode: 1, output, isError: true };
}

function resolveDoctorPaths(deps: {
  readonly homeDir?: string;
  readonly cwd?: string;
  readonly platform?: NodeJS.Platform;
}): { readonly homeDir: string; readonly cwd: string; readonly platform: NodeJS.Platform } {
  return {
    homeDir: deps.homeDir ?? os.homedir(),
    cwd: deps.cwd ?? process.cwd(),
    platform: deps.platform ?? process.platform,
  };
}

function resolveDoctorDeps(deps: DoctorCliDeps): ResolvedDoctorDeps {
  return {
    env: deps.env ?? process.env,
    hasExplicitEnv: deps.env !== undefined,
    hasExplicitHome: deps.homeDir !== undefined,
    ...resolveDoctorPaths(deps),
    ...(deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {}),
    ...(deps.dnsLookupFn !== undefined ? { dnsLookupFn: deps.dnsLookupFn } : {}),
    ...(deps.currentVersion !== undefined ? { currentVersion: deps.currentVersion } : {}),
  };
}

async function executeDoctor(
  args: readonly string[],
  deps: DoctorCliDeps
): Promise<CliCommandOutput> {
  const resolved = resolveDoctorDeps(deps);
  const parsed = parseDoctorArgs(args, resolved.env);
  const report = await buildDoctorReport(
    { offline: parsed.offline, strict: parsed.strict },
    resolved
  );
  return formatDoctorCommandOutput(report, parsed.json);
}

export async function runDoctorCli(
  args: readonly string[],
  deps: DoctorCliDeps = {}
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
