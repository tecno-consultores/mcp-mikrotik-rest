// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseOfflineEnvFlag } from '../config/env.js';
import { redactErrorMessage } from '../security/redactor.js';
import type { DnsLookupAllFn } from '../security/ssrfGuard.js';
import {
  assertNoSymlinkSegments,
  assertParentSegmentsNoSymlink,
  isPathInsideRoot,
  resolveSafeRootDir,
} from '../utils/pathGuard.js';
import { CLI_BIN_NAME, getPackageRootDir, PACKAGE_NAME } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';
import { runInstallSkillCli, validateSkillTarget } from './installSkill.js';
import {
  probeNpmUpdateCheck,
  toLegacyLatestVersionString,
  type UpdateCheckResult,
} from './updateCheck.js';

const TARGET_FLAGS = new Set(['--target', '-t']);
const KNOWN_FLAGS = [
  '--cache-only',
  '--target',
  '-t',
  '--offline',
  '--dry-run',
  '--json',
  '--help',
  '-h',
] as const;

const RELOAD_NOTICE =
  'Restart or reload the MCP server in your IDE (active stdio processes retain the previous version in memory until reloaded).';

interface ParsedUpgradeArgs {
  cacheOnly: boolean;
  target: string;
  offline: boolean;
  dryRun: boolean;
  json: boolean;
}

function applyUpgradeBoolFlag(token: string, state: ParsedUpgradeArgs): boolean {
  const map = new Map<string, () => void>([
    [
      '--cache-only',
      () => {
        state.cacheOnly = true;
      },
    ],
    [
      '--offline',
      () => {
        state.offline = true;
      },
    ],
    [
      '--dry-run',
      () => {
        state.dryRun = true;
      },
    ],
    [
      '--json',
      () => {
        state.json = true;
      },
    ],
  ]);
  const fn = map.get(token);
  if (!fn) {
    return false;
  }
  fn();
  return true;
}

function parseUpgradeArgs(args: readonly string[], env: NodeJS.ProcessEnv): ParsedUpgradeArgs {
  const state: ParsedUpgradeArgs = {
    cacheOnly: false,
    target: 'auto',
    offline: parseOfflineEnvFlag(env.MIKROTIK_OFFLINE),
    dryRun: false,
    json: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i] ?? '';
    if (applyUpgradeBoolFlag(token, state)) {
      continue;
    }
    const targetMatch = matchFlagValue(args, i, TARGET_FLAGS);
    if (targetMatch) {
      state.target = targetMatch.value;
      i += targetMatch.consumed;
      continue;
    }
    throw new Error(formatUnknownOptionError('upgrade', token, KNOWN_FLAGS));
  }
  return state;
}

function hasExtraDepSection(section: unknown): boolean {
  return typeof section === 'object' && section !== null && Object.keys(section).length > 0;
}

function isExclusiveDepsRecord(parsed: {
  dependencies?: Record<string, unknown>;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
}): boolean {
  const deps = parsed.dependencies;
  if (!deps || !Object.hasOwn(deps, PACKAGE_NAME)) {
    return false;
  }
  const onlyOurs = Object.keys(deps).every((k) => k === PACKAGE_NAME);
  return (
    onlyOurs &&
    !hasExtraDepSection(parsed.devDependencies) &&
    !hasExtraDepSection(parsed.optionalDependencies)
  );
}

function isExclusivePackageNpxHash(hashDirPath: string): boolean {
  const pkgJsonPath = path.join(hashDirPath, 'package.json');
  if (!fs.existsSync(pkgJsonPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: unknown;
      optionalDependencies?: unknown;
    };
    return isExclusiveDepsRecord(parsed);
  } catch {
    return false;
  }
}

function resolveNpxRoot(homeDir: string, customCache?: string): string {
  const trimmed = customCache?.trim();
  if (trimmed) {
    return path.join(trimmed, '_npx');
  }
  return path.join(homeDir, '.npm', '_npx');
}

function safeRealpathOrResolve(targetPath: string): string {
  try {
    return fs.realpathSync(targetPath);
  } catch {
    return path.resolve(targetPath);
  }
}

function isActiveRunningPackageTarget(targetPath: string, activePkgRoot: string): boolean {
  const realTarget = safeRealpathOrResolve(targetPath);
  return isPathInsideRoot(realTarget, activePkgRoot);
}

export function findStaleNpxCacheTargets(
  homeDir: string,
  customCache?: string,
  activePkgRoot: string = getPackageRootDir()
): string[] {
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  if (!fs.existsSync(npxRoot)) {
    return [];
  }
  const realActiveRoot = safeRealpathOrResolve(activePkgRoot);
  const targets: string[] = [];
  for (const dirent of fs.readdirSync(npxRoot, { withFileTypes: true })) {
    if (!dirent.isDirectory()) {
      continue;
    }
    collectTargetsForHashDir(npxRoot, dirent.name, targets, realActiveRoot);
  }
  return targets;
}

function collectTargetsForHashDir(
  npxRoot: string,
  hashDirName: string,
  targets: string[],
  realActiveRoot: string
): void {
  const hashDirPath = path.join(npxRoot, hashDirName);
  const pkgDir = path.join(hashDirPath, 'node_modules', ...PACKAGE_NAME.split('/'));
  if (!fs.existsSync(pkgDir) || isActiveRunningPackageTarget(pkgDir, realActiveRoot)) {
    return;
  }
  if (isExclusivePackageNpxHash(hashDirPath)) {
    targets.push(hashDirPath);
    return;
  }
  targets.push(pkgDir);
  const binPath = path.join(hashDirPath, 'node_modules', '.bin', CLI_BIN_NAME);
  if (fs.existsSync(binPath)) {
    targets.push(binPath);
  }
}

function assertSafePruneTarget(boundary: string, targetPath: string): void {
  const binSuffix = path.join('node_modules', '.bin', CLI_BIN_NAME);
  if (targetPath.endsWith(binSuffix)) {
    assertParentSegmentsNoSymlink(boundary, targetPath);
    return;
  }
  assertNoSymlinkSegments(boundary, targetPath);
}

function pruneTargets(targets: readonly string[], boundary: string, dryRun: boolean): string[] {
  if (dryRun) {
    return [];
  }
  const removed: string[] = [];
  for (const targetPath of targets) {
    assertSafePruneTarget(boundary, targetPath);
    fs.rmSync(targetPath, { recursive: true, force: true });
    removed.push(targetPath);
  }
  return removed;
}

function resolveEffectiveNpmCache(deps: {
  readonly homeDir?: string;
  readonly env?: NodeJS.ProcessEnv;
}): string | undefined {
  if (deps.env !== undefined) {
    return deps.env.npm_config_cache ?? deps.env.NPM_CONFIG_CACHE;
  }
  if (deps.homeDir !== undefined) {
    return undefined;
  }
  return process.env.npm_config_cache ?? process.env.NPM_CONFIG_CACHE;
}

export interface UpgradeCliDeps {
  readonly homeDir?: string;
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly currentVersion?: string;
  readonly fetchLatestVersionFn?: () => Promise<string>;
  readonly activePackageRoot?: string;
}

async function resolveUpgradeUpdateCheck(
  offline: boolean,
  deps: UpgradeCliDeps
): Promise<UpdateCheckResult> {
  return probeNpmUpdateCheck({
    offline,
    ...(deps.currentVersion !== undefined ? { currentVersion: deps.currentVersion } : {}),
    ...(deps.fetchFn !== undefined ? { fetchFn: deps.fetchFn } : {}),
    ...(deps.dnsLookupFn !== undefined ? { dnsLookupFn: deps.dnsLookupFn } : {}),
    ...(deps.fetchLatestVersionFn !== undefined
      ? { fetchLatestVersionFn: deps.fetchLatestVersionFn }
      : {}),
  });
}

function resolveUpgradeDirs(deps: UpgradeCliDeps): {
  readonly rawHomeDir: string;
  readonly rawCwd: string;
  readonly homeDir: string;
  readonly cwd: string;
  readonly env: NodeJS.ProcessEnv;
  readonly activePackageRoot: string;
} {
  const rawHomeDir = deps.homeDir ?? os.homedir();
  const rawCwd = deps.cwd ?? process.cwd();
  return {
    rawHomeDir,
    rawCwd,
    homeDir: resolveSafeRootDir(rawHomeDir),
    cwd: resolveSafeRootDir(rawCwd),
    env: deps.env ?? process.env,
    activePackageRoot: deps.activePackageRoot ?? getPackageRootDir(),
  };
}

async function executeUpgrade(
  args: readonly string[],
  deps: UpgradeCliDeps
): Promise<CliCommandOutput> {
  const { rawHomeDir, rawCwd, homeDir, cwd, env, activePackageRoot } = resolveUpgradeDirs(deps);
  const customCache = resolveEffectiveNpmCache(deps);
  const parsed = parseUpgradeArgs(args, env);
  if (!parsed.cacheOnly) {
    validateSkillTarget(parsed.target, homeDir, cwd);
  }
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  const targeted = findStaleNpxCacheTargets(homeDir, customCache, activePackageRoot);
  const removed = pruneTargets(targeted, npxRoot, parsed.dryRun);
  const updateCheck = await resolveUpgradeUpdateCheck(parsed.offline, deps);
  const skillRes = syncSkillsForUpgrade(parsed, { homeDir: rawHomeDir, cwd: rawCwd });
  if (skillRes.errorOutput !== undefined) {
    return { exitCode: 1, output: skillRes.errorOutput, isError: true };
  }
  const report = {
    dry_run: parsed.dryRun,
    cache_only: parsed.cacheOnly,
    offline: parsed.offline,
    current_version: updateCheck.current_version,
    latest_version: toLegacyLatestVersionString(updateCheck),
    update_available: updateCheck.update_available,
    update_check: updateCheck,
    targeted_paths: targeted,
    removed_paths: removed,
    skills_synced: skillRes.synced,
    reload_notice: RELOAD_NOTICE,
  };
  return { exitCode: 0, output: formatUpgradeOutput(report, parsed.json) };
}

export async function runUpgradeCli(
  args: readonly string[],
  deps: UpgradeCliDeps = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('upgrade') };
  }
  try {
    return await executeUpgrade(args, deps);
  } catch (err) {
    return formatCliErrorOutput('upgrade', err);
  }
}

function syncSkillsForUpgrade(
  parsed: ParsedUpgradeArgs,
  deps: { readonly homeDir: string; readonly cwd: string }
): { readonly synced: boolean; readonly errorOutput?: string } {
  if (parsed.cacheOnly) {
    return { synced: false };
  }
  const skillArgs = ['--target', parsed.target, ...(parsed.dryRun ? ['--dry-run'] : [])];
  const res = runInstallSkillCli(skillArgs, deps);
  if (res.exitCode !== 0) {
    return { synced: false, errorOutput: `Error [upgrade]: ${redactErrorMessage(res.output)}\n` };
  }
  return { synced: !parsed.dryRun };
}

function formatUpgradeCommandLines(
  updateAvailable: boolean,
  updateCheck: UpdateCheckResult | undefined
): readonly string[] {
  const upgradeCmd = updateCheck?.upgrade_command;
  return updateAvailable && upgradeCmd ? [`  Upgrade Command: ${upgradeCmd}`] : [];
}

function formatUpgradeOutput(
  report: {
    readonly dry_run: boolean;
    readonly cache_only: boolean;
    readonly offline: boolean;
    readonly current_version: string;
    readonly latest_version: string;
    readonly update_available: boolean;
    readonly update_check?: UpdateCheckResult;
    readonly targeted_paths: readonly string[];
    readonly removed_paths: readonly string[];
    readonly skills_synced: boolean;
    readonly reload_notice: string;
  },
  json: boolean
): string {
  if (json) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  const mode = report.dry_run ? 'DRY-RUN' : 'APPLIED';
  const lines = [
    `[upgrade | ${mode}] current=${report.current_version} latest=${report.latest_version} update_available=${report.update_available} cache_targets=${report.targeted_paths.length} removed=${report.removed_paths.length} cache_only=${report.cache_only} skills_synced=${report.skills_synced}`,
    ...report.targeted_paths.map((p) => `  - ${p}`),
    ...formatUpgradeCommandLines(report.update_available, report.update_check),
    `  Notice: ${report.reload_notice}`,
  ];
  return `${lines.join('\n')}\n`;
}
