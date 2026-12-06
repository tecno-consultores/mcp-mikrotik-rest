// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { assertNoSymlinkSegments } from '../utils/pathGuard.js';
import { CLI_BIN_NAME, PACKAGE_NAME } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';
import { runInstallSkillCli } from './installSkill.js';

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
  const map: Readonly<Record<string, () => void>> = {
    '--cache-only': () => {
      state.cacheOnly = true;
    },
    '--offline': () => {
      state.offline = true;
    },
    '--dry-run': () => {
      state.dryRun = true;
    },
    '--json': () => {
      state.json = true;
    },
  };
  const fn = map[token];
  if (!fn) {
    return false;
  }
  fn();
  return true;
}

function parseUpgradeArgs(args: readonly string[]): ParsedUpgradeArgs {
  const state: ParsedUpgradeArgs = {
    cacheOnly: false,
    target: 'auto',
    offline: false,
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

export function findStaleNpxCacheTargets(homeDir: string): string[] {
  const npxRoot = path.join(homeDir, '.npm', '_npx');
  if (!fs.existsSync(npxRoot)) {
    return [];
  }
  const targets: string[] = [];
  for (const dirent of fs.readdirSync(npxRoot, { withFileTypes: true })) {
    if (!dirent.isDirectory()) {
      continue;
    }
    collectTargetsForHashDir(npxRoot, dirent.name, targets);
  }
  return targets;
}

function collectTargetsForHashDir(npxRoot: string, hashDirName: string, targets: string[]): void {
  const hashDirPath = path.join(npxRoot, hashDirName);
  const pkgDir = path.join(hashDirPath, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest');
  if (!fs.existsSync(pkgDir)) {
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

function pruneTargets(targets: readonly string[], homeDir: string, dryRun: boolean): string[] {
  if (dryRun) {
    return [];
  }
  const removed: string[] = [];
  for (const targetPath of targets) {
    assertNoSymlinkSegments(homeDir, targetPath);
    fs.rmSync(targetPath, { recursive: true, force: true });
    removed.push(targetPath);
  }
  return removed;
}

function executeUpgrade(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string }
): CliCommandOutput {
  const homeDir = deps.homeDir ?? os.homedir();
  const cwd = deps.cwd ?? process.cwd();
  const parsed = parseUpgradeArgs(args);
  const targeted = findStaleNpxCacheTargets(homeDir);
  const removed = pruneTargets(targeted, homeDir, parsed.dryRun);
  const skillsSynced = syncSkillsForUpgrade(parsed, { homeDir, cwd });
  const report = {
    dry_run: parsed.dryRun,
    cache_only: parsed.cacheOnly,
    targeted_paths: targeted,
    removed_paths: removed,
    skills_synced: skillsSynced,
    reload_notice: RELOAD_NOTICE,
  };
  return { exitCode: 0, output: formatUpgradeOutput(report, parsed.json) };
}

export function runUpgradeCli(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string } = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('upgrade') };
  }
  try {
    return executeUpgrade(args, deps);
  } catch (err) {
    return formatCliErrorOutput('upgrade', err);
  }
}

function syncSkillsForUpgrade(
  parsed: ParsedUpgradeArgs,
  deps: { readonly homeDir: string; readonly cwd: string }
): boolean {
  if (parsed.cacheOnly) {
    return false;
  }
  const skillArgs = ['--target', parsed.target, ...(parsed.dryRun ? ['--dry-run'] : [])];
  const res = runInstallSkillCli(skillArgs, deps);
  return res.exitCode === 0;
}

function formatUpgradeOutput(
  report: {
    readonly dry_run: boolean;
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
    `[upgrade | ${mode}] cache_targets=${report.targeted_paths.length} removed=${report.removed_paths.length} skills_synced=${report.skills_synced}`,
    ...report.targeted_paths.map((p) => `  - ${p}`),
    `  Notice: ${report.reload_notice}`,
  ];
  return `${lines.join('\n')}\n`;
}
