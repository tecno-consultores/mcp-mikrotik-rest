// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { expandLeadingTilde } from '../config/env.js';
import { readEmbeddedSkillMarkdown } from '../mcp/resources.js';
import {
  type SymlinkBoundaryRoots,
  assertNoSymlinkSegments,
  assertSafeTargetPath,
  resolveSafeRootDir,
  writeFileAtomic0600Sync,
} from '../utils/pathGuard.js';
import { PACKAGE_VERSION } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText, suggestClosestToken } from './commandCatalog.js';

export const SKILL_FOLDER_NAME = 'mikrotik-noc-operator';
export const SKILL_VERSION_STAMP_FILE = '.mikrotik-mcp-version';

const TARGET_FLAGS = new Set(['--target', '-t', '--client']);
const KNOWN_FLAGS = ['--target', '-t', '--client', '--dry-run', '--json', '--help', '-h'] as const;

export const ANTIGRAVITY_CANONICAL_SKILL_REL_DIR = path.join('.gemini', 'antigravity', 'skills');

export const GLOBAL_SKILL_TARGET_REL_DIRS: Readonly<Record<string, string>> = Object.freeze({
  antigravity: path.join('.gemini', 'config', 'skills'),
  'gemini-cli': path.join('.gemini', 'skills'),
  claude: path.join('.claude', 'skills'),
  cursor: path.join('.cursor', 'skills'),
  windsurf: path.join('.codeium', 'windsurf', 'skills'),
  codex: path.join('.codex', 'skills'),
  hermes: path.join('.hermes', 'skills'),
  opencode: path.join('.config', 'opencode', 'skills'),
  copilot: path.join('.copilot', 'skills'),
  agents: path.join('.agents', 'skills'),
});

export function expandGlobalSkillRelDirs(target: string, defaultRelDir: string): readonly string[] {
  return target === 'antigravity'
    ? [ANTIGRAVITY_CANONICAL_SKILL_REL_DIR, defaultRelDir]
    : [defaultRelDir];
}

function resolveKnownGlobalSkillRelDir(name: string, relDir: string, homeDir: string): string {
  if (name === 'antigravity' && fs.existsSync(path.join(homeDir, '.gemini', 'antigravity'))) {
    return ANTIGRAVITY_CANONICAL_SKILL_REL_DIR;
  }
  return relDir;
}

export interface SkillInstallItem {
  readonly target: string;
  readonly skill_path: string;
  readonly stamp_path: string;
  readonly status: 'installed' | 'dry-run';
}

interface ParsedInstallArgs {
  target: string;
  dryRun: boolean;
  json: boolean;
}

function applyInstallBoolFlag(arg: string, state: ParsedInstallArgs): boolean {
  if (arg === '--dry-run') {
    state.dryRun = true;
    return true;
  }
  if (arg === '--json') {
    state.json = true;
    return true;
  }
  return false;
}

function consumeInstallArg(
  args: readonly string[],
  index: number,
  state: ParsedInstallArgs
): number {
  const arg = args[index] ?? '';
  if (applyInstallBoolFlag(arg, state)) {
    return 0;
  }
  const targetMatch = matchFlagValue(args, index, TARGET_FLAGS);
  if (targetMatch) {
    state.target = targetMatch.value;
    return targetMatch.consumed;
  }
  throw new Error(formatUnknownOptionError('install-skill', arg, KNOWN_FLAGS));
}

function parseInstallSkillArgs(args: readonly string[]): ParsedInstallArgs {
  const state: ParsedInstallArgs = { target: 'auto', dryRun: false, json: false };
  for (let i = 0; i < args.length; i += 1) {
    i += consumeInstallArg(args, i, state);
  }
  return state;
}

function hasSpecialAutoTargetMarker(homeDir: string, name: string): boolean {
  if (name === 'opencode') {
    return fs.existsSync(path.join(homeDir, '.opencode'));
  }
  return name === 'antigravity' && fs.existsSync(path.join(homeDir, '.gemini', 'antigravity'));
}

function isExistingFile(filePath: string): boolean {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function hasAutoTargetMarkerDir(homeDir: string, name: string, relDir: string): boolean {
  if (name === 'gemini-cli') {
    return isExistingFile(path.join(homeDir, '.gemini', 'settings.json'));
  }
  if (fs.existsSync(path.join(homeDir, path.dirname(relDir)))) {
    return true;
  }
  return hasSpecialAutoTargetMarker(homeDir, name);
}

function detectAutoSkillTargets(homeDir: string): { target: string; rootDir: string }[] {
  const found: { target: string; rootDir: string }[] = [];
  for (const [name, relDir] of Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS)) {
    if (hasAutoTargetMarkerDir(homeDir, name, relDir)) {
      found.push({
        target: name,
        rootDir: path.join(homeDir, resolveKnownGlobalSkillRelDir(name, relDir, homeDir)),
      });
    }
  }
  if (found.length === 0) {
    found.push({ target: 'agents', rootDir: path.join(homeDir, '.agents', 'skills') });
  }
  return found;
}

const SKILL_TARGET_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  'claude-code': 'claude',
  'claude-desktop': 'claude',
  vscode: 'copilot',
});

function resolveSpecialDestination(
  canonical: string,
  homeDir: string,
  cwd: string
): { target: string; rootDir: string }[] | null {
  if (canonical === 'auto') {
    return detectAutoSkillTargets(homeDir);
  }
  if (canonical === 'all') {
    return Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS).map(([name, rel]) => ({
      target: name,
      rootDir: path.join(homeDir, resolveKnownGlobalSkillRelDir(name, rel, homeDir)),
    }));
  }
  if (canonical === 'workspace') {
    return [{ target: 'workspace', rootDir: path.join(cwd, '.agents', 'skills') }];
  }
  return null;
}

function isExplicitCustomPath(target: string): boolean {
  return (
    target.includes('/') ||
    target.includes('\\') ||
    target.startsWith('.') ||
    target.startsWith('~')
  );
}

function throwUnknownSkillTarget(target: string): never {
  const known = [
    'auto',
    'all',
    'workspace',
    ...Object.keys(GLOBAL_SKILL_TARGET_REL_DIRS),
    ...Object.keys(SKILL_TARGET_ALIASES),
  ];
  const suggestion = suggestClosestToken(target, known);
  const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
  throw new Error(
    `Unknown skill target '${target}'.${hint} Use a known target or pass an explicit path (e.g. ./skills or ~/skills).`
  );
}

function lookupOwnRecord(
  record: Readonly<Record<string, string>>,
  key: string
): string | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

function resolveInstallDestinations(
  target: string,
  homeDir: string,
  cwd: string
): { target: string; rootDir: string }[] {
  const canonical = lookupOwnRecord(SKILL_TARGET_ALIASES, target) ?? target;
  const special = resolveSpecialDestination(canonical, homeDir, cwd);
  if (special) {
    return special;
  }
  const rel = lookupOwnRecord(GLOBAL_SKILL_TARGET_REL_DIRS, canonical);
  if (rel) {
    return [
      {
        target: canonical,
        rootDir: path.join(homeDir, resolveKnownGlobalSkillRelDir(canonical, rel, homeDir)),
      },
    ];
  }
  if (!isExplicitCustomPath(target)) {
    throwUnknownSkillTarget(target);
  }
  const expanded = expandLeadingTilde(target, homeDir);
  return [{ target: 'custom', rootDir: path.resolve(cwd, expanded) }];
}

export function validateSkillTarget(target: string, homeDir: string, cwd: string): void {
  resolveInstallDestinations(target, homeDir, cwd);
}

function cleanupLegacyAntigravitySkill(
  dest: { target: string; rootDir: string },
  homeDir: string,
  dryRun: boolean
): void {
  if (dryRun || dest.target !== 'antigravity') {
    return;
  }
  const canonicalRoot = path.join(homeDir, ANTIGRAVITY_CANONICAL_SKILL_REL_DIR);
  const legacyDir = path.join(
    homeDir,
    GLOBAL_SKILL_TARGET_REL_DIRS.antigravity!,
    SKILL_FOLDER_NAME
  );
  if (path.resolve(dest.rootDir) !== path.resolve(canonicalRoot) || !fs.existsSync(legacyDir)) {
    return;
  }
  assertNoSymlinkSegments(homeDir, legacyDir);
  fs.rmSync(legacyDir, { recursive: true, force: true });
}

function installSkillToDestination(
  dest: { target: string; rootDir: string },
  skillContent: string,
  dryRun: boolean,
  roots: SymlinkBoundaryRoots
): SkillInstallItem {
  const skillDir = path.join(dest.rootDir, SKILL_FOLDER_NAME);
  const skillPath = path.join(skillDir, 'SKILL.md');
  const stampPath = path.join(skillDir, SKILL_VERSION_STAMP_FILE);
  const safeSkillPath = assertSafeTargetPath(skillPath, roots);
  const safeStampPath = assertSafeTargetPath(stampPath, roots);
  if (dryRun) {
    return { target: dest.target, skill_path: skillPath, stamp_path: stampPath, status: 'dry-run' };
  }
  fs.mkdirSync(path.dirname(safeSkillPath), { recursive: true, mode: 0o755 });
  assertSafeTargetPath(skillPath, roots);
  assertSafeTargetPath(stampPath, roots);
  writeFileAtomic0600Sync(safeSkillPath, skillContent);
  writeFileAtomic0600Sync(safeStampPath, `${PACKAGE_VERSION}\n`);
  return { target: dest.target, skill_path: skillPath, stamp_path: stampPath, status: 'installed' };
}

function formatInstallOutput(
  items: readonly SkillInstallItem[],
  dryRun: boolean,
  json: boolean
): string {
  if (json) {
    return `${JSON.stringify({ version: PACKAGE_VERSION, dry_run: dryRun, installed: items }, null, 2)}\n`;
  }
  const header = `Skill ${SKILL_FOLDER_NAME} v${PACKAGE_VERSION} (${dryRun ? 'dry-run' : 'installed'}):`;
  const lines = [header, ...items.map((i) => `  - [${i.status}] ${i.target}: ${i.skill_path}`)];
  return `${lines.join('\n')}\n`;
}

function executeInstallSkill(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string }
): CliCommandOutput {
  const rawHomeDir = deps.homeDir ?? os.homedir();
  const rawCwd = deps.cwd ?? process.cwd();
  const homeDir = resolveSafeRootDir(rawHomeDir);
  const cwd = resolveSafeRootDir(rawCwd);
  const parsed = parseInstallSkillArgs(args);
  const skillContent = readEmbeddedSkillMarkdown();
  const dests = resolveInstallDestinations(parsed.target, homeDir, cwd);
  const roots: SymlinkBoundaryRoots = { homeDir: rawHomeDir, cwd: rawCwd };
  const items = dests.map((dest) => {
    const item = installSkillToDestination(dest, skillContent, parsed.dryRun, roots);
    cleanupLegacyAntigravitySkill(dest, homeDir, parsed.dryRun);
    return item;
  });
  return { exitCode: 0, output: formatInstallOutput(items, parsed.dryRun, parsed.json) };
}

export function runInstallSkillCli(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string } = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('install-skill') };
  }
  try {
    return executeInstallSkill(args, deps);
  } catch (err) {
    return formatCliErrorOutput('install-skill', err);
  }
}
