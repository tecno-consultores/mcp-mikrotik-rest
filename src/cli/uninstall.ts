// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { CONTINUE_REL, getDoctorIdeMcpTargets } from '../utils/ideConfigPaths.js';
import { assertNoSymlinkSegments } from '../utils/pathGuard.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';
import { GLOBAL_SKILL_TARGET_REL_DIRS, SKILL_FOLDER_NAME } from './installSkill.js';
import { MCP_SERVER_KEY, stripCodexTomlSection } from './mcpConfig.js';

type UninstallScope = 'global' | 'workspace' | 'all';

const SCOPE_FLAGS = new Set(['--scope']);
const CLIENT_FLAGS = new Set(['--client', '-c']);
const KNOWN_FLAGS = [
  '--scope',
  '--client',
  '-c',
  '--dry-run',
  '--no-backup',
  '--json',
  '--help',
  '-h',
] as const;

interface ParsedUninstallArgs {
  scope: UninstallScope;
  client: string;
  dryRun: boolean;
  noBackup: boolean;
  json: boolean;
}

interface UninstallItem {
  readonly category: 'skill' | 'mcp-config';
  readonly target: string;
  readonly status: 'removed' | 'cleaned' | 'dry-run';
  readonly backup_path?: string;
}

function parseScopeValue(raw: string): UninstallScope {
  if (raw === 'global' || raw === 'workspace' || raw === 'all') {
    return raw;
  }
  throw new Error(`Invalid --scope '${raw}'. Expected global | workspace | all.`);
}

function applyUninstallBool(arg: string, state: ParsedUninstallArgs): boolean {
  const boolMap: Readonly<Record<string, () => void>> = {
    '--dry-run': () => {
      state.dryRun = true;
    },
    '--no-backup': () => {
      state.noBackup = true;
    },
    '--json': () => {
      state.json = true;
    },
  };
  const fn = boolMap[arg];
  if (!fn) {
    return false;
  }
  fn();
  return true;
}

function consumeUninstallArg(
  args: readonly string[],
  index: number,
  state: ParsedUninstallArgs
): number {
  const arg = args[index] ?? '';
  if (applyUninstallBool(arg, state)) {
    return 0;
  }
  const scopeMatch = matchFlagValue(args, index, SCOPE_FLAGS);
  if (scopeMatch) {
    state.scope = parseScopeValue(scopeMatch.value);
    return scopeMatch.consumed;
  }
  const clientMatch = matchFlagValue(args, index, CLIENT_FLAGS);
  if (clientMatch) {
    state.client = clientMatch.value;
    return clientMatch.consumed;
  }
  throw new Error(formatUnknownOptionError('uninstall', arg, KNOWN_FLAGS));
}

function parseUninstallArgs(args: readonly string[]): ParsedUninstallArgs {
  const state: ParsedUninstallArgs = {
    scope: 'all',
    client: 'all',
    dryRun: false,
    noBackup: false,
    json: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    i += consumeUninstallArg(args, i, state);
  }
  return state;
}

function removeSkillDirIfPresent(
  skillDir: string,
  boundary: string,
  dryRun: boolean
): UninstallItem | null {
  if (!fs.existsSync(skillDir)) {
    return null;
  }
  assertNoSymlinkSegments(boundary, skillDir);
  if (dryRun) {
    return { category: 'skill', target: skillDir, status: 'dry-run' };
  }
  fs.rmSync(skillDir, { recursive: true, force: true });
  return { category: 'skill', target: skillDir, status: 'removed' };
}

function collectGlobalSkillsToRemove(homeDir: string, dryRun: boolean): UninstallItem[] {
  return Object.values(GLOBAL_SKILL_TARGET_REL_DIRS)
    .map((rel) =>
      removeSkillDirIfPresent(path.join(homeDir, rel, SKILL_FOLDER_NAME), homeDir, dryRun)
    )
    .filter((item): item is UninstallItem => item !== null);
}

function removeSkillsForScope(
  scope: UninstallScope,
  homeDir: string,
  cwd: string,
  dryRun: boolean
): UninstallItem[] {
  const items: UninstallItem[] = [];
  if (scope !== 'global') {
    const wsItem = removeSkillDirIfPresent(
      path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME),
      cwd,
      dryRun
    );
    if (wsItem) {
      items.push(wsItem);
    }
  }
  if (scope !== 'workspace') {
    items.push(...collectGlobalSkillsToRemove(homeDir, dryRun));
  }
  return items;
}

function stripKeyFromJsonObject(obj: Record<string, unknown>, groupKey: string): boolean {
  const group = obj[groupKey];
  if (typeof group !== 'object' || group === null || Array.isArray(group)) {
    return false;
  }
  const rec = group as Record<string, unknown>;
  if (!Object.hasOwn(rec, MCP_SERVER_KEY)) {
    return false;
  }
  delete rec[MCP_SERVER_KEY];
  return true;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function readJsonRecordSafe(filePath: string): Record<string, unknown> | null {
  if (!fs.existsSync(filePath) || !filePath.endsWith('.json')) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return isPlainRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function cleanJsonConfigFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  const obj = readJsonRecordSafe(filePath);
  if (!obj) {
    return null;
  }
  const removed = ['mcpServers', 'context_servers', 'mcp', 'servers'].some((k) =>
    stripKeyFromJsonObject(obj, k)
  );
  if (!removed) {
    return null;
  }
  return writeCleanedConfig(filePath, `${JSON.stringify(obj, null, 2)}\n`, homeDir, opts);
}

function cleanTomlConfigFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  const stripped = stripCodexTomlSection(fs.readFileSync(filePath, 'utf8'));
  return stripped.changed ? writeCleanedConfig(filePath, stripped.content, homeDir, opts) : null;
}

function removeDedicatedYamlFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  assertNoSymlinkSegments(homeDir, filePath);
  if (opts.dryRun) {
    return { category: 'mcp-config', target: filePath, status: 'dry-run' };
  }
  fs.rmSync(filePath, { force: true });
  return { category: 'mcp-config', target: filePath, status: 'removed' };
}

function readYamlRecordSafe(filePath: string): Record<string, unknown> | null {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  try {
    const parsed: unknown = parseYaml(fs.readFileSync(filePath, 'utf8'));
    return isPlainRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function cleanYamlConfigFile(
  filePath: string,
  relPath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  if (relPath === CONTINUE_REL) {
    return removeDedicatedYamlFile(filePath, homeDir, opts);
  }
  const obj = readYamlRecordSafe(filePath);
  if (!obj || !stripKeyFromJsonObject(obj, 'extensions')) {
    return null;
  }
  return writeCleanedConfig(filePath, stringifyYaml(obj), homeDir, opts);
}

function cleanSingleIdeConfigFile(
  relPath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  const fullPath = path.join(homeDir, relPath);
  if (relPath.endsWith('.json')) {
    return cleanJsonConfigFile(fullPath, homeDir, opts);
  }
  if (relPath.endsWith('.toml')) {
    return cleanTomlConfigFile(fullPath, homeDir, opts);
  }
  if (relPath.endsWith('.yaml') || relPath.endsWith('.yml')) {
    return cleanYamlConfigFile(fullPath, relPath, homeDir, opts);
  }
  return null;
}

function writeCleanedConfig(
  filePath: string,
  updatedContent: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem {
  assertNoSymlinkSegments(homeDir, filePath);
  if (opts.dryRun) {
    return { category: 'mcp-config', target: filePath, status: 'dry-run' };
  }
  let backupPath: string | undefined;
  if (!opts.noBackup) {
    backupPath = `${filePath}.bak`;
    fs.copyFileSync(filePath, backupPath);
    fs.chmodSync(backupPath, 0o600);
  }
  fs.writeFileSync(filePath, updatedContent, { encoding: 'utf8', mode: 0o600 });
  return {
    category: 'mcp-config',
    target: filePath,
    status: 'cleaned',
    ...(backupPath ? { backup_path: backupPath } : {}),
  };
}

function cleanIdeConfigs(
  parsed: ParsedUninstallArgs,
  homeDir: string,
  platform: NodeJS.Platform
): UninstallItem[] {
  if (parsed.scope === 'workspace') {
    return [];
  }
  const relPaths = getDoctorIdeMcpTargets(platform)
    .filter((t) => parsed.client === 'all' || t.client === parsed.client)
    .flatMap((t) => t.relPaths);
  return relPaths
    .map((rel) =>
      cleanSingleIdeConfigFile(rel, homeDir, {
        dryRun: parsed.dryRun,
        noBackup: parsed.noBackup,
      })
    )
    .filter((item): item is UninstallItem => item !== null);
}

function formatUninstallOutput(
  parsed: ParsedUninstallArgs,
  items: readonly UninstallItem[]
): string {
  const report = {
    scope: parsed.scope,
    dry_run: parsed.dryRun,
    inventory_preserved: true,
    removed_count: items.length,
    items,
  };
  if (parsed.json) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  const lines = [
    `[uninstall | scope=${parsed.scope}${parsed.dryRun ? ' | dry-run' : ''}] items=${items.length} (router inventories untouched)`,
    ...items.map((i) => `  - [${i.status}] ${i.category}: ${i.target}`),
  ];
  return `${lines.join('\n')}\n`;
}

function executeUninstall(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string; readonly platform?: NodeJS.Platform }
): CliCommandOutput {
  const homeDir = deps.homeDir ?? os.homedir();
  const cwd = deps.cwd ?? process.cwd();
  const platform = deps.platform ?? process.platform;
  const parsed = parseUninstallArgs(args);
  const items = [
    ...removeSkillsForScope(parsed.scope, homeDir, cwd, parsed.dryRun),
    ...cleanIdeConfigs(parsed, homeDir, platform),
  ];
  return { exitCode: 0, output: formatUninstallOutput(parsed, items) };
}

export function runUninstallCli(
  args: readonly string[],
  deps: {
    readonly homeDir?: string;
    readonly cwd?: string;
    readonly platform?: NodeJS.Platform;
  } = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('uninstall') };
  }
  try {
    return executeUninstall(args, deps);
  } catch (err) {
    return formatCliErrorOutput('uninstall', err);
  }
}
