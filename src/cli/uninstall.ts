// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { CONTINUE_REL, getDoctorIdeMcpTargets } from '../utils/ideConfigPaths.js';
import { parseJsoncObject } from '../utils/jsonc.js';
import {
  assertNoSymlinkSegments,
  copyFileAtomic0600Sync,
  resolveSafeRootDir,
  writeFileAtomic0600Sync,
} from '../utils/pathGuard.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText, suggestClosestToken } from './commandCatalog.js';
import {
  GLOBAL_SKILL_TARGET_REL_DIRS,
  SKILL_FOLDER_NAME,
  expandGlobalSkillRelDirs,
} from './installSkill.js';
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

const CLIENT_TO_SKILL_TARGET: Readonly<Record<string, string>> = Object.freeze({
  antigravity: 'antigravity',
  'gemini-cli': 'gemini-cli',
  'claude-code': 'claude',
  'claude-desktop': 'claude',
  claude: 'claude',
  cursor: 'cursor',
  windsurf: 'windsurf',
  codex: 'codex',
  hermes: 'hermes',
  opencode: 'opencode',
  vscode: 'copilot',
  copilot: 'copilot',
  agents: 'agents',
});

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
  const boolMap = new Map<string, () => void>([
    [
      '--dry-run',
      () => {
        state.dryRun = true;
      },
    ],
    [
      '--no-backup',
      () => {
        state.noBackup = true;
      },
    ],
    [
      '--json',
      () => {
        state.json = true;
      },
    ],
  ]);
  const fn = boolMap.get(arg);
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

function assertValidUninstallClient(client: string, platform: NodeJS.Platform): void {
  if (client === 'all') {
    return;
  }
  const validClients = Array.from(
    new Set([
      ...getDoctorIdeMcpTargets(platform).map((t) => t.client),
      ...Object.keys(GLOBAL_SKILL_TARGET_REL_DIRS),
      ...Object.keys(CLIENT_TO_SKILL_TARGET),
    ])
  );
  if (!validClients.includes(client)) {
    const suggestion = suggestClosestToken(client, validClients);
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
    throw new Error(`Unsupported --client '${client}'.${hint}`);
  }
}

function removeSkillDirIfPresent(
  skillDir: string,
  boundary: string,
  dryRun: boolean
): UninstallItem | null {
  assertNoSymlinkSegments(boundary, skillDir);
  if (!fs.existsSync(skillDir)) {
    return null;
  }
  if (dryRun) {
    return { category: 'skill', target: skillDir, status: 'dry-run' };
  }
  fs.rmSync(skillDir, { recursive: true, force: true });
  return { category: 'skill', target: skillDir, status: 'removed' };
}

function lookupOwnString(
  record: Readonly<Record<string, string>>,
  key: string
): string | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

function resolveGlobalSkillRelDirs(client: string): string[] {
  if (client === 'all') {
    return Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS).flatMap(([target, rel]) => [
      ...expandGlobalSkillRelDirs(target, rel),
    ]);
  }
  const skillKey = lookupOwnString(CLIENT_TO_SKILL_TARGET, client);
  const rel = skillKey ? lookupOwnString(GLOBAL_SKILL_TARGET_REL_DIRS, skillKey) : undefined;
  return skillKey && rel ? [...expandGlobalSkillRelDirs(skillKey, rel)] : [];
}

function collectGlobalSkillsToRemove(
  homeDir: string,
  client: string,
  dryRun: boolean
): UninstallItem[] {
  return resolveGlobalSkillRelDirs(client)
    .map((rel) =>
      removeSkillDirIfPresent(path.join(homeDir, rel, SKILL_FOLDER_NAME), homeDir, dryRun)
    )
    .filter((item): item is UninstallItem => item !== null);
}

function isWorkspaceSkillClient(client: string): boolean {
  return client === 'all' || client === 'agents';
}

function shouldRemoveWorkspaceSkill(parsed: ParsedUninstallArgs): boolean {
  return parsed.scope !== 'global' && isWorkspaceSkillClient(parsed.client);
}

function collectUninstallWarnings(parsed: ParsedUninstallArgs): readonly string[] {
  if (parsed.scope === 'workspace' && !isWorkspaceSkillClient(parsed.client)) {
    return [
      `Preserved shared workspace .agents/skills/ when targeting specific client '${parsed.client}' (use --client all or --client agents to remove it).`,
    ];
  }
  return [];
}

function removeSkillsForScope(
  parsed: ParsedUninstallArgs,
  homeDir: string,
  cwd: string
): UninstallItem[] {
  const items: UninstallItem[] = [];
  if (shouldRemoveWorkspaceSkill(parsed)) {
    const wsItem = removeSkillDirIfPresent(
      path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME),
      cwd,
      parsed.dryRun
    );
    if (wsItem) {
      items.push(wsItem);
    }
  }
  if (parsed.scope !== 'workspace') {
    items.push(...collectGlobalSkillsToRemove(homeDir, parsed.client, parsed.dryRun));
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

function readJsonRecordSafe(filePath: string, homeDir: string): Record<string, unknown> | null {
  assertNoSymlinkSegments(homeDir, filePath);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  try {
    return parseJsoncObject(fs.readFileSync(filePath, 'utf8'), filePath);
  } catch {
    return null;
  }
}

function cleanJsonConfigFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  const obj = readJsonRecordSafe(filePath, homeDir);
  if (!obj) {
    return null;
  }
  let removed = false;
  for (const key of ['mcpServers', 'context_servers', 'mcp', 'servers']) {
    if (stripKeyFromJsonObject(obj, key)) {
      removed = true;
    }
  }
  if (!removed) {
    return null;
  }
  return writeCleanedConfig(filePath, `${JSON.stringify(obj, null, 2)}\n`, homeDir, opts);
}

function readTomlTextSafe(filePath: string, homeDir: string): string | null {
  assertNoSymlinkSegments(homeDir, filePath);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  try {
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function cleanTomlConfigFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  const raw = readTomlTextSafe(filePath, homeDir);
  if (raw === null) {
    return null;
  }
  const stripped = stripCodexTomlSection(raw);
  return stripped.changed ? writeCleanedConfig(filePath, stripped.content, homeDir, opts) : null;
}

function createBackupIfEnabled(
  filePath: string,
  homeDir: string,
  noBackup: boolean
): string | undefined {
  if (noBackup) {
    return undefined;
  }
  const backupPath = `${filePath}.bak`;
  assertNoSymlinkSegments(homeDir, backupPath);
  copyFileAtomic0600Sync(filePath, backupPath);
  return backupPath;
}

function removeDedicatedYamlFile(
  filePath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  assertNoSymlinkSegments(homeDir, filePath);
  if (!fs.existsSync(filePath)) {
    return null;
  }
  if (opts.dryRun) {
    return { category: 'mcp-config', target: filePath, status: 'dry-run' };
  }
  const backupPath = createBackupIfEnabled(filePath, homeDir, opts.noBackup);
  fs.rmSync(filePath, { force: true });
  return {
    category: 'mcp-config',
    target: filePath,
    status: 'removed',
    ...(backupPath ? { backup_path: backupPath } : {}),
  };
}

function readYamlRecordSafe(filePath: string, homeDir: string): Record<string, unknown> | null {
  assertNoSymlinkSegments(homeDir, filePath);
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

function stripAnyYamlServerGroup(obj: Record<string, unknown>): boolean {
  return (
    ['extensions', 'mcp_servers', 'mcpServers'].filter((k) => stripKeyFromJsonObject(obj, k))
      .length > 0
  );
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
  const obj = readYamlRecordSafe(filePath, homeDir);
  if (!obj || !stripAnyYamlServerGroup(obj)) {
    return null;
  }
  return writeCleanedConfig(filePath, stringifyYaml(obj), homeDir, opts);
}

function isJsonConfigExt(relPath: string): boolean {
  return relPath.endsWith('.json') || relPath.endsWith('.jsonc');
}

function isYamlConfigExt(relPath: string): boolean {
  return relPath.endsWith('.yaml') || relPath.endsWith('.yml');
}

function cleanSingleIdeConfigFile(
  relPath: string,
  homeDir: string,
  opts: { dryRun: boolean; noBackup: boolean }
): UninstallItem | null {
  const fullPath = path.join(homeDir, relPath);
  if (isJsonConfigExt(relPath)) {
    return cleanJsonConfigFile(fullPath, homeDir, opts);
  }
  if (relPath.endsWith('.toml')) {
    return cleanTomlConfigFile(fullPath, homeDir, opts);
  }
  if (isYamlConfigExt(relPath)) {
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
  const backupPath = createBackupIfEnabled(filePath, homeDir, opts.noBackup);
  writeFileAtomic0600Sync(filePath, updatedContent);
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
  items: readonly UninstallItem[],
  warnings: readonly string[]
): string {
  const report = {
    scope: parsed.scope,
    client: parsed.client,
    dry_run: parsed.dryRun,
    inventory_preserved: true,
    removed_count: items.length,
    warnings,
    items,
  };
  if (parsed.json) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  const lines = [
    `[uninstall | scope=${parsed.scope}${parsed.dryRun ? ' | dry-run' : ''}] items=${items.length} (router inventories untouched)`,
    ...items.map((i) => `  - [${i.status}] ${i.category}: ${i.target}`),
    ...warnings.map((w) => `  ! [warning] ${w}`),
  ];
  return `${lines.join('\n')}\n`;
}

function executeUninstall(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string; readonly platform?: NodeJS.Platform }
): CliCommandOutput {
  const homeDir = resolveSafeRootDir(deps.homeDir ?? os.homedir());
  const cwd = resolveSafeRootDir(deps.cwd ?? process.cwd());
  const platform = deps.platform ?? process.platform;
  const parsed = parseUninstallArgs(args);
  assertValidUninstallClient(parsed.client, platform);
  const warnings = collectUninstallWarnings(parsed);
  const items = [
    ...removeSkillsForScope(parsed, homeDir, cwd),
    ...cleanIdeConfigs(parsed, homeDir, platform),
  ];
  return { exitCode: 0, output: formatUninstallOutput(parsed, items, warnings) };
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
