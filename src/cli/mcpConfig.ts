// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import { APPROVAL_MODES, type ApprovalMode } from '../security/rbac.js';
import {
  CLAUDE_CODE_REL,
  CODEX_REL,
  CONTINUE_REL,
  GEMINI_CLI_REL,
  OPENCODE_CANONICAL_REL,
  OPENCODE_FALLBACK_REL,
  detectInstalledMcpClients,
  resolveActiveJsonClientRelPath,
  resolveGooseRel,
  resolveVsCodeRel,
  resolveZedRel,
  type JsonMcpClient,
} from '../utils/ideConfigPaths.js';
import { parseJsoncObject } from '../utils/jsonc.js';
import {
  assertNoSymlinkSegments,
  copyFileAtomic0600Sync,
  resolveSafeRootDir,
  writeFileAtomic0600Sync,
} from '../utils/pathGuard.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText, suggestClosestToken } from './commandCatalog.js';

export const MCP_SERVER_KEY = 'mikrotik-rest';

export const SUPPORTED_MCP_CLIENTS = [
  'antigravity',
  'claude-code',
  'claude-desktop',
  'cursor',
  'vscode',
  'windsurf',
  'codex',
  'gemini-cli',
  'hermes',
  'opencode',
  'zed',
  'cline',
  'roo-code',
  'kilo-code',
  'amazon-q',
  'jetbrains-ai',
  'devin',
  'augment',
  'trae',
  'continue',
  'goose',
  'auto',
  'all',
] as const;

export type SupportedMcpClient = (typeof SUPPORTED_MCP_CLIENTS)[number];
type SingleClient = Exclude<SupportedMcpClient, 'auto' | 'all'>;

const JSON_CLIENTS = new Set<string>([
  'antigravity',
  'cursor',
  'windsurf',
  'claude-desktop',
  'hermes',
  'cline',
  'roo-code',
  'kilo-code',
  'amazon-q',
  'jetbrains-ai',
  'devin',
  'augment',
  'trae',
]);

const CLIENT_FLAGS = new Set(['--client', '-c']);
const APPROVAL_MODE_FLAGS = new Set(['--approval-mode']);
const VALID_APPROVAL_MODES: ReadonlySet<string> = new Set(APPROVAL_MODES);
const KNOWN_FLAGS = [
  '--client',
  '-c',
  '--approval-mode',
  '--print',
  '--install',
  '--pin-version',
  '--latest',
  '--read-only',
  '--dry-run',
  '--json',
  '--help',
  '-h',
] as const;

interface ParsedMcpConfigArgs {
  client: string;
  approvalMode?: ApprovalMode;
  install: boolean;
  pinVersion: boolean;
  readOnly: boolean;
  dryRun: boolean;
  json: boolean;
}

interface ConfigSnippetContext {
  readonly npxArgs: readonly string[];
  readonly approvalMode?: ApprovalMode;
}

function applyBoolFlag(token: string, state: ParsedMcpConfigArgs): boolean {
  const map = new Map<string, () => void>([
    [
      '--print',
      () => {
        state.install = false;
      },
    ],
    [
      '--install',
      () => {
        state.install = true;
      },
    ],
    [
      '--pin-version',
      () => {
        state.pinVersion = true;
      },
    ],
    [
      '--latest',
      () => {
        state.pinVersion = false;
      },
    ],
    [
      '--read-only',
      () => {
        state.readOnly = true;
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

function parseApprovalModeFlagValue(raw: string): ApprovalMode {
  const normalized = raw.trim().toLowerCase();
  if (!VALID_APPROVAL_MODES.has(normalized)) {
    throw new Error(
      `Invalid --approval-mode '${raw}'. Expected one of: auto, code-only, elicitation-required.`
    );
  }
  return normalized as ApprovalMode;
}

function applyValueFlag(
  args: readonly string[],
  index: number,
  state: ParsedMcpConfigArgs
): number | null {
  const clientMatch = matchFlagValue(args, index, CLIENT_FLAGS);
  if (clientMatch) {
    state.client = clientMatch.value;
    return clientMatch.consumed;
  }
  const approvalMatch = matchFlagValue(args, index, APPROVAL_MODE_FLAGS);
  if (approvalMatch) {
    state.approvalMode = parseApprovalModeFlagValue(approvalMatch.value);
    return approvalMatch.consumed;
  }
  return null;
}

function parseMcpConfigArgs(args: readonly string[]): ParsedMcpConfigArgs {
  const state: ParsedMcpConfigArgs = {
    client: 'antigravity',
    install: false,
    pinVersion: true,
    readOnly: false,
    dryRun: false,
    json: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i] ?? '';
    if (applyBoolFlag(token, state)) {
      continue;
    }
    const consumed = applyValueFlag(args, i, state);
    if (consumed !== null) {
      i += consumed;
      continue;
    }
    throw new Error(formatUnknownOptionError('mcp-config', token, KNOWN_FLAGS));
  }
  return state;
}

const PASS_ENV_PLACEHOLDER = ['$', '{', 'MIKROTIK_PASSWORD', '}'].join('');

const ENV_PLACEHOLDERS: Readonly<Record<string, string>> = Object.freeze({
  MIKROTIK_HOST: 'https://192.168.88.1',
  MIKROTIK_USERNAME: 'mcp-ro',
  MIKROTIK_PASSWORD: PASS_ENV_PLACEHOLDER,
  MIKROTIK_ENABLE_MUTATIONS: 'false',
});

function buildEnvPlaceholders(approvalMode?: ApprovalMode): Record<string, string> {
  return approvalMode === undefined
    ? { ...ENV_PLACEHOLDERS }
    : { ...ENV_PLACEHOLDERS, MIKROTIK_APPROVAL_MODE: approvalMode };
}

function buildNpxArgs(pinVersion: boolean, readOnly: boolean): string[] {
  const spec = pinVersion ? `${PACKAGE_NAME}@${PACKAGE_VERSION}` : `${PACKAGE_NAME}@latest`;
  return readOnly ? ['-y', spec, '--read-only', '--stdio'] : ['-y', spec, '--stdio'];
}

function buildJsonSnippet(ctx: ConfigSnippetContext, rootKey = 'mcpServers'): string {
  const entry = {
    command: 'npx',
    args: [...ctx.npxArgs],
    env: buildEnvPlaceholders(ctx.approvalMode),
  };
  return JSON.stringify({ [rootKey]: { [MCP_SERVER_KEY]: entry } }, null, 2);
}

function buildOpenCodeSnippet(ctx: ConfigSnippetContext): string {
  return JSON.stringify(
    {
      $schema: 'https://opencode.ai/config.json',
      mcp: {
        [MCP_SERVER_KEY]: {
          type: 'local',
          command: ['npx', ...ctx.npxArgs],
          environment: buildEnvPlaceholders(ctx.approvalMode),
          enabled: true,
        },
      },
    },
    null,
    2
  );
}

function buildCodexTomlSnippet(ctx: ConfigSnippetContext): string {
  const quoted = ctx.npxArgs.map((a) => `"${a}"`).join(', ');
  const approvalLine = ctx.approvalMode ? [`MIKROTIK_APPROVAL_MODE = "${ctx.approvalMode}"`] : [];
  return [
    `[mcp_servers.${MCP_SERVER_KEY}]`,
    'command = "npx"',
    `args = [${quoted}]`,
    `[mcp_servers.${MCP_SERVER_KEY}.env]`,
    'MIKROTIK_HOST = "https://192.168.88.1"',
    'MIKROTIK_USERNAME = "mcp-ro"',
    'MIKROTIK_PASSWORD = "${MIKROTIK_PASSWORD}"',
    'MIKROTIK_ENABLE_MUTATIONS = "false"',
    ...approvalLine,
  ].join('\n');
}

function buildContinueYamlSnippet(ctx: ConfigSnippetContext): string {
  const argsLines = ctx.npxArgs.map((a) => `      - "${a}"`).join('\n');
  const approvalLine = ctx.approvalMode
    ? [`      MIKROTIK_APPROVAL_MODE: "${ctx.approvalMode}"`]
    : [];
  return [
    'name: MikroTik RouterOS v7 REST MCP',
    'version: 1.0.0',
    'schema: v1',
    'mcpServers:',
    `  - name: ${MCP_SERVER_KEY}`,
    '    command: npx',
    '    args:',
    argsLines,
    '    env:',
    '      MIKROTIK_HOST: "https://192.168.88.1"',
    '      MIKROTIK_USERNAME: "mcp-ro"',
    '      MIKROTIK_PASSWORD: "${MIKROTIK_PASSWORD}"',
    '      MIKROTIK_ENABLE_MUTATIONS: "false"',
    ...approvalLine,
    '',
  ].join('\n');
}

function buildGooseYamlSnippet(ctx: ConfigSnippetContext): string {
  const argsLines = ctx.npxArgs.map((a) => `      - "${a}"`).join('\n');
  const approvalLine = ctx.approvalMode
    ? [`      MIKROTIK_APPROVAL_MODE: "${ctx.approvalMode}"`]
    : [];
  return [
    'extensions:',
    `  ${MCP_SERVER_KEY}:`,
    '    name: MikroTik REST MCP',
    '    type: stdio',
    '    cmd: npx',
    '    args:',
    argsLines,
    '    envs:',
    '      MIKROTIK_HOST: "https://192.168.88.1"',
    '      MIKROTIK_USERNAME: "mcp-ro"',
    '      MIKROTIK_PASSWORD: "${MIKROTIK_PASSWORD}"',
    '      MIKROTIK_ENABLE_MUTATIONS: "false"',
    ...approvalLine,
    '    enabled: true',
    '',
  ].join('\n');
}

function buildCliAddCommand(
  client: 'claude-code' | 'vscode' | 'gemini-cli',
  ctx: ConfigSnippetContext
): string {
  const envFlag = ctx.approvalMode ? `-e MIKROTIK_APPROVAL_MODE=${ctx.approvalMode} ` : '';
  if (client === 'claude-code') {
    return `claude mcp add ${envFlag}${MCP_SERVER_KEY} -- npx ${ctx.npxArgs.join(' ')}`;
  }
  if (client === 'gemini-cli') {
    return `gemini mcp add ${envFlag}${MCP_SERVER_KEY} npx ${ctx.npxArgs.join(' ')}`;
  }
  const vsPayload = {
    name: MCP_SERVER_KEY,
    command: 'npx',
    args: ctx.npxArgs,
    ...(ctx.approvalMode ? { env: { MIKROTIK_APPROVAL_MODE: ctx.approvalMode } } : {}),
  };
  return `code --add-mcp '${JSON.stringify(vsPayload)}'`;
}

const SPECIAL_SNIPPET_BUILDERS: Readonly<
  Partial<Record<SingleClient, (ctx: ConfigSnippetContext) => string>>
> = {
  codex: buildCodexTomlSnippet,
  continue: buildContinueYamlSnippet,
  goose: buildGooseYamlSnippet,
  opencode: buildOpenCodeSnippet,
  zed: (ctx) => buildJsonSnippet(ctx, 'context_servers'),
  'claude-code': (ctx) => buildCliAddCommand('claude-code', ctx),
  vscode: (ctx) => buildCliAddCommand('vscode', ctx),
  'gemini-cli': (ctx) => buildCliAddCommand('gemini-cli', ctx),
};

function buildSnippetForClient(client: SingleClient, ctx: ConfigSnippetContext): string {
  const custom = SPECIAL_SNIPPET_BUILDERS[client];
  return custom ? custom(ctx) : buildJsonSnippet(ctx, 'mcpServers');
}

function resolveActiveOpenCodeRel(homeDir: string): string {
  const canonicalExists = fs.existsSync(path.join(homeDir, OPENCODE_CANONICAL_REL));
  const fallbackExists = fs.existsSync(path.join(homeDir, OPENCODE_FALLBACK_REL));
  return !canonicalExists && fallbackExists ? OPENCODE_FALLBACK_REL : OPENCODE_CANONICAL_REL;
}

type NonJsonClient = Exclude<SingleClient, JsonMcpClient>;

const SPECIAL_CLIENT_RESOLVERS: Readonly<
  Record<NonJsonClient, (homeDir: string, platform: NodeJS.Platform) => string>
> = {
  opencode: (homeDir) => resolveActiveOpenCodeRel(homeDir),
  zed: (_homeDir, platform) => resolveZedRel(platform),
  vscode: (_homeDir, platform) => resolveVsCodeRel(platform),
  'claude-code': () => CLAUDE_CODE_REL,
  'gemini-cli': () => GEMINI_CLI_REL,
  codex: () => CODEX_REL,
  continue: () => CONTINUE_REL,
  goose: (_homeDir, platform) => resolveGooseRel(platform),
};

function resolveInstallRelPath(
  client: SingleClient,
  homeDir: string,
  platform: NodeJS.Platform
): string {
  if (JSON_CLIENTS.has(client)) {
    return resolveActiveJsonClientRelPath(client as JsonMcpClient, homeDir, platform);
  }
  return SPECIAL_CLIENT_RESOLVERS[client as NonJsonClient](homeDir, platform);
}

function asPlainObject(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function readExistingJsonObject(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  return raw.trim().length === 0 ? {} : parseJsoncObject(raw, filePath);
}

const JSON_ROOT_KEY_BY_CLIENT: Readonly<Partial<Record<SingleClient, string>>> = Object.freeze({
  zed: 'context_servers',
  vscode: 'servers',
});

function mergeOpenCodeContent(
  existing: Record<string, unknown>,
  ctx: ConfigSnippetContext
): string {
  const mcp = asPlainObject(existing.mcp);
  mcp[MCP_SERVER_KEY] = {
    type: 'local',
    command: ['npx', ...ctx.npxArgs],
    environment: buildEnvPlaceholders(ctx.approvalMode),
    enabled: true,
  };
  return `${JSON.stringify({ $schema: 'https://opencode.ai/config.json', ...existing, mcp }, null, 2)}\n`;
}

function mergeJsonConfigContent(
  client: SingleClient,
  existing: Record<string, unknown>,
  ctx: ConfigSnippetContext
): string {
  if (client === 'opencode') {
    return mergeOpenCodeContent(existing, ctx);
  }
  const rootKey = JSON_ROOT_KEY_BY_CLIENT[client] ?? 'mcpServers';
  const group = asPlainObject(existing[rootKey]);
  group[MCP_SERVER_KEY] = {
    command: 'npx',
    args: [...ctx.npxArgs],
    env: buildEnvPlaceholders(ctx.approvalMode),
  };
  return `${JSON.stringify({ ...existing, [rootKey]: group }, null, 2)}\n`;
}

function isCleanTomlTrailing(trailing: string): boolean {
  return trailing.length === 0 || trailing.startsWith('#');
}

function resolveTomlSectionDelimiters(trimmedLine: string): {
  readonly startIdx: number;
  readonly closeToken: string;
} {
  return trimmedLine.startsWith('[[')
    ? { startIdx: 2, closeToken: ']]' }
    : { startIdx: 1, closeToken: ']' };
}

function extractTomlSectionHeaderBody(trimmedLine: string): string | null {
  if (!trimmedLine.startsWith('[')) {
    return null;
  }
  const { startIdx, closeToken } = resolveTomlSectionDelimiters(trimmedLine);
  const closeIdx = trimmedLine.indexOf(closeToken, startIdx);
  if (closeIdx <= startIdx) {
    return null;
  }
  const trailing = trimmedLine.slice(closeIdx + closeToken.length).trim();
  return isCleanTomlTrailing(trailing) ? trimmedLine.slice(startIdx, closeIdx) : null;
}

function isOurCodexSectionHeader(headerBody: string): boolean {
  const normalized = headerBody.replaceAll(/['"\s]/g, '');
  return (
    normalized === `mcp_servers.${MCP_SERVER_KEY}` ||
    normalized.startsWith(`mcp_servers.${MCP_SERVER_KEY}.`)
  );
}

function consumeCodexTomlLine(
  line: string,
  state: { skipping: boolean; changed: boolean; kept: string[] }
): void {
  const headerBody = extractTomlSectionHeaderBody(line.trim());
  if (headerBody !== null) {
    state.skipping = isOurCodexSectionHeader(headerBody);
    state.changed = state.changed || state.skipping;
  }
  if (!state.skipping) {
    state.kept.push(line);
  }
}

export function stripCodexTomlSection(raw: string): {
  readonly changed: boolean;
  readonly content: string;
} {
  const state = { skipping: false, changed: false, kept: [] as string[] };
  for (const line of raw.split(/\r?\n/)) {
    consumeCodexTomlLine(line, state);
  }
  const body = state.kept.join('\n').trim();
  return { changed: state.changed, content: body.length > 0 ? `${body}\n` : '' };
}

function mergeCodexTomlContent(targetPath: string, ctx: ConfigSnippetContext): string {
  const existing = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
  const stripped = stripCodexTomlSection(existing).content.trimEnd();
  const block = buildCodexTomlSnippet(ctx);
  return stripped.length > 0 ? `${stripped}\n\n${block}\n` : `${block}\n`;
}

function mergeGooseYamlContent(targetPath: string, ctx: ConfigSnippetContext): string {
  const existingRaw = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
  const doc = existingRaw.trim().length > 0 ? asPlainObject(parseYaml(existingRaw)) : {};
  const extensions = asPlainObject(doc.extensions);
  extensions[MCP_SERVER_KEY] = {
    name: 'MikroTik REST MCP',
    type: 'stdio',
    cmd: 'npx',
    args: [...ctx.npxArgs],
    envs: buildEnvPlaceholders(ctx.approvalMode),
    enabled: true,
  };
  return stringifyYaml({ ...doc, extensions });
}

function mergeHermesYamlContent(targetPath: string, ctx: ConfigSnippetContext): string {
  const existingRaw = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, 'utf8') : '';
  const doc = existingRaw.trim().length > 0 ? asPlainObject(parseYaml(existingRaw)) : {};
  const servers = asPlainObject(doc.mcp_servers);
  servers[MCP_SERVER_KEY] = {
    command: 'npx',
    args: [...ctx.npxArgs],
    env: buildEnvPlaceholders(ctx.approvalMode),
  };
  return stringifyYaml({ ...doc, mcp_servers: servers });
}

const CUSTOM_INSTALL_BUILDERS: Readonly<
  Partial<Record<SingleClient, (targetPath: string, ctx: ConfigSnippetContext) => string>>
> = {
  codex: mergeCodexTomlContent,
  continue: (_targetPath, ctx) => buildContinueYamlSnippet(ctx),
  goose: mergeGooseYamlContent,
  hermes: (targetPath, ctx) =>
    targetPath.endsWith('.yaml')
      ? mergeHermesYamlContent(targetPath, ctx)
      : mergeJsonConfigContent('hermes', readExistingJsonObject(targetPath), ctx),
};

function buildInstallContent(
  client: SingleClient,
  targetPath: string,
  ctx: ConfigSnippetContext
): string {
  const builder = CUSTOM_INSTALL_BUILDERS[client];
  return builder
    ? builder(targetPath, ctx)
    : mergeJsonConfigContent(client, readExistingJsonObject(targetPath), ctx);
}

interface McpConfigOutcome {
  readonly client: SingleClient;
  readonly status: 'printed' | 'installed' | 'dry-run';
  readonly target_path: string;
  readonly backup_path?: string;
  readonly snippet: string;
}

function writeSecureWithBackup(
  targetPath: string,
  content: string,
  homeDir: string
): string | undefined {
  assertNoSymlinkSegments(homeDir, targetPath);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
  let backupPath: string | undefined;
  if (fs.existsSync(targetPath)) {
    backupPath = `${targetPath}.bak`;
    assertNoSymlinkSegments(homeDir, backupPath);
    copyFileAtomic0600Sync(targetPath, backupPath);
  }
  writeFileAtomic0600Sync(targetPath, content);
  return backupPath;
}

function installSingleClientFile(
  client: SingleClient,
  targetPath: string,
  snippet: string,
  opts: {
    dryRun: boolean;
    snippetCtx: ConfigSnippetContext;
    homeDir: string;
  }
): McpConfigOutcome {
  assertNoSymlinkSegments(opts.homeDir, targetPath);
  if (opts.dryRun) {
    return { client, status: 'dry-run', target_path: targetPath, snippet };
  }
  const content = buildInstallContent(client, targetPath, opts.snippetCtx);
  const backupPath = writeSecureWithBackup(targetPath, content, opts.homeDir);
  return {
    client,
    status: 'installed',
    target_path: targetPath,
    ...(backupPath ? { backup_path: backupPath } : {}),
    snippet,
  };
}

function buildHermesYamlSnippet(ctx: ConfigSnippetContext): string {
  return stringifyYaml({
    mcp_servers: {
      [MCP_SERVER_KEY]: {
        command: 'npx',
        args: [...ctx.npxArgs],
        env: buildEnvPlaceholders(ctx.approvalMode),
      },
    },
  });
}

function applySingleClientConfig(
  client: SingleClient,
  opts: {
    install: boolean;
    dryRun: boolean;
    snippetCtx: ConfigSnippetContext;
    homeDir: string;
    platform: NodeJS.Platform;
  }
): McpConfigOutcome {
  const relPath = resolveInstallRelPath(client, opts.homeDir, opts.platform);
  const targetPath = path.join(opts.homeDir, relPath);
  const snippet =
    client === 'hermes' && targetPath.endsWith('.yaml')
      ? buildHermesYamlSnippet(opts.snippetCtx)
      : buildSnippetForClient(client, opts.snippetCtx);
  if (!opts.install) {
    return { client, status: 'printed', target_path: targetPath, snippet };
  }
  return installSingleClientFile(client, targetPath, snippet, opts);
}

function resolveAutoClients(
  allSingle: readonly SingleClient[],
  homeDir: string,
  platform: NodeJS.Platform
): SingleClient[] {
  const detected = detectInstalledMcpClients(homeDir, platform).filter((c): c is SingleClient =>
    allSingle.includes(c as SingleClient)
  );
  return detected.length > 0 ? detected : ['antigravity'];
}

function resolveClientsList(
  rawClient: string,
  homeDir: string,
  platform: NodeJS.Platform
): SingleClient[] {
  const allSingle = SUPPORTED_MCP_CLIENTS.filter(
    (c): c is SingleClient => c !== 'auto' && c !== 'all'
  );
  if (rawClient === 'all') {
    return allSingle;
  }
  if (rawClient === 'auto') {
    return resolveAutoClients(allSingle, homeDir, platform);
  }
  if (!allSingle.includes(rawClient as SingleClient)) {
    const suggestion = suggestClosestToken(rawClient, SUPPORTED_MCP_CLIENTS);
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
    throw new Error(`Unsupported MCP client '${rawClient}'.${hint}`);
  }
  return [rawClient as SingleClient];
}

function formatMcpConfigOutput(outcomes: readonly McpConfigOutcome[], json: boolean): string {
  if (json) {
    return `${JSON.stringify({ package: PACKAGE_NAME, version: PACKAGE_VERSION, results: outcomes }, null, 2)}\n`;
  }
  const blocks = outcomes.map(
    (o) => `# [${o.client}] status=${o.status} (${o.target_path})\n${o.snippet}`
  );
  return `${blocks.join('\n\n')}\n`;
}

function executeMcpConfig(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly platform?: NodeJS.Platform }
): CliCommandOutput {
  const homeDir = resolveSafeRootDir(deps.homeDir ?? os.homedir());
  const platform = deps.platform ?? process.platform;
  const parsed = parseMcpConfigArgs(args);
  const clients = resolveClientsList(parsed.client, homeDir, platform);
  const npxArgs = buildNpxArgs(parsed.pinVersion, parsed.readOnly);
  const snippetCtx: ConfigSnippetContext = {
    npxArgs,
    ...(parsed.approvalMode !== undefined ? { approvalMode: parsed.approvalMode } : {}),
  };
  const outcomes = clients.map((client) =>
    applySingleClientConfig(client, {
      install: parsed.install,
      dryRun: parsed.dryRun,
      snippetCtx,
      homeDir,
      platform,
    })
  );
  return { exitCode: 0, output: formatMcpConfigOutput(outcomes, parsed.json) };
}

export function runMcpConfigCli(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly platform?: NodeJS.Platform } = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('mcp-config') };
  }
  try {
    return executeMcpConfig(args, deps);
  } catch (err) {
    return formatCliErrorOutput('mcp-config', err);
  }
}
