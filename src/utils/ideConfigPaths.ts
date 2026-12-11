// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';

const MCP_CONFIG_JSON = 'mcp_config.json';
const CLAUDE_DESKTOP_JSON = 'claude_desktop_config.json';
const SETTINGS_JSON = 'settings.json';
const CONFIG_YAML = 'config.yaml';

export const ANTIGRAVITY_CANONICAL_REL = path.join('.gemini', 'antigravity', MCP_CONFIG_JSON);
export const ANTIGRAVITY_FALLBACK_REL = path.join('.gemini', 'config', MCP_CONFIG_JSON);
export const CLAUDE_CODE_REL = '.claude.json';
export const CURSOR_REL = path.join('.cursor', 'mcp.json');
export const WINDSURF_REL = path.join('.codeium', 'windsurf', MCP_CONFIG_JSON);
export const CODEX_REL = path.join('.codex', 'config.toml');
export const GEMINI_CLI_REL = path.join('.gemini', SETTINGS_JSON);
export const HERMES_CANONICAL_REL = path.join('.hermes', 'mcp.json');
export const HERMES_FALLBACK_REL = path.join('.hermes', CONFIG_YAML);
export const OPENCODE_CANONICAL_REL = path.join('.config', 'opencode', 'opencode.json');
export const OPENCODE_FALLBACK_REL = path.join('.opencode', 'opencode.json');
export const CLINE_CLI_REL = path.join('.cline', 'data', 'settings', 'cline_mcp_settings.json');
export const KILO_CODE_GLOBAL_REL = path.join('.config', 'kilo', 'kilo.jsonc');
export const AMAZON_Q_REL = path.join('.aws', 'amazonq', 'mcp.json');
export const JUNIE_REL = path.join('.junie', 'mcp', 'mcp.json');
export const AUGMENT_REL = path.join('.augment', SETTINGS_JSON);
export const TRAE_REL = path.join('.trae', 'mcp.json');
export const CONTINUE_REL = path.join('.continue', 'mcpServers', 'mikrotik-rest.yaml');

const VSCODE_USER_BY_PLATFORM: Readonly<Partial<Record<NodeJS.Platform, string>>> = {
  darwin: path.join('Library', 'Application Support', 'Code', 'User'),
  win32: path.join('AppData', 'Roaming', 'Code', 'User'),
};

const CLAUDE_DESKTOP_BY_PLATFORM: Readonly<Partial<Record<NodeJS.Platform, string>>> = {
  darwin: path.join('Library', 'Application Support', 'Claude', CLAUDE_DESKTOP_JSON),
  win32: path.join('AppData', 'Roaming', 'Claude', CLAUDE_DESKTOP_JSON),
};

export type JsonMcpClient =
  | 'antigravity'
  | 'cursor'
  | 'windsurf'
  | 'claude-desktop'
  | 'hermes'
  | 'cline'
  | 'roo-code'
  | 'kilo-code'
  | 'amazon-q'
  | 'jetbrains-ai'
  | 'devin'
  | 'augment'
  | 'trae';

export interface IdeMcpTargetSpec {
  readonly client: string;
  readonly relPaths: readonly string[];
}

function resolveVsCodeUserDir(platform: NodeJS.Platform): string {
  return VSCODE_USER_BY_PLATFORM[platform] ?? path.join('.config', 'Code', 'User');
}

function resolveVsCodeStorageFile(
  platform: NodeJS.Platform,
  extensionId: string,
  fileName: string
): string {
  return path.join(
    resolveVsCodeUserDir(platform),
    'globalStorage',
    extensionId,
    'settings',
    fileName
  );
}

export function resolveClaudeDesktopRel(platform: NodeJS.Platform = process.platform): string {
  return (
    CLAUDE_DESKTOP_BY_PLATFORM[platform] ?? path.join('.config', 'Claude', CLAUDE_DESKTOP_JSON)
  );
}

export function resolveVsCodeRel(platform: NodeJS.Platform = process.platform): string {
  return path.join(resolveVsCodeUserDir(platform), 'mcp.json');
}

export function resolveZedRel(platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32'
    ? path.join('AppData', 'Roaming', 'Zed', SETTINGS_JSON)
    : path.join('.config', 'zed', SETTINGS_JSON);
}

export function resolveClineRel(platform: NodeJS.Platform = process.platform): string {
  return resolveVsCodeStorageFile(platform, 'saoudrizwan.claude-dev', 'cline_mcp_settings.json');
}

export function resolveRooCodeRel(platform: NodeJS.Platform = process.platform): string {
  return resolveVsCodeStorageFile(platform, 'rooveterinaryinc.roo-cline', 'mcp_settings.json');
}

export function resolveKiloCodeRel(platform: NodeJS.Platform = process.platform): string {
  return resolveVsCodeStorageFile(platform, 'kilocode.kilo-code', 'mcp_settings.json');
}

export function resolveDevinRel(platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32'
    ? path.join('AppData', 'Roaming', 'devin', MCP_CONFIG_JSON)
    : path.join('.config', 'devin', MCP_CONFIG_JSON);
}

export function resolveGooseRel(platform: NodeJS.Platform = process.platform): string {
  return platform === 'win32'
    ? path.join('AppData', 'Roaming', 'Block', 'goose', 'config', CONFIG_YAML)
    : path.join('.config', 'goose', CONFIG_YAML);
}

const JSON_CLIENT_RESOLVERS: Readonly<Record<JsonMcpClient, (p: NodeJS.Platform) => string>> = {
  antigravity: () => ANTIGRAVITY_CANONICAL_REL,
  cursor: () => CURSOR_REL,
  windsurf: () => WINDSURF_REL,
  'claude-desktop': resolveClaudeDesktopRel,
  hermes: () => HERMES_CANONICAL_REL,
  cline: resolveClineRel,
  'roo-code': resolveRooCodeRel,
  'kilo-code': resolveKiloCodeRel,
  'amazon-q': () => AMAZON_Q_REL,
  'jetbrains-ai': () => JUNIE_REL,
  devin: resolveDevinRel,
  augment: () => AUGMENT_REL,
  trae: () => TRAE_REL,
};

export function resolveJsonClientRelPath(
  client: JsonMcpClient,
  platform: NodeJS.Platform = process.platform
): string {
  return JSON_CLIENT_RESOLVERS[client](platform);
}

const JSON_CLIENT_FALLBACKS: Readonly<Partial<Record<JsonMcpClient, string>>> = Object.freeze({
  antigravity: ANTIGRAVITY_FALLBACK_REL,
  cline: CLINE_CLI_REL,
  'kilo-code': KILO_CODE_GLOBAL_REL,
  hermes: HERMES_FALLBACK_REL,
});

export function resolveActiveJsonClientRelPath(
  client: JsonMcpClient,
  homeDir: string,
  platform: NodeJS.Platform = process.platform
): string {
  const canonical = resolveJsonClientRelPath(client, platform);
  const fallback = JSON_CLIENT_FALLBACKS[client];
  const needsFallback =
    fallback !== undefined &&
    !fs.existsSync(path.join(homeDir, canonical)) &&
    fs.existsSync(path.join(homeDir, fallback));
  return needsFallback ? fallback : canonical;
}

export function getDoctorIdeMcpTargets(
  platform: NodeJS.Platform = process.platform
): readonly IdeMcpTargetSpec[] {
  return [
    { client: 'antigravity', relPaths: [ANTIGRAVITY_CANONICAL_REL, ANTIGRAVITY_FALLBACK_REL] },
    { client: 'claude-code', relPaths: [CLAUDE_CODE_REL] },
    { client: 'claude-desktop', relPaths: [resolveClaudeDesktopRel(platform)] },
    { client: 'cursor', relPaths: [CURSOR_REL] },
    { client: 'vscode', relPaths: [resolveVsCodeRel(platform)] },
    { client: 'windsurf', relPaths: [WINDSURF_REL] },
    { client: 'codex', relPaths: [CODEX_REL] },
    { client: 'gemini-cli', relPaths: [GEMINI_CLI_REL] },
    { client: 'hermes', relPaths: [HERMES_CANONICAL_REL, HERMES_FALLBACK_REL] },
    { client: 'opencode', relPaths: [OPENCODE_CANONICAL_REL, OPENCODE_FALLBACK_REL] },
    { client: 'zed', relPaths: [resolveZedRel(platform)] },
    { client: 'cline', relPaths: [resolveClineRel(platform), CLINE_CLI_REL] },
    { client: 'roo-code', relPaths: [resolveRooCodeRel(platform)] },
    { client: 'kilo-code', relPaths: [resolveKiloCodeRel(platform), KILO_CODE_GLOBAL_REL] },
    { client: 'amazon-q', relPaths: [AMAZON_Q_REL] },
    { client: 'jetbrains-ai', relPaths: [JUNIE_REL] },
    { client: 'devin', relPaths: [resolveDevinRel(platform)] },
    { client: 'augment', relPaths: [AUGMENT_REL] },
    { client: 'trae', relPaths: [TRAE_REL] },
    { client: 'continue', relPaths: [CONTINUE_REL] },
    { client: 'goose', relPaths: [resolveGooseRel(platform)] },
  ];
}

const CLIENT_ROOT_OVERRIDES: Readonly<Record<string, string>> = {
  'claude-code': '.claude',
  'jetbrains-ai': '.junie',
  continue: '.continue',
};

function existsAs(fullPath: string, kind: 'file' | 'dir'): boolean {
  try {
    const stat = fs.statSync(fullPath);
    return kind === 'file' ? stat.isFile() : stat.isDirectory();
  } catch {
    return false;
  }
}

function hasPathOrParentDir(homeDir: string, client: string, relPath: string): boolean {
  if (existsAs(path.join(homeDir, relPath), 'file')) {
    return true;
  }
  if (client === 'gemini-cli' || client === 'claude-code') {
    return false;
  }
  const parent = path.dirname(relPath);
  return parent !== '.' && existsAs(path.join(homeDir, parent), 'dir');
}

function isTargetPresent(homeDir: string, target: IdeMcpTargetSpec): boolean {
  if (target.relPaths.some((rel) => hasPathOrParentDir(homeDir, target.client, rel))) {
    return true;
  }
  const override = CLIENT_ROOT_OVERRIDES[target.client];
  return override !== undefined && existsAs(path.join(homeDir, override), 'dir');
}

export function detectInstalledMcpClients(
  homeDir: string,
  platform: NodeJS.Platform = process.platform
): string[] {
  return getDoctorIdeMcpTargets(platform)
    .filter((target) => isTargetPresent(homeDir, target))
    .map((target) => target.client);
}
