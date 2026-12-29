// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { stringify as stringifyYaml } from 'yaml';
import { expandLeadingTilde } from '../config/env.js';
import {
  assertNoSymlinkSegments,
  isPathInsideRoot,
  resolveSafeRootDir,
  writeFileAtomic0600Sync,
} from '../utils/pathGuard.js';
import { hasControlCharacters } from '../security/redactor.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';

const OUTPUT_FLAGS = new Set(['--output', '-o']);
const KNOWN_FLAGS = ['--output', '-o', '--force', '-f', '--help', '-h'] as const;

const EXAMPLE_PASS_ENV_KEY = 'MIKROTIK_EDGE01_CRED_VAR';

const INVENTORY_TEMPLATE = {
  routers: [
    {
      router_id: 'edge-01',
      name: 'Edge BGP Router 01',
      host: 'https://192.0.2.1',
      port: 443,
      username: 'mcp-ro',
      password_env: EXAMPLE_PASS_ENV_KEY,
      role: 'EDGE_BGP',
      tags: ['edge', 'production'],
      tls_fingerprint_sha256: '0000000000000000000000000000000000000000000000000000000000000000',
      allow_insecure_tls: false,
      allow_writes: false,
    },
  ],
};

function consumeInitArg(
  args: readonly string[],
  index: number,
  state: { outputPath: string; force: boolean }
): number {
  const arg = args[index] ?? '';
  if (arg === '--force' || arg === '-f') {
    state.force = true;
    return 0;
  }
  const outMatch = matchFlagValue(args, index, OUTPUT_FLAGS);
  if (outMatch) {
    state.outputPath = outMatch.value;
    return outMatch.consumed;
  }
  throw new Error(formatUnknownOptionError('init-inventory', arg, KNOWN_FLAGS));
}

function parseInitArgs(
  args: readonly string[],
  homeDir: string
): { readonly outputPath: string; readonly force: boolean } {
  const state = {
    outputPath: path.join(homeDir, '.config', 'mcp-mikrotik-rest', 'routers.yaml'),
    force: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    i += consumeInitArg(args, i, state);
  }
  return state;
}

function serializeInventoryTemplate(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.json') {
    return `${JSON.stringify(INVENTORY_TEMPLATE, null, 2)}\n`;
  }
  return stringifyYaml(INVENTORY_TEMPLATE);
}

function resolveTargetOutputPath(rawPath: string, homeDir: string, cwd: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0 || hasControlCharacters(rawPath)) {
    throw new Error('Invalid --output path: must be a non-empty path without control characters.');
  }
  const expanded = expandLeadingTilde(trimmed, homeDir);
  return path.resolve(cwd, expanded);
}

function resolveSymlinkBoundary(homeDir: string, cwd: string, targetPath: string): string {
  if (isPathInsideRoot(homeDir, targetPath)) {
    return homeDir;
  }
  if (isPathInsideRoot(cwd, targetPath)) {
    return cwd;
  }
  return path.parse(targetPath).root;
}

function executeInitInventory(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string }
): CliCommandOutput {
  const homeDir = resolveSafeRootDir(deps.homeDir ?? os.homedir());
  const cwd = resolveSafeRootDir(deps.cwd ?? process.cwd());
  const parsed = parseInitArgs(args, homeDir);
  const fullPath = resolveTargetOutputPath(parsed.outputPath, homeDir, cwd);
  const boundary = resolveSymlinkBoundary(homeDir, cwd, fullPath);
  return writeInventoryTemplateFile(fullPath, parsed.force, boundary);
}

export function runInitInventoryCli(
  args: readonly string[],
  deps: { readonly homeDir?: string; readonly cwd?: string } = {}
): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('init-inventory') };
  }
  try {
    return executeInitInventory(args, deps);
  } catch (err) {
    return formatCliErrorOutput('init-inventory', err);
  }
}

function writeInventoryTemplateFile(
  fullPath: string,
  force: boolean,
  boundary: string
): CliCommandOutput {
  const parentDir = path.dirname(fullPath);
  assertNoSymlinkSegments(boundary, fullPath);
  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  assertNoSymlinkSegments(boundary, fullPath);
  if (fs.existsSync(fullPath) && !force) {
    return {
      exitCode: 1,
      output: `Error [init-inventory]: File already exists at '${fullPath}'. Pass --force to overwrite.\n`,
      isError: true,
    };
  }
  writeFileAtomic0600Sync(fullPath, serializeInventoryTemplate(fullPath));
  return {
    exitCode: 0,
    output: `Created 0600 inventory template at ${fullPath} (using password_env & allow_writes: false).\n`,
  };
}
