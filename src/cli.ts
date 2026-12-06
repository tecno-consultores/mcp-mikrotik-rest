#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parsePortNumber, parseRuntimeEnv } from './config/env.js';
import { loadFleetInventory } from './config/inventory.js';
import { redactErrorMessage } from './security/redactor.js';
import {
  createMikrotikRuntimeBundle,
  startStatelessHttpMcpServer,
  startStdioMcpServer,
} from './server.js';
import { createStderrLogger } from './utils/logger.js';
import { PACKAGE_VERSION } from './utils/version.js';
import {
  detectForbiddenSecretFlag,
  formatUnknownOptionError,
  hasHelpFlag,
  matchFlagValue,
  type CliCommandOutput,
} from './cli/argHelpers.js';
import {
  CLI_COMMAND_CATALOG,
  findSubcommandSpec,
  renderMainHelpText,
  renderSubcommandHelpText,
  suggestClosestToken,
} from './cli/commandCatalog.js';
import { runCompletionCli } from './cli/completion.js';
import { runDoctorCli } from './cli/doctor.js';
import { runInitInventoryCli } from './cli/initInventory.js';
import { runInstallSkillCli } from './cli/installSkill.js';
import { runMcpConfigCli } from './cli/mcpConfig.js';
import { runUninstallCli } from './cli/uninstall.js';
import { runUpgradeCli } from './cli/upgrade.js';

const TRANSPORT_FLAGS = new Set(['--transport']);
const PORT_FLAGS = new Set(['--port']);
const SERVE_KNOWN_FLAGS = [
  '--transport',
  '--port',
  '--read-only',
  '--stdio',
  '--help',
  '-h',
] as const;

export interface ParsedServeArgs {
  transport: 'stdio' | 'http';
  port?: number;
  readOnly: boolean;
  explicitStdio: boolean;
}

function parseTransportValue(val: string): 'stdio' | 'http' {
  if (val === 'stdio' || val === 'http') {
    return val;
  }
  throw new Error(`Invalid --transport '${val}'. Expected 'stdio' or 'http'.`);
}

function applyServeBoolFlag(arg: string, state: ParsedServeArgs): boolean {
  if (arg === '--read-only') {
    state.readOnly = true;
    return true;
  }
  if (arg === '--stdio') {
    state.explicitStdio = true;
    return true;
  }
  return false;
}

function applyServeValueFlag(
  args: readonly string[],
  index: number,
  state: ParsedServeArgs
): number | null {
  const tMatch = matchFlagValue(args, index, TRANSPORT_FLAGS);
  if (tMatch) {
    state.transport = parseTransportValue(tMatch.value);
    return tMatch.consumed;
  }
  const pMatch = matchFlagValue(args, index, PORT_FLAGS);
  if (pMatch) {
    const port = parsePortNumber(pMatch.value, '--port');
    if (port !== undefined) {
      state.port = port;
    }
    return pMatch.consumed;
  }
  return null;
}

function applyServeToken(args: readonly string[], index: number, state: ParsedServeArgs): number {
  const arg = args[index] ?? '';
  if (applyServeBoolFlag(arg, state)) {
    return 0;
  }
  const consumed = applyServeValueFlag(args, index, state);
  if (consumed !== null) {
    return consumed;
  }
  throw new Error(formatUnknownOptionError('serve', arg, SERVE_KNOWN_FLAGS));
}

export function parseServeArgs(args: readonly string[]): ParsedServeArgs {
  const state: ParsedServeArgs = { transport: 'stdio', readOnly: false, explicitStdio: false };
  for (let i = 0; i < args.length; i += 1) {
    i += applyServeToken(args, i, state);
  }
  return state;
}

async function runServeCommand(
  args: readonly string[],
  env: NodeJS.ProcessEnv
): Promise<CliCommandOutput | null> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('serve') };
  }
  const parsed = parseServeArgs(args);
  const cfg = parseRuntimeEnv(env, {
    readOnly: parsed.readOnly,
    ...(parsed.port !== undefined ? { httpPort: parsed.port } : {}),
  });
  const logger = createStderrLogger(cfg.logLevel);
  const inventory = loadFleetInventory(cfg, env, logger);
  const bundle = createMikrotikRuntimeBundle(inventory, { logger });
  if (parsed.transport === 'http') {
    await startStatelessHttpMcpServer(bundle, parsed.port);
  } else {
    await startStdioMcpServer(bundle);
  }
  return null;
}

async function dispatchSubcommand(
  subName: string,
  rest: readonly string[],
  env: NodeJS.ProcessEnv
): Promise<CliCommandOutput | null> {
  const spec = findSubcommandSpec(subName);
  if (!spec) {
    const allNames = CLI_COMMAND_CATALOG.flatMap((c) => [c.name, ...c.aliases]);
    const suggestion = suggestClosestToken(subName, allNames);
    const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
    return { exitCode: 1, output: `Unknown command '${subName}'.${hint}\n`, isError: true };
  }
  const syncHandlers: Readonly<Record<string, () => CliCommandOutput>> = {
    'init-inventory': () => runInitInventoryCli(rest),
    'install-skill': () => runInstallSkillCli(rest),
    'mcp-config': () => runMcpConfigCli(rest),
    upgrade: () => runUpgradeCli(rest),
    uninstall: () => runUninstallCli(rest),
    completion: () => runCompletionCli(rest),
  };
  const syncHandler = syncHandlers[spec.name];
  if (syncHandler) {
    return syncHandler();
  }
  if (spec.name === 'doctor') {
    return runDoctorCli(rest, { env });
  }
  return runServeCommand(rest, env);
}

function isMetaHelpTrigger(args: readonly string[], isTTY: boolean): boolean {
  const first = args[0];
  return first === '--help' || first === '-h' || (args.length === 0 && isTTY);
}

function handleTopLevelMetaFlags(args: readonly string[], isTTY: boolean): CliCommandOutput | null {
  const first = args[0];
  if (first === '--version' || first === '-v') {
    return { exitCode: 0, output: `${PACKAGE_VERSION}\n` };
  }
  // QA-CLI-TTY-01: Never hang indefinitely on an interactive TTY without --stdio
  if (isMetaHelpTrigger(args, isTTY)) {
    return { exitCode: 0, output: renderMainHelpText() };
  }
  return null;
}

function checkForbiddenSecretFlags(argv: readonly string[]): CliCommandOutput | null {
  const forbidden = detectForbiddenSecretFlag(argv);
  if (!forbidden) {
    return null;
  }
  return {
    exitCode: 2,
    output: `Security Error: CLI flag '${forbidden}' is forbidden (exposes secrets in process table). Pass secrets exclusively via environment variables (e.g. MIKROTIK_PASSWORD).\n`,
    isError: true,
  };
}

async function routeCliArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv
): Promise<CliCommandOutput | null> {
  const first = argv[0];
  if (!first || first.startsWith('-')) {
    return runServeCommand(argv, env);
  }
  return dispatchSubcommand(first, argv.slice(1), env);
}

function evaluateEarlyExit(argv: readonly string[], isTTY: boolean): CliCommandOutput | null {
  return checkForbiddenSecretFlags(argv) ?? handleTopLevelMetaFlags(argv, isTTY);
}

export async function runCli(
  argv: readonly string[],
  options: { readonly isTTY?: boolean; readonly env?: NodeJS.ProcessEnv } = {}
): Promise<CliCommandOutput | null> {
  const isTTY = options.isTTY ?? Boolean(process.stdin.isTTY);
  const early = evaluateEarlyExit(argv, isTTY);
  if (early) {
    return early;
  }
  return routeCliArgs(argv, options.env ?? process.env);
}

function safeRealPath(target: string): string {
  try {
    return fs.realpathSync(target);
  } catch {
    return target;
  }
}

export function isDirectExecution(
  entryArg: string | undefined = process.argv[1],
  moduleUrl: string = import.meta.url
): boolean {
  if (!entryArg) {
    return false;
  }
  const modulePath = fileURLToPath(moduleUrl);
  return safeRealPath(modulePath) === safeRealPath(entryArg);
}

if (isDirectExecution()) {
  void runCli(process.argv.slice(2))
    .then((result) => {
      if (!result) {
        return;
      }
      if (result.isError) {
        process.stderr.write(result.output);
      } else {
        process.stdout.write(result.output);
      }
      process.exit(result.exitCode);
    })
    .catch((err: unknown) => {
      process.stderr.write(`Fatal error: ${redactErrorMessage(err)}\n`);
      process.exit(1);
    });
}
