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
  formatCliErrorOutput,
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
import { runExportComplianceCli } from './cli/exportCompliance.js';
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

function installShutdownHooks(cleanup: () => Promise<void>): () => void {
  let shuttingDown = false;
  const onSignal = (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    const forceTimer = setTimeout(() => process.exit(0), 6_000);
    forceTimer.unref();
    void cleanup()
      .catch(() => undefined)
      .finally(() => {
        clearTimeout(forceTimer);
        process.exit(0);
      });
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  return onSignal;
}

function assertConsistentServeFlags(parsed: ParsedServeArgs): void {
  if (parsed.explicitStdio && parsed.transport === 'http') {
    throw new Error('Cannot combine --stdio with --transport http.');
  }
  if (parsed.transport === 'stdio' && parsed.port !== undefined) {
    throw new Error('Cannot use --port with --transport stdio. Specify --transport http.');
  }
}

async function launchServeTransport(
  parsed: ParsedServeArgs,
  bundle: ReturnType<typeof createMikrotikRuntimeBundle>,
  env: NodeJS.ProcessEnv
): Promise<void> {
  if (parsed.transport === 'http') {
    const httpSrv = await startStatelessHttpMcpServer(bundle, parsed.port, env);
    installShutdownHooks(async () => {
      await httpSrv.close();
      await bundle.close();
    });
    return;
  }
  const mcpSrv = await startStdioMcpServer(bundle);
  const triggerShutdown = installShutdownHooks(async () => {
    await mcpSrv.close();
    await bundle.close();
  });
  process.stdin.once('end', () => {
    triggerShutdown();
  });
}

function shouldShowTtyHelp(parsed: ParsedServeArgs, isTTY: boolean): boolean {
  return parsed.transport === 'stdio' && !parsed.explicitStdio && isTTY;
}

async function executeServeCommand(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  isTTY: boolean
): Promise<CliCommandOutput | null> {
  const parsed = parseServeArgs(args);
  assertConsistentServeFlags(parsed);
  if (shouldShowTtyHelp(parsed, isTTY)) {
    return { exitCode: 0, output: renderMainHelpText() };
  }
  const cfg = parseRuntimeEnv(env, {
    readOnly: parsed.readOnly,
    ...(parsed.port !== undefined ? { httpPort: parsed.port } : {}),
  });
  const logger = createStderrLogger(cfg.logLevel);
  const bundle = createMikrotikRuntimeBundle(loadFleetInventory(cfg, env, logger), { logger });
  try {
    await launchServeTransport(parsed, bundle, env);
  } catch (err) {
    await bundle.close().catch(() => undefined);
    throw err;
  }
  return null;
}

async function runServeCommand(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  isTTY = false
): Promise<CliCommandOutput | null> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('serve') };
  }
  try {
    return await executeServeCommand(args, env, isTTY);
  } catch (err) {
    return formatCliErrorOutput('serve', err);
  }
}

function buildUnknownCommandOutput(subName: string): CliCommandOutput {
  const allNames = CLI_COMMAND_CATALOG.flatMap((c) => [c.name, ...c.aliases]);
  const suggestion = suggestClosestToken(subName, allNames);
  const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
  return { exitCode: 1, output: `Unknown command '${subName}'.${hint}\n`, isError: true };
}

async function dispatchSubcommand(
  subName: string,
  rest: readonly string[],
  env: NodeJS.ProcessEnv,
  isTTY = false
): Promise<CliCommandOutput | null> {
  const spec = findSubcommandSpec(subName);
  if (!spec) {
    return buildUnknownCommandOutput(subName);
  }
  const handlers: Readonly<
    Record<string, () => CliCommandOutput | Promise<CliCommandOutput | null>>
  > = {
    'init-inventory': () => runInitInventoryCli(rest),
    'install-skill': () => runInstallSkillCli(rest),
    'mcp-config': () => runMcpConfigCli(rest),
    upgrade: () => runUpgradeCli(rest, { env }),
    uninstall: () => runUninstallCli(rest),
    completion: () => runCompletionCli(rest),
    doctor: () => runDoctorCli(rest, { env }),
    'export-compliance': () => runExportComplianceCli(rest, { env }),
    serve: () => runServeCommand(rest, env, isTTY),
  };
  return handlers[spec.name]!();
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
  env: NodeJS.ProcessEnv,
  isTTY: boolean
): Promise<CliCommandOutput | null> {
  const first = argv[0];
  if (!first || first.startsWith('-')) {
    return runServeCommand(argv, env, isTTY);
  }
  return dispatchSubcommand(first, argv.slice(1), env, isTTY);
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
  return routeCliArgs(argv, options.env ?? process.env, isTTY);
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

export interface DirectCliIo {
  readonly stdout?: (chunk: string) => void;
  readonly stderr?: (chunk: string) => void;
  readonly exit?: (code: number) => void;
  readonly runner?: (argv: readonly string[]) => Promise<CliCommandOutput | null>;
}

function writeDirectCliResult(result: CliCommandOutput, io: DirectCliIo): void {
  if (result.isError) {
    (
      io.stderr ??
      ((s: string): void => {
        process.stderr.write(s);
      })
    )(result.output);
  } else {
    (
      io.stdout ??
      ((s: string): void => {
        process.stdout.write(s);
      })
    )(result.output);
  }
  (
    io.exit ??
    ((code: number): void => {
      process.exit(code);
    })
  )(result.exitCode);
}

function handleDirectCliFatal(err: unknown, io: DirectCliIo): void {
  (
    io.stderr ??
    ((s: string): void => {
      process.stderr.write(s);
    })
  )(`Fatal error: ${redactErrorMessage(err)}\n`);
  (
    io.exit ??
    ((code: number): void => {
      process.exit(code);
    })
  )(1);
}

export async function runDirectCliEntrypoint(
  argv: readonly string[],
  io: DirectCliIo = {}
): Promise<void> {
  try {
    const result = await (io.runner ?? ((a: readonly string[]) => runCli(a)))(argv);
    if (result) {
      writeDirectCliResult(result, io);
    }
  } catch (err: unknown) {
    handleDirectCliFatal(err, io);
  }
}

if (isDirectExecution()) {
  void runDirectCliEntrypoint(process.argv.slice(2));
}
