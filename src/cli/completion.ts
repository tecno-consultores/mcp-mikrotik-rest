// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { CLI_BIN_NAME } from '../utils/version.js';
import { hasHelpFlag, type CliCommandOutput } from './argHelpers.js';
import { CLI_COMMAND_CATALOG, renderSubcommandHelpText } from './commandCatalog.js';

export const SUPPORTED_SHELLS = ['bash', 'zsh', 'fish'] as const;
export type SupportedShell = (typeof SUPPORTED_SHELLS)[number];

function collectAllFlagTokens(): string[] {
  const base = ['--help', '-h', '--version', '-v', '--stdio', '--read-only'];
  const extra = CLI_COMMAND_CATALOG.flatMap((cmd) =>
    cmd.flags.flatMap((flag) => (flag.short ? [flag.long, flag.short] : [flag.long]))
  );
  return Array.from(new Set([...base, ...extra]));
}

function buildBashCompletion(): string {
  const subcmds = CLI_COMMAND_CATALOG.flatMap((c) => [c.name, ...c.aliases]).join(' ');
  const flags = collectAllFlagTokens().join(' ');
  return [
    `# bash completion for ${CLI_BIN_NAME}`,
    '_mcp_mikrotik_rest_completions() {',
    '  local cur cmd',
    '  COMPREPLY=()',
    '  cur="${COMP_WORDS[COMP_CWORD]}"',
    '  cmd="${COMP_WORDS[1]:-}"',
    '  if [ "${COMP_CWORD}" -eq 1 ]; then',
    `    COMPREPLY=( $(compgen -W "${subcmds} --help -h --version -v --stdio --read-only" -- "\${cur}") )`,
    '    return 0',
    '  fi',
    '  if [ "${cmd}" = "completion" ]; then',
    `    COMPREPLY=( $(compgen -W "${SUPPORTED_SHELLS.join(' ')}" -- "\${cur}") )`,
    '    return 0',
    '  fi',
    `  COMPREPLY=( $(compgen -W "${flags}" -- "\${cur}") )`,
    '  return 0',
    '}',
    `complete -F _mcp_mikrotik_rest_completions ${CLI_BIN_NAME}`,
    '',
  ].join('\n');
}

function buildZshCompletion(): string {
  const subLines = CLI_COMMAND_CATALOG.map(
    (c) => `    '${c.name}:${c.summary.replaceAll("'", "'\\''").replaceAll(':', '\\:')}'`
  );
  return [
    `#compdef ${CLI_BIN_NAME}`,
    '_mcp_mikrotik_rest() {',
    '  local -a subcommands',
    '  subcommands=(',
    ...subLines,
    '  )',
    '  if (( CURRENT == 2 )); then',
    "    _describe 'command' subcommands",
    '    return',
    '  fi',
    '  if [[ "${words[2]}" == "completion" ]] && (( CURRENT == 3 )); then',
    `    _values 'shell' ${SUPPORTED_SHELLS.join(' ')}`,
    '    return',
    '  fi',
    '}',
    `(( $+functions[compdef] )) && compdef _mcp_mikrotik_rest ${CLI_BIN_NAME}`,
    '',
  ].join('\n');
}

function buildFishCompletion(): string {
  const lines = [`# fish completion for ${CLI_BIN_NAME}`, `complete -c ${CLI_BIN_NAME} -f`];
  for (const cmd of CLI_COMMAND_CATALOG) {
    const desc = cmd.summary.replaceAll('\\', '\\\\').replaceAll("'", "\\'");
    lines.push(
      `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -a '${cmd.name}' -d '${desc}'`
    );
  }
  lines.push(
    `complete -c ${CLI_BIN_NAME} -n '__fish_seen_subcommand_from completion' -a '${SUPPORTED_SHELLS.join(' ')}'`
  );
  return `${lines.join('\n')}\n`;
}

const SHELL_BUILDERS: Readonly<Record<SupportedShell, () => string>> = {
  bash: buildBashCompletion,
  zsh: buildZshCompletion,
  fish: buildFishCompletion,
};

function isSupportedShell(raw: string): raw is SupportedShell {
  return (SUPPORTED_SHELLS as readonly string[]).includes(raw);
}

export function runCompletionCli(args: readonly string[]): CliCommandOutput {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('completion') };
  }
  if (args.length > 1) {
    return {
      exitCode: 1,
      output: `Error [completion]: Unexpected extra argument '${args[1]}'. Expected one shell (${SUPPORTED_SHELLS.join(' | ')}).\n`,
      isError: true,
    };
  }
  const normalized = (args[0] ?? '').trim().toLowerCase();
  if (!isSupportedShell(normalized)) {
    return {
      exitCode: 1,
      output: `Error [completion]: Specify a supported shell (${SUPPORTED_SHELLS.join(' | ')}).\n`,
      isError: true,
    };
  }
  return { exitCode: 0, output: SHELL_BUILDERS[normalized]() };
}
