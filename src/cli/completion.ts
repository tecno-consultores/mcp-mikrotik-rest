// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { CLI_BIN_NAME } from '../utils/version.js';
import { hasHelpFlag, type CliCommandOutput } from './argHelpers.js';
import {
  CLI_COMMAND_CATALOG,
  renderSubcommandHelpText,
  type CliFlagSpec,
  type CliSubcommandSpec,
} from './commandCatalog.js';

export const SUPPORTED_SHELLS = ['bash', 'zsh', 'fish'] as const;
export type SupportedShell = (typeof SUPPORTED_SHELLS)[number];

const GLOBAL_TOP_FLAGS = '--help -h --version -v --stdio --read-only';

function collectSubcommandFlags(spec: CliSubcommandSpec): string[] {
  return spec.flags.flatMap((flag) => (flag.short ? [flag.long, flag.short] : [flag.long]));
}

function buildBashFlagValueCaseLines(flag: CliFlagSpec): string[] {
  if (!flag.values || flag.values.length === 0) {
    return [];
  }
  const pat = flag.short ? `${flag.long}|${flag.short}` : flag.long;
  const words = flag.values.join(' ');
  return [`        ${pat}) COMPREPLY=( $(compgen -W "${words}" -- "\${cur}") ); return 0 ;;`];
}

function buildBashSubcommandCase(spec: CliSubcommandSpec): string[] {
  const pattern = [spec.name, ...spec.aliases].join('|');
  if (spec.name === 'completion') {
    return [
      `    ${pattern})`,
      `      COMPREPLY=( $(compgen -W "${SUPPORTED_SHELLS.join(' ')} --help -h" -- "\${cur}") )`,
      '      return 0',
      '      ;;',
    ];
  }
  const valueCases = spec.flags.flatMap(buildBashFlagValueCaseLines);
  const flagWords = collectSubcommandFlags(spec).join(' ');
  const prevSwitch =
    valueCases.length > 0 ? ['      case "${prev}" in', ...valueCases, '      esac'] : [];
  return [
    `    ${pattern})`,
    ...prevSwitch,
    `      COMPREPLY=( $(compgen -W "${flagWords}" -- "\${cur}") )`,
    '      return 0',
    '      ;;',
  ];
}

function buildBashCompletion(): string {
  const subcmds = CLI_COMMAND_CATALOG.flatMap((c) => [c.name, ...c.aliases]).join(' ');
  const subcommandCases = CLI_COMMAND_CATALOG.flatMap(buildBashSubcommandCase);
  return [
    `# bash completion for ${CLI_BIN_NAME}`,
    '_mcp_mikrotik_rest_completions() {',
    '  local cur prev cmd',
    '  COMPREPLY=()',
    '  cur="${COMP_WORDS[COMP_CWORD]}"',
    '  prev="${COMP_WORDS[COMP_CWORD-1]:-}"',
    '  cmd="${COMP_WORDS[1]:-}"',
    '  if [ "${COMP_CWORD}" -eq 1 ]; then',
    `    COMPREPLY=( $(compgen -W "${subcmds} ${GLOBAL_TOP_FLAGS}" -- "\${cur}") )`,
    '    return 0',
    '  fi',
    '  case "${cmd}" in',
    ...subcommandCases,
    '    *)',
    `      COMPREPLY=( $(compgen -W "${GLOBAL_TOP_FLAGS}" -- "\${cur}") )`,
    '      return 0',
    '      ;;',
    '  esac',
    '}',
    `complete -F _mcp_mikrotik_rest_completions ${CLI_BIN_NAME}`,
    '',
  ].join('\n');
}

function escapeZshDesc(text: string): string {
  return text
    .replaceAll("'", "'\\''")
    .replaceAll(':', '\\:')
    .replaceAll('[', '\\[')
    .replaceAll(']', '\\]');
}

function buildZshFlagArgSpec(token: string, flag: CliFlagSpec): string {
  const desc = escapeZshDesc(flag.desc);
  if (flag.values && flag.values.length > 0) {
    const label = flag.long.replace(/^--/, '');
    return `'${token}[${desc}]:${label}:(${flag.values.join(' ')})'`;
  }
  if (flag.argLabel) {
    const label = flag.long.replace(/^--/, '');
    return `'${token}[${desc}]:${label}:'`;
  }
  return `'${token}[${desc}]'`;
}

function expandZshFlagSpecs(flag: CliFlagSpec): string[] {
  const entries = [buildZshFlagArgSpec(flag.long, flag)];
  if (flag.short) {
    entries.push(buildZshFlagArgSpec(flag.short, flag));
  }
  return entries;
}

function buildZshSubcommandCase(spec: CliSubcommandSpec): string[] {
  const pattern = [spec.name, ...spec.aliases].join('|');
  if (spec.name === 'completion') {
    return [
      `    ${pattern})`,
      `      _values 'shell' ${SUPPORTED_SHELLS.join(' ')} --help -h`,
      '      ;;',
    ];
  }
  const argLines = spec.flags.flatMap(expandZshFlagSpecs).map((a) => `        ${a}`);
  return [
    `    ${pattern})`,
    '      _arguments \\',
    ...argLines.map((line, i) => (i < argLines.length - 1 ? `${line} \\` : line)),
    '      ;;',
  ];
}

function buildZshSubcommandListLines(): string[] {
  return [
    ...CLI_COMMAND_CATALOG.flatMap((c) => {
      const primary = `    '${c.name}:${escapeZshDesc(c.summary)}'`;
      const aliases = c.aliases.map((a) => `    '${a}:Alias for ${c.name}'`);
      return [primary, ...aliases];
    }),
    "    '--help:Show top-level usage help'",
    "    '-h:Show top-level usage help'",
    "    '--version:Show package version'",
    "    '-v:Show package version'",
    "    '--stdio:Start MCP server over stdio'",
    "    '--read-only:Force read-only mode'",
  ];
}

function buildZshGlobalFlagFallbackCase(): string[] {
  return [
    '    *)',
    '      _arguments \\',
    "        '--help[Show top-level usage help]' \\",
    "        '-h[Show top-level usage help]' \\",
    "        '--version[Show package version]' \\",
    "        '-v[Show package version]' \\",
    "        '--stdio[Start MCP server over stdio]' \\",
    "        '--read-only[Force read-only mode]'",
    '      ;;',
  ];
}

function buildZshCompletion(): string {
  const subLines = buildZshSubcommandListLines();
  const cases = CLI_COMMAND_CATALOG.flatMap(buildZshSubcommandCase);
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
    '  case "${words[2]}" in',
    ...cases,
    ...buildZshGlobalFlagFallbackCase(),
    '  esac',
    '}',
    `(( $+functions[compdef] )) && compdef _mcp_mikrotik_rest ${CLI_BIN_NAME}`,
    '',
  ].join('\n');
}

function escapeFishString(text: string): string {
  return text.replaceAll('\\', '\\\\').replaceAll("'", "\\'");
}

function buildFishFlagValueSuffix(flag: CliFlagSpec): string {
  if (flag.values && flag.values.length > 0) {
    return ` -x -a '${flag.values.join(' ')}'`;
  }
  return flag.argLabel ? ' -r' : '';
}

function buildFishFlagLine(cmdTokens: string, flag: CliFlagSpec): string {
  const longName = flag.long.replace(/^--/, '');
  const shortPart = flag.short ? ` -s '${flag.short.replace(/^-/, '')}'` : '';
  const valPart = buildFishFlagValueSuffix(flag);
  const desc = escapeFishString(flag.desc);
  return `complete -c ${CLI_BIN_NAME} -n '__fish_seen_subcommand_from ${cmdTokens}' -l '${longName}'${shortPart}${valPart} -d '${desc}'`;
}

function buildFishSubcommandLines(spec: CliSubcommandSpec): string[] {
  const desc = escapeFishString(spec.summary);
  const lines = [
    `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -a '${spec.name}' -d '${desc}'`,
    ...spec.aliases.map(
      (alias) =>
        `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -a '${alias}' -d 'Alias for ${spec.name}'`
    ),
  ];
  const cmdTokens = [spec.name, ...spec.aliases].join(' ');
  if (spec.name === 'completion') {
    lines.push(
      `complete -c ${CLI_BIN_NAME} -n '__fish_seen_subcommand_from ${cmdTokens}' -a '${SUPPORTED_SHELLS.join(' ')}'`
    );
  }
  lines.push(...spec.flags.map((flag) => buildFishFlagLine(cmdTokens, flag)));
  return lines;
}

function buildFishCompletion(): string {
  const lines = [
    `# fish completion for ${CLI_BIN_NAME}`,
    `complete -c ${CLI_BIN_NAME} -f`,
    `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -l 'help' -s 'h' -d 'Show usage help'`,
    `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -l 'version' -s 'v' -d 'Show package version'`,
    `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -l 'stdio' -d 'Start MCP server over stdio'`,
    `complete -c ${CLI_BIN_NAME} -n '__fish_use_subcommand' -l 'read-only' -d 'Force read-only mode'`,
    ...CLI_COMMAND_CATALOG.flatMap(buildFishSubcommandLines),
  ];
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
