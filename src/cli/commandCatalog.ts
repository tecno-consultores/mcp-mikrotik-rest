// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { CLI_BIN_NAME, PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';

export type CanonicalSubcommandName =
  | 'serve'
  | 'doctor'
  | 'export-compliance'
  | 'init-inventory'
  | 'install-skill'
  | 'mcp-config'
  | 'upgrade'
  | 'uninstall'
  | 'completion';

export interface CliFlagSpec {
  readonly long: string;
  readonly short?: string;
  readonly argLabel?: string;
  readonly values?: readonly string[];
  readonly desc: string;
}

export interface CliSubcommandSpec {
  readonly name: CanonicalSubcommandName;
  readonly aliases: readonly string[];
  readonly usage: string;
  readonly summary: string;
  readonly flags: readonly CliFlagSpec[];
}

export const CLI_COMMAND_CATALOG: readonly CliSubcommandSpec[] = Object.freeze([
  {
    name: 'serve',
    aliases: [],
    usage: '[--transport stdio|http] [--port 3000] [--read-only] [--stdio]',
    summary: 'Start the MCP server over stdio (default) or stateless Streamable HTTP',
    flags: [
      {
        long: '--transport',
        argLabel: '<stdio|http>',
        values: ['stdio', 'http'],
        desc: 'Transport mode (default: stdio)',
      },
      {
        long: '--port',
        argLabel: '<port>',
        desc: 'HTTP port when --transport http (default: 3000)',
      },
      {
        long: '--read-only',
        desc: 'Force strict read-only mode regardless of MIKROTIK_ENABLE_MUTATIONS',
      },
      { long: '--stdio', desc: 'Explicitly start stdio transport even on an interactive TTY' },
      { long: '--help', short: '-h', desc: 'Show help for serve' },
    ],
  },
  {
    name: 'doctor',
    aliases: [],
    usage: '[--offline] [--strict] [--json]',
    summary:
      'Verify inventory, 0600 perms, HTTPS/TOFU, RouterOS >=7.13, TLS certs, npx caches, IDE & skill drift',
    flags: [
      { long: '--offline', desc: 'Skip remote npmjs and manual.mikrotik.com network checks' },
      {
        long: '--strict',
        desc: 'Fail with exit code 1 on empty inventory, CRITICAL TLS certs, or IDE/skill version drift',
      },
      { long: '--json', desc: 'Emit machine-readable JSON output' },
      { long: '--help', short: '-h', desc: 'Show help for doctor' },
    ],
  },
  {
    name: 'export-compliance',
    aliases: [],
    usage:
      '[--format sarif|rosgrid-bundle] [--output <file>] [--router <id>] [--profile all|base|isp|corp] [--online-cve] [--fail-on-critical]',
    summary:
      'Export fleet CIS + CVE + TLS certificate compliance to local 0600 SARIF 2.1.0 or RoSGrid bundle',
    flags: [
      {
        long: '--format',
        short: '-f',
        argLabel: '<format>',
        values: ['sarif', 'rosgrid-bundle'],
        desc: 'Export format: sarif (default) or rosgrid-bundle',
      },
      {
        long: '--output',
        short: '-o',
        argLabel: '<file>',
        desc: 'Write compliance report locally with 0600 permissions (prints JSON summary)',
      },
      {
        long: '--router',
        short: '-r',
        argLabel: '<router_id>',
        desc: 'Optional single router_id to evaluate (default: entire fleet)',
      },
      {
        long: '--profile',
        argLabel: '<profile>',
        values: ['all', 'base', 'isp', 'corp'],
        desc: 'CIS benchmark profile (default: all)',
      },
      {
        long: '--online-cve',
        desc: 'Query live NIST NVD v2.0 API instead of offline CVE seed catalog',
      },
      {
        long: '--fail-on-critical',
        desc: 'Exit with code 2 when any critical CIS, CVE, or TLS certificate finding is detected',
      },
      { long: '--help', short: '-h', desc: 'Show help for export-compliance' },
    ],
  },
  {
    name: 'init-inventory',
    aliases: [],
    usage: '[--output ~/.config/mcp-mikrotik-rest/routers.yaml] [--force]',
    summary: 'Generate a 0600 JSON or YAML multi-router inventory template using password_env',
    flags: [
      {
        long: '--output',
        short: '-o',
        argLabel: '<file>',
        desc: 'Target inventory path (.yaml, .yml, or .json)',
      },
      { long: '--force', short: '-f', desc: 'Overwrite existing inventory file' },
      { long: '--help', short: '-h', desc: 'Show help for init-inventory' },
    ],
  },
  {
    name: 'install-skill',
    aliases: [],
    usage: '[--target auto|workspace|antigravity|claude|cursor|...] [--dry-run] [--json]',
    summary: 'Idempotently install bundled mikrotik-noc-operator SKILL.md with version stamp',
    flags: [
      {
        long: '--target',
        short: '-t',
        argLabel: '<target>',
        values: [
          'auto',
          'workspace',
          'antigravity',
          'gemini-cli',
          'claude',
          'cursor',
          'windsurf',
          'codex',
          'hermes',
          'opencode',
          'copilot',
          'agents',
          'all',
        ],
        desc: 'Installation target or custom directory (default: auto)',
      },
      {
        long: '--client',
        argLabel: '<target>',
        values: [
          'auto',
          'workspace',
          'antigravity',
          'gemini-cli',
          'claude',
          'cursor',
          'windsurf',
          'codex',
          'hermes',
          'opencode',
          'copilot',
          'agents',
          'all',
        ],
        desc: 'Backward-compatible alias for --target',
      },
      { long: '--dry-run', desc: 'Preview changes without writing files' },
      { long: '--json', desc: 'Emit machine-readable JSON output' },
      { long: '--help', short: '-h', desc: 'Show help for install-skill' },
    ],
  },
  {
    name: 'mcp-config',
    aliases: ['print-config'],
    usage:
      '[--client <21 clients|auto|all>] [--approval-mode <auto|code-only|elicitation-required>] [--print|--install] [--pin-version|--latest] [--read-only] [--dry-run] [--json]',
    summary: 'Print or surgically install MCP client configuration across 21 AI IDEs/CLIs',
    flags: [
      {
        long: '--client',
        short: '-c',
        argLabel: '<client>',
        values: [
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
        ],
        desc: 'Target MCP client (default: antigravity)',
      },
      {
        long: '--approval-mode',
        argLabel: '<mode>',
        values: ['auto', 'code-only', 'elicitation-required'],
        desc: 'Set MIKROTIK_APPROVAL_MODE in generated config (use code-only for headless/daemon stdio clients without elicitation modals)',
      },
      { long: '--print', desc: 'Print configuration snippet without editing files (default)' },
      {
        long: '--install',
        desc: 'Surgically merge configuration into client file with .bak backup and 0600 mode',
      },
      { long: '--pin-version', desc: 'Pin exact package version @<version> (default)' },
      { long: '--latest', desc: 'Use @latest instead of pinned version' },
      { long: '--read-only', desc: 'Include --read-only flag in generated server args' },
      { long: '--dry-run', desc: 'Simulate --install without touching files' },
      { long: '--json', desc: 'Emit machine-readable JSON output' },
      { long: '--help', short: '-h', desc: 'Show help for mcp-config' },
    ],
  },
  {
    name: 'upgrade',
    aliases: [],
    usage: '[--cache-only] [--target auto|all|...] [--offline] [--dry-run] [--json]',
    summary:
      'Prune stale ~/.npm/_npx caches for this package and resync installed NOC operator skills',
    flags: [
      {
        long: '--cache-only',
        desc: 'Only prune stale npx caches without resyncing installed skills',
      },
      {
        long: '--target',
        short: '-t',
        argLabel: '<target>',
        values: [
          'auto',
          'workspace',
          'antigravity',
          'gemini-cli',
          'claude',
          'cursor',
          'windsurf',
          'codex',
          'hermes',
          'opencode',
          'copilot',
          'agents',
          'all',
        ],
        desc: 'Skill target to resync (default: auto)',
      },
      { long: '--offline', desc: 'Skip remote npmjs registry version check' },
      { long: '--dry-run', desc: 'Preview removals and sync actions without modifying disk' },
      { long: '--json', desc: 'Emit machine-readable JSON output' },
      { long: '--help', short: '-h', desc: 'Show help for upgrade' },
    ],
  },
  {
    name: 'uninstall',
    aliases: [],
    usage:
      '[--scope global|workspace|all] [--client <name|all>] [--dry-run] [--no-backup] [--json]',
    summary:
      'Cleanly remove IDE MCP config entries and installed skills (never deletes router inventories)',
    flags: [
      {
        long: '--scope',
        argLabel: '<global|workspace|all>',
        values: ['global', 'workspace', 'all'],
        desc: 'Scope to uninstall (default: all)',
      },
      {
        long: '--client',
        short: '-c',
        argLabel: '<client>',
        values: [
          'antigravity',
          'claude',
          'claude-code',
          'claude-desktop',
          'cursor',
          'vscode',
          'copilot',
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
          'agents',
          'all',
        ],
        desc: 'Specific MCP client or all (default: all)',
      },
      { long: '--dry-run', desc: 'Preview removals without modifying files' },
      { long: '--no-backup', desc: 'Skip writing .bak backup before editing MCP config files' },
      { long: '--json', desc: 'Emit machine-readable JSON output' },
      { long: '--help', short: '-h', desc: 'Show help for uninstall' },
    ],
  },
  {
    name: 'completion',
    aliases: [],
    usage: '<bash|zsh|fish>',
    summary: 'Generate shell autocompletion script dynamically from command catalog',
    flags: [{ long: '--help', short: '-h', desc: 'Show help for completion' }],
  },
]);

export function findSubcommandSpec(token: string): CliSubcommandSpec | undefined {
  return CLI_COMMAND_CATALOG.find((spec) => spec.name === token || spec.aliases.includes(token));
}

export function renderMainHelpText(): string {
  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — Zero-Trust MikroTik RouterOS v7 REST MCP Server`,
    '',
    `Usage: ${CLI_BIN_NAME} <command> [options]`,
    `       npx -y ${PACKAGE_NAME} [command] [options]`,
    '',
    'Commands:',
  ];
  for (const spec of CLI_COMMAND_CATALOG) {
    const aliasText = spec.aliases.length > 0 ? ` (aliases: ${spec.aliases.join(', ')})` : '';
    lines.push(`  ${spec.name.padEnd(16)} ${spec.summary}${aliasText}`);
  }
  lines.push(
    '',
    'Global Options:',
    '  --stdio          Start stdio MCP server directly',
    '  --read-only      Force read-only mode (disables all mutations)',
    '  -v, --version    Print package version and exit 0',
    '  -h, --help       Print this help message and exit 0',
    '',
    'Security Note: Never pass secrets via CLI flags (--password/--token/--secret/--api-key are rejected).'
  );
  return `${lines.join('\n')}\n`;
}

function formatFlagHelpLine(flag: CliFlagSpec): string {
  const shortPart = flag.short ? `${flag.short}, ` : '    ';
  const argPart = flag.argLabel ? ` ${flag.argLabel}` : '';
  return `  ${shortPart}${(flag.long + argPart).padEnd(28)} ${flag.desc}`;
}

export function renderSubcommandHelpText(name: CanonicalSubcommandName): string {
  const spec = CLI_COMMAND_CATALOG.find((c) => c.name === name);
  if (!spec) {
    return renderMainHelpText();
  }
  const lines = [
    `Usage: ${CLI_BIN_NAME} ${spec.name} ${spec.usage}`,
    '',
    spec.summary,
    '',
    'Options:',
    ...spec.flags.map(formatFlagHelpLine),
  ];
  return `${lines.join('\n')}\n`;
}

function initMatrixRow(len: number): number[] {
  return Array.from({ length: len }, (_, idx) => idx);
}

function computeCellCost(
  prev: readonly number[],
  curr: readonly number[],
  j: number,
  same: boolean
): number {
  const del = prev[j]! + 1;
  const ins = curr[j - 1]! + 1;
  const sub = prev[j - 1]! + (same ? 0 : 1);
  return Math.min(del, ins, sub);
}

function computeEditRow(
  prev: readonly number[],
  aChar: string,
  b: string,
  rowIdx: number
): number[] {
  const curr: number[] = [rowIdx];
  for (let j = 1; j <= b.length; j += 1) {
    curr.push(computeCellCost(prev, curr, j, aChar === b[j - 1]));
  }
  return curr;
}

export function levenshteinDistance(a: string, b: string): number {
  let prev = initMatrixRow(b.length + 1);
  for (let i = 1; i <= a.length; i += 1) {
    prev = computeEditRow(prev, a[i - 1]!, b, i);
  }
  return prev[b.length]!;
}

export function suggestClosestToken(
  input: string,
  candidates: readonly string[],
  maxDistance = 3
): string | undefined {
  let best: string | undefined;
  let bestDist = maxDistance + 1;
  for (const candidate of candidates) {
    const dist = levenshteinDistance(input.toLowerCase(), candidate.toLowerCase());
    if (dist < bestDist) {
      bestDist = dist;
      best = candidate;
    }
  }
  return best;
}
