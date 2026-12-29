// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCompletionCli } from '../../src/cli/completion.js';
import { MCP_SERVER_KEY, runMcpConfigCli, stripCodexTomlSection } from '../../src/cli/mcpConfig.js';
import {
  buildWidgetCspMetaContent,
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
  type CisScorecardRouterEntry,
} from '../../src/mcp/uiWidgets.js';
import { MikrotikRestError, type MikrotikRestClient } from '../../src/mikrotik/client.js';
import { parseRouterOsVersion } from '../../src/mikrotik/normalizers.js';
import {
  ChangeBlueprintError,
  compileChangeBlueprint,
  isValidHostname,
  isValidMacAddress,
  isValidNonLoopbackSyslogTarget,
  isValidStrictCidr,
  isValidStrictIp,
  isValidStrictIpv4,
  isValidWireGuardKey,
} from '../../src/services/changeBlueprints.js';
import { FULL_CIS_CATALOG } from '../../src/services/cis/catalog.js';
import type { CisAuditReport } from '../../src/services/cis/evaluator.js';
import { BASE_RULE_EVALUATORS } from '../../src/services/cis/rulesBase.js';
import { CORP_RULE_EVALUATORS } from '../../src/services/cis/rulesCorp.js';
import { ISP_RULE_EVALUATORS } from '../../src/services/cis/rulesIsp.js';
import type {
  CisAuditContext,
  CisDirectiveFinding,
  CisDirectiveMeta,
} from '../../src/services/cis/types.js';
import { getRouterHealth } from '../../src/services/diagnostics/health.js';
import {
  checkSfpOpticalDdm,
  classifyOpticalSemaphore,
} from '../../src/services/diagnostics/sfp.js';
import type { RouterL2Topology } from '../../src/services/topology.js';
import {
  detectInstalledMcpClients,
  getDoctorIdeMcpTargets,
  resolveClaudeDesktopRel,
  resolveClineRel,
  resolveDevinRel,
  resolveGooseRel,
  resolveKiloCodeRel,
  resolveRooCodeRel,
  resolveVsCodeRel,
  resolveZedRel,
} from '../../src/utils/ideConfigPaths.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

interface FakeClientConfig {
  readonly routerId?: string;
  readonly gets?: Readonly<Record<string, unknown>>;
  readonly prints?: Readonly<Record<string, unknown[]>>;
  readonly optionals?: Readonly<Record<string, { supported: boolean; data: unknown }>>;
  readonly postHandler?: (rosPath: string, body: unknown) => unknown;
  readonly printCalls?: Array<{ rosPath: string; opts: unknown }>;
  readonly postCalls?: Array<{ rosPath: string; body: unknown }>;
  readonly optionalCalls?: string[];
  readonly printErrors?: Readonly<Record<string, Error>>;
}

function makeFakeClient(cfg: FakeClientConfig = {}): MikrotikRestClient {
  const routerId = cfg.routerId ?? 'r1';
  const stub = {
    router: { router_id: routerId, name: routerId },
    get: async (rosPath: string) => {
      if (cfg.gets && Object.hasOwn(cfg.gets, rosPath)) {
        return cfg.gets[rosPath];
      }
      return {};
    },
    print: async (rosPath: string, opts?: unknown) => {
      cfg.printCalls?.push({ rosPath, opts });
      const printErr =
        cfg.printErrors && Object.hasOwn(cfg.printErrors, rosPath)
          ? cfg.printErrors[rosPath]
          : undefined;
      if (printErr) {
        throw printErr;
      }
      if (cfg.prints && Object.hasOwn(cfg.prints, rosPath)) {
        return cfg.prints[rosPath];
      }
      return [];
    },
    getHardwareOptional: async (rosPath: string) => {
      cfg.optionalCalls?.push(rosPath);
      if (cfg.optionals && Object.hasOwn(cfg.optionals, rosPath)) {
        return cfg.optionals[rosPath];
      }
      return { supported: false, data: null };
    },
    postCommand: async (rosPath: string, body: unknown) => {
      cfg.postCalls?.push({ rosPath, body });
      if (cfg.postHandler) {
        return cfg.postHandler(rosPath, body);
      }
      return [];
    },
  };
  return stub as unknown as MikrotikRestClient;
}

function makeCisCtx(
  cfg: FakeClientConfig = {},
  overrides: Partial<Pick<CisAuditContext, 'isChr' | 'isAtLeast724'>> = {}
): CisAuditContext {
  return {
    client: makeFakeClient(cfg),
    isChr: overrides.isChr ?? false,
    isAtLeast724: overrides.isAtLeast724 ?? true,
    version: parseRouterOsVersion('7.24 (stable)'),
    resource: {},
  };
}

function metaFor(id: string): CisDirectiveMeta {
  const found = FULL_CIS_CATALOG.find((m) => m.id === id);
  if (!found) {
    throw new Error(`Missing catalog entry for ${id}`);
  }
  return found;
}

function makeSampleCisReport(
  routerId: string,
  score: number,
  findings: readonly CisDirectiveFinding[]
): CisAuditReport {
  return {
    router_id: routerId,
    profile: 'all',
    routeros_version: '7.20.8',
    is_chr: false,
    score,
    summary: {
      total: findings.length,
      applicable: findings.length,
      passed: findings.filter((f) => f.status === 'PASS').length,
      warned: findings.filter((f) => f.status === 'WARN').length,
      failed: findings.filter((f) => f.status === 'FAIL').length,
      fail_closed: 0,
      exempt_or_na: 0,
    },
    findings,
  };
}

describe('Mutation kill pass: uiWidgets exact markup & logic contracts', () => {
  it('computes exact SHA-256 CSP digest and renders full L2 topology document with all branches', () => {
    const script = 'console.log(1);';
    const expectedHash = crypto.createHash('sha256').update(script, 'utf8').digest('base64');
    expect(buildWidgetCspMetaContent(script)).toContain(`'sha256-${expectedHash}'`);

    const nodes: RouterL2Topology[] = [
      {
        router_id: 'r1',
        identity: 'core-1',
        poe_supported: true,
        edges: [
          {
            source_router_id: 'r1',
            local_interface: 'ether1',
            neighbor_identity: 'core-3',
            neighbor_address: '10.0.0.3',
            neighbor_mac: '00:11:22:33:44:55',
            neighbor_board: 'CCR2004',
            poe_powered: true,
            poe_power_w: 14.2,
          },
          {
            source_router_id: 'r1',
            local_interface: 'ether2',
            neighbor_identity: '',
            neighbor_address: '',
            neighbor_mac: '',
            neighbor_board: '',
            poe_powered: false,
            poe_power_w: null,
          },
        ],
      },
      { router_id: 'r2', identity: '', poe_supported: false, edges: [] },
      { router_id: 'r3', identity: 'core-3', poe_supported: false, edges: [] },
    ];

    const html = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 3,
      nodes,
      unreachable_routers: [{ router_id: 'r9', error: 'timeout' }],
    });
    expect(html.startsWith('<!DOCTYPE html>\n<html lang="en">\n<head>')).toBe(true);
    expect(html.endsWith('</body>\n</html>')).toBe(true);
    expect(html).toContain('<meta name="viewport" content="width=device-width, initial-scale=1">');
    expect(html).toContain('<title>MikroTik Fleet L2 Topology</title>');
    expect(html).toContain('</head>\n<body>\n');
    expect(html).toContain('\n</body>\n</html>');
    expect(html).toContain('<header class="topbar">\n');
    expect(html).toContain(
      '<div class="refresh-status" role="status" aria-live="polite" data-refresh-status></div></div>\n</header>'
    );
    expect(html).toContain('r1 | e=2 | poe=yes');
    expect(html).toContain('r2 | e=0 | poe=no');
    expect(html).toContain('core-1 (r1) | edges=2 | poe=yes');
    expect(html).toContain('r2 (r2) | edges=0 | poe=no');
    expect(html).toContain('ether1 14.2W');
    expect(html).toContain('neighbor (L2 peer)');
    expect(html).toContain('<td>n/a</td><td>n/a</td><td>n/a</td>');
    expect(html).toContain('<option value="r1">r1</option>');
    expect(html).toContain('<option value="r2">r2</option>');
    expect(html).toContain('aria-label="Topology filters"');
    expect(html).toContain(
      '<label class="filter-label" for="topology-router-filter">Router</label>'
    );
    expect(html).toContain('data-edge-poe="true" data-edge-router="r1"');
    expect(html).toContain('<path d="M ');
    expect(html).toContain('Q ');
    expect(html).toContain('</g>');
    expect(html).toContain('<h2>Unreachable Routers (1)</h2>');
    expect(html).toContain('<li><strong>r9</strong>: timeout</li>');

    const emptyHtml = renderL2TopologyWidgetHtml({
      scope: 'single',
      router_count: 0,
      nodes: [],
    });
    expect(emptyHtml).toContain('No reachable MikroTik routers in scope.');
    expect(emptyHtml).not.toContain('<select id="topology-router-filter"');
    expect(emptyHtml).not.toContain('Unreachable Routers');
  });

  it('renders CIS scorecard average, offline rows, drilldowns, WARN/FAIL badges, and pagination toggle', () => {
    const fiftyOneFindings: CisDirectiveFinding[] = Array.from({ length: 51 }, (_, idx) => ({
      id: `CIS-1.${String(idx + 1).padStart(2, '0')}`,
      category: 'base',
      title: `Rule ${idx + 1}`,
      status: idx === 0 ? 'WARN' : 'FAIL',
      reason: `Reason ${idx + 1}`,
      remediation: 'Fix it',
      evidence: [],
    }));

    const entries: CisScorecardRouterEntry[] = [
      {
        router_id: 'r-online-1',
        name: 'Core 1',
        status: 'online',
        report: makeSampleCisReport('r-online-1', 80, fiftyOneFindings),
      },
      {
        router_id: 'r-online-2',
        name: 'Core 2',
        status: 'online',
        report: makeSampleCisReport('r-online-2', 91, []),
      },
      {
        router_id: 'r-off-1',
        name: 'Edge Off',
        status: 'offline',
        error: 'ECONNREFUSED',
      },
      {
        router_id: 'r-off-2',
        name: 'Branch Off',
        status: 'offline',
      },
    ];

    const html = renderCisScorecardWidgetHtml(entries);
    expect(html.startsWith('<!DOCTYPE html>\n<html lang="en">\n<head>')).toBe(true);
    expect(html).toContain('<title>MikroTik Fleet CIS Security Scorecard</title>');
    expect(html).toContain('<main>\n');
    expect(html).toContain('\n</main>');
    expect(html).toContain('<h2>Fleet Compliance Summary</h2>');
    expect(html).toContain('<h2>Router Drill-Down</h2>');
    // Average of 80 and 91 -> Math.round(171/2) = 86
    expect(html).toContain('Average CIS Score: 86%');
    expect(html).toContain('<td><span class="badge crit">OFFLINE</span></td>');
    expect(html).toContain('<td colspan="4">ECONNREFUSED</td>');
    expect(html).toContain('<td colspan="4">unreachable</td>');
    expect(html).toContain('<td>7.20.8</td>');
    expect(html).toContain('<td>0/51</td>');
    expect(html).toContain('RouterOS 7.20.8 | Profile: all');
    expect(html).toContain('<tr data-severity="warn" data-extra-finding="false">');
    expect(html).toContain('<span class="badge warn">WARN</span>');
    expect(html).toContain('<tr data-severity="fail" data-extra-finding="true" hidden>');
    expect(html).toContain('<span class="badge crit">FAIL</span>');
    expect(html).toContain('data-toggle-all-findings');
    expect(html).toContain('Show all 51 findings');
    expect(html).toContain('aria-label="Severity filters"');
    expect(html).toContain('data-filter="all" aria-pressed="true">ALL</button>');
    expect(html).toContain('data-filter="warn" aria-pressed="false">WARN</button>');

    const allOfflineHtml = renderCisScorecardWidgetHtml([
      { router_id: 'off', name: 'Offline', status: 'offline' },
    ]);
    expect(allOfflineHtml).toContain('Routers Evaluated: 1 | Average CIS Score: 0%');
    expect(allOfflineHtml).toContain('Error: unreachable');
    expect(allOfflineHtml).toContain('No routers audited (0 online routers in scope).');
    expect(allOfflineHtml).not.toContain('data-total=');

    const emptyScorecard = renderCisScorecardWidgetHtml([]);
    expect(emptyScorecard).toContain('Routers Evaluated: 0 | Average CIS Score: 0%');
    expect(emptyScorecard).not.toContain('<h2>Router Drill-Down</h2>');
    expect(emptyScorecard).toContain('No MikroTik routers visible in current scope.');
  });
});

describe('Mutation kill pass: shell completion scripts & error handling', () => {
  it('generates exact bash, zsh, and fish completion syntax and validates CLI args', () => {
    const bash = runCompletionCli(['bash']);
    expect(bash.exitCode).toBe(0);
    expect(bash.output).toMatch(/^# bash completion for mcp-mikrotik-rest\n/);
    expect(bash.output).toContain('_mcp_mikrotik_rest_completions() {\n');
    expect(bash.output).toContain('  local cur prev cmd\n  COMPREPLY=()\n');
    expect(bash.output).toContain('  cur="${COMP_WORDS[COMP_CWORD]}"\n');
    expect(bash.output).toContain('  prev="${COMP_WORDS[COMP_CWORD-1]:-}"\n');
    expect(bash.output).toContain('  cmd="${COMP_WORDS[1]:-}"\n');
    expect(bash.output).toContain('COMPREPLY=( $(compgen -W "');
    expect(bash.output).toContain('complete -F _mcp_mikrotik_rest_completions mcp-mikrotik-rest\n');
    expect(bash.output).toContain('      case "${prev}" in\n');
    expect(bash.output).toContain('      return 0\n');
    expect(bash.output).toContain('      ;;\n');

    const zsh = runCompletionCli(['  ZSH  ']);
    expect(zsh.exitCode).toBe(0);
    expect(zsh.output).toMatch(/^#compdef mcp-mikrotik-rest\n_mcp_mikrotik_rest\(\) \{\n/);
    expect(zsh.output).toContain('  local -a subcommands\n  subcommands=(\n');
    expect(zsh.output).toContain(
      "  if (( CURRENT == 2 )); then\n    _describe 'command' subcommands\n    return\n  fi\n"
    );
    expect(zsh.output).toContain('  case "${words[2]}" in\n');
    expect(zsh.output).toContain("      _values 'shell' bash zsh fish --help -h\n");
    expect(zsh.output).toContain('      _arguments \\\n');
    expect(zsh.output).toContain(
      '(( $+functions[compdef] )) && compdef _mcp_mikrotik_rest mcp-mikrotik-rest\n'
    );

    const fish = runCompletionCli(['fish']);
    expect(fish.exitCode).toBe(0);
    expect(fish.output).toMatch(
      /^# fish completion for mcp-mikrotik-rest\ncomplete -c mcp-mikrotik-rest -f\n/
    );
    expect(fish.output).toContain("__fish_use_subcommand' -a 'serve' -d '");
    expect(fish.output).toContain("Alias for mcp-config'");
    expect(fish.output).toContain("__fish_seen_subcommand_from completion' -a 'bash zsh fish'");
    expect(fish.output).toContain(" -s 'o' -r ");
    expect(fish.output).toContain(" -s 'c' -x -a '");
    expect(fish.output).toContain(" -s 'h'");
    expect(fish.output.endsWith('\n')).toBe(true);

    const help = runCompletionCli(['--help']);
    expect(help.exitCode).toBe(0);
    expect(help.output).toContain('completion');

    const extra = runCompletionCli(['bash', 'zsh']);
    expect(extra.exitCode).toBe(1);
    expect(extra.isError).toBe(true);
    expect(extra.output).toBe(
      "Error [completion]: Unexpected extra argument 'zsh'. Expected one shell (bash | zsh | fish).\n"
    );

    const invalid = runCompletionCli(['powershell']);
    expect(invalid.exitCode).toBe(1);
    expect(invalid.isError).toBe(true);
    expect(invalid.output).toBe(
      'Error [completion]: Specify a supported shell (bash | zsh | fish).\n'
    );
  });
});

describe('Mutation kill pass: IDE config paths across all OS platforms', () => {
  it('resolves exact platform paths for all IDE clients and detects installed configs accurately', () => {
    expect(resolveClaudeDesktopRel('linux')).toBe(
      path.join('.config', 'Claude', 'claude_desktop_config.json')
    );
    expect(resolveClaudeDesktopRel('darwin')).toBe(
      path.join('Library', 'Application Support', 'Claude', 'claude_desktop_config.json')
    );
    expect(resolveClaudeDesktopRel('win32')).toBe(
      path.join('AppData', 'Roaming', 'Claude', 'claude_desktop_config.json')
    );
    expect(resolveClaudeDesktopRel('freebsd')).toBe(
      path.join('.config', 'Claude', 'claude_desktop_config.json')
    );

    expect(resolveVsCodeRel('linux')).toBe(path.join('.config', 'Code', 'User', 'mcp.json'));
    expect(resolveVsCodeRel('win32')).toBe(
      path.join('AppData', 'Roaming', 'Code', 'User', 'mcp.json')
    );
    expect(resolveZedRel('win32')).toBe(path.join('AppData', 'Roaming', 'Zed', 'settings.json'));
    expect(resolveZedRel('linux')).toBe(path.join('.config', 'zed', 'settings.json'));

    expect(resolveClineRel('linux')).toBe(
      path.join(
        '.config',
        'Code',
        'User',
        'globalStorage',
        'saoudrizwan.claude-dev',
        'settings',
        'cline_mcp_settings.json'
      )
    );
    expect(resolveRooCodeRel('linux')).toBe(
      path.join(
        '.config',
        'Code',
        'User',
        'globalStorage',
        'rooveterinaryinc.roo-cline',
        'settings',
        'mcp_settings.json'
      )
    );
    expect(resolveKiloCodeRel('linux')).toBe(
      path.join(
        '.config',
        'Code',
        'User',
        'globalStorage',
        'kilocode.kilo-code',
        'settings',
        'mcp_settings.json'
      )
    );
    expect(resolveDevinRel('win32')).toBe(
      path.join('AppData', 'Roaming', 'devin', 'mcp_config.json')
    );
    expect(resolveDevinRel('linux')).toBe(path.join('.config', 'devin', 'mcp_config.json'));
    expect(resolveGooseRel('win32')).toBe(
      path.join('AppData', 'Roaming', 'Block', 'goose', 'config', 'config.yaml')
    );
    expect(resolveGooseRel('linux')).toBe(path.join('.config', 'goose', 'config.yaml'));

    const targets = getDoctorIdeMcpTargets('linux');
    const byClient = new Map(targets.map((t) => [t.client, t.relPaths]));
    for (const expectedClient of [
      'antigravity',
      'claude-desktop',
      'claude-code',
      'cursor',
      'windsurf',
      'codex',
      'gemini-cli',
      'hermes',
      'opencode',
      'vscode',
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
    ]) {
      const rels = byClient.get(expectedClient);
      expect(rels).toBeDefined();
      expect((rels ?? []).length).toBeGreaterThan(0);
    }

    const emptyHome = makeTempDir('ide-empty-');
    expect(detectInstalledMcpClients(emptyHome, 'linux')).toEqual([]);

    // Parent dirs for claude-code ('.') and gemini-cli ('.gemini') alone must NOT trigger detection
    fs.mkdirSync(path.join(emptyHome, '.gemini'), { recursive: true });
    expect(detectInstalledMcpClients(emptyHome, 'linux')).toEqual([]);

    // Creating actual files or client parent dirs triggers exact detection
    fs.writeFileSync(path.join(emptyHome, '.claude.json'), '{}', 'utf8');
    fs.mkdirSync(path.join(emptyHome, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(emptyHome, '.config', 'goose'), { recursive: true });
    const detected = detectInstalledMcpClients(emptyHome, 'linux');
    expect(detected).toContain('claude-code');
    expect(detected).toContain('cursor');
    expect(detected).toContain('goose');
    expect(detected).not.toContain('gemini-cli');
  });
});

describe('Mutation kill pass: mcp-config CLI formats, install, merge, and TOML stripping', () => {
  it('renders and installs all client config formats with exact keys and permissions', () => {
    const home = makeTempDir('mcp-cfg-');

    // Help & errors
    expect(runMcpConfigCli(['--help']).exitCode).toBe(0);
    const badOpt = runMcpConfigCli(['--bogus']);
    expect(badOpt.exitCode).toBe(1);
    expect(badOpt.output).toContain('mcp-config');
    const typo = runMcpConfigCli(['--client', 'cursro']);
    expect(typo.exitCode).toBe(1);
    expect(typo.output).toContain("Did you mean 'cursor'?");

    // Explicit --print, --pin-version, --read-only
    const printed = runMcpConfigCli(
      ['--client', 'antigravity', '--print', '--pin-version', '--read-only'],
      { homeDir: home, platform: 'linux' }
    );
    expect(printed.exitCode).toBe(0);
    expect(printed.output).toContain('# [antigravity] status=printed (');
    expect(printed.output).toContain('"mcpServers"');
    expect(printed.output).toContain('"command": "npx"');
    expect(printed.output).toContain('"--read-only"');

    // --dry-run
    const dry = runMcpConfigCli(['--client', 'cursor', '--install', '--dry-run', '--json'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(dry.exitCode).toBe(0);
    const dryParsed = JSON.parse(dry.output) as {
      results: Array<{ status: string; target_path: string }>;
    };
    expect(dryParsed.results[0]?.status).toBe('dry-run');
    expect(fs.existsSync(dryParsed.results[0]!.target_path)).toBe(false);

    // OpenCode fallback when canonical doesn't exist but fallback .opencode/opencode.json does
    const fallbackOpenCode = path.join(home, '.opencode', 'opencode.json');
    fs.mkdirSync(path.dirname(fallbackOpenCode), { recursive: true });
    fs.writeFileSync(fallbackOpenCode, '{"theme":"dark"}\n', 'utf8');
    const ocInstall = runMcpConfigCli(['--client', 'opencode', '--install'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(ocInstall.exitCode).toBe(0);
    const ocJson = JSON.parse(fs.readFileSync(fallbackOpenCode, 'utf8')) as Record<string, unknown>;
    expect(ocJson['$schema']).toBe('https://opencode.ai/config.json');
    expect(
      (ocJson['mcp'] as Record<string, Record<string, unknown>>)[MCP_SERVER_KEY]
    ).toMatchObject({
      type: 'local',
      enabled: true,
    });
    expect(fs.statSync(fallbackOpenCode).mode & 0o777).toBe(0o600);

    // Zed context_servers
    const zedPrint = runMcpConfigCli(['--client', 'zed', '--print'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(zedPrint.output).toContain('"context_servers"');

    // CLI-add command snippets (--print) and manual-command fallback ('generic' with --install)
    for (const [cliClient, expectedPrefix] of [
      ['claude-code', `claude mcp add ${MCP_SERVER_KEY} -- npx `],
      ['gemini-cli', `gemini mcp add ${MCP_SERVER_KEY} npx `],
      ['vscode', `code --add-mcp '{"name":"${MCP_SERVER_KEY}","command":"npx","args":[`],
    ] as const) {
      const res = runMcpConfigCli(['--client', cliClient, '--print', '--json'], {
        homeDir: home,
        platform: 'linux',
      });
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(res.output) as {
        results: Array<{ status: string; snippet: string }>;
      };
      expect(parsed.results[0]?.status).toBe('printed');
      expect(parsed.results[0]?.snippet).toContain(expectedPrefix);
    }
    const amazonInstall = runMcpConfigCli(['--client', 'amazon-q', '--install', '--json'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(amazonInstall.exitCode).toBe(0);
    const amazonParsed = JSON.parse(amazonInstall.output) as {
      results: Array<{ status: string; target_path: string }>;
    };
    expect(amazonParsed.results[0]?.status).toBe('installed');
    expect(fs.existsSync(amazonParsed.results[0]!.target_path)).toBe(true);

    // Codex TOML fresh + merge + stripCodexTomlSection edge cases
    const codexInstall = runMcpConfigCli(['--client', 'codex', '--install'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(codexInstall.exitCode).toBe(0);
    expect(codexInstall.output).toContain('[mcp_servers.mikrotik-rest.env]');
    expect(codexInstall.output).toContain('MIKROTIK_HOST = "https://192.168.88.1"');
    expect(codexInstall.output).toContain('MIKROTIK_USERNAME = "mcp-ro"');
    expect(codexInstall.output).toContain('MIKROTIK_PASSWORD = "${MIKROTIK_PASSWORD}"');
    expect(codexInstall.output).toContain('MIKROTIK_ENABLE_MUTATIONS = "false"');

    const strippedWithComment = stripCodexTomlSection(
      'model = "gpt-5"\n[mcp_servers.mikrotik-rest] # inline comment\ncommand = "npx"\n[other]\nk = 1\n'
    );
    expect(strippedWithComment.changed).toBe(true);
    expect(strippedWithComment.content).toBe('model = "gpt-5"\n[other]\nk = 1\n');

    const strippedEmpty = stripCodexTomlSection('[mcp_servers.mikrotik-rest]\ncommand = "npx"\n');
    expect(strippedEmpty.changed).toBe(true);
    expect(strippedEmpty.content).toBe('');

    const ignoredMalformed = stripCodexTomlSection(
      '[]\n[mcp_servers.mikrotik-rest] trailing_junk\n'
    );
    expect(ignoredMalformed.changed).toBe(false);

    // Continue YAML & Goose YAML (fresh + existing merge)
    const contInstall = runMcpConfigCli(['--client', 'continue', '--install'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(contInstall.exitCode).toBe(0);
    expect(contInstall.output).toContain('name: MikroTik RouterOS v7 REST MCP');
    expect(contInstall.output).toContain('version: 1.0.0');
    expect(contInstall.output).toContain('schema: v1');
    expect(contInstall.output).toContain('command: npx');

    const goosePath = path.join(home, '.config', 'goose', 'config.yaml');
    fs.mkdirSync(path.dirname(goosePath), { recursive: true });
    fs.writeFileSync(goosePath, 'provider: anthropic\n', 'utf8');
    const gooseInstall = runMcpConfigCli(['--client', 'goose', '--install'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(gooseInstall.exitCode).toBe(0);
    const gooseYaml = fs.readFileSync(goosePath, 'utf8');
    expect(gooseYaml).toContain('provider: anthropic');
    expect(gooseYaml).toContain('name: MikroTik REST MCP');
    expect(gooseYaml).toContain('type: stdio');
    expect(gooseYaml).toContain('cmd: npx');
    expect(gooseYaml).toContain('MIKROTIK_HOST: https://192.168.88.1');
    expect(gooseYaml).toContain('enabled: true');

    // auto fallback when empty -> antigravity; all -> excludes auto & all
    const emptyHome = makeTempDir('mcp-auto-');
    const autoRes = runMcpConfigCli(['--client', 'auto', '--json'], {
      homeDir: emptyHome,
      platform: 'linux',
    });
    const autoList = (JSON.parse(autoRes.output) as { results: Array<{ client: string }> }).results;
    expect(autoList.map((o) => o.client)).toEqual(['antigravity']);

    const allRes = runMcpConfigCli(['--client', 'all', '--json'], {
      homeDir: emptyHome,
      platform: 'linux',
    });
    const allList = (JSON.parse(allRes.output) as { results: Array<{ client: string }> }).results;
    expect(allList.length).toBeGreaterThanOrEqual(19);
    expect(allList.some((o) => o.client === 'auto' || o.client === 'all')).toBe(false);
  });
});

describe('Mutation kill pass: CIS Base, ISP, and Corp rules exact reasons & boundaries', () => {
  it('verifies all Base CIS-1.01..1.16 PASS/FAIL/EXEMPT reasons and boundary checks', async () => {
    // 1.01
    const r101Fail = await BASE_RULE_EVALUATORS['CIS-1.01']!(
      makeCisCtx({ prints: { user: [{ name: 'admin', disabled: 'false' }] } }),
      metaFor('CIS-1.01')
    );
    expect(r101Fail.status).toBe('FAIL');
    expect(r101Fail.reason).toBe('Default user "admin" is still enabled.');
    const r101Pass = await BASE_RULE_EVALUATORS['CIS-1.01']!(
      makeCisCtx({ prints: { user: [{ name: 'admin', disabled: 'true' }] } }),
      metaFor('CIS-1.01')
    );
    expect(r101Pass.status).toBe('PASS');
    expect(r101Pass.reason).toBe('Default admin user is disabled or removed.');

    // 1.02
    const r102Fail = await BASE_RULE_EVALUATORS['CIS-1.02']!(
      makeCisCtx({ prints: { user: [{ name: 'ops', disabled: 'false', address: '' }] } }),
      metaFor('CIS-1.02')
    );
    expect(r102Fail.reason).toBe('1 active user(s) lack source CIDR restriction.');
    const r102Pass = await BASE_RULE_EVALUATORS['CIS-1.02']!(
      makeCisCtx({
        prints: { user: [{ name: 'ops', disabled: 'false', address: '10.0.0.0/24' }] },
      }),
      metaFor('CIS-1.02')
    );
    expect(r102Pass.reason).toBe('All active users have source CIDR restrictions.');

    // 1.03 exact boundaries (12 / 3)
    const r103Pass = await BASE_RULE_EVALUATORS['CIS-1.03']!(
      makeCisCtx({
        gets: { 'user/settings': { 'minimum-password-length': '12', 'minimum-categories': '3' } },
      }),
      metaFor('CIS-1.03')
    );
    expect(r103Pass.status).toBe('PASS');
    expect(r103Pass.reason).toBe('Password policy enforced (minLen=12, categories=3).');
    const r103Fail = await BASE_RULE_EVALUATORS['CIS-1.03']!(
      makeCisCtx({
        gets: { 'user/settings': { 'minimum-password-length': '11', 'minimum-categories': '3' } },
      }),
      metaFor('CIS-1.03')
    );
    expect(r103Fail.status).toBe('FAIL');
    expect(r103Fail.reason).toBe('Weak password policy (minLen=11, categories=3).');

    // 1.04
    const r104Fail = await BASE_RULE_EVALUATORS['CIS-1.04']!(
      makeCisCtx({
        prints: {
          'ip/service': [
            { name: 'telnet', disabled: 'false' },
            { name: 'ftp', disabled: 'false' },
          ],
        },
      }),
      metaFor('CIS-1.04')
    );
    expect(r104Fail.reason).toBe('Insecure cleartext service(s) enabled: telnet, ftp.');
    const r104Pass = await BASE_RULE_EVALUATORS['CIS-1.04']!(
      makeCisCtx({ prints: { 'ip/service': [{ name: 'telnet', disabled: 'true' }] } }),
      metaFor('CIS-1.04')
    );
    expect(r104Pass.reason).toBe('All cleartext management services are disabled.');

    // 1.05 weak RSA 2047 vs strong 2048 & certificate print error fallback
    const printCalls105: Array<{ rosPath: string; opts: unknown }> = [];
    const r105Fail = await BASE_RULE_EVALUATORS['CIS-1.05']!(
      makeCisCtx({
        printCalls: printCalls105,
        prints: {
          'ip/service': [
            { name: 'www-ssl', disabled: 'false', certificate: 'web', 'tls-version': 'only-1.2' },
          ],
          certificate: [
            {
              name: 'web',
              expired: 'false',
              revoked: 'false',
              'key-type': 'rsa',
              'key-size': '1024',
            },
          ],
        },
      }),
      metaFor('CIS-1.05')
    );
    expect(r105Fail.status).toBe('FAIL');
    expect(r105Fail.reason).toBe(
      'Encrypted management service missing valid/healthy TLS certificate or allows weak TLS version.'
    );
    expect(printCalls105.find((c) => c.rosPath === 'certificate')?.opts).toEqual({
      proplist: ['.id', 'name', 'expired', 'revoked', 'key-type', 'key-size'],
    });
    const r105Pass = await BASE_RULE_EVALUATORS['CIS-1.05']!(
      makeCisCtx({
        prints: {
          'ip/service': [
            { name: 'www-ssl', disabled: 'false', certificate: 'web', 'tls-version': 'only-1.2' },
          ],
          certificate: [
            {
              name: 'web',
              expired: 'false',
              revoked: 'false',
              'key-type': 'rsa',
              'key-size': '2048',
            },
          ],
        },
      }),
      metaFor('CIS-1.05')
    );
    expect(r105Pass.status).toBe('PASS');
    expect(r105Pass.reason).toBe(
      'Active TLS management services enforce healthy certificates and modern TLS.'
    );

    // 1.06 pre-7.24 vs 7.24+
    const r106Old = await BASE_RULE_EVALUATORS['CIS-1.06']!(
      makeCisCtx(
        {
          prints: {
            'ip/service': [
              { name: 'ssh', disabled: 'false', address: '', 'available-from': '10.0.0.0/24' },
            ],
          },
        },
        { isAtLeast724: false }
      ),
      metaFor('CIS-1.06')
    );
    expect(r106Old.status).toBe('FAIL');
    expect(r106Old.reason).toBe('1 active management service(s) lack IP restriction.');
    const r106New = await BASE_RULE_EVALUATORS['CIS-1.06']!(
      makeCisCtx(
        {
          prints: {
            'ip/service': [
              { name: 'ssh', disabled: 'false', address: '', 'available-from': '10.0.0.0/24' },
            ],
          },
        },
        { isAtLeast724: true }
      ),
      metaFor('CIS-1.06')
    );
    expect(r106New.status).toBe('PASS');
    expect(r106New.reason).toBe('All active management services restrict source addresses.');

    // 1.07 SSH
    const r107Pass = await BASE_RULE_EVALUATORS['CIS-1.07']!(
      makeCisCtx({ gets: { 'ip/ssh': { 'strong-crypto': 'true', 'forwarding-enabled': 'no' } } }),
      metaFor('CIS-1.07')
    );
    expect(r107Pass.reason).toBe('SSH strong-crypto enabled and forwarding disabled.');
    const r107Fail = await BASE_RULE_EVALUATORS['CIS-1.07']!(
      makeCisCtx({ gets: { 'ip/ssh': { 'strong-crypto': 'true', 'forwarding-enabled': 'both' } } }),
      metaFor('CIS-1.07')
    );
    expect(r107Fail.reason).toBe(
      'SSH is missing strong-crypto, allows none-crypto, or allows forwarding.'
    );

    // 1.08..1.14
    const r108Pass = await BASE_RULE_EVALUATORS['CIS-1.08']!(
      makeCisCtx({
        gets: {
          'tool/mac-server': { 'allowed-interface-list': 'MGMT' },
          'tool/mac-server/mac-winbox': { 'allowed-interface-list': 'MGMT' },
          'tool/mac-server/ping': { enabled: 'false' },
        },
      }),
      metaFor('CIS-1.08')
    );
    expect(r108Pass.reason).toBe('MAC-Server triple probe restricted.');
    expect(Object.keys(r108Pass.evidence[0] ?? {})).toEqual([
      'mac_server',
      'mac_winbox',
      'mac_ping',
    ]);

    const r108Fail = await BASE_RULE_EVALUATORS['CIS-1.08']!(
      makeCisCtx({
        gets: {
          'tool/mac-server': { 'allowed-interface-list': 'all' },
          'tool/mac-server/mac-winbox': { 'allowed-interface-list': 'MGMT' },
          'tool/mac-server/ping': { enabled: 'false' },
        },
      }),
      metaFor('CIS-1.08')
    );
    expect(r108Fail.reason).toBe('MAC-Server or MAC-Ping unrestricted.');

    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.09']!(
          makeCisCtx({
            gets: { 'ip/neighbor/discovery-settings': { 'discover-interface-list': 'MGMT' } },
          }),
          metaFor('CIS-1.09')
        )
      ).reason
    ).toBe('Neighbor discovery restricted to MGMT.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.09']!(
          makeCisCtx({
            gets: { 'ip/neighbor/discovery-settings': { 'discover-interface-list': 'all' } },
          }),
          metaFor('CIS-1.09')
        )
      ).reason
    ).toBe('Neighbor discovery unrestricted.');

    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.10']!(
          makeCisCtx({ gets: { 'tool/bandwidth-server': { enabled: 'true' } } }),
          metaFor('CIS-1.10')
        )
      ).reason
    ).toBe('Bandwidth-test server is enabled.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.10']!(
          makeCisCtx({ gets: { 'tool/bandwidth-server': { enabled: 'false' } } }),
          metaFor('CIS-1.10')
        )
      ).reason
    ).toBe('Bandwidth-test server disabled.');

    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.11']!(
          makeCisCtx({ gets: { 'ip/dns': { 'allow-remote-requests': 'true' } } }),
          metaFor('CIS-1.11')
        )
      ).reason
    ).toBe('DNS allow-remote-requests is enabled.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.11']!(
          makeCisCtx({ gets: { 'ip/dns': { 'allow-remote-requests': 'false' } } }),
          metaFor('CIS-1.11')
        )
      ).reason
    ).toBe('DNS remote requests disabled.');

    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.12']!(
          makeCisCtx({ gets: { 'ip/cloud': { 'ddns-enabled': 'yes' } } }),
          metaFor('CIS-1.12')
        )
      ).reason
    ).toBe('IP Cloud DDNS is enabled or auto.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.12']!(
          makeCisCtx({ gets: { 'ip/cloud': { 'ddns-enabled': 'no' } } }),
          metaFor('CIS-1.12')
        )
      ).reason
    ).toBe('IP Cloud DDNS disabled.');

    // 1.13 CHR / unsupported / enabled / disabled
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.13']!(
          makeCisCtx({}, { isChr: true }),
          metaFor('CIS-1.13')
        )
      ).reason
    ).toBe('Automatic CHR/x86 exemption for protected-routerboot.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.13']!(
          makeCisCtx({
            optionals: { 'system/routerboard/settings': { supported: false, data: null } },
          }),
          metaFor('CIS-1.13')
        )
      ).reason
    ).toBe('RouterBOARD settings unavailable on virtual/non-RB platform.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.13']!(
          makeCisCtx({
            optionals: {
              'system/routerboard/settings': {
                supported: true,
                data: { 'protected-routerboot': 'enabled' },
              },
            },
          }),
          metaFor('CIS-1.13')
        )
      ).reason
    ).toBe('protected-routerboot enabled.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.13']!(
          makeCisCtx({
            optionals: {
              'system/routerboard/settings': {
                supported: true,
                data: { 'protected-routerboot': 'disabled' },
              },
            },
          }),
          metaFor('CIS-1.13')
        )
      ).reason
    ).toBe('protected-routerboot disabled.');

    // 1.14 NTP
    const r114Pass = await BASE_RULE_EVALUATORS['CIS-1.14']!(
      makeCisCtx({ gets: { 'system/ntp/client': { enabled: 'true', status: 'synchronized' } } }),
      metaFor('CIS-1.14')
    );
    expect(r114Pass.reason).toBe('NTP client enabled and synchronized.');
    expect(r114Pass.evidence.length).toBe(1);
    const r114Fail = await BASE_RULE_EVALUATORS['CIS-1.14']!(
      makeCisCtx({ gets: { 'system/ntp/client': { enabled: 'false', status: 'stopped' } } }),
      metaFor('CIS-1.14')
    );
    expect(r114Fail.reason).toBe('NTP client disabled or unsynchronized.');

    // 1.15 Remote Syslog
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.15']!(
          makeCisCtx({
            prints: { 'system/logging/action': [{ name: 'local', target: 'memory' }] },
          }),
          metaFor('CIS-1.15')
        )
      ).reason
    ).toBe('No valid non-loopback remote syslog target configured.');
    expect(
      (
        await BASE_RULE_EVALUATORS['CIS-1.15']!(
          makeCisCtx({
            prints: {
              'system/logging/action': [{ name: 'siem', target: 'remote', remote: '10.20.30.40' }],
              'system/logging': [{ disabled: 'false', action: 'siem', topics: 'info' }],
            },
          }),
          metaFor('CIS-1.15')
        )
      ).reason
    ).toBe(
      'Remote syslog action exists but no active /system/logging rule sends critical/error/account logs to it.'
    );
    const r115AndBug = await BASE_RULE_EVALUATORS['CIS-1.15']!(
      makeCisCtx({
        prints: {
          'system/logging/action': [{ name: 'siem', target: 'remote', remote: '10.20.30.40' }],
          'system/logging': [{ disabled: 'false', action: 'siem', topics: 'critical, error' }],
        },
      }),
      metaFor('CIS-1.15')
    );
    expect(r115AndBug.status).toBe('FAIL');
    const r115Pass = await BASE_RULE_EVALUATORS['CIS-1.15']!(
      makeCisCtx({
        prints: {
          'system/logging/action': [{ name: 'siem', target: 'remote', remote: '10.20.30.40' }],
          'system/logging': [{ disabled: 'false', action: 'siem', topics: 'critical' }],
        },
      }),
      metaFor('CIS-1.15')
    );
    expect(r115Pass.reason).toBe(
      'Remote syslog target configured and bound to security logging rule(s).'
    );
    expect(r115Pass.evidence.length).toBe(2);

    // 1.16 Input default drop (pass, shadowed, missing)
    const r116Pass = await BASE_RULE_EVALUATORS['CIS-1.16']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'input', action: 'accept', 'src-address': '10.0.0.0/24' },
            { chain: 'input', action: 'drop' },
          ],
        },
      }),
      metaFor('CIS-1.16')
    );
    expect(r116Pass.status).toBe('PASS');
    expect(r116Pass.reason).toBe('Explicit non-dynamic default input drop rule present.');
    expect(r116Pass.evidence.length).toBe(1);

    const r116Shadow = await BASE_RULE_EVALUATORS['CIS-1.16']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'input', action: 'accept' },
            { chain: 'input', action: 'drop' },
          ],
        },
      }),
      metaFor('CIS-1.16')
    );
    expect(r116Shadow.status).toBe('FAIL');
    expect(r116Shadow.reason).toBe(
      'Input default drop rule is shadowed by an earlier unscoped accept rule.'
    );

    const r116Missing = await BASE_RULE_EVALUATORS['CIS-1.16']!(
      makeCisCtx({ prints: { 'ip/firewall/filter': [] } }),
      metaFor('CIS-1.16')
    );
    expect(r116Missing.reason).toBe(
      'Missing explicit non-dynamic default drop rule in input chain.'
    );
  });

  it('verifies all ISP CIS-2.01..2.10 PASS/FAIL/WARN/NA reasons and boundaries', async () => {
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.01']!(
          makeCisCtx({ gets: { 'ip/settings': { 'rp-filter': 'strict' } } }),
          metaFor('CIS-2.01')
        )
      ).reason
    ).toBe('rp-filter=strict enabled.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.01']!(
          makeCisCtx({ gets: { 'ip/settings': { 'rp-filter': 'no' } } }),
          metaFor('CIS-2.01')
        )
      ).reason
    ).toBe('rp-filter is disabled.');

    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.02']!(
          makeCisCtx({ gets: { 'ip/settings': { 'accept-redirects': 'false' } } }),
          metaFor('CIS-2.02')
        )
      ).reason
    ).toBe('ICMP redirects disabled.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.02']!(
          makeCisCtx({ gets: { 'ip/settings': { 'accept-redirects': 'true' } } }),
          metaFor('CIS-2.02')
        )
      ).reason
    ).toBe('ICMP redirects enabled.');

    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.03']!(
          makeCisCtx({ gets: { 'ip/settings': { 'tcp-syncookies': 'true' } } }),
          metaFor('CIS-2.03')
        )
      ).reason
    ).toBe('TCP SYN cookies enabled.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.03']!(
          makeCisCtx({ gets: { 'ip/settings': { 'tcp-syncookies': 'false' } } }),
          metaFor('CIS-2.03')
        )
      ).reason
    ).toBe('TCP SYN cookies disabled.');

    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.04']!(
          makeCisCtx({
            prints: {
              'ip/firewall/raw': [
                { chain: 'prerouting', action: 'drop', 'src-address-list': 'bogons' },
              ],
            },
          }),
          metaFor('CIS-2.04')
        )
      ).reason
    ).toBe('Bogon/martian ingress drop rule found.');
    expect(
      (await ISP_RULE_EVALUATORS['CIS-2.04']!(makeCisCtx({}), metaFor('CIS-2.04'))).reason
    ).toBe('No bogon/martian ingress filtering rule found.');

    // 2.05 BGP hardening (NA, FAIL missing BFD, FAIL empty MD5, WARN missing MD5, PASS)
    expect(
      (await ISP_RULE_EVALUATORS['CIS-2.05']!(makeCisCtx({}), metaFor('CIS-2.05'))).reason
    ).toBe('No active BGP connections configured.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.05']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [{ name: 'p1', disabled: 'false', 'use-bfd': 'false' }],
            },
          }),
          metaFor('CIS-2.05')
        )
      ).reason
    ).toBe('Active BGP peer(s) missing BFD, positive prefix limit, or input filter.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.05']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [
                {
                  name: 'p1',
                  disabled: 'false',
                  'use-bfd': 'true',
                  'input.limit-process-routes-ipv4': '5000',
                  'input.filter': 'bgp-in',
                  'tcp-md5-key': '',
                },
              ],
            },
          }),
          metaFor('CIS-2.05')
        )
      ).reason
    ).toBe('Active BGP peer(s) have empty tcp-md5-key.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.05']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [
                {
                  name: 'p1',
                  disabled: 'false',
                  'use-bfd': 'true',
                  'input.limit-process-routes-ipv4': '5000',
                  'input.filter': 'bgp-in',
                },
              ],
            },
          }),
          metaFor('CIS-2.05')
        )
      ).reason
    ).toContain('INSUFFICIENT_POLICY_SENSITIVE:');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.05']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [
                {
                  name: 'p1',
                  disabled: 'false',
                  'use-bfd': 'true',
                  'input.limit-process-routes-ipv4': '5000',
                  'input.filter': 'bgp-in',
                  'tcp-md5-key': 'secret-md5',
                },
              ],
            },
          }),
          metaFor('CIS-2.05')
        )
      ).reason
    ).toBe('All active BGP connections hardened with BFD, limits, filters, and MD5.');

    // 2.06 BGP filters
    expect(
      (await ISP_RULE_EVALUATORS['CIS-2.06']!(makeCisCtx({}), metaFor('CIS-2.06'))).reason
    ).toBe('No active BGP connections configured.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.06']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [
                { name: 'p1', disabled: 'false', 'input.filter': 'in-only' },
              ],
            },
          }),
          metaFor('CIS-2.06')
        )
      ).reason
    ).toBe('1 active BGP peer(s) lack input/output route filters.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.06']!(
          makeCisCtx({
            prints: {
              'routing/bgp/connection': [
                { name: 'p1', disabled: 'false', 'input.filter': 'in', 'output.filter': 'out' },
              ],
            },
          }),
          metaFor('CIS-2.06')
        )
      ).reason
    ).toBe('All active BGP peers attach explicit input and output route filters.');

    // 2.07 OSPF
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.07']!(
          makeCisCtx({ prints: { 'routing/ospf/interface-template': [{ disabled: 'true' }] } }),
          metaFor('CIS-2.07')
        )
      ).reason
    ).toBe('No active OSPF interface templates configured.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.07']!(
          makeCisCtx({
            prints: { 'routing/ospf/interface-template': [{ disabled: 'false', auth: 'none' }] },
          }),
          metaFor('CIS-2.07')
        )
      ).reason
    ).toBe('1 OSPF interface template(s) lack cryptographic authentication.');
    expect(
      (
        await ISP_RULE_EVALUATORS['CIS-2.07']!(
          makeCisCtx({
            prints: { 'routing/ospf/interface-template': [{ disabled: 'false', auth: 'sha256' }] },
          }),
          metaFor('CIS-2.07')
        )
      ).reason
    ).toBe('All active OSPF interface templates enforce cryptographic authentication.');

    // 2.08 SNMP (disabled, enabled pass with trap-target 0.0.0.0, enabled fail with trap-target + v2)
    const r208Off = await ISP_RULE_EVALUATORS['CIS-2.08']!(
      makeCisCtx({ gets: { snmp: { enabled: 'false' } } }),
      metaFor('CIS-2.08')
    );
    expect(r208Off.reason).toBe('SNMP is disabled.');
    expect(r208Off.evidence.length).toBe(1);

    const r208Pass = await ISP_RULE_EVALUATORS['CIS-2.08']!(
      makeCisCtx({
        gets: { snmp: { enabled: 'true', 'trap-target': '0.0.0.0', 'trap-version': '3' } },
        prints: {
          'snmp/community': [
            {
              name: 'noc-ro',
              security: 'private',
              'read-access': 'true',
              'write-access': 'false',
              addresses: '10.0.0.1/32',
              'authentication-protocol': 'sha256',
              'encryption-protocol': 'aes-128',
            },
          ],
        },
      }),
      metaFor('CIS-2.08')
    );
    expect(r208Pass.status).toBe('PASS');
    expect(r208Pass.reason).toBe(
      'SNMP restricted to read-only SNMPv3 private with restricted addresses.'
    );

    const r208FailTrap = await ISP_RULE_EVALUATORS['CIS-2.08']!(
      makeCisCtx({
        gets: { snmp: { enabled: 'true', 'trap-target': '10.0.0.5', 'trap-version': '2' } },
        prints: {
          'snmp/community': [
            {
              name: 'noc-ro',
              security: 'private',
              'read-access': 'true',
              'write-access': 'false',
              addresses: '10.0.0.1/32',
              'authentication-protocol': 'sha256',
              'encryption-protocol': 'aes-128',
            },
          ],
        },
      }),
      metaFor('CIS-2.08')
    );
    expect(r208FailTrap.status).toBe('FAIL');
    expect(r208FailTrap.reason).toBe(
      'SNMP enabled without strict read-only SNMPv3 authPriv and restricted addresses.'
    );

    // 2.09 Control-plane rate-limit / MGMT isolation
    const r209Pass = await ISP_RULE_EVALUATORS['CIS-2.09']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'input', action: 'accept', 'dst-limit': '10,20,src-address' },
          ],
        },
      }),
      metaFor('CIS-2.09')
    );
    expect(r209Pass.reason).toBe('Control-plane input rate-limiting or MGMT isolation present.');
    expect(r209Pass.evidence.length).toBe(1);
    expect(
      (await ISP_RULE_EVALUATORS['CIS-2.09']!(makeCisCtx({}), metaFor('CIS-2.09'))).reason
    ).toBe('No control-plane rate-limiting or management isolation rule detected.');

    // 2.10 Proxy/SOCKS/UPnP/RoMON
    const r210Fail = await ISP_RULE_EVALUATORS['CIS-2.10']!(
      makeCisCtx({
        gets: {
          'ip/proxy': { enabled: 'false' },
          'ip/socks': { enabled: 'false' },
          'ip/upnp': { enabled: 'false' },
          'tool/romon': { enabled: 'true' },
        },
      }),
      metaFor('CIS-2.10')
    );
    expect(r210Fail.reason).toBe('One or more of proxy/socks/upnp/romon is enabled.');
    expect(Object.keys(r210Fail.evidence[0] ?? {})).toEqual(['proxy', 'socks', 'upnp', 'romon']);
    const r210Pass = await ISP_RULE_EVALUATORS['CIS-2.10']!(
      makeCisCtx({
        gets: {
          'ip/proxy': { enabled: 'false' },
          'ip/socks': { enabled: 'false' },
          'ip/upnp': { enabled: 'false' },
          'tool/romon': { enabled: 'false' },
        },
      }),
      metaFor('CIS-2.10')
    );
    expect(r210Pass.reason).toBe('Proxy, SOCKS, UPnP, and RoMON disabled.');
  });

  it('verifies all Corp CIS-3.01..3.10 PASS/FAIL/NA reasons including legacy wireless & forward invalid drop', async () => {
    // 3.01, 3.02, 3.03
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.01']!(
          makeCisCtx({ gets: { 'ip/smb': { enabled: 'yes' } } }),
          metaFor('CIS-3.01')
        )
      ).reason
    ).toBe('SMB is enabled or auto.');
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.01']!(
          makeCisCtx({ gets: { 'ip/smb': { enabled: 'no' } } }),
          metaFor('CIS-3.01')
        )
      ).reason
    ).toBe('SMB disabled.');

    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.02']!(
          makeCisCtx({ gets: { 'ip/upnp': { enabled: 'true' } } }),
          metaFor('CIS-3.02')
        )
      ).reason
    ).toBe('UPnP is enabled.');
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.02']!(
          makeCisCtx({ gets: { 'ip/upnp': { enabled: 'false' } } }),
          metaFor('CIS-3.02')
        )
      ).reason
    ).toBe('UPnP disabled.');

    const r303Fail = await CORP_RULE_EVALUATORS['CIS-3.03']!(
      makeCisCtx({ gets: { 'ip/proxy': { enabled: 'false' }, 'ip/socks': { enabled: 'true' } } }),
      metaFor('CIS-3.03')
    );
    expect(r303Fail.reason).toBe('Proxy or SOCKS enabled.');
    expect(Object.keys(r303Fail.evidence[0] ?? {})).toEqual(['proxy', 'socks']);
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.03']!(
          makeCisCtx({
            gets: { 'ip/proxy': { enabled: 'false' }, 'ip/socks': { enabled: 'false' } },
          }),
          metaFor('CIS-3.03')
        )
      ).reason
    ).toBe('Proxy and SOCKS disabled.');

    // 3.04 & 3.05: No Wi-Fi (NA), Legacy wireless PASS & FAIL
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.04']!(makeCisCtx({}), metaFor('CIS-3.04'))).reason
    ).toBe('No Wi-Fi hardware/interfaces present.');
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.05']!(makeCisCtx({}), metaFor('CIS-3.05'))).reason
    ).toBe('No Wi-Fi hardware/interfaces present.');

    const legacyPassCtx = makeCisCtx({
      optionals: {
        'interface/wifi': { supported: false, data: null },
        'interface/wireless': {
          supported: true,
          data: [
            {
              name: 'wlan1',
              disabled: 'false',
              'wps-mode': 'disabled',
              'security-profile': 'corp',
            },
          ],
        },
        'interface/wireless/security-profiles': {
          supported: true,
          data: [
            {
              name: 'corp',
              'authentication-types': 'wpa2-psk',
              'management-protection': 'required',
            },
          ],
        },
      },
    });
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.04']!(legacyPassCtx, metaFor('CIS-3.04'))).reason
    ).toBe('Active Wi-Fi interfaces enforce WPA3/WPA2 with WPS disabled.');
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.05']!(legacyPassCtx, metaFor('CIS-3.05'))).reason
    ).toBe('Wi-Fi management protection enabled and FT caching disabled.');

    const wifiFailCtx = makeCisCtx({
      optionals: {
        'interface/wifi': {
          supported: true,
          data: [
            {
              name: 'wifi1',
              disabled: 'false',
              'security.authentication-types': 'wpa-psk',
              'security.wps': 'push-button',
              'security.management-protection': 'required',
              'security.ft': 'true',
            },
          ],
        },
      },
    });
    expect((await CORP_RULE_EVALUATORS['CIS-3.04']!(wifiFailCtx, metaFor('CIS-3.04'))).reason).toBe(
      'Active Wi-Fi interface lacks strict WPA2/WPA3-only auth or leaves WPS enabled.'
    );
    expect((await CORP_RULE_EVALUATORS['CIS-3.05']!(wifiFailCtx, metaFor('CIS-3.05'))).reason).toBe(
      'Wi-Fi interface missing management-protection or enables FT/PMKID caching.'
    );

    // 3.06 PoE
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.06']!(makeCisCtx({}), metaFor('CIS-3.06'))).reason
    ).toBe('No PoE-out ports supported on this hardware.');
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.06']!(
          makeCisCtx({
            optionals: {
              'interface/ethernet/poe': {
                supported: true,
                data: [{ name: 'e1', 'poe-out': 'forced-on' }],
              },
            },
          }),
          metaFor('CIS-3.06')
        )
      ).reason
    ).toBe('1 PoE port(s) configured with unsafe forced-on mode.');
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.06']!(
          makeCisCtx({
            optionals: {
              'interface/ethernet/poe': {
                supported: true,
                data: [{ name: 'e1', 'poe-out': 'auto-on' }],
              },
            },
          }),
          metaFor('CIS-3.06')
        )
      ).reason
    ).toBe('No PoE ports use unsafe forced-on mode.');

    // 3.07 & 3.08 Bridges
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.07']!(makeCisCtx({}), metaFor('CIS-3.07'))).reason
    ).toBe('No active L2 bridges configured.');
    expect(
      (await CORP_RULE_EVALUATORS['CIS-3.08']!(makeCisCtx({}), metaFor('CIS-3.08'))).reason
    ).toBe('No active L2 bridges configured.');
    const badBridge = makeCisCtx({
      prints: {
        'interface/bridge': [
          { name: 'br0', disabled: 'false', 'vlan-filtering': 'false', 'dhcp-snooping': 'false' },
        ],
      },
    });
    expect((await CORP_RULE_EVALUATORS['CIS-3.07']!(badBridge, metaFor('CIS-3.07'))).reason).toBe(
      '1 active bridge(s) lack vlan-filtering=yes.'
    );
    expect((await CORP_RULE_EVALUATORS['CIS-3.08']!(badBridge, metaFor('CIS-3.08'))).reason).toBe(
      '1 active bridge(s) lack dhcp-snooping=yes.'
    );
    const goodBridge = makeCisCtx({
      prints: {
        'interface/bridge': [
          { name: 'br0', disabled: 'false', 'vlan-filtering': 'true', 'dhcp-snooping': 'true' },
        ],
      },
    });
    expect((await CORP_RULE_EVALUATORS['CIS-3.07']!(goodBridge, metaFor('CIS-3.07'))).reason).toBe(
      'All active L2 bridges enforce vlan-filtering=yes.'
    );
    expect((await CORP_RULE_EVALUATORS['CIS-3.08']!(goodBridge, metaFor('CIS-3.08'))).reason).toBe(
      'All active bridges enable dhcp-snooping=yes.'
    );

    // 3.09 Unused Ethernet
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.09']!(
          makeCisCtx({
            prints: {
              'interface/ethernet': [{ name: 'ether5', disabled: 'false', running: 'false' }],
            },
          }),
          metaFor('CIS-3.09')
        )
      ).reason
    ).toBe('1 non-running Ethernet port(s) remain administratively enabled.');
    expect(
      (
        await CORP_RULE_EVALUATORS['CIS-3.09']!(
          makeCisCtx({
            prints: {
              'interface/ethernet': [{ name: 'ether5', disabled: 'true', running: 'false' }],
            },
          }),
          metaFor('CIS-3.09')
        )
      ).reason
    ).toBe('All unused Ethernet ports are administratively disabled.');

    // 3.10 Forward invalid drop (PASS, shadowed, missing)
    const r310Pass = await CORP_RULE_EVALUATORS['CIS-3.10']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'forward', action: 'drop', 'connection-state': 'invalid' },
          ],
        },
      }),
      metaFor('CIS-3.10')
    );
    expect(r310Pass.reason).toBe('Non-dynamic forward chain invalid packet drop rule present.');
    expect(r310Pass.evidence.length).toBe(1);

    const r310Shadow = await CORP_RULE_EVALUATORS['CIS-3.10']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'forward', action: 'accept' },
            { chain: 'forward', action: 'drop', 'connection-state': 'invalid' },
          ],
        },
      }),
      metaFor('CIS-3.10')
    );
    expect(r310Shadow.reason).toBe(
      'Forward invalid drop rule is shadowed by an earlier unscoped accept rule.'
    );

    const r310Missing = await CORP_RULE_EVALUATORS['CIS-3.10']!(
      makeCisCtx({
        prints: {
          'ip/firewall/filter': [
            { chain: 'forward', action: 'accept', 'src-address': '10.0.0.0/24' },
          ],
        },
      }),
      metaFor('CIS-3.10')
    );
    expect(r310Missing.reason).toBe(
      'Missing non-dynamic forward chain rule dropping connection-state=invalid.'
    );
    expect(r310Missing.evidence.length).toBe(1);
  });
});

describe('Mutation kill pass: changeBlueprints validators & exact error diagnostics', () => {
  it('enforces strict IP/CIDR/hostname/key/syslog boundaries and compiles all optional blueprint fields', () => {
    const err = new ChangeBlueprintError('CODE', 'msg');
    expect(err.name).toBe('ChangeBlueprintError');

    expect(isValidStrictIpv4('192.0.2.1')).toBe(true);
    expect(isValidStrictIpv4(' 192.0.2.1')).toBe(false);
    expect(isValidStrictIp('2001:db8::1')).toBe(true);
    expect(isValidStrictIp('2001:db8::1 ')).toBe(false);
    expect(isValidStrictCidr('10.0.0.0/0', 4)).toBe(true);
    expect(isValidStrictCidr('10.0.0.1', 4)).toBe(false);
    expect(isValidStrictCidr('10.0.0.1', 4, false)).toBe(true);
    expect(isValidStrictCidr('10.0.0.1/abc', 4)).toBe(false);
    expect(isValidStrictCidr('2001:db8::/64', 6)).toBe(true);
    expect(isValidMacAddress('AA:BB:CC:DD:EE:FF')).toBe(true);
    expect(isValidMacAddress('AA:BB:CC:DD:EE:FF\n')).toBe(false);
    const validKey = Buffer.alloc(32, 7).toString('base64');
    expect(isValidWireGuardKey(validKey)).toBe(true);
    expect(isValidWireGuardKey('not-a-key')).toBe(false);
    expect(isValidHostname('a')).toBe(true);
    expect(isValidHostname('a'.repeat(63))).toBe(true);
    expect(isValidHostname('a'.repeat(64))).toBe(false);
    expect(isValidNonLoopbackSyslogTarget(' 10.20.30.40 ')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('10.20.30.40')).toBe(true);
    expect(isValidNonLoopbackSyslogTarget('::ffff:127.0.0.1')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('LOCALHOST')).toBe(false);
    expect(isValidNonLoopbackSyslogTarget('0.0.0.0')).toBe(false);

    // Optional fields compilation checks
    const vlan = compileChangeBlueprint('vlan_interface_provision', {
      name: 'vlan100',
      vlan_id: 100,
      interface: 'bridge',
      mtu: 1500,
      disabled: true,
      comment: 'corp',
    });
    expect(vlan.steps[0]?.payload).toMatchObject({
      mtu: '1500',
      disabled: 'true',
      comment: 'corp',
    });

    const nat = compileChangeBlueprint('nat_port_forward', {
      protocol: 'tcp',
      dst_port: '1-65535',
      to_addresses: '10.0.0.10',
      to_ports: '443',
      in_interface_list: 'WAN',
      dst_address: '198.51.100.1',
      src_address: '203.0.113.0/24',
      src_address_list: 'TRUSTED',
      disabled: false,
      comment: 'https',
      place_before: '*1',
    });
    expect(nat.steps[0]?.rosPath).toBe('ip/firewall/nat/add');
    expect(nat.steps[0]?.httpMethod).toBe('POST');
    expect(nat.steps[0]?.payload).toMatchObject({
      'in-interface-list': 'WAN',
      'dst-address': '198.51.100.1',
      'src-address': '203.0.113.0/24',
      'src-address-list': 'TRUSTED',
      disabled: 'false',
      comment: 'https',
      'place-before': '*1',
    });

    const natPut = compileChangeBlueprint('nat_port_forward', {
      protocol: 'tcp',
      dst_port: '80',
      to_addresses: '10.0.0.10',
      to_ports: '8080',
    });
    expect(natPut.steps[0]?.rosPath).toBe('ip/firewall/nat');
    expect(natPut.steps[0]?.httpMethod).toBe('PUT');

    const dhcp = compileChangeBlueprint('dhcp_static_lease', {
      address: '10.0.0.50',
      mac_address: 'AA:BB:CC:DD:EE:FF',
      disabled: true,
      comment: 'printer',
    });
    expect(dhcp.steps[0]?.rosPath).toBe('ip/dhcp-server/lease');
    expect(dhcp.steps[0]?.payload).toMatchObject({ disabled: 'true', comment: 'printer' });

    const siem = compileChangeBlueprint('remote_syslog_siem', {
      action_name: 'siem1',
      remote_address: '10.20.30.40',
      remote_port: 514,
      topics: ['critical', 'error'],
    });
    expect(siem.steps[1]?.payload['disabled']).toBe('false');

    // Exact error messages
    const expectBpErr = (name: string, params: Record<string, unknown>, needle: string): void => {
      try {
        compileChangeBlueprint(name, params);
        throw new Error(`Expected ChangeBlueprintError for ${name}`);
      } catch (e) {
        expect(e).toBeInstanceOf(ChangeBlueprintError);
        const be = e as ChangeBlueprintError;
        expect(be.code).toMatch(/INVALID_BLUEPRINT_PARAMS|UNKNOWN_BLUEPRINT/);
        expect(be.message).toContain(needle);
      }
    };
    expectBpErr('unknown_bp', {}, "Unknown change blueprint 'unknown_bp'. Supported blueprints:");
    expectBpErr(
      'firewall_address_list_entry',
      { action: 'remove', ip_version: 'ipv4' },
      'firewall_address_list_entry requires item_id when action="remove".'
    );
    expectBpErr(
      'firewall_address_list_entry',
      { action: 'remove', ip_version: 'ipv4', item_id: '*1', address: '1.2.3.4' },
      'firewall_address_list_entry forbids add-only fields'
    );
    expectBpErr(
      'firewall_address_list_entry',
      { action: 'add', ip_version: 'ipv4', address: '1.2.3.4' },
      'firewall_address_list_entry requires list when action="add".'
    );
    expectBpErr(
      'firewall_address_list_entry',
      { action: 'add', ip_version: 'ipv6', list: 'BLK', address: '1.2.3.4' },
      'firewall_address_list_entry requires a valid IPV6 address or CIDR.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'A', address: '2001:db8::1' },
      'dns_static_record type="A" requires a strict IPv4 address.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'A', address: '10.0.0.1', text: 'bad' },
      'dns_static_record type="A" forbids cname and text fields.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'AAAA', address: '10.0.0.1' },
      'dns_static_record type="AAAA" requires a strict IPv6 address.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'AAAA', address: '2001:db8::1', cname: 'b.example.com' },
      'dns_static_record type="AAAA" forbids cname and text fields.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'CNAME' },
      'dns_static_record type="CNAME" requires cname target hostname.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'CNAME', cname: 'b.example.com', address: '10.0.0.1' },
      'dns_static_record type="CNAME" forbids address and text fields.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'TXT' },
      'dns_static_record type="TXT" requires text value.'
    );
    expectBpErr(
      'dns_static_record',
      { name: 'a.example.com', type: 'TXT', text: 'v=spf1', cname: 'b.example.com' },
      'dns_static_record type="TXT" forbids address and cname fields.'
    );
  });
});

describe('Mutation kill pass: diagnostics health.ts & sfp.ts boundaries', () => {
  it('verifies getRouterHealth resource/routerboard/health fields and fallbacks', async () => {
    const optionalCalls: string[] = [];
    const client = makeFakeClient({
      optionalCalls,
      gets: {
        'system/identity': { name: 'edge-hq' },
        'system/resource': {
          uptime: '',
          version: '7.20.8',
          'architecture-name': 'arm64',
          'board-name': 'CCR2116',
          'cpu-load': '12',
          'cpu-count': '16',
          'total-memory': '1000',
          'free-memory': '500',
          'total-hdd-space': '4096',
          'free-hdd-space': '2048',
        },
      },
      optionals: {
        'system/health': { supported: true, data: [{ name: 'temperature', value: '42' }] },
        'system/routerboard': { supported: true, data: { model: 'CCR2116-12G-4S+' } },
      },
    });
    const report = await getRouterHealth(client);
    expect(optionalCalls).toContain('system/routerboard');
    expect(report.uptime).toBe('0s');
    expect(report.routeros_version).toBe('7.20.8');
    expect(report.architecture).toBe('arm64');
    expect(report.board_name).toBe('CCR2116');
    expect(report.hdd).toEqual({ total_bytes: 4096, free_bytes: 2048 });
    expect(report.sensors.supported).toBe(true);
    expect(report.routerboard.supported).toBe(true);
    if (report.routerboard.supported) {
      expect(report.routerboard.data).toEqual({ model: 'CCR2116-12G-4S+' });
    }

    const unsupportedReport = await getRouterHealth(
      makeFakeClient({
        gets: { 'system/identity': { name: 'chr' }, 'system/resource': {} },
        optionals: {
          'system/health': { supported: true, data: 'not-array' },
          'system/routerboard': { supported: true, data: null },
        },
      })
    );
    expect(unsupportedReport.sensors.supported).toBe(true);
    if (unsupportedReport.sensors.supported) {
      expect(unsupportedReport.sensors.data).toEqual([]);
    }
    expect(unsupportedReport.routerboard.supported).toBe(true);
    if (unsupportedReport.routerboard.supported) {
      expect(unsupportedReport.routerboard.data).toEqual({});
    }
  });

  it('verifies SFP optical semaphore boundaries, multi-lane tie-breaking, DAC, and monitor errors', async () => {
    expect(classifyOpticalSemaphore(null)).toBe('NO_SIGNAL');
    expect(classifyOpticalSemaphore(-30)).toBe('NO_SIGNAL');
    expect(classifyOpticalSemaphore(-29.9)).toBe('CRITICAL');
    expect(classifyOpticalSemaphore(-24.1)).toBe('CRITICAL');
    expect(classifyOpticalSemaphore(-24)).toBe('WARNING');
    expect(classifyOpticalSemaphore(-18.1)).toBe('WARNING');
    expect(classifyOpticalSemaphore(-18)).toBe('OPTIMAL');
    expect(classifyOpticalSemaphore(-3)).toBe('OPTIMAL');
    expect(classifyOpticalSemaphore(-2.9)).toBe('WARNING');
    expect(classifyOpticalSemaphore(-1)).toBe('WARNING');
    expect(classifyOpticalSemaphore(-0.9)).toBe('CRITICAL');

    const printCalls: Array<{ rosPath: string; opts: unknown }> = [];
    const postCalls: Array<{ rosPath: string; body: unknown }> = [];
    const client = makeFakeClient({
      printCalls,
      postCalls,
      prints: {
        'interface/ethernet': [
          { name: 'uplink-1', 'default-name': 'qsfp28-1-1' },
          { name: 'combo1', 'default-name': 'combo1' },
          { name: 'sfp-err', 'default-name': 'sfp-err' },
          { name: 'sfp-empty', 'default-name': 'sfp-empty' },
          { name: 'ether1', 'default-name': 'ether1' },
        ],
      },
      postHandler: (_rosPath, body) => {
        const iface = (body as { numbers: string }).numbers;
        if (iface === 'uplink-1') {
          return [
            {
              status: 'link-ok',
              'sfp-rx-power': '-5.0,-22.0,-20.0',
              'sfp-tx-power': '-2.0,-3.0',
              'sfp-temperature': '41',
              'sfp-supply-voltage': '3.31',
            },
          ];
        }
        if (iface === 'combo1') {
          return [{ status: 123, 'sfp-module-present': 'true' }];
        }
        if (iface === 'sfp-empty') {
          return [];
        }
        throw new MikrotikRestError({ message: 'timeout', code: 'ETIMEDOUT', routerId: 'r1' });
      },
    });

    const ddm = await checkSfpOpticalDdm(client);
    expect(printCalls[0]?.opts).toEqual({ proplist: ['name', 'default-name'] });
    expect(postCalls.map((c) => c.body)).toContainEqual({ numbers: 'uplink-1', once: '' });
    expect(ddm.inspected_count).toBe(4);

    const qsfp = ddm.readings.find((r) => r.interface_name === 'uplink-1');
    expect(qsfp?.semaphore).toBe('WARNING');
    expect(qsfp?.rx_power_dbm).toBe(-22);
    expect(qsfp?.lanes_rx_power_dbm).toEqual([-5, -22, -20]);
    expect(qsfp?.lanes_tx_power_dbm).toEqual([-2, -3]);
    expect(qsfp?.temperature_c).toBe(41);
    expect(qsfp?.supply_voltage_v).toBe(3.31);

    const dac = ddm.readings.find((r) => r.interface_name === 'combo1');
    expect(dac?.status).toBe('unknown');
    expect(dac?.reason).toBe('COPPER_DAC_OR_NO_DDM');

    const empty = ddm.readings.find((r) => r.interface_name === 'sfp-empty');
    expect(empty?.status).toBe('no-data');
    expect(empty?.module_present).toBe(false);
    expect(empty?.semaphore).toBe('NO_SIGNAL');
    expect(empty?.reason).toBe('UNSUPPORTED_ON_HARDWARE');

    const errRead = ddm.readings.find((r) => r.interface_name === 'sfp-err');
    expect(errRead?.status).toBe('error');
    expect(errRead?.reason).toBe('MONITOR_TIMEOUT_OR_ERROR');
  });
});
