// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SKILL_FOLDER_NAME, runInstallSkillCli } from '../../src/cli/installSkill.js';
import { MCP_SERVER_KEY, runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import {
  KILO_CODE_GLOBAL_REL,
  resolveActiveJsonClientRelPath,
  resolveVsCodeRel,
  resolveZedRel,
} from '../../src/utils/ideConfigPaths.js';
import { parseJsoncObject, stripJsoncComments } from '../../src/utils/jsonc.js';

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Task 10: JSONC State-Machine Parser (Review Focus #3), IDE Installers & install-skill Guard', () => {
  it('Review Focus #3: strips // and /* */ comments and trailing commas while preserving URLs and escaped quotes inside strings', () => {
    const rawJsonc = [
      '{',
      '  // Leading single-line comment',
      '  "url": "https://router.local:8443/rest", // trailing comment after URL',
      '  "escaped": "a\\"//b/*not-comment*/",',
      '  "keep_comma_in_str": "hello, }",',
      '  /* Multi-line block comment',
      '     containing "fake": 123 and // slashes */',
      '  "nested": {',
      '    "list": [1, 2, 3,],',
      '  },',
      '}',
    ].join('\n');

    const cleaned = stripJsoncComments(rawJsonc);
    expect(cleaned).not.toContain('Leading single-line comment');
    expect(cleaned).not.toContain('Multi-line block comment');

    const parsed = parseJsoncObject(rawJsonc, 'test.jsonc');
    expect(parsed.url).toBe('https://router.local:8443/rest');
    expect(parsed.escaped).toBe('a"//b/*not-comment*/');
    expect(parsed.keep_comma_in_str).toBe('hello, }');
    expect((parsed.nested as { list: number[] }).list).toEqual([1, 2, 3]);

    expect(() => parseJsoncObject('[1, 2]', 'array.jsonc')).toThrow(/top-level object/i);
    expect(() => parseJsoncObject('{ bad json', 'broken.jsonc')).toThrow(/Invalid JSONC/i);
  });

  it('merges and uninstalls zed settings.json and kilo.jsonc preserving URLs and escaped strings without corruption', () => {
    const home = makeTempDir('jsonc-ide-home-');
    const zedPath = path.join(home, resolveZedRel('linux'));
    const kiloPath = path.join(home, KILO_CODE_GLOBAL_REL);
    fs.mkdirSync(path.dirname(zedPath), { recursive: true });
    fs.mkdirSync(path.dirname(kiloPath), { recursive: true });

    const zedRaw = [
      '{',
      '  // Zed user settings with URL and block comment',
      '  "api_url": "https://router.local:8443/rest",',
      '  "escaped": "a\\"//b",',
      '  /* existing context servers */',
      '  "context_servers": {',
      '    "other": { "url": "https://example.invalid/mcp", },',
      '  },',
      '}',
    ].join('\n');
    const kiloRaw = [
      '{',
      '  // Kilo JSONC config',
      '  "endpoint": "https://router.local:8443/rest",',
      '  "escaped": "a\\"//b",',
      '  "mcpServers": {',
      '    "existing": { "command": "echo", "args": ["ok"], },',
      '  },',
      '}',
    ].join('\n');
    fs.writeFileSync(zedPath, zedRaw, { mode: 0o600 });
    fs.writeFileSync(kiloPath, kiloRaw, { mode: 0o600 });

    // Fallback resolves kilo-code to global kilo.jsonc when VS Code storage file is absent
    expect(resolveActiveJsonClientRelPath('kilo-code', home, 'linux')).toBe(KILO_CODE_GLOBAL_REL);

    const zedInst = runMcpConfigCli(['--client', 'zed', '--install', '--json'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(zedInst.exitCode).toBe(0);
    const zedAfter = JSON.parse(fs.readFileSync(zedPath, 'utf8')) as Record<string, unknown>;
    expect(zedAfter.api_url).toBe('https://router.local:8443/rest');
    expect(zedAfter.escaped).toBe('a"//b');
    expect((zedAfter.context_servers as Record<string, unknown>)[MCP_SERVER_KEY]).toBeDefined();
    expect(fs.existsSync(`${zedPath}.bak`)).toBe(true);

    const kiloInst = runMcpConfigCli(['--client', 'kilo-code', '--install', '--json'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(kiloInst.exitCode).toBe(0);
    const kiloAfter = JSON.parse(fs.readFileSync(kiloPath, 'utf8')) as Record<string, unknown>;
    expect(kiloAfter.endpoint).toBe('https://router.local:8443/rest');
    expect(kiloAfter.escaped).toBe('a"//b');
    expect((kiloAfter.mcpServers as Record<string, unknown>)[MCP_SERVER_KEY]).toBeDefined();

    // Rewrite zed with JSONC comments + our entry and test uninstall JSONC parsing
    fs.writeFileSync(
      zedPath,
      `{\n  // comment\n  "api_url": "https://router.local:8443/rest",\n  "context_servers": {\n    "${MCP_SERVER_KEY}": { "command": "npx" },\n    "other": { "url": "https://example.invalid/mcp", },\n  },\n}\n`,
      { mode: 0o600 }
    );
    const unZed = runUninstallCli(['--scope', 'global', '--client', 'zed'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(unZed.exitCode).toBe(0);
    const zedClean = JSON.parse(fs.readFileSync(zedPath, 'utf8')) as Record<string, unknown>;
    expect(zedClean.api_url).toBe('https://router.local:8443/rest');
    expect((zedClean.context_servers as Record<string, unknown>)[MCP_SERVER_KEY]).toBeUndefined();
    expect((zedClean.context_servers as Record<string, unknown>).other).toBeDefined();
  });

  it('performs real 0600 + .bak file install and uninstall round-trips for vscode, claude-code, and gemini-cli', () => {
    const home = makeTempDir('cli-clients-home-');
    const vscodePath = path.join(home, resolveVsCodeRel('linux'));
    const claudePath = path.join(home, '.claude.json');
    const geminiPath = path.join(home, '.gemini', 'settings.json');

    // Seed pre-existing files so .bak creation and surgical merge are both verified
    fs.mkdirSync(path.dirname(vscodePath), { recursive: true });
    fs.mkdirSync(path.dirname(geminiPath), { recursive: true });
    fs.writeFileSync(vscodePath, JSON.stringify({ servers: { other: { command: 'echo' } } }), {
      mode: 0o600,
    });
    fs.writeFileSync(claudePath, JSON.stringify({ theme: 'dark', mcpServers: {} }), {
      mode: 0o600,
    });
    fs.writeFileSync(geminiPath, JSON.stringify({ selectedAuthType: 'oauth', mcpServers: {} }), {
      mode: 0o600,
    });

    for (const client of ['vscode', 'claude-code', 'gemini-cli'] as const) {
      const res = runMcpConfigCli(['--client', client, '--install', '--json'], {
        homeDir: home,
        platform: 'linux',
      });
      expect(res.exitCode).toBe(0);
      const parsed = JSON.parse(res.output) as {
        results: { status: string; target_path: string; backup_path: string }[];
      };
      expect(parsed.results[0]?.status).toBe('installed');
      expect(parsed.results[0]?.backup_path).toBe(`${parsed.results[0]?.target_path}.bak`);
      expect(fs.statSync(parsed.results[0]!.target_path).mode & 0o777).toBe(0o600);
    }

    const vsJson = JSON.parse(fs.readFileSync(vscodePath, 'utf8')) as {
      servers: Record<string, unknown>;
    };
    expect(vsJson.servers[MCP_SERVER_KEY]).toBeDefined();
    expect(vsJson.servers.other).toBeDefined();

    const clJson = JSON.parse(fs.readFileSync(claudePath, 'utf8')) as {
      theme: string;
      mcpServers: Record<string, unknown>;
    };
    expect(clJson.theme).toBe('dark');
    expect(clJson.mcpServers[MCP_SERVER_KEY]).toBeDefined();

    const gmJson = JSON.parse(fs.readFileSync(geminiPath, 'utf8')) as {
      selectedAuthType: string;
      mcpServers: Record<string, unknown>;
    };
    expect(gmJson.selectedAuthType).toBe('oauth');
    expect(gmJson.mcpServers[MCP_SERVER_KEY]).toBeDefined();

    // Uninstall cleans all 3 while preserving unrelated keys
    for (const client of ['vscode', 'claude-code', 'gemini-cli'] as const) {
      const un = runUninstallCli(['--scope', 'global', '--client', client], {
        homeDir: home,
        platform: 'linux',
      });
      expect(un.exitCode).toBe(0);
    }
    expect(
      (JSON.parse(fs.readFileSync(vscodePath, 'utf8')) as { servers: Record<string, unknown> })
        .servers[MCP_SERVER_KEY]
    ).toBeUndefined();
    expect(
      (JSON.parse(fs.readFileSync(claudePath, 'utf8')) as { mcpServers: Record<string, unknown> })
        .mcpServers[MCP_SERVER_KEY]
    ).toBeUndefined();
    expect(
      (JSON.parse(fs.readFileSync(geminiPath, 'utf8')) as { mcpServers: Record<string, unknown> })
        .mcpServers[MCP_SERVER_KEY]
    ).toBeUndefined();
  });

  it('rejects unknown bare install-skill target tokens with Levenshtein suggestion while allowing explicit custom paths and .gemini/antigravity auto-detection', () => {
    const home = makeTempDir('skill-guard-home-');
    const cwd = makeTempDir('skill-guard-cwd-');

    const typo = runInstallSkillCli(['--target', 'cursr'], { homeDir: home, cwd });
    expect(typo.exitCode).toBe(1);
    expect(typo.output).toContain("Did you mean 'cursor'?");
    expect(fs.existsSync(path.join(cwd, 'cursr'))).toBe(false);

    // Explicit relative/tilde paths continue to work
    const relCustom = runInstallSkillCli(['--target', './my-custom-skills'], {
      homeDir: home,
      cwd,
    });
    expect(relCustom.exitCode).toBe(0);
    expect(fs.existsSync(path.join(cwd, 'my-custom-skills', SKILL_FOLDER_NAME, 'SKILL.md'))).toBe(
      true
    );

    // Auto-detects antigravity when .gemini/antigravity exists even without .gemini/config
    fs.mkdirSync(path.join(home, '.gemini', 'antigravity'), { recursive: true });
    const auto = runInstallSkillCli(['--target', 'auto', '--dry-run', '--json'], {
      homeDir: home,
      cwd,
    });
    expect(auto.exitCode).toBe(0);
    const parsed = JSON.parse(auto.output) as { installed: { target: string }[] };
    expect(parsed.installed.some((item) => item.target === 'antigravity')).toBe(true);
  });
});
