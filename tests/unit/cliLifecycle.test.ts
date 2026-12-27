// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseServeArgs, runCli } from '../../src/cli.js';
import { renderMainHelpText, suggestClosestToken } from '../../src/cli/commandCatalog.js';
import { runCompletionCli } from '../../src/cli/completion.js';
import { detectBinaryOrigin, runDoctorCli } from '../../src/cli/doctor.js';
import { runInitInventoryCli } from '../../src/cli/initInventory.js';
import {
  SKILL_FOLDER_NAME,
  SKILL_VERSION_STAMP_FILE,
  runInstallSkillCli,
} from '../../src/cli/installSkill.js';
import { MCP_SERVER_KEY, runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/utils/version.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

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

describe('CLI Lifecycle Subcommands & QA-CLI-TTY-01', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'doctor-router' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  it('enforces QA-CLI-TTY-01 anti-hang on TTY, --version, --help, typo suggestions, and serve arg parsing', async () => {
    const ttyRes = await runCli([], { isTTY: true });
    expect(ttyRes?.exitCode).toBe(0);
    expect(ttyRes?.output).toContain(PACKAGE_NAME);

    expect((await runCli(['--version']))?.output.trim()).toBe(PACKAGE_VERSION);
    expect((await runCli(['--help']))?.output).toBe(renderMainHelpText());

    const typo = await runCli(['doctr']);
    expect(typo?.exitCode).toBe(1);
    expect(typo?.output).toContain("Did you mean 'doctor'");
    expect(suggestClosestToken('mcp-confg', ['mcp-config', 'doctor'])).toBe('mcp-config');

    expect(
      parseServeArgs(['--transport', 'http', '--port', '3456', '--read-only', '--stdio'])
    ).toEqual({
      transport: 'http',
      port: 3456,
      readOnly: true,
      explicitStdio: true,
    });
    expect(() => parseServeArgs(['--transport', 'grpc'])).toThrow();
    expect(() => parseServeArgs(['--unknown-flag'])).toThrow();
    expect((await runCli(['serve', '--help']))?.exitCode).toBe(0);
  });

  it('generates 0600 YAML and JSON inventory templates with init-inventory', () => {
    const home = makeTempDir('mcp-init-home-');
    const cwd = makeTempDir('mcp-init-cwd-');
    const yamlOut = path.join(cwd, 'routers.yaml');
    const res1 = runInitInventoryCli(['--output', yamlOut], { homeDir: home, cwd });
    expect(res1.exitCode).toBe(0);
    expect(fs.statSync(yamlOut).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(yamlOut, 'utf8')).toContain('password_env');
    expect(fs.readFileSync(yamlOut, 'utf8')).toContain('allow_writes: false');

    // Without --force fails
    expect(runInitInventoryCli(['--output', yamlOut], { homeDir: home, cwd }).exitCode).toBe(1);
    // With --force succeeds
    expect(
      runInitInventoryCli(['--output', yamlOut, '--force'], { homeDir: home, cwd }).exitCode
    ).toBe(0);

    // JSON template
    const jsonOut = path.join(cwd, 'routers.json');
    expect(runInitInventoryCli(['-o', jsonOut], { homeDir: home, cwd }).exitCode).toBe(0);
    expect(JSON.parse(fs.readFileSync(jsonOut, 'utf8')).routers).toHaveLength(1);
    expect(runInitInventoryCli(['--help']).exitCode).toBe(0);
    expect(runInitInventoryCli(['--bad-opt']).exitCode).toBe(1);
  });

  it('installs bundled SKILL.md with version stamp across auto/workspace/custom targets and respects --dry-run', () => {
    const home = makeTempDir('mcp-skill-home-');
    const cwd = makeTempDir('mcp-skill-cwd-');
    fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });

    const dry = runInstallSkillCli(['--target', 'auto', '--dry-run', '--json'], {
      homeDir: home,
      cwd,
    });
    expect(dry.exitCode).toBe(0);
    expect(JSON.parse(dry.output).dry_run).toBe(true);

    const installed = runInstallSkillCli(['--target', 'auto'], { homeDir: home, cwd });
    expect(installed.exitCode).toBe(0);
    const skillPath = path.join(home, '.cursor', 'skills', SKILL_FOLDER_NAME, 'SKILL.md');
    const stampPath = path.join(
      home,
      '.cursor',
      'skills',
      SKILL_FOLDER_NAME,
      SKILL_VERSION_STAMP_FILE
    );
    expect(fs.existsSync(skillPath)).toBe(true);
    expect(fs.readFileSync(stampPath, 'utf8').trim()).toBe(PACKAGE_VERSION);

    // Workspace target & --client alias
    expect(runInstallSkillCli(['--client', 'workspace'], { homeDir: home, cwd }).exitCode).toBe(0);
    expect(fs.existsSync(path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME, 'SKILL.md'))).toBe(
      true
    );
    expect(
      runInstallSkillCli(['--target', 'all', '--dry-run'], { homeDir: home, cwd }).exitCode
    ).toBe(0);
    expect(
      runInstallSkillCli(['--target', path.join(cwd, 'custom-dir')], { homeDir: home, cwd })
        .exitCode
    ).toBe(0);
    expect(runInstallSkillCli(['--help']).exitCode).toBe(0);
    expect(runInstallSkillCli(['--nope']).exitCode).toBe(1);
  });

  it('prints and surgically installs mcp-config across JSON, TOML, YAML, and CLI clients with 0600 + .bak', () => {
    const home = makeTempDir('mcp-cfg-home-');
    for (const client of [
      'antigravity',
      'codex',
      'continue',
      'goose',
      'opencode',
      'zed',
      'claude-code',
      'vscode',
      'gemini-cli',
    ]) {
      const printed = runMcpConfigCli(['--client', client, '--print', '--read-only'], {
        homeDir: home,
        platform: 'linux',
      });
      expect(printed.exitCode).toBe(0);
      expect(printed.output).toContain(MCP_SERVER_KEY);
    }

    // Install JSON twice -> second creates .bak and preserves other servers
    const cursorPath = path.join(home, '.cursor', 'mcp.json');
    fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
    fs.writeFileSync(cursorPath, JSON.stringify({ mcpServers: { existing: { command: 'echo' } } }));
    const inst = runMcpConfigCli(['--client', 'cursor', '--install', '--latest', '--json'], {
      homeDir: home,
      platform: 'linux',
    });
    expect(inst.exitCode).toBe(0);
    const parsed = JSON.parse(fs.readFileSync(cursorPath, 'utf8'));
    expect(parsed.mcpServers.existing).toBeDefined();
    expect(parsed.mcpServers[MCP_SERVER_KEY].args).toContain(`${PACKAGE_NAME}@latest`);
    expect(fs.existsSync(`${cursorPath}.bak`)).toBe(true);
    expect(fs.statSync(cursorPath).mode & 0o777).toBe(0o600);

    // Install codex TOML, continue YAML, goose YAML (preserving existing extensions), opencode, zed, claude-code (manual)
    const goosePath = path.join(home, '.config', 'goose', 'config.yaml');
    fs.mkdirSync(path.dirname(goosePath), { recursive: true });
    fs.writeFileSync(
      goosePath,
      'extensions:\n  existing_ext:\n    name: Existing\n    enabled: true\n',
      { mode: 0o600 }
    );
    for (const c of ['codex', 'continue', 'goose', 'opencode', 'zed', 'claude-code', 'auto']) {
      expect(
        runMcpConfigCli(['-c', c, '--install'], { homeDir: home, platform: 'linux' }).exitCode
      ).toBe(0);
    }
    const gooseContent = fs.readFileSync(goosePath, 'utf8');
    expect(gooseContent.match(/^extensions:/gm)).toHaveLength(1);
    expect(gooseContent).toContain('existing_ext');
    expect(gooseContent).toContain(MCP_SERVER_KEY);

    // Re-installing codex with --latest updates the existing section cleanly (no duplicate header)
    expect(
      runMcpConfigCli(['-c', 'codex', '--install', '--latest'], {
        homeDir: home,
        platform: 'linux',
      }).exitCode
    ).toBe(0);
    const codexContent = fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8');
    expect(codexContent.match(/\[mcp_servers\.mikrotik-rest\]/g)).toHaveLength(1);
    expect(codexContent).toContain(`${PACKAGE_NAME}@latest`);

    // Uninstall cleans codex TOML, continue YAML, goose YAML, and vscode servers JSON
    const vscodePath = path.join(home, '.config', 'Code', 'User', 'mcp.json');
    fs.mkdirSync(path.dirname(vscodePath), { recursive: true });
    fs.writeFileSync(
      vscodePath,
      JSON.stringify({ servers: { [MCP_SERVER_KEY]: { command: 'npx' }, other: { command: 'x' } } })
    );
    const dryUn = runUninstallCli(['--scope', 'global', '--client', 'all', '--dry-run'], {
      homeDir: home,
      cwd: home,
      platform: 'linux',
    });
    expect(dryUn.exitCode).toBe(0);
    expect(fs.existsSync(path.join(home, '.continue', 'mcpServers', 'mikrotik-rest.yaml'))).toBe(
      true
    );
    const fullUn = runUninstallCli(['--scope', 'global', '--client', 'all'], {
      homeDir: home,
      cwd: home,
      platform: 'linux',
    });
    expect(fullUn.exitCode).toBe(0);
    expect(fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8')).not.toContain(
      MCP_SERVER_KEY
    );
    expect(fs.existsSync(path.join(home, '.continue', 'mcpServers', 'mikrotik-rest.yaml'))).toBe(
      false
    );
    expect(fs.readFileSync(goosePath, 'utf8')).not.toContain(MCP_SERVER_KEY);
    expect(fs.readFileSync(goosePath, 'utf8')).toContain('existing_ext');
    expect(JSON.parse(fs.readFileSync(vscodePath, 'utf8')).servers[MCP_SERVER_KEY]).toBeUndefined();
    expect(JSON.parse(fs.readFileSync(vscodePath, 'utf8')).servers.other).toBeDefined();
    expect(
      runMcpConfigCli(['-c', 'all', '--install', '--dry-run'], { homeDir: home, platform: 'linux' })
        .exitCode
    ).toBe(0);
    expect(runMcpConfigCli(['-c', 'cursr'], { homeDir: home }).output).toContain(
      "Did you mean 'cursor'"
    );
    expect(runMcpConfigCli(['--help']).exitCode).toBe(0);
  });

  it('prunes exclusive & shared npx caches in upgrade and preserves router inventories in uninstall', async () => {
    const home = makeTempDir('mcp-upg-home-');
    const cwd = makeTempDir('mcp-upg-cwd-');
    const npxRoot = path.join(home, '.npm', '_npx');

    // Exclusive hash dir
    const exclHash = path.join(npxRoot, 'hash-exclusive');
    fs.mkdirSync(path.join(exclHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(exclHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '0.9.0' } })
    );

    // Shared hash dir
    const sharedHash = path.join(npxRoot, 'hash-shared');
    fs.mkdirSync(path.join(sharedHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'), {
      recursive: true,
    });
    fs.mkdirSync(path.join(sharedHash, 'node_modules', '.bin'), { recursive: true });
    fs.writeFileSync(path.join(sharedHash, 'node_modules', '.bin', 'mcp-mikrotik-rest'), '');
    fs.writeFileSync(
      path.join(sharedHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '0.9.0', other: '1.0.0' } })
    );

    const dryUpg = await runUpgradeCli(['--dry-run', '--cache-only', '--offline', '--json'], {
      homeDir: home,
      cwd,
    });
    expect(dryUpg.exitCode).toBe(0);
    expect(JSON.parse(dryUpg.output).targeted_paths.length).toBe(3);

    const upg = await runUpgradeCli(['--target', 'agents', '--offline'], { homeDir: home, cwd });
    expect(upg.exitCode).toBe(0);
    expect(fs.existsSync(exclHash)).toBe(false);
    expect(fs.existsSync(sharedHash)).toBe(true);
    expect(
      fs.existsSync(path.join(sharedHash, 'node_modules', '@sinfallas', 'mcp-mikrotik-rest'))
    ).toBe(false);
    expect(upg.output).toContain('Restart or reload');

    // Install cursor config + router inventory, then uninstall -> inventory MUST remain intact!
    runMcpConfigCli(['--client', 'cursor', '--install'], { homeDir: home, platform: 'linux' });
    runInstallSkillCli(['--target', 'workspace'], { homeDir: home, cwd });
    const invPath = path.join(home, '.config', 'mcp-mikrotik-rest', 'routers.yaml');
    runInitInventoryCli(['--output', invPath], { homeDir: home, cwd });

    const unDry = runUninstallCli(['--scope', 'all', '--dry-run', '--json'], {
      homeDir: home,
      cwd,
      platform: 'linux',
    });
    expect(unDry.exitCode).toBe(0);
    const un = runUninstallCli(['--scope', 'all', '--client', 'cursor'], {
      homeDir: home,
      cwd,
      platform: 'linux',
    });
    expect(un.exitCode).toBe(0);
    expect(fs.existsSync(invPath)).toBe(true);
    // --client cursor preserves shared workspace skill; --scope workspace removes it
    expect(fs.existsSync(path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME))).toBe(true);
    const unWs = runUninstallCli(['--scope', 'workspace'], {
      homeDir: home,
      cwd,
      platform: 'linux',
    });
    expect(unWs.exitCode).toBe(0);
    expect(fs.existsSync(path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME))).toBe(false);
    const cursorAfter = JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf8'));
    expect(cursorAfter.mcpServers[MCP_SERVER_KEY]).toBeUndefined();

    expect((await runUpgradeCli(['--help'])).exitCode).toBe(0);
    expect((await runUpgradeCli(['--bad'])).exitCode).toBe(1);
    expect(runUninstallCli(['--help']).exitCode).toBe(0);
    expect(runUninstallCli(['--scope', 'invalid']).exitCode).toBe(1);
  });

  it('runs enriched doctor (router probe, drift, npx caches, online/offline) and completion scripts', async () => {
    const home = makeTempDir('mcp-doc-home-');
    // Seed outdated skill stamp & outdated IDE pin
    const stampDir = path.join(home, '.cursor', 'skills', SKILL_FOLDER_NAME);
    fs.mkdirSync(stampDir, { recursive: true });
    fs.writeFileSync(path.join(stampDir, SKILL_VERSION_STAMP_FILE), '0.1.0\n');
    fs.writeFileSync(
      path.join(home, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: { [MCP_SERVER_KEY]: { args: ['-y', `${PACKAGE_NAME}@0.1.0`] } },
      })
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : '';
      if (url.includes('registry.npmjs.org')) {
        return new Response(JSON.stringify({ version: '1.0.0' }), { status: 200 });
      }
      return new Response('# llms.txt', { status: 200 });
    };

    const res = await runDoctorCli(['--json'], {
      homeDir: home,
      platform: 'linux',
      fetchFn: mockFetch,
      env: {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      },
    });
    expect(res.exitCode).toBe(0);
    const report = JSON.parse(res.output);
    expect(report.routers[0].reachable).toBe(true);
    expect(report.routers[0].meets_min_713).toBe(true);
    expect(report.ide_configs[0].version_drift).toBe(true);
    expect(report.skill_stamps[0].drift).toBe(true);
    expect(report.npmjs_latest).toBe('1.0.0');

    const offline = await runDoctorCli(['--offline'], { homeDir: home, env: {} });
    expect(offline.exitCode).toBe(0);
    expect(offline.output).toContain('skipped_offline');

    const envOffline = await runDoctorCli(['--json'], {
      homeDir: home,
      env: { MIKROTIK_OFFLINE: '1' },
    });
    expect(envOffline.exitCode).toBe(0);
    expect(JSON.parse(envOffline.output).offline).toBe(true);

    const badPinText = await runDoctorCli(['--offline'], {
      homeDir: home,
      env: {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: 'f'.repeat(64),
      },
    });
    expect(badPinText.exitCode).toBe(1);
    expect(badPinText.output).toContain('reachable=false');
    expect(badPinText.output).toContain('error="');

    const badEnv = await runDoctorCli(['--offline'], {
      homeDir: home,
      env: { MIKROTIK_ENABLE_MUTATIONS: 'not-a-bool' },
    });
    expect(badEnv.exitCode).toBe(1);
    expect(detectBinaryOrigin('/home/u/.npm/_npx/abc/bin')).toBe('npx-cache');
    expect(detectBinaryOrigin('/usr/lib/node_modules/pkg')).toBe('global-bin');
    expect(detectBinaryOrigin('/app/dist/cli.js')).toBe('local-workspace');

    for (const sh of ['bash', 'zsh', 'fish']) {
      const comp = runCompletionCli([sh]);
      expect(comp.exitCode).toBe(0);
      expect(comp.output).toContain('mcp-mikrotik-rest');
    }
    expect(runCompletionCli(['powershell']).exitCode).toBe(1);
    expect(runCompletionCli(['--help']).exitCode).toBe(0);
    expect((await runDoctorCli(['--help'])).exitCode).toBe(0);
  });
});
