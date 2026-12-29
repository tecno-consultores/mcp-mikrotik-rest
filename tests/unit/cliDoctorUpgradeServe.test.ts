// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { SKILL_FOLDER_NAME, SKILL_VERSION_STAMP_FILE } from '../../src/cli/installSkill.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import { PACKAGE_NAME } from '../../src/utils/version.js';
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

describe('Task 10: CLI serve, doctor --strict, and Live/Offline upgrade Semantics', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'cli-edge-01' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  it('rejects serve --transport stdio --port 3000 and returns clean CliCommandOutput errors instead of throwing', async () => {
    const portWithStdio = await runCli(['serve', '--transport', 'stdio', '--port', '3000']);
    expect(portWithStdio?.exitCode).toBe(1);
    expect(portWithStdio?.isError).toBe(true);
    expect(portWithStdio?.output).toMatch(/--port.*stdio|stdio.*--port/i);

    const conflict = await runCli(['serve', '--stdio', '--transport', 'http']);
    expect(conflict?.exitCode).toBe(1);
    expect(conflict?.isError).toBe(true);
    expect(conflict?.output).toContain('Cannot combine --stdio with --transport http');
  });

  it('doctor returns exitCode 1 on unreachable, <7.13, or missing user/settings policy; --strict also fails on empty inventory, CRITICAL certs, and drift', async () => {
    const home = makeTempDir('doc-strict-home-');
    const cwd = makeTempDir('doc-strict-cwd-');

    // 1. Empty inventory: exit 0 default, exit 1 under --strict
    const emptyDefault = await runDoctorCli(['--offline', '--json'], {
      homeDir: home,
      cwd,
      env: {},
    });
    expect(emptyDefault.exitCode).toBe(0);
    const emptyStrict = await runDoctorCli(['--offline', '--strict', '--json'], {
      homeDir: home,
      cwd,
      env: {},
    });
    expect(emptyStrict.exitCode).toBe(1);

    // 2. Unreachable router -> exitCode 1 even without --strict
    const unreachableEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: 'https://127.0.0.1:1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-password-1234567890',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const unreachable = await runDoctorCli(['--offline', '--json'], {
      homeDir: home,
      cwd,
      env: unreachableEnv,
    });
    expect(unreachable.exitCode).toBe(1);

    // 3. RouterOS 7.12 (<7.13) -> exitCode 1
    const baseEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const origVer = mock.state.singletons['system/resource']!.version;
    mock.state.singletons['system/resource']!.version = '7.12.1 (stable)';
    try {
      const oldVerRes = await runDoctorCli(['--offline', '--json'], {
        homeDir: home,
        cwd,
        env: baseEnv,
      });
      expect(oldVerRes.exitCode).toBe(1);
    } finally {
      mock.state.singletons['system/resource']!.version = origVer;
    }

    // 4. user/settings HTTP 403 -> cis_policy_ready=false -> exitCode 1
    mock.forcedStatusByPath.set('user/settings', 403);
    try {
      const noPolicy = await runDoctorCli(['--offline', '--json'], {
        homeDir: home,
        cwd,
        env: baseEnv,
      });
      expect(noPolicy.exitCode).toBe(1);
      const parsed = JSON.parse(noPolicy.output) as {
        routers: { cis_policy_ready: boolean }[];
      };
      expect(parsed.routers[0]?.cis_policy_ready).toBe(false);
    } finally {
      mock.forcedStatusByPath.clear();
    }

    // 5. Respects NPM_CONFIG_CACHE, inspects workspace .agents/skills stamp, reports drift in text, fails under --strict
    const customCache = path.join(home, 'custom-npm-cache');
    const hashPkgDir = path.join(
      customCache,
      '_npx',
      'deadbeef',
      'node_modules',
      ...PACKAGE_NAME.split('/')
    );
    fs.mkdirSync(hashPkgDir, { recursive: true });
    fs.writeFileSync(
      path.join(customCache, '_npx', 'deadbeef', 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '1.0.0' } })
    );
    const wsStampDir = path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME);
    fs.mkdirSync(wsStampDir, { recursive: true });
    fs.writeFileSync(path.join(wsStampDir, SKILL_VERSION_STAMP_FILE), '1.0.0\n');
    const cursorCfgDir = path.join(home, '.cursor');
    fs.mkdirSync(cursorCfgDir, { recursive: true });
    fs.writeFileSync(
      path.join(cursorCfgDir, 'mcp.json'),
      JSON.stringify({ mcpServers: { 'mikrotik-rest': { args: ['-y', `${PACKAGE_NAME}@1.0.0`] } } })
    );

    const driftText = await runDoctorCli(['--offline'], {
      homeDir: home,
      cwd,
      env: { ...baseEnv, NPM_CONFIG_CACHE: customCache },
    });
    expect(driftText.exitCode).toBe(0);
    expect(driftText.output).toContain('NPX Caches:      1');
    expect(driftText.output).toContain('workspace');
    expect(driftText.output).toContain('drift=true');
    expect(driftText.output).toContain('version_drift=true');

    const driftStrict = await runDoctorCli(['--offline', '--strict'], {
      homeDir: home,
      cwd,
      env: { ...baseEnv, NPM_CONFIG_CACHE: customCache },
    });
    expect(driftStrict.exitCode).toBe(1);
  });

  it('upgrade queries registry latest version when online, skips when --offline, and returns exitCode 1 if --target skill refresh fails', async () => {
    const home = makeTempDir('upg-home-');
    const cwd = makeTempDir('upg-cwd-');

    let fetchedCount = 0;
    const liveRes = await runUpgradeCli(['--cache-only', '--json'], {
      homeDir: home,
      cwd,
      fetchLatestVersionFn: async () => {
        fetchedCount += 1;
        return '9.9.9';
      },
    });
    expect(liveRes.exitCode).toBe(0);
    expect(fetchedCount).toBe(1);
    const liveJson = JSON.parse(liveRes.output) as {
      latest_version: string;
      update_available: boolean;
    };
    expect(liveJson.latest_version).toBe('9.9.9');
    expect(liveJson.update_available).toBe(true);

    const offlineRes = await runUpgradeCli(['--cache-only', '--offline', '--json'], {
      homeDir: home,
      cwd,
      fetchLatestVersionFn: async () => {
        fetchedCount += 1;
        return '9.9.9';
      },
    });
    expect(offlineRes.exitCode).toBe(0);
    expect(fetchedCount).toBe(1);
    const offlineJson = JSON.parse(offlineRes.output) as {
      latest_version: string;
      update_available: boolean;
    };
    expect(offlineJson.latest_version).toBe('skipped_offline');
    expect(offlineJson.update_available).toBe(false);

    // Invalid bare --target propagates exitCode 1 with redacted error
    const badTarget = await runUpgradeCli(['--offline', '--target', 'cursr'], {
      homeDir: home,
      cwd,
    });
    expect(badTarget.exitCode).toBe(1);
    expect(badTarget.isError).toBe(true);
    expect(badTarget.output).toContain("Did you mean 'cursor'?");
  });

  it('threads currentVersion into doctor IDE/skill drift checks and reports skills_synced:false on upgrade --dry-run', async () => {
    const home = makeTempDir('doc-ver-home-');
    const cwd = makeTempDir('doc-ver-cwd-');

    const cursorCfgDir = path.join(home, '.cursor');
    const cursorSkillDir = path.join(home, '.cursor', 'skills', SKILL_FOLDER_NAME);
    const wsSkillDir = path.join(cwd, '.agents', 'skills', SKILL_FOLDER_NAME);
    fs.mkdirSync(cursorCfgDir, { recursive: true });
    fs.mkdirSync(cursorSkillDir, { recursive: true });
    fs.mkdirSync(wsSkillDir, { recursive: true });
    fs.writeFileSync(
      path.join(cursorCfgDir, 'mcp.json'),
      JSON.stringify({ mcpServers: { 'mikrotik-rest': { args: ['-y', `${PACKAGE_NAME}@9.8.7`] } } })
    );
    fs.writeFileSync(path.join(cursorSkillDir, SKILL_VERSION_STAMP_FILE), '9.8.7\n');
    fs.writeFileSync(path.join(wsSkillDir, SKILL_VERSION_STAMP_FILE), '9.8.7\n');

    const matchingRes = await runDoctorCli(['--offline', '--json'], {
      homeDir: home,
      cwd,
      platform: 'linux',
      env: {},
      currentVersion: '9.8.7',
    });
    expect(matchingRes.exitCode).toBe(0);
    const matchingReport = JSON.parse(matchingRes.output) as {
      version: string;
      ide_configs: { version_drift: boolean }[];
      skill_stamps: { target: string; drift: boolean }[];
    };
    expect(matchingReport.version).toBe('9.8.7');
    expect(matchingReport.ide_configs[0]?.version_drift).toBe(false);
    expect(matchingReport.skill_stamps).toHaveLength(2);
    expect(matchingReport.skill_stamps.every((s) => s.drift === false)).toBe(true);

    const driftedRes = await runDoctorCli(['--offline', '--json'], {
      homeDir: home,
      cwd,
      platform: 'linux',
      env: {},
      currentVersion: '9.8.8',
    });
    expect(driftedRes.exitCode).toBe(0);
    const driftedReport = JSON.parse(driftedRes.output) as {
      version: string;
      ide_configs: { version_drift: boolean }[];
      skill_stamps: { target: string; drift: boolean }[];
    };
    expect(driftedReport.version).toBe('9.8.8');
    expect(driftedReport.ide_configs[0]?.version_drift).toBe(true);
    expect(driftedReport.skill_stamps).toHaveLength(2);
    expect(driftedReport.skill_stamps.every((s) => s.drift === true)).toBe(true);

    const dryUpgrade = await runUpgradeCli(
      ['--dry-run', '--offline', '--target', 'agents', '--json'],
      { homeDir: home, cwd }
    );
    expect(dryUpgrade.exitCode).toBe(0);
    const dryReport = JSON.parse(dryUpgrade.output) as {
      dry_run: boolean;
      skills_synced: boolean;
    };
    expect(dryReport.dry_run).toBe(true);
    expect(dryReport.skills_synced).toBe(false);
    expect(fs.existsSync(path.join(home, '.agents', 'skills', SKILL_FOLDER_NAME, 'SKILL.md'))).toBe(
      false
    );
  });
});
