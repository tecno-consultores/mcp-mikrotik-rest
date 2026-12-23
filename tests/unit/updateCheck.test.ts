// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runDoctorCli } from '../../src/cli/doctor.js';
import {
  RECOMMENDED_UPGRADE_COMMAND,
  isNewerSemver,
  parseStrictSemver,
  probeNpmUpdateCheck,
  toLegacyLatestVersionString,
} from '../../src/cli/updateCheck.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import {
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  assertAllowedNpmRegistryUrl,
} from '../../src/security/ssrfGuard.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const PUBLIC_DNS = async () => [{ address: '104.16.25.34' }];
const PRIVATE_DNS = async () => [{ address: '127.0.0.1' }];

describe('assertAllowedNpmRegistryUrl (REQ-207..REQ-208)', () => {
  it('accepts the canonical HTTPS npm latest URL only', () => {
    const parsed = assertAllowedNpmRegistryUrl();
    expect(parsed.toString()).toBe(NPM_PACKAGE_LATEST_URL);
    expect(assertAllowedNpmRegistryUrl(`  ${NPM_PACKAGE_LATEST_URL}  `).toString()).toBe(
      NPM_PACKAGE_LATEST_URL
    );
  });

  it('rejects non-HTTPS, non-443 ports, userinfo, wrong hosts, query/hash, and traversal', () => {
    const badUrls = [
      'http://registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/latest',
      'https://registry.npmjs.org:8443/@sinfallas/mcp-mikrotik-rest/latest',
      'https://user:pass@registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/latest',
      'https://evil.example/@sinfallas/mcp-mikrotik-rest/latest',
      'https://registry.npmjs.org/@sinfallas/other/latest',
      'https://registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/latest?foo=1',
      'https://registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/latest#frag',
      'https://registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/../other/latest',
      'https://104.16.25.34/@sinfallas/mcp-mikrotik-rest/latest',
      '',
    ];
    for (const candidate of badUrls) {
      expect(() => assertAllowedNpmRegistryUrl(candidate)).toThrow();
    }
  });
});

describe('strict SemVer parsing & comparison', () => {
  it('parses strict major.minor.patch tuples and rejects invalid or prerelease strings', () => {
    expect(parseStrictSemver('2.0.1')).toEqual([2, 0, 1]);
    expect(parseStrictSemver(' 10.20.30 ')).toEqual([10, 20, 30]);
    expect(parseStrictSemver('0.0.0')).toEqual([0, 0, 0]);
    expect(parseStrictSemver('v2.0.1')).toBeNull();
    expect(parseStrictSemver('01.0.0')).toBeNull();
    expect(parseStrictSemver('2.0.1-beta.1')).toBeNull();
    expect(parseStrictSemver('2.0')).toBeNull();
    expect(parseStrictSemver('not-a-version')).toBeNull();
  });

  it('compares SemVer numerically across major, minor, and patch', () => {
    expect(isNewerSemver('2.10.0', '2.2.0')).toBe(true);
    expect(isNewerSemver('3.0.0', '2.9.9')).toBe(true);
    expect(isNewerSemver('2.0.2', '2.0.1')).toBe(true);
    expect(isNewerSemver('2.0.1', '2.0.1')).toBe(false);
    expect(isNewerSemver('2.0.0', '2.0.1')).toBe(false);
    expect(isNewerSemver('2.0.1-rc.1', '2.0.0')).toBe(false);
    expect(isNewerSemver('2.1.0', 'invalid')).toBe(false);
  });
});

describe('probeNpmUpdateCheck (REQ-207..REQ-208)', () => {
  it('skips network and DNS calls when offline is true', async () => {
    let called = false;
    const res = await probeNpmUpdateCheck({
      offline: true,
      currentVersion: '2.0.1',
      fetchFn: async () => {
        called = true;
        return new Response(JSON.stringify({ version: '9.9.9' }), { status: 200 });
      },
      dnsLookupFn: async () => {
        called = true;
        return [{ address: '104.16.25.34' }];
      },
    });
    expect(called).toBe(false);
    expect(res).toEqual({
      status: 'skipped_offline',
      current_version: '2.0.1',
      update_available: false,
    });
    expect(toLegacyLatestVersionString(res)).toBe('skipped_offline');
  });

  it('reports update_available with recommended upgrade command when registry has newer version', async () => {
    const res = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '2.2.0' }), { status: 200 }),
    });
    expect(res).toEqual({
      status: 'update_available',
      current_version: '2.0.1',
      latest_version: '2.2.0',
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    });
    expect(toLegacyLatestVersionString(res)).toBe('2.2.0');
  });

  it('reports up_to_date when running current or newer version', async () => {
    const res = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '2.0.1' }), { status: 200 }),
    });
    expect(res).toEqual({
      status: 'up_to_date',
      current_version: '2.0.1',
      latest_version: '2.0.1',
      update_available: false,
    });
  });

  it('degrades gracefully on non-200, malformed JSON, non-object JSON, non-SemVer, oversized payload, SSRF DNS, and disallowed redirects', async () => {
    const non200 = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('err', { status: 503 }),
    });
    expect(non200.status).toBe('error');
    expect(non200.error).toContain('HTTP 503');
    expect(toLegacyLatestVersionString(non200)).toBe('unavailable');

    const badJson = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('not-json', { status: 200 }),
    });
    expect(badJson.status).toBe('error');

    const nullJson = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('null', { status: 200 }),
    });
    expect(nullJson.status).toBe('error');

    const badSemver = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(JSON.stringify({ version: '2.1.0-beta.1' }), { status: 200 }),
    });
    expect(badSemver.status).toBe('error');

    const oversized = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(
          JSON.stringify({ version: '2.2.0', pad: 'x'.repeat(MAX_NPM_REGISTRY_BYTES + 128) }),
          { status: 200 }
        ),
    });
    expect(oversized.status).toBe('error');
    expect(oversized.error).toContain('exceeded');

    const privateDns = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PRIVATE_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '2.2.0' }), { status: 200 }),
    });
    expect(privateDns.status).toBe('error');

    const badRedirect = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(null, {
          status: 302,
          headers: { location: 'https://evil.example/latest' },
        }),
    });
    expect(badRedirect.status).toBe('error');
  });

  it('supports custom fetchLatestVersionFn and validates strict SemVer on its output', async () => {
    const ok = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      fetchLatestVersionFn: async () => '2.3.0',
    });
    expect(ok.status).toBe('update_available');
    expect(ok.latest_version).toBe('2.3.0');

    const invalid = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '2.0.1',
      fetchLatestVersionFn: async () => 'unavailable',
    });
    expect(invalid.status).toBe('error');
  });
});

describe('doctor and upgrade CLI structured update_check integration', () => {
  it('emits structured update_check in doctor JSON and text output without altering exit code on registry errors', async () => {
    const home = makeTempDir('mikrotik-doc-upd-');
    const mockFetchUpdate: typeof fetch = async (input) => {
      const u = typeof input === 'string' ? input : '';
      if (u.includes('registry.npmjs.org')) {
        return new Response(JSON.stringify({ version: '9.9.9' }), { status: 200 });
      }
      return new Response('# docs', { status: 200 });
    };

    const jsonRes = await runDoctorCli(['--json'], {
      homeDir: home,
      env: {},
      currentVersion: '2.0.1',
      fetchFn: mockFetchUpdate,
      dnsLookupFn: PUBLIC_DNS,
    });
    expect(jsonRes.exitCode).toBe(0);
    const parsed = JSON.parse(jsonRes.output);
    expect(parsed.npmjs_latest).toBe('9.9.9');
    expect(parsed.update_check).toEqual({
      status: 'update_available',
      current_version: '2.0.1',
      latest_version: '9.9.9',
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    });

    const textRes = await runDoctorCli([], {
      homeDir: home,
      env: {},
      currentVersion: '2.0.1',
      fetchFn: mockFetchUpdate,
      dnsLookupFn: PUBLIC_DNS,
    });
    expect(textRes.exitCode).toBe(0);
    expect(textRes.output).toContain(
      `Update Check:    update_available (run: ${RECOMMENDED_UPGRADE_COMMAND})`
    );

    const errRes = await runDoctorCli(['--json'], {
      homeDir: home,
      env: {},
      currentVersion: '2.0.1',
      fetchFn: async () => {
        throw new Error('Bearer secret-token-1234567890 failed');
      },
      dnsLookupFn: PUBLIC_DNS,
    });
    expect(errRes.exitCode).toBe(0);
    const errParsed = JSON.parse(errRes.output);
    expect(errParsed.update_check.status).toBe('error');
    expect(errParsed.update_check.error).not.toContain('secret-token-1234567890');
  });

  it('emits structured update_check in upgrade JSON output with SSRF-guarded fetch', async () => {
    const home = makeTempDir('mikrotik-upg-upd-');
    const res = await runUpgradeCli(['--cache-only', '--dry-run', '--json'], {
      homeDir: home,
      env: {},
      currentVersion: '2.0.1',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '2.5.0' }), { status: 200 }),
    });
    expect(res.exitCode).toBe(0);
    const report = JSON.parse(res.output);
    expect(report.current_version).toBe('2.0.1');
    expect(report.latest_version).toBe('2.5.0');
    expect(report.update_available).toBe(true);
    expect(report.update_check.status).toBe('update_available');
    expect(report.update_check.upgrade_command).toBe(RECOMMENDED_UPGRADE_COMMAND);
  });
});
