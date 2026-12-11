// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { detectForbiddenSecretFlag, formatCliErrorOutput } from '../../src/cli/argHelpers.js';
import { runExportComplianceCli } from '../../src/cli/exportCompliance.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { isIpAllowed, parseCidrList, parseClientIpForCidr } from '../../src/security/httpAuth.js';
import {
  BGP_COMMUNITY_ALLOWLIST,
  REDACTED_VALUE,
  isSecretKey,
  redactSecrets,
  scrubSecretStrings,
} from '../../src/security/redactor.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { saveGoldenSnapshot } from '../../src/services/configDiff.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 3: P0 Zero-Trust security, IPv6 %zone CIDR, redactor precision & disk write gates', () => {
  const tempDirs: string[] = [];
  const closables: Array<{ close(): Promise<void> }> = [];

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  describe('IPv6 %zone CIDR hardening (Review Focus #2)', () => {
    it('rejects %zone in CIDR rules and on non-link-local or IPv4-mapped client IPs without RangeError', () => {
      expect(() => parseCidrList('fe80::%eth0/64')).toThrow();
      expect(() => parseCidrList('fe80::1%eth0')).toThrow();

      // Malformed / IPv4-mapped with %zone must never truncate to ::1 or throw RangeError
      expect(parseClientIpForCidr('::1.99.99.99%eth0')).toBeNull();
      expect(parseClientIpForCidr('::ffff:127.0.0.1%eth0')).toBeNull();
      expect(parseClientIpForCidr('::1%lo')).toBeNull();
      expect(parseClientIpForCidr('2001:db8::1%eth0')).toBeNull();

      const rules = parseCidrList('127.0.0.1/32,::1/128,fe80::/10');
      expect(isIpAllowed('::1.99.99.99%eth0', rules)).toBe(false);
      expect(isIpAllowed('::ffff:127.0.0.1%eth0', rules)).toBe(false);
      expect(isIpAllowed('::1%lo', rules)).toBe(false);

      // Genuine link-local fe80::/10 client IP with zone index is stripped and allowed
      const linkLocal = parseClientIpForCidr('fe80::1%eth0');
      expect(linkLocal).not.toBeNull();
      expect(linkLocal?.family).toBe(6);
      expect(isIpAllowed('fe80::1%eth0', rules)).toBe(true);
    });
  });

  describe('Redactor precision (cake-*, bgp_community, dot-keys, numeric, Bearer, URL, Set/Map/URL)', () => {
    it('preserves RouterOS CAKE queue attributes while redacting MACsec CAK keys', () => {
      for (const safeKey of [
        'cake-bandwidth',
        'cake-rtt',
        'cake-diffserv',
        'cake-nat',
        'cake-ack-filter',
      ]) {
        expect(isSecretKey(safeKey)).toBe(false);
      }
      for (const secretKey of ['cak', 'macsec-cak', 'mka_cak', 'Cak']) {
        expect(isSecretKey(secretKey)).toBe(true);
      }
      expect(isSecretKey('bgp-community', BGP_COMMUNITY_ALLOWLIST)).toBe(false);
      expect(isSecretKey('bgp_community', BGP_COMMUNITY_ALLOWLIST)).toBe(false);
    });

    it('scrubs dot-keys, numeric secret values, special-char Bearer tokens, userless URLs, and preserves Set/Map/URL', () => {
      const scrubbed = scrubSecretStrings(
        '{"security.passphrase":"WifiPass!99","api_key":123456789} Bearer tok!@#%$special https://:UserlessPass!@router.local/rest'
      );
      expect(scrubbed).not.toContain('WifiPass!99');
      expect(scrubbed).not.toContain('123456789');
      expect(scrubbed).not.toContain('tok!@#%$special');
      expect(scrubbed).not.toContain('UserlessPass!');
      expect(scrubbed).toContain(`"security.passphrase":"${REDACTED_VALUE}"`);
      expect(scrubbed).toContain(`"api_key":"${REDACTED_VALUE}"`);
      expect(scrubbed).toContain(`Bearer ${REDACTED_VALUE}`);
      expect(scrubbed).toContain(`https://:${REDACTED_VALUE}@router.local/rest`);

      const setVal = new Set(['ok', 'Bearer secretToken!@#']);
      const mapVal = new Map<string, unknown>([
        ['password', 'TopSecret123'],
        ['host', 'https://admin:Pass!@10.0.0.1/rest'],
      ]);
      const urlVal = new URL('https://admin:UrlSecret!@10.0.0.1/rest?token=QuerySecret123&ok=1');

      const out = redactSecrets({ s: setVal, m: mapVal, u: urlVal });
      expect(out.s).toBeInstanceOf(Set);
      expect([...out.s]).toEqual(['ok', `Bearer ${REDACTED_VALUE}`]);
      expect(out.m).toBeInstanceOf(Map);
      expect(out.m.get('password')).toBe(REDACTED_VALUE);
      expect(out.m.get('host')).toBe(`https://admin:${REDACTED_VALUE}@10.0.0.1/rest`);
      expect(out.u).toBeInstanceOf(URL);
      expect(out.u.href).not.toContain('UrlSecret!');
      expect(out.u.href).not.toContain('QuerySecret123');
      expect(out.u.searchParams.get('ok')).toBe('1');
    });
  });

  describe('Zero-Trust MCP disk write gates & ppp_bras root key preservation', () => {
    it('blocks output_file & save_golden_snapshot in read-only mode, requires baselinesDir containment, and preserves ppp_bras configured_secrets_count', async () => {
      const mock = new MockRouterOsServer();
      mock.state.tables['ppp/secret'] = [
        {
          '.id': '*1',
          name: 'cust-01',
          password: 'fake-pppoe-password-0001',
          profile: 'plan-100m',
        },
        {
          '.id': '*2',
          name: 'cust-02',
          password: 'fake-pppoe-password-0002',
          profile: 'plan-200m',
        },
      ];
      await mock.start();
      closables.push(mock);

      const evilTarget = path.join(makeTempDir('mcp-evil-'), 'evil.json');
      const baseEnv: NodeJS.ProcessEnv = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_ROUTER_ID: 'edge-01',
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      };

      // 1. Read-only mode rejects output_file and save_golden_snapshot
      const roInv = loadFleetInventory(parseRuntimeEnv(baseEnv, { readOnly: true }), baseEnv);
      const roBundle = createMikrotikRuntimeBundle(roInv);
      closables.push({ close: () => roBundle.close() });
      const [c1, s1] = InMemoryTransport.createLinkedPair();
      const roServer = roBundle.createMcpServer();
      await roServer.connect(s1);
      const roClient = new Client({ name: 'test-ro', version: '1.0.0' });
      await roClient.connect(c1);
      closables.push({
        close: async () => {
          await roClient.close();
          await roServer.close();
        },
      });

      await expect(
        roClient.callTool({
          name: 'mikrotik_export_compliance_sarif',
          arguments: { format: 'sarif', output_file: evilTarget, offline_cve_only: true },
        })
      ).rejects.toThrow(/WRITE_GATE_DENIED|mutate|read-only/i);
      expect(fs.existsSync(evilTarget)).toBe(false);

      await expect(
        roClient.callTool({
          name: 'mikrotik_diff_config',
          arguments: {
            router_id: 'edge-01',
            baseline_file_path: 'edge-01.rsc',
            save_golden_snapshot: true,
          },
        })
      ).rejects.toThrow(/WRITE_GATE_DENIED|mutate|read-only/i);

      // ppp_bras preserves root configured_secrets_count === 2 and configured_secrets array while redacting inner passwords
      const pppRes = await roClient.callTool({
        name: 'mikrotik_inspect_isp_services',
        arguments: { router_id: 'edge-01', scope: 'ppp_bras' },
      });
      const pppSc = pppRes.structuredContent as {
        configured_secrets_count: number;
        configured_secrets: Array<{ name: string; password: string }>;
      };
      expect(pppSc.configured_secrets_count).toBe(2);
      expect(Array.isArray(pppSc.configured_secrets)).toBe(true);
      expect(pppSc.configured_secrets).toHaveLength(2);
      expect(pppSc.configured_secrets[0]?.password).toBe(REDACTED_VALUE);
      expect(JSON.stringify(pppRes)).not.toContain('fake-pppoe-password-0001');

      // 2. RW mode without MIKROTIK_BASELINES_DIR rejects output_file with EXPORT_DIR_NOT_CONFIGURED
      const rwNoDirEnv: NodeJS.ProcessEnv = { ...baseEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' };
      const rwNoDirInv = loadFleetInventory(parseRuntimeEnv(rwNoDirEnv), rwNoDirEnv);
      const rwNoDirBundle = createMikrotikRuntimeBundle(rwNoDirInv);
      closables.push({ close: () => rwNoDirBundle.close() });
      const [c2, s2] = InMemoryTransport.createLinkedPair();
      const rwNoDirServer = rwNoDirBundle.createMcpServer();
      await rwNoDirServer.connect(s2);
      const rwNoDirClient = new Client({ name: 'test-rw-nodir', version: '1.0.0' });
      await rwNoDirClient.connect(c2);
      closables.push({
        close: async () => {
          await rwNoDirClient.close();
          await rwNoDirServer.close();
        },
      });

      const noDirRes = await rwNoDirClient.callTool({
        name: 'mikrotik_export_compliance_sarif',
        arguments: { format: 'sarif', output_file: 'out.sarif', offline_cve_only: true },
      });
      expect(noDirRes.isError).toBe(true);
      expect(JSON.stringify(noDirRes)).toContain('EXPORT_DIR_NOT_CONFIGURED');

      // 3. RW mode with MIKROTIK_BASELINES_DIR rejects outside path and allows relative path inside baselinesDir
      const baselinesDir = makeTempDir('mcp-baselines-');
      const rwDirEnv: NodeJS.ProcessEnv = {
        ...baseEnv,
        MIKROTIK_ENABLE_MUTATIONS: 'true',
        MIKROTIK_BASELINES_DIR: baselinesDir,
      };
      const rwDirInv = loadFleetInventory(parseRuntimeEnv(rwDirEnv), rwDirEnv);
      const rwDirBundle = createMikrotikRuntimeBundle(rwDirInv);
      closables.push({ close: () => rwDirBundle.close() });
      const [c3, s3] = InMemoryTransport.createLinkedPair();
      const rwDirServer = rwDirBundle.createMcpServer();
      await rwDirServer.connect(s3);
      const rwDirClient = new Client({ name: 'test-rw-dir', version: '1.0.0' });
      await rwDirClient.connect(c3);
      closables.push({
        close: async () => {
          await rwDirClient.close();
          await rwDirServer.close();
        },
      });

      const outsideRes = await rwDirClient.callTool({
        name: 'mikrotik_export_compliance_sarif',
        arguments: { format: 'sarif', output_file: evilTarget, offline_cve_only: true },
      });
      expect(outsideRes.isError).toBe(true);
      expect(fs.existsSync(evilTarget)).toBe(false);

      const insideRes = await rwDirClient.callTool({
        name: 'mikrotik_export_compliance_sarif',
        arguments: { format: 'sarif', output_file: 'fleet-report.sarif', offline_cve_only: true },
      });
      expect(insideRes.isError).not.toBe(true);
      const expectedFile = path.join(baselinesDir, 'fleet-report.sarif');
      expect(fs.existsSync(expectedFile)).toBe(true);
      expect(fs.statSync(expectedFile).mode & 0o777).toBe(0o600);
    });
  });

  describe('saveGoldenSnapshot sidecar lifecycle & STALE_DETACHED_SIGNATURE warning', () => {
    it('updates existing .sha256 when omitted, unlinks stale .sha256 when false, and warns on existing .sig', () => {
      const baseDir = makeTempDir('mcp-golden-p0-');
      const first = saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'edge-01.rsc',
        content: '/ip dns\nset servers=1.1.1.1\n',
        writeSha256Sidecar: true,
      });
      const sidecar = `${first.path}.sha256`;
      expect(fs.existsSync(sidecar)).toBe(true);

      // Add detached .sig -> overwriting without forceOverwriteSigned fails closed
      fs.writeFileSync(`${first.path}.sig`, 'detached-signature-bytes', 'utf8');

      const v2Content = '/ip dns\nset servers=9.9.9.9\n';
      expect(() =>
        saveGoldenSnapshot({
          baselinesDir: baseDir,
          targetPath: 'edge-01.rsc',
          content: v2Content,
        })
      ).toThrow(/force_overwrite_signed=true/);

      const v2 = saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'edge-01.rsc',
        content: v2Content,
        forceOverwriteSigned: true,
      });
      const expectedV2Hash = crypto.createHash('sha256').update(v2Content, 'utf8').digest('hex');
      expect(v2.sha256_sidecar_path).toBe(sidecar);
      expect(fs.readFileSync(sidecar, 'utf8')).toContain(expectedV2Hash);
      expect(v2.warnings?.some((w) => w.includes('STALE_DETACHED_SIGNATURE'))).toBe(true);

      // Explicitly passing writeSha256Sidecar: false unlinks the stale .sha256
      const v3 = saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'edge-01.rsc',
        content: '/ip dns\nset servers=8.8.8.8\n',
        writeSha256Sidecar: false,
        forceOverwriteSigned: true,
      });
      expect(v3.sha256_sidecar_path).toBeUndefined();
      expect(fs.existsSync(sidecar)).toBe(false);
    });
  });

  describe('CLI secret flags, redacted errors & tilde export path expansion', () => {
    it('blocks all expanded FORBIDDEN_SECRET_FLAGS and redacts secrets in CLI error output', () => {
      for (const flag of [
        '--password',
        '--pass',
        '--token',
        '--bearer-token',
        '--http-bearer-token',
        '--secret',
        '--api-key',
        '--apikey',
        '--nvd-api-key',
      ]) {
        expect(detectForbiddenSecretFlag([flag, 'dummy-value-12345678'])).toBe(flag);
      }

      const formatted = formatCliErrorOutput(
        'serve',
        new Error('Connect failed https://admin:SuperSecretPass!@10.0.0.1 with Bearer fake-tok!@#')
      );
      expect(formatted.exitCode).toBe(1);
      expect(formatted.output).not.toContain('SuperSecretPass!');
      expect(formatted.output).not.toContain('fake-tok!@#');
      expect(formatted.output).toContain(REDACTED_VALUE);
    });

    it('expands leading ~/ in CLI export-compliance --output and writes 0600 file', async () => {
      const mock = new MockRouterOsServer();
      await mock.start();
      closables.push(mock);

      const fakeHome = makeTempDir('mcp-home-');
      const res = await runExportComplianceCli(['--format', 'sarif', '--output', '~/out.sarif'], {
        env: {
          HOME: fakeHome,
          MIKROTIK_HOST: mock.origin,
          MIKROTIK_USERNAME: mock.username,
          MIKROTIK_PASSWORD: mock.password,
          MIKROTIK_ROUTER_ID: 'edge-01',
          MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
        },
      });
      expect(res.exitCode).toBe(0);
      const writtenPath = path.join(fakeHome, 'out.sarif');
      expect(fs.existsSync(writtenPath)).toBe(true);
      expect(fs.statSync(writtenPath).mode & 0o777).toBe(0o600);
    });
  });
});
