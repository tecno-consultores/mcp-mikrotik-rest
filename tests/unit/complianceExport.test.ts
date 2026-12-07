// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory, type FleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import {
  ComplianceExportError,
  ROSGRID_BUNDLE_SCHEMA_VERSION,
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  exportFleetCompliance,
  writeComplianceExportFile,
  type ComplianceCertificateFinding,
} from '../../src/services/complianceExport.js';
import { CveFeedCache } from '../../src/services/cveMatcher.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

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

function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function buildFleetInventoryFile(
  dir: string,
  routers: readonly Record<string, unknown>[]
): { readonly inventoryPath: string; readonly env: NodeJS.ProcessEnv } {
  const inventoryPath = path.join(dir, 'fleet.json');
  fs.writeFileSync(inventoryPath, JSON.stringify({ routers }, null, 2), { mode: 0o600 });
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_INVENTORY_FILE: inventoryPath,
    TEST_ROUTER_PASS: 'TestPass!2026#Secret',
  };
  return { inventoryPath, env };
}

describe('Compliance Export (SARIF 2.1.0, RoSGrid Federation Bundle v1, and atomic 0o600 file IO)', () => {
  let mockOnline: MockRouterOsServer;
  let mockSecond: MockRouterOsServer;

  beforeAll(async () => {
    // Vulnerable RouterOS 7.17.2 triggers multiple offline-seed CVEs (CRITICAL/HIGH/MEDIUM)
    mockOnline = new MockRouterOsServer({
      identity: 'edge-01.isp.local',
      version: '7.17.2 (stable)',
    });
    mockSecond = new MockRouterOsServer({
      identity: 'corp-02.isp.local',
      version: '7.24.1 (stable)',
    });
    await Promise.all([mockOnline.start(), mockSecond.start()]);
  });

  afterAll(async () => {
    await Promise.all([mockOnline.close(), mockSecond.close()]);
  });

  function createSingleRouter(mock: MockRouterOsServer, routerId = 'edge-01') {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: routerId,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    return { inv, clients };
  }

  function createTwoRouterFleet(secondOrigin = mockSecond.origin): {
    readonly inv: FleetInventory;
    readonly clients: MikrotikClientRegistry;
  } {
    const dir = makeTempDir('mcp-compliance-fleet-');
    const { env } = buildFleetInventoryFile(dir, [
      {
        router_id: 'edge-01',
        name: 'Edge BGP 01',
        host: mockOnline.origin,
        username: mockOnline.username,
        password_env: 'TEST_ROUTER_PASS',
        role: 'EDGE_BGP',
        tags: ['prod', 'isp'],
        tls_fingerprint_sha256: mockOnline.fingerprintSha256,
      },
      {
        router_id: 'corp-02',
        name: 'Corp Branch 02',
        host: secondOrigin,
        username: mockSecond.username,
        password_env: 'TEST_ROUTER_PASS',
        role: 'CORP',
        tags: ['branch'],
        tls_fingerprint_sha256: mockSecond.fingerprintSha256,
      },
    ]);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    return { inv, clients };
  }

  it('exports valid SARIF 2.1.0 combining CIS 36 + NVD CVEs + TLS certs with zero outbound pushes and full secret redaction', async () => {
    const { inv, clients } = createSingleRouter(mockOnline);
    const origDns = { ...mockOnline.state.singletons['ip/dns'] };
    const origBgp = { ...mockOnline.state.tables['routing/bgp/connection']![0]! };
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    try {
      // Trigger CIS-1.11 FAIL, CIS-2.05 WARN (hidden tcp-md5-key), and CIS-1.12 FAIL_CLOSED (403)
      mockOnline.state.singletons['ip/dns']!['allow-remote-requests'] = 'true';
      delete mockOnline.state.tables['routing/bgp/connection']![0]!['tcp-md5-key'];
      mockOnline.forcedStatusByPath.set('ip/cloud', 403);

      const certFindings: readonly ComplianceCertificateFinding[] = [
        {
          name: 'www-ssl-cert',
          severity: 'CRITICAL',
          common_name: 'edge-01.isp.local',
          days_remaining: -2,
          usage: ['www-ssl'],
          key_size: 2048,
          expired: true,
          reason: 'Expired cert password=SuperSecretCertPass! Bearer eyJhbGciOi.secret.tok',
        },
        {
          name: 'ipsec-cert',
          severity: 'WARN',
          days_remaining: 15,
          reasons: ['Expires within 30 days', 'RSA key < 2048'],
          key_size: 1024,
        },
        {
          name: 'fallback-warn-cert',
          severity: 'WARN',
        },
        {
          name: 'healthy-ca',
          severity: 'OK',
          days_remaining: 365,
        },
      ];

      const fixedTime = '2026-12-07T18:00:00.000Z';
      const outDir = makeTempDir('mcp-sarif-out-');
      const outPath = path.join(outDir, 'fleet.sarif.json');

      const result = await exportFleetCompliance(inv, clients, {
        format: 'sarif',
        generated_at: fixedTime,
        certificate_findings_by_router: { 'edge-01': certFindings },
        output_path: outPath,
        output_base_dir: outDir,
      });

      // ZERO outbound HTTP pushes or external fetches in default offline mode
      expect(fetchSpy).not.toHaveBeenCalled();

      expect(result.format).toBe('sarif');
      expect(result.schema_version).toBe(SARIF_VERSION);
      expect(result.generated_at).toBe(fixedTime);
      expect(result.routers_evaluated).toBe(1);
      expect(result.sha256_digest).toBe(sha256Hex(result.serialized_json));
      expect(result.written_path).toBe(outPath);
      expect(fs.statSync(outPath).mode & 0o777).toBe(0o600);
      expect(fs.readFileSync(outPath, 'utf8')).toBe(result.serialized_json);

      // Verify SARIF 2.1.0 structure
      const sarif = JSON.parse(result.serialized_json) as {
        $schema: string;
        version: string;
        runs: {
          tool: { driver: { name: string; version: string; rules: { id: string }[] } };
          invocations: { executionSuccessful: boolean; endTimeUtc: string }[];
          results: {
            ruleId: string;
            level: string;
            message: { text: string };
            locations: unknown[];
            fingerprints: { primaryLocationLineHash: string };
            properties: Record<string, unknown>;
          }[];
        }[];
      };
      expect(sarif.$schema).toBe(SARIF_SCHEMA_URI);
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs).toHaveLength(1);
      const run = sarif.runs[0]!;
      expect(run.invocations[0]).toEqual({ executionSuccessful: true, endTimeUtc: fixedTime });
      expect(run.results).toHaveLength(result.findings_count);

      const ruleIds = run.results.map((r) => r.ruleId);
      expect(ruleIds).toContain('CIS-1.11');
      expect(ruleIds).toContain('CIS-1.12');
      expect(ruleIds).toContain('CIS-2.05');
      expect(ruleIds).toContain('CVE-2024-54772'); // MEDIUM -> warning
      expect(ruleIds).toContain('CVE-2025-10948'); // HIGH -> error
      expect(ruleIds).toContain('TLS-CERT-CRITICAL');
      expect(ruleIds).toContain('TLS-CERT-WARN');
      // Healthy OK cert must not be emitted as a SARIF finding
      expect(run.results.some((r) => r.properties.certificate_name === 'healthy-ca')).toBe(false);

      // Rules deduplicated and sorted
      const driverRuleIds = run.tool.driver.rules.map((r) => r.id);
      expect(driverRuleIds).toEqual([...new Set(driverRuleIds)].sort((a, b) => a.localeCompare(b)));

      // Secret redaction guaranteed
      expect(result.serialized_json).not.toContain('SuperSecretCertPass!');
      expect(result.serialized_json).not.toContain('eyJhbGciOi.secret.tok');
      expect(result.serialized_json).toContain('[REDACTED]');

      // Summary totals accurate
      expect(result.summary.routers_online).toBe(1);
      expect(result.summary.cert_critical_total).toBe(1);
      expect(result.summary.cert_warn_total).toBe(2);
      expect(result.summary.cve_matches_total).toBeGreaterThanOrEqual(3);
    } finally {
      fetchSpy.mockRestore();
      mockOnline.forcedStatusByPath.clear();
      mockOnline.state.singletons['ip/dns'] = origDns;
      mockOnline.state.tables['routing/bgp/connection']![0] = origBgp;
      await clients.closeAll();
    }
  });

  it('exports RoSGrid Federation Bundle v1 with verifiable SHA-256 digest and auditCertificates callback shapes', async () => {
    const { inv, clients } = createTwoRouterFleet();
    try {
      // 1) auditCertificates callback returning { router_id, findings } object (matching certLifecycle.ts)
      const bundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        generated_at: '2026-12-07T19:00:00.000Z',
        auditCertificates: async (_client, routerId) => {
          const edgeCert: ComplianceCertificateFinding = {
            name: 'edge-tls',
            severity: 'WARN',
            days_remaining: 12,
            reason: 'Expiring soon',
          };
          const corpCert: ComplianceCertificateFinding = {
            name: 'corp-tls',
            severity: 'OK',
            days_remaining: 200,
          };
          return {
            router_id: routerId,
            findings: routerId === 'edge-01' ? [edgeCert] : [corpCert],
          };
        },
      });
      expect(bundle.format).toBe('rosgrid-bundle');
      expect(bundle.schema_version).toBe(ROSGRID_BUNDLE_SCHEMA_VERSION);
      expect(bundle.routers_evaluated).toBe(2);
      expect(bundle.summary.routers_online).toBe(2);
      expect(bundle.summary.routers_offline).toBe(0);
      expect(bundle.summary.cert_warn_total).toBe(1);

      const parsed = JSON.parse(bundle.serialized_json) as {
        schema_version: string;
        integrity: { algorithm: string; payload_digest_sha256: string };
        routers: { router_id: string; status: string }[];
      };
      expect(parsed.schema_version).toBe(ROSGRID_BUNDLE_SCHEMA_VERSION);
      expect(parsed.integrity.algorithm).toBe('sha256');
      expect(parsed.integrity.payload_digest_sha256).toMatch(/^[0-9a-f]{64}$/);
      // Re-verify payload digest mathematically
      const { integrity, ...bodyWithoutIntegrity } = parsed;
      expect(integrity.algorithm).toBe('sha256');
      expect(sha256Hex(JSON.stringify(bodyWithoutIntegrity))).toBe(integrity.payload_digest_sha256);
      expect(sha256Hex(bundle.serialized_json)).toBe(bundle.sha256_digest);

      // 2) auditCertificates returning raw array & RBAC principal filtering to EDGE_BGP only
      const secopsPrincipal: ScopedPrincipal = {
        principalId: 'secops-isp',
        authMethod: 'jwt_pem',
        role: 'secops',
        scopes: new Set(['mikrotik:read', 'mikrotik:audit']),
        toolsetProfile: 'secops-audit',
        allowedRoles: new Set(['EDGE_BGP']),
      };
      const filtered = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        principal: secopsPrincipal,
        include_cve: false,
        auditCertificates: async () => [{ name: 'arr-cert', severity: 'CRITICAL' }],
      });
      expect(filtered.routers_evaluated).toBe(1);
      expect(filtered.summary.cert_critical_total).toBe(1);
      expect(filtered.summary.cve_matches_total).toBe(0);

      // 3) auditCertificates callback throwing degrades cleanly without breaking export
      const resilient = await exportFleetCompliance(inv, clients, {
        format: 'sarif',
        router_id: 'corp-02',
        auditCertificates: async () => {
          throw new Error('HTTP 403 /certificate unavailable');
        },
      });
      expect(resilient.routers_evaluated).toBe(1);
      expect(resilient.summary.cert_critical_total).toBe(0);
    } finally {
      await clients.closeAll();
    }
  });

  it('handles offline routers gracefully in SARIF/RoSGrid, supports live NVD fetchFn with LOW CVE, and rejects invalid format', async () => {
    const { inv, clients } = createTwoRouterFleet('https://127.0.0.1:1');
    try {
      const nvdMockFetch: typeof fetch = async () =>
        new Response(
          JSON.stringify({
            totalResults: 1,
            vulnerabilities: [
              {
                cve: {
                  id: 'CVE-2026-99999',
                  vulnStatus: 'Analyzed',
                  descriptions: [
                    { lang: 'en', value: 'Low severity RouterOS diagnostic info leak.' },
                  ],
                  metrics: {
                    cvssMetricV31: [
                      {
                        type: 'Primary',
                        cvssData: { baseScore: 3.1, baseSeverity: 'LOW' },
                      },
                    ],
                  },
                  configurations: [
                    {
                      nodes: [
                        {
                          cpeMatch: [
                            {
                              vulnerable: true,
                              criteria: 'cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*',
                              versionStartIncluding: '7.0',
                              versionEndExcluding: '7.20',
                            },
                          ],
                        },
                      ],
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );

      const sarif = await exportFleetCompliance(inv, clients, {
        format: 'sarif',
        offline_cve_only: false,
        cve_cache: new CveFeedCache(),
        nvd_fetch_fn: nvdMockFetch,
      });
      expect(sarif.summary.routers_online).toBe(1);
      expect(sarif.summary.routers_offline).toBe(1);
      const doc = sarif.document as { runs: { results: { ruleId: string; level: string }[] }[] };
      const results = doc.runs[0]!.results;
      const hasOffline = results.some(
        (r) => r.ruleId === 'ROUTER-OFFLINE' && r.level === 'warning'
      );
      const hasLowCve = results.some((r) => r.ruleId === 'CVE-2026-99999' && r.level === 'note');
      expect(hasOffline).toBe(true);
      expect(hasLowCve).toBe(true);

      const bundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        include_cve: false,
      });
      expect(bundle.summary.routers_offline).toBe(1);
      expect(bundle.findings_count).toBeGreaterThanOrEqual(1);

      await expect(
        exportFleetCompliance(inv, clients, {
          format: 'xml' as unknown as 'sarif',
        })
      ).rejects.toThrow(ComplianceExportError);
    } finally {
      await clients.closeAll();
    }
  });

  it('enforces atomic 0o600 writes and rejects path traversal, symlinks, control chars, directories, and baseDir escapes', () => {
    const dir = makeTempDir('mcp-write-compliance-');
    const targetFile = path.join(dir, 'report.sarif');

    // 1) Initial atomic write with 0o600 permissions and no leftover temp files
    const written1 = writeComplianceExportFile(targetFile, '{"version":"2.1.0"}\n', {
      baseDir: dir,
    });
    expect(written1.mode).toBe('0600');
    expect(written1.bytes_written).toBe(Buffer.byteLength('{"version":"2.1.0"}\n', 'utf8'));
    expect(fs.statSync(targetFile).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dir)).toEqual(['report.sarif']);

    // 2) Safe atomic overwrite of existing regular file
    const written2 = writeComplianceExportFile(targetFile, '{"updated":true}\n');
    expect(written2.sha256_digest).toBe(sha256Hex('{"updated":true}\n'));
    expect(fs.readFileSync(targetFile, 'utf8')).toBe('{"updated":true}\n');

    // 3) Reject empty path, NUL byte, control chars, and raw '..' traversal
    const nulPath = path.join(dir, 'bad\0.sarif');
    const crlfPath = path.join(dir, 'bad\n.sarif');
    const travPath = path.join(dir, '..', 'escape.sarif');
    expect(() => writeComplianceExportFile('', '{}')).toThrow(PathGuardError);
    expect(() => writeComplianceExportFile('   ', '{}')).toThrow(PathGuardError);
    expect(() => writeComplianceExportFile(nulPath, '{}')).toThrow(PathGuardError);
    expect(() => writeComplianceExportFile(crlfPath, '{}')).toThrow(PathGuardError);
    expect(() => writeComplianceExportFile(travPath, '{}')).toThrow(PathGuardError);

    // 4) Reject symlink target file, directory target, symlink parent dir, missing parent dir, and baseDir escape
    const symlinkTarget = path.join(dir, 'link.sarif');
    fs.symlinkSync(targetFile, symlinkTarget);
    expect(() => writeComplianceExportFile(symlinkTarget, '{}')).toThrow(PathGuardError);

    const subDir = path.join(dir, 'subdir');
    fs.mkdirSync(subDir);
    expect(() => writeComplianceExportFile(subDir, '{}')).toThrow(PathGuardError);

    const symlinkParent = path.join(dir, 'sym-parent');
    fs.symlinkSync(subDir, symlinkParent);
    const viaSymlinkParent = path.join(symlinkParent, 'out.sarif');
    expect(() => writeComplianceExportFile(viaSymlinkParent, '{}')).toThrow(PathGuardError);

    const missingParentFile = path.join(dir, 'missing-parent', 'out.sarif');
    expect(() => writeComplianceExportFile(missingParentFile, '{}')).toThrow(PathGuardError);

    expect(() => writeComplianceExportFile(dir, '{}', { baseDir: dir })).toThrow(PathGuardError);
    const outsideBase = () => writeComplianceExportFile(targetFile, '{}', { baseDir: subDir });
    expect(outsideBase).toThrow(PathGuardError);
  });
});
