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
import { CveFeedCache, type NormalizedCveRecord } from '../../src/services/cveMatcher.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/utils/version.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

interface SarifRuleDoc {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: string };
  properties: { tags: string[] };
}

interface SarifResultDoc {
  ruleId: string;
  level: string;
  message: { text: string };
  locations: {
    physicalLocation: { artifactLocation: { uri: string } };
    logicalLocations: { name: string; fullyQualifiedName: string; kind: string }[];
  }[];
  fingerprints: { primaryLocationLineHash: string };
  properties: Record<string, unknown>;
}

interface SarifDoc {
  $schema: string;
  version: string;
  runs: {
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRuleDoc[];
      };
    };
    invocations: { executionSuccessful: boolean; endTimeUtc: string }[];
    results: SarifResultDoc[];
    properties: Record<string, unknown>;
  }[];
}

interface RosGridRouterDoc {
  router_id: string;
  name: string;
  role: string;
  tags: string[];
  status: string;
  routeros_version: string;
  error?: string;
  cis: {
    profile: string;
    score: number;
    summary: Record<string, number>;
    non_passing_findings: { id: string; status: string }[];
  } | null;
  cves: {
    feed_source: string;
    matched_cves: NormalizedCveRecord[];
    unanalyzed_count: number;
  };
  certificates: {
    total: number;
    critical: number;
    warn: number;
    ok: number;
    findings: ComplianceCertificateFinding[];
  };
}

interface RosGridBundleDoc {
  schema_version: string;
  generator: { name: string; version: string };
  generated_at: string;
  fleet_summary: Record<string, number>;
  routers: RosGridRouterDoc[];
  integrity: { algorithm: string; payload_digest_sha256: string };
}

const CVE_54772_SUMMARY =
  'MikroTik RouterOS WinBox unauthenticated account enumeration via timing/response discrepancy.';
const CERT_FULL_DESC =
  'RouterOS /certificate entry is expired, revoked, expiring soon, or uses a weak key.';
const CVE_54772_MSG = `CVE-2024-54772 (MEDIUM, CVSS 3.1=5.3) affects RouterOS 7.17.2 (stable): ${CVE_54772_SUMMARY}`;

function expectPathGuardError(fn: () => unknown, expectedMessage: string): void {
  try {
    fn();
    expect.unreachable(`Expected PathGuardError: ${expectedMessage}`);
  } catch (err) {
    expect(err).toBeInstanceOf(PathGuardError);
    expect((err as PathGuardError).message).toBe(expectedMessage);
  }
}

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
          name: 'ipsec-cert',
          severity: 'WARN',
          days_remaining: 15,
          reason: '   ',
          reasons: ['Expires within 30 days', 'RSA key < 2048'],
          key_size: 1024,
        },
        {
          name: 'www-ssl-cert',
          severity: 'CRITICAL',
          common_name: 'edge-01.isp.local',
          days_remaining: -2,
          usage: ['www-ssl'],
          key_size: 2048,
          expired: true,
          reason: '  Expired cert password=SuperSecretCertPass! Bearer eyJhbGciOi.secret.tok  ',
        },
        {
          name: 'fallback-warn-cert',
          severity: 'WARN',
          reasons: ['   '],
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

      // Verify exact SARIF 2.1.0 driver, rules, results, locations, fingerprints, and properties
      const sarif = JSON.parse(result.serialized_json) as SarifDoc;
      expect(sarif.$schema).toBe(SARIF_SCHEMA_URI);
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs).toHaveLength(1);
      const run = sarif.runs[0]!;
      expect(run.tool.driver.name).toBe(PACKAGE_NAME);
      expect(run.tool.driver.version).toBe(PACKAGE_VERSION);
      expect(run.tool.driver.informationUri).toBe(
        'https://mcp-mikrotik-rest.tecnoconsultores.net/'
      );
      expect(run.invocations[0]).toEqual({ executionSuccessful: true, endTimeUtc: fixedTime });
      expect(run.properties).toEqual({
        fleet_summary: result.summary,
        generated_at: fixedTime,
      });
      expect(run.results).toHaveLength(result.findings_count);
      expect(result.findings_count).toBe(9);

      // Rules deduplicated and strictly sorted (TLS-CERT-WARN inserted before TLS-CERT-CRITICAL)
      const driverRuleIds = run.tool.driver.rules.map((r) => r.id);
      expect(driverRuleIds).toEqual([
        'CIS-1.11',
        'CIS-1.12',
        'CIS-2.05',
        'CVE-2024-54772',
        'CVE-2025-10948',
        'CVE-2026-39042',
        'TLS-CERT-CRITICAL',
        'TLS-CERT-WARN',
      ]);

      // Passing CIS controls, OK certs, and ROUTER-OFFLINE must NOT be emitted
      expect(run.results.some((r) => r.ruleId === 'CIS-1.01')).toBe(false);
      expect(run.results.some((r) => r.ruleId === 'ROUTER-OFFLINE')).toBe(false);
      expect(run.results.some((r) => r.properties.certificate_name === 'healthy-ca')).toBe(false);

      // Verify exact SARIF rule metadata for CIS, CVE, and TLS cert rules
      const ruleById = new Map(run.tool.driver.rules.map((r) => [r.id, r]));
      expect(ruleById.get('CIS-1.11')).toEqual({
        id: 'CIS-1.11',
        name: 'CIS-1.11',
        shortDescription: { text: 'DNS remote requests disabled' },
        fullDescription: { text: 'DNS remote requests disabled' },
        help: { text: 'Set allow-remote-requests=no in /ip/dns unless strictly firewalled.' },
        defaultConfiguration: { level: 'error' },
        properties: { tags: ['mikrotik', 'cis', 'base'] },
      });
      expect(ruleById.get('CIS-2.05')?.defaultConfiguration).toEqual({ level: 'warning' });
      expect(ruleById.get('CIS-2.05')?.properties).toEqual({
        tags: ['mikrotik', 'cis', 'isp'],
      });
      expect(ruleById.get('CVE-2024-54772')).toEqual({
        id: 'CVE-2024-54772',
        name: 'CVE-2024-54772',
        shortDescription: { text: 'CVE-2024-54772 (MEDIUM)' },
        fullDescription: { text: CVE_54772_SUMMARY },
        help: { text: 'Upgrade RouterOS to a patched release addressing this CVE.' },
        defaultConfiguration: { level: 'warning' },
        properties: { tags: ['mikrotik', 'cve', 'nvd', 'medium'] },
      });
      expect(ruleById.get('CVE-2025-10948')?.defaultConfiguration).toEqual({ level: 'error' });
      expect(ruleById.get('CVE-2025-10948')?.properties).toEqual({
        tags: ['mikrotik', 'cve', 'nvd', 'high'],
      });
      expect(ruleById.get('TLS-CERT-CRITICAL')).toEqual({
        id: 'TLS-CERT-CRITICAL',
        name: 'TLS-CERT-CRITICAL',
        shortDescription: { text: 'RouterOS TLS certificate CRITICAL lifecycle alert' },
        fullDescription: { text: CERT_FULL_DESC },
        help: {
          text: 'Renew and re-bind the affected TLS certificate in RouterOS /certificate.',
        },
        defaultConfiguration: { level: 'error' },
        properties: { tags: ['mikrotik', 'tls', 'certificate'] },
      });
      expect(ruleById.get('TLS-CERT-WARN')).toEqual({
        id: 'TLS-CERT-WARN',
        name: 'TLS-CERT-WARN',
        shortDescription: { text: 'RouterOS TLS certificate WARN lifecycle alert' },
        fullDescription: { text: CERT_FULL_DESC },
        help: {
          text: 'Renew and re-bind the affected TLS certificate in RouterOS /certificate.',
        },
        defaultConfiguration: { level: 'warning' },
        properties: { tags: ['mikrotik', 'tls', 'certificate'] },
      });

      // Verify exact SARIF result shapes, levels, locations, fingerprints, and properties
      const cis111 = run.results.find((r) => r.ruleId === 'CIS-1.11')!;
      expect(cis111).toEqual({
        ruleId: 'CIS-1.11',
        level: 'error',
        message: { text: 'DNS remote requests disabled: DNS allow-remote-requests is enabled.' },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'routeros://edge-01/cis/CIS-1.11' },
            },
            logicalLocations: [
              { name: 'edge-01', fullyQualifiedName: 'edge-01/cis/CIS-1.11', kind: 'resource' },
            ],
          },
        ],
        fingerprints: { primaryLocationLineHash: sha256Hex('edge-01|cis|CIS-1.11') },
        properties: {
          router_id: 'edge-01',
          domain: 'cis',
          status: 'FAIL',
          category: 'base',
          routeros_version: '7.17.2 (stable)',
          remediation: 'Set allow-remote-requests=no in /ip/dns unless strictly firewalled.',
        },
      });
      const cis112 = run.results.find((r) => r.ruleId === 'CIS-1.12')!;
      expect(cis112.level).toBe('error');
      expect(cis112.properties.status).toBe('FAIL_CLOSED');
      const cis205 = run.results.find((r) => r.ruleId === 'CIS-2.05')!;
      expect(cis205.level).toBe('warning');
      expect(cis205.properties.status).toBe('WARN');

      const cveMed = run.results.find((r) => r.ruleId === 'CVE-2024-54772')!;
      expect(cveMed).toEqual({
        ruleId: 'CVE-2024-54772',
        level: 'warning',
        message: { text: CVE_54772_MSG },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'routeros://edge-01/cve/CVE-2024-54772' },
            },
            logicalLocations: [
              {
                name: 'edge-01',
                fullyQualifiedName: 'edge-01/cve/CVE-2024-54772',
                kind: 'resource',
              },
            ],
          },
        ],
        fingerprints: { primaryLocationLineHash: sha256Hex('edge-01|cve|CVE-2024-54772') },
        properties: {
          router_id: 'edge-01',
          domain: 'cve',
          severity: 'MEDIUM',
          cvss_version: '3.1',
          cvss_score: 5.3,
          source: 'offline_seed',
          routeros_version: '7.17.2 (stable)',
        },
      });
      const cveHigh = run.results.find((r) => r.ruleId === 'CVE-2025-10948')!;
      expect(cveHigh.level).toBe('error');

      const certCrit = run.results.find((r) => r.properties.certificate_name === 'www-ssl-cert')!;
      expect(certCrit).toEqual({
        ruleId: 'TLS-CERT-CRITICAL',
        level: 'error',
        message: {
          text: "Certificate 'www-ssl-cert': Expired cert password=[REDACTED] Bearer [REDACTED]",
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: 'routeros://edge-01/certificate/www-ssl-cert' },
            },
            logicalLocations: [
              {
                name: 'edge-01',
                fullyQualifiedName: 'edge-01/certificate/www-ssl-cert',
                kind: 'resource',
              },
            ],
          },
        ],
        fingerprints: {
          primaryLocationLineHash: sha256Hex('edge-01|cert|www-ssl-cert|TLS-CERT-CRITICAL'),
        },
        properties: {
          router_id: 'edge-01',
          domain: 'certificate',
          certificate_name: 'www-ssl-cert',
          severity: 'CRITICAL',
          common_name: 'edge-01.isp.local',
          days_remaining: -2,
          usage: ['www-ssl'],
          key_size: 2048,
        },
      });

      const certWarnReasons = run.results.find(
        (r) => r.properties.certificate_name === 'ipsec-cert'
      )!;
      expect(certWarnReasons.level).toBe('warning');
      expect(certWarnReasons.message.text).toBe(
        "Certificate 'ipsec-cert': Expires within 30 days; RSA key < 2048"
      );

      const certFallback = run.results.find(
        (r) => r.properties.certificate_name === 'fallback-warn-cert'
      )!;
      expect(certFallback.level).toBe('warning');
      expect(certFallback.message.text).toBe(
        "Certificate 'fallback-warn-cert': TLS certificate 'fallback-warn-cert' flagged as WARN."
      );
      expect(certFallback.properties).toEqual({
        router_id: 'edge-01',
        domain: 'certificate',
        certificate_name: 'fallback-warn-cert',
        severity: 'WARN',
      });
      expect(Object.hasOwn(certFallback.properties, 'common_name')).toBe(false);

      // Secret redaction guaranteed
      expect(result.serialized_json).not.toContain('SuperSecretCertPass!');
      expect(result.serialized_json).not.toContain('eyJhbGciOi.secret.tok');
      expect(result.serialized_json).toContain('[REDACTED]');

      // Summary totals accurate (1 FAIL + 1 FAIL_CLOSED = 2 failed, 1 WARN -> score 93)
      expect(result.summary).toEqual({
        routers_total: 1,
        routers_online: 1,
        routers_offline: 0,
        average_cis_score: 93,
        cis_failed_total: 2,
        cis_warned_total: 1,
        cve_matches_total: 3,
        cert_critical_total: 1,
        cert_warn_total: 2,
      });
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
      expect(Object.hasOwn(bundle, 'written_path')).toBe(false);
      expect(bundle.routers_evaluated).toBe(2);
      expect(bundle.findings_count).toBe(4);
      expect(bundle.summary).toEqual({
        routers_total: 2,
        routers_online: 2,
        routers_offline: 0,
        average_cis_score: 100,
        cis_failed_total: 0,
        cis_warned_total: 0,
        cve_matches_total: 3,
        cert_critical_total: 0,
        cert_warn_total: 1,
      });

      const parsed = JSON.parse(bundle.serialized_json) as RosGridBundleDoc;
      expect(parsed.schema_version).toBe(ROSGRID_BUNDLE_SCHEMA_VERSION);
      expect(parsed.generator).toEqual({ name: PACKAGE_NAME, version: PACKAGE_VERSION });
      expect(parsed.generated_at).toBe('2026-12-07T19:00:00.000Z');
      expect(parsed.integrity.algorithm).toBe('sha256');
      expect(parsed.integrity.payload_digest_sha256).toMatch(/^[0-9a-f]{64}$/);
      // Re-verify payload digest mathematically
      const { integrity, ...bodyWithoutIntegrity } = parsed;
      expect(integrity.algorithm).toBe('sha256');
      expect(sha256Hex(JSON.stringify(bodyWithoutIntegrity))).toBe(integrity.payload_digest_sha256);
      expect(sha256Hex(bundle.serialized_json)).toBe(bundle.sha256_digest);

      // Verify full RoSGrid router entries for online fleet
      const edgeEntry = parsed.routers.find((r) => r.router_id === 'edge-01')!;
      expect(edgeEntry.name).toBe('Edge BGP 01');
      expect(edgeEntry.role).toBe('EDGE_BGP');
      expect(edgeEntry.tags).toEqual(['prod', 'isp']);
      expect(edgeEntry.status).toBe('online');
      expect(edgeEntry.routeros_version).toBe('7.17.2 (stable)');
      expect(Object.hasOwn(edgeEntry, 'error')).toBe(false);
      expect(edgeEntry.cis?.profile).toBe('all');
      expect(edgeEntry.cis?.score).toBe(100);
      expect(edgeEntry.cis?.non_passing_findings).toEqual([]);
      expect(edgeEntry.cves.feed_source).toBe('offline_seed');
      expect(edgeEntry.cves.matched_cves).toHaveLength(3);
      expect(edgeEntry.cves.unanalyzed_count).toBe(0);
      expect(edgeEntry.certificates).toEqual({
        total: 1,
        critical: 0,
        warn: 1,
        ok: 0,
        findings: [
          {
            name: 'edge-tls',
            severity: 'WARN',
            days_remaining: 12,
            reason: 'Expiring soon',
          },
        ],
      });

      const corpEntry = parsed.routers.find((r) => r.router_id === 'corp-02')!;
      expect(corpEntry.certificates.total).toBe(1);
      expect(corpEntry.certificates.ok).toBe(1);
      expect(corpEntry.cves.matched_cves).toEqual([]);

      // 2) auditCertificates returning raw array, cis_profile: 'base', include_cve: false & RBAC filtering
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
        cis_profile: 'base',
        include_cve: false,
        auditCertificates: async () => [{ name: 'arr-cert', severity: 'CRITICAL' }],
      });
      expect(filtered.routers_evaluated).toBe(1);
      expect(filtered.findings_count).toBe(1);
      expect(filtered.summary.cert_critical_total).toBe(1);
      expect(filtered.summary.cve_matches_total).toBe(0);
      const filteredDoc = filtered.document as unknown as RosGridBundleDoc;
      expect(filteredDoc.routers[0]?.cis?.profile).toBe('base');
      expect(filteredDoc.routers[0]?.cves.feed_source).toBe('disabled');

      // 3) auditCertificates callback throwing fails closed with CRITICAL synthetic finding
      const failClosedCert = await exportFleetCompliance(inv, clients, {
        format: 'sarif',
        router_id: 'corp-02',
        auditCertificates: async () => {
          throw new Error('HTTP 403 /certificate unavailable');
        },
      });
      expect(failClosedCert.routers_evaluated).toBe(1);
      expect(failClosedCert.findings_count).toBe(1);
      expect(failClosedCert.summary.cert_critical_total).toBe(1);
      expect(
        (failClosedCert.document as unknown as SarifDoc).runs[0]?.results[0]?.message.text
      ).toContain('FAIL_CLOSED');

      // 4) Default export audits live RouterOS certificates; explicit empty static map yields clean empty list
      const defaultCertBundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        router_id: 'corp-02',
      });
      const defaultCertDoc = defaultCertBundle.document as unknown as RosGridBundleDoc;
      expect(defaultCertDoc.routers[0]?.certificates.total).toBe(1);
      expect(defaultCertDoc.routers[0]?.certificates.ok).toBe(1);

      const noCertBundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        router_id: 'corp-02',
        certificate_findings_by_router: { 'corp-02': [] },
      });
      const noCertDoc = noCertBundle.document as unknown as RosGridBundleDoc;
      expect(noCertDoc.routers[0]?.certificates).toEqual({
        total: 0,
        critical: 0,
        warn: 0,
        ok: 0,
        findings: [],
      });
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
      const doc = sarif.document as unknown as SarifDoc;
      const run = doc.runs[0]!;
      const results = run.results;
      const driverRuleIds = run.tool.driver.rules.map((r) => r.id);
      expect(driverRuleIds).toEqual([...driverRuleIds].sort((a, b) => a.localeCompare(b)));
      expect(driverRuleIds.indexOf('CVE-2026-99999')).toBeLessThan(
        driverRuleIds.indexOf('ROUTER-OFFLINE')
      );

      const offlineRule = run.tool.driver.rules.find((r) => r.id === 'ROUTER-OFFLINE')!;
      expect(offlineRule).toEqual({
        id: 'ROUTER-OFFLINE',
        name: 'ROUTER-OFFLINE',
        shortDescription: { text: 'Router unreachable during compliance evaluation' },
        fullDescription: {
          text: 'Target RouterOS device could not be queried for compliance audit.',
        },
        help: { text: 'Verify management reachability, TLS pin, and REST credentials.' },
        defaultConfiguration: { level: 'warning' },
        properties: { tags: ['mikrotik', 'availability'] },
      });

      const offlineResult = results.find((r) => r.ruleId === 'ROUTER-OFFLINE')!;
      expect(offlineResult.level).toBe('warning');
      expect(offlineResult.message.text).toMatch(/^Router 'corp-02' unreachable: .+/);
      expect(offlineResult.message.text).not.toBe(
        "Router 'corp-02' unreachable: connection failed"
      );
      expect(run.invocations[0]?.executionSuccessful).toBe(false);
      expect(offlineResult.locations).toEqual([
        {
          physicalLocation: {
            artifactLocation: { uri: 'routeros://corp-02/availability/offline' },
          },
          logicalLocations: [
            {
              name: 'corp-02',
              fullyQualifiedName: 'corp-02/availability/offline',
              kind: 'resource',
            },
          ],
        },
      ]);
      expect(offlineResult.fingerprints).toEqual({
        primaryLocationLineHash: sha256Hex('corp-02|availability|offline'),
      });
      expect(offlineResult.properties).toEqual({
        router_id: 'corp-02',
        domain: 'availability',
        status: 'offline',
      });

      const lowCveResult = results.find((r) => r.ruleId === 'CVE-2026-99999')!;
      expect(lowCveResult.level).toBe('note');

      const bundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        include_cve: false,
      });
      expect(bundle.summary.routers_offline).toBe(1);
      expect(bundle.findings_count).toBe(1);
      const bundleDoc = bundle.document as unknown as RosGridBundleDoc;
      const offlineEntry = bundleDoc.routers.find((r) => r.router_id === 'corp-02')!;
      expect(offlineEntry.status).toBe('offline');
      expect(offlineEntry.routeros_version).toBe('unknown');
      expect(typeof offlineEntry.error).toBe('string');
      expect(offlineEntry.error!.length).toBeGreaterThan(0);
      expect(offlineEntry.cis).toBeNull();
      expect(offlineEntry.cves.feed_source).toBe('disabled');
      expect(offlineEntry.certificates).toEqual({
        total: 0,
        critical: 0,
        warn: 0,
        ok: 0,
        findings: [],
      });

      // All-offline fleet has average_cis_score === 0 and cve feed_source === 'unavailable'
      const offlineOnly = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        router_id: 'corp-02',
      });
      expect(offlineOnly.summary.routers_online).toBe(0);
      expect(offlineOnly.summary.routers_offline).toBe(1);
      expect(offlineOnly.summary.average_cis_score).toBe(0);
      const offlineOnlyDoc = offlineOnly.document as unknown as RosGridBundleDoc;
      expect(offlineOnlyDoc.routers[0]?.cves.feed_source).toBe('unavailable');

      try {
        await exportFleetCompliance(inv, clients, {
          format: 'xml' as unknown as 'sarif',
        });
        expect.unreachable('Expected ComplianceExportError for unsupported format');
      } catch (err) {
        expect(err).toBeInstanceOf(ComplianceExportError);
        const ce = err as ComplianceExportError;
        expect(ce.name).toBe('ComplianceExportError');
        expect(ce.code).toBe('INVALID_EXPORT_FORMAT');
        expect(ce.message).toBe(
          "Unsupported compliance export format 'xml'. Expected 'sarif' or 'rosgrid-bundle'."
        );
      }
    } finally {
      await clients.closeAll();
    }
  });

  it('covers cached NVD CVE severities, null CVSS score, unanalyzed count, SARIF first-wins dedup, bundle finding math, and output_base_dir enforcement', async () => {
    const { inv, clients } = createTwoRouterFleet();
    const origDns = { ...mockOnline.state.singletons['ip/dns'] };
    const origBgp1 = { ...mockOnline.state.tables['routing/bgp/connection']![0]! };
    const origBgp2 = { ...mockSecond.state.tables['routing/bgp/connection']![0]! };
    try {
      // edge-01: CIS-1.11 FAIL + CIS-2.05 WARN; corp-02: CIS-2.05 FAIL (first-wins rule level check)
      mockOnline.state.singletons['ip/dns']!['allow-remote-requests'] = 'true';
      delete mockOnline.state.tables['routing/bgp/connection']![0]!['tcp-md5-key'];
      mockSecond.state.tables['routing/bgp/connection']![0]!['tcp-md5-key'] = '';

      const seededCache = new CveFeedCache();
      const customCatalog: readonly NormalizedCveRecord[] = [
        {
          cve_id: 'CVE-2026-10001',
          summary: 'Critical lowercase severity with null CVSS score.',
          cvss_version: 'unknown',
          cvss_score: null,
          severity: 'critical',
          affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20' }],
          source: 'nvd_live',
        },
        {
          cve_id: 'CVE-2026-10002',
          summary: 'High severity RouterOS issue.',
          cvss_version: '3.1',
          cvss_score: 8.1,
          severity: 'HIGH',
          affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20' }],
          source: 'nvd_live',
        },
        {
          cve_id: 'CVE-2026-10003',
          summary: 'Medium severity RouterOS issue.',
          cvss_version: '3.1',
          cvss_score: 5.5,
          severity: 'MEDIUM',
          affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20' }],
          source: 'nvd_live',
        },
        {
          cve_id: 'CVE-2026-10004',
          summary: 'Low severity RouterOS issue.',
          cvss_version: '3.1',
          cvss_score: 2.1,
          severity: 'LOW',
          affected_ranges: [{ minInclusive: '7.0', maxExclusive: '7.20' }],
          source: 'nvd_live',
        },
        {
          cve_id: 'CVE-2026-10005',
          summary: 'Unanalyzed CVE without structured ranges.',
          cvss_version: '3.1',
          cvss_score: 5.0,
          severity: 'MEDIUM',
          affected_ranges: [],
          source: 'nvd_live',
        },
      ];
      seededCache.set(customCatalog);
      const forbiddenFetch: typeof fetch = async () => {
        throw new Error('Must serve from provided CveFeedCache');
      };

      const sarif = await exportFleetCompliance(inv, clients, {
        format: 'sarif',
        offline_cve_only: false,
        cve_cache: seededCache,
        nvd_fetch_fn: forbiddenFetch,
      });
      const sarifDoc = sarif.document as unknown as SarifDoc;
      const run = sarifDoc.runs[0]!;
      const byRule = new Map(run.tool.driver.rules.map((r) => [r.id, r]));

      // First-wins dedup: edge-01 emitted CIS-2.05 as WARN before corp-02 emitted FAIL
      expect(byRule.get('CIS-2.05')?.defaultConfiguration.level).toBe('warning');
      expect(byRule.get('CVE-2026-10001')?.properties.tags).toEqual([
        'mikrotik',
        'cve',
        'nvd',
        'critical',
      ]);

      const critCve = run.results.find((r) => r.ruleId === 'CVE-2026-10001')!;
      expect(critCve.level).toBe('error');
      expect(critCve.message.text).toBe(
        'CVE-2026-10001 (critical, CVSS unknown=n/a) affects RouterOS 7.17.2 (stable): Critical lowercase severity with null CVSS score.'
      );
      expect(run.results.find((r) => r.ruleId === 'CVE-2026-10002')?.level).toBe('error');
      expect(run.results.find((r) => r.ruleId === 'CVE-2026-10003')?.level).toBe('warning');
      expect(run.results.find((r) => r.ruleId === 'CVE-2026-10004')?.level).toBe('note');

      // Bundle with CIS (2) + CVEs (4) + certs (1 CRITICAL, 1 WARN, 1 OK) -> findings_count === 8
      const bundle = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        router_id: 'edge-01',
        offline_cve_only: false,
        cve_cache: seededCache,
        nvd_fetch_fn: forbiddenFetch,
        certificate_findings_by_router: {
          'edge-01': [
            { name: 'c1', severity: 'CRITICAL' },
            { name: 'c2', severity: 'WARN' },
            { name: 'c3', severity: 'OK' },
          ],
        },
      });
      expect(bundle.findings_count).toBe(8);
      const bundleDoc = bundle.document as unknown as RosGridBundleDoc;
      const edgeRow = bundleDoc.routers[0]!;
      expect(edgeRow.cves.feed_source).toBe('nvd_cache');
      expect(edgeRow.cves.unanalyzed_count).toBe(1);
      expect(edgeRow.cis?.non_passing_findings).toHaveLength(2);
      expect(edgeRow.cis?.non_passing_findings.every((f) => f.status !== 'PASS')).toBe(true);

      // output_base_dir containment enforced by exportFleetCompliance
      const outDir = makeTempDir('mcp-export-base-');
      const restrictedSub = path.join(outDir, 'restricted');
      fs.mkdirSync(restrictedSub);
      await expect(
        exportFleetCompliance(inv, clients, {
          format: 'rosgrid-bundle',
          router_id: 'corp-02',
          output_path: path.join(outDir, 'outside.json'),
          output_base_dir: restrictedSub,
        })
      ).rejects.toThrow(PathGuardError);

      const directOut = path.join(outDir, 'no-base.json');
      const writtenNoBase = await exportFleetCompliance(inv, clients, {
        format: 'rosgrid-bundle',
        router_id: 'corp-02',
        output_path: directOut,
      });
      expect(writtenNoBase.written_path).toBe(directOut);
    } finally {
      mockOnline.state.singletons['ip/dns'] = origDns;
      mockOnline.state.tables['routing/bgp/connection']![0] = origBgp1;
      mockSecond.state.tables['routing/bgp/connection']![0] = origBgp2;
      await clients.closeAll();
    }
  });

  it('enforces atomic 0o600 writes and rejects path traversal, symlinks, control chars, directories, non-tmp symlinks, and baseDir escapes', () => {
    const dir = makeTempDir('mcp-write-compliance-');
    const targetFile = path.join(dir, 'report.sarif');

    // 1) Initial atomic write with UTF-8 multibyte content, 0o600 permissions, and no leftover temps
    const initialContent = '{"version":"2.1.0","label":"café"}\n';
    const written1 = writeComplianceExportFile(targetFile, initialContent, {
      baseDir: dir,
    });
    expect(written1.mode).toBe('0600');
    expect(written1.bytes_written).toBe(Buffer.byteLength(initialContent, 'utf8'));
    expect(fs.statSync(targetFile).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dir)).toEqual(['report.sarif']);

    // 2) Safe atomic overwrite of existing regular file
    const written2 = writeComplianceExportFile(targetFile, '{"updated":true}\n');
    expect(written2.sha256_digest).toBe(sha256Hex('{"updated":true}\n'));
    expect(fs.readFileSync(targetFile, 'utf8')).toBe('{"updated":true}\n');

    // 3) Reject empty path, NUL byte, control chars, and raw '..' traversal with exact messages
    const nulPath = path.join(dir, 'bad\0.sarif');
    const crlfPath = path.join(dir, 'bad\n.sarif');
    const travPath = `${dir}/../escape.sarif`;
    expectPathGuardError(
      () => writeComplianceExportFile('', '{}'),
      'Compliance export path must be non-empty without control chars.'
    );
    expectPathGuardError(
      () => writeComplianceExportFile('   ', '{}'),
      'Compliance export path must be non-empty without control chars.'
    );
    expectPathGuardError(() => writeComplianceExportFile(nulPath, '{}'), 'Path contains NUL byte.');
    expectPathGuardError(
      () => writeComplianceExportFile(crlfPath, '{}'),
      'Compliance export path must be non-empty without control chars.'
    );
    expectPathGuardError(
      () => writeComplianceExportFile(travPath, '{}'),
      'Path traversal ("..") is forbidden in compliance export path.'
    );

    // 4) Reject symlink target, directory target, symlink parent, nested tmp symlink ancestor, missing parent, and baseDir escape
    const symlinkTarget = path.join(dir, 'link.sarif');
    fs.symlinkSync(targetFile, symlinkTarget);
    expectPathGuardError(
      () => writeComplianceExportFile(symlinkTarget, '{}'),
      `Export target '${symlinkTarget}' must not be a symlink or directory.`
    );

    const subDir = path.join(dir, 'subdir');
    fs.mkdirSync(subDir);
    expectPathGuardError(
      () => writeComplianceExportFile(subDir, '{}'),
      `Export target '${subDir}' must not be a symlink or directory.`
    );

    const symlinkParent = path.join(dir, 'sym-parent');
    fs.symlinkSync(subDir, symlinkParent);
    const viaSymlinkParent = path.join(symlinkParent, 'out.sarif');
    expectPathGuardError(
      () => writeComplianceExportFile(viaSymlinkParent, '{}'),
      `Parent directory '${symlinkParent}' must exist and be a real non-symlink directory.`
    );

    // Nested real directory beneath a symlinked ancestor inside os.tmpdir() hits tmpRoot branch
    const realBranch = path.join(dir, 'real-branch');
    fs.mkdirSync(path.join(realBranch, 'nested'), { recursive: true });
    const symBranch = path.join(dir, 'sym-branch');
    fs.symlinkSync(realBranch, symBranch);
    const tmpRoot = path.resolve(os.tmpdir());
    const realTmp = fs.realpathSync(tmpRoot);
    const expectedSymSegment = path.join(realTmp, path.relative(tmpRoot, symBranch));
    expectPathGuardError(
      () => writeComplianceExportFile(path.join(symBranch, 'nested', 'out.sarif'), '{}'),
      `Symlink segment detected at '${expectedSymSegment}'.`
    );

    const missingParentFile = path.join(dir, 'missing-parent', 'out.sarif');
    expectPathGuardError(
      () => writeComplianceExportFile(missingParentFile, '{}'),
      `Parent directory '${path.dirname(missingParentFile)}' must exist and be a real non-symlink directory.`
    );

    expectPathGuardError(
      () => writeComplianceExportFile(dir, '{}', { baseDir: dir }),
      'Compliance export path must name a file inside baseDir.'
    );
    expectPathGuardError(
      () => writeComplianceExportFile(targetFile, '{}', { baseDir: subDir }),
      `Path '${targetFile}' escapes root '${subDir}'.`
    );

    // 5) Non-ENOENT lstat error (ENOTDIR when traversing under regular file) propagates raw errno
    try {
      writeComplianceExportFile(path.join(targetFile, 'sub', 'out.sarif'), '{}');
      expect.unreachable('Expected ENOTDIR error');
    } catch (err) {
      expect(err).not.toBeInstanceOf(PathGuardError);
      expect((err as NodeJS.ErrnoException).code).toBe('ENOTDIR');
    }

    // 6) Non-tmpdir / non-home parent paths fall back to root boundary symlink validation
    const prevTmpDir = process.env.TMPDIR;
    const prevHome = process.env.HOME;
    const altTmp = makeTempDir('mcp-alt-tmp-');
    const outsideTmpRoot = fs.realpathSync(makeTempDir('mcp-nontmp-root-'));
    try {
      process.env.TMPDIR = altTmp;
      process.env.HOME = altTmp;
      const cleanOutside = path.join(outsideTmpRoot, 'direct.sarif');
      const writtenOutside = writeComplianceExportFile(cleanOutside, '{"ok":true}\n');
      expect(writtenOutside.path).toBe(cleanOutside);

      const extReal = path.join(outsideTmpRoot, 'ext-real');
      fs.mkdirSync(path.join(extReal, 'leaf'), { recursive: true });
      const extSym = path.join(outsideTmpRoot, 'ext-sym');
      fs.symlinkSync(extReal, extSym);
      const symLeafParent = path.join(extSym, 'leaf');
      expectPathGuardError(
        () => writeComplianceExportFile(path.join(symLeafParent, 'out.sarif'), '{}'),
        `Symlink segment detected at '${extSym}'.`
      );
    } finally {
      if (prevTmpDir === undefined) {
        delete process.env.TMPDIR;
      } else {
        process.env.TMPDIR = prevTmpDir;
      }
      if (prevHome === undefined) {
        delete process.env.HOME;
      } else {
        process.env.HOME = prevHome;
      }
    }

    // 7) Write failure inside read-only parent propagates error via catch/cleanup path
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      const roDir = makeTempDir('mcp-ro-export-');
      fs.chmodSync(roDir, 0o500);
      try {
        expect(() => writeComplianceExportFile(path.join(roDir, 'denied.sarif'), '{}')).toThrow();
      } finally {
        fs.chmodSync(roDir, 0o700);
      }
    }
  });
});
