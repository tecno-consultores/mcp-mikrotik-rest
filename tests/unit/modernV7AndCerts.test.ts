// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry, MikrotikRestError } from '../../src/mikrotik/client.js';
import {
  CERTIFICATE_SAFE_PROPLIST,
  auditRouterCertificates,
  getBestEffortCertificatesSummary,
  summarizeCertificateReport,
} from '../../src/services/certLifecycle.js';
import { getRouterHealth } from '../../src/services/diagnostics/health.js';
import { MODERN_V7_DOMAINS, inspectModernRouterOsV7 } from '../../src/services/modernV7.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const FIXED_NOW_MS = Date.UTC(2026, 11, 1, 0, 0, 0);

describe('TLS Certificate Lifecycle & Modern RouterOS v7 Inspector', () => {
  let mock: MockRouterOsServer;
  let chrMock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-01.isp.local', version: '7.24.1 (stable)' });
    chrMock = new MockRouterOsServer({
      identity: 'chr-01.lab',
      version: '7.15.3 (long-term)',
      chrMode: true,
    });
    await Promise.all([mock.start(), chrMock.start()]);
  });

  afterAll(async () => {
    await Promise.all([mock.close(), chrMock.close()]);
  });

  beforeEach(() => {
    mock.requests.length = 0;
    chrMock.requests.length = 0;
    mock.forcedStatusByPath.clear();
    chrMock.forcedStatusByPath.clear();
    mock.customPostHandlers.clear();
    chrMock.customPostHandlers.clear();
  });

  function createClientFor(server: MockRouterOsServer, routerId = 'edge-01') {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_ROUTER_ID: routerId,
      MIKROTIK_HOST: server.origin,
      MIKROTIK_USERNAME: server.username,
      MIKROTIK_PASSWORD: server.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: server.fingerprintSha256,
    };
    const cfg = parseRuntimeEnv(env);
    const inventory = loadFleetInventory(cfg, env);
    const registry = new MikrotikClientRegistry(inventory);
    return { registry, client: registry.getClient(routerId) };
  }

  describe('auditRouterCertificates & health integration', () => {
    it('audits cert severities, usage cross-refs, weak RSA, and excludes private keys', async () => {
      const { registry, client } = createClientFor(mock);
      mock.state.tables['ip/service'] = [
        {
          '.id': '*1',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 'web-ok',
          port: '443',
        },
        {
          '.id': '*2',
          name: 'api-ssl',
          disabled: 'false',
          certificate: 'web-ok',
          port: '8729',
        },
        {
          '.id': '*3',
          name: 'api-ssl',
          disabled: 'true',
          certificate: 'unused-weak',
          port: '8729',
        },
        {
          '.id': '*4',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 'none',
          port: '443',
        },
        {
          '.id': '*5',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 12345,
          port: '443',
        },
      ];
      mock.state.tables['ip/ipsec/identity'] = [
        {
          '.id': '*1',
          peer: 'site-b',
          certificate: 'ipsec-crit',
          'remote-certificate': 'remote-ca',
          disabled: 'false',
          secret: 'IPSEC_SECRET_NEVER_REQUESTED',
        },
        {
          '.id': '*2',
          peer: 'site-disabled',
          certificate: 'unused-weak',
          disabled: 'true',
        },
      ];
      mock.state.tables.certificate = [
        {
          '.id': '*1',
          name: 'web-ok',
          'common-name': 'edge-01.isp.local',
          issuer: 'CN=ISP Root CA',
          'key-type': 'ec',
          'key-size': 'prime256v1',
          'invalid-after': '2027-03-01 00:00:00',
          expired: 'false',
          revoked: 'false',
          trusted: 'true',
          'private-key': 'PRIVATE_KEY_MATERIAL_DO_NOT_LEAK',
        },
        {
          '.id': '*2',
          name: 'acme-warn',
          'common-name': 'portal.isp.local',
          issuer: 'CN=R10',
          'key-type': 'rsa',
          'key-size': '2048',
          'invalid-after': 'dec/16/2026 00:00:00',
          acme: 'true',
          trusted: 'true',
        },
        {
          '.id': '*3',
          name: 'ipsec-crit',
          'common-name': 'vpn.isp.local',
          'key-type': 'rsa',
          'key-size': '2048',
          'invalid-after': '2026-12-04T00:00:00Z',
          trusted: 'true',
        },
        {
          '.id': '*4',
          name: 'expired-past',
          'common-name': 'old.isp.local',
          'key-type': 'rsa',
          'key-size': '4096',
          'invalid-after': '2026-11-25',
          expired: 'false',
        },
        {
          '.id': '*5',
          name: 'revoked-cert',
          'common-name': 'revoked.isp.local',
          'key-type': 'rsa',
          'key-size': '1024',
          'expires-after': '20d',
          revoked: 'true',
        },
        {
          '.id': '*6',
          name: 'unused-weak',
          'key-size': '1024',
          'expires-after': '90d',
        },
        {
          '.id': '*7',
          name: 'remote-ca',
          'key-size': '256',
          ca: 'true',
          'invalid-after': 'not-a-valid-date',
          'expires-after': '0s',
        },
        {
          'common-name': 'no-name-cert',
          'invalid-after': '   ',
          'expires-after': 'invalid-duration',
        },
        {
          expired: 'true',
        },
      ];

      try {
        const report = await auditRouterCertificates(client, 'edge-01', {
          nowMs: FIXED_NOW_MS,
          warnDays: 30,
          criticalDays: 7,
        });

        // Verify explicit .proplist used on /certificate and private key material never leaked
        const certReq = mock.requests.find((r) => r.path === 'certificate/print');
        expect(certReq).toBeDefined();
        const sentProplist = (certReq?.body as Record<string, unknown>)['.proplist'] as string[];
        expect(sentProplist).toEqual([...CERTIFICATE_SAFE_PROPLIST]);
        expect(sentProplist).not.toContain('private-key');
        expect(JSON.stringify(report)).not.toContain('PRIVATE_KEY_MATERIAL_DO_NOT_LEAK');
        expect(JSON.stringify(report)).not.toContain('IPSEC_SECRET_NEVER_REQUESTED');

        expect(report.router_id).toBe('edge-01');
        expect(report.total_certificates).toBe(9);
        expect(report.summary.status).toBe('CRITICAL');
        expect(report.summary.ok).toBe(2);
        expect(report.summary.warn).toBe(2);
        expect(report.summary.critical).toBe(5);

        const webOk = report.findings.find((f) => f.name === 'web-ok');
        expect(webOk?.severity).toBe('OK');
        expect(webOk?.usage).toEqual(['www-ssl', 'api-ssl']);
        expect(webOk?.days_until_expiry).toBe(90);

        const acmeWarn = report.findings.find((f) => f.name === 'acme-warn');
        expect(acmeWarn?.severity).toBe('WARN');
        expect(acmeWarn?.usage).toEqual(['acme']);
        expect(acmeWarn?.reasons).toEqual(['EXPIRING_SOON']);
        expect(acmeWarn?.days_until_expiry).toBe(15);

        const ipsecCrit = report.findings.find((f) => f.name === 'ipsec-crit');
        expect(ipsecCrit?.severity).toBe('CRITICAL');
        expect(ipsecCrit?.usage).toEqual(['ipsec']);
        expect(ipsecCrit?.reasons).toEqual(['EXPIRING_CRITICAL']);
        expect(ipsecCrit?.days_until_expiry).toBe(3);

        const expiredPast = report.findings.find((f) => f.name === 'expired-past');
        expect(expiredPast?.severity).toBe('CRITICAL');
        expect(expiredPast?.expired).toBe(true);
        expect(expiredPast?.reasons).toEqual(['EXPIRED']);

        const revokedCert = report.findings.find((f) => f.name === 'revoked-cert');
        expect(revokedCert?.severity).toBe('CRITICAL');
        expect(revokedCert?.revoked).toBe(true);
        expect(revokedCert?.reasons).toEqual(['EXPIRING_SOON', 'REVOKED', 'WEAK_RSA_KEY']);

        const unusedWeak = report.findings.find((f) => f.name === 'unused-weak');
        expect(unusedWeak?.severity).toBe('WARN');
        expect(unusedWeak?.usage).toEqual(['unused']);
        expect(unusedWeak?.reasons).toEqual(['WEAK_RSA_KEY']);

        const remoteCa = report.findings.find((f) => f.name === 'remote-ca');
        expect(remoteCa?.usage).toEqual(['ipsec', 'ca']);
        expect(remoteCa?.expired).toBe(true);
        expect(remoteCa?.reasons).not.toContain('WEAK_RSA_KEY');

        const noName = report.findings.find((f) => f.name === 'no-name-cert');
        expect(noName?.id).toBeUndefined();
        expect(noName?.days_until_expiry).toBeNull();
        expect(noName?.severity).toBe('OK');

        const unnamed = report.findings.find((f) => f.name === 'unnamed');
        expect(unnamed?.expired).toBe(true);
        expect(unnamed?.severity).toBe('CRITICAL');

        // Health summary integration
        const health = await getRouterHealth(client, { nowMs: FIXED_NOW_MS });
        expect(health.certificates_summary.available).toBe(true);
        expect(health.certificates_summary.total).toBe(9);
        expect(health.certificates_summary.status).toBe('CRITICAL');
        expect(health.certificates_summary.soonest_expiry_days).toBe(-6);
      } finally {
        delete mock.state.tables.certificate;
        delete mock.state.tables['ip/ipsec/identity'];
        await registry.closeAll();
      }
    });

    it('handles empty certs, WARN status, threshold fallbacks, and health degradation', async () => {
      const { registry, client } = createClientFor(mock);
      try {
        // Empty table -> OK + null soonest_expiry_days
        mock.state.tables.certificate = [];
        mock.forcedStatusByPath.set('ip/service/print', 403);
        mock.forcedStatusByPath.set('ip/ipsec/identity/print', 404);
        const emptyReport = await auditRouterCertificates(client, 'edge-01', {
          nowMs: Number.NaN,
          warnDays: -5,
          criticalDays: Number.NaN,
        });
        expect(emptyReport.summary.status).toBe('OK');
        expect(emptyReport.thresholds).toEqual({ warn_days: 30, critical_days: 7 });
        const emptySummary = summarizeCertificateReport(emptyReport);
        expect(emptySummary.soonest_expiry_days).toBeNull();
        expect(emptySummary.status).toBe('OK');

        // WARN-only overall severity + warnDays clamped when warnDays < criticalDays
        mock.state.tables.certificate = [
          {
            '.id': '*1',
            name: 'warn-only',
            'key-type': 'rsa',
            'key-size': '1024',
            'invalid-after': '2027-06-01 00:00:00',
          },
          {
            '.id': '*2',
            name: 'ok-date-invalid-parts',
            'invalid-after': '2027 06 01 extra',
          },
        ];
        const warnReport = await auditRouterCertificates(client, 'edge-01', {
          nowMs: FIXED_NOW_MS,
          warnDays: 5,
          criticalDays: 14,
        });
        expect(warnReport.thresholds).toEqual({ warn_days: 14, critical_days: 14 });
        expect(warnReport.summary.status).toBe('WARN');

        // Health degrades cleanly when /certificate returns 404 or 500
        delete mock.state.tables.certificate;
        mock.forcedStatusByPath.clear();
        const healthDegraded = await getRouterHealth(client);
        expect(healthDegraded.certificates_summary.available).toBe(false);
        expect(healthDegraded.certificates_summary.status).toBe('UNAVAILABLE');
        expect(healthDegraded.certificates_summary.soonest_expiry_days).toBeNull();
        expect(healthDegraded.certificates_summary.error).toBeDefined();

        const summaryDirect = await getBestEffortCertificatesSummary(client, 'edge-01');
        expect(summaryDirect.available).toBe(false);

        // Default options path (no 3rd arg)
        mock.state.tables.certificate = [];
        const defaultOptsReport = await auditRouterCertificates(client, 'edge-01');
        expect(defaultOptsReport.total_certificates).toBe(0);
      } finally {
        delete mock.state.tables.certificate;
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });
  });

  describe('inspectModernRouterOsV7 across all 9 domains', () => {
    it('exports the exact 9 RouterOS v7 domains', () => {
      expect(MODERN_V7_DOMAINS).toEqual([
        'certificates',
        'wireguard_vpn',
        'ipsec_ikev2',
        'containers',
        'netwatch_v7',
        'bgp_evpn_rpki',
        'doh',
        'vrf',
        'ipv6_nd',
      ]);
    });

    it('inspects certificates domain, degrades on 404/400/501, and rethrows 403', async () => {
      const { registry, client } = createClientFor(mock);
      try {
        mock.state.tables.certificate = [
          {
            '.id': '*1',
            name: 'edge-cert',
            'key-type': 'ec',
            'key-size': 'prime256v1',
            'invalid-after': '2027-06-01 00:00:00',
          },
        ];
        const okRes = await inspectModernRouterOsV7(client, 'edge-01', 'certificates', {
          nowMs: FIXED_NOW_MS,
        });
        expect(okRes.status).toBe('OK');
        expect(okRes.domain).toBe('certificates');
        expect(okRes.summary?.total_certificates).toBe(1);
        expect(okRes.findings).toHaveLength(1);

        delete mock.state.tables.certificate;
        const unsupported = await inspectModernRouterOsV7(client, 'edge-01', 'certificates', {
          nowMs: FIXED_NOW_MS,
        });
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
        expect(unsupported.domain).toBe('certificates');

        mock.forcedStatusByPath.set('certificate/print', 403);
        await expect(
          inspectModernRouterOsV7(client, 'edge-01', 'certificates')
        ).rejects.toBeInstanceOf(MikrotikRestError);
      } finally {
        delete mock.state.tables.certificate;
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });

    it('inspects wireguard_vpn without keys and detects stale handshakes & CIDR overlaps', async () => {
      const { registry, client } = createClientFor(mock);
      const savedWg = mock.state.tables['interface/wireguard'];
      mock.state.tables['interface/wireguard'] = [
        {
          '.id': '*1',
          name: 'wg0',
          'listen-port': '51820',
          'public-key': 'PUBKEY_WG0',
          'private-key': 'WG_SUPER_SECRET_PRIVATE_KEY',
          running: 'true',
        },
      ];
      mock.state.tables['interface/wireguard/peers'] = [
        {
          '.id': '*1',
          name: 'peer-fresh',
          interface: 'wg0',
          'public-key': 'PUB_A',
          'preshared-key': 'WG_PRESHARED_SECRET_A',
          'allowed-address':
            '10.200.0.0/24, 2001:db8:1::/48, 2001:0db8:0002:0000:0000:0000:0000:0001/128',
          'last-handshake': '30s',
          disabled: 'false',
        },
        {
          '.id': '*2',
          interface: 'wg0',
          'public-key': 'PUB_B',
          'preshared-key': 'WG_PRESHARED_SECRET_B',
          'allowed-address': '10.200.0.10/32, 2001:db8:1:2::1',
          'last-handshake': '10m',
          disabled: 'false',
        },
        {
          '.id': '*3',
          interface: 'wg0',
          'allowed-address': [
            'bad-cidr',
            '10.0.0.1/99',
            '10.0.0.1/abc',
            '10.0.0.1/24/32',
            '::ffff:192.0.2.1/128',
            '2001:db8::1::2/64',
            '1:2:3:4:5:6:7:8:9/64',
            '',
          ].join(', '),
          'last-handshake': 'never',
          disabled: 'false',
        },
        {
          interface: 'wg1',
          'allowed-address': '10.200.0.10/32',
          disabled: 'false',
        },
        {
          '.id': '*5',
          name: 'peer-disabled',
          interface: 'wg0',
          'allowed-address': '10.200.0.0/24',
          'last-handshake': 'never',
          disabled: 'true',
        },
        {
          '.id': '*6',
          name: 'peer-no-allowed',
          'last-handshake': '15s',
          disabled: 'false',
        },
      ];

      try {
        const res = await inspectModernRouterOsV7(client, 'edge-01', 'wireguard_vpn', {
          nowMs: FIXED_NOW_MS,
          staleHandshakeSeconds: 180,
        });
        expect(res.status).toBe('OK');

        // Strictly no private-key or preshared-key requested or returned
        const wgReq = mock.requests.find((r) => r.path === 'interface/wireguard/print');
        const peerReq = mock.requests.find((r) => r.path === 'interface/wireguard/peers/print');
        expect((wgReq?.body as Record<string, unknown>)['.proplist']).not.toContain('private-key');
        expect((peerReq?.body as Record<string, unknown>)['.proplist']).not.toContain(
          'preshared-key'
        );
        expect(JSON.stringify(res)).not.toContain('WG_SUPER_SECRET_PRIVATE_KEY');
        expect(JSON.stringify(res)).not.toContain('WG_PRESHARED_SECRET_A');
        expect(JSON.stringify(res)).not.toContain('WG_PRESHARED_SECRET_B');

        const findings = res.findings ?? [];
        const stale = findings.filter((f) => f.type === 'STALE_HANDSHAKE');
        const overlaps = findings.filter((f) => f.type === 'OVERLAPPING_ALLOWED_ADDRESS');
        expect(stale).toHaveLength(3);
        expect(stale.some((f) => f.peer === 'PUB_B' && f.handshake_age_seconds === 600)).toBe(true);
        expect(stale.some((f) => f.peer === '*3' && f.handshake_age_seconds === null)).toBe(true);
        expect(stale.some((f) => f.peer === 'peer' && f.handshake_age_seconds === null)).toBe(true);

        // Both IPv4 and IPv6 overlaps detected on wg0, none across wg0 vs wg1
        expect(overlaps).toHaveLength(2);
        const hasV4Overlap = overlaps.some(
          (f) => f.cidr_a === '10.200.0.0/24' && f.cidr_b === '10.200.0.10/32'
        );
        const hasV6Overlap = overlaps.some(
          (f) => f.cidr_a === '2001:db8:1::/48' && f.cidr_b === '2001:db8:1:2::1'
        );
        expect(hasV4Overlap).toBe(true);
        expect(hasV6Overlap).toBe(true);

        // Unsupported on hardware when both endpoints return 404/501
        mock.forcedStatusByPath.set('interface/wireguard/print', 501);
        mock.forcedStatusByPath.set('interface/wireguard/peers/print', 404);
        const unsupported = await inspectModernRouterOsV7(client, 'edge-01', 'wireguard_vpn', {
          staleHandshakeSeconds: -10,
        });
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
      } finally {
        mock.state.tables['interface/wireguard'] = savedWg ?? [];
        delete mock.state.tables['interface/wireguard/peers'];
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });

    it('inspects ipsec_ikev2 without PSKs and flags weak crypto & legacy IKEv1', async () => {
      const { registry, client } = createClientFor(mock);
      const savedActive = mock.state.tables['ip/ipsec/active-peers'];
      mock.state.tables['ip/ipsec/profile'] = [
        {
          '.id': '*1',
          name: 'strong-ikev2',
          'enc-algorithm': 'aes-256',
          'hash-algorithm': 'sha256',
          'dh-group': 'modp2048',
        },
        {
          '.id': '*2',
          name: 'weak-profile',
          'enc-algorithm': '3des,des',
          'hash-algorithm': 'md5,sha1',
          'dh-group': 'modp768,modp1024',
        },
        {
          '.id': '*3',
          name: 'disabled-weak',
          'enc-algorithm': 'des',
          disabled: 'true',
        },
      ];
      mock.state.tables['ip/ipsec/proposal'] = [
        {
          '.id': '*1',
          name: 'strong-prop',
          'enc-algorithms': 'aes-256-gcm',
          'auth-algorithms': 'sha256',
          'pfs-group': 'ecp256',
        },
        {
          '.id': '*2',
          name: 'warn-prop',
          'enc-algorithms': 'aes-256-cbc',
          'auth-algorithms': 'sha1',
          'pfs-group': 'modp1536',
        },
      ];
      mock.state.tables['ip/ipsec/peer'] = [
        {
          '.id': '*1',
          name: 'ikev2-peer',
          address: '203.0.113.50/32',
          'exchange-mode': 'ike2',
          secret: 'IPSEC_PSK_NEVER_LEAK',
        },
        {
          '.id': '*2',
          name: 'legacy-peer',
          address: '203.0.113.51/32',
          'exchange-mode': 'aggressive',
        },
        {
          '.id': '*3',
          name: 'disabled-legacy',
          'exchange-mode': 'main',
          disabled: 'true',
        },
      ];

      try {
        const res = await inspectModernRouterOsV7(client, 'edge-01', 'ipsec_ikev2', {
          nowMs: FIXED_NOW_MS,
        });
        expect(res.status).toBe('OK');
        expect(JSON.stringify(res)).not.toContain('IPSEC_PSK_NEVER_LEAK');
        expect(mock.requests.some((r) => r.path.includes('ip/ipsec/identity'))).toBe(false);
        expect(mock.requests.some((r) => r.path.includes('ip/ipsec/key'))).toBe(false);

        const findings = res.findings ?? [];
        const weakFindings = findings.filter((f) => f.type === 'WEAK_IPSEC_CRYPTO');
        expect(weakFindings).toHaveLength(5);
        const hasWeakEnc = weakFindings.some(
          (f) =>
            f.resource_name === 'weak-profile' &&
            f.field === 'enc-algorithm' &&
            f.severity === 'CRITICAL'
        );
        const hasWeakDh = weakFindings.some(
          (f) =>
            f.resource_name === 'weak-profile' &&
            f.field === 'dh-group' &&
            f.severity === 'CRITICAL'
        );
        const hasWarnAuth = weakFindings.some(
          (f) =>
            f.resource_name === 'warn-prop' &&
            f.field === 'auth-algorithms' &&
            f.severity === 'WARN'
        );
        const hasLegacyIkev1 = findings.some(
          (f) => f.type === 'LEGACY_IKEV1_EXCHANGE' && f.resource_name === 'legacy-peer'
        );
        expect(hasWeakEnc).toBe(true);
        expect(hasWeakDh).toBe(true);
        expect(hasWarnAuth).toBe(true);
        expect(hasLegacyIkev1).toBe(true);

        // All 4 endpoints unsupported -> UNSUPPORTED_ON_HARDWARE
        for (const p of [
          'ip/ipsec/profile/print',
          'ip/ipsec/proposal/print',
          'ip/ipsec/peer/print',
          'ip/ipsec/active-peers/print',
        ]) {
          mock.forcedStatusByPath.set(p, 400);
        }
        const unsupported = await inspectModernRouterOsV7(client, 'edge-01', 'ipsec_ikev2');
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
      } finally {
        delete mock.state.tables['ip/ipsec/profile'];
        delete mock.state.tables['ip/ipsec/proposal'];
        delete mock.state.tables['ip/ipsec/peer'];
        mock.state.tables['ip/ipsec/active-peers'] = savedActive ?? [];
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });

    it('inspects containers via /container & /container/config and NEVER /container/envs', async () => {
      const { registry, client } = createClientFor(mock);
      mock.state.tables.container = [
        {
          '.id': '*1',
          name: 'pihole',
          tag: 'pihole/pihole:latest',
          running: 'true',
          envlist: 'pihole_envs',
        },
        {
          '.id': '*2',
          name: 'caddy',
          status: 'running',
        },
        {
          '.id': '*3',
          name: 'stopped-box',
          status: 'stopped',
          running: 'false',
        },
      ];
      mock.state.singletons['container/config'] = {
        'registry-url': 'http://insecure-registry.local',
        tmpdir: '/tmp/containers',
      };
      mock.state.tables['container/envs'] = [
        { '.id': '*1', name: 'pihole_envs', key: 'WEBPASSWORD', value: 'CONTAINER_ENV_SECRET!' },
      ];

      try {
        const res = await inspectModernRouterOsV7(client, 'edge-01', 'containers', {
          nowMs: FIXED_NOW_MS,
        });
        expect(res.status).toBe('OK');
        expect(res.summary).toMatchObject({
          containers_count: 3,
          running_count: 2,
          stopped_count: 1,
          envlist_refs_count: 1,
          envs_queried: false,
        });
        expect(res.findings).toHaveLength(1);
        expect(res.findings?.[0]?.type).toBe('INSECURE_CONTAINER_REGISTRY');

        // CRITICAL INVARIANT: /container/envs MUST NEVER be queried or leaked
        expect(mock.requests.some((r) => r.path.includes('container/envs'))).toBe(false);
        expect(JSON.stringify(res)).not.toContain('CONTAINER_ENV_SECRET!');

        // HTTPS registry + missing config graceful fallback
        mock.state.singletons['container/config'] = {
          'registry-url': 'https://registry-1.docker.io',
        };
        const httpsRes = await inspectModernRouterOsV7(client, 'edge-01', 'containers');
        expect(httpsRes.findings).toEqual([]);

        // Non-object singleton payload fallback
        mock.state.singletons['container/config'] = [] as unknown as Record<string, unknown>;
        const nonObjConfig = await inspectModernRouterOsV7(client, 'edge-01', 'containers');
        expect((nonObjConfig.data as { config: unknown }).config).toEqual({});

        // Missing config graceful fallback
        mock.forcedStatusByPath.set('container/config', 404);
        const partialRes = await inspectModernRouterOsV7(client, 'edge-01', 'containers');
        expect(partialRes.status).toBe('OK');
        expect((partialRes.data as { config: unknown }).config).toBeNull();

        // Both endpoints missing -> UNSUPPORTED_ON_HARDWARE
        mock.forcedStatusByPath.set('container/print', 404);
        const unsupported = await inspectModernRouterOsV7(client, 'edge-01', 'containers');
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');

        // Non-hardware error (500) rethrows
        mock.forcedStatusByPath.set('container/config', 500);
        await expect(
          inspectModernRouterOsV7(client, 'edge-01', 'containers')
        ).rejects.toBeInstanceOf(MikrotikRestError);
      } finally {
        delete mock.state.tables.container;
        delete mock.state.tables['container/envs'];
        delete mock.state.singletons['container/config'];
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });

    it('inspects netwatch_v7 probes and degrades cleanly when unsupported', async () => {
      const { registry, client } = createClientFor(mock);
      mock.state.tables['tool/netwatch'] = [
        {
          '.id': '*1',
          name: 'dns-primary',
          host: '1.1.1.1',
          type: 'icmp',
          status: 'up',
          'rtt-avg': '12ms',
          'loss-percent': '0',
          disabled: 'false',
        },
        {
          '.id': '*2',
          host: '8.8.8.8',
          status: 'down',
          since: '2026-12-01 00:00:00',
          'rtt-avg': '0ms',
          'loss-percent': '100',
          disabled: 'false',
        },
        {
          '.id': '*3',
          name: 'pending-probe',
          host: '9.9.9.9',
          status: 'unknown',
          disabled: 'false',
        },
        {
          '.id': '*4',
          name: 'disabled-down',
          host: '10.0.0.1',
          status: 'down',
          disabled: 'true',
        },
      ];

      try {
        const res = await inspectModernRouterOsV7(client, 'edge-01', 'netwatch_v7', {
          nowMs: FIXED_NOW_MS,
        });
        expect(res.status).toBe('OK');
        expect(res.summary).toEqual({
          total_probes: 4,
          enabled_probes: 3,
          up_probes: 1,
          down_probes: 1,
          unknown_probes: 1,
        });
        expect(res.findings).toHaveLength(1);
        expect(res.findings?.[0]).toMatchObject({
          type: 'NETWATCH_PROBE_DOWN',
          severity: 'CRITICAL',
          probe: '8.8.8.8',
          probe_type: 'icmp',
        });

        delete mock.state.tables['tool/netwatch'];
        const unsupported = await inspectModernRouterOsV7(client, 'edge-01', 'netwatch_v7');
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');

        mock.forcedStatusByPath.set('tool/netwatch/print', 500);
        await expect(
          inspectModernRouterOsV7(client, 'edge-01', 'netwatch_v7')
        ).rejects.toBeInstanceOf(MikrotikRestError);
      } finally {
        delete mock.state.tables['tool/netwatch'];
        mock.forcedStatusByPath.clear();
        await registry.closeAll();
      }
    });

    it('inspects bgp_evpn_rpki with full, partial, and hardware degradation', async () => {
      const { registry, client } = createClientFor(mock);
      const { registry: chrReg, client: chrClient } = createClientFor(chrMock, 'chr-01');
      try {
        mock.state.tables['routing/bgp/evpn'] = [
          { '.id': '*1', name: 'evpn-vni-100', vni: '100', disabled: 'false' },
        ];
        mock.state.tables['routing/rpki'] = [
          {
            '.id': '*1',
            group: 'rpki-primary',
            address: '10.10.0.70',
            state: 'valid',
            disabled: 'false',
          },
          {
            '.id': '*2',
            name: 'rpki-backup',
            address: '10.10.0.71',
            status: 'disconnected',
            disabled: 'false',
          },
          {
            '.id': '*3',
            group: 'rpki-disabled',
            state: 'down',
            disabled: 'true',
          },
        ];

        const fullRes = await inspectModernRouterOsV7(client, 'edge-01', 'bgp_evpn_rpki', {
          nowMs: FIXED_NOW_MS,
        });
        expect(fullRes.status).toBe('OK');
        expect(fullRes.summary).toEqual({
          evpn_supported: true,
          evpn_count: 1,
          rpki_supported: true,
          rpki_count: 3,
          degraded_rpki_count: 1,
        });
        expect(fullRes.findings?.[0]).toMatchObject({
          type: 'RPKI_CACHE_DEGRADED',
          group: 'rpki-backup',
          state: 'disconnected',
        });

        // Partial support: EVPN returns 404, RPKI succeeds
        delete mock.state.tables['routing/bgp/evpn'];
        const partialRes = await inspectModernRouterOsV7(client, 'edge-01', 'bgp_evpn_rpki');
        expect(partialRes.status).toBe('OK');
        expect(partialRes.summary?.evpn_supported).toBe(false);
        expect(partialRes.summary?.rpki_supported).toBe(true);

        // Neither supported on CHR -> UNSUPPORTED_ON_HARDWARE
        const unsupported = await inspectModernRouterOsV7(chrClient, 'chr-01', 'bgp_evpn_rpki');
        expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
        expect(unsupported.router_id).toBe('chr-01');
      } finally {
        delete mock.state.tables['routing/bgp/evpn'];
        delete mock.state.tables['routing/rpki'];
        await Promise.all([registry.closeAll(), chrReg.closeAll()]);
      }
    });
  });
});
