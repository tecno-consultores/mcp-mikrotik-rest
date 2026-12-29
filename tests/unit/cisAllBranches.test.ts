// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { computeCisScore, runCisAudit } from '../../src/services/cisAudit.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('CIS 36-Directive Comprehensive FAIL / NA / Edge Branch Coverage', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'misconfigured-01', version: '7.18.1 (stable)' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeClient() {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    return { client: reg.getClient('default'), reg };
  }

  it('triggers FAIL across all 36 CIS directives on a deliberately misconfigured router', async () => {
    // Deliberately break all 36 controls
    mock.state.singletons['system/routerboard/settings'] = { 'protected-routerboot': 'disabled' };
    mock.state.singletons['user/settings'] = {
      'minimum-password-length': '6',
      'minimum-categories': '1',
    };
    mock.state.singletons['ip/ssh'] = { 'strong-crypto': 'false', 'forwarding-enabled': 'both' };
    mock.state.singletons['tool/mac-server'] = { 'allowed-interface-list': 'all' };
    mock.state.singletons['tool/mac-server/mac-winbox'] = { 'allowed-interface-list': '' };
    mock.state.singletons['tool/mac-server/ping'] = { enabled: 'true' };
    mock.state.singletons['ip/neighbor/discovery-settings'] = { 'discover-interface-list': 'all' };
    mock.state.singletons['tool/bandwidth-server'] = { enabled: 'true' };
    mock.state.singletons['ip/dns'] = { 'allow-remote-requests': 'true' };
    mock.state.singletons['ip/cloud'] = { 'ddns-enabled': 'true' };
    mock.state.singletons['system/ntp/client'] = { enabled: 'false', status: 'stopped' };
    mock.state.singletons['ip/settings'] = {
      'rp-filter': 'no',
      'send-redirects': 'true',
      'accept-redirects': 'true',
      'tcp-syncookies': 'false',
    };
    mock.state.singletons.snmp = { enabled: 'true', 'trap-version': '2' };
    mock.state.singletons['ip/smb'] = { enabled: 'true' };
    mock.state.singletons['ip/upnp'] = { enabled: 'true' };
    mock.state.singletons['ip/proxy'] = { enabled: 'true' };
    mock.state.singletons['ip/socks'] = { enabled: 'true' };
    mock.state.singletons['tool/romon'] = { enabled: 'true' };

    mock.state.tables.user = [
      { '.id': '*1', name: 'admin', disabled: 'false', address: '0.0.0.0/0' },
    ];
    mock.state.tables['ip/service'] = [
      { '.id': '*1', name: 'telnet', disabled: 'false', address: '' },
      { '.id': '*2', name: 'www-ssl', disabled: 'false', certificate: 'none', address: '' },
    ];
    mock.state.tables['system/logging/action'] = [
      { '.id': '*1', name: 'memory', target: 'memory' },
    ];
    mock.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'drop', dynamic: 'true', disabled: 'false' },
    ];
    mock.state.tables['ip/firewall/raw'] = [];
    mock.state.tables['routing/bgp/connection'] = [
      { '.id': '*1', name: 'weak-peer', disabled: 'false', 'use-bfd': 'false' },
    ];
    mock.state.tables['routing/ospf/interface-template'] = [
      { '.id': '*1', interfaces: 'ether1', auth: 'none', disabled: 'false' },
    ];
    mock.state.tables['snmp/community'] = [
      { '.id': '*1', name: 'public', addresses: '0.0.0.0/0', security: 'none' },
    ];
    mock.state.tables['interface/wifi'] = [
      {
        '.id': '*1',
        name: 'wifi1',
        disabled: 'false',
        'security.authentication-types': 'wpa-psk',
        'security.wps': 'push-button',
        'security.management-protection': 'disabled',
        'security.ft': 'true',
      },
    ];
    mock.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether1', 'poe-out': 'forced-on' },
    ];
    mock.state.tables['interface/bridge'] = [
      {
        '.id': '*1',
        name: 'br0',
        disabled: 'false',
        'vlan-filtering': 'false',
        'dhcp-snooping': 'false',
      },
    ];
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether5', running: 'false', disabled: 'false' },
    ];

    const { client, reg } = makeClient();
    try {
      const report = await runCisAudit(client, 'all');
      expect(report.findings).toHaveLength(36);
      expect(report.summary.failed).toBe(36);
      expect(report.score).toBe(0);

      // Test NOT_APPLICABLE & EXEMPT_CHR branches when optional subsystems are absent
      mock.state.tables['routing/bgp/connection'] = [];
      mock.state.tables['routing/ospf/interface-template'] = [];
      mock.state.tables['interface/wifi'] = [];
      mock.state.tables['interface/ethernet/poe'] = [];
      mock.state.tables['interface/bridge'] = [];
      mock.forcedStatusByPath.set('system/routerboard/settings', 404);
      const naReport = await runCisAudit(client, 'all');
      expect(naReport.findings.find((f) => f.id === 'CIS-1.13')?.status).toBe('EXEMPT_CHR');
      expect(naReport.findings.find((f) => f.id === 'CIS-2.05')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-2.06')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-2.07')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-3.04')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-3.05')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-3.06')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-3.07')?.status).toBe('NOT_APPLICABLE');
      expect(naReport.findings.find((f) => f.id === 'CIS-3.08')?.status).toBe('NOT_APPLICABLE');
      mock.forcedStatusByPath.clear();

      // Test 500 error fail-closed (non-403)
      mock.forcedStatusByPath.set('ip/smb', 500);
      const corpErr = await runCisAudit(client, 'corp');
      expect(corpErr.findings.find((f) => f.id === 'CIS-3.01')?.status).toBe('FAIL_CLOSED');
      expect(corpErr.findings.find((f) => f.id === 'CIS-3.01')?.reason).toContain(
        'ERROR_FAIL_CLOSED'
      );
      mock.forcedStatusByPath.clear();

      // Empty applicable set -> score 100
      expect(computeCisScore([]).score).toBe(100);

      // Dynamic ip/service entries (RouterOS 7.21+/7.25+ active www-ssl connections, ntp, discover)
      // must be excluded in CIS-1.04/1.05/1.06, and non-secret policy metadata preserved in evidence
      mock.state.singletons['system/resource']!.version = '7.25.2';
      mock.state.tables.certificate = [
        {
          '.id': '*1',
          name: 'rosgrid-ssl',
          expired: 'false',
          revoked: 'false',
          'key-type': 'ec',
          'key-size': '256',
        },
      ];
      mock.state.tables['ip/service'] = [
        {
          '.id': '*6',
          name: 'www-ssl',
          disabled: 'false',
          dynamic: 'false',
          certificate: 'rosgrid-ssl',
          'tls-version': 'only-1.2',
          'available-from': '10.250.3.0/24',
        },
        {
          '.id': '*79',
          name: 'www-ssl',
          disabled: 'false',
          dynamic: 'true',
          connection: 'true',
        },
        { '.id': '*10', name: 'telnet', disabled: 'false', dynamic: 'true' },
        { '.id': '*11', name: 'ntp', disabled: 'false', dynamic: 'true' },
      ];
      mock.state.singletons['user/settings'] = {
        'minimum-password-length': '8',
        'minimum-categories': '0',
      };
      mock.state.singletons['ip/ssh'] = {
        'strong-crypto': 'false',
        'forwarding-enabled': 'no',
        'password-authentication': 'yes',
      };
      const dynBase = await runCisAudit(client, 'base');
      expect(dynBase.findings.find((f) => f.id === 'CIS-1.04')?.status).toBe('PASS');
      expect(dynBase.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('PASS');
      expect(dynBase.findings.find((f) => f.id === 'CIS-1.06')?.status).toBe('PASS');
      expect(dynBase.findings.find((f) => f.id === 'CIS-1.03')?.evidence[0]).toMatchObject({
        'minimum-password-length': '8',
      });
      expect(dynBase.findings.find((f) => f.id === 'CIS-1.07')?.evidence[0]).toMatchObject({
        'password-authentication': 'yes',
      });

      // Missing referenced certificate -> CIS-1.05 FAIL (fail-closed, never PASS)
      mock.state.tables.certificate = [];
      const missingCertBase = await runCisAudit(client, 'base');
      expect(missingCertBase.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('FAIL');

      // /certificate/print error -> CIS-1.05 FAIL_CLOSED; /routing/bgp/template error -> CIS-2.05/2.06 FAIL_CLOSED
      mock.forcedStatusByPath.set('certificate/print', 403);
      mock.forcedStatusByPath.set('routing/bgp/template/print', 403);
      mock.state.tables['routing/bgp/connection'] = [
        { '.id': '*1', name: 'isp-up', disabled: 'false', templates: 'isp-tpl' },
      ];
      const failClosedAll = await runCisAudit(client, 'all');
      expect(failClosedAll.findings.find((f) => f.id === 'CIS-1.05')?.status).toBe('FAIL_CLOSED');
      expect(failClosedAll.findings.find((f) => f.id === 'CIS-2.05')?.status).toBe('FAIL_CLOSED');
      expect(failClosedAll.findings.find((f) => f.id === 'CIS-2.06')?.status).toBe('FAIL_CLOSED');
      mock.forcedStatusByPath.clear();
    } finally {
      await reg.closeAll();
    }
  });

  it('enforces CIS-3.10 forward scope/shadowing semantics and CIS-2.08 fail-closed SNMPv3 crypto', async () => {
    const { client, reg } = makeClient();
    try {
      // CIS-3.10 (a): protocol/port-scoped accept before drop invalid -> PASS
      mock.state.tables['ip/firewall/filter'] = [
        {
          '.id': '*1',
          chain: 'forward',
          action: 'accept',
          protocol: 'tcp',
          'dst-port': '443',
          disabled: 'false',
        },
        {
          '.id': '*2',
          chain: 'forward',
          action: 'drop',
          'connection-state': 'invalid',
          disabled: 'false',
        },
      ];
      let corp = await runCisAudit(client, 'corp');
      expect(corp.findings.find((f) => f.id === 'CIS-3.10')?.status).toBe('PASS');

      // CIS-3.10 (b): narrowly scoped src-address drop invalid -> FAIL
      mock.state.tables['ip/firewall/filter'] = [
        {
          '.id': '*1',
          chain: 'forward',
          action: 'drop',
          'connection-state': 'invalid',
          'src-address': '192.0.2.1',
          disabled: 'false',
        },
      ];
      corp = await runCisAudit(client, 'corp');
      expect(corp.findings.find((f) => f.id === 'CIS-3.10')?.status).toBe('FAIL');

      // CIS-3.10 (c): earlier accept connection-state=invalid shadows drop invalid -> FAIL
      mock.state.tables['ip/firewall/filter'] = [
        {
          '.id': '*1',
          chain: 'forward',
          action: 'accept',
          'connection-state': 'invalid',
          disabled: 'false',
        },
        {
          '.id': '*2',
          chain: 'forward',
          action: 'drop',
          'connection-state': 'invalid',
          disabled: 'false',
        },
      ];
      corp = await runCisAudit(client, 'corp');
      expect(corp.findings.find((f) => f.id === 'CIS-3.10')?.status).toBe('FAIL');
      expect(corp.findings.find((f) => f.id === 'CIS-3.10')?.reason).toContain('shadowed');

      // CIS-2.08 Curia OPT-A: omitted auth or encryption protocol fails closed
      mock.state.singletons.snmp = {
        enabled: 'true',
        'trap-target': '0.0.0.0',
        'trap-version': '3',
      };
      mock.state.tables['snmp/community'] = [
        {
          '.id': '*1',
          name: 'noc-ro',
          security: 'private',
          'write-access': 'false',
          addresses: '10.10.0.0/24',
          'encryption-protocol': 'aes-128',
        },
      ];
      let isp = await runCisAudit(client, 'isp');
      expect(isp.findings.find((f) => f.id === 'CIS-2.08')?.status).toBe('FAIL');

      mock.state.tables['snmp/community'] = [
        {
          '.id': '*1',
          name: 'noc-ro',
          security: 'private',
          'write-access': 'false',
          addresses: '10.10.0.0/24',
          'authentication-protocol': 'sha256',
        },
      ];
      isp = await runCisAudit(client, 'isp');
      expect(isp.findings.find((f) => f.id === 'CIS-2.08')?.status).toBe('FAIL');

      mock.state.tables['snmp/community'] = [
        {
          '.id': '*1',
          name: 'noc-ro',
          security: 'private',
          'write-access': 'false',
          addresses: '10.10.0.0/24',
          'authentication-protocol': 'sha256',
          'encryption-protocol': 'aes-128',
        },
      ];
      isp = await runCisAudit(client, 'isp');
      expect(isp.findings.find((f) => f.id === 'CIS-2.08')?.status).toBe('PASS');
    } finally {
      await reg.closeAll();
    }
  });
});
