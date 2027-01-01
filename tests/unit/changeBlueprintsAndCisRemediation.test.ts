// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { RouterAccessDeniedError, loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import { SafeModeError } from '../../src/mikrotik/safeMode.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import {
  BLUEPRINT_NAMES,
  ChangeBlueprintError,
  compileChangeBlueprint,
  isValidHostname,
  isValidMacAddress,
  isValidRouterOsId,
  isValidStrictCidr,
  isValidWireGuardKey,
  listChangeBlueprints,
} from '../../src/services/changeBlueprints.js';
import type { CisAuditReport } from '../../src/services/cis/evaluator.js';
import {
  buildCisRemediationSteps,
  isProtectedRemediationStep,
} from '../../src/services/cis/remediation.js';
import type { CisDirectiveFinding } from '../../src/services/cis/types.js';
import {
  MutationPlanner,
  type ApprovalProposalSummary,
} from '../../src/services/mutationPlanner.js';
import { WriteGateDeniedError } from '../../src/services/topology.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const VALID_WG_KEY_A = Buffer.alloc(32, 0x11).toString('base64');
const VALID_WG_KEY_B = Buffer.alloc(32, 0x22).toString('base64');
const CIS_106_MANUAL_REASON_724 =
  'Provide managementCidr to avoid admin lockout. RouterOS >= 7.24 uses /ip/service attribute "available-from" instead of legacy "address".';

function expectSafeModeError(fn: () => unknown, code: string, message: string): void {
  try {
    fn();
    expect.unreachable(`Expected SafeModeError(${code}): ${message}`);
  } catch (err) {
    expect(err).toBeInstanceOf(SafeModeError);
    const sme = err as SafeModeError;
    expect(sme.code).toBe(code);
    expect(sme.message).toBe(message);
  }
}

async function expectAsyncSafeModeError(
  promise: Promise<unknown>,
  code: string,
  message: string
): Promise<SafeModeError> {
  try {
    await promise;
    expect.unreachable(`Expected SafeModeError(${code}): ${message}`);
  } catch (err) {
    expect(err).toBeInstanceOf(SafeModeError);
    const sme = err as SafeModeError;
    expect(sme.code).toBe(code);
    expect(sme.message).toBe(message);
    return sme;
  }
}

function makeFinding(
  overrides: Partial<CisDirectiveFinding> & { id: string }
): CisDirectiveFinding {
  return {
    id: overrides.id,
    category: overrides.category ?? 'base',
    title: overrides.title ?? `Title for ${overrides.id}`,
    status: overrides.status ?? 'FAIL',
    reason: overrides.reason ?? `Failed ${overrides.id}`,
    remediation: overrides.remediation ?? `Remediate ${overrides.id}`,
    evidence: overrides.evidence ?? [],
  };
}

function makeAuditReport(
  findings: readonly CisDirectiveFinding[],
  version = '7.24.1 (stable)'
): CisAuditReport {
  return {
    router_id: 'edge-01',
    profile: 'all',
    routeros_version: version,
    is_chr: false,
    score: 50,
    summary: {
      total: findings.length,
      applicable: findings.length,
      passed: findings.filter((f) => f.status === 'PASS').length,
      warned: findings.filter((f) => f.status === 'WARN').length,
      failed: findings.filter((f) => f.status === 'FAIL').length,
      fail_closed: findings.filter((f) => f.status === 'FAIL_CLOSED').length,
      exempt_or_na: findings.filter(
        (f) => f.status === 'EXEMPT_CHR' || f.status === 'NOT_APPLICABLE'
      ).length,
    },
    findings,
  };
}

describe('Change Blueprints (9 strictly-typed templates)', () => {
  it('lists all 9 blueprints and rejects unknown blueprint names', () => {
    const catalog = listChangeBlueprints();
    expect(catalog).toHaveLength(9);
    expect(catalog.map((b) => b.name)).toEqual([...BLUEPRINT_NAMES]);
    expect(() => compileChangeBlueprint('nonexistent_template', {})).toThrow(ChangeBlueprintError);
    try {
      compileChangeBlueprint('nonexistent_template', {});
    } catch (err) {
      expect((err as ChangeBlueprintError).code).toBe('UNKNOWN_BLUEPRINT');
    }
  });

  it('validates primitive helper functions across edge cases', () => {
    expect(isValidRouterOsId('*A1')).toBe(true);
    expect(isValidRouterOsId('*ZZ')).toBe(false);
    expect(isValidRouterOsId('*1\n')).toBe(false);

    expect(isValidStrictCidr('10.10.0.0/24')).toBe(true);
    expect(isValidStrictCidr('2001:db8::/32')).toBe(true);
    expect(isValidStrictCidr('10.10.0.1', 4, false)).toBe(true);
    expect(isValidStrictCidr('10.10.0.1', 4, true)).toBe(false);
    expect(isValidStrictCidr('10.10.0.0/33', 4, true)).toBe(false);
    expect(isValidStrictCidr('2001:db8::/129', 6, true)).toBe(false);
    expect(isValidStrictCidr('10.10.0.0/abc', 4, true)).toBe(false);
    expect(isValidStrictCidr('10.10.0.0/24/1', 4, true)).toBe(false);
    expect(isValidStrictCidr('fe80::1%eth0/64', 6, true)).toBe(false);
    expect(isValidStrictCidr('not-an-ip/24', 'any', true)).toBe(false);
    expect(isValidStrictCidr('2001:db8::/32', 4, true)).toBe(false);

    expect(isValidMacAddress('aa:bb:cc:dd:ee:ff')).toBe(true);
    expect(isValidMacAddress('aa:bb:cc:dd:ee')).toBe(false);
    expect(isValidMacAddress('gg:bb:cc:dd:ee:ff')).toBe(false);
    expect(isValidMacAddress('aa:bb:cc:dd:ee:ff\n')).toBe(false);

    expect(isValidWireGuardKey(VALID_WG_KEY_A)).toBe(true);
    expect(isValidWireGuardKey('short=')).toBe(false);
    // Non-canonical trailing padding bits in base64 (44 chars ending '=' with bad low bits)
    expect(isValidWireGuardKey(`${'A'.repeat(42)}B=`)).toBe(false);

    expect(isValidHostname('ntp.isp.example')).toBe(true);
    expect(isValidHostname('-bad.example')).toBe(false);
    expect(isValidHostname('bad-.example')).toBe(false);
    expect(isValidHostname('10.0.0.1')).toBe(false);
    expect(isValidHostname(`${'a'.repeat(64)}.example`)).toBe(false);
    expect(isValidHostname('bad$host.example')).toBe(false);
    expect(isValidHostname('')).toBe(false);
  });

  it('compiles and validates firewall_address_list_entry (add/remove, IPv4/IPv6)', () => {
    const addV4 = compileChangeBlueprint('firewall_address_list_entry', {
      list: 'MGMT',
      address: '10.10.0.0/24',
      timeout: '1h',
      disabled: false,
      comment: 'NOC subnet',
    });
    expect(addV4.blueprint).toBe('firewall_address_list_entry');
    expect(addV4.steps).toEqual([
      {
        rosPath: 'ip/firewall/address-list',
        httpMethod: 'PUT',
        payload: {
          list: 'MGMT',
          address: '10.10.0.0/24',
          timeout: '1h',
          disabled: 'false',
          comment: 'NOC subnet',
        },
      },
    ]);

    const addV6 = compileChangeBlueprint('firewall_address_list_entry', {
      ip_version: 'ipv6',
      list: 'V6_ALLOW',
      address: '2001:db8::/48',
    });
    expect(addV6.steps[0]?.rosPath).toBe('ipv6/firewall/address-list');

    const rem = compileChangeBlueprint('firewall_address_list_entry', {
      action: 'remove',
      item_id: '*1A',
    });
    expect(rem.steps).toEqual([
      { rosPath: 'ip/firewall/address-list/*1A', httpMethod: 'DELETE', payload: {} },
    ]);

    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', { action: 'remove' })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', { address: '10.0.0.1' })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        ip_version: 'ipv6',
        list: 'BAD',
        address: '10.0.0.1/32',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        list: 'BAD',
        address: '10.0.0.1',
        comment: 'inject $(/system reboot)',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('firewall_address_list_entry', {
        list: 'BAD',
        address: '10.0.0.1',
        unknown_extra: true,
      })
    ).toThrow(ChangeBlueprintError);
  });

  it('compiles and validates wireguard_peer_onboard', () => {
    const res = compileChangeBlueprint('wireguard_peer_onboard', {
      interface: 'wg0',
      name: 'branch-01',
      public_key: VALID_WG_KEY_A,
      preshared_key: VALID_WG_KEY_B,
      allowed_address: ['10.200.0.2/32', '2001:db8:200::2/128'],
      endpoint_address: 'wg.branch.example',
      endpoint_port: 51820,
      persistent_keepalive: 25,
      disabled: false,
      comment: 'Branch tunnel',
    });
    expect(res.steps).toEqual([
      {
        rosPath: 'interface/wireguard/peers',
        httpMethod: 'PUT',
        payload: {
          interface: 'wg0',
          'public-key': VALID_WG_KEY_A,
          'allowed-address': '10.200.0.2/32,2001:db8:200::2/128',
          name: 'branch-01',
          'endpoint-address': 'wg.branch.example',
          'endpoint-port': '51820',
          'persistent-keepalive': '25s',
          'preshared-key': VALID_WG_KEY_B,
          disabled: 'false',
          comment: 'Branch tunnel',
        },
      },
    ]);

    const simple = compileChangeBlueprint('wireguard_peer_onboard', {
      interface: 'wg0',
      public_key: VALID_WG_KEY_A,
      allowed_address: '10.200.0.3/32',
      persistent_keepalive: '30s',
      endpoint_address: '198.51.100.10',
    });
    expect(simple.steps[0]?.payload['persistent-keepalive']).toBe('30s');

    expect(() =>
      compileChangeBlueprint('wireguard_peer_onboard', {
        interface: 'wg0',
        public_key: 'not-a-wireguard-key',
        allowed_address: '10.200.0.2/32',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('wireguard_peer_onboard', {
        interface: 'wg0',
        public_key: VALID_WG_KEY_A,
        allowed_address: '10.200.0.2',
      })
    ).toThrow(ChangeBlueprintError);
  });

  it('compiles and validates vlan_interface_provision (1-step and 2-step with IP)', () => {
    const oneStep = compileChangeBlueprint('vlan_interface_provision', {
      name: 'vlan100-corp',
      vlan_id: 100,
      interface: 'bridge-lan',
      mtu: 1500,
      disabled: false,
    });
    expect(oneStep.steps).toHaveLength(1);
    expect(oneStep.steps[0]?.rosPath).toBe('interface/vlan');

    const twoSteps = compileChangeBlueprint('vlan_interface_provision', {
      name: 'vlan200-mgmt',
      vlan_id: 200,
      interface: 'bridge-lan',
      ip_address: '10.200.0.1/24',
      comment: 'MGMT VLAN',
    });
    expect(twoSteps.steps).toHaveLength(2);
    expect(twoSteps.steps[1]).toEqual({
      rosPath: 'ip/address',
      httpMethod: 'PUT',
      payload: { address: '10.200.0.1/24', interface: 'vlan200-mgmt', comment: 'MGMT VLAN' },
    });

    expect(() =>
      compileChangeBlueprint('vlan_interface_provision', {
        name: 'vlan-bad',
        vlan_id: 4095,
        interface: 'bridge-lan',
      })
    ).toThrow(ChangeBlueprintError);
  });

  it('compiles and validates nat_port_forward, bgp_peer_admin_state, dhcp_static_lease', () => {
    const nat = compileChangeBlueprint('nat_port_forward', {
      protocol: 'tcp',
      dst_port: '8443-8444',
      to_addresses: '10.10.0.50',
      to_ports: 443,
      in_interface_list: 'WAN',
      src_address: '198.51.100.0/24',
      place_before: '*1',
      disabled: false,
      comment: 'HTTPS forward',
    });
    expect(nat.steps[0]?.payload).toMatchObject({
      chain: 'dstnat',
      action: 'dst-nat',
      protocol: 'tcp',
      'dst-port': '8443-8444',
      'to-addresses': '10.10.0.50',
      'to-ports': '443',
      'place-before': '*1',
    });

    expect(() =>
      compileChangeBlueprint('nat_port_forward', {
        protocol: 'tcp',
        dst_port: '9000-8000',
        to_addresses: '10.10.0.50',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('nat_port_forward', {
        protocol: 'udp',
        dst_port: '80-81-82',
        to_addresses: '10.10.0.50',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('nat_port_forward', {
        protocol: 'tcp',
        dst_port: '0',
        to_addresses: '10.10.0.50',
      })
    ).toThrow(ChangeBlueprintError);

    const bgp = compileChangeBlueprint('bgp_peer_admin_state', {
      connection_id: '*1',
      disabled: true,
      comment: 'Maintenance drain',
    });
    expect(bgp.steps).toEqual([
      {
        rosPath: 'routing/bgp/connection/*1',
        httpMethod: 'PATCH',
        payload: { disabled: 'true', comment: 'Maintenance drain' },
      },
    ]);
    expect(() =>
      compileChangeBlueprint('bgp_peer_admin_state', { connection_id: 'bad', disabled: true })
    ).toThrow(ChangeBlueprintError);

    const dhcp = compileChangeBlueprint('dhcp_static_lease', {
      address: '10.10.0.88',
      mac_address: 'aa:bb:cc:dd:ee:09',
      server: 'dhcp-lan',
      lease_time: '01:00:00',
      disabled: false,
      comment: 'Printer',
    });
    expect(dhcp.steps[0]?.payload).toMatchObject({
      address: '10.10.0.88',
      'mac-address': 'AA:BB:CC:DD:EE:09',
      server: 'dhcp-lan',
      'lease-time': '01:00:00',
    });
    expect(() =>
      compileChangeBlueprint('dhcp_static_lease', {
        address: '10.10.0.88',
        mac_address: 'not-a-mac',
      })
    ).toThrow(ChangeBlueprintError);
  });

  it('compiles and validates dns_static_record and ntp_client_hardening', () => {
    const dnsA = compileChangeBlueprint('dns_static_record', {
      name: 'gw.corp.local',
      address: '10.10.0.1',
      ttl: '5m',
    });
    expect(dnsA.steps[0]?.payload).toEqual({
      name: 'gw.corp.local',
      type: 'A',
      address: '10.10.0.1',
      ttl: '5m',
    });

    const dnsAaaa = compileChangeBlueprint('dns_static_record', {
      name: 'gw.corp.local',
      type: 'AAAA',
      address: '2001:db8::1',
    });
    expect(dnsAaaa.steps[0]?.payload.type).toBe('AAAA');

    const dnsCname = compileChangeBlueprint('dns_static_record', {
      name: 'www.corp.local',
      type: 'CNAME',
      cname: 'gw.corp.local',
    });
    expect(dnsCname.steps[0]?.payload.cname).toBe('gw.corp.local');

    const dnsTxt = compileChangeBlueprint('dns_static_record', {
      name: 'corp.local',
      type: 'TXT',
      text: 'v=spf1 -all',
    });
    expect(dnsTxt.steps[0]?.payload.text).toBe('v=spf1 -all');

    expect(() =>
      compileChangeBlueprint('dns_static_record', {
        name: 'gw.corp.local',
        type: 'A',
        address: '2001:db8::1',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', {
        name: 'gw.corp.local',
        type: 'AAAA',
        address: '10.10.0.1',
      })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', { name: 'a.corp.local', type: 'CNAME' })
    ).toThrow(ChangeBlueprintError);
    expect(() =>
      compileChangeBlueprint('dns_static_record', { name: 'a.corp.local', type: 'TXT' })
    ).toThrow(ChangeBlueprintError);

    const ntp = compileChangeBlueprint('ntp_client_hardening', {
      servers: ['time.cloudflare.com', '162.159.200.1'],
      mode: 'unicast',
      vrf: 'mgmt',
    });
    expect(ntp.steps).toEqual([
      {
        rosPath: 'system/ntp/client/set',
        httpMethod: 'POST',
        payload: {
          enabled: 'true',
          mode: 'unicast',
          servers: 'time.cloudflare.com,162.159.200.1',
          vrf: 'mgmt',
        },
      },
    ]);
    const emptyNtp = () => compileChangeBlueprint('ntp_client_hardening', { servers: [] });
    expect(emptyNtp).toThrow(ChangeBlueprintError);
  });
});

describe('CIS Auto-Remediation Engine (version-aware & protected-menu separation)', () => {
  it('detects protected menus and secret payload keys via isProtectedRemediationStep', () => {
    expect(
      isProtectedRemediationStep({ rosPath: '/user/*1', httpMethod: 'PATCH', payload: {} })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({ rosPath: '  /USER/*1  ', httpMethod: 'PATCH', payload: {} })
    ).toBe(true);
    expect(isProtectedRemediationStep({ rosPath: 'user', httpMethod: 'POST', payload: {} })).toBe(
      true
    );
    expect(
      isProtectedRemediationStep({ rosPath: '/certificate', httpMethod: 'POST', payload: {} })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({ rosPath: 'certificate/set', httpMethod: 'POST', payload: {} })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({
        rosPath: 'system/routerboard/settings/set',
        httpMethod: 'POST',
        payload: {},
      })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({
        rosPath: 'system/package/set',
        httpMethod: 'POST',
        payload: {},
      })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({
        rosPath: 'routing/bgp/connection/*1',
        httpMethod: 'PATCH',
        payload: { comment: 'peer', 'tcp-md5-key': 'secret' },
      })
    ).toBe(true);
    expect(
      isProtectedRemediationStep({
        rosPath: 'ip/dns/set',
        httpMethod: 'POST',
        payload: { 'allow-remote-requests': 'false' },
      })
    ).toBe(false);
  });

  it('produces RouterOS version-aware CIS-1.06 steps (7.13-7.23 address vs >=7.24 available-from)', () => {
    const report = makeAuditReport(
      [
        makeFinding({
          id: 'CIS-1.04',
          status: 'PASS',
          evidence: [{ '.id': '*1', name: 'telnet', address: '172.16.0.0/16' }],
        }),
        makeFinding({
          id: 'CIS-1.05',
          status: 'PASS',
          evidence: [
            {
              '.id': '*5a',
              name: 'api-ssl',
              'available-from': '0.0.0.0/0, 10.20.0.0/24',
              address: 12345,
            },
            { '.id': '*5b', name: 'www-ssl', address: ' , 192.0.2.1 ,  10.10.0.0/24  ' },
          ],
        }),
        makeFinding({
          id: 'CIS-1.06',
          status: 'FAIL',
          evidence: [
            { '.id': '*7', name: 'ssh', address: '' },
            { '.id': '*8', address: '' },
          ],
        }),
      ],
      '7.24.1 (stable)'
    );

    // Omitted managementCidr fails closed to manual_only_directives (never inferred from CIS-1.05)
    const omittedPlan = buildCisRemediationSteps(report, { routerosVersion: '   ' });
    expect(omittedPlan.routeros_version).toBe('7.24.1 (stable)');
    expect(omittedPlan.is_at_least_7_24).toBe(true);
    expect(omittedPlan.steps).toEqual([]);
    expect(omittedPlan.manual_only_directives[0]).toMatchObject({
      control_id: 'CIS-1.06',
      category: 'high_risk',
    });

    // >= 7.24 with explicit managementCidr uses available-from (whitespace routerosVersion falls back)
    const plan724 = buildCisRemediationSteps(report, {
      routerosVersion: '   ',
      managementCidr: '10.10.0.0/24',
    });
    expect(plan724.routeros_version).toBe('7.24.1 (stable)');
    expect(plan724.is_at_least_7_24).toBe(true);
    expect(plan724.steps).toEqual([
      {
        rosPath: 'ip/service/*7',
        httpMethod: 'PATCH',
        payload: { 'available-from': '10.10.0.0/24' },
      },
      {
        rosPath: 'ip/service/*8',
        httpMethod: 'PATCH',
        payload: { 'available-from': '10.10.0.0/24' },
      },
    ]);
    expect(plan724.proposals[0]?.description).toBe(
      'Restrict /ip/service \'ssh\' (*7) via available-from="10.10.0.0/24".'
    );
    expect(plan724.proposals[1]?.description).toBe(
      'Restrict /ip/service \'*8\' (*8) via available-from="10.10.0.0/24".'
    );
    expect(plan724.proposals[0]?.version_note).toBe(
      'RouterOS >= 7.24 uses /ip/service attribute "available-from" instead of legacy "address".'
    );

    // 7.13-7.23 override emits legacy address attribute
    const plan720 = buildCisRemediationSteps(report, {
      routerosVersion: '7.20.4 (stable)',
      managementCidr: '192.168.50.0/24',
    });
    expect(plan720.is_at_least_7_24).toBe(false);
    expect(plan720.steps).toEqual([
      {
        rosPath: 'ip/service/*7',
        httpMethod: 'PATCH',
        payload: { address: '192.168.50.0/24' },
      },
      {
        rosPath: 'ip/service/*8',
        httpMethod: 'PATCH',
        payload: { address: '192.168.50.0/24' },
      },
    ]);
    expect(plan720.proposals[0]?.description).toBe(
      'Restrict /ip/service \'ssh\' (*7) via address="192.168.50.0/24".'
    );
    expect(plan720.proposals[0]?.version_note).toBe(
      'RouterOS 7.13-7.23 uses /ip/service attribute "address" for source CIDR restrictions.'
    );

    // Failing CIS-1.05 evidence must NOT be used to infer CIDR; CIS-1.06 degrades safely to high_risk manual directive
    const noCidrReport = makeAuditReport(
      [
        makeFinding({
          id: 'CIS-1.05',
          status: 'FAIL',
          evidence: [{ '.id': '*5', name: 'www-ssl', 'available-from': '172.16.99.0/24' }],
        }),
        makeFinding({
          id: 'CIS-1.06',
          status: 'FAIL',
          evidence: [{ '.id': '*7', name: 'ssh', address: '' }],
        }),
      ],
      '7.24.1'
    );
    const manualPlan = buildCisRemediationSteps(noCidrReport, { controlIds: ['CIS-1.06'] });
    expect(manualPlan.steps).toHaveLength(0);
    expect(manualPlan.manual_only_directives).toEqual([
      {
        control_id: 'CIS-1.06',
        title: 'Title for CIS-1.06',
        status: 'FAIL',
        category: 'high_risk',
        affected_menu: 'ip/service',
        reason: CIS_106_MANUAL_REASON_724,
        remediation: 'Set available-from=<MGMT_CIDR> on all active /ip/service entries.',
      },
    ]);

    // CIS-1.06 with CIDR but empty evidence produces manual_configuration directive for ip/service
    const emptyCis106 = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-1.06', status: 'FAIL', evidence: [] })]),
      { managementCidr: '10.10.0.0/24' }
    );
    expect(emptyCis106.steps).toEqual([]);
    expect(emptyCis106.manual_only_directives).toEqual([
      {
        control_id: 'CIS-1.06',
        title: 'Title for CIS-1.06',
        status: 'FAIL',
        category: 'manual_configuration',
        affected_menu: 'ip/service',
        reason: 'Evidence for CIS-1.06 lacks .id; inspect /ip/service manually.',
        remediation: 'Remediate CIS-1.06',
      },
    ]);
  });

  it('separates protected menus, handles all auto-remediable controls, deduplicates, caps maxSteps, and filters controlIds', () => {
    const report = makeAuditReport([
      makeFinding({ id: 'CIS-1.01', status: 'FAIL' }),
      makeFinding({ id: 'CIS-1.03', status: 'FAIL' }),
      makeFinding({
        id: 'CIS-1.04',
        status: 'FAIL',
        evidence: [{ '.id': '*1', name: 'telnet' }, { name: 'no-id' }],
      }),
      makeFinding({ id: 'CIS-1.05', status: 'FAIL' }),
      makeFinding({
        id: 'CIS-1.08',
        status: 'FAIL',
        evidence: [
          {
            mac_server: { 'allowed-interface-list': 'all' },
            mac_winbox: { 'allowed-interface-list': 'MGMT' },
            mac_ping: { enabled: 'true' },
          },
        ],
      }),
      makeFinding({ id: 'CIS-1.11', status: 'FAIL' }),
      makeFinding({ id: 'CIS-1.12', status: 'FAIL' }),
      makeFinding({ id: 'CIS-1.13', status: 'FAIL' }),
      makeFinding({ id: 'CIS-1.14', status: 'FAIL' }),
      makeFinding({ id: 'CIS-2.01', status: 'FAIL' }),
      makeFinding({ id: 'CIS-2.02', status: 'FAIL' }),
      makeFinding({ id: 'CIS-2.03', status: 'FAIL' }),
      makeFinding({ id: 'CIS-2.05', status: 'WARN', reason: 'INSUFFICIENT_POLICY_SENSITIVE' }),
      makeFinding({
        id: 'CIS-2.10',
        status: 'FAIL',
        evidence: [
          {
            proxy: { enabled: 'true' },
            socks: { enabled: 'false' },
            upnp: { enabled: 'true' },
            romon: { enabled: 'false' },
          },
        ],
      }),
      makeFinding({ id: 'CIS-3.01', status: 'FAIL' }),
      makeFinding({ id: 'CIS-3.02', status: 'FAIL' }),
      makeFinding({ id: 'CIS-3.06', status: 'FAIL', evidence: [{ '.id': '*1', name: 'ether1' }] }),
      makeFinding({ id: 'CIS-3.09', status: 'FAIL', evidence: [{ '.id': '*3', name: 'ether3' }] }),
      makeFinding({ id: 'CIS-3.10', status: 'FAIL', reason: 'Missing invalid drop rule.' }),
      makeFinding({ id: 'CIS-1.16', status: 'FAIL_CLOSED', reason: 'HTTP 403' }),
      makeFinding({ id: 'CIS-9.99', status: 'FAIL', reason: 'Custom unknown rule' }),
      makeFinding({ id: 'CIS-2.09', status: 'PASS' }),
    ]);

    const capped = buildCisRemediationSteps(report, {
      maxSteps: 5,
      mgmtInterfaceList: 'MGMT',
      ntpServers: ['time.cloudflare.com'],
    });
    expect(capped.steps).toHaveLength(5);
    expect(capped.deferred_controls.length).toBeGreaterThan(0);
    expect(capped.skipped_passing_count).toBe(1);
    expect(capped.steps.every((s) => !isProtectedRemediationStep(s))).toBe(true);

    const manualIds = capped.manual_only_directives.map((d) => d.control_id);
    expect(manualIds).toContain('CIS-1.01');
    expect(manualIds).toContain('CIS-1.03');
    expect(manualIds).toContain('CIS-1.04');
    expect(manualIds).toContain('CIS-1.05');
    expect(manualIds).toContain('CIS-1.13');
    expect(manualIds).toContain('CIS-2.05');
    expect(manualIds).not.toContain('CIS-2.10');
    expect(manualIds).toContain('CIS-1.16');
    expect(manualIds).toContain('CIS-9.99');

    // Deduplication between CIS-2.10 and CIS-3.02 (both emit POST ip/upnp/set)
    const dedup = buildCisRemediationSteps(report, {
      controlIds: ['CIS-2.10', 'CIS-3.02', 'CIS-3.06', 'CIS-3.09', 'CIS-3.10'],
    });
    const upnpSteps = dedup.steps.filter((s) => s.rosPath === 'ip/upnp/set');
    expect(upnpSteps).toHaveLength(1);
    expect(dedup.steps.some((s) => s.rosPath === 'interface/ethernet/poe/*1')).toBe(true);
    expect(dedup.steps.some((s) => s.rosPath === 'interface/ethernet/*3')).toBe(true);
    expect(dedup.steps.some((s) => s.rosPath === 'ip/firewall/filter')).toBe(true);

    // Shadowed CIS-3.10 goes to manual_only_directives
    const shadowed = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-3.10',
          status: 'FAIL',
          reason: 'Forward invalid drop rule is shadowed by an earlier unscoped accept rule.',
        }),
      ])
    );
    expect(shadowed.steps).toHaveLength(0);
    expect(shadowed.manual_only_directives[0]?.category).toBe('high_risk');

    // CIS-1.08 with empty evidence remediates all 3 MAC server menus; CIS-2.10 with only UPnP produces 0 manual directives
    const macAll = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({ id: 'CIS-1.08', status: 'FAIL', evidence: [] }),
        makeFinding({
          id: 'CIS-2.10',
          status: 'FAIL',
          evidence: [
            {
              proxy: { enabled: 'false' },
              socks: { enabled: 'false' },
              upnp: { enabled: 'true' },
              romon: { enabled: 'false' },
            },
          ],
        }),
      ])
    );
    expect(macAll.steps).toHaveLength(4);
    expect(macAll.manual_only_directives).toHaveLength(0);
    expect(macAll.steps[0]?.payload).toEqual({ 'allowed-interface-list': 'none' });
  });

  it('asserts exact step payloads, descriptions, manual directives, and edge branches across all CIS remediators', () => {
    // 1) CIS-1.04: valid rows (with/without name), invalid .id rejection, and empty evidence
    const cis104Clean = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-1.04',
          status: 'FAIL',
          evidence: [{ '.id': '*1', name: 'telnet' }, { '.id': '*2' }],
        }),
      ])
    );
    expect(cis104Clean.manual_only_directives).toEqual([]);
    expect(cis104Clean.proposals).toEqual([
      {
        control_id: 'CIS-1.04',
        title: 'Title for CIS-1.04',
        description: "Disable insecure cleartext service 'telnet' (*1) in /ip/service.",
        step: { rosPath: 'ip/service/*1', httpMethod: 'PATCH', payload: { disabled: 'true' } },
      },
      {
        control_id: 'CIS-1.04',
        title: 'Title for CIS-1.04',
        description: "Disable insecure cleartext service '*2' (*2) in /ip/service.",
        step: { rosPath: 'ip/service/*2', httpMethod: 'PATCH', payload: { disabled: 'true' } },
      },
    ]);

    const cis104InvalidId = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-1.04',
          status: 'FAIL',
          evidence: [{ '.id': 'BAD_ID', name: 'ftp' }],
        }),
      ])
    );
    expect(cis104InvalidId.steps).toEqual([]);
    expect(cis104InvalidId.manual_only_directives).toEqual([
      {
        control_id: 'CIS-1.04',
        title: 'Title for CIS-1.04',
        status: 'FAIL',
        category: 'manual_configuration',
        affected_menu: 'ip/service',
        reason: 'Evidence for CIS-1.04 lacks .id; inspect /ip/service manually.',
        remediation: 'Remediate CIS-1.04',
      },
    ]);

    const cis104Empty = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-1.04', status: 'FAIL', evidence: [] })])
    );
    expect(cis104Empty.steps).toEqual([]);
    expect(cis104Empty.manual_only_directives).toHaveLength(1);
    expect(cis104Empty.manual_only_directives[0]?.affected_menu).toBe('ip/service');

    // 2) CIS-1.08: all restricted -> 0 steps; ALL/empty/enabled -> exact 3 steps; non-object subrecords -> 3 steps
    const cis108Restricted = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-1.08',
          status: 'FAIL',
          evidence: [
            {
              mac_server: { 'allowed-interface-list': 'MGMT' },
              mac_winbox: { 'allowed-interface-list': 'LAN_MGMT' },
              mac_ping: { enabled: 'false' },
            },
          ],
        }),
      ])
    );
    expect(cis108Restricted.steps).toEqual([]);
    expect(cis108Restricted.manual_only_directives).toEqual([]);

    const cis108Full = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-1.08',
          status: 'FAIL',
          evidence: [
            {
              mac_server: { 'allowed-interface-list': 'ALL' },
              mac_winbox: { 'allowed-interface-list': '' },
              mac_ping: { enabled: 'true' },
            },
          ],
        }),
      ]),
      { mgmtInterfaceList: 'NOC_MGMT' }
    );
    expect(cis108Full.proposals).toEqual([
      {
        control_id: 'CIS-1.08',
        title: 'Title for CIS-1.08',
        description: 'Restrict /tool/mac-server interface-list to "NOC_MGMT".',
        step: {
          rosPath: 'tool/mac-server/set',
          httpMethod: 'POST',
          payload: { 'allowed-interface-list': 'NOC_MGMT' },
        },
      },
      {
        control_id: 'CIS-1.08',
        title: 'Title for CIS-1.08',
        description: 'Restrict /tool/mac-server/mac-winbox interface-list to "NOC_MGMT".',
        step: {
          rosPath: 'tool/mac-server/mac-winbox/set',
          httpMethod: 'POST',
          payload: { 'allowed-interface-list': 'NOC_MGMT' },
        },
      },
      {
        control_id: 'CIS-1.08',
        title: 'Title for CIS-1.08',
        description: 'Disable /tool/mac-server/ping (enabled=false).',
        step: {
          rosPath: 'tool/mac-server/ping/set',
          httpMethod: 'POST',
          payload: { enabled: 'false' },
        },
      },
    ]);

    const cis108MalformedSubrecords = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-1.08',
          status: 'FAIL',
          evidence: [{ mac_server: null, mac_winbox: 'not-an-object', mac_ping: [] }],
        }),
      ])
    );
    expect(cis108MalformedSubrecords.steps).toHaveLength(3);

    // 3) Singleton CIS-1.11 + empty controlIds passthrough + CIS-1.14 with and without ntpServers
    const cis111Only = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-1.11', status: 'FAIL' })]),
      { controlIds: [] }
    );
    expect(cis111Only.manual_only_directives).toEqual([]);
    expect(cis111Only.proposals).toEqual([
      {
        control_id: 'CIS-1.11',
        title: 'Title for CIS-1.11',
        description: 'Disable DNS allow-remote-requests.',
        step: {
          rosPath: 'ip/dns/set',
          httpMethod: 'POST',
          payload: { 'allow-remote-requests': 'false' },
        },
      },
    ]);

    const cis114Default = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-1.14', status: 'FAIL' })])
    );
    expect(cis114Default.proposals).toEqual([]);
    expect(cis114Default.steps).toEqual([]);
    expect(cis114Default.manual_only_directives).toHaveLength(1);
    expect(cis114Default.manual_only_directives[0]?.control_id).toBe('CIS-1.14');

    const cis114ExistingServers = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({ id: 'CIS-1.14', status: 'FAIL', evidence: [{ servers: 'pool.ntp.org' }] }),
      ])
    );
    expect(cis114ExistingServers.proposals).toEqual([
      {
        control_id: 'CIS-1.14',
        title: 'Title for CIS-1.14',
        description: 'Enable /system/ntp/client for time synchronization.',
        step: {
          rosPath: 'system/ntp/client/set',
          httpMethod: 'POST',
          payload: { enabled: 'true' },
        },
      },
    ]);
    expect(Object.hasOwn(cis114ExistingServers.steps[0]!.payload, 'servers')).toBe(false);

    const cis114WithNtp = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-1.14', status: 'FAIL' })]),
      { ntpServers: ['time.cloudflare.com', '162.159.200.1'] }
    );
    expect(cis114WithNtp.steps[0]?.payload).toEqual({
      enabled: 'true',
      servers: 'time.cloudflare.com,162.159.200.1',
    });

    // 4) CIS-2.10: empty evidence auto-disables all 4 singletons, and UPnP disabled + only socks enabled auto-disables socks
    const cis210Empty = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-2.10', status: 'FAIL', evidence: [] })])
    );
    expect(cis210Empty.steps.map((s) => s.rosPath)).toEqual([
      'ip/upnp/set',
      'ip/proxy/set',
      'ip/socks/set',
      'tool/romon/set',
    ]);
    expect(cis210Empty.manual_only_directives).toEqual([]);

    const cis210NoUpnp = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-2.10',
          status: 'FAIL',
          evidence: [
            {
              upnp: { enabled: 'false' },
              proxy: { enabled: 'false' },
              socks: { enabled: 'true' },
              romon: { enabled: 'false' },
            },
          ],
        }),
      ])
    );
    expect(cis210NoUpnp.steps).toEqual([
      { rosPath: 'ip/socks/set', httpMethod: 'POST', payload: { enabled: 'false' } },
    ]);
    expect(cis210NoUpnp.manual_only_directives).toEqual([]);

    // 5) CIS-3.06 (PoE) and CIS-3.09 (unused ethernet) with named, unnamed, and empty evidence
    const cis306 = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-3.06',
          status: 'FAIL',
          evidence: [{ '.id': '*1', name: 'ether1' }, { '.id': '*2' }],
        }),
      ])
    );
    expect(cis306.manual_only_directives).toEqual([]);
    expect(cis306.proposals).toEqual([
      {
        control_id: 'CIS-3.06',
        title: 'Title for CIS-3.06',
        description: "Switch PoE port 'ether1' (*1) from forced-on to auto-on.",
        step: {
          rosPath: 'interface/ethernet/poe/*1',
          httpMethod: 'PATCH',
          payload: { 'poe-out': 'auto-on' },
        },
      },
      {
        control_id: 'CIS-3.06',
        title: 'Title for CIS-3.06',
        description: "Switch PoE port '*2' (*2) from forced-on to auto-on.",
        step: {
          rosPath: 'interface/ethernet/poe/*2',
          httpMethod: 'PATCH',
          payload: { 'poe-out': 'auto-on' },
        },
      },
    ]);
    const cis306Empty = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-3.06', status: 'FAIL', evidence: [] })])
    );
    expect(cis306Empty.manual_only_directives[0]?.affected_menu).toBe('interface/ethernet/poe');

    const cis309 = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-3.09',
          status: 'FAIL',
          evidence: [{ '.id': '*3', name: 'ether3' }, { '.id': '*4' }],
        }),
      ])
    );
    expect(cis309.manual_only_directives).toEqual([]);
    expect(cis309.proposals).toEqual([
      {
        control_id: 'CIS-3.09',
        title: 'Title for CIS-3.09',
        description: "Administratively disable unused Ethernet port 'ether3' (*3).",
        step: {
          rosPath: 'interface/ethernet/*3',
          httpMethod: 'PATCH',
          payload: { disabled: 'true' },
        },
      },
      {
        control_id: 'CIS-3.09',
        title: 'Title for CIS-3.09',
        description: "Administratively disable unused Ethernet port '*4' (*4).",
        step: {
          rosPath: 'interface/ethernet/*4',
          httpMethod: 'PATCH',
          payload: { disabled: 'true' },
        },
      },
    ]);
    const cis309Empty = buildCisRemediationSteps(
      makeAuditReport([makeFinding({ id: 'CIS-3.09', status: 'FAIL', evidence: [] })])
    );
    expect(cis309Empty.manual_only_directives[0]?.affected_menu).toBe('interface/ethernet');

    // 6) CIS-3.10 non-shadowed PUT payload and shadowed manual directive exact fields
    const cis310Auto = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({ id: 'CIS-3.10', status: 'FAIL', reason: 'Missing invalid drop rule.' }),
      ])
    );
    expect(cis310Auto.manual_only_directives).toEqual([]);
    expect(cis310Auto.proposals).toEqual([
      {
        control_id: 'CIS-3.10',
        title: 'Title for CIS-3.10',
        description: 'Add forward chain rule dropping connection-state=invalid.',
        step: {
          rosPath: 'ip/firewall/filter',
          httpMethod: 'PUT',
          payload: {
            chain: 'forward',
            action: 'drop',
            'connection-state': 'invalid',
            comment: 'CIS-3.10 drop invalid forward',
          },
        },
      },
    ]);
    const cis310Shadowed = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({
          id: 'CIS-3.10',
          status: 'FAIL',
          reason: 'Forward invalid drop rule is shadowed.',
        }),
      ])
    );
    expect(cis310Shadowed.manual_only_directives).toEqual([
      {
        control_id: 'CIS-3.10',
        title: 'Title for CIS-3.10',
        status: 'FAIL',
        category: 'high_risk',
        affected_menu: 'ip/firewall/filter',
        reason: 'Forward invalid drop rule is shadowed by an accept rule; reorder manually.',
        remediation: 'Remediate CIS-3.10',
      },
    ]);

    // 7) Static manual rule, unknown rule (no affected_menu), and non-FAIL auto control -> evaluation_blocked
    const directivesPlan = buildCisRemediationSteps(
      makeAuditReport([
        makeFinding({ id: 'CIS-1.01', status: 'FAIL' }),
        makeFinding({ id: 'CIS-9.99', status: 'FAIL', reason: 'Custom unknown rule' }),
        makeFinding({ id: 'CIS-1.11', status: 'WARN', reason: 'HTTP 403 policy denied' }),
      ])
    );
    expect(directivesPlan.steps).toEqual([]);
    expect(directivesPlan.manual_only_directives).toEqual([
      {
        control_id: 'CIS-1.01',
        title: 'Title for CIS-1.01',
        status: 'FAIL',
        category: 'protected_menu',
        affected_menu: 'user',
        reason: 'Protected /user menu cannot be auto-mutated; manage admin accounts manually.',
        remediation: 'Remediate CIS-1.01',
      },
      {
        control_id: 'CIS-9.99',
        title: 'Title for CIS-9.99',
        status: 'FAIL',
        category: 'manual_configuration',
        reason: 'No automated Safe Mode remediator for CIS-9.99; remediate manually.',
        remediation: 'Remediate CIS-9.99',
      },
      {
        control_id: 'CIS-1.11',
        title: 'Title for CIS-1.11',
        status: 'WARN',
        category: 'evaluation_blocked',
        reason: 'Status is WARN (HTTP 403 policy denied); manual review required.',
        remediation: 'Remediate CIS-1.11',
      },
    ]);
    expect(Object.hasOwn(directivesPlan.manual_only_directives[1]!, 'affected_menu')).toBe(false);
    expect(Object.hasOwn(directivesPlan.manual_only_directives[2]!, 'affected_menu')).toBe(false);
  });

  it('rejects invalid remediation options (maxSteps, managementCidr, mgmtInterfaceList, ntpServers)', () => {
    const emptyReport = makeAuditReport([]);
    // Boundary valid values: maxSteps=1, maxSteps=10, and 4 NTP servers succeed
    expect(buildCisRemediationSteps(emptyReport, { maxSteps: 1 }).max_steps).toBe(1);
    expect(buildCisRemediationSteps(emptyReport, { maxSteps: 10 }).max_steps).toBe(10);
    expect(
      buildCisRemediationSteps(emptyReport, {
        ntpServers: ['1.1.1.1', '1.0.0.1', 'time.cloudflare.com', 'pool.ntp.org'],
      }).steps
    ).toEqual([]);

    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { maxSteps: 0 }),
      'INVALID_MULTI_STEP_COUNT',
      'CIS remediation maxSteps must be an integer between 1 and 10.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { maxSteps: 11 }),
      'INVALID_MULTI_STEP_COUNT',
      'CIS remediation maxSteps must be an integer between 1 and 10.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { maxSteps: 1.5 }),
      'INVALID_MULTI_STEP_COUNT',
      'CIS remediation maxSteps must be an integer between 1 and 10.'
    );
    // Bare IP and comma-separated multi-CIDR/IP management restrictions are valid
    expect(buildCisRemediationSteps(emptyReport, { managementCidr: '10.0.0.1' }).steps).toEqual([]);
    expect(
      buildCisRemediationSteps(emptyReport, { managementCidr: '10.10.0.0/24, 192.168.1.10' }).steps
    ).toEqual([]);
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { managementCidr: 'not-a-cidr' }),
      'INVALID_MANAGEMENT_CIDR',
      'managementCidr must be one or more comma-separated non-wildcard IPv4/IPv6 addresses or CIDRs.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { managementCidr: '0.0.0.0/0' }),
      'INVALID_MANAGEMENT_CIDR',
      'managementCidr must be one or more comma-separated non-wildcard IPv4/IPv6 addresses or CIDRs.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { mgmtInterfaceList: 'BAD;LIST' }),
      'INVALID_INTERFACE_LIST',
      'mgmtInterfaceList must be a valid RouterOS interface-list identifier.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { ntpServers: [] }),
      'INVALID_NTP_SERVERS',
      'ntpServers must contain 1..4 valid IP literals or RFC 1123 hostnames.'
    );
    expectSafeModeError(
      () => buildCisRemediationSteps(emptyReport, { ntpServers: ['1.1.1.1', 'bad host'] }),
      'INVALID_NTP_SERVERS',
      'ntpServers must contain 1..4 valid IP literals or RFC 1123 hostnames.'
    );
    expectSafeModeError(
      () =>
        buildCisRemediationSteps(emptyReport, {
          ntpServers: ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'],
        }),
      'INVALID_NTP_SERVERS',
      'ntpServers must contain 1..4 valid IP literals or RFC 1123 hostnames.'
    );
  });
});

describe('MutationPlanner v1.3 Extensions (multi-step, blueprints, schema validation, ping, elicitation, CIS)', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-01.isp.local', version: '7.24.1 (stable)' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function createPlanner(
    approvalMode: 'auto' | 'elicitation-required' | 'code-only' = 'auto',
    inspector?: ConsoleSchemaInspector
  ) {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_APPROVAL_MODE: approvalMode,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    const planner = new MutationPlanner(inv, clients, {
      ...(inspector !== undefined ? { schemaInspector: inspector } : {}),
    });
    return { planner, clients };
  }

  function createReadOnlyPlanner() {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'false',
      MIKROTIK_APPROVAL_MODE: 'code-only',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    return { planner: new MutationPlanner(inv, clients), clients };
  }

  it('plans and executes blueprint (2-step VLAN+IP) and multi-step changes with dry_run and verify_ping_target', async () => {
    const { planner, clients } = createPlanner('code-only');
    try {
      const bpPlan = await planner.planNetworkChange({
        router_id: 'edge-01',
        blueprint: {
          name: 'vlan_interface_provision',
          params: {
            name: 'vlan300-lab',
            vlan_id: 300,
            interface: 'bridge-lan',
            ip_address: '10.30.0.1/24',
            comment: 'Lab VLAN',
          },
        },
        justification: 'Provision Lab VLAN',
        verify_ping_target: '1.1.1.1',
        actor: { principal_id: 'alice@isp.example', role: 'operator' },
      });

      expect(bpPlan.status).toBe('PLANNED');
      expect(bpPlan.router_mutated).toBe(false);
      expect(bpPlan.plan_mode).toBe('blueprint');
      expect(bpPlan.blueprint).toBe('vlan_interface_provision');
      expect(bpPlan.steps_count).toBe(2);
      expect(bpPlan.verify_ping_target).toBe('1.1.1.1');
      expect(bpPlan.actor).toEqual({ principal_id: 'alice@isp.example', role: 'operator' });
      expect(typeof bpPlan.rollback_script_preview).toBe('string');
      expect(bpPlan.rollback_script_preview).toContain(':do {');

      const proposalId = typeof bpPlan.proposal_id === 'string' ? bpPlan.proposal_id : '';
      const confirmationCode =
        typeof bpPlan.confirmation_code === 'string' ? bpPlan.confirmation_code : '';

      const aliceActor = { principal_id: 'alice@isp.example', role: 'operator' as const };
      const dry = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        dry_run: true,
        actor: aliceActor,
      });
      expect(dry.status).toBe('DRY_RUN_PREVIEW');
      expect(dry.proposal_consumed).toBe(false);
      expect(dry.router_mutated).toBe(false);
      expect(dry.plan_mode).toBe('blueprint');
      expect(dry.blueprint).toBe('vlan_interface_provision');
      expect(dry.verify_ping_target).toBe('1.1.1.1');
      expect(dry.planned_by).toEqual(aliceActor);

      // Different principal cannot hijack alice's planned proposal
      await expectAsyncSafeModeError(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          safemode_seconds: 45,
          actor: { principal_id: 'bob@isp.example', role: 'admin' },
        }),
        'PROPOSAL_PRINCIPAL_MISMATCH',
        `Proposal '${proposalId}' was planned by principal 'alice@isp.example' and cannot be applied by 'bob@isp.example'.`
      );

      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        safemode_seconds: 45,
        actor: aliceActor,
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');
      expect(applied.proposal_consumed).toBe(true);
      expect(applied.blueprint).toBe('vlan_interface_provision');
      expect(applied.steps_applied).toBe(2);
      expect(applied.verify_ping_target).toBe('1.1.1.1');
      expect(applied.ping_replies_received).toBe(2);
      expect(applied.approval_method).toBe('confirmation_code');
      expect(applied.planned_by).toEqual(aliceActor);
      expect(applied.applied_by).toEqual(aliceActor);

      // Multi-step with snake_case and ordered chain DELETE capturing place-before
      const origFilterLen = mock.state.tables['ip/firewall/filter']!.length;
      mock.state.tables['ip/firewall/filter']!.push(
        { '.id': '*D10', chain: 'forward', action: 'drop', comment: 'mid-rule', disabled: 'false' },
        {
          '.id': '*D11',
          chain: 'forward',
          action: 'accept',
          comment: 'tail-rule',
          disabled: 'false',
        }
      );
      try {
        const multi = await planner.planNetworkChange({
          router_id: 'edge-01',
          steps: [
            {
              ros_path: 'ip/firewall/address-list',
              http_method: 'PUT',
              payload: { list: 'MULTI', address: '198.51.100.5' },
            },
            {
              ros_path: 'ip/firewall/filter/*D10',
              http_method: 'DELETE',
              payload: {},
            },
          ],
          justification: 'Multi-step snake_case test',
        });
        expect(multi.plan_mode).toBe('multi_step');
        expect(Object.hasOwn(multi, 'blueprint')).toBe(false);
        expect(multi.steps_count).toBe(2);
        const multiSteps = multi.steps as Record<string, unknown>[];
        expect(multiSteps[0]?.step_index).toBe(1);
        expect(multiSteps[1]?.step_index).toBe(2);
        expect(multiSteps[1]?.place_before_id).toBe('*D11');
      } finally {
        mock.state.tables['ip/firewall/filter']!.length = origFilterLen;
      }

      // Invalid modes & missing classic single-step fields rejected with exact error codes/messages
      await expectAsyncSafeModeError(
        planner.planNetworkChange({ router_id: 'edge-01', justification: 'no mode' }),
        'INVALID_PLAN_MODE',
        'Specify exactly one planning mode: classic (ros_path/http_method/payload), multi-step (steps), or blueprint.'
      );
      await expectAsyncSafeModeError(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          steps: [{ ros_path: 'ip/dns/set', http_method: 'POST', payload: { servers: '1.1.1.1' } }],
          justification: 'both modes',
        }),
        'INVALID_PLAN_MODE',
        'Specify exactly one planning mode: classic (ros_path/http_method/payload), multi-step (steps), or blueprint.'
      );
      await expectAsyncSafeModeError(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          payload: { servers: '1.1.1.1' },
          justification: 'missing http_method only',
        }),
        'INVALID_PLAN_MODE',
        'Classic single-step planning requires ros_path, http_method, and payload.'
      );
      await expectAsyncSafeModeError(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          justification: 'missing payload only',
        }),
        'INVALID_PLAN_MODE',
        'Classic single-step planning requires ros_path, http_method, and payload.'
      );
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          justification: 'bad ping target',
          verify_ping_target: 'not-an-ip',
        })
      ).rejects.toThrow(SafeModeError);
    } finally {
      await clients.closeAll();
    }
  });

  it('runs pre-flight ConsoleSchemaInspector validation (403 fallback, unknown keys/suggestions, strict mode, 500 degrade)', async () => {
    const inspector = new ConsoleSchemaInspector();
    const { planner, clients } = createPlanner('code-only', inspector);
    try {
      mock.forcedStatusByPath.set('console/inspect', 403);
      const warned = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/service/*7',
        http_method: 'PATCH',
        payload: { address: '10.10.0.0/24' },
        justification: 'Legacy attribute on 7.24',
        routeros_version: '7.24.1 (stable)',
      });
      const sv = warned.schema_validation as {
        valid: boolean;
        unknown_keys: string[];
        suggestions: string[];
        warnings: string[];
      };
      expect(sv.valid).toBe(false);
      expect(sv.unknown_keys).toEqual(['address']);
      expect(sv.suggestions[0]).toContain('available-from');
      expect(sv.warnings[0]).toContain('HTTP 403');

      const strictErr = await expectAsyncSafeModeError(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/service/*7',
          http_method: 'PATCH',
          payload: { address: '10.10.0.0/24', 'bogus-attr': 'x' },
          justification: 'Strict reject',
          routeros_version: '7.24.1 (stable)',
          strict_schema_validation: true,
        }),
        'SCHEMA_VALIDATION_FAILED',
        'Unknown RouterOS payload attribute(s): address, bogus-attr.'
      );
      expect(strictErr.details).toEqual({
        unknown_keys: ['address', 'bogus-attr'],
        suggestions: expect.any(Array),
      });
      expect((strictErr.details?.suggestions as string[]).length).toBeGreaterThan(0);

      // Non-degradable HTTP 500 on /console/inspect degrades safely with empty unknown_keys/suggestions
      inspector.clearCache();
      mock.forcedStatusByPath.set('console/inspect', 500);
      const degraded = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: '500 console inspect resilience',
        routeros_version: '7.24.1 (stable)',
      });
      const sv500 = degraded.schema_validation as {
        valid: boolean;
        unknown_keys: string[];
        suggestions: string[];
        warnings: string[];
      };
      expect(sv500.valid).toBe(true);
      expect(sv500.unknown_keys).toEqual([]);
      expect(sv500.suggestions).toEqual([]);
      expect(sv500.warnings[0]).toContain('Pre-flight schema inspection degraded');

      // DELETE mutations bypass ConsoleSchemaInspector completely even under HTTP 500
      const validateSpy = vi.spyOn(inspector, 'validateMutationPayload');
      try {
        const delPlan = await planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/firewall/filter/*4',
          http_method: 'DELETE',
          payload: {},
          justification: 'DELETE skips schema inspect',
        });
        expect(validateSpy).not.toHaveBeenCalled();
        expect(delPlan.schema_validation).toEqual({
          valid: true,
          unknown_keys: [],
          suggestions: [],
          warnings: [],
        });
      } finally {
        validateSpy.mockRestore();
      }

      // Live 200 /console/inspect with default planner (no explicit inspector) yields warnings: []
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.set('console/inspect', () => [
        { 'node-type': 'arg', name: 'servers' },
      ]);
      const defaultCtx = createPlanner('code-only');
      try {
        const cleanPlan = await defaultCtx.planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          justification: 'Live inspect zero warnings',
        });
        expect(cleanPlan.schema_validation).toEqual({
          valid: true,
          unknown_keys: [],
          suggestions: [],
          warnings: [],
        });
      } finally {
        await defaultCtx.clients.closeAll();
      }
    } finally {
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();
      await clients.closeAll();
    }
  });

  it('enforces approvalMode (elicitation-required, auto, code-only) and concurrent single-use protection', async () => {
    const { planner, clients } = createPlanner('elicitation-required');
    try {
      const plan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1,9.9.9.9' },
        justification: 'Elicitation test',
        verify_ping_target: '1.1.1.1',
        actor: { principal_id: 'alice@isp.example', role: 'operator' },
      });
      expect(plan.verify_ping_target).toBe('1.1.1.1');
      expect(plan.actor).toEqual({ principal_id: 'alice@isp.example', role: 'operator' });
      const proposalId = typeof plan.proposal_id === 'string' ? plan.proposal_id : '';
      const confirmationCode =
        typeof plan.confirmation_code === 'string' ? plan.confirmation_code : '';

      const aliceActor = { principal_id: 'alice@isp.example', role: 'operator' as const };
      // Single-step dry_run does not mutate router or consume proposal
      const drySingle = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        dry_run: true,
        actor: aliceActor,
      });
      expect(drySingle.status).toBe('DRY_RUN_PREVIEW');
      expect(drySingle.proposal_consumed).toBe(false);
      expect(drySingle.router_mutated).toBe(false);

      // 1) elicitation-required without callback -> ELICITATION_UNAVAILABLE_ON_TRANSPORT
      await expectAsyncSafeModeError(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          actor: aliceActor,
        }),
        'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
        'Human-in-the-loop elicitation is required by MIKROTIK_APPROVAL_MODE=elicitation-required, but this transport does not support interactive approval. If your stdio MCP client does not render interactive elicitation modals (e.g., headless/daemon CLI), configure MIKROTIK_APPROVAL_MODE=code-only (or run `mcp-mikrotik-rest mcp-config --approval-mode code-only` and check `mcp-mikrotik-rest doctor`).'
      );

      // 2) elicitation-required declined with & without reason -> ELICITATION_DECLINED
      await expectAsyncSafeModeError(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          actor: aliceActor,
          requestHumanApproval: async () => ({ approved: false, reason: 'Change freeze active' }),
        }),
        'ELICITATION_DECLINED',
        `Human operator declined planned change '${proposalId}': Change freeze active`
      );

      await expectAsyncSafeModeError(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          actor: aliceActor,
          approvalMode: 'auto',
          requestHumanApproval: async () => ({ approved: false }),
        }),
        'ELICITATION_DECLINED',
        `Human operator declined planned change '${proposalId}'.`
      );

      // 3) auto WITH callback requires human approval and forwards full single-step summary + ping
      let capturedSummary: ApprovalProposalSummary | undefined;
      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        actor: aliceActor,
        approvalMode: 'auto',
        requestHumanApproval: async (summary) => {
          capturedSummary = summary;
          return { approved: true };
        },
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');
      expect(applied.approval_method).toBe('elicitation+confirmation_code');
      expect(applied.verify_ping_target).toBe('1.1.1.1');
      expect(applied.ping_replies_received).toBe(2);
      expect(capturedSummary).toEqual({
        proposal_id: proposalId,
        router_id: 'edge-01',
        plan_mode: 'single_step',
        justification: 'Elicitation test',
        safemode_seconds: 60,
        steps_count: 1,
        rest_paths: ['ip/dns/set'],
        rollback_script_preview: expect.any(String),
        verify_ping_target: '1.1.1.1',
        actor: { principal_id: 'alice@isp.example', role: 'operator' },
      });
      expect(Object.hasOwn(capturedSummary ?? {}, 'blueprint')).toBe(false);

      // 4) auto WITHOUT callback (stateless HTTP) omits optional ping/actor keys & falls back
      const planAuto = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '9.9.9.9' },
        justification: 'Stateless HTTP fallback',
      });
      expect(Object.hasOwn(planAuto, 'verify_ping_target')).toBe(false);
      expect(Object.hasOwn(planAuto, 'actor')).toBe(false);
      const autoApplied = await planner.applyPlannedChange({
        proposal_id: typeof planAuto.proposal_id === 'string' ? planAuto.proposal_id : '',
        confirmation_code:
          typeof planAuto.confirmation_code === 'string' ? planAuto.confirmation_code : '',
        approvalMode: 'auto',
      });
      expect(autoApplied.approval_method).toBe('confirmation_code');
      expect(Object.hasOwn(autoApplied, 'ping_replies_received')).toBe(false);
      expect(Object.hasOwn(autoApplied, 'verify_ping_target')).toBe(false);

      // 4b) Blueprint & multi-step approval summaries expose rest_paths and optional blueprint cleanly
      const bpHitl = await planner.planNetworkChange({
        router_id: 'edge-01',
        blueprint: {
          name: 'vlan_interface_provision',
          params: {
            name: 'vlan301-hitl',
            vlan_id: 301,
            interface: 'bridge-lan',
            ip_address: '10.31.0.1/24',
          },
        },
        justification: 'Blueprint HITL summary',
      });
      let bpSummary: ApprovalProposalSummary | undefined;
      const bpHitlApplied = await planner.applyPlannedChange({
        proposal_id: typeof bpHitl.proposal_id === 'string' ? bpHitl.proposal_id : '',
        confirmation_code:
          typeof bpHitl.confirmation_code === 'string' ? bpHitl.confirmation_code : '',
        approvalMode: 'auto',
        requestHumanApproval: async (summary) => {
          bpSummary = summary;
          return { approved: true };
        },
      });
      expect(bpHitlApplied.status).toBe('APPLIED_AND_VERIFIED');
      expect(Object.hasOwn(bpHitlApplied, 'ping_replies_received')).toBe(false);
      expect(bpSummary?.plan_mode).toBe('blueprint');
      expect(bpSummary?.blueprint).toBe('vlan_interface_provision');
      expect(bpSummary?.steps_count).toBe(2);
      expect(bpSummary?.rest_paths).toEqual(['interface/vlan', 'ip/address']);
      expect(Object.hasOwn(bpSummary ?? {}, 'verify_ping_target')).toBe(false);
      expect(Object.hasOwn(bpSummary ?? {}, 'actor')).toBe(false);

      const multiHitl = await planner.planNetworkChange({
        router_id: 'edge-01',
        steps: [{ ros_path: 'ip/dns/set', http_method: 'POST', payload: { servers: '1.1.1.1' } }],
        justification: 'Multi-step HITL summary',
      });
      let multiSummary: ApprovalProposalSummary | undefined;
      await planner.applyPlannedChange({
        proposal_id: typeof multiHitl.proposal_id === 'string' ? multiHitl.proposal_id : '',
        confirmation_code:
          typeof multiHitl.confirmation_code === 'string' ? multiHitl.confirmation_code : '',
        approvalMode: 'auto',
        requestHumanApproval: async (summary) => {
          multiSummary = summary;
          return { approved: true };
        },
      });
      expect(multiSummary?.plan_mode).toBe('multi_step');
      expect(multiSummary?.rest_paths).toEqual(['ip/dns/set']);
      expect(Object.hasOwn(multiSummary ?? {}, 'blueprint')).toBe(false);

      // 5) code-only ignores callback even when provided
      const planCodeOnly = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: 'Code-only mode',
      });
      let callbackCalled = false;
      const codeApplied = await planner.applyPlannedChange({
        proposal_id: typeof planCodeOnly.proposal_id === 'string' ? planCodeOnly.proposal_id : '',
        confirmation_code:
          typeof planCodeOnly.confirmation_code === 'string' ? planCodeOnly.confirmation_code : '',
        approvalMode: 'code-only',
        requestHumanApproval: async () => {
          callbackCalled = true;
          return { approved: false };
        },
      });
      expect(callbackCalled).toBe(false);
      expect(codeApplied.approval_method).toBe('confirmation_code');

      // 6) Concurrent apply race during async human approval only allows one execution
      const planRace = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '8.8.8.8' },
        justification: 'Concurrent race test',
      });
      const raceId = typeof planRace.proposal_id === 'string' ? planRace.proposal_id : '';
      const raceCode =
        typeof planRace.confirmation_code === 'string' ? planRace.confirmation_code : '';
      let releaseApproval!: () => void;
      const gate = new Promise<void>((resolve) => {
        releaseApproval = resolve;
      });
      const p1 = planner.applyPlannedChange({
        proposal_id: raceId,
        confirmation_code: raceCode,
        requestHumanApproval: async () => {
          await gate;
          return { approved: true };
        },
      });
      const p2 = planner.applyPlannedChange({
        proposal_id: raceId,
        confirmation_code: raceCode,
        requestHumanApproval: async () => {
          await gate;
          return { approved: true };
        },
      });
      releaseApproval();
      const outcomes = await Promise.allSettled([p1, p2]);
      expect(outcomes.filter((o) => o.status === 'fulfilled')).toHaveLength(1);
      const rejected = outcomes.filter((o): o is PromiseRejectedResult => o.status === 'rejected');
      expect(rejected).toHaveLength(1);
      expect(rejected[0]?.reason).toBeInstanceOf(SafeModeError);
      expect((rejected[0]?.reason as SafeModeError).code).toBe('PROPOSAL_APPROVAL_IN_PROGRESS');
      expect((rejected[0]?.reason as SafeModeError).message).toBe(
        'Proposal is already awaiting approval or execution.'
      );
    } finally {
      await clients.closeAll();
    }
  });

  it('executes planCisRemediation end-to-end (live audit -> planned Safe Mode -> apply) and enforces principal RBAC', async () => {
    const { planner, clients } = createPlanner('code-only');
    const origDns = { ...mock.state.singletons['ip/dns'] };
    const origCloud = { ...mock.state.singletons['ip/cloud'] };
    const origTelnet = { ...mock.state.tables['ip/service']![0]! };
    const origAdmin = { ...mock.state.tables.user![0]! };
    try {
      // First: clean router has NO actionable steps (explicit profile: 'base' and default 'all')
      const cleanRes = await planner.planCisRemediation('edge-01', {
        profile: 'base',
        actor: { principal_id: 'secops@isp.example', role: 'secops' },
      });
      expect(cleanRes.status).toBe('NO_ACTIONABLE_STEPS');
      expect(cleanRes.router_mutated).toBe(false);
      expect(cleanRes.cis_profile).toBe('base');
      expect(cleanRes.actionable_steps_count).toBe(0);
      expect(cleanRes.actor).toEqual({ principal_id: 'secops@isp.example', role: 'secops' });

      const cleanDefaultProf = await planner.planCisRemediation('edge-01');
      expect(cleanDefaultProf.status).toBe('NO_ACTIONABLE_STEPS');
      expect(cleanDefaultProf.cis_profile).toBe('all');
      expect(Object.hasOwn(cleanDefaultProf, 'actor')).toBe(false);

      // Introduce failing CIS controls (including protected admin user + auto-remediable DNS/Cloud/Telnet)
      mock.state.singletons['ip/dns']!['allow-remote-requests'] = 'true';
      mock.state.singletons['ip/cloud']!['ddns-enabled'] = 'true';
      mock.state.tables['ip/service']![0]!.disabled = 'false';
      mock.state.tables.user![0]!.disabled = 'false';

      const principal: ScopedPrincipal = {
        principalId: 'noc-lead',
        authMethod: 'scoped_token_env',
        role: 'operator',
        scopes: new Set(['mikrotik:read', 'mikrotik:mutate']),
        toolsetProfile: 'full',
      };
      const plannedCis = await planner.planCisRemediation('edge-01', {
        profile: 'base',
        principal,
        max_steps: 5,
        management_cidr: '10.10.0.0/24',
        mgmt_interface_list: 'MGMT',
        ntp_servers: ['pool.ntp.org'],
        verify_ping_target: '1.1.1.1',
        strict_schema_validation: false,
      });
      expect(plannedCis.status).toBe('PLANNED');
      expect(plannedCis.actionable_steps_count).toBe(3);
      expect(plannedCis.verify_ping_target).toBe('1.1.1.1');
      expect(plannedCis.actor).toEqual({
        principal_id: 'noc-lead',
        role: 'operator',
        auth_method: 'scoped_token_env',
      });
      const manuals = plannedCis.manual_only_directives as { control_id: string }[];
      expect(manuals.some((m) => m.control_id === 'CIS-1.01')).toBe(true);

      const appliedCis = await planner.applyPlannedChange({
        proposal_id: typeof plannedCis.proposal_id === 'string' ? plannedCis.proposal_id : '',
        confirmation_code:
          typeof plannedCis.confirmation_code === 'string' ? plannedCis.confirmation_code : '',
        principal,
      });
      expect(appliedCis.status).toBe('APPLIED_AND_VERIFIED');
      expect(mock.state.singletons['ip/dns']!['allow-remote-requests']).toBe('false');
      expect(mock.state.singletons['ip/cloud']!['ddns-enabled']).toBe('false');
      expect(mock.state.tables['ip/service']![0]!.disabled).toBe('true');
      // CIS-1.06 deduplicates telnet already disabled by CIS-1.04
      expect(mock.state.tables['ip/service']![0]!['available-from']).toBeUndefined();
      // Protected admin user MUST NOT be mutated!
      expect(mock.state.tables.user![0]!.disabled).toBe('false');

      // Forward every PlanCisRemediationOptions field cleanly to buildCisRemediationSteps & planNetworkChange
      const multiControlReport = makeAuditReport(
        [
          makeFinding({
            id: 'CIS-1.06',
            status: 'FAIL',
            evidence: [{ '.id': '*7', name: 'ssh', address: '' }],
          }),
          makeFinding({
            id: 'CIS-1.08',
            status: 'FAIL',
            evidence: [
              {
                mac_server: { 'allowed-interface-list': 'all' },
                mac_winbox: { 'allowed-interface-list': 'MGMT' },
                mac_ping: { enabled: 'false' },
              },
            ],
          }),
          makeFinding({ id: 'CIS-1.14', status: 'FAIL' }),
          makeFinding({ id: 'CIS-1.11', status: 'FAIL' }),
          makeFinding({ id: 'CIS-1.12', status: 'FAIL' }),
        ],
        '7.24.1 (stable)'
      );
      const forwardedCis = await planner.planCisRemediation('edge-01', {
        audit_report: multiControlReport,
        routeros_version: '7.20.1',
        control_ids: ['CIS-1.06', 'CIS-1.08', 'CIS-1.14', 'CIS-1.11'],
        max_steps: 3,
        management_cidr: '10.88.0.0/24',
        mgmt_interface_list: 'NOC_MGMT',
        ntp_servers: ['1.1.1.1', '9.9.9.9'],
        verify_ping_target: '1.1.1.1',
        actor: { principal_id: 'remediator@isp.example', role: 'operator' },
      });
      expect(forwardedCis.status).toBe('PLANNED');
      expect(forwardedCis.routeros_version).toBe('7.20.1');
      expect(forwardedCis.is_at_least_7_24).toBe(false);
      expect(forwardedCis.actionable_steps_count).toBe(3);
      expect(forwardedCis.deferred_controls).toEqual(['CIS-1.11']);
      expect(forwardedCis.justification).toBe(
        'CIS auto-remediation batch (CIS-1.06, CIS-1.08, CIS-1.14)'
      );
      expect(forwardedCis.verify_ping_target).toBe('1.1.1.1');
      expect(forwardedCis.actor).toEqual({
        principal_id: 'remediator@isp.example',
        role: 'operator',
      });
      const fwdSteps = forwardedCis.steps as { planned_payload: Record<string, unknown> }[];
      expect(fwdSteps[0]?.planned_payload).toEqual({ address: '10.88.0.0/24' });
      expect(fwdSteps[1]?.planned_payload).toEqual({ 'allowed-interface-list': 'NOC_MGMT' });
      expect(fwdSteps[2]?.planned_payload).toEqual({
        enabled: 'true',
        servers: '1.1.1.1,9.9.9.9',
      });

      // strict_schema_validation forwarded from planCisRemediation rejects unknown attributes
      const suppliedReport = makeAuditReport([makeFinding({ id: 'CIS-1.12', status: 'FAIL' })]);
      const strictCtx = createPlanner('code-only');
      mock.customPostHandlers.set('console/inspect', () => [
        { 'node-type': 'arg', name: 'only-allowed-key' },
      ]);
      try {
        await expectAsyncSafeModeError(
          strictCtx.planner.planCisRemediation('edge-01', {
            audit_report: suppliedReport,
            strict_schema_validation: true,
          }),
          'SCHEMA_VALIDATION_FAILED',
          'Unknown RouterOS payload attribute(s): ddns-enabled.'
        );
      } finally {
        mock.customPostHandlers.clear();
        await strictCtx.clients.closeAll();
      }

      // Pre-supplied audit_report & custom justification without optional security/actor fields
      const fromReport = await planner.planCisRemediation('edge-01', {
        audit_report: suppliedReport,
        routeros_version: '7.20.1',
        control_ids: ['CIS-1.12'],
        justification: 'Explicit remediation',
      });
      expect(fromReport.status).toBe('PLANNED');
      expect(fromReport.justification).toBe('Explicit remediation');
      expect(Object.hasOwn(fromReport, 'verify_ping_target')).toBe(false);
      expect(Object.hasOwn(fromReport, 'actor')).toBe(false);

      // RBAC denied principal blocked on planNetworkChange and reconnectPppoeSession
      const deniedPrincipal: ScopedPrincipal = {
        principalId: 'restricted-op',
        authMethod: 'jwt_pem',
        role: 'operator',
        scopes: new Set(['mikrotik:read', 'mikrotik:mutate']),
        toolsetProfile: 'noc-l1',
        allowedRoles: new Set(['EDGE_BGP']),
      };
      await expect(
        planner.planCisRemediation('edge-01', { principal: deniedPrincipal })
      ).rejects.toThrow(RouterAccessDeniedError);

      const pppRes = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'nonexistent-user',
        reason: 'Actor check',
        principal,
      });
      expect(pppRes.status).toBe('SESSION_NOT_FOUND');
      expect(pppRes.disconnected).toBe(false);
      expect(pppRes.actor).toEqual({
        principal_id: 'noc-lead',
        role: 'operator',
        auth_method: 'scoped_token_env',
      });
    } finally {
      mock.customPostHandlers.clear();
      mock.state.singletons['ip/dns'] = origDns;
      mock.state.singletons['ip/cloud'] = origCloud;
      mock.state.tables['ip/service']![0] = origTelnet;
      mock.state.tables.user![0] = origAdmin;
      await clients.closeAll();
    }
  });

  it('enforces WriteGateDeniedError message, shortId slicing, exact TTL boundary, capacity cap, confirmation error, and PPPoE multi-session/missing-id branches', async () => {
    // 1) WriteGateDeniedError exact message when mutations are disabled
    const roCtx = createReadOnlyPlanner();
    try {
      await roCtx.planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: 'Blocked write gate',
      });
      expect.unreachable('Expected WriteGateDeniedError');
    } catch (err) {
      expect(err).toBeInstanceOf(WriteGateDeniedError);
      expect((err as WriteGateDeniedError).message).toBe(
        "Mutations are disabled for router 'edge-01' (requires MIKROTIK_ENABLE_MUTATIONS=true, no --read-only, and allow_writes=true)."
      );
    } finally {
      await roCtx.clients.closeAll();
    }

    const { planner, clients } = createPlanner('code-only');
    const origPpp = mock.state.tables['ppp/active']!.map((r) => ({ ...r }));
    try {
      // 2) shortId uses 8-char prefix of proposalId in PUT [mcp-sm:<shortId>] comment marker
      const t0 = 1_000_000;
      const putPlan = await planner.planNetworkChange(
        {
          router_id: 'edge-01',
          ros_path: 'ip/firewall/address-list',
          http_method: 'PUT',
          payload: { list: 'SHORTID_CHECK', address: '198.51.100.77', comment: 'check' },
          justification: 'Verify shortId 8-char slice',
        },
        t0
      );
      const putId = typeof putPlan.proposal_id === 'string' ? putPlan.proposal_id : '';
      const putCode =
        typeof putPlan.confirmation_code === 'string' ? putPlan.confirmation_code : '';
      const plannedPayload = putPlan.planned_payload as Record<string, unknown>;
      const putComment = typeof plannedPayload.comment === 'string' ? plannedPayload.comment : '';
      expect(putComment).toContain(`[mcp-sm:${putId.slice(0, 8)}]`);
      expect(putComment).not.toContain(`[mcp-sm:${putId}]`);

      // 3) Invalid confirmation code exact error code and message
      await expectAsyncSafeModeError(
        planner.applyPlannedChange(
          { proposal_id: putId, confirmation_code: '0'.repeat(32) },
          t0 + 1000
        ),
        'INVALID_CONFIRMATION_CODE',
        'Confirmation code does not match proposal.'
      );

      // 4) Exact TTL boundary: alive at expiresAtMs - 1, expired at expiresAtMs (<=)
      const expiresAtMs = t0 + 5 * 60 * 1000;
      const aliveDry = await planner.applyPlannedChange(
        { proposal_id: putId, confirmation_code: putCode, dry_run: true },
        expiresAtMs - 1
      );
      expect(aliveDry.status).toBe('DRY_RUN_PREVIEW');

      await expectAsyncSafeModeError(
        planner.applyPlannedChange({ proposal_id: putId, confirmation_code: putCode }, expiresAtMs),
        'PROPOSAL_NOT_FOUND',
        'Proposal not found, expired, or already consumed.'
      );

      // 5) Proposal capacity cap (MAX_ACTIVE_PROPOSALS = 100) throws exact error code and message
      const capCtx = createPlanner('code-only');
      try {
        const capTime = 2_000_000;
        for (let batch = 0; batch < 10; batch += 1) {
          const reqs: Promise<Record<string, unknown>>[] = [];
          for (let i = 0; i < 10; i += 1) {
            reqs.push(
              capCtx.planner.planNetworkChange(
                {
                  router_id: 'edge-01',
                  ros_path: 'ip/firewall/filter/*4',
                  http_method: 'DELETE',
                  payload: {},
                  justification: `Cap ${batch}-${i}`,
                },
                capTime
              )
            );
          }
          await Promise.all(reqs);
        }
        await expectAsyncSafeModeError(
          capCtx.planner.planNetworkChange(
            {
              router_id: 'edge-01',
              ros_path: 'ip/firewall/filter/*4',
              http_method: 'DELETE',
              payload: {},
              justification: '101st proposal',
            },
            capTime
          ),
          'PROPOSAL_CAPACITY_EXCEEDED',
          'Maximum of 100 concurrent active proposals reached.'
        );
      } finally {
        await capCtx.clients.closeAll();
      }

      // 6) PPPoE single-session preview/disconnect, multi-session preview/disconnect, and missing .id
      const pppActor = { principal_id: 'noc@isp.example', role: 'operator' as const };
      mock.state.tables['ppp/active'] = [
        { '.id': '*A1', name: 'cust-single', service: 'pppoe', address: '100.64.1.10' },
      ];
      const previewSingle = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-single',
        reason: 'Single preview',
        confirm: false,
        actor: pppActor,
      });
      expect(previewSingle.status).toBe('PREVIEW_ONLY');
      expect(previewSingle.matching_sessions_count).toBe(1);
      expect(Object.hasOwn(previewSingle, 'additional_sessions_present')).toBe(false);
      expect(previewSingle.actor).toEqual(pppActor);

      const discSingle = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-single',
        reason: 'Single disconnect',
        confirm: true,
        actor: pppActor,
      });
      expect(discSingle.status).toBe('DISCONNECTED');
      expect(discSingle.session_id).toBe('*A1');
      expect(discSingle.matching_sessions_count).toBe(1);
      expect(Object.hasOwn(discSingle, 'additional_sessions_present')).toBe(false);
      expect(discSingle.actor).toEqual(pppActor);

      mock.state.tables['ppp/active'] = [
        { '.id': '*B1', name: 'cust-multi', service: 'pppoe', address: '100.64.2.1' },
        { '.id': '*B2', name: 'cust-multi', service: 'pppoe', address: '100.64.2.2' },
      ];
      const previewMulti = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-multi',
        reason: 'Multi preview',
        confirm: false,
      });
      expect(previewMulti.matching_sessions_count).toBe(2);
      expect(previewMulti.additional_sessions_present).toBe(true);
      expect((previewMulti.matching_sessions as unknown[]).length).toBe(2);

      const discMulti = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-multi',
        reason: 'Multi disconnect',
        confirm: true,
      });
      expect(discMulti.status).toBe('DISCONNECTED');
      expect(discMulti.session_id).toBe('*B1');
      expect(discMulti.matching_sessions_count).toBe(2);
      expect(discMulti.additional_sessions_present).toBe(true);

      mock.state.tables['ppp/active'] = [{ name: 'cust-broken', service: 'pppoe' }];
      const brokenPpp = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-broken',
        reason: 'Missing id row',
        confirm: true,
      });
      expect(brokenPpp.status).toBe('SESSION_NOT_FOUND');
      expect(brokenPpp.disconnected).toBe(false);
    } finally {
      mock.state.tables['ppp/active'] = origPpp;
      await clients.closeAll();
    }
  });
});
