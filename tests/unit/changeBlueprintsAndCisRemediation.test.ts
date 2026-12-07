// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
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
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const VALID_WG_KEY_A = Buffer.alloc(32, 0x11).toString('base64');
const VALID_WG_KEY_B = Buffer.alloc(32, 0x22).toString('base64');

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

describe('Change Blueprints (8 strictly-typed templates)', () => {
  it('lists all 8 blueprints and rejects unknown blueprint names', () => {
    const catalog = listChangeBlueprints();
    expect(catalog).toHaveLength(8);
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
        payload: { 'tcp-md5-key': 'secret' },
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
          id: 'CIS-1.05',
          status: 'PASS',
          evidence: [{ '.id': '*5', name: 'www-ssl', 'available-from': '10.10.0.0/24' }],
        }),
        makeFinding({
          id: 'CIS-1.06',
          status: 'FAIL',
          evidence: [{ '.id': '*7', name: 'ssh', address: '' }],
        }),
      ],
      '7.24.1 (stable)'
    );

    // >= 7.24 infers CIDR from CIS-1.05 PASS evidence and emits available-from
    const plan724 = buildCisRemediationSteps(report);
    expect(plan724.is_at_least_7_24).toBe(true);
    expect(plan724.steps).toEqual([
      {
        rosPath: 'ip/service/*7',
        httpMethod: 'PATCH',
        payload: { 'available-from': '10.10.0.0/24' },
      },
    ]);
    expect(plan724.proposals[0]?.version_note).toContain('available-from');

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
    ]);
    expect(plan720.proposals[0]?.version_note).toContain('"address"');

    // Without explicit or inferred CIDR, CIS-1.06 degrades safely to manual_only_directives
    const noCidrReport = makeAuditReport(
      [
        makeFinding({
          id: 'CIS-1.06',
          status: 'FAIL',
          evidence: [{ '.id': '*7', name: 'ssh', address: '' }],
        }),
      ],
      '7.24.1'
    );
    const manualPlan = buildCisRemediationSteps(noCidrReport);
    expect(manualPlan.steps).toHaveLength(0);
    expect(manualPlan.manual_only_directives).toHaveLength(1);
    expect(manualPlan.manual_only_directives[0]?.remediation).toContain('available-from');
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
    expect(manualIds).toContain('CIS-2.10');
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
  });

  it('rejects invalid remediation options (maxSteps, managementCidr, mgmtInterfaceList, ntpServers)', () => {
    const emptyReport = makeAuditReport([]);
    const badStepsLow = () => buildCisRemediationSteps(emptyReport, { maxSteps: 0 });
    const badStepsHigh = () => buildCisRemediationSteps(emptyReport, { maxSteps: 11 });
    const badCidr = () => buildCisRemediationSteps(emptyReport, { managementCidr: '10.0.0.1' });
    const badList = () => buildCisRemediationSteps(emptyReport, { mgmtInterfaceList: 'BAD;LIST' });
    const badNtpEmpty = () => buildCisRemediationSteps(emptyReport, { ntpServers: [] });
    const badNtpHost = () => buildCisRemediationSteps(emptyReport, { ntpServers: ['bad host'] });
    expect(badStepsLow).toThrow(SafeModeError);
    expect(badStepsHigh).toThrow(SafeModeError);
    expect(badCidr).toThrow(SafeModeError);
    expect(badList).toThrow(SafeModeError);
    expect(badNtpEmpty).toThrow(SafeModeError);
    expect(badNtpHost).toThrow(SafeModeError);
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
      expect(bpPlan.plan_mode).toBe('blueprint');
      expect(bpPlan.blueprint).toBe('vlan_interface_provision');
      expect(bpPlan.steps_count).toBe(2);
      expect(bpPlan.verify_ping_target).toBe('1.1.1.1');
      expect(typeof bpPlan.rollback_script_preview).toBe('string');
      expect(bpPlan.rollback_script_preview).toContain(':do {');

      const proposalId = typeof bpPlan.proposal_id === 'string' ? bpPlan.proposal_id : '';
      const confirmationCode =
        typeof bpPlan.confirmation_code === 'string' ? bpPlan.confirmation_code : '';

      const dry = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        dry_run: true,
      });
      expect(dry.status).toBe('DRY_RUN_PREVIEW');
      expect(dry.plan_mode).toBe('blueprint');
      expect(dry.verify_ping_target).toBe('1.1.1.1');

      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        safemode_seconds: 45,
        actor: { principal_id: 'bob@isp.example', role: 'admin' },
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');
      expect(applied.steps_applied).toBe(2);
      expect(applied.verify_ping_target).toBe('1.1.1.1');
      expect(applied.ping_replies_received).toBe(2);
      expect(applied.approval_method).toBe('confirmation_code');
      expect(applied.applied_by).toEqual({ principal_id: 'bob@isp.example', role: 'admin' });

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
        expect(multi.steps_count).toBe(2);
        const multiSteps = multi.steps as Record<string, unknown>[];
        expect(multiSteps[1]?.place_before_id).toBe('*D11');
      } finally {
        mock.state.tables['ip/firewall/filter']!.length = origFilterLen;
      }

      // Invalid modes & invalid verify_ping_target rejected
      await expect(
        planner.planNetworkChange({ router_id: 'edge-01', justification: 'no mode' })
      ).rejects.toThrow(SafeModeError);
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          steps: [{ ros_path: 'ip/dns/set', http_method: 'POST', payload: { servers: '1.1.1.1' } }],
          justification: 'both modes',
        })
      ).rejects.toThrow(SafeModeError);
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          justification: 'missing method/payload',
        })
      ).rejects.toThrow(SafeModeError);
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

      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/service/*7',
          http_method: 'PATCH',
          payload: { address: '10.10.0.0/24' },
          justification: 'Strict reject',
          routeros_version: '7.24.1 (stable)',
          strict_schema_validation: true,
        })
      ).rejects.toThrow(SafeModeError);

      // Non-degradable HTTP 500 on /console/inspect degrades safely with warning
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
      const sv500 = degraded.schema_validation as { valid: boolean; warnings: string[] };
      expect(sv500.valid).toBe(true);
      expect(sv500.warnings[0]).toContain('Pre-flight schema inspection degraded');
    } finally {
      mock.forcedStatusByPath.clear();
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
      });
      const proposalId = typeof plan.proposal_id === 'string' ? plan.proposal_id : '';
      const confirmationCode =
        typeof plan.confirmation_code === 'string' ? plan.confirmation_code : '';

      // 1) elicitation-required without callback -> ELICITATION_UNAVAILABLE_ON_TRANSPORT
      try {
        await planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
        });
        expect.unreachable('Expected ELICITATION_UNAVAILABLE_ON_TRANSPORT');
      } catch (err) {
        expect((err as SafeModeError).code).toBe('ELICITATION_UNAVAILABLE_ON_TRANSPORT');
      }

      // 2) elicitation-required declined with & without reason -> ELICITATION_DECLINED
      try {
        await planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          requestHumanApproval: async () => ({ approved: false, reason: 'Change freeze active' }),
        });
        expect.unreachable('Expected ELICITATION_DECLINED');
      } catch (err) {
        expect((err as SafeModeError).code).toBe('ELICITATION_DECLINED');
        expect((err as SafeModeError).message).toContain('Change freeze active');
      }

      await expect(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          approvalMode: 'auto',
          requestHumanApproval: async () => ({ approved: false }),
        })
      ).rejects.toThrow(/declined/i);

      // 3) auto WITH callback requires human approval and forwards redacted summary
      let capturedSummary: ApprovalProposalSummary | undefined;
      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        approvalMode: 'auto',
        requestHumanApproval: async (summary) => {
          capturedSummary = summary;
          return { approved: true };
        },
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');
      expect(applied.approval_method).toBe('elicitation+confirmation_code');
      expect(applied.verify_ping_target).toBe('1.1.1.1');
      expect(capturedSummary?.proposal_id).toBe(proposalId);
      expect(capturedSummary?.steps_count).toBe(1);

      // 4) auto WITHOUT callback (stateless HTTP) cleanly falls back to confirmation_code
      const planAuto = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '9.9.9.9' },
        justification: 'Stateless HTTP fallback',
      });
      const autoApplied = await planner.applyPlannedChange({
        proposal_id: typeof planAuto.proposal_id === 'string' ? planAuto.proposal_id : '',
        confirmation_code:
          typeof planAuto.confirmation_code === 'string' ? planAuto.confirmation_code : '',
        approvalMode: 'auto',
      });
      expect(autoApplied.approval_method).toBe('confirmation_code');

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
      expect(outcomes.filter((o) => o.status === 'rejected')).toHaveLength(1);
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
      // First: clean router has NO actionable steps
      const cleanRes = await planner.planCisRemediation('edge-01', {
        profile: 'base',
        actor: { principal_id: 'secops@isp.example', role: 'secops' },
      });
      expect(cleanRes.status).toBe('NO_ACTIONABLE_STEPS');
      expect(cleanRes.actionable_steps_count).toBe(0);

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
      expect(plannedCis.actionable_steps_count).toBe(4);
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
      expect(mock.state.tables['ip/service']![0]!['available-from']).toBe('10.10.0.0/24');
      // Protected admin user MUST NOT be mutated!
      expect(mock.state.tables.user![0]!.disabled).toBe('false');

      // Pre-supplied audit_report & custom justification
      const suppliedReport = makeAuditReport([makeFinding({ id: 'CIS-1.12', status: 'FAIL' })]);
      const fromReport = await planner.planCisRemediation('edge-01', {
        audit_report: suppliedReport,
        routeros_version: '7.20.1',
        control_ids: ['CIS-1.12'],
        justification: 'Explicit remediation',
      });
      expect(fromReport.status).toBe('PLANNED');
      expect(fromReport.justification).toBe('Explicit remediation');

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
      expect(pppRes.actor).toEqual({
        principal_id: 'noc-lead',
        role: 'operator',
        auth_method: 'scoped_token_env',
      });
    } finally {
      mock.state.singletons['ip/dns'] = origDns;
      mock.state.singletons['ip/cloud'] = origCloud;
      mock.state.tables['ip/service']![0] = origTelnet;
      mock.state.tables.user![0] = origAdmin;
      await clients.closeAll();
    }
  });
});
