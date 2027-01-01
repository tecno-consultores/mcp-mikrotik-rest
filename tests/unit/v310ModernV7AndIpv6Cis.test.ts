// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Unit tests for REQ-315 (modernV7 doh/vrf/ipv6_nd) and REQ-316 (CIS-1.16 & CIS-3.10 IPv6 parity).

import { describe, expect, it } from 'vitest';
import { MikrotikRestError, type MikrotikRestClient } from '../../src/mikrotik/client.js';
import { runCisAudit } from '../../src/services/cisAudit.js';
import { probeActiveIpv6Firewall } from '../../src/services/cis/helpers.js';
import { buildCisRemediationSteps } from '../../src/services/cis/remediation.js';
import { inspectModernRouterOsV7 } from '../../src/services/modernV7.js';

function makeStubClient(handlers: {
  get?: (path: string) => Promise<unknown>;
  print?: (path: string) => Promise<Record<string, unknown>[]>;
}): MikrotikRestClient {
  return {
    router: { router_id: 'r1' },
    get: async <T>(p: string): Promise<T> => {
      if (handlers.get) {
        return (await handlers.get(p)) as T;
      }
      throw new MikrotikRestError({
        code: 'ROUTEROS_HTTP_ERROR',
        status: 404,
        message: 'not found',
        routerId: 'r1',
      });
    },
    print: async <T>(p: string): Promise<T[]> => {
      if (handlers.print) {
        return (await handlers.print(p)) as T[];
      }
      throw new MikrotikRestError({
        code: 'ROUTEROS_HTTP_ERROR',
        status: 404,
        message: 'not found',
        routerId: 'r1',
      });
    },
  } as unknown as MikrotikRestClient;
}

describe('REQ-315: mikrotik_inspect_modern_v7 domains doh, vrf, and ipv6_nd', () => {
  it('REQ-315 inspects doh domain: flags unverified cert, non-HTTPS URL, allow-remote-requests, and 404 degradation', async () => {
    const insecureClient = makeStubClient({
      get: async (p) => {
        if (p === 'ip/dns') {
          return {
            'use-doh-server': 'http://dns.example.test/dns-query',
            'verify-doh-cert': 'false',
            'allow-remote-requests': 'true',
          };
        }
        throw new MikrotikRestError({
          code: 'ROUTEROS_HTTP_ERROR',
          status: 404,
          message: '404',
          routerId: 'r1',
        });
      },
    });
    const res = await inspectModernRouterOsV7(insecureClient, 'r1', 'doh', {
      nowMs: 1_770_000_000_000,
    });
    expect(res.status).toBe('OK');
    expect(res.domain).toBe('doh');
    const codes = (res.findings ?? []).map((f) => f.code);
    expect(codes).toContain('DOH_NON_HTTPS_URL');
    expect(codes).toContain('DOH_CERT_VERIFICATION_DISABLED');
    expect(codes).toContain('DOH_REMOTE_REQUESTS_ENABLED');

    const healthyClient = makeStubClient({
      get: async () => ({
        'use-doh-server': 'https://cloudflare-dns.com/dns-query',
        'verify-doh-cert': 'true',
        'allow-remote-requests': 'false',
      }),
    });
    const healthy = await inspectModernRouterOsV7(healthyClient, 'r1', 'doh');
    expect(healthy.status).toBe('OK');
    expect(healthy.findings).toHaveLength(0);

    const unsupported = await inspectModernRouterOsV7(makeStubClient({}), 'r1', 'doh');
    expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
  });

  it('REQ-315 inspects vrf domain: flags empty VRF interfaces, orphan custom FIB tables, and 404 degradation', async () => {
    const client = makeStubClient({
      print: async (p) => {
        if (p === 'ip/vrf') {
          return [
            { '.id': '*1', name: 'vrf-corp', interfaces: 'ether2', disabled: 'false' },
            { '.id': '*2', name: 'vrf-empty', interfaces: '', disabled: 'false' },
            { '.id': '*3', name: 'vrf-off', interfaces: '', disabled: 'true' },
          ];
        }
        if (p === 'routing/table') {
          return [
            { '.id': '*1', name: 'main', dynamic: 'true', disabled: 'false' },
            { '.id': '*2', name: 'vrf-corp', dynamic: 'false', disabled: 'false' },
            { '.id': '*3', name: 'orphan-fib', dynamic: 'false', disabled: 'false' },
          ];
        }
        return [];
      },
    });
    const res = await inspectModernRouterOsV7(client, 'r1', 'vrf');
    expect(res.status).toBe('OK');
    const codes = (res.findings ?? []).map((f) => f.code);
    expect(codes).toContain('VRF_NO_INTERFACES');
    expect(codes).toContain('ROUTING_TABLE_UNREFERENCED_BY_VRF');

    const unsupported = await inspectModernRouterOsV7(makeStubClient({}), 'r1', 'vrf');
    expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
  });

  it('REQ-315 inspects ipv6_nd domain: flags SLAAC without DNS, zero ra-lifetime, autonomous off-link prefix, and 404 degradation', async () => {
    const client = makeStubClient({
      print: async (p) => {
        if (p === 'ipv6/nd') {
          return [
            {
              '.id': '*1',
              interface: 'bridge1',
              'managed-address-configuration': 'false',
              'other-configuration': 'false',
              'advertise-dns': 'false',
              'ra-lifetime': 'none',
              disabled: 'false',
            },
            { '.id': '*2', interface: 'ether3', disabled: 'true' },
          ];
        }
        if (p === 'ipv6/nd/prefix') {
          return [
            {
              '.id': '*1',
              prefix: '2001:db8:1::/64',
              autonomous: 'true',
              'on-link': 'false',
              disabled: 'false',
            },
            {
              '.id': '*2',
              prefix: '2001:db8:2::/64',
              autonomous: 'true',
              'on-link': 'true',
              disabled: 'false',
            },
          ];
        }
        return [];
      },
    });
    const res = await inspectModernRouterOsV7(client, 'r1', 'ipv6_nd');
    expect(res.status).toBe('OK');
    const codes = (res.findings ?? []).map((f) => f.code);
    expect(codes).toContain('IPV6_ND_SLAAC_WITHOUT_DNS');
    expect(codes).toContain('IPV6_ND_ZERO_RA_LIFETIME');
    expect(codes).toContain('IPV6_PREFIX_AUTONOMOUS_OFFLINK');

    const unsupported = await inspectModernRouterOsV7(makeStubClient({}), 'r1', 'ipv6_nd');
    expect(unsupported.status).toBe('UNSUPPORTED_ON_HARDWARE');
  });
});

describe('REQ-316: IPv6 firewall rule parity in CIS-1.16, CIS-3.10, and remediation', () => {
  function makeCisClient(
    tables: Record<string, Record<string, unknown>[] | '404'>
  ): MikrotikRestClient {
    return makeStubClient({
      get: async (p) => {
        if (p === 'system/resource') {
          return { version: '7.18.2', 'board-name': 'CHR' };
        }
        return {};
      },
      print: async (p) => {
        const entry = tables[p];
        if (entry === '404' || entry === undefined) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 404,
            message: '404',
            routerId: 'r1',
          });
        }
        return entry;
      },
    });
  }

  it('REQ-316 enforces IPv6 default input drop in CIS-1.16 and degrades gracefully when IPv6 is absent', async () => {
    const v4PassFilter = [
      { '.id': '*1', chain: 'input', action: 'drop', dynamic: 'false', disabled: 'false' },
    ];

    // IPv6 disabled (404) -> PASS
    const noV6 = await runCisAudit(
      makeCisClient({ 'ip/firewall/filter': v4PassFilter, 'ipv6/firewall/filter': '404' }),
      'base'
    );
    expect(noV6.findings.find((f) => f.id === 'CIS-1.16')?.status).toBe('PASS');

    // Active global IPv6 address with empty ipv6/firewall/filter -> FAIL
    const missingV6Drop = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4PassFilter,
        'ipv6/firewall/filter': [],
        'ipv6/address': [{ address: '2001:db8::1/64', disabled: 'false' }],
      }),
      'base'
    );
    const fMissing = missingV6Drop.findings.find((f) => f.id === 'CIS-1.16');
    expect(fMissing?.status).toBe('FAIL');
    expect(fMissing?.reason).toContain('IPv6');

    // Shadowed IPv6 drop -> FAIL
    const shadowedV6 = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4PassFilter,
        'ipv6/firewall/filter': [
          { '.id': '*1', chain: 'input', action: 'accept' },
          { '.id': '*2', chain: 'input', action: 'drop' },
        ],
      }),
      'base'
    );
    expect(shadowedV6.findings.find((f) => f.id === 'CIS-1.16')?.reason).toContain('shadowed');

    // Explicit IPv4 + IPv6 input drop -> PASS
    const bothPass = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4PassFilter,
        'ipv6/firewall/filter': [{ '.id': '*1', chain: 'input', action: 'drop' }],
      }),
      'base'
    );
    const fBoth = bothPass.findings.find((f) => f.id === 'CIS-1.16');
    expect(fBoth?.status).toBe('PASS');
    expect(fBoth?.reason).toContain('IPv4 and IPv6');
  });

  it('REQ-316 enforces IPv6 forward invalid drop in CIS-3.10 and generates ipv6/firewall/filter remediation steps', async () => {
    const v4Pass = [
      { '.id': '*1', chain: 'forward', action: 'drop', 'connection-state': 'invalid' },
    ];

    // Active IPv6 without invalid drop -> FAIL & remediation targets ipv6/firewall/filter
    const failV6 = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4Pass,
        'ipv6/firewall/filter': [
          { '.id': '*a', chain: 'forward', action: 'accept', 'in-interface-list': 'LAN' },
        ],
      }),
      'corp'
    );
    const f310 = failV6.findings.find((f) => f.id === 'CIS-3.10');
    expect(f310?.status).toBe('FAIL');
    expect(f310?.reason).toContain('IPv6');

    const rem = buildCisRemediationSteps(failV6, { controlIds: ['CIS-3.10'] });
    expect(rem.proposals).toHaveLength(1);
    expect(rem.proposals[0]?.step.rosPath).toBe('ipv6/firewall/filter/add');
    expect(rem.proposals[0]?.step.payload['place-before']).toBe('*a');

    // Shadowed IPv6 CIS-3.10 -> manual_only_directives on ipv6/firewall/filter
    const shadowedV6 = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4Pass,
        'ipv6/firewall/filter': [
          { '.id': '*1', chain: 'forward', action: 'accept' },
          { '.id': '*2', chain: 'forward', action: 'drop', 'connection-state': 'invalid' },
        ],
      }),
      'corp'
    );
    const remShadow = buildCisRemediationSteps(shadowedV6, { controlIds: ['CIS-3.10'] });
    expect(remShadow.manual_only_directives[0]?.affected_menu).toBe('ipv6/firewall/filter');

    // Both IPv4 & IPv6 compliant -> PASS
    const passV6 = await runCisAudit(
      makeCisClient({
        'ip/firewall/filter': v4Pass,
        'ipv6/firewall/filter': [
          { '.id': '*2', chain: 'forward', action: 'drop', 'connection-state': 'invalid' },
        ],
      }),
      'corp'
    );
    expect(passV6.findings.find((f) => f.id === 'CIS-3.10')?.status).toBe('PASS');
  });

  it('REQ-316 probeActiveIpv6Firewall ignores disabled/invalid/link-local/loopback addresses and rethrows unexpected errors', async () => {
    const onlyNonGlobal = await probeActiveIpv6Firewall(
      makeCisClient({
        'ipv6/firewall/filter': [],
        'ipv6/address': [
          { address: '2001:db8::1/64', disabled: 'true' },
          { address: '2001:db8::2/64', invalid: 'true' },
          { address: 'fe80::1/64', disabled: 'false' },
          { address: '::1/128', disabled: 'false' },
          { address: 12345 as unknown as string },
        ],
      })
    );
    expect(onlyNonGlobal).toEqual({ active: false, rules: [] });

    const addrMissing = await probeActiveIpv6Firewall(
      makeCisClient({ 'ipv6/firewall/filter': [], 'ipv6/address': '404' })
    );
    expect(addrMissing).toEqual({ active: false, rules: [] });

    const boomClient = makeStubClient({
      print: async () => {
        throw new MikrotikRestError({
          code: 'ROUTEROS_HTTP_ERROR',
          status: 500,
          message: 'internal error',
          routerId: 'r1',
        });
      },
    });
    await expect(probeActiveIpv6Firewall(boomClient)).rejects.toThrow(MikrotikRestError);
  });
});
