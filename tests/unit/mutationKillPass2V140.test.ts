// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient, MikrotikRestError } from '../../src/mikrotik/client.js';
import { REDACTED_VALUE } from '../../src/security/redactor.js';
import { ResponseTooLargeError } from '../../src/security/ssrfGuard.js';
import {
  getFindingFullEvidence,
  hasNonEmptyRestriction,
  isChrHardware,
  isEnabledOrAuto,
  isVersionAtLeast724,
  makeFailClosedFinding,
  makeFinding,
  readStr,
  scrubSnmpCommunityEvidence,
} from '../../src/services/cis/helpers.js';
import { detectTrafficAnomalies } from '../../src/services/diagnostics/conntrack.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 13: Pass 2 pure mutation-kill suite for cis/helpers.ts & diagnostics/conntrack.ts', () => {
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
  });

  it('kills cis/helpers.ts hardware, version boundary, evidence descriptor, SNMP scrub & CIDR mutants', () => {
    // isChrHardware: board CHR, board X86, arch x86_64, arch x86, vs physical ARM
    expect(isChrHardware({ 'board-name': 'CHR-Cloud', 'architecture-name': 'arm64' })).toBe(true);
    expect(isChrHardware({ 'board-name': 'My-X86-Box', 'architecture-name': 'arm64' })).toBe(true);
    expect(isChrHardware({ 'board-name': 'RB5009', 'architecture-name': 'X86_64' })).toBe(true);
    expect(isChrHardware({ 'board-name': 'RB5009', 'architecture-name': 'X86' })).toBe(true);
    expect(isChrHardware({ 'board-name': 'CCR2116', 'architecture-name': 'arm64' })).toBe(false);

    // isVersionAtLeast724: exact boundary 7.24alpha0 -> true, 7.23.9 -> false
    expect(isVersionAtLeast724('7.24alpha0').atLeast724).toBe(true);
    expect(isVersionAtLeast724('7.23.9').atLeast724).toBe(false);
    expect(isVersionAtLeast724(123).atLeast724).toBe(false);

    const meta = {
      id: 'CIS-1.01',
      category: 'base' as const,
      title: 'Test Rule',
      remediation: 'Fix it.',
    };

    // makeFinding: default empty evidence, >10 evidence truncated to 10 in .evidence while rawEvidence keeps all, descriptor flags
    const emptyFinding = makeFinding(meta, 'PASS', 'ok');
    expect(emptyFinding.evidence).toEqual([]);

    const rows12 = Array.from({ length: 12 }, (_, i) => ({ idx: i }));
    const bigFinding = makeFinding(meta, 'FAIL', 'bad', rows12);
    expect(bigFinding.evidence).toHaveLength(10);
    expect(getFindingFullEvidence(bigFinding)).toHaveLength(12);
    const desc = Object.getOwnPropertyDescriptor(bigFinding, 'rawEvidence')!;
    expect(desc.enumerable).toBe(false);
    expect(desc.configurable).toBe(false);
    expect(desc.writable).toBe(false);

    // makeFailClosedFinding: empty evidence & 403 vs non-403
    const fc403 = makeFailClosedFinding(
      meta,
      new MikrotikRestError({ code: 'HTTP_403', message: 'forbidden', routerId: 'r1', status: 403 })
    );
    expect(fc403.evidence).toEqual([]);
    expect(fc403.reason).toContain('INSUFFICIENT_POLICY');
    expect(fc403.remediation).toContain('read,policy,rest-api');

    const fc500 = makeFailClosedFinding(meta, new Error('boom'));
    expect(fc500.evidence).toEqual([]);
    expect(fc500.reason).toContain('ERROR_FAIL_CLOSED');

    // isEnabledOrAuto: whitespace + mixed-case '  AuTo  ' vs non-auto string
    expect(isEnabledOrAuto('  AuTo  ')).toBe(true);
    expect(isEnabledOrAuto('manual')).toBe(false);
    expect(isEnabledOrAuto(42)).toBe(false);

    // scrubSnmpCommunityEvidence: replaces name with REDACTED_VALUE
    const scrubbed = scrubSnmpCommunityEvidence([{ name: 'my-secret-comm', security: 'none' }]);
    expect(scrubbed).toEqual([{ name: REDACTED_VALUE, security: 'none' }]);

    // hasNonEmptyRestriction: wildcards 0.0.0.0/0, ::/0, 10.0.0.0/0 rejected; trimmed valid list accepted
    expect(hasNonEmptyRestriction(' 10.0.0.0/24 , 192.168.1.0/24 ')).toBe(true);
    expect(hasNonEmptyRestriction('10.0.0.0/24, 0.0.0.0/0')).toBe(false);
    expect(hasNonEmptyRestriction('::/0')).toBe(false);
    expect(hasNonEmptyRestriction('10.0.0.0/0')).toBe(false);
    expect(hasNonEmptyRestriction(' , ')).toBe(false);

    // readStr trims whitespace
    expect(readStr({ k: '  hello  ' }, 'k')).toBe('hello');
    expect(readStr({ k: 99 }, 'k')).toBe('');
  });

  it('kills diagnostics/conntrack.ts IPv6/port parsing, noise filter, sorting, saturation=80%, thresholds & cap mutants', async () => {
    const mock = new MockRouterOsServer({ identity: 'ct-mut-01' });
    // 25 distinct source spikes to verify exact .slice(0, 20) cap, tie-break by packets, bracketed IPv6, bare IPv6, IPv4:port, noise filter
    const rows: Record<string, unknown>[] = [
      // Bracketed IPv6 with port (2 conns, 100+200=300 orig packets)
      {
        '.id': '*1',
        'src-address': '[2001:db8::1]:443',
        'dst-address': '[2001:db8::9]:80',
        protocol: '  TCP  ',
        'tcp-state': '  ESTABLISHED  ',
        'orig-packets': '100',
        'repl-packets': '50',
      },
      {
        '.id': '*2',
        'src-address': '[2001:db8::1]:444',
        'dst-address': '[2001:db8::9]:80',
        protocol: '   ',
        'tcp-state': '',
        'orig-packets': '200',
        'repl-packets': '50',
      },
      // Unclosed bracket fallback & bare IPv6 without brackets (multi-colon stays intact!)
      {
        '.id': '*3',
        'src-address': '[x',
        'dst-address': '2001:db8::2',
        protocol: 'udp',
        'orig-packets': '10',
        'repl-packets': '10',
      },
      // Equal conns (2) to test tie-break by packets: 198.51.100.2 (500 pkts) must sort BEFORE 2001:db8::1 (300 pkts)!
      {
        '.id': '*4',
        'src-address': '198.51.100.2:1000',
        'dst-address': '192.0.2.50:80',
        protocol: 'tcp',
        'orig-packets': '250',
        'repl-packets': '0',
      },
      {
        '.id': '*5',
        'src-address': '198.51.100.2:1001',
        'dst-address': '192.0.2.50:80',
        protocol: 'tcp',
        'orig-packets': '250',
        'repl-packets': '0',
      },
      // Noise endpoints: broadcast src AND broadcast dst separately (kills || -> && mutant!)
      {
        '.id': '*6',
        'src-address': '0.0.0.0:68',
        'dst-address': '10.0.0.1:67',
        protocol: 'udp',
        'orig-packets': '5',
        'repl-packets': '0',
      },
      {
        '.id': '*7',
        'src-address': '10.0.0.1:67',
        'dst-address': '255.255.255.255:68',
        protocol: 'udp',
        'orig-packets': '5',
        'repl-packets': '0',
      },
    ];
    // Add 22 more unique IPs each meeting exact threshold_conns=2 boundary -> total 24 spikes, capped at 20!
    for (let i = 1; i <= 22; i += 1) {
      const ip = `198.51.101.${i}`;
      rows.push({
        '.id': `*a${i}`,
        'src-address': `${ip}:5000`,
        'dst-address': '192.0.2.1:80',
        protocol: 'tcp',
        'orig-packets': String(i),
        'repl-packets': '0',
      });
      rows.push({
        '.id': `*b${i}`,
        'src-address': `${ip}:5001`,
        'dst-address': '192.0.2.1:80',
        protocol: 'tcp',
        'orig-packets': String(i),
        'repl-packets': '0',
      });
    }
    mock.state.tables['ip/firewall/connection'] = rows;
    // Exact 80.00% saturation boundary (80/100) + total-ip6-entries present, total-entries === rows.length -> sampled=false!
    mock.state.singletons['ip/firewall/connection/tracking'] = {
      'total-entries': String(rows.length),
      'total-ip6-entries': '3',
      'max-entries': String(Math.round((rows.length * 100) / 80)),
    };
    await mock.start();
    closables.push(mock);

    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'ct-mut',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('ct-mut'), inv.getCredentials('ct-mut'));
    closables.push(client);

    // Exact 80% saturation with 80/100
    mock.state.singletons['ip/firewall/connection/tracking'] = {
      'total-entries': '80',
      'total-ip6-entries': '3',
      'max-entries': '100',
    };
    const res = await detectTrafficAnomalies(client, { threshold_conns: 2, threshold_pps: 9999 });
    const ct = res.conntrack as Record<string, unknown>;
    expect(ct.utilization_pct).toBe(80);
    expect(ct.saturation_alert).toBe(true);
    expect(ct.total_ip6_entries).toBe(3);
    expect(res.sampled).toBe(true);
    expect(res.ignored_broadcast_entries).toBe(2);
    expect((res.protocol_breakdown as Record<string, number>).tcp).toBeGreaterThan(0);
    expect((res.protocol_breakdown as Record<string, number>)['']).toBeUndefined();
    expect((res.tcp_state_breakdown as Record<string, number>).established).toBe(1);

    const srcSpikes = res.source_spikes as Array<{
      ip: string;
      connections: number;
      packets: number;
      measured_pps: number;
    }>;
    expect(srcSpikes).toHaveLength(20);
    expect(srcSpikes[0]).toEqual({
      ip: '198.51.100.2',
      connections: 2,
      packets: 500,
      measured_pps: 0,
    });
    expect(srcSpikes[1]).toEqual({
      ip: '2001:db8::1',
      connections: 2,
      packets: 400,
      measured_pps: 0,
    });

    // Below 80% (79%) -> saturation_alert=false; total-entries === rows.length -> sampled=false; without total-ip6-entries -> omitted
    mock.state.singletons['ip/firewall/connection/tracking'] = {
      'total-entries': String(rows.length),
      'max-entries': '1000',
    };
    const exactRes = await detectTrafficAnomalies(client, {
      threshold_packets: 20,
      threshold_conns: 999,
    });
    const ct2 = exactRes.conntrack as Record<string, unknown>;
    expect(ct2.saturation_alert).toBe(false);
    expect(Object.hasOwn(ct2, 'total_ip6_entries')).toBe(false);
    expect(exactRes.sampled).toBe(false);
    // threshold_packets=20 exact match includes bare IPv6 destination '2001:db8::2' (10+10=20 pkts)!
    const dstSpikes = exactRes.destination_spikes as Array<{ ip: string; packets: number }>;
    expect(dstSpikes.some((d) => d.ip === '2001:db8::2' && d.packets === 20)).toBe(true);

    // ResponseTooLargeError -> rows=[], sample_size=0, sampled=true, sample_truncated_by_size_limit=true
    vi.spyOn(client, 'print').mockRejectedValueOnce(new ResponseTooLargeError(1024));
    const tooLarge = await detectTrafficAnomalies(client);
    expect(tooLarge.sample_size).toBe(0);
    expect(tooLarge.sampled).toBe(true);
    expect(tooLarge.sample_truncated_by_size_limit).toBe(true);
  });
});
