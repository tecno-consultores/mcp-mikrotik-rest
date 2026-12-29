// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCompletionCli } from '../../src/cli/completion.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../src/mcp/uiWidgets.js';
import { MikrotikClientRegistry, MikrotikRestClient } from '../../src/mikrotik/client.js';
import { prepareRollbackPlan, SafeModeError } from '../../src/mikrotik/safeMode.js';
import { runCisAudit } from '../../src/services/cisAudit.js';
import { inspectInterfacesAndL1 } from '../../src/services/diagnostics/l1.js';
import {
  DocsIndexCache,
  extractReadableDocText,
  getMikrotikDocTopic,
  parseLlmsTxt,
  searchMikrotikDocs,
} from '../../src/services/docsGrounding.js';
import { getL2Topology, planPoeAwareUpgrade } from '../../src/services/topology.js';
import { OtlpSpanRecorder } from '../../src/utils/otlpExporter.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 13: Targeted mutation-kill suite across uiWidgets, completion, topology, CIS, safeMode & OTLP', () => {
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
  });

  it('kills uiWidgets.ts SVG geometry, label truncation, fleetLookup, PoE styles, external dedup & scorecard boundaries', () => {
    const id22 = 'A'.repeat(22);
    const id23 = 'B'.repeat(23);
    const html = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 4,
      nodes: [
        {
          router_id: 'R0',
          identity: id22,
          poe_supported: true,
          edges: [
            // Col 0 -> Col 1 (straight <line>, PoE with watts)
            {
              source_router_id: 'R0',
              local_interface: 'ether1',
              neighbor_identity: id23.toLowerCase(),
              neighbor_address: '10.0.0.2',
              neighbor_mac: 'AA:BB:CC:00:00:01',
              neighbor_board: 'CRS328',
              poe_powered: true,
              poe_power_w: 12.5,
            },
            // Col 0 -> Col 2 (sameRowSpan curved <path>, non-PoE L2)
            {
              source_router_id: 'R0',
              local_interface: 'sfp1',
              neighbor_identity: 'CORE-2',
              neighbor_address: '10.0.0.3',
              neighbor_mac: 'AA:BB:CC:00:00:02',
              neighbor_board: 'CCR2116',
              poe_powered: false,
              poe_power_w: null,
            },
            // External peer #1 (identity fallback -> address)
            {
              source_router_id: 'R0',
              local_interface: 'ether5',
              neighbor_identity: '',
              neighbor_address: '10.99.0.10',
              neighbor_mac: '',
              neighbor_board: '',
              poe_powered: true,
              poe_power_w: null,
            },
          ],
        },
        {
          router_id: 'R1',
          identity: id23,
          poe_supported: false,
          edges: [
            // Duplicate external peer (same address -> must be deduplicated in seenKeys!)
            {
              source_router_id: 'R1',
              local_interface: 'ether2',
              neighbor_identity: '',
              neighbor_address: '10.99.0.10',
              neighbor_mac: '11:22:33:44:55:66',
              neighbor_board: 'AP-Board',
              poe_powered: false,
              poe_power_w: null,
            },
            // External peer #2 (only MAC)
            {
              source_router_id: 'R1',
              local_interface: 'ether3',
              neighbor_identity: '',
              neighbor_address: '',
              neighbor_mac: 'DE:AD:BE:EF:00:01',
              neighbor_board: '',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
        {
          router_id: 'R2',
          identity: 'CORE-2',
          poe_supported: true,
          edges: [],
        },
        {
          router_id: 'R3',
          identity: 'ROW-2-NODE',
          poe_supported: false,
          edges: [],
        },
      ],
    });

    // Exact grid placements: col 0=(24,72), col 1=(298,72), col 2=(572,72), row 1=(24,224)
    expect(html).toContain('data-node-box="R0" transform="translate(24,72)"');
    expect(html).toContain('data-node-box="R1" transform="translate(298,72)"');
    expect(html).toContain('data-node-box="R2" transform="translate(572,72)"');
    expect(html).toContain('data-node-box="R3" transform="translate(24,224)"');
    expect(html).toContain(
      'width="232" height="76" rx="8" fill="var(--svg-node-fill)" stroke="var(--svg-fleet-stroke)"'
    );
    expect(html).toContain(
      'width="232" height="76" rx="8" fill="var(--svg-ext-fill)" stroke="var(--svg-ext-stroke)"'
    );
    // Straight <line> from R0(140,110) -> R1(414,110) with PoE style
    expect(html).toContain(
      '<line x1="140" y1="110" x2="414" y2="110" stroke="var(--svg-fleet-stroke)" stroke-width="2.5">'
    );
    expect(html).toContain('[PoE 12.5W]');
    expect(html).toContain('ether1 12.5W');
    // Curved <path> from R0(140,110) -> R2(688,110) with mx=414, my=110-108=2 (apex clears middle box)
    expect(html).toContain(
      '<path d="M 140 110 Q 414 2 688 110" fill="none" stroke="#64748b" stroke-width="1.75">'
    );
    expect(html).toContain('[L2]');
    // Truncation boundary: 22 chars untouched, 23 chars -> 21 + ellipsis
    expect(html).toContain(`>${id22}<`);
    expect(html).toContain(`>${'B'.repeat(21)}…<`);
    // External node deduplication: 4 fleet + 2 unique external = 6 rects
    const rectCount = (html.match(/<rect /g) ?? []).length;
    expect(rectCount).toBe(6);
    expect(html).toContain('DE:AD:BE:EF:00:01');
    expect(html).toContain('10.99.0.10');

    // CIS scorecard boundary tests: 85=ok, 84=warn, 60=warn, 59=crit, and 50 vs 51 pagination
    const makeFindings = (n: number) =>
      Array.from({ length: n }, (_, i) => ({
        id: `CIS-1.${String(i + 1).padStart(2, '0')}`,
        title: `Rule ${i + 1}`,
        category: 'base',
        severity: 'high',
        status: 'FAIL',
        details: `detail ${i + 1}`,
        remediation: `fix ${i + 1}`,
      }));

    const sc50 = renderCisScorecardWidgetHtml([
      {
        router_id: 'r85',
        name: 'R85',
        status: 'online',
        certificates: {
          available: true,
          status: 'OK',
          total: 2,
          ok: 2,
          warn: 0,
          critical: 0,
          expired: 0,
          expiring_soon: 0,
          soonest_expiry_days: 90,
        },
        report: {
          router_id: 'r85',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 85,
          summary: {
            total: 50,
            applicable: 50,
            passed: 42,
            failed: 8,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: makeFindings(50),
        } as never,
      },
      {
        router_id: 'r84',
        name: 'R84',
        status: 'online',
        certificates: {
          available: true,
          status: 'WARN',
          total: 1,
          ok: 0,
          warn: 1,
          critical: 0,
          expired: 0,
          expiring_soon: 1,
          soonest_expiry_days: 15,
        },
        report: {
          router_id: 'r84',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 84,
          summary: {
            total: 1,
            applicable: 1,
            passed: 0,
            failed: 1,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
      {
        router_id: 'r60',
        name: 'R60',
        status: 'online',
        certificates: {
          available: true,
          status: 'CRITICAL',
          total: 1,
          ok: 0,
          warn: 0,
          critical: 1,
          expired: 1,
          expiring_soon: 0,
          soonest_expiry_days: -1,
        },
        report: {
          router_id: 'r60',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 60,
          summary: {
            total: 1,
            applicable: 1,
            passed: 0,
            failed: 1,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
      {
        router_id: 'r59',
        name: 'R59',
        status: 'online',
        report: {
          router_id: 'r59',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 59,
          summary: {
            total: 1,
            applicable: 1,
            passed: 0,
            failed: 1,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: [],
        } as never,
      },
    ]);
    expect(sc50).toContain('<span class="badge ok">85%</span>');
    expect(sc50).toContain('<span class="badge warn">84%</span>');
    expect(sc50).toContain('<span class="badge warn">60%</span>');
    expect(sc50).toContain('<span class="badge crit">59%</span>');
    expect(sc50).toContain('<span class="badge ok">OK (2)</span>');
    expect(sc50).toContain('<span class="badge warn">WARN (1)</span>');
    expect(sc50).toContain('<span class="badge crit">CRITICAL (1)</span>');
    expect(sc50).not.toContain('data-extra-finding="true"');
    expect(sc50).not.toContain('data-toggle-findings');

    const sc51 = renderCisScorecardWidgetHtml([
      {
        router_id: 'r51',
        name: 'R51',
        status: 'online',
        report: {
          router_id: 'r51',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 50,
          summary: {
            total: 51,
            applicable: 51,
            passed: 0,
            failed: 51,
            warned: 0,
            skipped: 0,
            fail_closed: 0,
          },
          findings: makeFindings(51),
        } as never,
      },
    ]);
    expect(sc51).toContain('Show all 51 findings');
    expect(sc51).toContain('data-extra-finding="true"');
  });

  it('kills completion.ts bash, zsh & fish generator mutants across subcommands, aliases, short flags & enums', () => {
    const bash = runCompletionCli(['bash']);
    expect(bash.exitCode).toBe(0);
    expect(bash.output).toContain('completion)');
    expect(bash.output).toContain('compgen -W "bash zsh fish --help -h"');
    expect(bash.output).toContain('serve)');
    expect(bash.output).toContain('--transport) COMPREPLY=( $(compgen -W "stdio http"');
    expect(bash.output).toContain('export-compliance)');
    expect(bash.output).toContain('--format|-f) COMPREPLY=( $(compgen -W "sarif rosgrid-bundle"');
    expect(bash.output).toContain('upgrade)');
    expect(bash.output).toContain('--target|-t) COMPREPLY=( $(compgen -W "auto workspace');
    expect(bash.output).toContain('doctor)');
    expect(bash.output).toContain('--strict');
    expect(bash.output).toContain('-h');
    expect(bash.output).toContain('mcp-config|print-config)');

    const zsh = runCompletionCli(['zsh']);
    expect(zsh.exitCode).toBe(0);
    expect(zsh.output).toContain('completion)');
    expect(zsh.output).toContain("_values 'shell' bash zsh fish");
    expect(zsh.output).toContain("'print-config:Alias for mcp-config'");
    expect(zsh.output).toContain("'--transport[");
    expect(zsh.output).toContain(':transport:(stdio http)');
    expect(zsh.output).toContain("'-t[");
    expect(zsh.output).toContain(':port:');
    const zshLines = zsh.output.split('\n');
    const doctorStart = zshLines.findIndex((l) => l.trim() === 'doctor)');
    const doctorEnd = zshLines.findIndex((l, idx) => idx > doctorStart && l.trim() === ';;');
    expect(doctorEnd).toBeGreaterThan(doctorStart + 2);
    expect(zshLines[doctorEnd - 1]!.endsWith('\\')).toBe(false);
    expect(zshLines[doctorEnd - 2]!.endsWith('\\')).toBe(true);
    expect(zsh.output).toContain('    *)');
    expect(zsh.output).toContain("'--read-only[Force read-only mode]'");

    const fish = runCompletionCli(['fish']);
    expect(fish.exitCode).toBe(0);
    expect(fish.output).toContain("-n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'");
    expect(fish.output).toContain(
      "-n '__fish_seen_subcommand_from serve' -l 'transport' -x -a 'stdio http'"
    );
    expect(fish.output).toContain(
      "-n '__fish_seen_subcommand_from upgrade' -l 'target' -s 't' -x -a 'auto workspace"
    );
    expect(fish.output).toContain("-n '__fish_seen_subcommand_from doctor' -l 'strict'");
    expect(fish.output).toContain("-l 'help' -s 'h'");
  });

  it('kills topology.ts PoE monitor fallbacks, IPv6 self-loop filter, composite iface lookup, edge dedup & upgrade waves', async () => {
    const parentMock = new MockRouterOsServer({ identity: 'sw-parent' });
    parentMock.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether1', 'poe-out': 'auto-on' },
      { '.id': '*2', name: '', 'poe-out': 'auto-on' },
    ];
    parentMock.customPostHandlers.set('interface/ethernet/poe/monitor', () => [
      { name: 'ether1', 'poe-out-status': 'powered-on', 'poe-out-power': '14.2' },
    ]);
    parentMock.state.tables['ip/neighbor'] = [
      // Self-loop matching own identity + host
      {
        '.id': '*1',
        interface: 'ether1',
        identity: 'sw-parent',
        address: '127.0.0.1',
        'mac-address': '00:00:00:00:00:01',
      },
      // Composite bridge interface + mixed-case duplicate edges to child
      {
        '.id': '*2',
        interface: 'bridge-lan, ether1',
        identity: 'ap-child',
        address: '10.0.0.2',
        'mac-address': 'AA:BB:CC:DD:EE:02',
        board: '',
      },
      {
        '.id': '*3',
        interface: 'BRIDGE-LAN, ETHER1',
        identity: 'ap-child',
        address: '10.0.0.2',
        'mac-address': 'aa:bb:cc:dd:ee:02',
        board: 'cAP-ax',
      },
    ];
    await parentMock.start();
    closables.push(parentMock);

    const childMock = new MockRouterOsServer({ identity: 'ap-child', chrMode: true });
    childMock.state.tables['ip/neighbor'] = [];
    await childMock.start();
    closables.push(childMock);

    const unknownPoeMock = new MockRouterOsServer({ identity: 'sw-unknown-poe' });
    unknownPoeMock.state.tables['interface/ethernet/poe'] = [
      {
        '.id': '*1',
        name: 'ether4',
        'poe-out': 'auto-on',
        'poe-out-status': 'waiting-for-load',
        'poe-out-power': '4.5',
      },
    ];
    unknownPoeMock.forcedStatusByPath.set('interface/ethernet/poe/monitor', 400);
    unknownPoeMock.state.tables['ip/neighbor'] = [];
    await unknownPoeMock.start();
    closables.push(unknownPoeMock);

    const invYaml = [
      'routers:',
      `  - router_id: parent`,
      `    name: Parent SW`,
      `    host: ${parentMock.origin}`,
      `    username: ${parentMock.username}`,
      `    password_env: TOPO_P1`,
      `    role: ACCESS`,
      `    tls_fingerprint_sha256: "${parentMock.fingerprintSha256}"`,
      `  - router_id: child`,
      `    name: Child AP`,
      `    host: ${childMock.origin}`,
      `    username: ${childMock.username}`,
      `    password_env: TOPO_P2`,
      `    role: ACCESS`,
      `    tls_fingerprint_sha256: "${childMock.fingerprintSha256}"`,
      `  - router_id: sw-unk`,
      `    name: Unknown PoE SW`,
      `    host: ${unknownPoeMock.origin}`,
      `    username: ${unknownPoeMock.username}`,
      `    password_env: TOPO_P3`,
      `    role: ACCESS`,
      `    tls_fingerprint_sha256: "${unknownPoeMock.fingerprintSha256}"`,
    ].join('\n');
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-topo-mut-'));
    const invFile = path.join(tmp, 'routers.yaml');
    fs.writeFileSync(invFile, invYaml, { mode: 0o600 });
    try {
      const env = {
        MIKROTIK_INVENTORY_FILE: invFile,
        TOPO_P1: parentMock.password,
        TOPO_P2: childMock.password,
        TOPO_P3: unknownPoeMock.password,
      };
      const inv = loadFleetInventory(parseRuntimeEnv(env), env);
      const clients = new MikrotikClientRegistry(inv);
      closables.push({ close: () => clients.closeAll() });

      // include_poe: false MUST skip PoE and set poe_supported=false
      const noPoe = await getL2Topology(inv, clients, { router_id: 'parent', include_poe: false });
      expect(noPoe.nodes[0]?.poe_supported).toBe(false);
      expect(noPoe.nodes[0]?.edges).toHaveLength(1);
      expect(noPoe.nodes[0]?.edges[0]?.neighbor_board).toBe('cAP-ax');

      // include_poe: true correlates composite interface 'bridge-lan, ether1' -> 14.2W
      const withPoe = await getL2Topology(inv, clients, { include_poe: true });
      const pNode = withPoe.nodes.find((n) => n.router_id === 'parent');
      expect(pNode?.poe_supported).toBe(true);
      expect(pNode?.edges[0]?.poe_powered).toBe(true);
      expect(pNode?.edges[0]?.poe_power_w).toBe(14.2);
      const cNode = withPoe.nodes.find((n) => n.router_id === 'child');
      expect(cNode?.poe_supported).toBe(false);

      // Upgrade plan waves: child in wave 1, parent in wave 2, sw-unk promoted to final wave with unknown_poe_load_parents
      const plan = await planPoeAwareUpgrade(inv, clients, {
        router_ids: ['parent', 'child', 'sw-unk'],
        channel: 'stable',
      });
      const planWarnings = plan.warnings as string[];
      const planWaves = plan.waves as Array<{ wave: number; router_ids: string[] }>;
      expect(plan.unknown_poe_load_parents).toContain('sw-unk');
      expect(planWarnings.length).toBeGreaterThan(0);
      const childWave = planWaves.find((w) => w.router_ids.includes('child'))!.wave;
      const parentWave = planWaves.find((w) => w.router_ids.includes('parent'))!.wave;
      const unkWave = planWaves.find((w) => w.router_ids.includes('sw-unk'))!.wave;
      expect(parentWave).toBeGreaterThan(childWave);
      expect(unkWave).toBeGreaterThanOrEqual(parentWave);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('kills cis/rulesBase.ts and cis/rulesIsp.ts boundary, evidence & mixed-condition mutants', async () => {
    const mock = new MockRouterOsServer({
      identity: 'cis-mut-01',
      version: '7.24.1 (stable)',
      boardName: 'CCR2116',
    });
    await mock.start();
    closables.push(mock);

    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'cis-mut',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('cis-mut'), inv.getCredentials('cis-mut'));
    closables.push(client);

    // Scenario A: Failing boundaries (admin enabled, minLen=12 & minCat=2, telnet on, weak RSA 1024, ssh forwarding=both, mac-winbox=all, ntp waiting, negated !critical logging, rp-filter=no, send-redirects=true, SNMP enabled with default + trap v2, BGP missing out-filter & mixed MD5)
    mock.state.tables.user = [
      { '.id': '*1', name: 'admin', group: 'full', disabled: 'false', address: '' },
    ];
    mock.state.singletons['user/settings'] = {
      'minimum-password-length': '12',
      'minimum-categories': '2',
    };
    mock.state.tables['ip/service'] = [
      { '.id': '*1', name: 'telnet', disabled: 'false', port: '23', address: '' },
      {
        '.id': '*2',
        name: 'www-ssl',
        disabled: 'false',
        port: '443',
        certificate: 'weak-rsa',
        'tls-version': 'only-1.2',
        'available-from': '10.0.0.0/24',
      },
    ];
    mock.state.tables.certificate = [
      {
        '.id': '*1',
        name: 'weak-rsa',
        'key-type': '',
        'key-size': '1024',
        expired: 'false',
        revoked: 'false',
      },
    ];
    mock.state.singletons['ip/ssh'] = { 'strong-crypto': 'true', 'forwarding-enabled': 'both' };
    mock.state.singletons['tool/mac-server'] = { 'allowed-interface-list': 'MGMT' };
    mock.state.singletons['tool/mac-server/mac-winbox'] = { 'allowed-interface-list': 'all' };
    mock.state.singletons['tool/mac-server/ping'] = { enabled: 'false' };
    mock.state.singletons['system/ntp/client'] = {
      enabled: 'true',
      status: 'waiting',
      servers: 'pool.ntp.org',
    };
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'critical,!critical,error', action: 'remote-siem', disabled: 'false' },
    ];
    mock.state.singletons['ip/settings'] = {
      'rp-filter': 'no',
      'send-redirects': 'true',
      'accept-redirects': 'false',
      'tcp-syncookies': 'true',
    };
    mock.state.tables['ip/firewall/raw'] = [
      {
        '.id': '*1',
        chain: 'prerouting',
        action: 'accept',
        'src-address-list': 'bogons',
        disabled: 'false',
      },
    ];
    mock.state.tables['routing/bgp/connection'] = [
      {
        '.id': '*1',
        name: 'p1',
        'use-bfd': 'true',
        'input.limit-process-routes-ipv4': '0',
        'input.limit-process-routes-ipv6': '0',
        'in-filter': 'f-in',
        'tcp-md5-key': 'dummy-bgp-md5-key-01234567',
        disabled: 'false',
      },
      {
        '.id': '*2',
        name: 'p2',
        'use-bfd': 'true',
        'input.limit-process-routes-ipv6': '500',
        'in-filter': 'f-in',
        'out-filter': 'f-out',
        disabled: 'false',
      },
    ];
    mock.state.tables['routing/ospf/interface-template'] = [
      { '.id': '*1', interfaces: 'ether1', auth: 'simple', disabled: 'false' },
    ];
    mock.state.singletons.snmp = {
      enabled: 'true',
      'trap-target': '10.0.0.5',
      'trap-version': '2',
    };
    mock.state.tables['snmp/community'] = [
      { '.id': '*1', name: 'custom-ro', addresses: '10.0.0.0/24', security: 'private' },
      { '.id': '*2', name: 'public', addresses: '0.0.0.0/0', security: 'none' },
    ];

    const failRep = await runCisAudit(client, 'all');
    const byId = (id: string) => failRep.findings.find((f) => f.id === id)!;
    expect(byId('CIS-1.01').status).toBe('FAIL');
    expect(byId('CIS-1.01').evidence?.length).toBeGreaterThan(0);
    expect(byId('CIS-1.03').status).toBe('FAIL');
    expect(byId('CIS-1.04').status).toBe('FAIL');
    expect(byId('CIS-1.04').reason).toContain('telnet');
    expect(byId('CIS-1.05').status).toBe('FAIL');
    expect(byId('CIS-1.07').status).toBe('FAIL');
    expect(byId('CIS-1.08').status).toBe('FAIL');
    expect(byId('CIS-1.08').evidence?.length).toBeGreaterThan(0);
    expect(byId('CIS-1.14').status).toBe('FAIL');
    expect(byId('CIS-1.15').status).toBe('FAIL');
    expect(byId('CIS-2.01').status).toBe('FAIL');
    expect(byId('CIS-2.02').status).toBe('FAIL');
    expect(byId('CIS-2.04').status).toBe('FAIL');
    expect(byId('CIS-2.05').status).toBe('FAIL');
    expect(byId('CIS-2.06').status).toBe('FAIL');
    expect(byId('CIS-2.07').status).toBe('FAIL');
    expect(byId('CIS-2.08').status).toBe('FAIL');

    // Scenario B: Passing alternative branches (rp-filter=loose, martian drop, BGP ipv6 route limit + templates + out-filter, SNMP v3 traps + private custom community, SSH forwarding='false', ECDSA 256 cert)
    mock.state.singletons['ip/settings'] = {
      'rp-filter': 'loose',
      'send-redirects': 'false',
      'accept-redirects': 'false',
      'tcp-syncookies': 'true',
    };
    mock.state.singletons['ip/ssh'] = { 'strong-crypto': 'true', 'forwarding-enabled': 'false' };
    mock.state.tables.certificate = [
      {
        '.id': '*1',
        name: 'ec-cert',
        'key-type': 'ecdsa',
        'key-size': '256',
        expired: 'false',
        revoked: 'false',
      },
    ];
    mock.state.tables['ip/service'] = [
      {
        '.id': '*2',
        name: 'www-ssl',
        disabled: 'false',
        port: '443',
        certificate: 'ec-cert',
        'tls-version': 'only-1.2',
        'available-from': '10.0.0.0/24',
      },
    ];
    mock.state.tables['ip/firewall/raw'] = [
      {
        '.id': '*1',
        chain: 'prerouting',
        action: 'drop',
        'src-address-list': 'martians',
        comment: 'Drop martian ingress',
        disabled: 'false',
      },
    ];
    mock.state.tables['routing/bgp/template'] = [
      {
        '.id': '*1',
        name: 'tpl-isp',
        'use-bfd': 'true',
        'input.limit-process-routes-ipv6': '500',
        'in-filter': 'f-in',
        'out-filter': 'f-out',
        'tcp-md5-key': 'dummy-bgp-md5-key-01234567',
      },
    ];
    mock.state.tables['routing/bgp/connection'] = [
      { '.id': '*1', name: 'p-tpl', templates: 'tpl-isp', disabled: 'false' },
    ];
    mock.state.tables['routing/ospf/interface-template'] = [
      { '.id': '*1', interfaces: 'ether1', auth: 'sha256', disabled: 'false' },
    ];
    mock.state.singletons.snmp = {
      enabled: 'true',
      'trap-target': '10.0.0.5',
      'trap-version': '3',
    };
    mock.state.tables['snmp/community'] = [
      {
        '.id': '*1',
        name: 'custom-ro',
        addresses: '10.0.0.0/24',
        security: 'private',
        'authentication-protocol': 'sha256',
        'encryption-protocol': 'aes-128',
      },
    ];
    const passRep = await runCisAudit(client, 'all');
    const pById = (id: string) => passRep.findings.find((f) => f.id === id)!;
    expect(pById('CIS-1.05').status).toBe('PASS');
    expect(pById('CIS-1.07').status).toBe('PASS');
    expect(pById('CIS-1.07').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-1.09').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-1.10').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-1.11').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-1.12').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-1.13').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-2.01').status).toBe('PASS');
    expect(pById('CIS-2.01').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-2.02').status).toBe('PASS');
    expect(pById('CIS-2.02').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-2.03').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-2.04').status).toBe('PASS');
    expect(pById('CIS-2.04').evidence?.length).toBeGreaterThan(0);
    expect(pById('CIS-2.05').status).toBe('PASS');
    expect(pById('CIS-2.06').status).toBe('PASS');
    expect(pById('CIS-2.07').status).toBe('PASS');
    expect(pById('CIS-2.08').status).toBe('PASS');
  });

  it('kills safeMode.ts path normalization, logging/action validation, mixed set/unset PATCH & error details mutants', async () => {
    const mock = new MockRouterOsServer({ identity: 'sm-mut-01' });
    await mock.start();
    closables.push(mock);
    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'sm-mut',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('sm-mut'), inv.getCredentials('sm-mut'));
    closables.push(client);

    // SafeModeError preserves details when passed
    const errWithDetails = new SafeModeError('TEST_CODE', 'msg', { step: 2 });
    expect(errWithDetails.details).toEqual({ step: 2 });

    // Rejects 'rest' suffix, invalid keys, and empty logging/action name or logging topics/action
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'ip/address/rest',
        httpMethod: 'PUT',
        payload: { address: '10.0.0.1/24', interface: 'ether1' },
        shortId: 'abcd1234',
      })
    ).rejects.toThrow();
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/address-list/*1',
        httpMethod: 'PATCH',
        payload: { 'bad key': '1' },
        shortId: 'abcd1234',
      })
    ).rejects.toThrow();
    // Logging/action without name fails closed (no comment attribute on /system/logging/action)
    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'system/logging/action',
        httpMethod: 'PUT',
        payload: { target: 'remote', remote: '198.51.100.10' },
        shortId: 'abcd1234',
      })
    ).rejects.toMatchObject({ code: 'MISSING_LOGGING_ACTION_NAME' });

    const logActNamed = await prepareRollbackPlan(client, {
      rosPath: 'system/logging/action',
      httpMethod: 'PUT',
      payload: { name: 'siem-1', target: 'remote', remote: '198.51.100.10' },
      shortId: 'abcd1234',
    });
    expect(logActNamed.rollbackScript).toContain(
      '/system/logging/action remove [find name="siem-1"]'
    );

    await expect(
      prepareRollbackPlan(client, {
        rosPath: 'system/logging',
        httpMethod: 'PUT',
        payload: { action: 'siem-1' },
        shortId: 'abcd1234',
      })
    ).rejects.toMatchObject({ code: 'COMMENT_MARKER_UNSUPPORTED' });

    const logRuleFull = await prepareRollbackPlan(client, {
      rosPath: 'system/logging',
      httpMethod: 'PUT',
      payload: { action: 'siem-1', topics: 'critical,error' },
      shortId: 'abcd1234',
    });
    expect(logRuleFull.rollbackScript).toContain(
      '/system/logging remove [find prefix~"mcp-sm:abcd1234\\\\]"]'
    );

    // Leading/trailing slashes normalized + mixed set/unset PATCH generates BOTH set and unset in rollback
    const mixedPatch = await prepareRollbackPlan(client, {
      rosPath: '///ip/firewall/address-list/*1///',
      httpMethod: 'PATCH',
      payload: { disabled: true, comment: 'newly-added-comment', timeout: 300 },
      shortId: 'abcd1234',
    });
    expect(mixedPatch.rollbackScript).toContain(
      '/ip/firewall/address-list set [find .id="*1"] disabled=no'
    );
    expect(mixedPatch.rollbackScript).toContain('unset [find .id="*1"] comment');
    expect(mixedPatch.rollbackScript).toContain('unset [find .id="*1"] timeout');
  });

  it('kills otlpExporter.ts span kind/status codes, attribute allowlist, scrubbing & queue cap mutants', async () => {
    const receivedBodies: unknown[] = [];
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      receivedBodies.push(JSON.parse(typeof init?.body === 'string' ? init.body : '{}'));
      return new Response('{}', { status: 200 });
    });

    const recorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      fetchFn: fetchMock as unknown as typeof fetch,
      maxQueueSize: 4,
      maxBatchSize: 2,
      autoFlushThreshold: 3,
      flushIntervalMs: 60_000,
    });
    expect(recorder.enabled).toBe(true);

    // Test all 3 kinds (internal=1, server=2, client=3), ok=1 vs error=2, allowlist filter, secret scrub
    const s1 = recorder.startSpan(
      'op.internal',
      { 'mcp.tool.name': 'tool_a', 'forbidden.key': 'drop-me', 'mikrotik.http.status': 200 },
      'internal'
    );
    s1.end({ status: 'ok' });

    const s2 = recorder.startSpan('op.server', { 'mcp.method': 'POST' }, 'server');
    s2.end({ status: 'error', statusMessage: 'Bearer super-secret-token-value-12345' });

    const s3 = recorder.startSpan('op.client', { 'mikrotik.router_id': 'r1' }, 'client');
    s3.end({ status: 'unset' });

    await recorder.shutdown();
    expect(fetchMock).toHaveBeenCalled();

    const allSpans = receivedBodies.flatMap((b) => {
      const rec = b as {
        resourceSpans?: Array<{ scopeSpans?: Array<{ spans?: Array<Record<string, unknown>> }> }>;
      };
      return rec.resourceSpans?.[0]?.scopeSpans?.[0]?.spans ?? [];
    });
    expect(allSpans.length).toBe(3);
    const byName = (n: string) => allSpans.find((s) => s.name === n)!;
    expect(byName('op.internal').kind).toBe(1);
    expect((byName('op.internal').status as { code: number }).code).toBe(1);
    expect(String(byName('op.internal').traceId)).toMatch(/^[0-9a-f]{32}$/);
    expect(String(byName('op.internal').spanId)).toMatch(/^[0-9a-f]{16}$/);
    const attrs1 = byName('op.internal').attributes as Array<{ key: string }>;
    expect(attrs1.some((a) => a.key === 'mcp.tool.name')).toBe(true);
    expect(attrs1.some((a) => a.key === 'forbidden.key')).toBe(false);
    expect(byName('op.server').kind).toBe(2);
    expect((byName('op.server').status as { code: number; message?: string }).code).toBe(2);
    expect((byName('op.server').status as { message?: string }).message).not.toContain(
      'super-secret-token-value-12345'
    );
    expect(byName('op.client').kind).toBe(3);
    expect((byName('op.client').status as { code: number }).code).toBe(0);
  });

  it('kills remaining uiWidgets.ts layout, PoE badge, empty/offline/unreachable & fail_closed mutants', () => {
    // 1-node layout: rows=1, height=max(140, 1*128+24)=152; self-loop skipped; empty edges -> empty message; unreachable listed
    const singleEmpty = renderL2TopologyWidgetHtml({
      scope: 'single',
      router_count: 1,
      nodes: [
        {
          router_id: 'R-SOLO',
          identity: '',
          poe_supported: false,
          edges: [
            {
              source_router_id: 'R-SOLO',
              local_interface: 'ether1',
              neighbor_identity: 'r-solo',
              neighbor_address: '',
              neighbor_mac: '',
              neighbor_board: '',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
      ],
      unreachable_routers: [{ router_id: 'r-down', error: 'conn refused' }],
    });
    expect(singleEmpty).toContain('viewBox="0 0 834 200"');
    expect(singleEmpty).not.toContain('<line ');
    expect(singleEmpty).not.toContain('<path ');
    expect(singleEmpty).toContain('<li><strong>r-down</strong>: conn refused</li>');
    expect(singleEmpty).toContain('<h2>Unreachable Routers (1)</h2>');
    expect(singleEmpty).toContain('<td>R-SOLO</td>');
    expect(singleEmpty).toContain('<td>n/a</td>');
    expect(singleEmpty).toContain('<span class="badge neutral">none</span>');

    // Zero nodes & zero edges empty states
    const zeroHtml = renderL2TopologyWidgetHtml({ scope: 'fleet', router_count: 0, nodes: [] });
    expect(zeroHtml).toContain('No reachable MikroTik routers in scope.');
    expect(zeroHtml).toContain('No MNDP/LLDP neighbor edges discovered.');
    expect(zeroHtml).not.toContain('Unreachable Routers');

    // 4-node layout with external node fallbacks (all-empty -> 'neighbor'/'unknown'), PoE with/without watts, exact midpoint label coords
    const richHtml = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 4,
      nodes: [
        {
          router_id: 'A1',
          identity: 'A1',
          poe_supported: true,
          edges: [
            {
              source_router_id: 'A1',
              local_interface: 'eth1',
              neighbor_identity: 'B2',
              neighbor_address: '10.0.0.2',
              neighbor_mac: 'AA:AA:AA:00:00:02',
              neighbor_board: 'RB5009',
              poe_powered: true,
              poe_power_w: 8.5,
            },
            {
              source_router_id: 'A1',
              local_interface: 'eth2',
              neighbor_identity: '',
              neighbor_address: '',
              neighbor_mac: '',
              neighbor_board: '',
              poe_powered: true,
              poe_power_w: null,
            },
          ],
        },
        { router_id: 'B2', identity: 'B2', poe_supported: false, edges: [] },
        { router_id: 'C3', identity: 'C3', poe_supported: false, edges: [] },
        { router_id: 'D4', identity: 'D4', poe_supported: false, edges: [] },
      ],
    });
    // 4 fleet + 1 external = 5 nodes -> rows=ceil(5/3)=2 -> height=72+(1*152+76)+52=352
    expect(richHtml).toContain('viewBox="0 0 834 352"');
    // Straight line A1(140,110)->B2(414,110): mx=277, my=106
    expect(richHtml).toContain('<text x="277" y="106" text-anchor="middle"');
    expect(richHtml).toContain('<td><span class="badge poe">PoE 8.5W</span></td>');
    expect(richHtml).toContain('<td><span class="badge poe">PoE</span></td>');
    expect(richHtml).toContain('<td>unknown</td>');
    expect(richHtml).toContain('>neighbor<');

    // CIS scorecard: empty, offline (with & without error), UNAVAILABLE certs, fail + fail_closed sum, WARN included / PASS excluded
    const emptySc = renderCisScorecardWidgetHtml([]);
    expect(emptySc).not.toContain('Router Drill-Down');

    const mixedSc = renderCisScorecardWidgetHtml([
      { router_id: 'off1', name: 'Off1', status: 'offline', error: 'TLS refused' },
      { router_id: 'off2', name: 'Off2', status: 'offline' },
      {
        router_id: 'on1',
        name: 'On1',
        status: 'online',
        certificates: {
          available: false,
          status: 'UNAVAILABLE',
          total: 0,
          ok: 0,
          warn: 0,
          critical: 0,
          expired: 0,
          expiring_soon: 0,
          soonest_expiry_days: null,
        },
        report: {
          router_id: 'on1',
          routeros_version: '7.24.1',
          profile: 'all',
          score: 70,
          summary: {
            total: 10,
            applicable: 10,
            passed: 4,
            failed: 2,
            warned: 1,
            skipped: 0,
            fail_closed: 3,
          },
          findings: [
            {
              id: 'CIS-1.01',
              title: 'PassRule',
              category: 'base',
              severity: 'high',
              status: 'PASS',
              details: 'ok',
              remediation: '',
            },
            {
              id: 'CIS-1.02',
              title: 'WarnRule',
              category: 'base',
              severity: 'medium',
              status: 'WARN',
              details: 'w',
              remediation: 'fix w',
            },
            {
              id: 'CIS-1.03',
              title: 'FailClosedRule',
              category: 'base',
              severity: 'high',
              status: 'FAIL_CLOSED',
              details: 'fc',
              remediation: 'fix fc',
            },
          ],
        } as never,
      },
    ]);
    expect(mixedSc).toContain('Error: TLS refused');
    expect(mixedSc).toContain('Error: unreachable');
    expect(mixedSc).toContain('OFFLINE');
    expect(mixedSc).toContain('<td>5 fail / 1 warn</td>');
    expect(mixedSc).toContain('<td><span class="badge neutral">n/a</span></td>');
    expect(mixedSc).toContain('(5 fail, 1 warn)');
    expect(mixedSc).toContain('WarnRule');
    expect(mixedSc).toContain('FailClosedRule');
    expect(mixedSc).not.toContain('PassRule');
  });

  it('kills docsGrounding.ts cache TTLs, parser, ranking weights, HTML extractor & fetch clamping mutants', async () => {
    const cache = new DocsIndexCache();
    expect(cache.get(1000)).toBeNull();
    const items = [
      {
        title: 'BGP',
        url: 'https://manual.mikrotik.com/docs/display/ROS/BGP',
        category: 'routing',
        summary: 'Border Gateway Protocol',
      },
    ];
    cache.set(items, 10_000);
    // Exact 24h TTL boundary: 86_400_000ms
    expect(cache.get(10_000 + 86_400_000 - 1)).toEqual(items);
    expect(cache.get(10_000 + 86_400_000)).toBeNull();

    // Negative cooldown boundary: 5m = 300_000ms
    expect(cache.isInNegativeCooldown(1000)).toBe(false);
    cache.recordFailure(50_000);
    expect(cache.isInNegativeCooldown(50_000 + 299_999)).toBe(true);
    expect(cache.isInNegativeCooldown(50_000 + 300_000)).toBe(false);

    // runInFlight deduplicates concurrent calls AND resets inFlight in finally()
    let calls = 0;
    const loader = async () => {
      calls += 1;
      return { source: 'live' as const, items };
    };
    const [r1, r2] = await Promise.all([cache.runInFlight(loader), cache.runInFlight(loader)]);
    expect(calls).toBe(1);
    expect(r1).toEqual(r2);
    await cache.runInFlight(loader);
    expect(calls).toBe(2);

    // parseLlmsTxt: categories, balanced parens, invalid lines, external URL rejection, colon summary vs no summary
    const parsed = parseLlmsTxt(
      [
        'Plain intro line',
        '##   ROUTING  ',
        '- [ Bad unclosed](https://manual.mikrotik.com/docs/unclosed',
        '- [No paren]https://manual.mikrotik.com/docs/x',
        '- [External](https://evil.example/docs/x): blocked',
        '  - [ BGP (v7) ]( https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP_(v7) ) :  Full BGP guide  ',
        '- [BGP Filter](https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP+Filter) trailing without colon',
        '- [OSPF](https://manual.mikrotik.com/docs/spaces/ROS/pages/OSPF): mentions bgp redistribution',
        '## SECURITY',
        '- [Firewall](https://manual.mikrotik.com/docs/spaces/ROS/pages/Firewall): packet filter',
      ].join('\r\n')
    );
    expect(parsed).toEqual([
      {
        title: 'BGP (v7)',
        url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP_(v7)',
        category: 'routing',
        summary: 'Full BGP guide',
      },
      {
        title: 'BGP Filter',
        url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP+Filter',
        category: 'routing',
        summary: '',
      },
      {
        title: 'OSPF',
        url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/OSPF',
        category: 'routing',
        summary: 'mentions bgp redistribution',
      },
      {
        title: 'Firewall',
        url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/Firewall',
        category: 'security',
        summary: 'packet filter',
      },
    ]);

    // searchMikrotikDocs ranking: exact match > startsWith > token-in-title > token-in-summary; category filter; clamping [1..10]
    const liveCache = new DocsIndexCache();
    const okFetch = vi.fn(
      async () =>
        new Response(
          [
            '## ROUTING',
            '- [OSPF](https://manual.mikrotik.com/docs/spaces/ROS/pages/OSPF): bgp summary only',
            '- [Advanced BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/Adv): routing',
            '- [BGP Filters](https://manual.mikrotik.com/docs/spaces/ROS/pages/BGPF): routing',
            '- [BGP](https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP): exact',
            '## SECURITY',
            '- [BGP Sec](https://manual.mikrotik.com/docs/spaces/ROS/pages/BGPSec): sec',
          ].join('\n'),
          { status: 200 }
        )
    ) as unknown as typeof fetch;

    const ranked = await searchMikrotikDocs(
      liveCache,
      { query: '  BGP  ', category: 'ROUTING', max_results: 10 },
      okFetch
    );
    expect(ranked.source).toBe('live');
    expect(ranked.query).toBe('BGP');
    const titles = (ranked.results as Array<{ title: string }>).map((e) => e.title);
    expect(titles).toEqual(['BGP', 'BGP Filters', 'Advanced BGP', 'OSPF']);

    // Second call hits cache & clamps max_results=0 -> 1
    const cachedRes = await searchMikrotikDocs(
      liveCache,
      { query: 'bgp', max_results: 0 },
      okFetch
    );
    expect(cachedRes.source).toBe('cache');
    expect(cachedRes.total_returned).toBe(1);

    // Non-200 status falls back to offline_fallback & triggers negative cooldown
    const failCache = new DocsIndexCache();
    const errFetch = vi.fn(
      async () => new Response('down', { status: 503 })
    ) as unknown as typeof fetch;
    const fb1 = await searchMikrotikDocs(failCache, { query: 'wireguard' }, errFetch);
    expect(fb1.source).toBe('offline_fallback');
    const fb2 = await searchMikrotikDocs(failCache, { query: 'wireguard' }, errFetch);
    expect(fb2.source).toBe('offline_fallback');
    expect(errFetch).toHaveBeenCalledTimes(1);

    // extractReadableDocText: plain markdown untouched; HTML stripped, entities decoded, unclosed <script> truncated
    expect(extractReadableDocText('# Markdown Heading\nBody')).toBe('# Markdown Heading\nBody');
    const htmlDoc =
      '  <!DOCTYPE html><html><head><title>Hidden</title></head><body><style>.a{}</style><p>Hello&nbsp;&amp;&lt;tag&gt;&quot;q&quot;&#39;s&#39;</p><div>Line\t\t2</div><li>Item 3</li><script>var secret = 1;</body></html>';
    expect(extractReadableDocText(htmlDoc)).toBe('Hello &<tag>"q"\'s\'\nLine 2\nItem 3');
    expect(extractReadableDocText('<HTML><BODY>Keep</BODY></HTML>')).toBe('Keep');

    // getMikrotikDocTopic: max_characters clamped to 256 & throws on HTTP error
    const bigBody = 'A'.repeat(400);
    const topicFetch = vi.fn(
      async () => new Response(bigBody, { status: 200 })
    ) as unknown as typeof fetch;
    const topic = await getMikrotikDocTopic(
      {
        doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/BGP',
        max_characters: 50,
      },
      topicFetch
    );
    expect(String(topic.content)).toHaveLength(256);
    expect(topic.truncated).toBe(true);

    const badTopicFetch = vi.fn(
      async () => new Response('missing', { status: 404 })
    ) as unknown as typeof fetch;
    await expect(
      getMikrotikDocTopic(
        { doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/Missing' },
        badTopicFetch
      )
    ).rejects.toThrow(/HTTP 404/);
  });

  it('kills diagnostics/l1.ts flags, degraded speeds, fallback stats, traffic/rate batching & 32-item truncation mutants', async () => {
    const mock = new MockRouterOsServer({ identity: 'l1-mut-01' });
    mock.state.tables.interface = [
      {
        '.id': '*1',
        name: 'ether1',
        running: 'true',
        dynamic: 'true',
        disabled: 'false',
        invalid: 'false',
        mtu: '1500',
        l2mtu: '1598',
        'rx-error': '2',
        'tx-error': '0',
        'rx-drop': '0',
        'tx-drop': '3',
        'link-downs': '1',
      },
      {
        '.id': '*2',
        name: 'ether2',
        running: 'false',
        dynamic: 'false',
        disabled: 'true',
        invalid: 'true',
        mtu: '1500',
        l2mtu: '1598',
        'rx-error': '0',
        'tx-error': '0',
        'rx-drop': '0',
        'tx-drop': '0',
        'link-downs': '0',
      },
      {
        '.id': '*3',
        name: 'ether3',
        running: 'true',
        dynamic: 'false',
        disabled: 'false',
        invalid: 'false',
        mtu: '1500',
        l2mtu: '1598',
        'rx-error': '0',
        'tx-error': '0',
        'rx-drop': '0',
        'tx-drop': '0',
        'link-downs': '0',
      },
      {
        '.id': '*4',
        name: '',
        running: 'false',
        dynamic: 'false',
        disabled: 'false',
        invalid: 'false',
        mtu: '1500',
        l2mtu: '1598',
      },
    ];
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*1', name: 'ether1', 'auto-negotiation': 'yes', 'rx-fcs-error': '4' },
      { '.id': '*2', name: 'ether2', 'auto-negotiation': 'no', speed: '10M', 'rx-fcs-error': '0' },
      { '.id': '*3', name: 'ether3', rate: '1Gbps', 'rx-fcs-error': '0' },
    ];
    mock.customPostHandlers.set('interface/ethernet/monitor', () => [
      // Nameless row -> exercises positional fallback names[i]
      { rate: '100Mbps' },
    ]);
    mock.customPostHandlers.set('interface/monitor-traffic', () => [
      {
        'rx-bits-per-second': '12000',
        'tx-bits-per-second': '34000',
        'rx-packets-per-second': '10',
        'tx-packets-per-second': '20',
      },
      {
        name: 'ether3',
        'rx-bits-per-second': '500',
        'tx-bits-per-second': '600',
        'rx-packets-per-second': '1',
        'tx-packets-per-second': '2',
      },
    ]);
    await mock.start();
    closables.push(mock);

    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'l1-mut',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('l1-mut'), inv.getCredentials('l1-mut'));
    closables.push(client);

    // Reject only POST interface/ethernet/print with { stats: '' } -> exercises fallback to client.print('interface/ethernet')
    const origPost = client.postCommand.bind(client);
    const postSpy = vi.spyOn(client, 'postCommand').mockImplementation(async (path, body) => {
      if (path === 'interface/ethernet/print' && body && 'stats' in body) {
        throw new Error('stats flag unsupported');
      }
      return origPost(path, body);
    });

    const full = await inspectInterfacesAndL1(client);
    expect(postSpy).toHaveBeenCalled();
    expect(full.truncated).toBe(false);
    expect(full.anomaly_count).toBe(1);
    const e1 = full.interfaces.find((i) => i.name === 'ether1')!;
    expect(e1.flags).toEqual(['[R]', '[D]']);
    expect(e1.speed).toBe('100Mbps');
    expect(e1.anomalies).toContain('CRC_FCS_ERRORS:4');
    expect(e1.anomalies).toContain('IO_ERRORS:rx=2,tx=0');
    expect(e1.anomalies).toContain('DROPS:rx=0,tx=3');
    expect(e1.anomalies).toContain('LINK_FLAPS:1');
    expect(e1.anomalies).toContain('DEGRADED_SPEED:100Mbps');
    expect(e1.traffic_sample).toEqual({ rx_bps: 12000, tx_bps: 34000, rx_pps: 10, tx_pps: 20 });

    // ether2 is NOT running -> 10M speed must NOT trigger DEGRADED_SPEED anomaly, flags=[X][I]
    const e2 = full.interfaces.find((i) => i.name === 'ether2')!;
    expect(e2.flags).toEqual(['[X]', '[I]']);
    expect(e2.speed).toBe('10M');
    expect(e2.anomalies).toEqual([]);
    expect(e2.traffic_sample).toBeUndefined();

    // ether3 has live eth.rate = 1Gbps -> clean, has traffic_sample
    const e3 = full.interfaces.find((i) => i.name === 'ether3')!;
    expect(e3.speed).toBe('1Gbps');
    expect(e3.anomalies).toEqual([]);
    expect(e3.traffic_sample?.rx_bps).toBe(500);

    // Filter by interface_names & include_traffic_sample: false
    const filtered = await inspectInterfacesAndL1(client, {
      interface_names: ['ether2'],
      include_traffic_sample: false,
    });
    expect(filtered.interfaces.map((i) => i.name)).toEqual(['ether2']);
    expect(filtered.interfaces[0]?.traffic_sample).toBeUndefined();

    // only_anomalies: true with failing monitor-traffic -> still returns anomalous interface cleanly
    mock.forcedStatusByPath.set('interface/monitor-traffic', 500);
    const onlyAnom = await inspectInterfacesAndL1(client, { only_anomalies: true });
    expect(onlyAnom.interfaces.map((i) => i.name)).toEqual(['ether1']);
    expect(onlyAnom.interfaces[0]?.traffic_sample).toBeUndefined();

    // Exact truncation boundary: 32 -> false, 33 -> true (capped at 32)
    mock.state.tables.interface = Array.from({ length: 32 }, (_, idx) => ({
      '.id': `*${idx + 1}`,
      name: `sfp${idx + 1}`,
      running: 'false',
      disabled: 'false',
    }));
    const at32 = await inspectInterfacesAndL1(client, { include_traffic_sample: true });
    expect(at32.truncated).toBe(false);
    expect(at32.total).toBe(32);

    mock.state.tables.interface.push({
      '.id': '*33',
      name: 'sfp33',
      running: 'false',
      disabled: 'false',
    });
    const at33 = await inspectInterfacesAndL1(client, { include_traffic_sample: false });
    expect(at33.truncated).toBe(true);
    expect(at33.total).toBe(32);
    expect(at33.total_inspected).toBe(33);
  });
});
