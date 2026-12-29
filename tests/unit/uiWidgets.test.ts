// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  WIDGET_CSP_POLICY,
  buildWidgetCspMetaContent,
  escapeHtml,
  escapeSafeWidgetText,
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
  type CisScorecardRouterEntry,
} from '../../src/mcp/uiWidgets.js';
import type { CisDirectiveFinding } from '../../src/services/cis/types.js';

function makeFinding(
  idx: number,
  status: 'FAIL' | 'FAIL_CLOSED' | 'WARN' | 'PASS'
): CisDirectiveFinding {
  return {
    id: `CIS-1.${String(idx).padStart(2, '0')}`,
    category: 'base',
    title: `Directive ${idx}`,
    status,
    reason: `Finding reason ${idx}`,
    remediation: `Remediate finding ${idx}`,
    evidence: [],
  };
}

describe('Task 9: Interactive L2 SVG & CIS Scorecard Widgets with SHA-256 CSP', () => {
  it('computes exact SHA-256 CSP without frame-ancestors in <meta> (Review Focus #4)', () => {
    const script = 'console.log("ok");';
    const expectedHash = crypto.createHash('sha256').update(script, 'utf8').digest('base64');
    const csp = buildWidgetCspMetaContent(script);

    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("style-src 'unsafe-inline'");
    expect(csp).toContain('img-src data:');
    expect(csp).toContain(`script-src 'sha256-${expectedHash}'`);
    expect(csp).not.toContain('frame-ancestors');
    expect(WIDGET_CSP_POLICY).not.toContain('frame-ancestors');
  });

  it('renders L2 topology SVG edges, 64-char truncation with <title>, filters, refresh button, and escaped XSS', () => {
    const longId = 'core-edge-router-lon01-production-aggregation-switch-01234567890';
    expect(longId).toHaveLength(64);
    const html = renderL2TopologyWidgetHtml(
      {
        scope: 'fleet',
        router_count: 2,
        nodes: [
          {
            router_id: longId,
            identity: `${longId}<script>alert(1)</script>`,
            poe_supported: true,
            edges: [
              {
                source_router_id: longId,
                local_interface: 'ether2',
                neighbor_identity: 'ap-leaf-01',
                neighbor_address: '10.0.0.2',
                neighbor_mac: 'AA:BB:CC:DD:EE:01',
                neighbor_board: 'cAP ax',
                poe_powered: true,
                poe_power_w: 18.4,
              },
              {
                source_router_id: longId,
                local_interface: 'sfp-sfpplus1',
                neighbor_identity: 'uplink-pe-01',
                neighbor_address: '10.0.0.3',
                neighbor_mac: 'AA:BB:CC:DD:EE:02',
                neighbor_board: 'CCR2216',
                poe_powered: false,
                poe_power_w: null,
              },
            ],
          },
          {
            router_id: 'ap-leaf-01',
            identity: 'ap-leaf-01',
            poe_supported: false,
            edges: [],
          },
        ],
        unreachable_routers: [
          { router_id: 'branch-off', error: 'timeout bearer-secret-1234567890' },
        ],
      },
      { generatedAt: '2026-12-08T15:00:00.000Z' }
    );

    expect(html).not.toContain('frame-ancestors');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('Generated at 2026-12-08T15:00:00.000Z');
    expect(html).toContain('mikrotik://ui/topology-l2');
    expect(html).toContain('Refresh');
    expect(html).toContain('All Links');
    expect(html).toContain('PoE Only');
    expect(html).toContain('.table-wrap');
    expect(html).toContain('.neutral');
    expect(html).toContain('--svg-fleet-stroke:#38bdf8;--svg-ext-stroke:#94a3b8');
    expect(html).toContain('--svg-fleet-stroke:#0284c7;--svg-ext-stroke:#64748b');
    expect(html).toContain('stroke="var(--svg-fleet-stroke)"');
    expect(html).toContain('stroke="var(--svg-ext-stroke)"');
    expect(html).toMatch(/<(line|path)\b[^>]*stroke="var\(--svg-fleet-stroke\)"/);
    expect(html).toMatch(/<(line|path)\b[^>]*stroke="#64748b"/);
    expect(html).toContain('…');
    expect(html).toContain('<title>');
    expect(html).toMatch(/script-src 'sha256-[A-Za-z0-9+/=]+'/);
  });

  it('renders CIS scorecard with >50 findings pagination, <details> drill-down, severity filters, and refresh control', () => {
    const findings: CisDirectiveFinding[] = [];
    for (let i = 1; i <= 65; i += 1) {
      let status: 'FAIL' | 'FAIL_CLOSED' | 'WARN' = 'FAIL';
      if (i % 3 === 0) {
        status = 'WARN';
      } else if (i % 5 === 0) {
        status = 'FAIL_CLOSED';
      }
      findings.push(makeFinding(i, status));
    }
    const entries: CisScorecardRouterEntry[] = [
      {
        router_id: 'edge-01',
        name: 'Edge 01',
        status: 'online',
        report: {
          router_id: 'edge-01',
          profile: 'all',
          routeros_version: '7.18.2',
          is_chr: false,
          score: 42,
          summary: {
            total: 65,
            applicable: 65,
            passed: 0,
            warned: 21,
            failed: 35,
            fail_closed: 9,
            exempt_or_na: 0,
          },
          findings,
        },
        certificates: {
          available: true,
          status: 'WARN',
          total: 2,
          ok: 1,
          warn: 1,
          critical: 0,
          expired: 0,
          expiring_soon: 1,
          soonest_expiry_days: 15,
        },
      },
      {
        router_id: 'edge-02',
        name: 'Edge 02',
        status: 'offline',
        error: 'ECONNREFUSED',
      },
    ];

    const html = renderCisScorecardWidgetHtml(entries, {
      generatedAt: '2026-12-08T15:05:00.000Z',
    });

    expect(html).not.toContain('frame-ancestors');
    expect(html).toContain('Generated at 2026-12-08T15:05:00.000Z');
    expect(html).toContain('mikrotik://ui/cis-scorecard');
    expect(html).toContain('Refresh');
    expect(html).toContain('FAIL / CRITICAL');
    expect(html).toContain('Show all 65 findings');
    expect(html).toContain('<details');
    expect(html).toContain('Finding reason 65');
    expect(escapeHtml('<>&"\'')).toBe('&lt;&gt;&amp;&quot;&#39;');
    expect(escapeSafeWidgetText('Bearer super-secret-token-123456')).toContain('[REDACTED]');
  });

  it('routes bidirectional same-row-span arcs and labels outside middle node box', () => {
    const html = renderL2TopologyWidgetHtml(
      {
        scope: 'fleet',
        router_count: 3,
        nodes: [
          {
            router_id: 'r1',
            identity: 'r1',
            poe_supported: false,
            edges: [
              {
                source_router_id: 'r1',
                local_interface: 'sfp1',
                neighbor_identity: 'r3',
                neighbor_address: '10.0.0.3',
                neighbor_mac: '00:00:00:00:00:03',
                neighbor_board: 'CCR2216',
                poe_powered: false,
                poe_power_w: null,
              },
            ],
          },
          { router_id: 'r2', identity: 'r2', poe_supported: false, edges: [] },
          {
            router_id: 'r3',
            identity: 'r3',
            poe_supported: false,
            edges: [
              {
                source_router_id: 'r3',
                local_interface: 'sfp2',
                neighbor_identity: 'r1',
                neighbor_address: '10.0.0.1',
                neighbor_mac: '00:00:00:00:00:01',
                neighbor_board: 'CCR2216',
                poe_powered: false,
                poe_power_w: null,
              },
            ],
          },
        ],
      },
      { generatedAt: '2026-12-29T18:00:00.000Z' }
    );

    const vbMatch = /viewBox="0 0 \d+ (\d+)"/.exec(html);
    expect(vbMatch).not.toBeNull();
    const viewBoxHeight = Number(vbMatch![1]);

    const midNodeMatch = /data-node-box="r2" transform="translate\(\d+,(\d+)\)"/.exec(html);
    expect(midNodeMatch).not.toBeNull();
    const midTop = Number(midNodeMatch![1]);
    const midBottom = midTop + 76;

    const spanPattern =
      /<path d="M \d+ (\d+) Q \d+ (-?\d+) \d+ (\d+)"[^>]*><title>[^<]*<\/title><\/path><text x="\d+" y="(\d+)"[^>]*>(sfp1|sfp2)<\/text>/g;
    const parsed = new Map<string, { apexY: number; labelY: number }>();
    for (const match of html.matchAll(spanPattern)) {
      const y1 = Number(match[1]);
      const cy = Number(match[2]);
      const y2 = Number(match[3]);
      const labelY = Number(match[4]);
      const label = match[5]!;
      parsed.set(label, { apexY: 0.25 * y1 + 0.5 * cy + 0.25 * y2, labelY });
    }

    const upper = parsed.get('sfp1');
    const lower = parsed.get('sfp2');
    expect(upper).toBeDefined();
    expect(lower).toBeDefined();
    expect(upper!.apexY).toBeLessThan(midTop);
    expect(upper!.labelY).toBeLessThan(upper!.apexY);
    expect(upper!.labelY).toBeGreaterThan(10);
    expect(lower!.apexY).toBeGreaterThan(midBottom);
    expect(lower!.labelY).toBeGreaterThan(lower!.apexY);
    expect(lower!.labelY).toBeLessThan(viewBoxHeight - 10);
  });

  it('distinguishes 0 online audited routers from all-passed CIS scorecard findings', () => {
    const emptyHtml = renderCisScorecardWidgetHtml([], {
      generatedAt: '2026-12-29T18:00:00.000Z',
    });
    expect(emptyHtml).toContain('No routers audited (0 online routers in scope).');
    expect(emptyHtml).not.toContain('All evaluated CIS directives passed.');

    const allOfflineHtml = renderCisScorecardWidgetHtml(
      [
        {
          router_id: 'edge-off',
          name: 'Offline Edge',
          status: 'offline',
          error: 'ETIMEDOUT',
        },
      ],
      { generatedAt: '2026-12-29T18:00:00.000Z' }
    );
    expect(allOfflineHtml).toContain('No routers audited (0 online routers in scope).');
    expect(allOfflineHtml).not.toContain('All evaluated CIS directives passed.');

    const allPassHtml = renderCisScorecardWidgetHtml(
      [
        {
          router_id: 'edge-ok',
          name: 'Healthy Edge',
          status: 'online',
          report: {
            router_id: 'edge-ok',
            profile: 'base',
            routeros_version: '7.24.1',
            is_chr: false,
            score: 100,
            summary: {
              total: 1,
              applicable: 1,
              passed: 1,
              warned: 0,
              failed: 0,
              fail_closed: 0,
              exempt_or_na: 0,
            },
            findings: [makeFinding(1, 'PASS')],
          },
        },
      ],
      { generatedAt: '2026-12-29T18:00:00.000Z' }
    );
    expect(allPassHtml).toContain('All evaluated CIS directives passed.');
    expect(allPassHtml).not.toContain('No routers audited');
  });
});
