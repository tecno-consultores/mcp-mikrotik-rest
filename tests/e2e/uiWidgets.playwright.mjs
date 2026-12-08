// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../dist/mcp/uiWidgets.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright-core');
const { AxeBuilder } = require('@axe-core/playwright');

const LONG_ROUTER_ID = 'core-edge-router-lon01-production-aggregation-switch-01234567890';
assert.equal(LONG_ROUTER_ID.length, 64);

function buildTopologyStates() {
  return {
    empty: renderL2TopologyWidgetHtml(
      { scope: 'fleet', router_count: 0, nodes: [] },
      { generatedAt: '2026-12-08T15:00:00.000Z' }
    ),
    nominal: renderL2TopologyWidgetHtml(
      {
        scope: 'fleet',
        router_count: 2,
        nodes: [
          {
            router_id: 'sw-core-01',
            identity: 'sw-core-01',
            poe_supported: true,
            edges: [
              {
                source_router_id: 'sw-core-01',
                local_interface: 'ether2',
                neighbor_identity: 'ap-floor1-01',
                neighbor_address: '10.10.1.2',
                neighbor_mac: 'D4:01:C3:10:00:01',
                neighbor_board: 'cAP ax',
                poe_powered: true,
                poe_power_w: 14.2,
              },
            ],
          },
          {
            router_id: 'ap-floor1-01',
            identity: 'ap-floor1-01',
            poe_supported: false,
            edges: [],
          },
        ],
      },
      { generatedAt: '2026-12-08T15:00:00.000Z' }
    ),
    degraded: renderL2TopologyWidgetHtml(
      {
        scope: 'fleet',
        router_count: 2,
        nodes: [
          {
            router_id: LONG_ROUTER_ID,
            identity: LONG_ROUTER_ID,
            poe_supported: true,
            edges: [
              {
                source_router_id: LONG_ROUTER_ID,
                local_interface: 'ether5',
                neighbor_identity: 'ap-remote-tower-sector-north-01',
                neighbor_address: '10.20.0.5',
                neighbor_mac: 'D4:01:C3:20:00:05',
                neighbor_board: 'LHG 5 ac',
                poe_powered: true,
                poe_power_w: 18.4,
              },
              {
                source_router_id: LONG_ROUTER_ID,
                local_interface: 'sfp-sfpplus1',
                neighbor_identity: 'pe-upstream-core-01',
                neighbor_address: '10.20.0.1',
                neighbor_mac: 'D4:01:C3:20:00:01',
                neighbor_board: 'CCR2216-1G-12XS-2XQ',
                poe_powered: false,
                poe_power_w: null,
              },
            ],
          },
          {
            router_id: 'pe-upstream-core-01',
            identity: 'pe-upstream-core-01',
            poe_supported: false,
            edges: [],
          },
        ],
        unreachable_routers: [
          { router_id: 'branch-offline-01', error: 'Connection timed out after 10000ms' },
        ],
      },
      { generatedAt: '2026-12-08T15:00:00.000Z' }
    ),
  };
}

function buildCisStates() {
  const findings65 = Array.from({ length: 65 }, (_, idx) => {
    const n = idx + 1;
    const status = n % 3 === 0 ? 'WARN' : n % 5 === 0 ? 'FAIL_CLOSED' : 'FAIL';
    return {
      id: `CIS-1.${String(n).padStart(2, '0')}`,
      profile: 'base',
      title: `Security directive ${n}`,
      status,
      severity: status === 'WARN' ? 'MEDIUM' : 'HIGH',
      reason: `Control ${n} requires hardening remediation`,
      remediation: `Apply CIS control ${n}`,
      evidence: [],
    };
  });
  return {
    empty: renderCisScorecardWidgetHtml([], { generatedAt: '2026-12-08T15:05:00.000Z' }),
    nominal: renderCisScorecardWidgetHtml(
      [
        {
          router_id: 'edge-01',
          name: 'Edge 01',
          status: 'online',
          report: {
            router_id: 'edge-01',
            profile: 'all',
            routeros_version: '7.18.2',
            is_chr: false,
            score: 100,
            summary: {
              total: 36,
              applicable: 36,
              passed: 36,
              warned: 0,
              failed: 0,
              fail_closed: 0,
              exempt_or_na: 0,
            },
            findings: [],
          },
          certificates: {
            router_id: 'edge-01',
            status: 'OK',
            total: 1,
            expired: 0,
            expiring_soon: 0,
            revoked: 0,
            weak_key: 0,
            self_signed: 0,
            findings: [],
          },
        },
      ],
      { generatedAt: '2026-12-08T15:05:00.000Z' }
    ),
    degraded: renderCisScorecardWidgetHtml(
      [
        {
          router_id: LONG_ROUTER_ID,
          name: 'Core Switch Long Name',
          status: 'online',
          report: {
            router_id: LONG_ROUTER_ID,
            profile: 'all',
            routeros_version: '7.18.2',
            is_chr: false,
            score: 45,
            summary: {
              total: 65,
              applicable: 65,
              passed: 0,
              warned: 21,
              failed: 35,
              fail_closed: 9,
              exempt_or_na: 0,
            },
            findings: findings65,
          },
          certificates: {
            router_id: LONG_ROUTER_ID,
            status: 'CRITICAL',
            total: 2,
            expired: 1,
            expiring_soon: 0,
            revoked: 0,
            weak_key: 1,
            self_signed: 0,
            findings: [],
          },
        },
        {
          router_id: 'branch-offline-01',
          name: 'Branch Offline 01',
          status: 'offline',
          error: 'HTTP 503 unreachable',
        },
      ],
      { generatedAt: '2026-12-08T15:05:00.000Z' }
    ),
  };
}

async function auditWidgetPage(browser, spec) {
  const { widgetName, stateName, html, viewport, colorScheme } = spec;
  const context = await browser.newContext({ viewport, colorScheme });
  const page = await context.newPage();
  const consoleIssues = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    const type = msg.type();
    if (type === 'error' || type === 'warning') {
      consoleIssues.push(`[${type}] ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));

  try {
    await page.setContent(html, { waitUntil: 'load' });
    assert.equal(
      consoleIssues.length,
      0,
      `${widgetName}/${stateName} (${viewport.width}x${viewport.height}, ${colorScheme}) console issues: ${consoleIssues.join(' | ')}`
    );
    assert.equal(
      pageErrors.length,
      0,
      `${widgetName}/${stateName} page errors: ${pageErrors.join(' | ')}`
    );

    const axe = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    assert.equal(
      axe.violations.length,
      0,
      `${widgetName}/${stateName} (${viewport.width}px, ${colorScheme}) axe violations: ${JSON.stringify(
        axe.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length }))
      )}`
    );

    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    assert.ok(
      overflow.scrollWidth <= overflow.innerWidth,
      `${widgetName}/${stateName} horizontal overflow at ${viewport.width}px: scrollWidth=${overflow.scrollWidth} > innerWidth=${overflow.innerWidth}`
    );

    if (widgetName === 'topology' && stateName !== 'empty') {
      const svgCheck = await page.evaluate(() => {
        const edges = Array.from(document.querySelectorAll('svg line, svg path'));
        const nonZeroEdges = edges.filter((el) => {
          const box = el.getBoundingClientRect();
          return box.width > 1 || box.height > 1;
        });
        const nodeGroups = Array.from(document.querySelectorAll('svg g[data-node-box]'));
        const textBleeds = [];
        for (const group of nodeGroups) {
          const rect = group.querySelector('rect');
          if (!rect) continue;
          const rectBox = rect.getBoundingClientRect();
          for (const textEl of group.querySelectorAll('text')) {
            const textBox = textEl.getBoundingClientRect();
            if (textBox.right > rectBox.right + 1 || textBox.left < rectBox.left - 1) {
              textBleeds.push({
                text: textEl.textContent,
                textRight: textBox.right,
                rectRight: rectBox.right,
              });
            }
          }
        }
        return {
          edgeCount: edges.length,
          nonZeroEdgeCount: nonZeroEdges.length,
          nodeCount: nodeGroups.length,
          textBleeds,
        };
      });
      assert.ok(
        svgCheck.nonZeroEdgeCount >= 1,
        `${widgetName}/${stateName} expected >=1 visible SVG <line>/<path> edge, got ${JSON.stringify(svgCheck)}`
      );
      assert.ok(svgCheck.nodeCount >= 2, `${widgetName}/${stateName} expected >=2 SVG node boxes`);
      assert.deepEqual(
        svgCheck.textBleeds,
        [],
        `${widgetName}/${stateName} SVG text overflowed <rect>: ${JSON.stringify(svgCheck.textBleeds)}`
      );
    }

    // Verify interactive controls on desktop dark pass
    if (viewport.width === 1280 && colorScheme === 'dark' && stateName === 'degraded') {
      await verifyInteractions(page, widgetName);
    }
  } finally {
    await context.close();
  }
}

async function verifyInteractions(page, widgetName) {
  await page.evaluate(() => {
    window.__capturedMessages = [];
    window.addEventListener('message', (event) => {
      window.__capturedMessages.push(event.data);
    });
  });

  if (widgetName === 'cis') {
    const initialVisible = await page.locator('tbody[data-findings-body] tr:visible').count();
    assert.equal(initialVisible, 50, `Expected 50 initially visible CIS findings, got ${initialVisible}`);

    await page.getByRole('button', { name: 'FAIL / CRITICAL' }).click();
    const visibleWarnAfterFailFilter = await page
      .locator('tbody[data-findings-body] tr[data-severity="warn"]:visible')
      .count();
    assert.equal(visibleWarnAfterFailFilter, 0, 'WARN rows must be hidden when FAIL / CRITICAL is active');

    await page.getByRole('button', { name: 'ALL', exact: true }).click();
    await page.getByRole('button', { name: 'Show all 65 findings' }).click();
    const expandedVisible = await page.locator('tbody[data-findings-body] tr:visible').count();
    assert.equal(expandedVisible, 65, `Expected all 65 CIS findings visible after expand, got ${expandedVisible}`);
  } else {
    const allBefore = await page.locator('tbody[data-edges-body] tr:visible').count();
    assert.equal(allBefore, 2, 'Expected 2 topology edge rows initially');
    await page.getByRole('button', { name: 'PoE Only' }).click();
    const poeOnlyCount = await page.locator('tbody[data-edges-body] tr:visible').count();
    assert.equal(poeOnlyCount, 1, 'Expected 1 PoE edge row when PoE Only filter is active');
    await page.getByRole('button', { name: 'All Links' }).click();
  }

  await page.locator('button[data-refresh-uri]').click();
  await page.waitForFunction(() => window.__capturedMessages.length >= 1);
  const messages = await page.evaluate(() => window.__capturedMessages);
  const expectedUri =
    widgetName === 'cis' ? 'mikrotik://ui/cis-scorecard' : 'mikrotik://ui/topology-l2';
  assert.deepEqual(messages[0], { type: 'mcp-ui-refresh', uri: expectedUri });
  const statusText = await page.locator('[data-refresh-status]').textContent();
  assert.ok(
    statusText && statusText.includes('Refresh requested'),
    `Expected accessible status update after Refresh click, got "${statusText}"`
  );
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const suites = [
      { widgetName: 'topology', states: buildTopologyStates() },
      { widgetName: 'cis', states: buildCisStates() },
    ];
    const viewports = [
      { width: 360, height: 800 },
      { width: 1280, height: 800 },
    ];
    const schemes = ['dark', 'light'];

    let checks = 0;
    for (const suite of suites) {
      for (const [stateName, html] of Object.entries(suite.states)) {
        for (const viewport of viewports) {
          for (const colorScheme of schemes) {
            await auditWidgetPage(browser, {
              widgetName: suite.widgetName,
              stateName,
              html,
              viewport,
              colorScheme,
            });
            checks += 1;
          }
        }
      }
    }
    console.log(
      `PASS: uiWidgets.playwright.mjs certified ${checks} Chromium matrix runs (0 CSP/console errors, 0 WCAG 2.1 AA violations, real SVG edges, 0 overflow, interactive controls verified).`
    );
  } finally {
    await browser.close();
  }
}

await main();
