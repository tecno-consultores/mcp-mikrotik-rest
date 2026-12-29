// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import { createRequire } from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseRuntimeEnv } from '../../dist/config/env.js';
import { loadFleetInventory } from '../../dist/config/inventory.js';
import {
  RESOURCE_URI_UI_CIS_SCORECARD,
  RESOURCE_URI_UI_TOPOLOGY,
  readMikrotikResource,
} from '../../dist/mcp/resources.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
} from '../../dist/mcp/uiWidgets.js';
import { createMikrotikRuntimeBundle } from '../../dist/server.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright-core');
const { AxeBuilder } = require('@axe-core/playwright');

const LONG_ROUTER_ID = 'core-edge-router-lon01-production-aggregation-switch-01234567890';
assert.equal(LONG_ROUTER_ID.length, 64);

const XSS_IMG_PAYLOAD = '<img src=x onerror="window.__xss=1">';
const XSS_SCRIPT_PAYLOAD = '<script>window.__xss=2</script>';

function makeEphemeralCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-e2e-cert-'));
  const keyPath = path.join(dir, 'k.pem');
  const certPath = path.join(dir, 'c.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' }
  );
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const fp = new crypto.X509Certificate(certPem).fingerprint256.replaceAll(':', '').toLowerCase();
  return { dir, certPem, keyPem, fp };
}

async function startLiveWidgetMockRouter(opts) {
  const cert = makeEphemeralCert();
  const credentials = `${opts.user}:${opts.pass}`;
  const expectedAuth = `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
  const server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
    if (req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 401 }));
      return;
    }
    const clean = (req.url ?? '').split('?')[0].replace(/^\/rest\/?/, '');
    const respond = (status, payload) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    const routes = {
      'system/identity': { name: opts.identity },
      'system/resource': {
        version: '7.24.1 (stable)',
        'board-name': 'CRS328-24P-4S+',
        'architecture-name': 'arm',
        uptime: '3d',
        'cpu-count': '2',
        'cpu-load': '8',
        'free-memory': '300000000',
        'total-memory': '512000000',
        'free-hdd-space': '10000000',
        'total-hdd-space': '16000000',
      },
      'system/routerboard': { routerboard: 'true' },
      'system/routerboard/settings': { 'protected-routerboot': 'disabled' },
      'system/package': [{ name: 'routeros', version: '7.24.1', disabled: 'false' }],
      'ip/neighbor': opts.neighbors,
      'ip/neighbor/print': opts.neighbors,
      'ip/neighbor/discovery-settings': { 'discover-interface-list': 'all' },
      'interface/ethernet/poe': opts.poeRows,
      'interface/ethernet/poe/print': opts.poeRows,
      'interface/ethernet/poe/monitor': opts.poeMonitor,
      'interface/ethernet': [
        { '.id': '*1', name: 'ether1', running: 'true', disabled: 'false' },
        { '.id': '*2', name: 'ether2', running: 'false', disabled: 'false' },
      ],
      'interface/ethernet/print': [
        { '.id': '*1', name: 'ether1', running: 'true', disabled: 'false' },
        { '.id': '*2', name: 'ether2', running: 'false', disabled: 'false' },
      ],
      'ip/service': [
        {
          '.id': '*1',
          name: 'telnet',
          disabled: 'false',
          address: '',
          comment: XSS_IMG_PAYLOAD,
        },
        {
          '.id': '*2',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 'tls-cert',
          'tls-version': 'only-1.2',
          address: '10.0.0.0/24',
        },
      ],
      'ip/service/print': [
        {
          '.id': '*1',
          name: 'telnet',
          disabled: 'false',
          address: '',
          comment: XSS_IMG_PAYLOAD,
        },
        {
          '.id': '*2',
          name: 'www-ssl',
          disabled: 'false',
          certificate: 'tls-cert',
          'tls-version': 'only-1.2',
          address: '10.0.0.0/24',
        },
      ],
      certificate: [
        {
          '.id': '*1',
          name: 'tls-cert',
          'common-name': `${opts.identity}.example`,
          issuer: 'CN=Lab-CA',
          'key-type': 'rsa',
          'key-size': '2048',
          'expires-after': '12d',
          expired: 'false',
          revoked: 'false',
          trusted: 'true',
          ca: 'false',
        },
      ],
      'certificate/print': [
        {
          '.id': '*1',
          name: 'tls-cert',
          'common-name': `${opts.identity}.example`,
          issuer: 'CN=Lab-CA',
          'key-type': 'rsa',
          'key-size': '2048',
          'expires-after': '12d',
          expired: 'false',
          revoked: 'false',
          trusted: 'true',
          ca: 'false',
        },
      ],
      'ip/ssh': { 'strong-crypto': 'false' },
      'ip/dns': { servers: '1.1.1.1', 'allow-remote-requests': 'true' },
      'ip/cloud': { 'ddns-enabled': 'yes' },
      'ip/proxy': { enabled: 'true' },
      'ip/socks': { enabled: 'true' },
      'ip/upnp': { enabled: 'true' },
      'ip/smb': { enabled: 'true' },
      'tool/bandwidth-server': { enabled: 'true' },
      'tool/romon': { enabled: 'true' },
      'tool/mac-server': { 'allowed-interface-list': 'all' },
      'tool/mac-server/mac-winbox': { 'allowed-interface-list': 'all' },
      'tool/mac-server/ping': { enabled: 'yes' },
      'system/ntp/client': { enabled: 'false', servers: '', status: 'stopped' },
      'system/logging/action': [],
      'system/logging/action/print': [],
      'system/logging': [],
      'system/logging/print': [],
      'ip/firewall/filter': [],
      'ip/firewall/filter/print': [],
      'ip/firewall/raw': [],
      'ip/firewall/raw/print': [],
      'ip/settings': { 'rp-filter': 'no', 'tcp-syncookies': 'false', 'accept-redirects': 'true' },
      'ipv6/settings': { 'accept-redirects': 'yes-if-forwarding-disabled' },
      snmp: { enabled: 'true' },
      'user/settings': { 'minimum-password-length': '0', 'minimum-categories': '0' },
      'routing/bgp/connection': [],
      'routing/bgp/connection/print': [],
      'routing/bgp/template': [],
      'routing/bgp/template/print': [],
      'routing/ospf/interface-template': [],
      'routing/ospf/interface-template/print': [],
      'interface/bridge': [],
      'interface/bridge/print': [],
      'interface/bridge/port': [],
      'interface/bridge/port/print': [],
      'interface/wifi': [],
      'interface/wifi/print': [],
      'ip/dhcp-server/network': [],
      'ip/dhcp-server/network/print': [],
      'ip/ipsec/identity': [],
      'ip/ipsec/identity/print': [],
      'ip/ipsec/peer': [],
      'ip/ipsec/peer/print': [],
      'ip/ipsec/proposal': [],
      'ip/ipsec/proposal/print': [],
      'ppp/profile': [],
      'ppp/profile/print': [],
    };
    if (Object.hasOwn(routes, clean)) {
      respond(200, routes[clean]);
      return;
    }
    respond(404, { error: 404, detail: `Not found: ${clean}` });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    origin: `https://127.0.0.1:${addr.port}`,
    port: addr.port,
    fp: cert.fp,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(cert.dir, { recursive: true, force: true });
    },
  };
}

async function generateLiveResourceWidgetStates() {
  const user = 'mcp-ro';
  const pass = 'fake-e2e-routeros-pass-1234';
  const r1 = await startLiveWidgetMockRouter({
    user,
    pass,
    identity: `sw-core-01 ${XSS_IMG_PAYLOAD}`,
    neighbors: [
      {
        interface: 'ether2',
        identity: `ap-floor1-01 ${XSS_IMG_PAYLOAD}`,
        address: '10.10.1.2',
        'mac-address': 'D4:01:C3:10:00:01',
        board: 'cAP ax',
      },
      {
        interface: 'sfp-sfpplus1',
        identity: `pe-upstream-core-01 ${XSS_SCRIPT_PAYLOAD}`,
        address: '10.10.0.1',
        'mac-address': 'D4:01:C3:10:00:09',
        board: 'CCR2216',
      },
    ],
    poeRows: [{ '.id': '*1', name: 'ether2', 'poe-out': 'auto-on' }],
    poeMonitor: [{ name: 'ether2', 'poe-out-status': 'powered-on', 'poe-out-power': '14.2' }],
  });
  const r2 = await startLiveWidgetMockRouter({
    user,
    pass,
    identity: LONG_ROUTER_ID,
    neighbors: [
      {
        interface: 'ether5',
        identity: 'ap-remote-tower-sector-north-01',
        address: '10.20.0.5',
        'mac-address': 'D4:01:C3:20:00:05',
        board: 'LHG 5 ac',
      },
      {
        interface: 'sfp-sfpplus1',
        identity: 'pe-upstream-core-01',
        address: '10.20.0.1',
        'mac-address': 'D4:01:C3:20:00:01',
        board: 'CCR2216-1G-12XS-2XQ',
      },
    ],
    poeRows: [{ '.id': '*1', name: 'ether5', 'poe-out': 'forced-on' }],
    poeMonitor: [{ name: 'ether5', 'poe-out-status': 'powered-on', 'poe-out-power': '18.4' }],
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-e2e-inv-'));
  const invFile = path.join(tmpDir, 'routers.json');
  fs.writeFileSync(
    invFile,
    JSON.stringify({
      routers: [
        {
          router_id: 'sw-core-01',
          name: `Core Switch ${XSS_IMG_PAYLOAD}`,
          host: r1.origin,
          port: r1.port,
          username: user,
          password_env: 'E2E_ROS_PASS',
          role: 'ACCESS',
          tls_fingerprint_sha256: r1.fp,
        },
        {
          router_id: LONG_ROUTER_ID,
          name: 'Core Switch Long Name',
          host: r2.origin,
          port: r2.port,
          username: user,
          password_env: 'E2E_ROS_PASS',
          role: 'CORE',
          tls_fingerprint_sha256: r2.fp,
        },
        {
          router_id: 'branch-offline-01',
          name: 'Branch Offline 01',
          host: 'https://127.0.0.1:1',
          port: 1,
          username: user,
          password_env: 'E2E_ROS_PASS',
          role: 'CORP',
          tls_fingerprint_sha256: '0'.repeat(64),
        },
      ],
    }),
    { mode: 0o600 }
  );
  const env = {
    MIKROTIK_INVENTORY_FILE: invFile,
    E2E_ROS_PASS: pass,
    MIKROTIK_ENABLE_MUTATIONS: 'false',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  try {
    const topoRes = await readMikrotikResource(bundle.ctx, RESOURCE_URI_UI_TOPOLOGY);
    const cisRes = await readMikrotikResource(bundle.ctx, RESOURCE_URI_UI_CIS_SCORECARD);
    return {
      liveTopologyHtml: topoRes.contents[0].text,
      liveCisHtml: cisRes.contents[0].text,
    };
  } finally {
    await bundle.close();
    await r1.close();
    await r2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function buildBidirectionalAndNoPoeTopologyHtml() {
  return renderL2TopologyWidgetHtml(
    {
      scope: 'fleet',
      router_count: 3,
      nodes: [
        {
          router_id: 'r1',
          identity: 'r1',
          poe_supported: true,
          edges: [
            {
              source_router_id: 'r1',
              local_interface: 'ether1',
              neighbor_identity: 'r2',
              neighbor_address: '10.0.0.2',
              neighbor_mac: '00:00:00:00:00:02',
              neighbor_board: 'CHR',
              poe_powered: true,
              poe_power_w: 12.5,
            },
            {
              source_router_id: 'r1',
              local_interface: 'sfp1',
              neighbor_identity: 'r3',
              neighbor_address: '10.0.0.3',
              neighbor_mac: '00:00:00:00:00:03',
              neighbor_board: 'CHR',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
        {
          router_id: 'r2',
          identity: 'r2',
          poe_supported: false,
          edges: [
            {
              source_router_id: 'r2',
              local_interface: 'ether2',
              neighbor_identity: 'r1',
              neighbor_address: '10.0.0.1',
              neighbor_mac: '00:00:00:00:00:01',
              neighbor_board: 'CHR',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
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
              neighbor_board: 'CHR',
              poe_powered: false,
              poe_power_w: null,
            },
            {
              source_router_id: 'r3',
              local_interface: 'ether3',
              neighbor_identity: 'ext-non-poe',
              neighbor_address: '10.0.0.99',
              neighbor_mac: '00:00:00:00:00:99',
              neighbor_board: 'Switch',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
      ],
    },
    { generatedAt: '2026-12-27T04:00:00.000Z' }
  );
}

function buildExact50AndHealthyCisHtml(findingCount) {
  const findings = Array.from({ length: findingCount }, (_, idx) => ({
    id: `CIS-1.${String(idx + 1).padStart(2, '0')}`,
    category: 'base',
    title: `Boundary control ${idx + 1}`,
    status: idx % 2 === 0 ? 'FAIL' : 'WARN',
    reason: `Reason ${idx + 1}`,
    remediation: `Fix ${idx + 1}`,
    evidence: [],
  }));
  return renderCisScorecardWidgetHtml(
    [
      {
        router_id: 'r-ok',
        name: 'Router Healthy OK',
        status: 'online',
        report: {
          router_id: 'r-ok',
          profile: 'all',
          routeros_version: '7.24.1',
          is_chr: true,
          score: 95,
          summary: {
            total: 36,
            applicable: 36,
            passed: 35,
            warned: 1,
            failed: 0,
            fail_closed: 0,
            exempt_or_na: 0,
          },
          findings: findingCount === 0 ? [] : findings,
        },
        certificates: {
          available: true,
          status: 'OK',
          total: 1,
          ok: 1,
          warn: 0,
          critical: 0,
          expired: 0,
          expiring_soon: 0,
          soonest_expiry_days: 180,
        },
      },
      {
        router_id: 'r-warn',
        name: 'Router Warning Score',
        status: 'online',
        report: {
          router_id: 'r-warn',
          profile: 'all',
          routeros_version: '7.24.1',
          is_chr: false,
          score: 72,
          summary: {
            total: 36,
            applicable: 36,
            passed: 26,
            warned: 4,
            failed: 6,
            fail_closed: 0,
            exempt_or_na: 0,
          },
          findings: [],
        },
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
      },
    ],
    { generatedAt: '2026-12-27T04:00:00.000Z' }
  );
}

function buildSchemaValidCisPaginatedHtml() {
  const findings65 = Array.from({ length: 65 }, (_, idx) => {
    const n = idx + 1;
    let status = 'FAIL';
    if (n % 3 === 0) status = 'WARN';
    else if (n % 5 === 0) status = 'FAIL_CLOSED';
    return {
      id: `CIS-1.${String(n).padStart(2, '0')}`,
      category: 'base',
      title: `Security directive ${n} ${n === 1 ? XSS_IMG_PAYLOAD : ''}`,
      status,
      reason: `Control ${n} requires hardening remediation`,
      remediation: `Apply CIS control ${n}`,
      evidence: [],
    };
  });
  return renderCisScorecardWidgetHtml(
    [
      {
        router_id: LONG_ROUTER_ID,
        name: `Core Switch Long Name ${XSS_SCRIPT_PAYLOAD}`,
        status: 'online',
        report: {
          router_id: LONG_ROUTER_ID,
          profile: 'all',
          routeros_version: '7.24.1',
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
          available: true,
          status: 'CRITICAL',
          total: 2,
          ok: 0,
          warn: 1,
          critical: 1,
          expired: 1,
          expiring_soon: 1,
          soonest_expiry_days: -5,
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
  );
}

async function verifyTopologyInteractions(page) {
  const allInitial = await page.locator('tbody[data-edges-body] tr:visible').count();
  assert.ok(allInitial >= 4, `Expected >=4 topology edge rows initially, got ${allInitial}`);

  // 1. Router <select data-router-filter> filtering + SVG .edge-dimmed class
  await page.locator('select[data-router-filter]').selectOption('sw-core-01');
  const swOnlyRows = await page.locator('tbody[data-edges-body] tr:visible').count();
  assert.equal(swOnlyRows, 2, `Expected 2 rows for sw-core-01, got ${swOnlyRows}`);
  const dimmedByRouter = await page.locator('svg .edge-dimmed').count();
  assert.ok(
    dimmedByRouter >= 2,
    `Expected >=2 dimmed SVG edges on router filter, got ${dimmedByRouter}`
  );

  // Reset router filter to all
  await page.locator('select[data-router-filter]').selectOption('all');
  assert.equal(await page.locator('svg .edge-dimmed').count(), 0);

  // 2. PoE Only filter via real keyboard activation (focus + Enter) -> .edge-dimmed + row filter
  const poeBtn = page.getByRole('button', { name: 'PoE Only' });
  await poeBtn.focus();
  await page.keyboard.press('Enter');
  assert.equal(await poeBtn.getAttribute('aria-pressed'), 'true');
  const poeOnlyCount = await page.locator('tbody[data-edges-body] tr:visible').count();
  assert.equal(poeOnlyCount, 2, `Expected 2 PoE edge rows across 2 routers, got ${poeOnlyCount}`);
  assert.ok(
    (await page.locator('svg .edge-dimmed').count()) >= 2,
    'Non-PoE SVG edges must be dimmed when PoE Only is active'
  );

  // 3. Return to All Links via Space key and assert restoration of full row count & 0 dimmed edges
  const allBtn = page.getByRole('button', { name: 'All Links' });
  await allBtn.focus();
  await page.keyboard.press('Space');
  assert.equal(await allBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(
    await page.locator('tbody[data-edges-body] tr:visible').count(),
    allInitial,
    'All Links must restore all topology rows'
  );
  assert.equal(await page.locator('svg .edge-dimmed').count(), 0);
}

async function verifyCisInteractions(page) {
  const initialVisible = await page.locator('tbody[data-findings-body] tr:visible').count();
  assert.equal(
    initialVisible,
    50,
    `Expected 50 initially visible CIS findings, got ${initialVisible}`
  );
  assert.equal(
    await page.locator('[data-pagination-text]').textContent(),
    'Showing first 50 of 65 actionable findings.'
  );

  // 1. FAIL / CRITICAL filter hides WARN rows, hides pagination toggle, updates banner text reactively
  await page.getByRole('button', { name: 'FAIL / CRITICAL' }).click();
  assert.equal(
    await page.locator('tbody[data-findings-body] tr[data-severity="warn"]:visible').count(),
    0
  );
  assert.equal(await page.locator('button[data-toggle-all-findings]').isHidden(), true);
  assert.match(
    (await page.locator('[data-pagination-text]').textContent()) ?? '',
    /^Showing 44 filtered FAIL findings \(65 total\)\.$/
  );

  // 2. WARN filter via keyboard Tab/focus + Enter hides FAIL rows and updates banner
  const warnBtn = page.getByRole('button', { name: 'WARN' });
  await warnBtn.focus();
  await page.keyboard.press('Enter');
  assert.equal(await warnBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(
    await page.locator('tbody[data-findings-body] tr[data-severity="fail"]:visible').count(),
    0
  );
  assert.equal(
    await page.locator('tbody[data-findings-body] tr[data-severity="warn"]:visible').count(),
    21
  );
  assert.match(
    (await page.locator('[data-pagination-text]').textContent()) ?? '',
    /^Showing 21 filtered WARN findings \(65 total\)\.$/
  );

  // 3. Return to ALL -> toggle visible again, expand to 65, collapse back to 50, verify aria-expanded
  await page.getByRole('button', { name: 'ALL', exact: true }).click();
  const toggleBtn = page.locator('button[data-toggle-all-findings]');
  assert.equal(await toggleBtn.isVisible(), true);
  assert.equal(await toggleBtn.getAttribute('aria-expanded'), 'false');
  assert.equal(await page.locator('tbody[data-findings-body] tr:visible').count(), 50);

  await toggleBtn.click();
  assert.equal(await toggleBtn.getAttribute('aria-expanded'), 'true');
  assert.equal(await page.locator('tbody[data-findings-body] tr:visible').count(), 65);
  assert.equal(
    await page.locator('[data-pagination-text]').textContent(),
    'Showing all 65 actionable findings.'
  );
  assert.equal(await toggleBtn.textContent(), 'Show first 50 findings');

  await toggleBtn.click();
  assert.equal(await toggleBtn.getAttribute('aria-expanded'), 'false');
  assert.equal(await page.locator('tbody[data-findings-body] tr:visible').count(), 50);
  assert.equal(
    await page.locator('[data-pagination-text]').textContent(),
    'Showing first 50 of 65 actionable findings.'
  );

  // 4. <details> router drill-down toggles open via keyboard Enter + post-interaction axe scan
  const firstDetails = page.locator('details').first();
  const firstSummary = firstDetails.locator('summary');
  assert.equal(await firstDetails.getAttribute('open'), null);
  await firstSummary.focus();
  await page.keyboard.press('Enter');
  assert.notEqual(await firstDetails.getAttribute('open'), null);
  const postAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  assert.equal(
    postAxe.violations.length,
    0,
    `Post-interaction CIS axe violations: ${JSON.stringify(postAxe.violations.map((v) => v.id))}`
  );
  await page.keyboard.press('Enter');
  assert.equal(await firstDetails.getAttribute('open'), null);
}

async function verifyBidirectionalAndEmptyFilterWave3(browser) {
  const html = buildBidirectionalAndNoPoeTopologyHtml();
  for (const [viewport, colorScheme] of [
    [{ width: 360, height: 800 }, 'light'],
    [{ width: 1280, height: 800 }, 'light'],
    [{ width: 1280, height: 800 }, 'dark'],
  ]) {
    const context = await browser.newContext({ viewport, colorScheme });
    const page = await context.newPage();
    try {
      await page.setContent(html, { waitUntil: 'load' });
      // Light mode SVG canvas uses light --svg-bg (#f8fafc -> rgb(248, 250, 252))
      if (colorScheme === 'light') {
        const svgBg = await page.evaluate(
          () => getComputedStyle(document.querySelector('svg')).backgroundColor
        );
        assert.equal(svgBg, 'rgb(248, 250, 252)', `Expected light SVG canvas, got ${svgBg}`);
      }
      // Curved <path> count = 4 (bidirectional r1<->r2 + bidirectional sameRowSpan r1<->r3) with zero overlap
      const geom = await page.evaluate(() => {
        const svgEl = document.querySelector('svg');
        const svgRect = svgEl.getBoundingClientRect();
        const midBox = document.querySelector('svg g[data-node-box="r2"] rect');
        const midRect = midBox.getBoundingClientRect();
        const paths = document.querySelectorAll('svg path').length;
        const edgeGroups = Array.from(document.querySelectorAll('svg g[data-edge-poe]')).map(
          (group) => {
            const textEl = group.querySelector('text');
            const pathEl = group.querySelector('path');
            const tb = textEl.getBoundingClientRect();
            const pb = pathEl ? pathEl.getBoundingClientRect() : null;
            return {
              text: textEl.textContent,
              top: tb.top,
              bottom: tb.bottom,
              left: tb.left,
              right: tb.right,
              pathTop: pb ? pb.top : null,
              pathBottom: pb ? pb.bottom : null,
            };
          }
        );
        const r1r2 = edgeGroups.filter((l) => l.text === 'ether1 12.5W' || l.text === 'ether2');
        const separated =
          r1r2.length === 2 &&
          (r1r2[0].bottom <= r1r2[1].top + 2 || r1r2[1].bottom <= r1r2[0].top + 2);
        const upperSpan = edgeGroups.find((l) => l.text === 'sfp1');
        const lowerSpan = edgeGroups.find((l) => l.text === 'sfp2');
        return {
          paths,
          separated,
          labels: edgeGroups,
          svgRect: { top: svgRect.top, bottom: svgRect.bottom },
          midRect: { top: midRect.top, bottom: midRect.bottom },
          upperSpan,
          lowerSpan,
        };
      });
      assert.equal(geom.paths, 4, `Expected 4 curved <path> edges, got ${geom.paths}`);
      assert.equal(
        geom.separated,
        true,
        `Bidirectional A<->B labels overlapped: ${JSON.stringify(geom.labels)}`
      );
      assert.ok(geom.upperSpan, 'Expected upper sameRowSpan edge sfp1');
      assert.ok(
        geom.upperSpan.bottom < geom.midRect.top,
        `Upper sameRowSpan label overlaps middle node r2: ${JSON.stringify(geom)}`
      );
      assert.ok(
        geom.upperSpan.pathTop < geom.midRect.top,
        `Upper sameRowSpan path apex overlaps middle node r2: ${JSON.stringify(geom)}`
      );
      assert.ok(
        geom.upperSpan.top >= geom.svgRect.top && geom.upperSpan.pathTop >= geom.svgRect.top,
        `Upper sameRowSpan clipped outside top of SVG: ${JSON.stringify(geom)}`
      );
      assert.ok(geom.lowerSpan, 'Expected lower sameRowSpan edge sfp2');
      assert.ok(
        geom.lowerSpan.top > geom.midRect.bottom,
        `Lower sameRowSpan label overlaps middle node r2: ${JSON.stringify(geom)}`
      );
      assert.ok(
        geom.lowerSpan.pathBottom > geom.midRect.bottom,
        `Lower sameRowSpan path apex overlaps middle node r2: ${JSON.stringify(geom)}`
      );
      assert.ok(
        geom.lowerSpan.bottom <= geom.svgRect.bottom &&
          geom.lowerSpan.pathBottom <= geom.svgRect.bottom,
        `Lower sameRowSpan clipped outside bottom of SVG: ${JSON.stringify(geom)}`
      );

      // Combined Router (r3, no PoE) + PoE Only filter -> 0 matching rows & explicit empty-filter row visible!
      await page.locator('select[data-router-filter]').selectOption('r3');
      await page.getByRole('button', { name: 'PoE Only' }).click();
      assert.equal(await page.locator('tbody[data-edges-body] tr[data-poe]:visible').count(), 0);
      assert.equal(
        await page.locator('tbody[data-edges-body] tr[data-empty-filter-row]').isVisible(),
        true
      );
      const postAxe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      assert.equal(
        postAxe.violations.length,
        0,
        `Post-filter (${viewport.width}px/${colorScheme}) axe violations: ${JSON.stringify(postAxe.violations.map((v) => v.id))}`
      );
    } finally {
      await context.close();
    }
  }
}

async function verifyExact50BoundaryAndReferrerAndNegativeCsp(browser, liveTopologyHtml) {
  // 1. Exact 50 findings -> NO toggle; 51 findings -> toggle present with aria-expanded
  for (const count of [0, 50, 51]) {
    const html = buildExact50AndHealthyCisHtml(count);
    for (const colorScheme of ['dark', 'light']) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, colorScheme });
      const page = await ctx.newPage();
      try {
        await page.setContent(html, { waitUntil: 'load' });
        const toggleCount = await page.locator('button[data-toggle-all-findings]').count();
        assert.equal(
          toggleCount,
          count > 50 ? 1 : 0,
          `Exact boundary count=${count}: unexpected toggle count ${toggleCount}`
        );
        const axe = await new AxeBuilder({ page })
          .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
          .analyze();
        assert.equal(
          axe.violations.length,
          0,
          `Healthy/boundary count=${count} (${colorScheme}) axe violations: ${JSON.stringify(axe.violations.map((v) => v.id))}`
        );
      } finally {
        await ctx.close();
      }
    }
  }

  // 2. Real HTTP document.referrer targetOrigin verification (parent http://127.0.0.1:<port> -> iframe /widget)
  const srv = http.createServer((req, res) => {
    if (req.url === '/widget') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(liveTopologyHtml);
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(
      '<!DOCTYPE html><html><body><iframe id="w" src="/widget" style="width:1200px;height:700px;border:0"></iframe></body></html>'
    );
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  try {
    await page.goto(`http://127.0.0.1:${port}/parent`, { waitUntil: 'load' });
    await page.evaluate(() => {
      window.__refMsgs = [];
      window.addEventListener('message', (ev) => {
        window.__refMsgs.push({ origin: ev.origin, data: ev.data });
      });
    });
    const frameLoc = page.frameLocator('#w');
    const refText = await frameLoc.locator('body').evaluate(() => document.referrer);
    assert.ok(
      refText.startsWith(`http://127.0.0.1:${port}/`),
      `Expected HTTP document.referrer, got ${refText}`
    );
    await frameLoc.locator('button[data-refresh-uri]').click();
    await page.waitForFunction(() => window.__refMsgs.length >= 1, undefined, { timeout: 5000 });
    const msgs = await page.evaluate(() => window.__refMsgs);
    assert.equal(msgs[0].origin, `http://127.0.0.1:${port}`);
    assert.deepEqual(msgs[0].data, { type: 'mcp-ui-refresh', uri: RESOURCE_URI_UI_TOPOLOGY });
  } finally {
    await ctx.close();
    await new Promise((resolve) => srv.close(resolve));
  }

  // 3. Negative CSP test: injecting an unhashed inline <script> MUST be blocked by SHA-256 CSP
  const cspCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const cspPage = await cspCtx.newPage();
  const cspConsoleErrors = [];
  cspPage.on('console', (msg) => {
    if (msg.type() === 'error') cspConsoleErrors.push(msg.text());
  });
  try {
    const poisonedHtml = liveTopologyHtml.replace(
      '</body>',
      '<script>window.__cspBypassExecuted=true;</script></body>'
    );
    await cspPage.setContent(poisonedHtml, { waitUntil: 'load' });
    const bypassed = await cspPage.evaluate(() => window.__cspBypassExecuted);
    assert.equal(bypassed, undefined, 'Unhashed inline script executed despite SHA-256 CSP!');
    assert.ok(
      cspConsoleErrors.some((e) => /Content Security Policy|CSP/i.test(e)),
      `Expected CSP violation console error for unhashed script, got: ${JSON.stringify(cspConsoleErrors)}`
    );
  } finally {
    await cspCtx.close();
  }
}

async function verifyRefreshAndKeyboardFocus(page, widgetName) {
  await page.evaluate(() => {
    window.__capturedMessages = [];
    window.addEventListener('message', (event) => {
      window.__capturedMessages.push(event.data);
    });
  });
  await page.keyboard.press('Tab');
  const activeTag = await page.evaluate(() => document.activeElement?.tagName ?? '');
  assert.ok(
    activeTag.length > 0 && activeTag !== 'BODY',
    'Keyboard Tab must move focus into widget'
  );

  const refreshBtn = page.locator('button[data-refresh-uri]');
  assert.ok(((await refreshBtn.textContent()) ?? '').includes('Refresh'));
  await refreshBtn.click();
  await page.waitForFunction(() => window.__capturedMessages.length >= 1);
  const messages = await page.evaluate(() => window.__capturedMessages);
  const expectedUri =
    widgetName === 'cis' ? RESOURCE_URI_UI_CIS_SCORECARD : RESOURCE_URI_UI_TOPOLOGY;
  assert.deepEqual(messages[0], { type: 'mcp-ui-refresh', uri: expectedUri });
  const statusText = await page.locator('[data-refresh-status]').textContent();
  assert.ok(
    statusText && statusText.includes('Refresh requested'),
    `Expected accessible status update after Refresh click, got "${statusText}"`
  );
}

async function verifySandboxedIframeDelivery(browser, html, expectedUri) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));

  try {
    await page.setContent(
      '<!DOCTYPE html><html><body><iframe id="widget" sandbox="allow-scripts" style="width:1200px;height:700px;border:0"></iframe></body></html>',
      { waitUntil: 'load' }
    );
    await page.evaluate((widgetHtml) => {
      window.__iframeMessages = [];
      window.addEventListener('message', (event) => {
        window.__iframeMessages.push(event.data);
      });
      const frame = document.getElementById('widget');
      frame.srcdoc = widgetHtml;
    }, html);

    const frameLoc = page.frameLocator('#widget');
    const btn = frameLoc.locator('button[data-refresh-uri]');
    await btn.waitFor({ state: 'visible', timeout: 5000 });
    await btn.click();

    await page.waitForFunction(() => window.__iframeMessages.length >= 1, undefined, {
      timeout: 5000,
    });
    const received = await page.evaluate(() => window.__iframeMessages);
    assert.deepEqual(received[0], { type: 'mcp-ui-refresh', uri: expectedUri });
    const parentXss = await page.evaluate(() => window.__xss);
    assert.equal(parentXss, undefined, 'XSS escaped sandboxed iframe to parent');
    assert.equal(
      consoleErrors.length,
      0,
      `Sandboxed iframe console errors: ${consoleErrors.join(' | ')}`
    );
    assert.equal(pageErrors.length, 0, `Sandboxed iframe page errors: ${pageErrors.join(' | ')}`);
  } finally {
    await context.close();
  }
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
      await page.evaluate(() => window.__xss),
      undefined,
      `XSS payload executed in ${widgetName}/${stateName}!`
    );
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
        `${widgetName}/${stateName} expected >=1 visible SVG edge, got ${JSON.stringify(svgCheck)}`
      );
      assert.ok(svgCheck.nodeCount >= 2, `${widgetName}/${stateName} expected >=2 SVG node boxes`);
      assert.deepEqual(
        svgCheck.textBleeds,
        [],
        `${widgetName}/${stateName} SVG text overflowed <rect>: ${JSON.stringify(svgCheck.textBleeds)}`
      );
    }

    if (viewport.width === 1280 && colorScheme === 'dark') {
      if (widgetName === 'topology' && stateName === 'live_resource') {
        await verifyTopologyInteractions(page);
        await verifyRefreshAndKeyboardFocus(page, 'topology');
      }
      if (widgetName === 'cis' && stateName === 'paginated_65') {
        await verifyCisInteractions(page);
        await verifyRefreshAndKeyboardFocus(page, 'cis');
      }
    }
  } finally {
    await context.close();
  }
}

async function main() {
  const { liveTopologyHtml, liveCisHtml } = await generateLiveResourceWidgetStates();
  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    const suites = [
      {
        widgetName: 'topology',
        states: {
          empty: renderL2TopologyWidgetHtml(
            { scope: 'fleet', router_count: 0, nodes: [] },
            { generatedAt: '2026-12-08T15:00:00.000Z' }
          ),
          live_resource: liveTopologyHtml,
        },
      },
      {
        widgetName: 'cis',
        states: {
          empty: renderCisScorecardWidgetHtml([], { generatedAt: '2026-12-08T15:05:00.000Z' }),
          live_resource: liveCisHtml,
          paginated_65: buildSchemaValidCisPaginatedHtml(),
        },
      },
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

    // Real iframe sandbox="allow-scripts" verification for both widgets
    await verifySandboxedIframeDelivery(browser, liveTopologyHtml, RESOURCE_URI_UI_TOPOLOGY);
    await verifySandboxedIframeDelivery(browser, liveCisHtml, RESOURCE_URI_UI_CIS_SCORECARD);
    checks += 2;

    // Wave 3 REQ-312 expansions: bidirectional A<->B curved edges, combined empty filter, light SVG, exact-50 boundary, .ok/.warn/OK/n/a/all-passed, referrer origin, negative CSP
    await verifyBidirectionalAndEmptyFilterWave3(browser);
    await verifyExact50BoundaryAndReferrerAndNegativeCsp(browser, liveTopologyHtml);
    checks += 11;

    console.log(
      `PASS: uiWidgets.playwright.mjs certified ${checks} Chromium runs (real readMikrotikResource pipeline, XSS immunity, 0 CSP/console errors, 0 WCAG 2.1 AA violations, router filter + .edge-dimmed + WARN + expand/collapse pagination + <details> + keyboard nav + sandboxed iframe postMessage).`
    );
  } finally {
    await browser.close();
  }
}

await main();
