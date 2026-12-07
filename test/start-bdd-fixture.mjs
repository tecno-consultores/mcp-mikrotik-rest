// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Ephemeral Stateless Streamable HTTP MCP SUT + TLS-pinned Mock RouterOS v7 server for Karate BDD.

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

const PORT = Number(process.env.BDD_HTTP_PORT ?? 8080);
const BEARER = process.env.BDD_BEARER_TOKEN ?? 'fake-bdd-bearer-token-1234567890';
const MOCK_USER = 'mcp-ro';
const MOCK_PASS = 'fake-bdd-routeros-password-9876';

function createTempSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-bdd-cert-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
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
  ]);
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  const fp = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return { dir, certPem, keyPem, fp };
}

function createMockRouterOsServer(certPem, keyPem) {
  const singletons = {
    'system/identity': { name: 'bdd-edge-01' },
    'system/resource': {
      version: '7.24.1 (stable)',
      'board-name': 'CHR',
      'architecture-name': 'x86_64',
      uptime: '1d2h3m4s',
      'cpu-count': '2',
      'cpu-load': '12',
      'free-memory': '900000000',
      'total-memory': '1000000000',
      'free-hdd-space': '90000000',
      'total-hdd-space': '128000000',
    },
    'user/settings': { 'minimum-password-length': '12', 'minimum-categories': '3' },
    'ip/ssh': { 'strong-crypto': 'true', 'forwarding-enabled': 'no' },
    'ip/dns': { 'allow-remote-requests': 'false', servers: '1.1.1.1' },
    'ip/cloud': { 'ddns-enabled': 'false' },
    'ip/smb': { enabled: 'false' },
    'ip/upnp': { enabled: 'false' },
    'ip/proxy': { enabled: 'false' },
    'ip/socks': { enabled: 'false' },
    'ip/settings': {
      'rp-filter': 'strict',
      'send-redirects': 'false',
      'accept-redirects': 'false',
      'tcp-syncookies': 'true',
    },
    'ip/neighbor/discovery-settings': { 'discover-interface-list': 'MGMT' },
    'tool/bandwidth-server': { enabled: 'false' },
    'tool/mac-server': { 'allowed-interface-list': 'MGMT' },
    'tool/mac-server/mac-winbox': { 'allowed-interface-list': 'MGMT' },
    'tool/mac-server/ping': { enabled: 'false' },
    'tool/romon': { enabled: 'false' },
    'system/ntp/client': { enabled: 'true', status: 'synchronized' },
    snmp: { enabled: 'false', 'trap-version': '3' },
    'system/clock': { date: '2026-12-07', time: '12:00:00' },
    'system/routerboard': { routerboard: 'false' },
  };
  const tables = {
    user: [{ '.id': '*1', name: 'noc-admin', disabled: 'false', address: '10.0.0.0/24' }],
    certificate: [
      {
        '.id': '*1',
        name: 'tls',
        'common-name': 'bdd-edge-01.isp.example',
        issuer: 'CN=ISP-Root-CA',
        'key-type': 'rsa',
        'key-size': '2048',
        'expires-after': '180d',
        expired: 'false',
        revoked: 'false',
        trusted: 'true',
        ca: 'false',
      },
    ],
    'ip/ipsec/identity': [],
    'ip/neighbor': [
      {
        '.id': '*1',
        interface: 'ether1',
        identity: 'core-sw-01',
        platform: 'MikroTik',
        board: 'CRS326',
        address: '10.0.0.2',
      },
    ],
    'interface/ethernet/poe': [],
    'interface/wireguard': [
      { '.id': '*1', name: 'wg0', 'listen-port': '51820', running: 'true', disabled: 'false' },
    ],
    'interface/wireguard/peers': [
      {
        '.id': '*1',
        interface: 'wg0',
        name: 'peer-1',
        'allowed-address': '10.200.0.2/32',
        'last-handshake': '10s',
        disabled: 'false',
      },
    ],
    'system/health': [],
    'system/package': [{ name: 'routeros', version: '7.24.1', disabled: 'false' }],
    interface: [{ '.id': '*1', name: 'ether1', type: 'ether', running: 'true', disabled: 'false' }],
    'ip/service': [
      {
        '.id': '*1',
        name: 'www-ssl',
        disabled: 'false',
        certificate: 'tls',
        'tls-version': 'only-1.2',
        'available-from': '10.0.0.0/24',
      },
    ],
    'system/logging/action': [
      { '.id': '*1', name: 'remote-siem', target: 'remote', remote: '10.0.0.50' },
    ],
    'system/logging': [
      { '.id': '*1', topics: 'info,error', action: 'remote-siem', disabled: 'false' },
    ],
    'ip/firewall/filter': [
      {
        '.id': '*1',
        chain: 'input',
        action: 'accept',
        limit: '50,5:packet',
        disabled: 'false',
        dynamic: 'false',
      },
      { '.id': '*2', chain: 'input', action: 'drop', disabled: 'false', dynamic: 'false' },
      {
        '.id': '*3',
        chain: 'forward',
        action: 'drop',
        'connection-state': 'invalid',
        disabled: 'false',
        dynamic: 'false',
      },
    ],
    'ip/firewall/raw': [
      {
        '.id': '*1',
        chain: 'prerouting',
        action: 'drop',
        'src-address-list': 'bogons',
        disabled: 'false',
        dynamic: 'false',
      },
    ],
    'routing/bgp/connection': [],
    'routing/bgp/template': [],
    'routing/ospf/interface-template': [],
    'snmp/community': [],
    'interface/bridge': [],
    'interface/ethernet': [{ '.id': '*1', name: 'ether1', running: 'true', disabled: 'false' }],
  };

  const basicCreds = Buffer.from(`${MOCK_USER}:${MOCK_PASS}`, 'utf8').toString('base64');
  const expectedAuthBuf = Buffer.from(`Basic ${basicCreds}`, 'utf8');

  return https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    const authBuf = Buffer.from(String(req.headers.authorization ?? ''), 'utf8');
    const authorized =
      authBuf.length === expectedAuthBuf.length && crypto.timingSafeEqual(authBuf, expectedAuthBuf);
    if (!authorized) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 401, detail: 'Unauthorized' }));
      return;
    }
    const rawPath = (req.url ?? '').split('?')[0] ?? '';
    const clean = rawPath.replace(/^\/rest\//, '').replace(/\/$/, '');
    if (clean === 'console/inspect') {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 403, detail: 'not enough permissions' }));
      return;
    }
    const isPrint = clean.endsWith('/print');
    const menu = isPrint ? clean.slice(0, -6) : clean;
    if (Object.hasOwn(singletons, menu)) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(singletons[menu]));
      return;
    }
    if (Object.hasOwn(tables, menu)) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(tables[menu]));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 404, detail: `Not found: ${clean}` }));
  });
}

async function main() {
  const cert = createTempSelfSignedCert();
  const mockServer = createMockRouterOsServer(cert.certPem, cert.keyPem);
  await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  const addr = mockServer.address();
  const mockOrigin = `https://127.0.0.1:${addr.port}`;

  const env = {
    MIKROTIK_HOST: mockOrigin,
    MIKROTIK_USERNAME: MOCK_USER,
    MIKROTIK_PASSWORD: MOCK_PASS,
    MIKROTIK_ROUTER_ID: 'bdd-edge',
    MIKROTIK_TLS_FINGERPRINT_SHA256: cert.fp,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
    MCP_HTTP_HOST: '0.0.0.0',
    MCP_HTTP_PORT: String(PORT),
    MCP_HTTP_BEARER_TOKEN: BEARER,
    MCP_HTTP_ALLOWED_CIDRS: '0.0.0.0/0,::/0',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: false, httpPort: PORT }), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const started = await startStatelessHttpMcpServer(bundle, PORT);

  const shutdown = async () => {
    await started.close();
    await bundle.close();
    await new Promise((r) => mockServer.close(r));
    fs.rmSync(cert.dir, { recursive: true, force: true });
    process.exit(0);
  };
  process.once('SIGTERM', () => void shutdown());
  process.once('SIGINT', () => void shutdown());
  console.log(`BDD_SUT_READY port=${started.port}`);
}

main().catch((err) => {
  console.error('BDD_SUT_FATAL:', err);
  process.exit(1);
});
