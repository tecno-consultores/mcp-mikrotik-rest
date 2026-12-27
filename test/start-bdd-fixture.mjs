// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Ephemeral Stateless Streamable HTTP MCP SUT + TLS-pinned MockRouterOsServer for Karate BDD & ZAP.

import * as fs from 'node:fs';
import { registerHooks } from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.endsWith('.js') && context.parentURL?.endsWith('.ts')) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const tsCandidate = path.resolve(parentDir, `${specifier.slice(0, -3)}.ts`);
      if (fs.existsSync(tsCandidate)) {
        return { url: pathToFileURL(tsCandidate).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
});

const PORT = Number(process.env.BDD_HTTP_PORT ?? 8080);
const ADMIN_BEARER =
  process.env.BDD_BEARER_TOKEN ?? 'fake-bdd-fixture-bearer-token-0123456789abcdef';
const NOC_BEARER = process.env.BDD_NOC_TOKEN ?? 'fake-bdd-noc-token-0123456789abcdef';
const MOCK_USER = 'mcp-ro';
const MOCK_PASS = 'fake-bdd-routeros-password-9876';

async function main() {
  const { MockRouterOsServer } = await import('../tests/mocks/mockRouterOsServer.ts');
  const mockServer = new MockRouterOsServer({
    username: MOCK_USER,
    password: MOCK_PASS,
    identity: 'bdd-edge-01',
    version: '7.24.1 (stable)',
    boardName: 'CHR',
  });

  // Align fixture rows required by BDD contract scenarios (certificates, packages, modern v7, CIS)
  mockServer.state.singletons['system/routerboard'] = { routerboard: 'false' };
  mockServer.state.tables.certificate = [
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
  ];
  mockServer.state.tables['system/package'] = [
    { name: 'routeros', version: '7.24.1', disabled: 'false' },
  ];
  mockServer.state.tables['ip/ipsec/identity'] = [];
  mockServer.state.tables['routing/bgp/template'] = [];
  mockServer.state.tables['interface/wireguard/peers'] = [
    {
      '.id': '*1',
      interface: 'wg0',
      name: 'peer-1',
      'allowed-address': '10.200.0.2/32',
      'last-handshake': '10s',
      disabled: 'false',
    },
  ];
  mockServer.state.tables['ip/service'] = [
    {
      '.id': '*1',
      name: 'www-ssl',
      disabled: 'false',
      certificate: 'tls',
      'tls-version': 'only-1.2',
      'available-from': '10.0.0.0/24',
    },
  ];
  mockServer.forcedStatusByPath.set('console/inspect', 403);

  await mockServer.start();

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bdd-sut-'));
  const tokensFile = path.join(tmpDir, 'tokens.yaml');
  fs.writeFileSync(
    tokensFile,
    [
      'tokens:',
      '  - principal_id: bdd-admin',
      '    token_env: BDD_ADMIN_TOKEN',
      '    role: admin',
      '    scopes: [mikrotik:read, mikrotik:audit, mikrotik:mutate]',
      '    toolset_profile: full',
      '  - principal_id: bdd-noc-ro',
      '    token_env: BDD_NOC_TOKEN',
      '    role: viewer',
      '    scopes: [mikrotik:read]',
      '    toolset_profile: noc-l1',
    ].join('\n'),
    { mode: 0o600 }
  );

  process.env.BDD_ADMIN_TOKEN = ADMIN_BEARER;
  process.env.BDD_NOC_TOKEN = NOC_BEARER;

  const env = {
    MIKROTIK_HOST: mockServer.origin,
    MIKROTIK_USERNAME: MOCK_USER,
    MIKROTIK_PASSWORD: MOCK_PASS,
    MIKROTIK_ROUTER_ID: 'bdd-edge',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mockServer.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
    MIKROTIK_OFFLINE: 'true',
    MCP_HTTP_HOST: '0.0.0.0',
    MCP_HTTP_PORT: String(PORT),
    MCP_HTTP_ALLOWED_HOSTS: 'qa-bdd-sut,127.0.0.1,localhost',
    MCP_HTTP_SCOPED_TOKENS_FILE: tokensFile,
    BDD_ADMIN_TOKEN: ADMIN_BEARER,
    BDD_NOC_TOKEN: NOC_BEARER,
    MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128,172.16.0.0/12,192.168.0.0/16,10.0.0.0/8',
    MCP_HTTP_TRUST_PROXY: 'true',
    MCP_HTTP_TRUSTED_PROXY_CIDRS: '127.0.0.1/32,::1/128,172.16.0.0/12,192.168.0.0/16,10.0.0.0/8',
    MCP_HTTP_TRUSTED_PROXY_HOPS: '1',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: false, httpPort: PORT }), env);
  const bundle = createMikrotikRuntimeBundle(inv);
  const started = await startStatelessHttpMcpServer(bundle, PORT);

  const shutdown = async () => {
    await started.close();
    await bundle.close();
    await mockServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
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
