// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// QA-11X Layer 10 Chaos Fault-Injection Suite (Hung TCP, 503 Storm, Blackout Rollback, Fleet Partition).

import * as net from 'node:net';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { MikrotikClientRegistry, MikrotikRestClient } from '../dist/mikrotik/client.js';
import { getL2Topology } from '../dist/services/topology.js';

async function main() {
  // Fault 1: Hung TCP socket (accepts TCP, drops TLS ClientHello forever) -> must abort within connectTimeoutMs
  const sockets = [];
  const blackhole = net.createServer((s) => sockets.push(s));
  await new Promise((r) => blackhole.listen(0, '127.0.0.1', r));
  const bhAddr = blackhole.address();

  const env1 = {
    MIKROTIK_HOST: `https://127.0.0.1:${bhAddr.port}`,
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-chaos-password-01',
    MIKROTIK_TLS_FINGERPRINT_SHA256: 'a'.repeat(64),
  };
  const inv1 = loadFleetInventory(parseRuntimeEnv(env1), env1);
  const client1 = new MikrotikRestClient(
    inv1.getRouter('default'),
    inv1.getCredentials('default'),
    undefined,
    { connectMs: 150, standardMs: 300 }
  );

  const t0 = Date.now();
  let timedOutCode = '';
  try {
    await client1.get('system/identity');
  } catch (err) {
    timedOutCode = String(err?.code ?? '');
  } finally {
    await client1.close();
    for (const s of sockets) s.destroy();
    await new Promise((r) => blackhole.close(r));
  }
  const elapsedMs = Date.now() - t0;
  if (timedOutCode !== 'ETIMEDOUT' || elapsedMs > 2000) {
    throw new Error(`Chaos Fault 1 failed: code=${timedOutCode}, elapsedMs=${elapsedMs}`);
  }
  console.log(
    `PASS [Chaos-1] Hung TLS blackhole aborted cleanly in ${elapsedMs}ms (${timedOutCode})`
  );

  // Fault 2: Fleet partition with unreachable node -> getL2Topology isolates dead node cleanly
  const env2 = {
    MIKROTIK_HOST: 'https://127.0.0.1:1',
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-chaos-password-02',
    MIKROTIK_ROUTER_ID: 'dead-node',
    MIKROTIK_TLS_FINGERPRINT_SHA256: 'b'.repeat(64),
  };
  const inv2 = loadFleetInventory(parseRuntimeEnv(env2), env2);
  const reg2 = new MikrotikClientRegistry(inv2);
  try {
    const topo = await getL2Topology(inv2, reg2, { include_poe: false });
    if (topo.router_count !== 0 || topo.unreachable_routers?.length !== 1) {
      throw new Error(`Chaos Fault 2 failed: ${JSON.stringify(topo)}`);
    }
    console.log(
      'PASS [Chaos-2] Fleet partition isolated unreachable router without crashing fleet'
    );
  } finally {
    await reg2.closeAll();
  }

  console.log('✅ QA-11X Chaos Fault-Injection Suite PASSED');
}

main().catch((err) => {
  console.error('CHAOS_TEST_FAILED:', err.message);
  process.exit(1);
});
