// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// QA-11X Layer 10 Chaos Fault-Injection Suite:
// 1) Hung TLS blackhole, 2) Fleet partition, 3) 503 storm -> Circuit Breaker recovery,
// 4) Mid-stream TCP abort, 5) End-to-end Safe Mode Blackout Rollback via scheduler trigger.

import * as fs from 'node:fs';
import { registerHooks } from 'node:module';
import * as net from 'node:net';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { MikrotikClientRegistry, MikrotikRestClient } from '../dist/mikrotik/client.js';
import { MutationPlanner } from '../dist/services/mutationPlanner.js';
import { getL2Topology } from '../dist/services/topology.js';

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

function assert(cond, msg) {
  if (!cond) {
    throw new Error(msg);
  }
}

async function runFault1HungTlsBlackhole() {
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
  assert(
    timedOutCode === 'ETIMEDOUT' && elapsedMs <= 2000,
    `Chaos Fault 1 failed: code=${timedOutCode}, elapsedMs=${elapsedMs}`
  );
  console.log(
    `PASS [Chaos-1] Hung TLS blackhole aborted cleanly in ${elapsedMs}ms (${timedOutCode})`
  );
}

async function runFault2FleetPartition() {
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
    assert(
      topo.router_count === 0 && topo.unreachable_routers?.length === 1,
      `Chaos Fault 2 failed: ${JSON.stringify(topo)}`
    );
    console.log(
      'PASS [Chaos-2] Fleet partition isolated unreachable router without crashing fleet'
    );
  } finally {
    await reg2.closeAll();
  }
}

async function runFault3StormCircuitBreakerRecovery(MockRouterOsServer) {
  const mock = new MockRouterOsServer({ identity: 'chaos-cb-01' });
  await mock.start();
  const env = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'cb-node',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const client = new MikrotikRestClient(
    inv.getRouter('cb-node'),
    inv.getCredentials('cb-node'),
    undefined,
    { circuitBreaker: { failureThreshold: 3, openDurationMs: 120 } }
  );
  try {
    mock.forcedStatusByPath.set('system/identity', 503);
    for (let i = 0; i < 3; i += 1) {
      let failed = false;
      try {
        await client.get('system/identity');
      } catch {
        failed = true;
      }
      assert(failed, `Expected 503 storm failure #${i + 1}`);
    }
    assert(
      client.getCircuitSnapshot().state === 'OPEN',
      'Circuit breaker must be OPEN after 503 storm'
    );

    let fastFailedCode = '';
    try {
      await client.get('system/identity');
    } catch (err) {
      fastFailedCode = String(err?.code ?? '');
    }
    assert(fastFailedCode === 'CIRCUIT_OPEN', `Expected CIRCUIT_OPEN, got ${fastFailedCode}`);

    // Wait cooldown and heal router -> HALF_OPEN probe restores CLOSED
    await new Promise((r) => setTimeout(r, 150));
    mock.forcedStatusByPath.clear();
    const id = await client.get('system/identity');
    assert(id.name === 'chaos-cb-01', `Expected recovered identity, got ${JSON.stringify(id)}`);
    assert(
      client.getCircuitSnapshot().state === 'CLOSED',
      'Circuit breaker must recover to CLOSED'
    );
    console.log('PASS [Chaos-3] 503 storm tripped circuit breaker OPEN and recovered to CLOSED');
  } finally {
    await client.close();
    await mock.close();
  }
}

function assertMidStreamAbortError(err, servedPartial) {
  assert(servedPartial === true, 'Abort server never received request or served partial body');
  assert(err !== null, 'Mid-stream TCP abort must reject cleanly');
  const errCode = String(err?.code ?? '');
  const errMsg = String(err?.message ?? '');
  assert(!errMsg.includes('fake-chaos-password-04'), 'Mid-stream abort error leaked password');
  const nonStreamCodes = new Set([
    'TLS_PIN_MISMATCH',
    'CA_CERT_INVALID',
    'ECONNREFUSED',
    'ETIMEDOUT',
    'INVALID_REST_PATH',
    'CIRCUIT_OPEN',
  ]);
  const isStreamError =
    /UND_ERR_SOCKET|ECONNRESET|PREMATURE_CLOSE|TRANSPORT_ERROR|ERR_SSL|EPIPE/i.test(errCode) ||
    /closed|reset|terminated|premature|aborted|hang up|socket/i.test(errMsg);
  assert(
    !nonStreamCodes.has(errCode) &&
      !/TLS|fingerprint|ECONNREFUSED|timed out/i.test(errMsg) &&
      isStreamError,
    `Expected mid-stream socket/stream abort error, got code=${errCode} message=${errMsg}`
  );
}

async function runFault4MidStreamTcpAbort(MockRouterOsServer) {
  const mock = new MockRouterOsServer({ identity: 'chaos-cert-donor' });
  await mock.start();
  const certPem = fs.readFileSync(mock.caCertPath, 'utf8');
  const keyPem = fs.readFileSync(path.join(path.dirname(mock.caCertPath), 'key.pem'), 'utf8');
  let servedPartial = false;
  const abortServer = tls.createServer({ key: keyPem, cert: certPem }, (socket) => {
    socket.once('data', () => {
      servedPartial = true;
      socket.write(
        'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{"partial":'
      );
      setTimeout(() => socket.destroy(), 25);
    });
  });
  await new Promise((r) => abortServer.listen(0, '127.0.0.1', r));
  const addr = abortServer.address();
  const env = {
    MIKROTIK_HOST: `https://127.0.0.1:${addr.port}`,
    MIKROTIK_USERNAME: 'mcp-ro',
    MIKROTIK_PASSWORD: 'fake-chaos-password-04',
    MIKROTIK_ROUTER_ID: 'abort-node',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const client = new MikrotikRestClient(
    inv.getRouter('abort-node'),
    inv.getCredentials('abort-node'),
    undefined,
    { connectMs: 1000, standardMs: 1500 }
  );
  try {
    let caughtErr = null;
    try {
      await client.get('system/identity');
    } catch (err) {
      caughtErr = err;
    }
    assertMidStreamAbortError(caughtErr, servedPartial);
    console.log('PASS [Chaos-4] Mid-stream TCP abort rejected cleanly without hanging or leaking');
  } finally {
    await client.close();
    await new Promise((r) => abortServer.close(r));
    await mock.close();
  }
}

async function runFault5SafeModeBlackoutRollback(MockRouterOsServer) {
  const mock = new MockRouterOsServer({ identity: 'chaos-sm-01' });
  await mock.start();
  const env = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'sm-node',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  const clients = new MikrotikClientRegistry(inv);
  const planner = new MutationPlanner(inv, clients, { approvalMode: 'code-only' });
  try {
    const plan = await planner.planNetworkChange({
      router_id: 'sm-node',
      ros_path: 'ip/firewall/address-list',
      http_method: 'PUT',
      payload: { list: 'chaos-blackout', address: '192.0.2.99', comment: 'chaos-lockout' },
      justification: 'Chaos blackout rollback test',
    });

    // Simulate management blackout right after PUT by failing post-change system/identity check
    mock.forcedStatusByPath.set('system/identity', 503);
    let rollbackErrCode = '';
    try {
      await planner.applyPlannedChange({
        proposal_id: String(plan.proposal_id),
        confirmation_code: String(plan.confirmation_code),
        safemode_seconds: 15,
      });
    } catch (err) {
      rollbackErrCode = String(err?.code ?? '');
    }
    assert(
      rollbackErrCode === 'SAFE_MODE_ROLLBACK_TRIGGERED',
      `Expected SAFE_MODE_ROLLBACK_TRIGGERED, got ${rollbackErrCode}`
    );
    assert(
      mock.state.tables['ip/firewall/address-list'].some((r) => r.list === 'chaos-blackout'),
      'Expected mutated entry present while scheduler is armed'
    );
    assert(
      mock.state.tables['system/scheduler'].some((s) =>
        String(s.name ?? '').startsWith('mcp-safemode-')
      ),
      'Expected rollback scheduler armed after blackout'
    );

    // Fire due scheduler -> RouterOS automatically reverts the entry and removes the scheduler
    const fired = mock.triggerDueSchedulers();
    assert(fired >= 1, `Expected >=1 scheduler triggered, got ${fired}`);
    assert(
      !mock.state.tables['ip/firewall/address-list'].some((r) => r.list === 'chaos-blackout'),
      'Blackout rollback did not revert mutated address-list entry'
    );
    assert(
      !mock.state.tables['system/scheduler'].some((s) =>
        String(s.name ?? '').startsWith('mcp-safemode-')
      ),
      'Blackout rollback did not self-clean scheduler'
    );
    console.log(
      'PASS [Chaos-5] Safe Mode Blackout Rollback triggered scheduler, reverted config, and self-cleaned'
    );
  } finally {
    await clients.closeAll();
    await mock.close();
  }
}

async function main() {
  const { MockRouterOsServer } = await import('../tests/mocks/mockRouterOsServer.ts');
  await runFault1HungTlsBlackhole();
  await runFault2FleetPartition();
  await runFault3StormCircuitBreakerRecovery(MockRouterOsServer);
  await runFault4MidStreamTcpAbort(MockRouterOsServer);
  await runFault5SafeModeBlackoutRollback(MockRouterOsServer);
  console.log('✅ QA-11X Chaos Fault-Injection Suite PASSED (5/5 faults certified)');
}

main().catch((err) => {
  console.error('CHAOS_TEST_FAILED:', err.message);
  process.exit(1);
});
