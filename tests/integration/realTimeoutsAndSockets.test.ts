// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type * as net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import { executeSafeModeMutation, prepareRollbackPlan } from '../../src/mikrotik/safeMode.js';
import { safeExternalFetch } from '../../src/security/ssrfGuard.js';
import { startSlowTlsServer } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Real socket timeout enforcement (MikrotikRestClient, safeExternalFetch, SafeMode verification)', () => {
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
  });

  function buildSlowClient(
    slow: { readonly host: string; readonly port: number; readonly fingerprintSha256: string },
    timeouts: { readonly standardMs: number; readonly diagnosticMs: number }
  ): MikrotikRestClient {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: `https://${slow.host}:${slow.port}`,
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-slow-password-123456',
      MIKROTIK_ROUTER_ID: 'slow-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: slow.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    return new MikrotikRestClient(
      inv.getRouter('slow-r1'),
      inv.getCredentials('slow-r1'),
      undefined,
      {
        connectMs: 1_000,
        standardMs: timeouts.standardMs,
        diagnosticMs: timeouts.diagnosticMs,
      }
    );
  }

  it('aborts hung TLS headers and mid-stream bodies at standardMs and diagnosticMs timers', async () => {
    const slowHeaders = await startSlowTlsServer({ hangPhase: 'headers', delayMs: 900 });
    closables.push(slowHeaders);

    const client = buildSlowClient(slowHeaders, { standardMs: 140, diagnosticMs: 260 });
    closables.push({ close: () => client.close() });

    // Standard tier timeout
    const t0 = Date.now();
    await expect(client.get('system/identity', 'standard')).rejects.toThrow();
    const stdElapsed = Date.now() - t0;
    expect(stdElapsed).toBeGreaterThanOrEqual(110);
    expect(stdElapsed).toBeLessThan(750);

    // Diagnostic tier timeout (fresh client so breaker isn't tripped)
    const diagClient = buildSlowClient(slowHeaders, { standardMs: 140, diagnosticMs: 240 });
    closables.push({ close: () => diagClient.close() });
    const t1 = Date.now();
    await expect(diagClient.get('system/identity', 'diagnostic')).rejects.toThrow();
    const diagElapsed = Date.now() - t1;
    expect(diagElapsed).toBeGreaterThanOrEqual(200);
    expect(diagElapsed).toBeLessThan(800);

    // Mid-stream body hang timeout
    const slowBody = await startSlowTlsServer({ hangPhase: 'body_midstream', delayMs: 900 });
    closables.push(slowBody);
    const bodyClient = buildSlowClient(slowBody, { standardMs: 140, diagnosticMs: 240 });
    closables.push({ close: () => bodyClient.close() });
    const t2 = Date.now();
    await expect(bodyClient.get('system/identity', 'standard')).rejects.toThrow();
    const bodyElapsed = Date.now() - t2;
    expect(bodyElapsed).toBeGreaterThanOrEqual(110);
    expect(bodyElapsed).toBeLessThan(750);
  });

  it('aborts hanging external HTTP endpoint within safeExternalFetch timeoutMs', async () => {
    const timers = new Set<NodeJS.Timeout>();
    const sockets = new Set<net.Socket>();
    const server = http.createServer((_req, res) => {
      const timer = setTimeout(() => {
        timers.delete(timer);
        if (!res.writableEnded && !res.destroyed) {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end('too-late');
        }
      }, 1_000);
      timers.add(timer);
    });
    server.on('connection', (sock) => {
      sockets.add(sock);
      sock.on('close', () => sockets.delete(sock));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    closables.push({
      close: () =>
        new Promise<void>((resolve) => {
          for (const t of timers) clearTimeout(t);
          for (const s of sockets) s.destroy();
          server.close(() => resolve());
        }),
    });

    const addr = server.address() as net.AddressInfo;
    // Production default blocks loopback SSRF immediately before opening the socket
    await expect(
      safeExternalFetch(new URL(`http://127.0.0.1:${addr.port}/slow`), { timeoutMs: 150 })
    ).rejects.toThrow(/blocked private\/reserved IP/);

    // With explicit test dnsLookupFn stub, real local socket is opened and aborted at timeoutMs
    const t0 = Date.now();
    await expect(
      safeExternalFetch(new URL(`http://127.0.0.1:${addr.port}/slow`), {
        timeoutMs: 150,
        dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      })
    ).rejects.toThrow();
    const elapsed = Date.now() - t0;
    expect(elapsed).toBeGreaterThanOrEqual(120);
    expect(elapsed).toBeLessThan(750);
  });

  it('aborts hung post-mutation Safe Mode verification via AbortSignal and preserves rollback scheduler', async () => {
    const mock = new MockRouterOsServer({ identity: 'hang-verify-01' });
    await mock.start();
    closables.push(mock);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'hang-verify-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(
      inv.getRouter('hang-verify-01'),
      inv.getCredentials('hang-verify-01')
    );
    closables.push({ close: () => client.close() });

    const plan = await prepareRollbackPlan(client, {
      rosPath: 'ip/dns/set',
      httpMethod: 'POST',
      payload: { servers: '8.8.8.8' },
      shortId: 'hangver1',
    });

    // Replace client.get for system/identity to inspect real AbortSignal propagation
    let signalAborted = false;
    const origGet = client.get.bind(client);
    client.get = async <T = unknown>(
      menuPath: string,
      tier?: 'standard' | 'diagnostic',
      signal?: AbortSignal
    ): Promise<T> => {
      if (menuPath === 'system/identity') {
        return await new Promise<never>((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            signalAborted = true;
            reject(new Error('Verification request aborted by Safe Mode timeout'));
          });
        });
      }
      return origGet<T>(menuPath, tier, signal);
    };

    const t0 = Date.now();
    await expect(
      executeSafeModeMutation(client, {
        httpMethod: 'POST',
        plan,
        shortId: 'hangver1',
        safemodeSeconds: 10,
        maxVerifyTimeoutMs: 160,
      })
    ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
    const elapsed = Date.now() - t0;
    expect(elapsed).toBeLessThan(700);
    expect(signalAborted).toBe(true);
    expect(mock.state.tables['system/scheduler']).toHaveLength(1);
  });
});
