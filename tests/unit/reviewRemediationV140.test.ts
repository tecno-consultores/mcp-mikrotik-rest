// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { renderL2TopologyWidgetHtml } from '../../src/mcp/uiWidgets.js';
import { MikrotikRestClient, runWithRequestAbortSignal } from '../../src/mikrotik/client.js';
import {
  escapeRouterOsCliValue,
  executeMultiStepSafeMode,
  prepareRollbackPlan,
} from '../../src/mikrotik/safeMode.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { startSlowTlsServer } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Whole-Branch Review Remediation Suite (v1.4.0)', () => {
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
  });

  it('Important #1 & Minor #3: guards single/non-ordered DELETE rollbacks with :if idempotency and serializes primitive arrays', async () => {
    const mock = new MockRouterOsServer({ identity: 'rev-sm-01' });
    mock.state.tables['ip/firewall/filter'] = [
      { '.id': '*1', chain: 'input', action: 'accept', comment: 'r-top' },
      { '.id': '*2', chain: 'input', action: 'drop', comment: 'r-mid-unique' },
      { '.id': '*3', chain: 'input', action: 'drop', comment: 'r-bot' },
    ];
    mock.state.tables['ip/firewall/address-list'] = [
      { '.id': '*10', list: 'BLOCK', address: '198.51.100.7', comment: 'block-entry' },
    ];
    await mock.start();
    closables.push(mock);

    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'rev-sm',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('rev-sm'), inv.getCredentials('rev-sm'));
    closables.push(client);

    // Single ordered-chain DELETE -> guarded by BOTH .id and unique comment
    const orderedDel = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/filter/*2',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'rev00001',
    });
    expect(orderedDel.rollbackScript).toContain(
      ':if ([:len [/ip/firewall/filter find .id="*2"]] = 0)'
    );
    expect(orderedDel.rollbackScript).toContain('find comment="r-mid-unique"');
    expect(orderedDel.rollbackScript).toContain('/ip/firewall/filter add ');
    expect(orderedDel.rollbackScript).toContain('place-before=*3');

    // Non-ordered table DELETE -> guarded by .id check (prevents duplicate entry on re-run)
    const nonOrderedDel = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/address-list/*10',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'rev00002',
    });
    expect(nonOrderedDel.rollbackScript).toContain(
      ':if ([:len [/ip/firewall/address-list find .id="*10"]] = 0)'
    );
    expect(nonOrderedDel.rollbackScript).toContain('/ip/firewall/address-list add ');

    // Primitive array serialization in escapeRouterOsCliValue & system/logging topics[]
    expect(escapeRouterOsCliValue(['critical', 'error', 1, true])).toBe('critical,error,1,true');
    expect(() => escapeRouterOsCliValue({ nested: 'bad' })).toThrow(
      /CLI_INJECTION_BLOCKED|primitive/
    );
    expect(() => escapeRouterOsCliValue([{ nested: 'bad' }])).toThrow(
      /CLI_INJECTION_BLOCKED|primitive/
    );

    const logRuleArray = await prepareRollbackPlan(client, {
      rosPath: 'system/logging',
      httpMethod: 'PUT',
      payload: { action: 'siem-1', topics: ['critical', 'error'] },
      shortId: 'rev00003',
    });
    expect(logRuleArray.rollbackScript).toContain(
      '/system/logging remove [find prefix~"mcp-sm:rev00003"]'
    );
  });

  it('Important #3: propagates AbortController signal to in-flight MikrotikRestClient calls on MCP_HTTP_REQUEST_TIMEOUT_MS 504', async () => {
    const slowTls = await startSlowTlsServer({ hangPhase: 'headers', delayMs: 3000 });
    closables.push(slowTls);

    const token = 'fake-review-http-timeout-token-0123456789abcdef';
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: `https://${slowTls.host}:${slowTls.port}`,
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-slow-router-password-012345',
      MIKROTIK_ROUTER_ID: 'rev-http',
      MIKROTIK_TLS_FINGERPRINT_SHA256: slowTls.fingerprintSha256,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
      MCP_HTTP_REQUEST_TIMEOUT_MS: '200',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env, { readOnly: true, httpPort: 0 }), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const client = bundle.ctx.clients.getClient('rev-http');
    const origGet = client.get.bind(client);
    let capturedRouterCallAborted = false;
    const abortObserved = new Promise<void>((resolve) => {
      vi.spyOn(client, 'get').mockImplementation(async (restPath, options) => {
        try {
          return await origGet(restPath, options);
        } catch (err) {
          const code = (err as { code?: string })?.code;
          if (code === 'MCP_HTTP_REQUEST_TIMEOUT') {
            capturedRouterCallAborted = true;
            resolve();
          }
          throw err;
        }
      });
    });

    const started = await startStatelessHttpMcpServer(bundle, 0);
    closables.push({
      close: async () => {
        await started.close();
        await bundle.close();
      },
    });

    const t0 = Date.now();
    const res = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'rev-http' } },
      }),
    });
    const elapsedMs = Date.now() - t0;
    expect(res.status).toBe(504);
    expect(elapsedMs).toBeLessThan(1500);
    await Promise.race([abortObserved, new Promise((r) => setTimeout(r, 500))]);
    expect(capturedRouterCallAborted).toBe(true);

    // Direct composition test on a fresh client: runWithRequestAbortSignal composes with explicit AbortSignal
    const freshClient = new MikrotikRestClient(
      inv.getRouter('rev-http'),
      inv.getCredentials('rev-http')
    );
    closables.push(freshClient);
    const outerAc = new AbortController();
    const innerAc = new AbortController();
    outerAc.abort(Object.assign(new Error('outer-aborted'), { code: 'OUTER_ABORT' }));
    await expect(
      runWithRequestAbortSignal(outerAc.signal, () =>
        freshClient.get('system/identity', 'standard', innerAc.signal)
      )
    ).rejects.toMatchObject({ code: 'OUTER_ABORT' });
  });

  it('Minor #4: avoids duplicate identity aliasing in uiWidgets SVG and honors tight maxVerifyTimeoutMs ping budget', async () => {
    const html = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 2,
      nodes: [
        {
          router_id: 'r-west',
          identity: 'MikroTik',
          poe_supported: false,
          edges: [
            {
              source_router_id: 'r-west',
              local_interface: 'ether1',
              neighbor_identity: 'MikroTik',
              neighbor_address: '10.0.0.2',
              neighbor_mac: 'AA:BB:CC:00:00:02',
              neighbor_board: 'RB5009',
              poe_powered: false,
              poe_power_w: null,
            },
          ],
        },
        {
          router_id: 'r-east',
          identity: 'MikroTik',
          poe_supported: false,
          edges: [],
        },
      ],
    });
    // Because 'MikroTik' is duplicated across r-west and r-east, it must NOT alias to r-west/r-east and suppress the edge
    expect(html).toContain('<path ');
    expect(html).toContain('data-node-box="ext:mikrotik"');
    expect(html).toContain('data-node-box="r-west"');
    expect(html).toContain('data-node-box="r-east"');

    // Tight maxVerifyTimeoutMs ping budget (120ms) aborts well below 500ms floor
    const mock = new MockRouterOsServer({ identity: 'rev-ping-01' });
    await mock.start();
    closables.push(mock);
    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'rev-ping',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(
      inv.getRouter('rev-ping'),
      inv.getCredentials('rev-ping')
    );
    closables.push(client);
    const origPost = client.postCommand.bind(client);
    vi.spyOn(client, 'postCommand').mockImplementation(async (restPath, body, tier, signal) => {
      if (restPath === 'ping') {
        return new Promise((_resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('slow-ping-never-aborted')), 1500);
          signal?.addEventListener(
            'abort',
            () => {
              clearTimeout(timer);
              reject(signal.reason instanceof Error ? signal.reason : new Error('aborted'));
            },
            { once: true }
          );
        });
      }
      return origPost(restPath, body, tier, signal);
    });
    const plan = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/address-list',
      httpMethod: 'PUT',
      payload: { list: 'LAB', address: '198.51.100.9' },
      shortId: 'rev00009',
    });
    const t0 = Date.now();
    await expect(
      executeMultiStepSafeMode(client, {
        shortId: 'rev00009',
        combinedRollbackScript: `:do { ${plan.rollbackScript} } on-error={}; /system/scheduler remove [find name="mcp-safemode-rev00009"]`,
        steps: [{ httpMethod: 'PUT', plan }],
        safemodeSeconds: 60,
        verifyPingTarget: '198.51.100.1',
        maxVerifyTimeoutMs: 120,
      })
    ).rejects.toThrow();
    expect(Date.now() - t0).toBeLessThan(450);
  });
});
