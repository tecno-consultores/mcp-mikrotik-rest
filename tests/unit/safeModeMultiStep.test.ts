// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient, MikrotikRestError } from '../../src/mikrotik/client.js';
import {
  ORDERED_CHAIN_MENUS,
  SafeModeError,
  assertValidVerifyPingTarget,
  buildLifoRollbackScript,
  executeMultiStepSafeMode,
  executeSafeModeMutation,
  prepareMultiStepRollbackPlan,
  prepareRollbackPlan,
  wrapSafeModeRollbackStep,
  type BuiltRollbackPlan,
  type SafeModeStepInput,
} from '../../src/mikrotik/safeMode.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Safe Mode v1.3.0: Ordered DELETE place-before, Multi-Step LIFO, Compensation & Ping Probe', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'sm-multi-01.isp.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  beforeEach(() => {
    mock.forcedStatusByPath.clear();
    mock.customPostHandlers.clear();
    mock.simulateBlackoutOnPath = null;
    mock.state.tables['system/scheduler'] = [];
    mock.state.tables['ip/firewall/filter'] = [
      {
        '.id': '*1',
        chain: 'input',
        action: 'accept',
        'connection-state': 'established,related',
        disabled: 'false',
        comment: 'Allow established',
      },
      {
        '.id': '*2',
        chain: 'input',
        action: 'accept',
        protocol: 'tcp',
        'dst-port': '443',
        disabled: 'false',
        comment: 'Allow MGMT HTTPS',
      },
      {
        '.id': '*3',
        chain: 'input',
        action: 'drop',
        disabled: 'false',
        comment: 'Drop all input',
      },
    ];
    mock.state.tables['queue/simple'] = [
      { '.id': '*Q1', name: 'cust-1', target: '10.0.1.0/24', 'max-limit': '100M/100M' },
      { '.id': '*Q2', name: 'cust-2', target: '10.0.2.0/24', 'max-limit': '50M/50M' },
    ];
    mock.state.tables['routing/filter/rule'] = [
      { '.id': '*R1', chain: 'isp-in', rule: 'accept', disabled: 'false' },
    ];
    mock.state.singletons['ip/dns'] = {
      servers: '1.1.1.1,9.9.9.9',
      'allow-remote-requests': 'false',
    };
  });

  function makeClient(): MikrotikRestClient {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'sm-multi-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    return new MikrotikRestClient(inv.getRouter('sm-multi-01'), inv.getCredentials('sm-multi-01'));
  }

  it('exports ORDERED_CHAIN_MENUS and emits place-before=*NEXT_ID for non-last DELETE only', async () => {
    const expectedMenus = [
      'ip/firewall/filter',
      'ip/firewall/nat',
      'ip/firewall/mangle',
      'ip/firewall/raw',
      'ipv6/firewall/filter',
      'ipv6/firewall/nat',
      'ipv6/firewall/mangle',
      'ipv6/firewall/raw',
      'routing/filter/rule',
      'queue/simple',
    ];
    expect(ORDERED_CHAIN_MENUS.size).toBe(10);
    for (const menu of expectedMenus) {
      expect(ORDERED_CHAIN_MENUS.has(menu)).toBe(true);
    }

    const client = makeClient();
    try {
      // Middle rule *2 in [*1, *2, *3] -> captures *3
      const midDel = await prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/filter/*2',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'delmid01',
      });
      expect(midDel.placeBeforeId).toBe('*3');
      expect(midDel.rollbackScript).toContain('/ip/firewall/filter add ');
      expect(midDel.rollbackScript).toContain('place-before=*3');

      // Last rule *3 in [*1, *2, *3] -> omits place-before
      const lastDel = await prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/filter/*3',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'dellst01',
      });
      expect(lastDel.placeBeforeId).toBeUndefined();
      expect(lastDel.rollbackScript).toContain('/ip/firewall/filter add ');
      expect(lastDel.rollbackScript).not.toContain('place-before=');

      // queue/simple first rule -> captures *Q2 (non-hex *Q2 rejected by ROUTEROS_ID_RE!)
      // Use real hex IDs for queue/simple
      mock.state.tables['queue/simple'] = [
        { '.id': '*A1', name: 'cust-1', target: '10.0.1.0/24', 'max-limit': '100M/100M' },
        { '.id': '*A2', name: 'cust-2', target: '10.0.2.0/24', 'max-limit': '50M/50M' },
      ];
      const qDel = await prepareRollbackPlan(client, {
        rosPath: 'queue/simple/*A1',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'qdel0001',
      });
      expect(qDel.placeBeforeId).toBe('*A2');
      expect(qDel.rollbackScript).toContain('place-before=*A2');

      // Edge case: print returns empty rows -> safely omits place-before
      mock.customPostHandlers.set('ip/firewall/filter/print', () => []);
      const missingRowDel = await prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/filter/*2',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'delmis01',
      });
      expect(missingRowDel.placeBeforeId).toBeUndefined();
      expect(missingRowDel.rollbackScript).not.toContain('place-before=');
      mock.customPostHandlers.clear();

      // Batch deleting adjacent rules *2 and *3 skips *3 and targets surviving *4
      mock.state.tables['ip/firewall/filter']!.push({
        '.id': '*4',
        chain: 'input',
        action: 'log',
        disabled: 'false',
        comment: 'Tail log',
      });
      const adjBatch = await prepareMultiStepRollbackPlan(client, {
        shortId: 'adjdel01',
        steps: [
          { rosPath: 'ip/firewall/filter/*2', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*3', httpMethod: 'DELETE', payload: {} },
        ],
      });
      expect(adjBatch.steps[0]?.placeBeforeId).toBe('*4');
      expect(adjBatch.steps[1]?.placeBeforeId).toBe('*4');
    } finally {
      await client.close();
    }
  });

  it('validates 1..10 step bounds, wraps LIFO commands in :do {} on-error={}, and executes happy path with verifyPingTarget', async () => {
    const client = makeClient();
    try {
      // Reject 0 and 11 steps
      await expect(
        prepareMultiStepRollbackPlan(client, { steps: [], shortId: 'badcnt01' })
      ).rejects.toMatchObject({ name: 'SafeModeError', code: 'INVALID_MULTI_STEP_COUNT' });

      const elevenSteps: SafeModeStepInput[] = Array.from({ length: 11 }, (_, idx) => ({
        rosPath: 'ip/firewall/address-list',
        httpMethod: 'PUT',
        payload: { list: 'BULK', address: `198.51.100.${idx + 1}` },
      }));
      await expect(
        prepareMultiStepRollbackPlan(client, { steps: elevenSteps, shortId: 'badcnt02' })
      ).rejects.toMatchObject({ name: 'SafeModeError', code: 'INVALID_MULTI_STEP_COUNT' });

      // 10-step boundary succeeds (and handles max 32-char shortId truncation cleanly)
      const tenSteps = elevenSteps.slice(0, 10);
      const tenPlan = await prepareMultiStepRollbackPlan(client, {
        steps: tenSteps,
        shortId: 'a'.repeat(32),
      });
      expect(tenPlan.steps).toHaveLength(10);
      const segments = tenPlan.combinedRollbackScript.split('; ');
      expect(segments).toHaveLength(10);
      expect(segments[0]).toContain('-s10"');
      expect(segments[9]).toContain('-s1"');
      for (const seg of segments) {
        expect(seg.startsWith(':do { ')).toBe(true);
        expect(seg.endsWith(' } on-error={}')).toBe(true);
      }

      // 3-step mixed transaction (PUT + PATCH + DELETE) with IPv4 verifyPingTarget
      const multiPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'tx3step1',
        steps: [
          {
            rosPath: 'ip/firewall/address-list',
            httpMethod: 'PUT',
            payload: { list: 'ALLOW_NOC', address: '203.0.113.50', comment: 'NOC' },
          },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Allow established updated' },
          },
          {
            rosPath: 'ip/firewall/filter/*2',
            httpMethod: 'DELETE',
            payload: {},
          },
        ],
      });

      expect(multiPlan.combinedRollbackScript).toBe(buildLifoRollbackScript(multiPlan.steps));
      expect(wrapSafeModeRollbackStep('/ip/dns set servers="1.1.1.1"')).toBe(
        ':do { /ip/dns set servers="1.1.1.1" } on-error={}'
      );
      // Verify strict LIFO order: step 3 (add *2 place-before=*3) -> step 2 (patch *1) -> step 1 (remove marker)
      const idxStep3 = multiPlan.combinedRollbackScript.indexOf('place-before=*3');
      const idxStep2 = multiPlan.combinedRollbackScript.indexOf('Allow established');
      const idxStep1 = multiPlan.combinedRollbackScript.indexOf('mcp-sm:tx3step1-s1');
      expect(idxStep3).toBeGreaterThan(-1);
      expect(idxStep2).toBeGreaterThan(idxStep3);
      expect(idxStep1).toBeGreaterThan(idxStep2);

      const reqIdxBefore = mock.requests.length;
      const result = await executeMultiStepSafeMode(client, {
        steps: [
          { httpMethod: 'PUT', plan: multiPlan.steps[0]! },
          { httpMethod: 'PATCH', plan: multiPlan.steps[1]! },
          { httpMethod: 'DELETE', plan: multiPlan.steps[2]! },
        ],
        combinedRollbackScript: multiPlan.combinedRollbackScript,
        shortId: 'tx3step1',
        safemodeSeconds: 60,
        verifyPingTarget: '1.1.1.1',
      });

      expect(result.status).toBe('APPLIED_AND_VERIFIED');
      expect(result.steps_applied).toBe(3);
      expect(result.verify_ping_target).toBe('1.1.1.1');
      expect(result.ping_replies_received).toBe(2);
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);

      const recentReqs = mock.requests.slice(reqIdxBefore);
      const schedReq = recentReqs.find((r) => r.path === 'system/scheduler/add');
      const onEvent = String((schedReq?.body as Record<string, unknown>)['on-event']);
      const expectedTail = '; /system/scheduler remove [find name="mcp-safemode-tx3step1"]';
      expect(onEvent).toContain(':do { /ip/firewall/filter add ');
      expect(onEvent.endsWith(expectedTail)).toBe(true);
      const pingReq = recentReqs.find((r) => r.path === 'ping');
      expect(pingReq?.body).toEqual({ address: '1.1.1.1', count: '2' });

      // Empty rollback script rejected
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [{ httpMethod: 'PUT', plan: multiPlan.steps[0]! }],
          combinedRollbackScript: '   ',
          shortId: 'emptyrb1',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'EMPTY_ROLLBACK_SCRIPT' });
    } finally {
      await client.close();
    }
  });

  it('validates verifyPingTarget strictly (IPv4/IPv6) and keeps scheduler armed when ping probe fails', async () => {
    assertValidVerifyPingTarget('1.1.1.1');
    assertValidVerifyPingTarget('2001:db8::1');
    for (const invalid of [
      '',
      'example.com',
      '1.1.1.1/32',
      ' 1.1.1.1',
      '1.1.1.1 ',
      '1.1.1.1; /system reboot',
      '1.1.1.1\n',
      '[2001:db8::1]',
      'fe80::1%eth0',
      '999.999.999.999',
    ]) {
      expect(() => assertValidVerifyPingTarget(invalid)).toThrow(SafeModeError);
    }

    const client = makeClient();
    try {
      const singlePlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/dns/set',
        httpMethod: 'POST',
        payload: { servers: '8.8.8.8' },
        shortId: 'pingok01',
      });

      // Invalid ping target rejected BEFORE touching router
      const reqsBeforeInvalid = mock.requests.length;
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'POST',
          plan: singlePlan,
          shortId: 'pingok01',
          safemodeSeconds: 60,
          verifyPingTarget: 'not-an-ip.local',
        })
      ).rejects.toMatchObject({ code: 'INVALID_VERIFY_PING_TARGET' });
      expect(mock.requests.length).toBe(reqsBeforeInvalid);

      // Single-step with IPv6 verifyPingTarget where reply has received='1' without time field
      mock.customPostHandlers.set('ping', () => [
        { seq: '0', host: '2001:db8::1', received: '1', 'packet-loss': '0' },
        { seq: '1', host: '2001:db8::1', status: 'timeout', received: '0' },
        'non-object-noise',
      ]);
      const okSingle = await executeSafeModeMutation(client, {
        httpMethod: 'POST',
        plan: singlePlan,
        shortId: 'pingok01',
        safemodeSeconds: 60,
        verifyPingTarget: '2001:db8::1',
      });
      expect(okSingle.status).toBe('APPLIED_AND_VERIFIED');
      expect(okSingle.verify_ping_target).toBe('2001:db8::1');
      expect(okSingle.ping_replies_received).toBe(1);
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);

      // Ping receives 0 replies (all timeout) -> scheduler MUST stay armed!
      mock.customPostHandlers.set('ping', () => [
        { seq: '0', host: '1.1.1.1', status: 'timeout', sent: '1', received: '0' },
        { seq: '1', host: '1.1.1.1', status: 'timeout', sent: '2', received: '0' },
      ]);
      const mp = await prepareMultiStepRollbackPlan(client, {
        shortId: 'pingfl01',
        steps: [{ rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { servers: '1.1.1.1' } }],
      });
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [{ httpMethod: 'POST', plan: mp.steps[0]! }],
          combinedRollbackScript: mp.combinedRollbackScript,
          shortId: 'pingfl01',
          safemodeSeconds: 45,
          verifyPingTarget: '1.1.1.1',
        })
      ).rejects.toMatchObject({
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        details: { verify_ping_target: '1.1.1.1', ping_replies_received: 0 },
      });
      expect(mock.state.tables['system/scheduler']!.length).toBeGreaterThanOrEqual(1);
      mock.state.tables['system/scheduler'] = [];

      // Non-array ping response -> 0 replies -> scheduler preserved
      mock.customPostHandlers.set('ping', () => ({ unexpected: true }));
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [{ httpMethod: 'POST', plan: mp.steps[0]! }],
          combinedRollbackScript: mp.combinedRollbackScript,
          shortId: 'pingfl02',
          safemodeSeconds: 45,
          verifyPingTarget: '1.1.1.1',
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
      expect(mock.state.tables['system/scheduler'].length).toBeGreaterThanOrEqual(1);
      mock.state.tables['system/scheduler'] = [];
      mock.customPostHandlers.clear();

      // HTTP 500 on /rest/ping -> scheduler preserved
      mock.forcedStatusByPath.set('ping', 500);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [{ httpMethod: 'POST', plan: mp.steps[0]! }],
          combinedRollbackScript: mp.combinedRollbackScript,
          shortId: 'pingfl03',
          safemodeSeconds: 45,
          verifyPingTarget: '1.1.1.1',
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
      expect(mock.state.tables['system/scheduler'].length).toBeGreaterThanOrEqual(1);
    } finally {
      await client.close();
    }
  });

  it('actively compensates steps 1..K-1 in LIFO order on definitive 4xx and disarms scheduler only when all succeed', async () => {
    const client = makeClient();
    try {
      // 1. Step 1 itself gets HTTP 400 -> nothing to compensate, disarms scheduler and rethrows 400
      const plan1 = await prepareMultiStepRollbackPlan(client, {
        shortId: 'step1err',
        steps: [
          {
            rosPath: 'ip/firewall/address-list',
            httpMethod: 'PUT',
            payload: { list: 'A', address: '198.51.100.1' },
          },
          { rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { servers: '8.8.8.8' } },
        ],
      });
      mock.forcedStatusByPath.set('ip/firewall/address-list', 400);
      try {
        await executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'PUT', plan: plan1.steps[0]! },
            { httpMethod: 'POST', plan: plan1.steps[1]! },
          ],
          combinedRollbackScript: plan1.combinedRollbackScript,
          shortId: 'step1err',
          safemodeSeconds: 60,
        });
        expect.unreachable('Expected step 1 HTTP 400 to rethrow');
      } catch (err) {
        expect(err).toBeInstanceOf(MikrotikRestError);
        expect(err).toMatchObject({ status: 400 });
      }
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
      mock.forcedStatusByPath.clear();

      // 2. Steps 1..4 succeed (PUT create, PATCH update, POST singleton set + unset, DELETE ordered rule), Step 5 fails with 400
      mock.state.tables['ip/route'] = [{ '.id': '*B9', 'dst-address': '192.0.2.0/24' }];
      const unsetCalls: Record<string, unknown>[] = [];
      mock.customPostHandlers.set('ip/firewall/filter/unset', (body) => {
        unsetCalls.push(body);
        return [];
      });
      const plan5 = await prepareMultiStepRollbackPlan(client, {
        shortId: 'comp4001',
        steps: [
          {
            rosPath: 'ip/firewall/address-list',
            httpMethod: 'PUT',
            payload: { list: 'TEMP_COMP', address: '198.51.100.44' },
          },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Temp changed', 'log-prefix': 'ADDED_NEW' },
          },
          {
            rosPath: 'ip/route/*B9',
            httpMethod: 'PATCH',
            payload: { blackhole: 'true' },
          },
          {
            rosPath: 'ip/firewall/filter/*2',
            httpMethod: 'DELETE',
            payload: {},
          },
          {
            rosPath: 'ip/dns/set',
            httpMethod: 'POST',
            payload: { servers: '8.8.8.8' },
          },
        ],
      });
      mock.forcedStatusByPath.set('ip/dns/set', 400);
      const reqStart = mock.requests.length;

      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'PUT', plan: plan5.steps[0]! },
            { httpMethod: 'PATCH', plan: plan5.steps[1]! },
            { httpMethod: 'PATCH', plan: plan5.steps[2]! },
            { httpMethod: 'DELETE', plan: plan5.steps[3]! },
            { httpMethod: 'POST', plan: plan5.steps[4]! },
          ],
          combinedRollbackScript: plan5.combinedRollbackScript,
          shortId: 'comp4001',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_MULTI_STEP_COMPENSATED',
        details: {
          failed_step_index: 4,
          compensated_steps: 4,
          scheduler_disarmed: true,
        },
      });
      // Scheduler disarmed because all 4 compensations succeeded
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
      expect(unsetCalls).toEqual([{ '.id': '*1', 'value-name': 'log-prefix' }]);

      // Verify LIFO compensation sequence: re-add *2 with place-before=*3 -> route blackhole=false -> patch/unset *1 -> delete created address-list
      const afterStep5Fail = mock.requests.slice(reqStart);
      const failIdx = afterStep5Fail.findIndex((r) => r.path === 'ip/dns/set');
      const compReqs = afterStep5Fail.slice(failIdx + 1);
      expect(compReqs[0]?.path).toBe('ip/firewall/filter/add');
      expect((compReqs[0]?.body as Record<string, unknown>)['place-before']).toBe('*3');
      expect(compReqs[1]?.path).toBe('ip/route/*B9');
      expect(compReqs[1]?.body).toEqual({ blackhole: 'false' });
      expect(compReqs[2]?.path).toBe('ip/firewall/filter/*1');
      expect(compReqs[3]?.path).toBe('ip/firewall/filter/unset');
      expect(compReqs[4]?.method).toBe('DELETE');
      expect(compReqs[4]?.path).toMatch(/^ip\/firewall\/address-list\/\*/);
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();

      // 3. Singleton update compensation + create fallback via comment marker when add returns empty {}
      const singletonPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'compfb01',
        steps: [
          {
            rosPath: 'ip/firewall/address-list/add',
            httpMethod: 'POST',
            payload: { list: 'FB', address: '198.51.100.77' },
          },
          {
            rosPath: 'ip/dns/set',
            httpMethod: 'POST',
            payload: { servers: '4.2.2.1' },
          },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Trigger 400' },
          },
        ],
      });
      // Return {} from POST /add while inserting row into table so compensation uses comment-marker lookup
      mock.customPostHandlers.set('ip/firewall/address-list/add', (body) => {
        mock.state.tables['ip/firewall/address-list']!.push({ '.id': '*F77', ...body });
        return {};
      });
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 400);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: singletonPlan.steps[0]! },
            { httpMethod: 'POST', plan: singletonPlan.steps[1]! },
            { httpMethod: 'PATCH', plan: singletonPlan.steps[2]! },
          ],
          combinedRollbackScript: singletonPlan.combinedRollbackScript,
          shortId: 'compfb01',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_MULTI_STEP_COMPENSATED' });
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
      expect(mock.state.singletons['ip/dns']?.servers).toBe('1.1.1.1,9.9.9.9');
      const addressList = mock.state.tables['ip/firewall/address-list']!;
      expect(addressList.some((r) => r['.id'] === '*F77')).toBe(false);
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();

      // 4. Singleton unset + bare-flag DELETE compensation + disarm failure after full compensation
      mock.state.tables['ip/route'] = [
        { '.id': '*BA1', 'dst-address': '198.51.100.0/24', blackhole: 'true' },
      ];
      const dnsUnsets: Record<string, unknown>[] = [];
      const bhPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'bhcomp01',
        steps: [
          { rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { vrf: 'main' } },
          { rosPath: 'ip/route/*BA1', httpMethod: 'DELETE', payload: {} },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Trigger 400' },
          },
        ],
      });
      mock.customPostHandlers.set('ip/dns/unset', (body) => {
        dnsUnsets.push(body);
        return [];
      });
      mock.customPostHandlers.set('system/scheduler/add', () => ({ ret: '*F88' }));
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 400);
      mock.forcedStatusByPath.set('system/scheduler/*F88', 500);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: bhPlan.steps[0]! },
            { httpMethod: 'DELETE', plan: bhPlan.steps[1]! },
            { httpMethod: 'PATCH', plan: bhPlan.steps[2]! },
          ],
          combinedRollbackScript: bhPlan.combinedRollbackScript,
          shortId: 'bhcomp01',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_DISARM_FAILED' });
      expect(dnsUnsets).toEqual([{ 'value-name': 'vrf' }]);
    } finally {
      await client.close();
    }
  });

  it('preserves scheduler armed on incomplete REST compensation or non-4xx mid-batch failure', async () => {
    const client = makeClient();
    try {
      // 1. Step 1 creates entry via POST /add returning {}, row missing on lookup -> compensation fails -> scheduler KEPT armed!
      const incPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'incmp001',
        steps: [
          {
            rosPath: 'ip/firewall/address-list/add',
            httpMethod: 'POST',
            payload: { list: 'MISS', address: '198.51.100.88' },
          },
          {
            rosPath: 'ip/dns/set',
            httpMethod: 'POST',
            payload: { servers: '8.8.4.4' },
          },
        ],
      });
      mock.customPostHandlers.set('ip/firewall/address-list/add', () => ({}));
      mock.forcedStatusByPath.set('ip/dns/set', 400);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: incPlan.steps[0]! },
            { httpMethod: 'POST', plan: incPlan.steps[1]! },
          ],
          combinedRollbackScript: incPlan.combinedRollbackScript,
          shortId: 'incmp001',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        details: { scheduler_disarmed: false, compensated_steps: 0 },
      });
      expect(mock.state.tables['system/scheduler']!.length).toBeGreaterThanOrEqual(1);
      mock.state.tables['system/scheduler'] = [];
      mock.customPostHandlers.clear();
      mock.forcedStatusByPath.clear();

      // 2. Network/5xx failure on step 2 (not definitive 4xx) -> preserves scheduler untouched!
      const netPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'neterr01',
        steps: [
          { rosPath: 'ip/dns/set', httpMethod: 'POST', payload: { servers: '8.8.8.8' } },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Will 500' },
          },
        ],
      });
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 500);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: netPlan.steps[0]! },
            { httpMethod: 'PATCH', plan: netPlan.steps[1]! },
          ],
          combinedRollbackScript: netPlan.combinedRollbackScript,
          shortId: 'neterr01',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        details: { failed_step_index: 1, applied_steps_count: 1 },
      });
      expect(mock.state.tables['system/scheduler'].length).toBeGreaterThanOrEqual(1);
      mock.state.tables['system/scheduler'] = [];
      mock.forcedStatusByPath.clear();

      // 3. Tampered plans missing beforeState/comment marker fail compensation safely and preserve scheduler
      const tamperedUpdate: BuiltRollbackPlan = {
        target: {
          menuPath: 'ip/dns',
          effectiveOp: 'update',
          isSingleton: true,
          restPath: 'ip/dns/set',
        },
        beforeState: null,
        effectivePayload: { servers: '8.8.8.8' },
        rollbackScript: '/ip/dns set servers="1.1.1.1"',
      };
      const tamperedCreate: BuiltRollbackPlan = {
        target: {
          menuPath: 'ip/firewall/address-list',
          effectiveOp: 'create',
          isSingleton: false,
          restPath: 'ip/firewall/address-list/add',
        },
        beforeState: null,
        effectivePayload: { list: 'X', address: '198.51.100.1' },
        rollbackScript: '/ip/firewall/address-list remove [find list="X"]',
      };
      const tamperedDelete: BuiltRollbackPlan = {
        target: {
          menuPath: 'ip/firewall/filter',
          effectiveOp: 'delete',
          isSingleton: false,
          itemId: '*2',
          restPath: 'ip/firewall/filter/*2',
        },
        beforeState: null,
        effectivePayload: {},
        rollbackScript: '/ip/firewall/filter add chain="input" action="accept"',
      };
      const triggerPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/firewall/filter/*1',
        httpMethod: 'PATCH',
        payload: { comment: 'fail' },
        shortId: 'tamp0001',
      });
      mock.customPostHandlers.set('ip/firewall/address-list/add', () => 'primitive-res');
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 400);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: tamperedUpdate },
            { httpMethod: 'POST', plan: tamperedCreate },
            { httpMethod: 'DELETE', plan: tamperedDelete },
            { httpMethod: 'PATCH', plan: triggerPlan },
          ],
          combinedRollbackScript: ':do { /ip/dns set servers="1.1.1.1" } on-error={}',
          shortId: 'tamp0001',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        details: { scheduler_disarmed: false, compensated_steps: 0 },
      });
      expect(mock.state.tables['system/scheduler'].length).toBeGreaterThanOrEqual(1);
    } finally {
      await client.close();
    }
  });
});
