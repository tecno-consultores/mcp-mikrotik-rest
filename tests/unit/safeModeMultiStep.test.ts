// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  CANONICAL_SINGLETON_MENUS,
  MikrotikRestClient,
  MikrotikRestError,
} from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import {
  DESTRUCTIVE_MUTATION_DENYLIST,
  FORBIDDEN_SCRIPT_PAYLOAD_ATTRS,
  ORDERED_CHAIN_MENUS,
  READONLY_MENU_ATTRS,
  READONLY_RUNTIME_ATTRS,
  SafeModeError,
  assertValidVerifyPingTarget,
  buildLifoRollbackScript,
  executeMultiStepSafeMode,
  executeSafeModeMutation,
  normalizeRouterOsId,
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
    mock.forcedDelayByPath.clear();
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
      expect(segments[0]).toContain('-s10\\\\]"');
      expect(segments[9]).toContain('-s01\\\\]"');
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
      const idxStep1 = multiPlan.combinedRollbackScript.indexOf('mcp-sm:tx3step1-s01\\\\]');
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
      expect(onEvent).toContain(':do { :if ([:len [/ip/firewall/filter find .id="*2"]] = 0)');
      expect(onEvent).toContain('/ip/firewall/filter add ');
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

      // 4. Singleton rollback via /set (never /unset) + bare-flag DELETE compensation + disarm failure after full compensation
      mock.state.tables['ip/route'] = [
        { '.id': '*BA1', 'dst-address': '198.51.100.0/24', blackhole: 'true' },
      ];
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
      const reqStartBh = mock.requests.length;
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
      const bhReqs = mock.requests.slice(reqStartBh);
      expect(bhReqs.some((r) => r.path === 'ip/dns/unset')).toBe(false);
      expect(
        bhReqs.some(
          (r) => r.path === 'ip/dns/set' && (r.body as Record<string, unknown>).vrf === ''
        )
      ).toBe(true);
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

  it('Task 4 Review Focus #1: preserves exact ascending firewall order and zero duplicates on partial multi-DELETE failure with lowercase hex IDs', async () => {
    const client = makeClient();
    try {
      const seedChain = () => [
        { '.id': '*1', chain: 'input', action: 'accept', comment: 'r-1-established' },
        { '.id': '*2A', chain: 'input', action: 'accept', comment: 'r-2A-accept' },
        { '.id': '*2B', chain: 'input', action: 'drop', comment: 'r-2B-drop' },
        { '.id': '*2C', chain: 'input', action: 'log', comment: 'r-2C-log' },
        { '.id': '*4', chain: 'input', action: 'drop', comment: 'r-4-tail' },
      ];

      expect(normalizeRouterOsId('*2a')).toBe('*2A');

      // Case A: 3-step lowercase DELETE (*2a, *2b, *2c) -> step 2 fails with HTTP 500 -> scheduler fires
      mock.state.tables['ip/firewall/filter'] = seedChain();
      const planA = await prepareMultiStepRollbackPlan(client, {
        shortId: 'rf1casea',
        steps: [
          { rosPath: 'ip/firewall/filter/*2a', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2b', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2c', httpMethod: 'DELETE', payload: {} },
        ],
      });
      expect(planA.steps[0]?.target.itemId).toBe('*2A');
      expect(planA.steps[1]?.target.itemId).toBe('*2B');
      expect(planA.steps[2]?.target.itemId).toBe('*2C');

      mock.forcedStatusByPath.set('ip/firewall/filter/*2B', 500);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: planA.steps.map((plan) => ({ httpMethod: 'DELETE' as const, plan })),
          combinedRollbackScript: planA.combinedRollbackScript,
          shortId: 'rf1casea',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
      mock.forcedStatusByPath.clear();

      expect(mock.triggerDueSchedulers()).toBe(1);
      expect(mock.state.tables['ip/firewall/filter'].map((r) => r.comment)).toEqual([
        'r-1-established',
        'r-2A-accept',
        'r-2B-drop',
        'r-2C-log',
        'r-4-tail',
      ]);

      // Case B: Full 3-step blackout (all 3 deleted, verify fails) -> scheduler restores exact ascending order
      mock.state.tables['ip/firewall/filter'] = seedChain();
      const planB = await prepareMultiStepRollbackPlan(client, {
        shortId: 'rf1caseb',
        steps: [
          { rosPath: 'ip/firewall/filter/*2a', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2b', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2c', httpMethod: 'DELETE', payload: {} },
        ],
      });
      mock.simulateBlackoutOnPath = 'system/identity';
      await expect(
        executeMultiStepSafeMode(client, {
          steps: planB.steps.map((plan) => ({ httpMethod: 'DELETE' as const, plan })),
          combinedRollbackScript: planB.combinedRollbackScript,
          shortId: 'rf1caseb',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });
      mock.simulateBlackoutOnPath = null;

      expect(mock.triggerDueSchedulers()).toBe(1);
      expect(mock.state.tables['ip/firewall/filter'].map((r) => r.comment)).toEqual([
        'r-1-established',
        'r-2A-accept',
        'r-2B-drop',
        'r-2C-log',
        'r-4-tail',
      ]);

      // Case C: Step 2 fails with 400 -> REST compensation restores *2A before *2B; disarm fails (500) -> scheduler fires with 0 duplicates
      mock.state.tables['ip/firewall/filter'] = seedChain();
      const planC = await prepareMultiStepRollbackPlan(client, {
        shortId: 'rf1casec',
        steps: [
          { rosPath: 'ip/firewall/filter/*2a', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2b', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2c', httpMethod: 'DELETE', payload: {} },
        ],
      });
      mock.forcedStatusByPath.set('ip/firewall/filter/*2B', 400);
      mock.customPostHandlers.set('system/scheduler/add', (body) => {
        mock.state.tables['system/scheduler']!.push({ '.id': '*FC1', ...body });
        return { ret: '*FC1' };
      });
      mock.forcedStatusByPath.set('system/scheduler/*FC1', 500);
      await expect(
        executeMultiStepSafeMode(client, {
          steps: planC.steps.map((plan) => ({ httpMethod: 'DELETE' as const, plan })),
          combinedRollbackScript: planC.combinedRollbackScript,
          shortId: 'rf1casec',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_DISARM_FAILED' });
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();

      expect(mock.triggerDueSchedulers()).toBe(1);
      expect(mock.state.tables['ip/firewall/filter'].map((r) => r.comment)).toEqual([
        'r-1-established',
        'r-2A-accept',
        'r-2B-drop',
        'r-2C-log',
        'r-4-tail',
      ]);
    } finally {
      await client.close();
    }
  });

  it('Task 4: blocks secret denylist menus pre-GET, blocks script attrs, avoids singleton /unset, preserves ppp local-address, maps 404 disarm & 500 policy', async () => {
    const client = makeClient();
    try {
      // 1. Denylist blocks snmp/community, container/envs, ip/ipsec/key BEFORE GET
      for (const blockedMenu of ['snmp/community', 'container/envs', 'ip/ipsec/key']) {
        expect(DESTRUCTIVE_MUTATION_DENYLIST).toContain(blockedMenu);
        const beforeCount = mock.requests.length;
        await expect(
          prepareRollbackPlan(client, {
            rosPath: `${blockedMenu}/*1`,
            httpMethod: 'PATCH',
            payload: { comment: 'x' },
            shortId: 'deny0001',
          })
        ).rejects.toMatchObject({ code: 'DESTRUCTIVE_PATH_BLOCKED' });
        expect(mock.requests.length).toBe(beforeCount);
      }

      // 2. FORBIDDEN_SCRIPT_PAYLOAD_ATTRS: tool/netwatch allows host/timeout (redacting existing up-script), blocks up-script in payload
      expect(FORBIDDEN_SCRIPT_PAYLOAD_ATTRS.has('up-script')).toBe(true);
      expect(FORBIDDEN_SCRIPT_PAYLOAD_ATTRS.has('on-event')).toBe(true);
      mock.state.tables['tool/netwatch'] = [
        {
          '.id': '*A1',
          host: '1.1.1.1',
          timeout: '1s',
          'up-script': ':log info "existing-secret-script"',
        },
      ];
      const okNetwatch = await prepareRollbackPlan(client, {
        rosPath: 'tool/netwatch/*A1',
        httpMethod: 'PATCH',
        payload: { timeout: '2s' },
        shortId: 'netw0001',
      });
      expect(okNetwatch.beforeState?.['up-script']).toBe('[REDACTED]');
      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'tool/netwatch/*A1',
          httpMethod: 'PATCH',
          payload: { 'up-script': '/system reboot' },
          shortId: 'netw0002',
        })
      ).rejects.toMatchObject({ code: 'SCRIPT_ATTRIBUTE_BLOCKED' });

      // 3. Expanded CANONICAL_SINGLETON_MENUS & ip/dns rollback emits set key="" (NEVER /unset)
      for (const s of [
        'ip/proxy',
        'ip/socks',
        'tool/romon',
        'tool/bandwidth-server',
        'ip/neighbor/discovery-settings',
        'ip/ssh',
        'user/settings',
        'container/config',
        'interface/wifi/capsman',
      ]) {
        expect(CANONICAL_SINGLETON_MENUS.has(s)).toBe(true);
      }
      const dnsPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/dns/set',
        httpMethod: 'POST',
        payload: { vrf: 'main' },
        shortId: 'dns00001',
      });
      expect(dnsPlan.rollbackScript).toContain('/ip/dns set ');
      expect(dnsPlan.rollbackScript).toContain('vrf=""');
      expect(dnsPlan.rollbackScript).not.toContain('/unset');

      // 4. local-address & connect moved from global READONLY_RUNTIME_ATTRS to route-scoped READONLY_MENU_ATTRS
      expect(READONLY_RUNTIME_ATTRS.has('local-address')).toBe(false);
      expect(READONLY_RUNTIME_ATTRS.has('connect')).toBe(false);
      expect(READONLY_MENU_ATTRS['ip/route']?.has('local-address')).toBe(true);
      expect(READONLY_MENU_ATTRS['ipv6/route']?.has('connect')).toBe(true);
      mock.state.tables['ppp/secret'] = [
        {
          '.id': '*B1',
          name: 'cust-static',
          'local-address': '100.64.0.1',
          'remote-address': '100.64.0.10',
        },
      ];
      const pppDel = await prepareRollbackPlan(client, {
        rosPath: 'ppp/secret/*B1',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'ppp00001',
      });
      expect(pppDel.rollbackScript).toContain('local-address="100.64.0.1"');

      // 5. Post-expiry 404 on scheduler disarm throws SAFE_MODE_ALREADY_REVERTED
      mock.customPostHandlers.set('system/scheduler/add', () => ({ ret: '*E1' }));
      mock.forcedStatusByPath.set('system/scheduler/*E1', 404);
      const quickPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/dns/set',
        httpMethod: 'POST',
        payload: { servers: '1.1.1.1' },
        shortId: 'exp00001',
      });
      await expect(
        executeSafeModeMutation(client, {
          httpMethod: 'POST',
          plan: quickPlan,
          shortId: 'exp00001',
          safemodeSeconds: 15,
        })
      ).rejects.toMatchObject({ code: 'SAFE_MODE_ALREADY_REVERTED' });
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();

      // 6. RouterOS HTTP 500 std failure: not allowed (9) -> INSUFFICIENT_POLICY, non-tripping breaker & ConsoleSchemaInspector fallback + TTL
      mock.setSimulatedPolicyDeniedPaths(['console/inspect']);
      for (let i = 0; i < 5; i += 1) {
        await expect(
          client.postCommand('console/inspect', { request: 'syntax', path: 'ip,dns' })
        ).rejects.toMatchObject({ code: 'INSUFFICIENT_POLICY', status: 500 });
      }
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');
      expect(client.getCircuitSnapshot().consecutiveFailures).toBe(0);

      let nowMs = 1_000_000;
      const inspector = new ConsoleSchemaInspector({ ttlMs: 3_600_000, now: () => nowMs });
      const degraded = await inspector.inspectMenu(client, 'ip/dns', '7.24.1');
      expect(degraded.source).toBe('static_compatibility_dictionary');
      // Still cached within 1h
      const reqsBeforeCacheHit = mock.requests.length;
      await inspector.inspectMenu(client, 'ip/dns', '7.24.1');
      expect(mock.requests.length).toBe(reqsBeforeCacheHit);
      // Expired after > 1h -> re-queries
      nowMs += 3_600_001;
      await inspector.inspectMenu(client, 'ip/dns', '7.24.1');
      expect(mock.requests.length).toBeGreaterThan(reqsBeforeCacheHit);
      mock.setSimulatedPolicyDeniedPaths([]);
    } finally {
      await client.close();
    }
  });

  it('compensates ip/service via PATCH and 2-rule tail DELETE via place-before', async () => {
    const client = makeClient();
    try {
      // (a) ip/service has no /unset in RouterOS v7 -> active REST compensation uses empty PATCH
      mock.state.tables['ip/service'] = [
        { '.id': '*8', name: 'winbox', disabled: 'true', port: '8291', address: '' },
      ];
      const svcPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'ipsvc001',
        steps: [
          {
            rosPath: 'ip/service/*8',
            httpMethod: 'PATCH',
            payload: { 'available-from': '10.10.0.0/24' },
          },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Trigger 400' },
          },
        ],
      });
      mock.forcedStatusByPath.set('ip/service/unset', 400);
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 400);
      const reqStartSvc = mock.requests.length;

      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'PATCH', plan: svcPlan.steps[0]! },
            { httpMethod: 'PATCH', plan: svcPlan.steps[1]! },
          ],
          combinedRollbackScript: svcPlan.combinedRollbackScript,
          shortId: 'ipsvc001',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_MULTI_STEP_COMPENSATED',
        details: { failed_step_index: 1, compensated_steps: 1, scheduler_disarmed: true },
      });

      const svcReqs = mock.requests.slice(reqStartSvc);
      expect(svcReqs.some((r) => r.path === 'ip/service/unset')).toBe(false);
      expect(
        svcReqs.some(
          (r) =>
            r.method === 'PATCH' &&
            r.path === 'ip/service/*8' &&
            (r.body as Record<string, unknown>)['available-from'] === ''
        )
      ).toBe(true);
      expect(mock.state.tables['ip/service'][0]?.['available-from']).toBe('');
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
      mock.forcedStatusByPath.clear();

      // (b) 2-rule tail-chain [*1, *2] multi-DELETE where step 2 fails 400 restores *1 before *2
      mock.state.tables['ip/firewall/filter'] = [
        { '.id': '*1', chain: 'input', action: 'accept', comment: 'tail-first' },
        { '.id': '*2', chain: 'input', action: 'drop', comment: 'tail-second' },
      ];
      const tailPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'taildel1',
        steps: [
          { rosPath: 'ip/firewall/filter/*1', httpMethod: 'DELETE', payload: {} },
          { rosPath: 'ip/firewall/filter/*2', httpMethod: 'DELETE', payload: {} },
        ],
      });
      expect(tailPlan.steps[0]?.placeBeforeId).toBeUndefined();
      expect(tailPlan.steps[0]?.candidatePlaceBeforeIds).toEqual(['*2']);

      mock.forcedStatusByPath.set('ip/firewall/filter/*2', 400);
      const reqStartTail = mock.requests.length;

      await expect(
        executeMultiStepSafeMode(client, {
          steps: tailPlan.steps.map((plan) => ({ httpMethod: 'DELETE' as const, plan })),
          combinedRollbackScript: tailPlan.combinedRollbackScript,
          shortId: 'taildel1',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_MULTI_STEP_COMPENSATED',
        details: { failed_step_index: 1, compensated_steps: 1, scheduler_disarmed: true },
      });

      const tailReqs = mock.requests.slice(reqStartTail);
      const addReq = tailReqs.find((r) => r.path === 'ip/firewall/filter/add');
      expect(addReq).toBeDefined();
      expect((addReq?.body as Record<string, unknown>)['place-before']).toBe('*2');
      expect(mock.state.tables['ip/firewall/filter'].map((r) => r.comment)).toEqual([
        'tail-first',
        'tail-second',
      ]);
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);
    } finally {
      await client.close();
    }
  });

  it('keeps narrowed rollback scheduler in true LIFO order, preserves interface/vlan arp-timeout, guards prototype menuPath, and codes TIMEOUT', async () => {
    const client = makeClient();
    try {
      // 1. Narrowed rollback scheduler after partial REST compensation must remain in true LIFO order ([step 2, step 0])
      mock.state.tables['ip/firewall/address-list'] = [];
      const partialPlan = await prepareMultiStepRollbackPlan(client, {
        shortId: 'lifo0001',
        steps: [
          {
            rosPath: 'ip/firewall/address-list/add',
            httpMethod: 'POST',
            payload: { list: 'LIFO_A', address: '198.51.100.10' },
          },
          {
            rosPath: 'ip/dns/set',
            httpMethod: 'POST',
            payload: { servers: '8.8.8.8' },
          },
          {
            rosPath: 'ip/firewall/address-list/add',
            httpMethod: 'POST',
            payload: { list: 'LIFO_B', address: '198.51.100.20' },
          },
          {
            rosPath: 'ip/firewall/filter/*1',
            httpMethod: 'PATCH',
            payload: { comment: 'Trigger 400' },
          },
        ],
      });
      mock.customPostHandlers.set('ip/firewall/address-list/add', () => ({}));
      mock.forcedStatusByPath.set('ip/firewall/filter/*1', 400);
      const reqStartLifo = mock.requests.length;

      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: partialPlan.steps[0]! },
            { httpMethod: 'POST', plan: partialPlan.steps[1]! },
            { httpMethod: 'POST', plan: partialPlan.steps[2]! },
            { httpMethod: 'PATCH', plan: partialPlan.steps[3]! },
          ],
          combinedRollbackScript: partialPlan.combinedRollbackScript,
          shortId: 'lifo0001',
          safemodeSeconds: 60,
        })
      ).rejects.toMatchObject({
        name: 'SafeModeError',
        code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        details: { compensated_steps: 1, scheduler_disarmed: false },
      });

      const schedPatch = mock.requests
        .slice(reqStartLifo)
        .find((r) => r.method === 'PATCH' && r.path.startsWith('system/scheduler/'));
      expect(schedPatch).toBeDefined();
      const onEvent = String((schedPatch?.body as Record<string, unknown>)['on-event']);
      const idxStep2 = onEvent.indexOf('mcp-sm:lifo0001-s03');
      const idxStep0 = onEvent.indexOf('mcp-sm:lifo0001-s01');
      expect(idxStep2).toBeGreaterThan(-1);
      expect(idxStep0).toBeGreaterThan(idxStep2);
      expect(onEvent).not.toContain('/ip/dns set');
      mock.forcedStatusByPath.clear();
      mock.customPostHandlers.clear();
      mock.state.tables['system/scheduler'] = [];

      // 2. interface/vlan DELETE rollback preserves writable arp-timeout while still excluding mac-address & running
      expect(READONLY_MENU_ATTRS['interface/vlan']?.has('arp-timeout')).toBe(false);
      expect(READONLY_MENU_ATTRS['interface/vlan']?.has('running')).toBe(false);
      expect(READONLY_MENU_ATTRS['interface/vlan']?.has('mac-address')).toBe(true);
      mock.state.tables['interface/vlan'] = [
        {
          '.id': '*A1',
          name: 'vlan100',
          'vlan-id': '100',
          interface: 'bridge-lan',
          'arp-timeout': '1m',
          'mac-address': 'AA:BB:CC:DD:EE:FF',
          running: 'true',
        },
      ];
      const vlanDel = await prepareRollbackPlan(client, {
        rosPath: 'interface/vlan/*A1',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'vlan0001',
      });
      expect(vlanDel.rollbackScript).toContain('arp-timeout="1m"');
      expect(vlanDel.rollbackScript).not.toContain('mac-address=');
      expect(vlanDel.rollbackScript).not.toContain('running=');

      // 3. Prototype property menuPath='constructor' does not throw TypeError in safeMode or consoleInspect
      Object.defineProperty(mock.state.tables, 'constructor', {
        value: [{ '.id': '*C1', name: 'ctor-item', comment: 'original' }],
        enumerable: true,
        writable: true,
        configurable: true,
      });
      const ctorDel = await prepareRollbackPlan(client, {
        rosPath: 'constructor/*C1',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'ctor0001',
      });
      expect(ctorDel.rollbackScript).toContain('/constructor add ');
      const ctorPatch = await prepareRollbackPlan(client, {
        rosPath: 'constructor/*C1',
        httpMethod: 'PATCH',
        payload: { comment: 'updated' },
        shortId: 'ctor0002',
      });
      expect(ctorPatch.rollbackScript).toContain('/constructor set ');

      mock.customPostHandlers.set('console/inspect', (body) =>
        body.request === 'syntax' ? [{ type: 'arg', name: 'comment' }] : []
      );
      const inspector = new ConsoleSchemaInspector();
      const ctorValidation = await inspector.validateMutationPayload(
        client,
        'constructor',
        { unknown_attr: 'x' },
        '7.24.1'
      );
      expect(ctorValidation.valid).toBe(false);
      expect(ctorValidation.unknownKeys).toEqual(['unknown_attr']);
      mock.customPostHandlers.clear();

      // 4. Safe Mode verification timeout aborts with coded TIMEOUT MikrotikRestError (not CLIENT_DISCONNECTED)
      const timeoutPlan = await prepareRollbackPlan(client, {
        rosPath: 'ip/dns/set',
        httpMethod: 'POST',
        payload: { servers: '1.1.1.1' },
        shortId: 'tmout001',
      });
      const getSpy = vi.spyOn(client, 'get');
      mock.forcedDelayByPath.set('system/identity', 350);
      try {
        await expect(
          executeSafeModeMutation(client, {
            httpMethod: 'POST',
            plan: timeoutPlan,
            shortId: 'tmout001',
            safemodeSeconds: 15,
            maxVerifyTimeoutMs: 50,
          })
        ).rejects.toMatchObject({
          name: 'SafeModeError',
          code: 'SAFE_MODE_ROLLBACK_TRIGGERED',
        });
        const identityCall = getSpy.mock.calls.find((call) => call[0] === 'system/identity');
        const capturedSignal = identityCall?.[2];
        expect(capturedSignal?.aborted).toBe(true);
        expect(capturedSignal?.reason).toBeInstanceOf(MikrotikRestError);
        expect(capturedSignal?.reason).toMatchObject({
          code: 'TIMEOUT',
          routerId: 'sm-multi-01',
        });
        await new Promise((r) => setTimeout(r, 20));
        expect(client.getCircuitSnapshot().consecutiveFailures).toBeGreaterThanOrEqual(1);
      } finally {
        getSpy.mockRestore();
        mock.forcedDelayByPath.clear();
        mock.state.tables['system/scheduler'] = [];
      }
    } finally {
      await client.close();
    }
  });
});
