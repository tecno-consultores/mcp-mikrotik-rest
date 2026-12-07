// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  CircuitBreakerOpenError,
  DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
  DEFAULT_CIRCUIT_OPEN_DURATION_MS,
  RouterCircuitBreaker,
  isCircuitTrippingError,
} from '../../src/mikrotik/circuitBreaker.js';
import { MikrotikRestClient, MikrotikRestError } from '../../src/mikrotik/client.js';
import {
  ReadonlyGuardError,
  VOLATILE_READONLY_COUNTER_KEYS,
  assertReadonlyPathAllowed,
  stripVolatileReadonlyCounters,
} from '../../src/mikrotik/readonlyGuard.js';
import { ResponseTooLargeError } from '../../src/security/ssrfGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('RouterCircuitBreaker state machine & error classification', () => {
  it('validates constructor options and starts CLOSED with default thresholds', () => {
    expect(DEFAULT_CIRCUIT_FAILURE_THRESHOLD).toBe(3);
    expect(DEFAULT_CIRCUIT_OPEN_DURATION_MS).toBe(30_000);

    const def = new RouterCircuitBreaker();
    expect(def.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 0,
      openUntilMs: null,
    });
    def.beforeRequest();

    expect(() => new RouterCircuitBreaker({ failureThreshold: 0 })).toThrow(RangeError);
    expect(() => new RouterCircuitBreaker({ failureThreshold: 1.5 })).toThrow(RangeError);
    expect(() => new RouterCircuitBreaker({ openDurationMs: 0 })).toThrow(RangeError);
    expect(() => new RouterCircuitBreaker({ openDurationMs: -10 })).toThrow(RangeError);
  });

  it('transitions CLOSED -> OPEN (30s) -> HALF_OPEN single probe -> CLOSED / OPEN', () => {
    let nowMs = 1_000_000;
    const breaker = new RouterCircuitBreaker({
      routerId: 'edge-01',
      failureThreshold: 3,
      openDurationMs: 30_000,
      now: () => nowMs,
    });

    // Failures below threshold keep circuit CLOSED and success resets count
    breaker.recordFailure();
    breaker.recordFailure();
    expect(breaker.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 2,
      openUntilMs: null,
    });
    breaker.recordNonTrippingResponse();
    expect(breaker.getSnapshot().consecutiveFailures).toBe(2);
    breaker.recordSuccess();
    expect(breaker.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 0,
      openUntilMs: null,
    });

    // 3 consecutive failures open circuit for 30_000ms
    breaker.recordFailure(nowMs);
    breaker.recordFailure(nowMs + 10);
    breaker.recordFailure(nowMs + 20);
    const openUntil = nowMs + 20 + 30_000;
    expect(breaker.getSnapshot(nowMs + 100)).toEqual({
      state: 'OPEN',
      consecutiveFailures: 3,
      openUntilMs: openUntil,
    });

    // Fail fast while OPEN
    nowMs = openUntil - 1;
    expect(() => breaker.beforeRequest()).toThrow(CircuitBreakerOpenError);
    try {
      breaker.beforeRequest(openUntil - 500);
      expect.unreachable('Expected CircuitBreakerOpenError');
    } catch (err) {
      expect(err).toBeInstanceOf(CircuitBreakerOpenError);
      const cbErr = err as CircuitBreakerOpenError;
      expect(cbErr.code).toBe('CIRCUIT_OPEN');
      expect(cbErr.routerId).toBe('edge-01');
      expect(cbErr.openUntilMs).toBe(openUntil);
      expect(cbErr.retryAfterMs).toBe(500);
      expect(cbErr.message).toContain('Circuit breaker is OPEN');
    }

    // At openUntil: snapshot reports HALF_OPEN without consuming probe
    nowMs = openUntil;
    expect(breaker.getSnapshot()).toEqual({
      state: 'HALF_OPEN',
      consecutiveFailures: 3,
      openUntilMs: null,
    });

    // First beforeRequest enters HALF_OPEN and permits single probe
    breaker.beforeRequest();
    expect(breaker.getSnapshot()).toEqual({
      state: 'HALF_OPEN',
      consecutiveFailures: 3,
      openUntilMs: null,
    });

    // Second concurrent request while HALF_OPEN probe is in flight is rejected
    try {
      breaker.beforeRequest(openUntil + 5);
      expect.unreachable('Expected concurrent HALF_OPEN request to fail fast');
    } catch (err) {
      expect(err).toBeInstanceOf(CircuitBreakerOpenError);
      const cbErr = err as CircuitBreakerOpenError;
      expect(cbErr.code).toBe('CIRCUIT_OPEN');
      expect(cbErr.message).toContain('HALF_OPEN probe already in flight');
    }

    // Failed HALF_OPEN probe immediately re-opens circuit for another 30s
    breaker.recordFailure(openUntil + 100);
    expect(breaker.getSnapshot(openUntil + 100)).toEqual({
      state: 'OPEN',
      consecutiveFailures: 4,
      openUntilMs: openUntil + 30_100,
    });

    // Wait out second window -> HALF_OPEN -> probe succeeds -> CLOSED
    nowMs = openUntil + 30_100;
    breaker.beforeRequest();
    breaker.recordSuccess();
    expect(breaker.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 0,
      openUntilMs: null,
    });

    // HALF_OPEN probe receiving HTTP 4xx (non-tripping) also closes circuit
    breaker.recordFailure();
    breaker.recordFailure();
    breaker.recordFailure();
    nowMs += 30_000;
    breaker.beforeRequest();
    breaker.recordNonTrippingResponse();
    expect(breaker.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 0,
      openUntilMs: null,
    });

    // Manual reset clears OPEN state
    breaker.recordFailure();
    breaker.recordFailure();
    breaker.recordFailure();
    expect(breaker.getSnapshot().state).toBe('OPEN');
    breaker.reset();
    expect(breaker.getSnapshot()).toEqual({
      state: 'CLOSED',
      consecutiveFailures: 0,
      openUntilMs: null,
    });
  });

  it('classifies transport and 5xx errors as tripping while excluding 4xx and local errors', () => {
    expect(isCircuitTrippingError(null)).toBe(true);
    expect(isCircuitTrippingError('socket hang up')).toBe(true);
    expect(isCircuitTrippingError(new Error('ECONNREFUSED'))).toBe(true);
    expect(
      isCircuitTrippingError(
        new MikrotikRestError({ code: 'ETIMEDOUT', message: 'timeout', routerId: 'r1' })
      )
    ).toBe(true);
    expect(
      isCircuitTrippingError(
        new MikrotikRestError({
          code: 'ROUTEROS_HTTP_ERROR',
          status: 500,
          message: 'internal',
          routerId: 'r1',
        })
      )
    ).toBe(true);
    expect(
      isCircuitTrippingError(
        new MikrotikRestError({
          code: 'ROUTEROS_HTTP_ERROR',
          status: 503,
          message: 'unavailable',
          routerId: 'r1',
        })
      )
    ).toBe(true);

    // HTTP 4xx MUST NOT trip circuit
    for (const status of [400, 401, 403, 404, 408, 429]) {
      expect(
        isCircuitTrippingError(
          new MikrotikRestError({
            code: status === 403 ? 'INSUFFICIENT_POLICY' : 'ROUTEROS_HTTP_ERROR',
            status,
            message: `http ${status}`,
            routerId: 'r1',
          })
        )
      ).toBe(false);
    }

    // Local / non-transport errors MUST NOT trip circuit
    expect(isCircuitTrippingError(new ResponseTooLargeError(1024))).toBe(false);
    expect(
      isCircuitTrippingError(
        new MikrotikRestError({ code: 'INVALID_REST_PATH', message: 'bad', routerId: 'r1' })
      )
    ).toBe(false);
    expect(
      isCircuitTrippingError(
        new CircuitBreakerOpenError({ routerId: 'r1', openUntilMs: 2000, retryAfterMs: 1000 })
      )
    ).toBe(false);
  });
});

describe('MikrotikRestClient circuit breaker wiring & readonlyGuard compact helper', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'cb-edge-01' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeClient(
    circuitBreaker?: ConstructorParameters<typeof MikrotikRestClient>[3]
  ): MikrotikRestClient {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'cb-edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    return new MikrotikRestClient(
      inv.getRouter('cb-edge-01'),
      inv.getCredentials('cb-edge-01'),
      undefined,
      circuitBreaker
    );
  }

  it('never trips circuit on HTTP 4xx, oversized body, or invalid path, but trips and recovers on 5xx/transport', async () => {
    let fakeNow = 500_000;
    const client = makeClient({
      circuitBreaker: { failureThreshold: 3, openDurationMs: 30_000, now: () => fakeNow },
    });

    try {
      expect(client.getCircuitSnapshot()).toEqual({
        state: 'CLOSED',
        consecutiveFailures: 0,
        openUntilMs: null,
      });

      // 4xx responses never trip circuit
      mock.forcedStatusByPath.set('system/health', 403);
      for (let i = 0; i < 5; i += 1) {
        await expect(client.get('system/health')).rejects.toMatchObject({ status: 403 });
      }
      mock.forcedStatusByPath.set('system/health', 404);
      await expect(client.get('system/health')).rejects.toMatchObject({ status: 404 });
      mock.forcedStatusByPath.set('system/health', 400);
      await expect(client.get('system/health')).rejects.toMatchObject({ status: 400 });
      mock.forcedStatusByPath.clear();
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');
      expect(client.getCircuitSnapshot().consecutiveFailures).toBe(0);

      // Oversized response and invalid path do not trip circuit
      mock.oversizedResponsePath = 'system/resource';
      await expect(client.get('system/resource')).rejects.toThrow(ResponseTooLargeError);
      mock.oversizedResponsePath = null;
      await expect(client.get('bad\r\npath')).rejects.toMatchObject({ code: 'INVALID_REST_PATH' });
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');

      // 3 consecutive 500 failures trip circuit OPEN
      mock.forcedStatusByPath.set('system/identity', 500);
      await expect(client.get('system/identity')).rejects.toMatchObject({ status: 500 });
      await expect(client.get('system/identity')).rejects.toMatchObject({ status: 500 });
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');
      await expect(client.get('system/identity')).rejects.toMatchObject({ status: 500 });
      expect(client.getCircuitSnapshot()).toEqual({
        state: 'OPEN',
        consecutiveFailures: 3,
        openUntilMs: fakeNow + 30_000,
      });

      // While OPEN, client fails fast with ZERO network requests sent
      const reqCountBefore = mock.requests.length;
      await expect(client.get('system/identity')).rejects.toThrow(CircuitBreakerOpenError);
      expect(mock.requests.length).toBe(reqCountBefore);

      // Advance clock 30s -> HALF_OPEN single probe fails on 500 -> re-OPEN
      fakeNow += 30_000;
      expect(client.getCircuitSnapshot().state).toBe('HALF_OPEN');
      await expect(client.get('system/identity')).rejects.toMatchObject({ status: 500 });
      expect(client.getCircuitSnapshot().state).toBe('OPEN');

      // Advance clock another 30s, heal router -> HALF_OPEN single probe succeeds -> CLOSED
      mock.forcedStatusByPath.clear();
      fakeNow += 30_000;
      const identity = await client.get<Record<string, unknown>>('system/identity');
      expect(identity.name).toBe('cb-edge-01');
      expect(client.getCircuitSnapshot()).toEqual({
        state: 'CLOSED',
        consecutiveFailures: 0,
        openUntilMs: null,
      });
    } finally {
      mock.forcedStatusByPath.clear();
      mock.oversizedResponsePath = null;
      await client.close();
    }
  });

  it('supports injecting a prebuilt RouterCircuitBreaker and trips on transport blackout', async () => {
    let fakeNow = 900_000;
    const sharedBreaker = new RouterCircuitBreaker({
      routerId: 'cb-edge-01',
      failureThreshold: 2,
      openDurationMs: 30_000,
      now: () => fakeNow,
    });
    const client = makeClient({ circuitBreaker: sharedBreaker });

    try {
      mock.simulateBlackoutOnPath = 'system/identity';
      await expect(client.get('system/identity')).rejects.toThrow(MikrotikRestError);
      await expect(client.get('system/identity')).rejects.toThrow(MikrotikRestError);
      expect(client.getCircuitSnapshot().state).toBe('OPEN');

      // Advance 30s -> HALF_OPEN probe receives 404 (router reachable) -> CLOSED
      mock.simulateBlackoutOnPath = null;
      mock.forcedStatusByPath.set('system/health', 404);
      fakeNow += 30_000;
      await expect(client.get('system/health')).rejects.toMatchObject({ status: 404 });
      expect(client.getCircuitSnapshot().state).toBe('CLOSED');
    } finally {
      mock.simulateBlackoutOnPath = null;
      mock.forcedStatusByPath.clear();
      await client.close();
    }
  });

  it('keeps /console blocked in readonlyGuard and strips volatile counters without mutating inputs', () => {
    for (const blockedPath of ['console', '/console/inspect', 'system/console']) {
      try {
        assertReadonlyPathAllowed(blockedPath);
        expect.unreachable(`Expected ${blockedPath} to be blocked`);
      } catch (err) {
        expect(err).toBeInstanceOf(ReadonlyGuardError);
        expect((err as ReadonlyGuardError).code).toBe('DENYLISTED_PATH');
      }
    }

    expect(VOLATILE_READONLY_COUNTER_KEYS.has('bytes')).toBe(true);
    expect(VOLATILE_READONLY_COUNTER_KEYS.has('rx-byte')).toBe(true);
    expect(VOLATILE_READONLY_COUNTER_KEYS.has('.id')).toBe(false);

    const row1 = Object.freeze({
      '.id': '*1',
      name: 'ether1',
      disabled: 'false',
      running: 'true',
      comment: 'Uplink',
      bytes: '999999',
      packets: '12345',
      'rx-byte': '500000',
      'tx-byte': '499999',
      'fp-rx-packet': '4000',
      'rx-drop': '0',
      'last-link-up-time': '2026-12-06 10:00:00',
      'link-downs': '1',
      uptime: '2w3d',
    });
    const row2 = Object.freeze({
      '.id': '*2',
      chain: 'input',
      action: 'drop',
      'orig-packets': '100',
      'creation-time': '2026-12-06 12:00:00',
      'last-handshake': '5s',
    });
    const input = Object.freeze([row1, row2]);

    const stripped = stripVolatileReadonlyCounters(input);
    expect(stripped).toEqual([
      {
        '.id': '*1',
        name: 'ether1',
        disabled: 'false',
        running: 'true',
        comment: 'Uplink',
      },
      {
        '.id': '*2',
        chain: 'input',
        action: 'drop',
      },
    ]);
    // Input rows and array remain completely unmutated
    expect(row1.bytes).toBe('999999');
    expect(row2['orig-packets']).toBe('100');
    expect(stripped).not.toBe(input);
    expect(stripVolatileReadonlyCounters([])).toEqual([]);
  });
});
