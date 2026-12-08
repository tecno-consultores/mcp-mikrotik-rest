// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  createMikrotikRuntimeBundle,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import {
  OtlpConfigError,
  OtlpSpanRecorder,
  validateOtlpEndpoint,
} from '../../src/utils/otlpExporter.js';
import { startOtlpHttpCollector } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

function collectAllSpanAttributeKeys(batches: readonly Record<string, unknown>[]): Set<string> {
  const keys = new Set<string>();
  for (const batch of batches) {
    const resourceSpans = (batch.resourceSpans as Array<Record<string, unknown>>) ?? [];
    for (const rs of resourceSpans) {
      const scopeSpans = (rs.scopeSpans as Array<Record<string, unknown>>) ?? [];
      for (const ss of scopeSpans) {
        const spans = (ss.spans as Array<Record<string, unknown>>) ?? [];
        for (const span of spans) {
          const attrs = (span.attributes as Array<{ key?: string }>) ?? [];
          for (const attr of attrs) {
            if (typeof attr.key === 'string') {
              keys.add(attr.key);
            }
          }
        }
      }
    }
  }
  return keys;
}

describe('Task 5: OTLP Real HTTP Collector Multi-Batch Drain, Periodic Timer, Headers, SSRF & Live Attributes', () => {
  const closables: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
  });

  it('drains 200 queued spans across 4 HTTP batches during shutdown, honors custom MCP_OTLP_HEADERS, and deduplicates double span.end()', async () => {
    const collector = await startOtlpHttpCollector({ delayMs: 10, statusCode: 200 });
    closables.push(collector);

    const env: NodeJS.ProcessEnv = {
      MCP_OTLP_ENDPOINT: collector.url,
      MCP_OTLP_HEADERS: 'x-otlp-token=fake-otlp-hdr-123456,x-tenant=noc-core',
    };
    const cfg = parseRuntimeEnv(env);
    expect(cfg.otlpHeaders).toEqual({
      'x-otlp-token': 'fake-otlp-hdr-123456',
      'x-tenant': 'noc-core',
    });

    const recorder = new OtlpSpanRecorder({
      endpoint: collector.url,
      maxBatchSize: 64,
      maxQueueSize: 256,
      autoFlushThreshold: 500,
      flushIntervalMs: 60_000,
      ...(cfg.otlpHeaders !== undefined ? { headers: cfg.otlpHeaders } : {}),
    });

    // Idempotent span.end() + all-zero traceId/parentSpanId rejection
    const s = recorder.startSpan('idempotent.test');
    const first = s.end({ status: 'ok' });
    const second = s.end({ status: 'ok' });
    expect(first).not.toBeNull();
    expect(second).toBeNull();

    const zeroSpan = recorder.recordSpan({
      name: 'zero.ids',
      startTimeMs: Date.now() - 5,
      endTimeMs: Date.now(),
      traceId: '0'.repeat(32),
      parentSpanId: '0'.repeat(16),
    });
    expect(zeroSpan?.traceId).not.toBe('0'.repeat(32));
    expect(zeroSpan?.parentSpanId).toBeUndefined();

    // Queue 198 more spans (total 200) -> shutdown() must drain ALL 4 batches (64+64+64+8)
    for (let i = 0; i < 198; i += 1) {
      recorder.recordSpan({
        name: `span.${i}`,
        startTimeMs: Date.now() - 1,
        endTimeMs: Date.now(),
      });
    }
    expect(recorder.getStats().queuedSpans).toBe(200);

    // Kick off an in-flight flush immediately before shutdown() to test inFlightFlush awaiting
    const concurrentFlush = recorder.flush();
    await recorder.shutdown();
    await concurrentFlush;

    expect(recorder.getStats().queuedSpans).toBe(0);
    expect(recorder.getStats().exportedSpans).toBe(200);
    expect(collector.batches.length).toBe(4);
    expect(collector.headersSeen[0]?.['x-otlp-token']).toBe('fake-otlp-hdr-123456');
    expect(collector.headersSeen[0]?.['x-tenant']).toBe('noc-core');
  });

  it('exports spans via periodic .unref() timer, aborts on collector timeout, and blocks private HTTPS SSRF endpoints', async () => {
    // SSRF checks on private/link-local HTTPS IPs vs explicit loopback
    expect(() => validateOtlpEndpoint('https://10.0.0.5/v1/traces')).toThrow(OtlpConfigError);
    expect(() => validateOtlpEndpoint('https://169.254.169.254/latest/meta-data')).toThrow(
      OtlpConfigError
    );
    expect(() => validateOtlpEndpoint('https://192.168.1.10/v1/traces')).toThrow(OtlpConfigError);
    expect(() => validateOtlpEndpoint('https://[fc00::1]/v1/traces')).toThrow(OtlpConfigError);
    expect(() => validateOtlpEndpoint('https://[fe80::1]/v1/traces')).toThrow(OtlpConfigError);
    expect(validateOtlpEndpoint('http://127.0.0.1:4318/v1/traces')).toBe(
      'http://127.0.0.1:4318/v1/traces'
    );
    expect(validateOtlpEndpoint('https://otlp.isp.example/v1/traces')).toBe(
      'https://otlp.isp.example/v1/traces'
    );

    // Periodic timer export without hitting autoFlushThreshold
    const fastCollector = await startOtlpHttpCollector({ statusCode: 200 });
    closables.push(fastCollector);
    const periodic = new OtlpSpanRecorder({
      endpoint: fastCollector.url,
      autoFlushThreshold: 100,
      flushIntervalMs: 80,
    });
    periodic.recordSpan({ name: 'timer.span', startTimeMs: Date.now() - 1, endTimeMs: Date.now() });
    await new Promise((r) => setTimeout(r, 220));
    expect(fastCollector.batches.length).toBeGreaterThanOrEqual(1);
    expect(periodic.getStats().exportedSpans).toBe(1);
    await periodic.shutdown();

    // Hanging collector timeout
    const slowCollector = await startOtlpHttpCollector({ delayMs: 800, statusCode: 200 });
    closables.push(slowCollector);
    const timeoutRecorder = new OtlpSpanRecorder({
      endpoint: slowCollector.url,
      timeoutMs: 150,
      flushIntervalMs: 60_000,
    });
    timeoutRecorder.recordSpan({
      name: 'timeout.span',
      startTimeMs: Date.now() - 1,
      endTimeMs: Date.now(),
    });
    const t0 = Date.now();
    const ok = await timeoutRecorder.flush();
    expect(ok).toBe(false);
    expect(Date.now() - t0).toBeLessThan(650);
    expect(timeoutRecorder.getStats().exportFailures).toBe(1);
    await timeoutRecorder.shutdown();
  });

  it('populates all 8 previously orphaned OTLP attributes in live spans captured by real collector', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    const collector = await startOtlpHttpCollector({ statusCode: 200 });
    closables.push(collector);

    const token = 'fake-otlp-live-bearer-token-0123456789abcdef';
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-otlp',
      MIKROTIK_ROLE: 'EDGE_BGP',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32',
      MCP_OTLP_ENDPOINT: collector.url,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push({ close: () => bundle.close() });
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(srv);

    const headers = {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };

    // 1. Plan mutation via HTTP (triggers HTTP server span + RouterOS client span)
    const planHttp = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-otlp',
            ros_path: 'ip/dns/set',
            http_method: 'POST',
            payload: { servers: '1.1.1.1,9.9.9.9' },
            justification: 'OTLP attribute coverage check',
          },
        },
      }),
    });
    expect(planHttp.status).toBe(200);
    const planJson = (await planHttp.json()) as {
      result: { structuredContent: { proposal_id: string; confirmation_code: string } };
    };

    // 2. Apply planned Safe Mode mutation via HTTP (triggers Safe Mode span with steps & circuit state)
    const applyHttp = await fetch(`http://127.0.0.1:${srv.port}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'mikrotik_apply_planned_change',
          arguments: {
            proposal_id: planJson.result.structuredContent.proposal_id,
            confirmation_code: planJson.result.structuredContent.confirmation_code,
            safemode_seconds: 60,
          },
        },
      }),
    });
    expect(applyHttp.status).toBe(200);

    await bundle.otlpRecorder.shutdown();
    const seenKeys = collectAllSpanAttributeKeys(collector.batches);
    for (const requiredKey of [
      'mikrotik.router.role',
      'mikrotik.http.method',
      'mikrotik.http.status',
      'mikrotik.rest.path',
      'mikrotik.safe_mode.steps',
      'mikrotik.circuit.state',
      'http.method',
      'http.status_code',
    ]) {
      expect(seenKeys.has(requiredKey)).toBe(true);
    }
  });
});
