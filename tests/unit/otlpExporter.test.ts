// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { REDACTED_VALUE } from '../../src/security/redactor.js';
import {
  OTLP_ALLOWED_ATTRIBUTE_KEYS,
  OtlpConfigError,
  OtlpSpanRecorder,
  validateOtlpEndpoint,
} from '../../src/utils/otlpExporter.js';

describe('utils/otlpExporter endpoint validation and no-op mode', () => {
  it('allows only HTTPS or loopback HTTP endpoints without userinfo', () => {
    expect(validateOtlpEndpoint('https://otel.isp.example/v1/traces')).toBe(
      'https://otel.isp.example/v1/traces'
    );
    expect(validateOtlpEndpoint('http://127.0.0.1:4318/v1/traces')).toBe(
      'http://127.0.0.1:4318/v1/traces'
    );
    expect(validateOtlpEndpoint('HTTP://LOCALHOST:4318/v1/traces')).toBe(
      'http://localhost:4318/v1/traces'
    );
    const ipv6Loopback = 'http://[::1]:4318/v1/traces';
    expect(validateOtlpEndpoint(ipv6Loopback)).toBe(ipv6Loopback);

    const invalidEndpoints = [
      '',
      '   ',
      'https://otel.isp.example/v1/traces\n',
      'not-a-valid-url',
      'https://user:secret@otel.isp.example/v1/traces',
      'https://:secret@otel.isp.example/v1/traces',
      'http://user@127.0.0.1:4318/v1/traces',
      'http://10.0.0.10:4318/v1/traces',
      'http://0.0.0.0:4318/v1/traces',
      'http://127.0.0.1.evil.example/v1/traces',
      'http://otel.isp.example/v1/traces',
      'ftp://127.0.0.1:4318/v1/traces',
      'file:///etc/passwd',
    ];
    for (const candidate of invalidEndpoints) {
      expect(() => validateOtlpEndpoint(candidate)).toThrow(OtlpConfigError);
    }
  });

  it('operates strictly as a no-op when disabled', async () => {
    let fetchCalls = 0;
    const fetchFn: typeof fetch = async () => {
      fetchCalls += 1;
      return new Response(null, { status: 200 });
    };

    const disabled = new OtlpSpanRecorder({ endpoint: '   ', fetchFn });
    expect(disabled.enabled).toBe(false);
    expect(disabled.endpoint).toBeUndefined();
    const nlEndpoint = { endpoint: 'https://otel.isp.example/v1/traces\n', fetchFn };
    expect(() => new OtlpSpanRecorder(nlEndpoint)).toThrow(OtlpConfigError);
    expect(
      disabled.recordSpan({
        name: 'mcp.tool.call',
        startTimeMs: 1_000,
        endTimeMs: 1_050,
      })
    ).toBeNull();
    expect(disabled.startSpan('mcp.tool.call').end({ status: 'ok' })).toBeNull();
    expect(await disabled.flush()).toBe(true);
    await disabled.shutdown();
    expect(fetchCalls).toBe(0);
    expect(disabled.getStats()).toEqual({
      enabled: false,
      queuedSpans: 0,
      exportedSpans: 0,
      droppedSpans: 0,
      exportFailures: 0,
    });
  });
});

describe('utils/otlpExporter allowlist, redaction, bounded queue, and async flush', () => {
  it('enforces allowlist, primitive encoding, and zero-secret redaction', async () => {
    const capturedBodies: string[] = [];
    const fetchFn: typeof fetch = async (input, init) => {
      expect(input).toBe('http://127.0.0.1:4318/v1/traces');
      expect(init?.method).toBe('POST');
      expect(init?.redirect).toBe('error');
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      capturedBodies.push(bodyStr);
      return new Response('ok', { status: 200 });
    };

    const recorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      serviceName: 'mcp-mikrotik-rest',
      serviceVersion: '1.3.0',
      autoFlushThreshold: 100,
      fetchFn,
    });

    const validTraceId = 'A'.repeat(32);
    const validParentSpanId = 'B'.repeat(16);
    const longValue = 'x'.repeat(400);

    const span = recorder.recordSpan({
      name: 'mcp.tool.call Bearer supersecrettoken99',
      kind: 'server',
      startTimeMs: 1_700_000_000_000,
      endTimeMs: 1_700_000_000_025,
      status: 'error',
      statusMessage: 'Failed auth password="MySecretPassword123"',
      traceId: validTraceId,
      parentSpanId: validParentSpanId,
      attributes: {
        'mcp.tool.name': 'mikrotik_query_readonly',
        'mikrotik.router_id': longValue,
        'mikrotik.http.status': 503,
        'http.status_code': 200.5,
        'mcp.outcome': true,
        'mikrotik.rest.path': 'https://admin:hunter2@10.0.0.1/rest/system/identity',
        'mcp.error.code': Number.NaN,
        'mcp.method': { nested: 'dropped' },
        password: 'must-never-appear-password',
        authorization: 'Bearer must-never-appear-bearer',
        'custom.unlisted': 'must-be-dropped',
      },
    });

    expect(OTLP_ALLOWED_ATTRIBUTE_KEYS.has('mcp.tool.name')).toBe(true);
    expect(OTLP_ALLOWED_ATTRIBUTE_KEYS.has('password')).toBe(false);
    expect(span).not.toBeNull();
    expect(span?.traceId).toBe('a'.repeat(32));
    expect(span?.parentSpanId).toBe('b'.repeat(16));
    expect(span?.kind).toBe(2);
    expect(span?.name).not.toContain('supersecrettoken99');
    expect(span?.name).toContain(REDACTED_VALUE);
    expect(span?.status.code).toBe(2);
    expect(span?.status.message).not.toContain('MySecretPassword123');
    expect(span?.status.message).toContain(REDACTED_VALUE);

    const attrsByKey = new Map(span!.attributes.map((kv) => [kv.key, kv.value]));
    expect(attrsByKey.get('mcp.tool.name')).toEqual({ stringValue: 'mikrotik_query_readonly' });
    expect(attrsByKey.get('mikrotik.http.status')).toEqual({ intValue: '503' });
    expect(attrsByKey.get('http.status_code')).toEqual({ doubleValue: 200.5 });
    expect(attrsByKey.get('mcp.outcome')).toEqual({ boolValue: true });
    const routerIdAttr = attrsByKey.get('mikrotik.router_id') as { stringValue: string };
    expect(routerIdAttr.stringValue.length).toBe(256);
    const restPathAttr = attrsByKey.get('mikrotik.rest.path') as { stringValue: string };
    expect(restPathAttr.stringValue).not.toContain('hunter2');
    expect(attrsByKey.has('password')).toBe(false);
    expect(attrsByKey.has('authorization')).toBe(false);
    expect(attrsByKey.has('custom.unlisted')).toBe(false);
    expect(attrsByKey.has('mcp.error.code')).toBe(false);
    expect(attrsByKey.has('mcp.method')).toBe(false);

    // Fallback span defaults: blank name, invalid traceId/parentSpanId, non-finite timestamps
    const fallbackSpan = recorder.recordSpan({
      name: '   ',
      startTimeMs: Number.NaN,
      endTimeMs: -50,
      traceId: 'not-hex',
      parentSpanId: 'short',
    });
    expect(fallbackSpan?.name).toBe('mcp.span');
    expect(fallbackSpan?.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(fallbackSpan?.parentSpanId).toBeUndefined();
    expect(fallbackSpan?.startTimeUnixNano).toBe('0');
    expect(fallbackSpan?.endTimeUnixNano).toBe('0');
    expect(fallbackSpan?.status).toEqual({ code: 0 });

    expect(await recorder.flush()).toBe(true);
    expect(capturedBodies).toHaveLength(1);
    const bodyText = capturedBodies[0]!;
    expect(bodyText).not.toContain('supersecrettoken99');
    expect(bodyText).not.toContain('MySecretPassword123');
    expect(bodyText).not.toContain('hunter2');
    expect(bodyText).not.toContain('must-never-appear');
    expect(bodyText).not.toContain('must-be-dropped');

    const decoded = JSON.parse(bodyText);
    expect(decoded.resourceSpans).toHaveLength(1);
    expect(decoded.resourceSpans[0].scopeSpans[0].spans).toHaveLength(2);
    expect(recorder.getStats()).toEqual({
      enabled: true,
      queuedSpans: 0,
      exportedSpans: 2,
      droppedSpans: 0,
      exportFailures: 0,
    });
  });

  it('caps queue with FIFO eviction, batches exports, and isolates export failures', async () => {
    const exportedNames: string[] = [];
    const fetchOk: typeof fetch = async (_url, init) => {
      const bodyStr = typeof init?.body === 'string' ? init.body : '{}';
      const parsed = JSON.parse(bodyStr);
      const spans = parsed.resourceSpans[0].scopeSpans[0].spans as { name: string }[];
      for (const s of spans) {
        exportedNames.push(s.name);
      }
      return new Response(null, { status: 204 });
    };

    const bounded = new OtlpSpanRecorder({
      endpoint: 'https://otel.isp.example/v1/traces',
      maxQueueSize: 3,
      maxBatchSize: 2,
      autoFlushThreshold: 10,
      timeoutMs: 0,
      fetchFn: fetchOk,
    });

    for (let i = 1; i <= 5; i += 1) {
      bounded.recordSpan({
        name: `span-${i}`,
        startTimeMs: 1_000 + i,
        endTimeMs: 1_010 + i,
        status: 'ok',
      });
    }
    expect(bounded.getStats().droppedSpans).toBe(2);
    expect(bounded.getStats().queuedSpans).toBe(3);

    expect(await bounded.flush()).toBe(true);
    expect(exportedNames).toEqual(['span-3', 'span-4']);
    expect(bounded.getStats().queuedSpans).toBe(1);

    await bounded.shutdown();
    expect(exportedNames).toEqual(['span-3', 'span-4', 'span-5']);
    expect(bounded.getStats().queuedSpans).toBe(0);
    expect(bounded.getStats().exportedSpans).toBe(3);

    // Non-2xx response & network rejection never throw
    const fetch500: typeof fetch = async () => new Response('down', { status: 500 });
    const failingHttp = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      autoFlushThreshold: 10,
      fetchFn: fetch500,
    });
    const active = failingHttp.startSpan('mcp.http.post', { 'mcp.transport': 'http' }, 'server');
    const ended = active.end({
      status: 'ok',
      attributes: { 'http.status_code': 200 },
    });
    expect(ended?.kind).toBe(2);
    expect(failingHttp.startSpan('mcp.default.end').end()?.kind).toBe(1);
    expect(await failingHttp.flush()).toBe(false);
    expect(failingHttp.getStats().exportFailures).toBe(1);
    expect(failingHttp.getStats().exportedSpans).toBe(0);

    const fetchReject: typeof fetch = async () => {
      throw new Error('ECONNREFUSED');
    };
    const rejecting = new OtlpSpanRecorder({
      endpoint: 'http://localhost:4318/v1/traces',
      autoFlushThreshold: 1,
      fetchFn: fetchReject,
    });
    // Triggers non-blocking background auto-flush without throwing
    rejecting.recordSpan({
      name: 'mcp.auto',
      kind: 'client',
      startTimeMs: 2_000,
      endTimeMs: 2_010,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(rejecting.getStats().exportFailures).toBe(1);

    // Concurrent flush guard returns immediately without double-sending
    let releaseFetch!: () => void;
    let inflightCalls = 0;
    const slowFetch: typeof fetch = async () => {
      inflightCalls += 1;
      await new Promise<void>((resolve) => {
        releaseFetch = resolve;
      });
      return new Response(null, { status: 200 });
    };
    const concurrent = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      autoFlushThreshold: 10,
      fetchFn: slowFetch,
    });
    concurrent.recordSpan({ name: 's1', startTimeMs: 1, endTimeMs: 2 });
    const firstFlush = concurrent.flush();
    expect(await concurrent.flush()).toBe(true);
    releaseFetch();
    expect(await firstFlush).toBe(true);
    expect(inflightCalls).toBe(1);
  });
});
