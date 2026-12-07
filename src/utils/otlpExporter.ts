// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import {
  hasControlCharacters,
  isSecretKey,
  redactSecrets,
  scrubSecretStrings,
} from '../security/redactor.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

export const OTLP_ALLOWED_ATTRIBUTE_KEYS: ReadonlySet<string> = new Set([
  'mcp.tool.name',
  'mcp.method',
  'mcp.transport',
  'mcp.outcome',
  'mcp.error.code',
  'mcp.principal.id',
  'mcp.principal.role',
  'mcp.principal.auth_method',
  'mcp.toolset.profile',
  'mikrotik.router_id',
  'mikrotik.router.role',
  'mikrotik.http.method',
  'mikrotik.http.status',
  'mikrotik.rest.path',
  'mikrotik.safe_mode.steps',
  'mikrotik.circuit.state',
  'http.method',
  'http.status_code',
  'service.name',
  'service.version',
]);

const OTLP_LOOPBACK_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', 'localhost', '[::1]']);
const HEX_ID_RE = /^[0-9a-f]+$/i;
const DEFAULT_MAX_QUEUE_SIZE = 256;
const DEFAULT_MAX_BATCH_SIZE = 64;
const DEFAULT_AUTO_FLUSH_THRESHOLD = 32;
const DEFAULT_TIMEOUT_MS = 3_000;
const MAX_ATTR_STRING_LEN = 256;

export type OtlpSpanStatus = 'unset' | 'ok' | 'error';
export type OtlpSpanKind = 'internal' | 'server' | 'client';

const STATUS_CODE_MAP: Readonly<Record<OtlpSpanStatus, number>> = {
  unset: 0,
  ok: 1,
  error: 2,
};

const KIND_CODE_MAP: Readonly<Record<OtlpSpanKind, number>> = {
  internal: 1,
  server: 2,
  client: 3,
};

export type OtlpAttributeValue =
  | { readonly stringValue: string }
  | { readonly boolValue: boolean }
  | { readonly intValue: string }
  | { readonly doubleValue: number };

export interface OtlpKeyValue {
  readonly key: string;
  readonly value: OtlpAttributeValue;
}

export interface OtlpSpanInput {
  readonly name: string;
  readonly kind?: OtlpSpanKind;
  readonly startTimeMs: number;
  readonly endTimeMs: number;
  readonly status?: OtlpSpanStatus;
  readonly statusMessage?: string;
  readonly attributes?: Readonly<Record<string, unknown>>;
  readonly traceId?: string;
  readonly parentSpanId?: string;
}

export interface RecordedOtlpSpan {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId?: string;
  readonly name: string;
  readonly kind: number;
  readonly startTimeUnixNano: string;
  readonly endTimeUnixNano: string;
  readonly attributes: readonly OtlpKeyValue[];
  readonly status: {
    readonly code: number;
    readonly message?: string;
  };
}

export interface ActiveOtlpSpanEndOptions {
  readonly status?: OtlpSpanStatus;
  readonly statusMessage?: string;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export interface ActiveOtlpSpan {
  end(options?: ActiveOtlpSpanEndOptions): RecordedOtlpSpan | null;
}

export interface OtlpRecorderOptions {
  readonly endpoint?: string;
  readonly serviceName?: string;
  readonly serviceVersion?: string;
  readonly maxQueueSize?: number;
  readonly maxBatchSize?: number;
  readonly autoFlushThreshold?: number;
  readonly timeoutMs?: number;
  readonly fetchFn?: typeof fetch;
}

export interface OtlpRecorderStats {
  readonly enabled: boolean;
  readonly queuedSpans: number;
  readonly exportedSpans: number;
  readonly droppedSpans: number;
  readonly exportFailures: number;
}

export class OtlpConfigError extends Error {
  readonly code = 'OTLP_CONFIG_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'OtlpConfigError';
  }
}

function optionalProp<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value !== undefined ? ({ [key]: value } as Partial<Record<K, V>>) : {};
}

function parseOtlpUrl(trimmed: string): URL {
  try {
    return new URL(trimmed);
  } catch {
    throw new OtlpConfigError(`Invalid MCP_OTLP_ENDPOINT URL: '${trimmed}'.`);
  }
}

function assertNoUrlUserinfo(parsed: URL): void {
  if (parsed.username !== '' || parsed.password !== '') {
    throw new OtlpConfigError('MCP_OTLP_ENDPOINT must not contain embedded userinfo credentials.');
  }
}

function isAllowedOtlpOrigin(parsed: URL): boolean {
  if (parsed.protocol === 'https:') {
    return true;
  }
  return parsed.protocol === 'http:' && OTLP_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
}

export function validateOtlpEndpoint(raw: string): string {
  const trimmed = raw.trim();
  if (hasControlCharacters(raw) || trimmed.length === 0) {
    throw new OtlpConfigError('MCP_OTLP_ENDPOINT must not be empty or have control characters.');
  }
  const parsed = parseOtlpUrl(trimmed);
  assertNoUrlUserinfo(parsed);
  if (!isAllowedOtlpOrigin(parsed)) {
    throw new OtlpConfigError(
      'MCP_OTLP_ENDPOINT must use HTTPS or loopback HTTP (127.0.0.1, localhost, [::1]).'
    );
  }
  return parsed.toString();
}

function clampPositiveInt(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isInteger(value) || value < 1) {
    return fallback;
  }
  return value;
}

function sanitizeString(raw: string): string {
  const scrubbed = scrubSecretStrings(raw).trim();
  return scrubbed.length > MAX_ATTR_STRING_LEN ? scrubbed.slice(0, MAX_ATTR_STRING_LEN) : scrubbed;
}

function encodeNumberAttribute(value: number): OtlpAttributeValue | null {
  if (!Number.isFinite(value)) {
    return null;
  }
  return Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value };
}

function encodePrimitiveAttribute(value: unknown): OtlpAttributeValue | null {
  if (typeof value === 'string') {
    return { stringValue: sanitizeString(value) };
  }
  if (typeof value === 'boolean') {
    return { boolValue: value };
  }
  if (typeof value === 'number') {
    return encodeNumberAttribute(value);
  }
  return null;
}

function isAllowedAttributeKey(key: string): boolean {
  return OTLP_ALLOWED_ATTRIBUTE_KEYS.has(key) && !isSecretKey(key);
}

function appendAllowedAttribute(output: OtlpKeyValue[], key: string, rawValue: unknown): void {
  if (!isAllowedAttributeKey(key)) {
    return;
  }
  const encoded = encodePrimitiveAttribute(rawValue);
  if (encoded) {
    output.push({ key, value: encoded });
  }
}

function sanitizeAttributes(
  attrs: Readonly<Record<string, unknown>> | undefined
): readonly OtlpKeyValue[] {
  if (!attrs) {
    return [];
  }
  const output: OtlpKeyValue[] = [];
  for (const [key, rawValue] of Object.entries(attrs)) {
    appendAllowedAttribute(output, key, rawValue);
  }
  return output;
}

function msToUnixNanoString(ms: number): string {
  const safeMs = Number.isFinite(ms) ? Math.max(0, Math.trunc(ms)) : 0;
  return (BigInt(safeMs) * 1_000_000n).toString();
}

function resolveTraceId(candidate: string | undefined): string {
  if (candidate && candidate.length === 32 && HEX_ID_RE.test(candidate)) {
    return candidate.toLowerCase();
  }
  return crypto.randomBytes(16).toString('hex');
}

function resolveOptionalParentSpanId(candidate: string | undefined): string | undefined {
  if (!candidate || candidate.length !== 16 || !HEX_ID_RE.test(candidate)) {
    return undefined;
  }
  return candidate.toLowerCase();
}

function buildStatusObject(
  status: OtlpSpanStatus | undefined,
  message: string | undefined
): { readonly code: number; readonly message?: string } {
  const code = STATUS_CODE_MAP[status ?? 'unset'];
  const cleanMessage = message ? sanitizeString(message) : undefined;
  return cleanMessage ? { code, message: cleanMessage } : { code };
}

function buildRecordedSpan(input: OtlpSpanInput): RecordedOtlpSpan {
  const parentSpanId = resolveOptionalParentSpanId(input.parentSpanId);
  const cleanName = sanitizeString(input.name);
  return {
    traceId: resolveTraceId(input.traceId),
    spanId: crypto.randomBytes(8).toString('hex'),
    ...optionalProp('parentSpanId', parentSpanId),
    name: cleanName.length > 0 ? cleanName : 'mcp.span',
    kind: KIND_CODE_MAP[input.kind ?? 'internal'],
    startTimeUnixNano: msToUnixNanoString(input.startTimeMs),
    endTimeUnixNano: msToUnixNanoString(input.endTimeMs),
    attributes: sanitizeAttributes(input.attributes),
    status: buildStatusObject(input.status, input.statusMessage),
  };
}

function buildOtlpExportPayload(
  serviceName: string,
  serviceVersion: string,
  spans: readonly RecordedOtlpSpan[]
): Record<string, unknown> {
  return redactSecrets({
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: 'service.name', value: { stringValue: sanitizeString(serviceName) } },
            { key: 'service.version', value: { stringValue: sanitizeString(serviceVersion) } },
          ],
        },
        scopeSpans: [
          {
            scope: {
              name: sanitizeString(serviceName),
              version: sanitizeString(serviceVersion),
            },
            spans,
          },
        ],
      },
    ],
  });
}

async function postOtlpBatch(params: {
  readonly endpoint: string;
  readonly body: string;
  readonly timeoutMs: number;
  readonly fetchFn: typeof fetch;
}): Promise<boolean> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);
  try {
    const response = await params.fetchFn(params.endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: controller.signal,
      headers: { 'content-type': 'application/json' },
      body: params.body,
    });
    if (response.body) {
      await response.body.cancel().catch(() => undefined);
    }
    return response.ok;
  } finally {
    clearTimeout(timer);
  }
}

interface RecorderLimits {
  readonly maxQueueSize: number;
  readonly maxBatchSize: number;
  readonly autoFlushThreshold: number;
  readonly timeoutMs: number;
}

function resolveRecorderLimits(options: OtlpRecorderOptions): RecorderLimits {
  const maxQueueSize = clampPositiveInt(options.maxQueueSize, DEFAULT_MAX_QUEUE_SIZE);
  const maxBatchSize = clampPositiveInt(options.maxBatchSize, DEFAULT_MAX_BATCH_SIZE);
  const autoFlushThreshold = clampPositiveInt(
    options.autoFlushThreshold,
    DEFAULT_AUTO_FLUSH_THRESHOLD
  );
  const timeoutMs = clampPositiveInt(options.timeoutMs, DEFAULT_TIMEOUT_MS);
  return { maxQueueSize, maxBatchSize, autoFlushThreshold, timeoutMs };
}

function resolveOptionalEndpoint(raw: string | undefined): string | undefined {
  if (raw === undefined || (!hasControlCharacters(raw) && raw.trim().length === 0)) {
    return undefined;
  }
  return validateOtlpEndpoint(raw);
}

function mergeSpanAttributes(
  initial: Readonly<Record<string, unknown>> | undefined,
  extra: Readonly<Record<string, unknown>> | undefined
): Readonly<Record<string, unknown>> {
  return { ...initial, ...extra };
}

export class OtlpSpanRecorder {
  readonly endpoint: string | undefined;
  readonly enabled: boolean;
  private readonly serviceName: string;
  private readonly serviceVersion: string;
  private readonly limits: RecorderLimits;
  private readonly fetchFn: typeof fetch;
  private readonly queue: RecordedOtlpSpan[] = [];
  private flushing = false;
  private exportedSpans = 0;
  private droppedSpans = 0;
  private exportFailures = 0;

  constructor(options: OtlpRecorderOptions = {}) {
    this.endpoint = resolveOptionalEndpoint(options.endpoint);
    this.enabled = this.endpoint !== undefined;
    this.serviceName = options.serviceName ?? PACKAGE_NAME;
    this.serviceVersion = options.serviceVersion ?? PACKAGE_VERSION;
    this.limits = resolveRecorderLimits(options);
    this.fetchFn = options.fetchFn ?? fetch;
  }

  private enqueueSpan(span: RecordedOtlpSpan): void {
    if (this.queue.length >= this.limits.maxQueueSize) {
      this.queue.shift();
      this.droppedSpans += 1;
    }
    this.queue.push(span);
  }

  recordSpan(input: OtlpSpanInput): RecordedOtlpSpan | null {
    if (!this.enabled) {
      return null;
    }
    const span = buildRecordedSpan(input);
    this.enqueueSpan(span);
    if (this.queue.length >= this.limits.autoFlushThreshold) {
      this.flush().catch(() => undefined);
    }
    return span;
  }

  startSpan(
    name: string,
    initialAttributes?: Readonly<Record<string, unknown>>,
    kind: OtlpSpanKind = 'internal'
  ): ActiveOtlpSpan {
    if (!this.enabled) {
      return { end: () => null };
    }
    const startTimeMs = Date.now();
    return {
      end: (endOptions: ActiveOtlpSpanEndOptions = {}) =>
        this.recordSpan({
          name,
          kind,
          startTimeMs,
          endTimeMs: Date.now(),
          ...optionalProp('status', endOptions.status),
          ...optionalProp('statusMessage', endOptions.statusMessage),
          attributes: mergeSpanAttributes(initialAttributes, endOptions.attributes),
        }),
    };
  }

  private async sendBatch(endpoint: string, batch: readonly RecordedOtlpSpan[]): Promise<boolean> {
    const payload = buildOtlpExportPayload(this.serviceName, this.serviceVersion, batch);
    try {
      const ok = await postOtlpBatch({
        endpoint,
        body: JSON.stringify(payload),
        timeoutMs: this.limits.timeoutMs,
        fetchFn: this.fetchFn,
      });
      if (ok) {
        this.exportedSpans += batch.length;
        return true;
      }
      this.exportFailures += 1;
      return false;
    } catch {
      this.exportFailures += 1;
      return false;
    }
  }

  async flush(): Promise<boolean> {
    if (!this.endpoint || this.queue.length === 0 || this.flushing) {
      return true;
    }
    this.flushing = true;
    const batch = this.queue.splice(0, this.limits.maxBatchSize);
    try {
      return await this.sendBatch(this.endpoint, batch);
    } finally {
      this.flushing = false;
    }
  }

  async shutdown(): Promise<void> {
    await this.flush();
    this.queue.length = 0;
  }

  getStats(): OtlpRecorderStats {
    return {
      enabled: this.enabled,
      queuedSpans: this.queue.length,
      exportedSpans: this.exportedSpans,
      droppedSpans: this.droppedSpans,
      exportFailures: this.exportFailures,
    };
  }
}
