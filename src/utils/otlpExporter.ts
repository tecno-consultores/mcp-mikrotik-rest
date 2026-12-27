// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { AsyncLocalStorage } from 'node:async_hooks';
import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as net from 'node:net';
import { fetch as undiciFetch } from 'undici';
import { isBlockedNonPublicIp, isPublicRoutableIp, stripIpv6Brackets } from '../security/ipCidr.js';
import { createPinnedDnsAgent, type ResolvedIpRecord } from '../security/ssrfGuard.js';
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
  'mcp.operator_note',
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

const OTLP_LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  '127.0.0.1',
  'localhost',
  '[::1]',
  '::1',
]);
const HEX_ID_RE = /^[0-9a-f]+$/i;
const ALL_ZERO_RE = /^0+$/;
const DEFAULT_MAX_QUEUE_SIZE = 256;
const DEFAULT_MAX_BATCH_SIZE = 64;
const DEFAULT_AUTO_FLUSH_THRESHOLD = 32;
const DEFAULT_TIMEOUT_MS = 3_000;
const DEFAULT_FLUSH_INTERVAL_MS = 5_000;
const OTLP_ERROR_WARN_INTERVAL_MS = 10_000;
const MAX_ATTR_STRING_LEN = 256;
const W3C_TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/i;

export interface OtlpTraceContext {
  readonly traceId: string;
  readonly spanId: string;
}

const otlpTraceStorage = new AsyncLocalStorage<OtlpTraceContext>();

export function parseW3cTraceparent(raw: string | undefined): OtlpTraceContext | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const match = W3C_TRACEPARENT_RE.exec(raw.trim());
  if (!match) {
    return null;
  }
  const traceId = match[1]!.toLowerCase();
  const spanId = match[2]!.toLowerCase();
  return !ALL_ZERO_RE.test(traceId) && !ALL_ZERO_RE.test(spanId) ? { traceId, spanId } : null;
}

export function getActiveOtlpTraceContext(): OtlpTraceContext | undefined {
  return otlpTraceStorage.getStore();
}

export function runWithOtlpTraceContext<T>(ctx: OtlpTraceContext, fn: () => T): T {
  return otlpTraceStorage.run(ctx, fn);
}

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
  readonly traceId?: string;
  readonly spanId?: string;
  runInContext<T>(fn: () => T): T;
  end(options?: ActiveOtlpSpanEndOptions): RecordedOtlpSpan | null;
}

export type OtlpDnsLookupFn = (
  hostname: string
) => Promise<readonly { readonly address: string }[]>;

export interface OtlpRecorderOptions {
  readonly endpoint?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly serviceName?: string;
  readonly serviceVersion?: string;
  readonly maxQueueSize?: number;
  readonly maxBatchSize?: number;
  readonly autoFlushThreshold?: number;
  readonly timeoutMs?: number;
  readonly flushIntervalMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: OtlpDnsLookupFn;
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

function isBlockedOtlpHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (OTLP_LOOPBACK_HOSTS.has(lower)) {
    return false;
  }
  return isBlockedNonPublicIp(lower);
}

function isAllowedOtlpOrigin(parsed: URL): boolean {
  if (isBlockedOtlpHost(parsed.hostname)) {
    return false;
  }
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

function isNonZeroHexId(
  candidate: string | undefined,
  expectedLength: number
): candidate is string {
  return (
    typeof candidate === 'string' &&
    candidate.length === expectedLength &&
    HEX_ID_RE.test(candidate) &&
    !ALL_ZERO_RE.test(candidate)
  );
}

function resolveTraceId(candidate: string | undefined): string {
  if (isNonZeroHexId(candidate, 32)) {
    return candidate.toLowerCase();
  }
  return crypto.randomBytes(16).toString('hex');
}

function resolveOptionalParentSpanId(candidate: string | undefined): string | undefined {
  return isNonZeroHexId(candidate, 16) ? candidate.toLowerCase() : undefined;
}

function buildStatusObject(
  status: OtlpSpanStatus | undefined,
  message: string | undefined
): { readonly code: number; readonly message?: string } {
  const code = STATUS_CODE_MAP[status ?? 'unset'];
  const cleanMessage = message ? sanitizeString(message) : undefined;
  return cleanMessage ? { code, message: cleanMessage } : { code };
}

function resolveSpanId(explicitSpanId?: string): string {
  return isNonZeroHexId(explicitSpanId, 16)
    ? explicitSpanId.toLowerCase()
    : crypto.randomBytes(8).toString('hex');
}

function resolveSpanName(rawName: string): string {
  const cleanName = sanitizeString(rawName);
  return cleanName.length > 0 ? cleanName : 'mcp.span';
}

function resolveInheritedParentSpanId(
  activeCtx: OtlpTraceContext | undefined,
  explicitSpanId: string | undefined
): string | undefined {
  return explicitSpanId !== undefined ? undefined : activeCtx?.spanId;
}

function resolveParentCandidate(
  input: OtlpSpanInput,
  activeCtx: OtlpTraceContext | undefined,
  explicitSpanId: string | undefined
): string | undefined {
  const candidate = input.parentSpanId ?? resolveInheritedParentSpanId(activeCtx, explicitSpanId);
  return explicitSpanId !== undefined && candidate === explicitSpanId ? undefined : candidate;
}

function resolveSpanTraceLinks(
  input: OtlpSpanInput,
  explicitSpanId?: string
): {
  readonly traceId: string;
  readonly parentSpanId?: string;
} {
  const activeCtx = getActiveOtlpTraceContext();
  const parentSpanId = resolveOptionalParentSpanId(
    resolveParentCandidate(input, activeCtx, explicitSpanId)
  );
  return {
    traceId: resolveTraceId(input.traceId ?? activeCtx?.traceId),
    ...optionalProp('parentSpanId', parentSpanId),
  };
}

function buildRecordedSpan(input: OtlpSpanInput, explicitSpanId?: string): RecordedOtlpSpan {
  const links = resolveSpanTraceLinks(input, explicitSpanId);
  return {
    ...links,
    spanId: resolveSpanId(explicitSpanId),
    name: resolveSpanName(input.name),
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

function isCleanHeaderPair(key: string, val: string): boolean {
  return key.length > 0 && key !== 'content-type' && val.length > 0;
}

function sanitizeHeaderEntry(k: string, v: string): readonly [string, string] | null {
  if (hasControlCharacters(k) || hasControlCharacters(v)) {
    return null;
  }
  const key = k.trim().toLowerCase();
  const val = v.trim();
  return isCleanHeaderPair(key, val) ? [key, val] : null;
}

function sanitizeCustomHeaders(
  headers: Readonly<Record<string, string>> | undefined
): Readonly<Record<string, string>> {
  if (!headers) {
    return {};
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const entry = sanitizeHeaderEntry(k, v);
    if (entry !== null) {
      out[entry[0]] = entry[1];
    }
  }
  return out;
}

async function defaultOtlpDnsLookup(
  hostname: string
): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true });
}

function shouldSkipOtlpDnsCheck(
  host: string,
  bare: string,
  hasCustomFetch: boolean,
  dnsLookupFn?: OtlpDnsLookupFn
): boolean {
  if (OTLP_LOOPBACK_HOSTS.has(host) || net.isIP(bare) !== 0) {
    return true;
  }
  return hasCustomFetch && !dnsLookupFn;
}

async function resolveSafeOtlpIps(
  endpoint: string,
  hasCustomFetch: boolean,
  dnsLookupFn?: OtlpDnsLookupFn
): Promise<readonly ResolvedIpRecord[] | null> {
  const host = new URL(endpoint).hostname.toLowerCase();
  const bare = stripIpv6Brackets(host);
  if (shouldSkipOtlpDnsCheck(host, bare, hasCustomFetch, dnsLookupFn)) {
    return [];
  }
  const lookup = dnsLookupFn ?? defaultOtlpDnsLookup;
  const records = await lookup(bare).catch(() => []);
  if (records.length === 0 || records.some((r) => !isPublicRoutableIp(r.address))) {
    return null;
  }
  return records.map((r) => ({ address: r.address, family: net.isIPv6(r.address) ? 6 : 4 }));
}

function createPinnedOtlpAgent(
  pinnedRecords: readonly ResolvedIpRecord[]
): ReturnType<typeof createPinnedDnsAgent> | undefined {
  return pinnedRecords.length > 0 ? createPinnedDnsAgent(pinnedRecords) : undefined;
}

async function sendOtlpHttpRequest(
  params: {
    readonly endpoint: string;
    readonly body: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly fetchFn: typeof fetch;
  },
  signal: AbortSignal,
  agent: ReturnType<typeof createPinnedDnsAgent> | undefined
): Promise<Response> {
  const headers = { ...params.headers, 'content-type': 'application/json' };
  if (agent === undefined) {
    return params.fetchFn(params.endpoint, {
      method: 'POST',
      redirect: 'error',
      signal,
      headers,
      body: params.body,
    });
  }
  return undiciFetch(params.endpoint, {
    method: 'POST',
    redirect: 'error',
    signal,
    headers,
    body: params.body,
    dispatcher: agent,
  });
}

async function postOtlpBatch(params: {
  readonly endpoint: string;
  readonly body: string;
  readonly timeoutMs: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly fetchFn: typeof fetch;
  readonly hasCustomFetch: boolean;
  readonly dnsLookupFn?: OtlpDnsLookupFn;
}): Promise<boolean> {
  const pinnedRecords = await resolveSafeOtlpIps(
    params.endpoint,
    params.hasCustomFetch,
    params.dnsLookupFn
  );
  if (pinnedRecords === null) {
    return false;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), params.timeoutMs);
  timer.unref();
  const agent = params.hasCustomFetch ? undefined : createPinnedOtlpAgent(pinnedRecords);
  try {
    const response = await sendOtlpHttpRequest(params, controller.signal, agent);
    if (response.body) {
      await response.body.cancel().catch(() => undefined);
    }
    return response.ok;
  } finally {
    clearTimeout(timer);
    await agent?.close().catch(() => undefined);
  }
}

interface RecorderLimits {
  readonly maxQueueSize: number;
  readonly maxBatchSize: number;
  readonly autoFlushThreshold: number;
  readonly timeoutMs: number;
  readonly flushIntervalMs: number;
}

function resolveRecorderLimits(options: OtlpRecorderOptions): RecorderLimits {
  const maxQueueSize = clampPositiveInt(options.maxQueueSize, DEFAULT_MAX_QUEUE_SIZE);
  const maxBatchSize = clampPositiveInt(options.maxBatchSize, DEFAULT_MAX_BATCH_SIZE);
  const autoFlushThreshold = clampPositiveInt(
    options.autoFlushThreshold,
    DEFAULT_AUTO_FLUSH_THRESHOLD
  );
  const timeoutMs = clampPositiveInt(options.timeoutMs, DEFAULT_TIMEOUT_MS);
  const flushIntervalMs = clampPositiveInt(options.flushIntervalMs, DEFAULT_FLUSH_INTERVAL_MS);
  return { maxQueueSize, maxBatchSize, autoFlushThreshold, timeoutMs, flushIntervalMs };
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
  private readonly headers: Readonly<Record<string, string>>;
  private readonly fetchFn: typeof fetch;
  private readonly hasCustomFetch: boolean;
  private readonly dnsLookupFn: OtlpDnsLookupFn | undefined;
  private readonly queue: RecordedOtlpSpan[] = [];
  private inFlightFlush: Promise<boolean> | null = null;
  private flushTimer: NodeJS.Timeout | null = null;
  private exportedSpans = 0;
  private droppedSpans = 0;
  private exportFailures = 0;
  private lastWarnMs = 0;
  private closed = false;

  constructor(options: OtlpRecorderOptions = {}) {
    this.endpoint = resolveOptionalEndpoint(options.endpoint);
    this.enabled = this.endpoint !== undefined;
    this.serviceName = options.serviceName ?? PACKAGE_NAME;
    this.serviceVersion = options.serviceVersion ?? PACKAGE_VERSION;
    this.limits = resolveRecorderLimits(options);
    this.headers = sanitizeCustomHeaders(options.headers);
    this.hasCustomFetch = options.fetchFn !== undefined;
    this.fetchFn = options.fetchFn ?? fetch;
    this.dnsLookupFn = options.dnsLookupFn;
    this.startPeriodicFlushTimer();
  }

  private startPeriodicFlushTimer(): void {
    if (!this.enabled) {
      return;
    }
    this.flushTimer = setInterval(() => {
      void this.flush();
    }, this.limits.flushIntervalMs);
    this.flushTimer.unref();
  }

  private enqueueSpan(span: RecordedOtlpSpan): void {
    if (this.queue.length >= this.limits.maxQueueSize) {
      this.queue.shift();
      this.droppedSpans += 1;
    }
    this.queue.push(span);
  }

  recordSpan(input: OtlpSpanInput, explicitSpanId?: string): RecordedOtlpSpan | null {
    if (!this.enabled || this.closed) {
      return null;
    }
    const span = buildRecordedSpan(input, explicitSpanId);
    this.enqueueSpan(span);
    if (this.queue.length >= this.limits.autoFlushThreshold) {
      this.flush().catch(() => undefined);
    }
    return span;
  }

  private createActiveSpan(meta: {
    readonly name: string;
    readonly kind: OtlpSpanKind;
    readonly traceId: string;
    readonly spanId: string;
    readonly parentSpanId?: string;
    readonly initialAttributes?: Readonly<Record<string, unknown>>;
  }): ActiveOtlpSpan {
    const startTimeMs = Date.now();
    let ended = false;
    return {
      traceId: meta.traceId,
      spanId: meta.spanId,
      runInContext: <T>(fn: () => T): T =>
        runWithOtlpTraceContext({ traceId: meta.traceId, spanId: meta.spanId }, fn),
      end: (endOptions: ActiveOtlpSpanEndOptions = {}) => {
        if (ended) {
          return null;
        }
        ended = true;
        return this.recordSpan(
          {
            name: meta.name,
            kind: meta.kind,
            traceId: meta.traceId,
            ...optionalProp('parentSpanId', meta.parentSpanId),
            startTimeMs,
            endTimeMs: Date.now(),
            ...optionalProp('status', endOptions.status),
            ...optionalProp('statusMessage', endOptions.statusMessage),
            attributes: mergeSpanAttributes(meta.initialAttributes, endOptions.attributes),
          },
          meta.spanId
        );
      },
    };
  }

  private resolveStartLinks(parentOverride?: OtlpTraceContext | null): {
    readonly traceId: string;
    readonly parentSpanId?: string;
  } {
    const inherited = parentOverride ?? getActiveOtlpTraceContext();
    const parentSpanId = resolveOptionalParentSpanId(inherited?.spanId);
    return {
      traceId: resolveTraceId(inherited?.traceId),
      ...optionalProp('parentSpanId', parentSpanId),
    };
  }

  startSpan(
    name: string,
    initialAttributes?: Readonly<Record<string, unknown>>,
    kind: OtlpSpanKind = 'internal',
    parentOverride?: OtlpTraceContext | null
  ): ActiveOtlpSpan {
    if (!this.enabled || this.closed) {
      return { runInContext: (fn) => fn(), end: () => null };
    }
    const links = this.resolveStartLinks(parentOverride);
    return this.createActiveSpan({
      name,
      kind,
      ...links,
      spanId: crypto.randomBytes(8).toString('hex'),
      ...optionalProp('initialAttributes', initialAttributes),
    });
  }

  private warnExportDropped(batchSize: number, reason: string): void {
    const now = Date.now();
    if (now - this.lastWarnMs < OTLP_ERROR_WARN_INTERVAL_MS) {
      return;
    }
    this.lastWarnMs = now;
    process.stderr.write(
      `${JSON.stringify({ ts: new Date(now).toISOString(), level: 'warn', msg: 'OTLP span batch dropped', dropped: batchSize, reason: sanitizeString(reason) })}\n`
    );
  }

  private recordBatchFailure(batchSize: number, reason: string): false {
    this.exportFailures += 1;
    this.droppedSpans += batchSize;
    this.warnExportDropped(batchSize, reason);
    return false;
  }

  private async sendBatch(endpoint: string, batch: readonly RecordedOtlpSpan[]): Promise<boolean> {
    const payload = buildOtlpExportPayload(this.serviceName, this.serviceVersion, batch);
    try {
      const ok = await postOtlpBatch({
        endpoint,
        body: JSON.stringify(payload),
        timeoutMs: this.limits.timeoutMs,
        headers: this.headers,
        fetchFn: this.fetchFn,
        hasCustomFetch: this.hasCustomFetch,
        ...(this.dnsLookupFn !== undefined ? { dnsLookupFn: this.dnsLookupFn } : {}),
      });
      if (ok) {
        this.exportedSpans += batch.length;
        return true;
      }
      return this.recordBatchFailure(batch.length, 'collector returned non-2xx or blocked DNS');
    } catch (err) {
      return this.recordBatchFailure(
        batch.length,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  async flush(): Promise<boolean> {
    if (!this.endpoint || this.queue.length === 0) {
      return true;
    }
    if (this.inFlightFlush !== null) {
      return this.inFlightFlush;
    }
    const batch = this.queue.splice(0, this.limits.maxBatchSize);
    const task = this.sendBatch(this.endpoint, batch).finally(() => {
      this.inFlightFlush = null;
    });
    this.inFlightFlush = task;
    return task;
  }

  private stopFlushTimer(): void {
    if (this.flushTimer !== null) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
  }

  private async drainRemainingBatches(): Promise<void> {
    while (this.endpoint && this.queue.length > 0) {
      if (!(await this.flush())) {
        break;
      }
    }
  }

  async shutdown(): Promise<void> {
    this.closed = true;
    this.stopFlushTimer();
    if (this.inFlightFlush !== null) {
      await this.inFlightFlush;
    }
    await this.drainRemainingBatches();
    if (this.queue.length > 0) {
      this.droppedSpans += this.queue.length;
      this.queue.length = 0;
    }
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
