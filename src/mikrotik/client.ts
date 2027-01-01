// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { AsyncLocalStorage } from 'node:async_hooks';
import * as crypto from 'node:crypto';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { Pool, type buildConnector, type Dispatcher } from 'undici';
import type { FleetInventory, RouterMetadata } from '../config/inventory.js';
import { stripIpv6Brackets } from '../security/ipCidr.js';
import { hasControlCharacters, redactErrorMessage } from '../security/redactor.js';
import { ResponseTooLargeError } from '../security/ssrfGuard.js';
import { readFileSecureBufferSync } from '../security/symlinkGuard.js';
import type { Logger } from '../utils/logger.js';
import type { ActiveOtlpSpan, OtlpSpanRecorder } from '../utils/otlpExporter.js';
import {
  CircuitBreakerOpenError,
  RouterCircuitBreaker,
  isCircuitTrippingError,
  isClientDisconnectedError,
  type CircuitBreakerSnapshot,
  type CircuitState,
  type RouterCircuitBreakerOptions,
} from './circuitBreaker.js';

export {
  CircuitBreakerOpenError,
  type CircuitBreakerSnapshot,
  type CircuitState,
  type RouterCircuitBreakerOptions,
};

const requestAbortSignalStorage = new AsyncLocalStorage<AbortSignal>();

export const DEFAULT_CLEANUP_ABORT_TIMEOUT_MS = 5_000;

export function runWithRequestAbortSignal<T>(
  signal: AbortSignal,
  fn: () => Promise<T>
): Promise<T> {
  return requestAbortSignalStorage.run(signal, fn);
}

export async function runWithoutRequestAbortSignal<T>(
  fn: () => Promise<T>,
  maxCleanupMs: number = DEFAULT_CLEANUP_ABORT_TIMEOUT_MS
): Promise<T> {
  const controller = new AbortController();
  const timeoutErr = Object.assign(
    new Error(`Cleanup operation timed out after ${maxCleanupMs}ms.`),
    { code: 'ETIMEDOUT' }
  );
  const timer = setTimeout(() => controller.abort(timeoutErr), maxCleanupMs);
  try {
    return await requestAbortSignalStorage.run(controller.signal, fn);
  } finally {
    clearTimeout(timer);
  }
}

function composeAbortSignal(explicit?: AbortSignal): AbortSignal | undefined {
  const scoped = requestAbortSignalStorage.getStore();
  if (explicit === undefined) {
    return scoped;
  }
  return scoped === undefined ? explicit : AbortSignal.any([explicit, scoped]);
}

export const MAX_REST_BODY_BYTES = 5 * 1024 * 1024;
export const TIMEOUT_CONNECT_MS = 5_000;
export const TIMEOUT_STANDARD_MS = 15_000;
export const TIMEOUT_DIAGNOSTIC_MS = 35_000;

export const CANONICAL_SINGLETON_MENUS: ReadonlySet<string> = new Set([
  'ip/dns',
  'system/identity',
  'system/clock',
  'snmp',
  'system/ntp/client',
  'ip/cloud',
  'ip/smb',
  'ip/upnp',
  'ip/proxy',
  'ip/socks',
  'tool/romon',
  'tool/bandwidth-server',
  'ip/neighbor/discovery-settings',
  'ip/ssh',
  'user/settings',
  'container/config',
  'interface/wifi/capsman',
  'tool/mac-server',
  'tool/mac-server/mac-winbox',
  'tool/mac-server/ping',
  'ip/firewall/connection/tracking',
  'ip/settings',
  'ipv6/settings',
  'ipv6/nd/prefix/default',
  'interface/bridge/settings',
  'ip/dhcp-server/config',
  'ip/tftp/settings',
  'ip/ipsec/settings',
  'ip/traffic-flow',
  'system/ntp/server',
  'system/note',
  'system/health/settings',
  'routing/settings',
  'mpls/settings',
  'interface/detect-internet',
  'interface/wifi/cap',
  'interface/bridge/mlag',
  'tool/graphing',
]);

export type TimeoutTier = 'standard' | 'diagnostic';

export type HardwareOptionalResult<T> =
  | { readonly supported: true; readonly data: T }
  | { readonly supported: false; readonly reason: 'UNSUPPORTED_ON_HARDWARE' };

export class MikrotikRestError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly routerId: string;

  constructor(options: { code: string; message: string; routerId: string; status?: number }) {
    super(redactErrorMessage(options.message));
    this.name = 'MikrotikRestError';
    this.code = options.code;
    this.routerId = options.routerId;
    if (options.status !== undefined) {
      this.status = options.status;
    }
  }
}

function normalizeCertFingerprint(raw: string): string {
  return raw.replaceAll(':', '').toLowerCase();
}

export function verifyPinnedFingerprint(
  actualFingerprint256: string | undefined,
  expectedSha256: string
): boolean {
  if (!actualFingerprint256) {
    return false;
  }
  const actual = normalizeCertFingerprint(actualFingerprint256);
  const expected = normalizeCertFingerprint(expectedSha256);
  if (actual.length !== 64 || expected.length !== 64) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(actual, 'utf8'), Buffer.from(expected, 'utf8'));
}

function loadCaPem(
  caCertPath: string | undefined,
  routerId: string,
  opts: { readonly skipPermsCheck: boolean; readonly allowSymlinks: boolean }
): Buffer | undefined {
  if (!caCertPath) {
    return undefined;
  }
  return readFileSecureBufferSync(caCertPath, {
    label: 'CA certificate',
    allowSymlinks: opts.allowSymlinks,
    forbiddenModeMask: 0o022,
    skipPermsCheck: opts.skipPermsCheck,
    makeError: (message) =>
      new MikrotikRestError({
        code: 'CA_CERT_INVALID',
        message,
        routerId,
      }),
  });
}

function makePinMismatchError(routerId: string): MikrotikRestError {
  return new MikrotikRestError({
    code: 'TLS_PIN_MISMATCH',
    message: `TLS SHA-256 fingerprint mismatch for router '${routerId}'.`,
    routerId,
  });
}

function resolveTlsServername(
  servername: string | undefined,
  hostname: string
): string | undefined {
  const candidate = stripIpv6Brackets(servername || hostname);
  return net.isIP(candidate) === 0 ? candidate : undefined;
}

const POOL_MAX_CONNECTIONS = 8;
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
const MAX_IDEMPOTENT_RETRIES = 2;
const RETRY_BASE_DELAY_MS = 50;

interface LoadedMtlsMaterial {
  readonly cert: Buffer;
  readonly key: Buffer;
}

function loadMtlsMaterial(
  router: RouterMetadata,
  opts: { readonly skipPermsCheck: boolean; readonly allowSymlinks: boolean }
): LoadedMtlsMaterial | undefined {
  if (!router.tls_client_cert_path && !router.tls_client_key_path) {
    return undefined;
  }
  if (!router.tls_client_cert_path || !router.tls_client_key_path) {
    throw new MikrotikRestError({
      code: 'MTLS_CONFIG_INVALID',
      message: `Mutual TLS for router '${router.router_id}' requires both client cert and key paths.`,
      routerId: router.router_id,
    });
  }
  const cert = readFileSecureBufferSync(router.tls_client_cert_path, {
    label: 'mTLS client certificate',
    allowSymlinks: opts.allowSymlinks,
    forbiddenModeMask: 0o022,
    skipPermsCheck: opts.skipPermsCheck,
    makeError: (message) =>
      new MikrotikRestError({ code: 'MTLS_CERT_INVALID', message, routerId: router.router_id }),
  });
  const key = readFileSecureBufferSync(router.tls_client_key_path, {
    label: 'mTLS client private key',
    allowSymlinks: opts.allowSymlinks,
    forbiddenModeMask: 0o077,
    skipPermsCheck: opts.skipPermsCheck,
    makeError: (message) =>
      new MikrotikRestError({ code: 'MTLS_KEY_INVALID', message, routerId: router.router_id }),
  });
  return { cert, key };
}

function buildPinnedTlsOptions(
  opts: Parameters<buildConnector.connector>[0],
  router: RouterMetadata,
  caBuffer: Buffer | undefined,
  mtls: LoadedMtlsMaterial | undefined
): tls.ConnectionOptions {
  const expectedPin = router.tls_fingerprint_sha256!;
  const sni = resolveTlsServername(opts.servername, opts.hostname);
  return {
    host: stripIpv6Brackets(opts.hostname),
    port: Number(opts.port || 443),
    minVersion: 'TLSv1.2',
    timeout: TIMEOUT_CONNECT_MS,
    ...(sni !== undefined ? { servername: sni } : {}),
    ...(caBuffer !== undefined ? { ca: caBuffer } : {}),
    ...(mtls !== undefined ? { cert: mtls.cert, key: mtls.key } : {}),
    // Strict TOFU leaf-pinning verified below without touching NODE_TLS_REJECT_UNAUTHORIZED
    rejectUnauthorized: caBuffer !== undefined,
    checkServerIdentity: (_host, cert) =>
      verifyPinnedFingerprint(cert.fingerprint256, expectedPin)
        ? undefined
        : makePinMismatchError(router.router_id),
  };
}

function createPinnedTlsConnector(
  router: RouterMetadata,
  caBuffer: Buffer | undefined,
  mtls: LoadedMtlsMaterial | undefined,
  connectTimeoutMs: number = TIMEOUT_CONNECT_MS
): buildConnector.connector {
  const expectedPin = router.tls_fingerprint_sha256!;
  return (opts, cb) => {
    let settled = false;
    const socket = tls.connect({
      ...buildPinnedTlsOptions(opts, router, caBuffer, mtls),
      timeout: connectTimeoutMs,
    });
    const finishErr = (err: Error): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(handshakeTimer);
      socket.destroy();
      cb(err, null);
    };
    const onTimeout = (): void =>
      finishErr(
        new MikrotikRestError({
          code: 'ETIMEDOUT',
          message: `TLS handshake timed out after ${connectTimeoutMs}ms for router '${router.router_id}'.`,
          routerId: router.router_id,
        })
      );
    const handshakeTimer = setTimeout(onTimeout, connectTimeoutMs);
    socket.once('timeout', onTimeout);
    socket.once('error', finishErr);
    socket.once('secureConnect', () => {
      clearTimeout(handshakeTimer);
      socket.off('timeout', onTimeout);
      socket.setTimeout(0);
      const peer = socket.getPeerCertificate();
      if (!verifyPinnedFingerprint(peer.fingerprint256, expectedPin)) {
        finishErr(makePinMismatchError(router.router_id));
        return;
      }
      socket.off('error', finishErr);
      if (!settled) {
        settled = true;
        cb(null, socket);
      }
    });
  };
}

function buildUnpinnedConnectOption(
  router: RouterMetadata,
  caBuffer: Buffer | undefined,
  mtlsFields: Record<string, Buffer>,
  logger?: Logger
): NonNullable<Pool.Options['connect']> {
  if (caBuffer !== undefined) {
    return { minVersion: 'TLSv1.2', rejectUnauthorized: true, ca: caBuffer, ...mtlsFields };
  }
  if (router.allow_insecure_tls) {
    logger?.warn('Insecure TLS opt-in enabled for lab router', { router_id: router.router_id });
    return { minVersion: 'TLSv1.2', rejectUnauthorized: false, ...mtlsFields };
  }
  return { minVersion: 'TLSv1.2', rejectUnauthorized: true, ...mtlsFields };
}

function resolvePoolConnectOption(
  router: RouterMetadata,
  tlsBundle: { readonly caBuffer?: Buffer; readonly mtls?: LoadedMtlsMaterial },
  connectTimeoutMs: number,
  logger?: Logger
): NonNullable<Pool.Options['connect']> {
  const { caBuffer, mtls } = tlsBundle;
  if (router.tls_fingerprint_sha256 !== undefined) {
    return createPinnedTlsConnector(router, caBuffer, mtls, connectTimeoutMs);
  }
  const mtlsFields = mtls !== undefined ? { cert: mtls.cert, key: mtls.key } : {};
  return buildUnpinnedConnectOption(router, caBuffer, mtlsFields, logger);
}

function createRouterPool(
  router: RouterMetadata,
  logger: Logger | undefined,
  connectTimeoutMs: number,
  tlsFsOpts: { readonly skipPermsCheck: boolean; readonly allowSymlinks: boolean }
): Pool {
  const caBuffer = loadCaPem(router.ca_cert_path, router.router_id, tlsFsOpts);
  const mtls = loadMtlsMaterial(router, tlsFsOpts);
  const tlsBundle = {
    ...(caBuffer !== undefined ? { caBuffer } : {}),
    ...(mtls !== undefined ? { mtls } : {}),
  };
  return new Pool(router.origin, {
    connections: POOL_MAX_CONNECTIONS,
    connectTimeout: connectTimeoutMs,
    keepAliveTimeout: 30_000,
    connect: resolvePoolConnectOption(router, tlsBundle, connectTimeoutMs, logger),
  });
}

async function readBoundedBody(
  body: Dispatcher.ResponseData['body'],
  maxBytes: number
): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of body) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buf.byteLength;
    if (total > maxBytes) {
      body.destroy();
      throw new ResponseTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseJsonOrText(rawBody: string): unknown {
  if (rawBody.trim() === '') {
    return {};
  }
  try {
    return JSON.parse(rawBody);
  } catch {
    return rawBody;
  }
}

function pickErrorStringField(parsed: Record<string, unknown>): string | undefined {
  const detail = parsed.detail ?? parsed.message ?? parsed.error;
  return typeof detail === 'string' && detail.length > 0 ? detail : undefined;
}

function extractRestErrorDetail(parsed: unknown, status: number): string {
  if (typeof parsed === 'object' && parsed !== null) {
    const found = pickErrorStringField(parsed as Record<string, unknown>);
    if (found !== undefined) {
      return found;
    }
  }
  return `RouterOS REST HTTP ${status}`;
}

function isHardwareUnsupportedError(err: unknown): boolean {
  return err instanceof MikrotikRestError && (err.status === 400 || err.status === 404);
}

function buildPrintPayload(options: PrintQueryOptions): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  if (options.proplist?.length) {
    payload['.proplist'] = [...options.proplist];
  }
  if (options.query?.length) {
    payload['.query'] = [...options.query];
  }
  return payload;
}

function isInsufficientPolicyDetail(detail: string): boolean {
  const lower = detail.toLowerCase();
  return lower.includes('not allowed (9)') || lower.includes('not enough permissions');
}

const WRAPPED_AUTH_HTTP_RE = /\bHTTP\s*(401|403)\b/i;

function isValidHttpStatusCode(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599;
}

function readNumericStatusProperty(err: unknown): number | undefined {
  const rec = err as { status?: unknown; statusCode?: unknown } | null;
  if (isValidHttpStatusCode(rec?.status)) {
    return rec.status;
  }
  return isValidHttpStatusCode(rec?.statusCode) ? rec.statusCode : undefined;
}

function extractWrappedHttpStatus(err: unknown, message: string): number | undefined {
  const numeric = readNumericStatusProperty(err);
  if (numeric !== undefined) {
    return numeric;
  }
  const match = WRAPPED_AUTH_HTTP_RE.exec(message);
  return match ? Number(match[1]) : undefined;
}

function readNonEmptyStringCode(err: unknown): string | undefined {
  const rawCode = (err as { code?: unknown } | null)?.code;
  return typeof rawCode === 'string' && rawCode.length > 0 ? rawCode : undefined;
}

function resolveTransportErrorCode(
  err: unknown,
  status: number | undefined,
  message: string
): string {
  if (status === 401 || status === 403) {
    return classifyHttpErrorCode(status, message);
  }
  return readNonEmptyStringCode(err) ?? 'TRANSPORT_ERROR';
}

function classifyHttpErrorCode(status: number, detail: string): string {
  if (status === 403 || (status === 500 && isInsufficientPolicyDetail(detail))) {
    return 'INSUFFICIENT_POLICY';
  }
  return 'ROUTEROS_HTTP_ERROR';
}

export function mapClientTransportError(err: unknown, routerId: string): MikrotikRestError {
  if (err instanceof MikrotikRestError) {
    return err;
  }
  const message = redactErrorMessage(err);
  const status = extractWrappedHttpStatus(err, message);
  const code = resolveTransportErrorCode(err, status, message);
  return new MikrotikRestError({
    code,
    ...(status !== undefined ? { status } : {}),
    message,
    routerId,
  });
}

function normalizeCallerAbortReason(reason: unknown, routerId: string): unknown {
  if (reason instanceof MikrotikRestError) {
    return reason;
  }
  const rawCode = (reason as { code?: unknown } | null)?.code;
  if (typeof rawCode === 'string' && rawCode.length > 0) {
    return reason;
  }
  return new MikrotikRestError({
    code: 'CLIENT_DISCONNECTED',
    message: `RouterOS REST request aborted by caller for router '${routerId}'.`,
    routerId,
  });
}

function createRequestAbortScope(
  timeoutMs: number,
  routerId: string,
  callerSignal?: AbortSignal
): { readonly signal: AbortSignal; readonly cleanup: () => void } {
  const controller = new AbortController();
  const timeoutErr = new MikrotikRestError({
    code: 'ETIMEDOUT',
    message: `RouterOS REST request timed out after ${timeoutMs}ms for router '${routerId}'.`,
    routerId,
  });
  const timer = setTimeout(() => controller.abort(timeoutErr), timeoutMs);
  const onCallerAbort = (): void =>
    controller.abort(normalizeCallerAbortReason(callerSignal?.reason, routerId));
  if (callerSignal?.aborted) {
    onCallerAbort();
  } else {
    callerSignal?.addEventListener('abort', onCallerAbort, { once: true });
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      callerSignal?.removeEventListener('abort', onCallerAbort);
    },
  };
}

export interface PrintQueryOptions {
  readonly proplist?: readonly string[];
  readonly query?: readonly string[];
  readonly timeoutTier?: TimeoutTier;
  readonly signal?: AbortSignal;
}

function isIdempotentReadRequest(method: Dispatcher.HttpMethod, restPath: string): boolean {
  return method === 'GET' || (method === 'POST' && restPath.endsWith('/print'));
}

function isRetryableRestError(err: unknown): boolean {
  return (
    err instanceof MikrotikRestError &&
    err.status !== undefined &&
    RETRYABLE_STATUSES.has(err.status)
  );
}

function readAbortReason(signal: AbortSignal, routerId: string): MikrotikRestError {
  return mapClientTransportError(normalizeCallerAbortReason(signal.reason, routerId), routerId);
}

function sleepMs(ms: number, routerId: string, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(readAbortReason(signal, routerId));
  }
  return new Promise((resolve, reject) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(readAbortReason(signal!, routerId));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export interface ClientTimeoutOverrides {
  readonly connectMs?: number;
  readonly standardMs?: number;
  readonly diagnosticMs?: number;
  readonly circuitBreaker?: RouterCircuitBreakerOptions | RouterCircuitBreaker;
  readonly otlpRecorder?: OtlpSpanRecorder;
  readonly skipPermsCheck?: boolean;
  readonly allowSymlinks?: boolean;
}

interface PooledRestResponse {
  readonly data: unknown;
  readonly status: number;
}

function resolveCircuitBreaker(
  routerId: string,
  option: ClientTimeoutOverrides['circuitBreaker']
): RouterCircuitBreaker {
  if (option instanceof RouterCircuitBreaker) {
    return option;
  }
  if (option === undefined) {
    return new RouterCircuitBreaker({ routerId });
  }
  return new RouterCircuitBreaker({ ...option, routerId });
}

const FORBIDDEN_REST_SUBSTRINGS = ['..', '\\', '?', '#', '%2e'] as const;

function hasForbiddenRestPathChars(clean: string): boolean {
  if (hasControlCharacters(clean)) {
    return true;
  }
  const lower = clean.toLowerCase();
  return FORBIDDEN_REST_SUBSTRINGS.some((token) => lower.includes(token));
}

function stripEdgeSlashes(raw: string): string {
  let start = 0;
  let end = raw.length;
  while (start < end && raw[start] === '/') {
    start += 1;
  }
  while (end > start && raw[end - 1] === '/') {
    end -= 1;
  }
  return raw.slice(start, end);
}

function resolveClientTimeoutValues(timeouts: ClientTimeoutOverrides): {
  readonly connectMs: number;
  readonly standardMs: number;
  readonly diagnosticMs: number;
} {
  return {
    connectMs: timeouts.connectMs ?? TIMEOUT_CONNECT_MS,
    standardMs: timeouts.standardMs ?? TIMEOUT_STANDARD_MS,
    diagnosticMs: timeouts.diagnosticMs ?? TIMEOUT_DIAGNOSTIC_MS,
  };
}

export class MikrotikRestClient {
  readonly router: RouterMetadata;
  readonly otlpRecorder?: OtlpSpanRecorder;
  private readonly pool: Pool;
  private readonly authHeader: string;
  private readonly standardTimeoutMs: number;
  private readonly diagnosticTimeoutMs: number;
  private readonly circuitBreaker: RouterCircuitBreaker;

  constructor(
    router: RouterMetadata,
    credentials: { readonly username: string; readonly password: string },
    logger?: Logger,
    timeouts: ClientTimeoutOverrides = {}
  ) {
    this.router = router;
    if (timeouts.otlpRecorder !== undefined) {
      this.otlpRecorder = timeouts.otlpRecorder;
    }
    const resolved = resolveClientTimeoutValues(timeouts);
    this.standardTimeoutMs = resolved.standardMs;
    this.diagnosticTimeoutMs = resolved.diagnosticMs;
    this.pool = createRouterPool(router, logger, resolved.connectMs, {
      skipPermsCheck: timeouts.skipPermsCheck === true,
      allowSymlinks: timeouts.allowSymlinks === true,
    });
    this.circuitBreaker = resolveCircuitBreaker(router.router_id, timeouts.circuitBreaker);
    const token = Buffer.from(`${credentials.username}:${credentials.password}`, 'utf8').toString(
      'base64'
    );
    this.authHeader = `Basic ${token}`;
  }

  getCircuitSnapshot(nowMs?: number): CircuitBreakerSnapshot {
    return this.circuitBreaker.getSnapshot(nowMs);
  }

  private resolveTimeout(tier: TimeoutTier = 'standard'): number {
    return tier === 'diagnostic' ? this.diagnosticTimeoutMs : this.standardTimeoutMs;
  }

  private buildRestPath(menuPath: string): string {
    const clean = stripEdgeSlashes(menuPath);
    if (hasForbiddenRestPathChars(clean)) {
      throw new MikrotikRestError({
        code: 'INVALID_REST_PATH',
        message: 'REST path contains forbidden characters.',
        routerId: this.router.router_id,
      });
    }
    return `/rest/${clean}`;
  }

  private async request(options: {
    readonly method: Dispatcher.HttpMethod;
    readonly restPath: string;
    readonly body?: unknown;
    readonly timeoutTier?: TimeoutTier;
    readonly signal?: AbortSignal;
  }): Promise<unknown> {
    const timeoutMs = this.resolveTimeout(options.timeoutTier);
    const headers: Record<string, string> = {
      authorization: this.authHeader,
      accept: 'application/json',
    };
    const serialized = options.body === undefined ? undefined : JSON.stringify(options.body);
    if (serialized !== undefined) {
      headers['content-type'] = 'application/json';
    }
    const effectiveSignal = composeAbortSignal(options.signal);
    return this.executePooledRequest({
      method: options.method,
      path: this.buildRestPath(options.restPath),
      headers,
      ...(serialized !== undefined ? { body: serialized } : {}),
      timeoutMs,
      ...(effectiveSignal !== undefined ? { signal: effectiveSignal } : {}),
    });
  }

  private recordCircuitOutcomeOnError(err: unknown): void {
    if (isClientDisconnectedError(err)) {
      this.circuitBreaker.releaseHalfOpenProbe();
      return;
    }
    if (isCircuitTrippingError(err)) {
      this.circuitBreaker.recordFailure();
      return;
    }
    this.circuitBreaker.recordNonTrippingResponse();
  }

  private startRestClientSpan(
    method: Dispatcher.HttpMethod,
    restPath: string
  ): ActiveOtlpSpan | undefined {
    return this.otlpRecorder?.startSpan(
      'mikrotik.rest.request',
      {
        'mikrotik.router_id': this.router.router_id,
        'mikrotik.router.role': this.router.role,
        'mikrotik.http.method': method,
        'mikrotik.rest.path': restPath,
        'mikrotik.circuit.state': this.circuitBreaker.getSnapshot().state,
      },
      'client'
    );
  }

  private endRestSpanOnError(span: ActiveOtlpSpan | undefined, err: unknown): void {
    const status = err instanceof MikrotikRestError ? err.status : undefined;
    span?.end({
      status: 'error',
      statusMessage: redactErrorMessage(err),
      attributes: {
        ...(status !== undefined ? { 'mikrotik.http.status': status } : {}),
        'mikrotik.circuit.state': this.circuitBreaker.getSnapshot().state,
      },
    });
  }

  private async executePooledRequest(params: {
    readonly method: Dispatcher.HttpMethod;
    readonly path: string;
    readonly headers: Record<string, string>;
    readonly body?: string;
    readonly timeoutMs: number;
    readonly signal?: AbortSignal;
  }): Promise<unknown> {
    const span = this.startRestClientSpan(params.method, params.path);
    try {
      this.circuitBreaker.beforeRequest();
      const maxAttempts = isIdempotentReadRequest(params.method, params.path)
        ? MAX_IDEMPOTENT_RETRIES + 1
        : 1;
      const response = await this.executeWithRetry(params, maxAttempts);
      this.circuitBreaker.recordSuccess();
      span?.end({
        status: 'ok',
        attributes: {
          'mikrotik.http.status': response.status,
          'mikrotik.circuit.state': this.circuitBreaker.getSnapshot().state,
        },
      });
      return response.data;
    } catch (err) {
      if (!(err instanceof CircuitBreakerOpenError)) {
        this.recordCircuitOutcomeOnError(err);
      }
      this.endRestSpanOnError(span, err);
      throw err;
    }
  }

  private async executeWithRetry(
    params: {
      readonly method: Dispatcher.HttpMethod;
      readonly path: string;
      readonly headers: Record<string, string>;
      readonly body?: string;
      readonly timeoutMs: number;
      readonly signal?: AbortSignal;
    },
    maxAttempts: number,
    attempt = 1
  ): Promise<PooledRestResponse> {
    try {
      return await this.sendOnce(params);
    } catch (err) {
      if (attempt >= maxAttempts || !isRetryableRestError(err)) {
        throw err;
      }
      await sleepMs(RETRY_BASE_DELAY_MS * attempt, this.router.router_id, params.signal);
      return this.executeWithRetry(params, maxAttempts, attempt + 1);
    }
  }

  private unwrapSendError(
    err: unknown,
    signal: AbortSignal
  ): MikrotikRestError | ResponseTooLargeError {
    if (err instanceof ResponseTooLargeError || err instanceof MikrotikRestError) {
      return err;
    }
    return this.mapTransportError(signal.aborted ? signal.reason : err);
  }

  private async sendOnce(params: {
    readonly method: Dispatcher.HttpMethod;
    readonly path: string;
    readonly headers: Record<string, string>;
    readonly body?: string;
    readonly timeoutMs: number;
    readonly signal?: AbortSignal;
  }): Promise<PooledRestResponse> {
    const scope = createRequestAbortScope(params.timeoutMs, this.router.router_id, params.signal);
    try {
      const response = await this.pool.request({
        method: params.method,
        path: params.path,
        headers: params.headers,
        ...(params.body !== undefined ? { body: params.body } : {}),
        signal: scope.signal,
      });
      return await this.handleResponse(response);
    } catch (err) {
      throw this.unwrapSendError(err, scope.signal);
    } finally {
      scope.cleanup();
    }
  }

  private mapTransportError(err: unknown): MikrotikRestError {
    return mapClientTransportError(err, this.router.router_id);
  }

  private async handleResponse(response: Dispatcher.ResponseData): Promise<PooledRestResponse> {
    const text = await readBoundedBody(response.body, MAX_REST_BODY_BYTES);
    const parsed = parseJsonOrText(text);
    if (response.statusCode >= 400) {
      const detail = extractRestErrorDetail(parsed, response.statusCode);
      throw new MikrotikRestError({
        code: classifyHttpErrorCode(response.statusCode, detail),
        status: response.statusCode,
        message: detail,
        routerId: this.router.router_id,
      });
    }
    return { data: parsed, status: response.statusCode };
  }

  async get<T = unknown>(
    menuPath: string,
    timeoutTier: TimeoutTier = 'standard',
    signal?: AbortSignal
  ): Promise<T> {
    return (await this.request({
      method: 'GET',
      restPath: menuPath,
      timeoutTier,
      ...(signal !== undefined ? { signal } : {}),
    })) as T;
  }

  async getHardwareOptional<T = unknown>(
    menuPath: string,
    timeoutTier: TimeoutTier = 'standard'
  ): Promise<HardwareOptionalResult<T>> {
    try {
      const data = await this.get<T>(menuPath, timeoutTier);
      return { supported: true, data };
    } catch (err) {
      if (isHardwareUnsupportedError(err)) {
        return { supported: false, reason: 'UNSUPPORTED_ON_HARDWARE' };
      }
      throw err;
    }
  }

  async print<T = Record<string, unknown>>(
    menuPath: string,
    options: PrintQueryOptions = {}
  ): Promise<T[]> {
    const clean = stripEdgeSlashes(menuPath);
    const result = await this.request({
      method: 'POST',
      restPath: `${clean}/print`,
      body: buildPrintPayload(options),
      timeoutTier: options.timeoutTier ?? 'standard',
      ...(options.signal !== undefined ? { signal: options.signal } : {}),
    });
    return Array.isArray(result) ? (result as T[]) : [];
  }

  async postCommand<T = unknown>(
    menuCommandPath: string,
    payload: Record<string, unknown> = {},
    timeoutTier: TimeoutTier = 'standard',
    signal?: AbortSignal
  ): Promise<T> {
    return (await this.request({
      method: 'POST',
      restPath: menuCommandPath,
      body: payload,
      timeoutTier,
      ...(signal !== undefined ? { signal } : {}),
    })) as T;
  }

  async put<T = unknown>(
    menuPath: string,
    payload: Record<string, unknown>,
    timeoutTier: TimeoutTier = 'standard',
    signal?: AbortSignal
  ): Promise<T> {
    return (await this.request({
      method: 'PUT',
      restPath: menuPath,
      body: payload,
      timeoutTier,
      ...(signal !== undefined ? { signal } : {}),
    })) as T;
  }

  async patch<T = unknown>(
    menuItemPath: string,
    payload: Record<string, unknown>,
    timeoutTier: TimeoutTier = 'standard',
    signal?: AbortSignal
  ): Promise<T> {
    return (await this.request({
      method: 'PATCH',
      restPath: menuItemPath,
      body: payload,
      timeoutTier,
      ...(signal !== undefined ? { signal } : {}),
    })) as T;
  }

  async delete(
    menuItemPath: string,
    timeoutTier: TimeoutTier = 'standard',
    signal?: AbortSignal
  ): Promise<void> {
    await this.request({
      method: 'DELETE',
      restPath: menuItemPath,
      timeoutTier,
      ...(signal !== undefined ? { signal } : {}),
    });
  }

  async close(): Promise<void> {
    await this.pool.close();
  }
}

export class MikrotikClientRegistry {
  private readonly clients = new Map<string, MikrotikRestClient>();
  private readonly inventory: FleetInventory;
  private readonly logger?: Logger;
  private readonly otlpRecorder?: OtlpSpanRecorder;

  constructor(inventory: FleetInventory, logger?: Logger, otlpRecorder?: OtlpSpanRecorder) {
    this.inventory = inventory;
    if (logger !== undefined) {
      this.logger = logger;
    }
    if (otlpRecorder !== undefined) {
      this.otlpRecorder = otlpRecorder;
    }
  }

  getClient(routerId: string): MikrotikRestClient {
    const existing = this.clients.get(routerId);
    if (existing) {
      return existing;
    }
    const meta = this.inventory.getRouter(routerId);
    const creds = this.inventory.getCredentials(routerId);
    const opts: ClientTimeoutOverrides = {
      skipPermsCheck: this.inventory.runtimeConfig.skipPermsCheck,
      allowSymlinks: this.inventory.runtimeConfig.allowSymlinks,
      ...(this.otlpRecorder !== undefined ? { otlpRecorder: this.otlpRecorder } : {}),
    };
    const client = new MikrotikRestClient(meta, creds, this.logger, opts);
    this.clients.set(routerId, client);
    return client;
  }

  async closeAll(): Promise<void> {
    await Promise.all(Array.from(this.clients.values()).map((c) => c.close()));
    this.clients.clear();
  }
}
