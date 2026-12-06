// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { Pool, type buildConnector, type Dispatcher } from 'undici';
import type { FleetInventory, RouterMetadata } from '../config/inventory.js';
import { hasControlCharacters, redactErrorMessage } from '../security/redactor.js';
import { ResponseTooLargeError } from '../security/ssrfGuard.js';
import type { Logger } from '../utils/logger.js';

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
  'tool/mac-server',
  'tool/mac-server/mac-winbox',
  'tool/mac-server/ping',
  'ip/firewall/connection/tracking',
  'ip/settings',
  'ipv6/settings',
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
  if (actual.length !== 64 || expectedSha256.length !== 64) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(actual, 'utf8'), Buffer.from(expectedSha256, 'utf8'));
}

function loadCaPem(caCertPath: string | undefined): Buffer | undefined {
  return caCertPath ? fs.readFileSync(caCertPath) : undefined;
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
  const candidate = servername || hostname;
  return net.isIP(candidate) === 0 ? candidate : undefined;
}

const POOL_MAX_CONNECTIONS = 8;
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);
const MAX_IDEMPOTENT_RETRIES = 2;
const RETRY_BASE_DELAY_MS = 50;

function buildPinnedTlsOptions(
  opts: Parameters<buildConnector.connector>[0],
  router: RouterMetadata,
  caBuffer: Buffer | undefined
): tls.ConnectionOptions {
  const expectedPin = router.tls_fingerprint_sha256!;
  const sni = resolveTlsServername(opts.servername, opts.hostname);
  return {
    host: opts.hostname,
    port: Number(opts.port || 443),
    minVersion: 'TLSv1.2',
    timeout: TIMEOUT_CONNECT_MS,
    ...(sni !== undefined ? { servername: sni } : {}),
    ...(caBuffer !== undefined ? { ca: caBuffer } : {}),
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
  caBuffer: Buffer | undefined
): buildConnector.connector {
  const expectedPin = router.tls_fingerprint_sha256!;
  return (opts, cb) => {
    let settled = false;
    const finishErr = (err: Error): void => {
      if (!settled) {
        settled = true;
        cb(err, null);
      }
    };
    const finishOk = (sock: tls.TLSSocket): void => {
      if (!settled) {
        settled = true;
        cb(null, sock);
      }
    };
    const socket = tls.connect(buildPinnedTlsOptions(opts, router, caBuffer));
    socket.once('error', finishErr);
    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate();
      if (!verifyPinnedFingerprint(peer.fingerprint256, expectedPin)) {
        const pinErr = makePinMismatchError(router.router_id);
        socket.destroy();
        finishErr(pinErr);
        return;
      }
      socket.off('error', finishErr);
      finishOk(socket);
    });
  };
}

function createRouterPool(router: RouterMetadata, logger?: Logger): Pool {
  const caBuffer = loadCaPem(router.ca_cert_path);
  const basePoolOpts = {
    connections: POOL_MAX_CONNECTIONS,
    connectTimeout: TIMEOUT_CONNECT_MS,
    keepAliveTimeout: 30_000,
  };
  if (router.tls_fingerprint_sha256 !== undefined) {
    return new Pool(router.origin, {
      ...basePoolOpts,
      connect: createPinnedTlsConnector(router, caBuffer),
    });
  }
  if (router.allow_insecure_tls) {
    logger?.warn('Insecure TLS opt-in enabled for lab router', { router_id: router.router_id });
    return new Pool(router.origin, {
      ...basePoolOpts,
      connect: { minVersion: 'TLSv1.2', rejectUnauthorized: false },
    });
  }
  return new Pool(router.origin, {
    ...basePoolOpts,
    connect: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ...(caBuffer !== undefined ? { ca: caBuffer } : {}),
    },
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

export interface PrintQueryOptions {
  readonly proplist?: readonly string[];
  readonly query?: readonly string[];
  readonly timeoutTier?: TimeoutTier;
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

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class MikrotikRestClient {
  readonly router: RouterMetadata;
  private readonly pool: Pool;
  private readonly authHeader: string;

  constructor(
    router: RouterMetadata,
    credentials: { readonly username: string; readonly password: string },
    logger?: Logger
  ) {
    this.router = router;
    this.pool = createRouterPool(router, logger);
    const token = Buffer.from(`${credentials.username}:${credentials.password}`, 'utf8').toString(
      'base64'
    );
    this.authHeader = `Basic ${token}`;
  }

  private resolveTimeout(tier: TimeoutTier = 'standard'): number {
    return tier === 'diagnostic' ? TIMEOUT_DIAGNOSTIC_MS : TIMEOUT_STANDARD_MS;
  }

  private buildRestPath(menuPath: string): string {
    let clean = menuPath;
    while (clean.startsWith('/')) {
      clean = clean.slice(1);
    }
    if (hasControlCharacters(clean) || clean.includes('..') || clean.includes('\\')) {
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
    return this.executePooledRequest({
      method: options.method,
      path: this.buildRestPath(options.restPath),
      headers,
      ...(serialized !== undefined ? { body: serialized } : {}),
      timeoutMs,
    });
  }

  private async executePooledRequest(params: {
    readonly method: Dispatcher.HttpMethod;
    readonly path: string;
    readonly headers: Record<string, string>;
    readonly body?: string;
    readonly timeoutMs: number;
  }): Promise<unknown> {
    const maxAttempts = isIdempotentReadRequest(params.method, params.path)
      ? MAX_IDEMPOTENT_RETRIES + 1
      : 1;
    return this.executeWithRetry(params, maxAttempts);
  }

  private async executeWithRetry(
    params: {
      readonly method: Dispatcher.HttpMethod;
      readonly path: string;
      readonly headers: Record<string, string>;
      readonly body?: string;
      readonly timeoutMs: number;
    },
    maxAttempts: number,
    attempt = 1
  ): Promise<unknown> {
    try {
      return await this.sendOnce(params);
    } catch (err) {
      if (attempt >= maxAttempts || !isRetryableRestError(err)) {
        throw err;
      }
      await sleepMs(RETRY_BASE_DELAY_MS * attempt);
      return this.executeWithRetry(params, maxAttempts, attempt + 1);
    }
  }

  private async sendOnce(params: {
    readonly method: Dispatcher.HttpMethod;
    readonly path: string;
    readonly headers: Record<string, string>;
    readonly body?: string;
    readonly timeoutMs: number;
  }): Promise<unknown> {
    let response: Dispatcher.ResponseData;
    try {
      response = await this.pool.request({
        method: params.method,
        path: params.path,
        headers: params.headers,
        ...(params.body !== undefined ? { body: params.body } : {}),
        headersTimeout: params.timeoutMs,
        bodyTimeout: params.timeoutMs,
      });
    } catch (err) {
      throw this.mapTransportError(err);
    }
    return this.handleResponse(response);
  }

  private mapTransportError(err: unknown): MikrotikRestError {
    if (err instanceof MikrotikRestError) {
      return err;
    }
    const rawCode = (err as { code?: unknown })?.code;
    const code = typeof rawCode === 'string' ? rawCode : 'TRANSPORT_ERROR';
    return new MikrotikRestError({
      code,
      message: redactErrorMessage(err),
      routerId: this.router.router_id,
    });
  }

  private async handleResponse(response: Dispatcher.ResponseData): Promise<unknown> {
    const text = await readBoundedBody(response.body, MAX_REST_BODY_BYTES);
    const parsed = parseJsonOrText(text);
    if (response.statusCode >= 400) {
      throw new MikrotikRestError({
        code: response.statusCode === 403 ? 'INSUFFICIENT_POLICY' : 'ROUTEROS_HTTP_ERROR',
        status: response.statusCode,
        message: extractRestErrorDetail(parsed, response.statusCode),
        routerId: this.router.router_id,
      });
    }
    return parsed;
  }

  async get<T = unknown>(menuPath: string, timeoutTier: TimeoutTier = 'standard'): Promise<T> {
    return (await this.request({ method: 'GET', restPath: menuPath, timeoutTier })) as T;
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
    const result = await this.request({
      method: 'POST',
      restPath: `${menuPath}/print`,
      body: buildPrintPayload(options),
      timeoutTier: options.timeoutTier ?? 'standard',
    });
    return Array.isArray(result) ? (result as T[]) : [];
  }

  async postCommand<T = unknown>(
    menuCommandPath: string,
    payload: Record<string, unknown> = {},
    timeoutTier: TimeoutTier = 'standard'
  ): Promise<T> {
    return (await this.request({
      method: 'POST',
      restPath: menuCommandPath,
      body: payload,
      timeoutTier,
    })) as T;
  }

  async put<T = unknown>(
    menuPath: string,
    payload: Record<string, unknown>,
    timeoutTier: TimeoutTier = 'standard'
  ): Promise<T> {
    return (await this.request({
      method: 'PUT',
      restPath: menuPath,
      body: payload,
      timeoutTier,
    })) as T;
  }

  async patch<T = unknown>(
    menuItemPath: string,
    payload: Record<string, unknown>,
    timeoutTier: TimeoutTier = 'standard'
  ): Promise<T> {
    return (await this.request({
      method: 'PATCH',
      restPath: menuItemPath,
      body: payload,
      timeoutTier,
    })) as T;
  }

  async delete(menuItemPath: string, timeoutTier: TimeoutTier = 'standard'): Promise<void> {
    await this.request({ method: 'DELETE', restPath: menuItemPath, timeoutTier });
  }

  async close(): Promise<void> {
    await this.pool.close();
  }
}

export class MikrotikClientRegistry {
  private readonly clients = new Map<string, MikrotikRestClient>();
  private readonly inventory: FleetInventory;
  private readonly logger?: Logger;

  constructor(inventory: FleetInventory, logger?: Logger) {
    this.inventory = inventory;
    if (logger !== undefined) {
      this.logger = logger;
    }
  }

  getClient(routerId: string): MikrotikRestClient {
    const existing = this.clients.get(routerId);
    if (existing) {
      return existing;
    }
    const meta = this.inventory.getRouter(routerId);
    const creds = this.inventory.getCredentials(routerId);
    const client = new MikrotikRestClient(meta, creds, this.logger);
    this.clients.set(routerId, client);
    return client;
  }

  async closeAll(): Promise<void> {
    await Promise.all(Array.from(this.clients.values()).map((c) => c.close()));
    this.clients.clear();
  }
}
