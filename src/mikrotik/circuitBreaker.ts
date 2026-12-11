// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerSnapshot {
  readonly state: CircuitState;
  readonly consecutiveFailures: number;
  readonly openUntilMs: number | null;
}

export interface RouterCircuitBreakerOptions {
  readonly routerId?: string;
  readonly failureThreshold?: number;
  readonly openDurationMs?: number;
  readonly now?: () => number;
}

export const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 3;
export const DEFAULT_CIRCUIT_OPEN_DURATION_MS = 30_000;

const NON_TRIPPING_ERROR_CODES: ReadonlySet<string> = new Set([
  'RESPONSE_TOO_LARGE',
  'INSUFFICIENT_POLICY',
  'CLIENT_DISCONNECTED',
]);

export class CircuitBreakerOpenError extends Error {
  readonly code = 'CIRCUIT_OPEN';
  readonly routerId: string;
  readonly openUntilMs: number;
  readonly retryAfterMs: number;

  constructor(options: {
    readonly routerId: string;
    readonly openUntilMs: number;
    readonly retryAfterMs: number;
    readonly reason?: 'OPEN' | 'HALF_OPEN_PROBE_IN_FLIGHT';
  }) {
    const prefix =
      options.reason === 'HALF_OPEN_PROBE_IN_FLIGHT'
        ? `Circuit breaker HALF_OPEN probe already in flight for router '${options.routerId}'`
        : `Circuit breaker is OPEN for router '${options.routerId}'`;
    super(`${prefix}; retry after ${options.retryAfterMs}ms.`);
    this.name = 'CircuitBreakerOpenError';
    this.routerId = options.routerId;
    this.openUntilMs = options.openUntilMs;
    this.retryAfterMs = options.retryAfterMs;
  }
}

function defaultNow(): number {
  return Date.now();
}

function normalizePositiveInt(
  value: number | undefined,
  fallback: number,
  fieldName: string
): number {
  if (value === undefined) {
    return fallback;
  }
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`${fieldName} must be a positive integer.`);
  }
  return value;
}

function readNumericStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) {
    return undefined;
  }
  const status = (err as { status?: unknown }).status;
  return typeof status === 'number' ? status : undefined;
}

function readErrorCode(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) {
    return undefined;
  }
  const code = (err as { code?: unknown }).code;
  return typeof code === 'string' ? code : undefined;
}

export function isClientDisconnectedError(err: unknown): boolean {
  return readErrorCode(err) === 'CLIENT_DISCONNECTED';
}

export function isCircuitTrippingError(err: unknown): boolean {
  const code = readErrorCode(err);
  if (code !== undefined && NON_TRIPPING_ERROR_CODES.has(code)) {
    return false;
  }
  const status = readNumericStatus(err);
  return status === undefined || status >= 500;
}

export class RouterCircuitBreaker {
  private readonly routerId: string;
  private readonly failureThreshold: number;
  private readonly openDurationMs: number;
  private readonly now: () => number;

  private state: CircuitState = 'CLOSED';
  private consecutiveFailures = 0;
  private openUntilMs: number | null = null;

  constructor(options: RouterCircuitBreakerOptions = {}) {
    this.routerId = options.routerId ?? 'unknown';
    this.failureThreshold = normalizePositiveInt(
      options.failureThreshold,
      DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
      'failureThreshold'
    );
    this.openDurationMs = normalizePositiveInt(
      options.openDurationMs,
      DEFAULT_CIRCUIT_OPEN_DURATION_MS,
      'openDurationMs'
    );
    this.now = options.now ?? defaultNow;
  }

  private isOpenWindowExpired(nowMs: number): boolean {
    return this.openUntilMs !== null && nowMs >= this.openUntilMs;
  }

  private tripOpen(nowMs: number): void {
    this.state = 'OPEN';
    this.openUntilMs = nowMs + this.openDurationMs;
  }

  private handleOpenRequest(nowMs: number): void {
    if (this.openUntilMs !== null && nowMs < this.openUntilMs) {
      throw new CircuitBreakerOpenError({
        routerId: this.routerId,
        openUntilMs: this.openUntilMs,
        retryAfterMs: this.openUntilMs - nowMs,
        reason: 'OPEN',
      });
    }
    this.state = 'HALF_OPEN';
    this.openUntilMs = null;
  }

  beforeRequest(nowMs?: number): void {
    const ts = nowMs ?? this.now();
    if (this.state === 'OPEN') {
      this.handleOpenRequest(ts);
      return;
    }
    if (this.state === 'HALF_OPEN') {
      throw new CircuitBreakerOpenError({
        routerId: this.routerId,
        openUntilMs: ts + this.openDurationMs,
        retryAfterMs: this.openDurationMs,
        reason: 'HALF_OPEN_PROBE_IN_FLIGHT',
      });
    }
  }

  recordSuccess(): void {
    this.state = 'CLOSED';
    this.consecutiveFailures = 0;
    this.openUntilMs = null;
  }

  recordNonTrippingResponse(): void {
    if (this.state === 'HALF_OPEN') {
      this.recordSuccess();
    }
  }

  releaseHalfOpenProbe(nowMs?: number): void {
    if (this.state === 'HALF_OPEN') {
      this.state = 'OPEN';
      this.openUntilMs = nowMs ?? this.now();
    }
  }

  recordFailure(nowMs?: number): void {
    const ts = nowMs ?? this.now();
    this.consecutiveFailures += 1;
    if (this.state === 'HALF_OPEN' || this.consecutiveFailures >= this.failureThreshold) {
      this.tripOpen(ts);
    }
  }

  getSnapshot(nowMs?: number): CircuitBreakerSnapshot {
    const ts = nowMs ?? this.now();
    if (this.state === 'OPEN' && this.isOpenWindowExpired(ts)) {
      return {
        state: 'HALF_OPEN',
        consecutiveFailures: this.consecutiveFailures,
        openUntilMs: null,
      };
    }
    return {
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      openUntilMs: this.openUntilMs,
    };
  }

  reset(): void {
    this.recordSuccess();
  }
}
