// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  canonicalizeClientIp,
  canonicalizeRateLimitIp,
  isIpAllowed,
  parseClientIpForCidr,
  parseCidrList,
  parseIpv6ToBigIntSafe,
  type CidrRule,
  type NormalizedIp,
} from './ipCidr.js';
import type { AuthMethod, OperatorRole } from './rbac.js';
import { redactErrorMessage, redactSecrets } from './redactor.js';
import { assertNoSymlinkSegments } from './symlinkGuard.js';

export {
  canonicalizeClientIp,
  canonicalizeRateLimitIp,
  isIpAllowed,
  parseClientIpForCidr,
  parseCidrList,
  parseIpv6ToBigIntSafe,
  type CidrRule,
  type NormalizedIp,
};

export {
  APPROVAL_MODES,
  HttpRequestAuthenticator,
  MCP_SCOPES,
  OPERATOR_ROLES,
  ROLE_DEFAULT_SCOPES,
  RbacConfigError,
  TOOLSET_PROFILE_NAMES,
  isRouterVisibleToPrincipal,
  principalHasScope,
  type ApprovalMode,
  type AuthMethod,
  type HttpAuthenticatorOptions,
  type McpScope,
  type OperatorRole,
  type ScopedPrincipal,
  type ToolsetProfileName,
} from './rbac.js';

const DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024;
const MAX_PENDING_AUDIT_WRITES = 1024;
const AUDIT_ERROR_LOG_INTERVAL_MS = 10_000;
const MAX_TRACKED_RATE_CLIENTS = 10_000;

function extractTrustedForwardedHop(
  xForwardedFor: string | undefined,
  trustedProxyHops: number | undefined
): string | undefined {
  if (typeof xForwardedFor !== 'string') {
    return undefined;
  }
  const hops = xForwardedFor
    .split(',')
    .map((hop) => hop.trim())
    .filter((hop) => hop.length > 0);
  if (hops.length === 0) {
    return undefined;
  }
  const clampedHops = Math.max(1, Math.trunc(trustedProxyHops ?? 1));
  const idx = Math.max(0, hops.length - clampedHops);
  return hops[idx];
}

function cleanRemoteAddress(remoteAddress: string | undefined): string {
  return remoteAddress ? remoteAddress.trim() : '';
}

export function isTrustedProxyPeer(
  remoteAddress: string | undefined,
  trustedProxyCidrs: readonly CidrRule[] | undefined
): boolean {
  if (!trustedProxyCidrs || trustedProxyCidrs.length === 0) {
    return false;
  }
  const remote = cleanRemoteAddress(remoteAddress);
  return remote.length > 0 && isIpAllowed(remote, trustedProxyCidrs);
}

export interface ResolveClientIpOptions {
  readonly trustedProxyHops?: number;
  readonly trustedProxyCidrs?: readonly CidrRule[];
}

function canTrustForwardedHeader(
  trustProxy: boolean,
  remote: string,
  options: ResolveClientIpOptions | undefined
): boolean {
  return trustProxy && isTrustedProxyPeer(remote, options?.trustedProxyCidrs);
}

export function resolveClientIp(
  remoteAddress: string | undefined,
  xForwardedFor: string | undefined,
  trustProxy: boolean,
  options?: ResolveClientIpOptions
): string {
  const remote = cleanRemoteAddress(remoteAddress);
  if (!canTrustForwardedHeader(trustProxy, remote, options)) {
    return remote;
  }
  return extractTrustedForwardedHop(xForwardedFor, options?.trustedProxyHops) ?? remote;
}

const BEARER_SCHEME_RE = /^bearer\s+/i;

export function validateBearerToken(
  authorizationHeader: string | undefined,
  expectedToken: string
): boolean {
  if (!authorizationHeader || expectedToken.length < 32) {
    return false;
  }
  const match = BEARER_SCHEME_RE.exec(authorizationHeader);
  if (!match) {
    return false;
  }
  const supplied = authorizationHeader.slice(match[0].length);
  const a = crypto.createHash('sha256').update(supplied, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expectedToken, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAtMs: number;
}

export interface BatchRateLimitDecision extends RateLimitDecision {
  readonly deniedIndex?: number;
}

interface BucketWindow {
  timestamps: number[];
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, BucketWindow>();
  private readonly readLimit: number;
  private readonly mutationLimit: number;
  private readonly windowMs: number;

  constructor(options: { readLimit?: number; mutationLimit?: number; windowMs?: number } = {}) {
    this.readLimit = options.readLimit ?? 60;
    this.mutationLimit = options.mutationLimit ?? 15;
    this.windowMs = options.windowMs ?? 60_000;
  }

  private evictIfFull(key: string): void {
    if (this.buckets.size < MAX_TRACKED_RATE_CLIENTS || this.buckets.has(key)) {
      return;
    }
    const oldestKey = this.buckets.keys().next().value;
    if (oldestKey !== undefined) {
      this.buckets.delete(oldestKey);
    }
  }

  private pruneBucket(key: string, nowMs: number): BucketWindow {
    const cutoff = nowMs - this.windowMs;
    const existing = this.buckets.get(key) ?? { timestamps: [] };
    existing.timestamps = existing.timestamps.filter((ts) => ts > cutoff);
    this.buckets.delete(key);
    this.buckets.set(key, existing);
    return existing;
  }

  private limitFor(isMutation: boolean): number {
    return isMutation ? this.mutationLimit : this.readLimit;
  }

  private keyFor(clientId: string, isMutation: boolean): string {
    return `${canonicalizeRateLimitIp(clientId)}:${isMutation ? 'mut' : 'read'}`;
  }

  check(clientId: string, isMutation: boolean, nowMs: number = Date.now()): RateLimitDecision {
    const res = this.checkBatch(clientId, [isMutation], nowMs);
    return { allowed: res.allowed, remaining: res.remaining, resetAtMs: res.resetAtMs };
  }

  checkBatch(
    clientId: string,
    mutations: readonly boolean[],
    nowMs: number = Date.now()
  ): BatchRateLimitDecision {
    const readCount = mutations.filter((m) => !m).length;
    const mutCount = mutations.length - readCount;
    const readDenied = this.checkCapacity(clientId, false, readCount, nowMs);
    if (readDenied) {
      return { ...readDenied, deniedIndex: mutations.indexOf(false) };
    }
    const mutDenied = this.checkCapacity(clientId, true, mutCount, nowMs);
    if (mutDenied) {
      return { ...mutDenied, deniedIndex: mutations.indexOf(true) };
    }
    const lastRead = this.commitCount(clientId, false, readCount, nowMs);
    const lastMut = this.commitCount(clientId, true, mutCount, nowMs);
    const active = mutCount > 0 ? lastMut : lastRead;
    return { allowed: true, remaining: active.remaining, resetAtMs: active.resetAtMs };
  }

  private readActiveTimestamps(key: string, nowMs: number): number[] {
    const existing = this.buckets.get(key);
    if (!existing) {
      return [];
    }
    const cutoff = nowMs - this.windowMs;
    return existing.timestamps.filter((ts) => ts > cutoff);
  }

  private checkCapacity(
    clientId: string,
    isMutation: boolean,
    needed: number,
    nowMs: number
  ): RateLimitDecision | null {
    if (needed <= 0) {
      return null;
    }
    const key = this.keyFor(clientId, isMutation);
    const limit = this.limitFor(isMutation);
    const active = this.readActiveTimestamps(key, nowMs);
    if (active.length + needed > limit) {
      const oldest = active[0] ?? nowMs;
      return { allowed: false, remaining: 0, resetAtMs: oldest + this.windowMs };
    }
    return null;
  }

  private commitCount(
    clientId: string,
    isMutation: boolean,
    count: number,
    nowMs: number
  ): RateLimitDecision {
    const limit = this.limitFor(isMutation);
    if (count <= 0) {
      return { allowed: true, remaining: limit, resetAtMs: nowMs + this.windowMs };
    }
    const key = this.keyFor(clientId, isMutation);
    this.evictIfFull(key);
    const bucket = this.pruneBucket(key, nowMs);
    for (let i = 0; i < count; i += 1) {
      bucket.timestamps.push(nowMs);
    }
    return {
      allowed: true,
      remaining: Math.max(0, limit - bucket.timestamps.length),
      resetAtMs: nowMs + this.windowMs,
    };
  }
}

export interface HttpAuditEvent {
  readonly timestamp: string;
  readonly clientIp: string;
  readonly method: string;
  readonly toolName?: string;
  readonly principalId?: string;
  readonly authMethod?: AuthMethod;
  readonly role?: OperatorRole;
  readonly status: number;
  readonly outcome: string;
  readonly durationMs: number;
}

async function chmod0600IfPosix(targetPath: string): Promise<void> {
  if (process.platform !== 'win32') {
    await fs.promises.chmod(targetPath, 0o600);
  }
}

async function appendLineSecureAsync(targetPath: string, line: string): Promise<void> {
  const { O_WRONLY, O_CREAT, O_APPEND, O_NOFOLLOW } = fs.constants;
  const flags = O_WRONLY | O_CREAT | O_APPEND | (O_NOFOLLOW ?? 0);
  const handle = await fs.promises.open(targetPath, flags, 0o600);
  try {
    await handle.write(line, null, 'utf8');
    if (process.platform !== 'win32') {
      await handle.chmod(0o600);
    }
  } finally {
    await handle.close();
  }
}

export class HttpAuditLogger {
  private readonly filePath?: string;
  private readonly maxBytes: number;
  private readonly maxPendingWrites: number;
  private writeChain: Promise<void> = Promise.resolve();
  private pendingWrites = 0;
  private droppedWrites = 0;
  private lastErrorReportMs = 0;

  constructor(options: { filePath?: string; maxBytes?: number; maxPendingWrites?: number } = {}) {
    if (options.filePath !== undefined) {
      this.filePath = options.filePath;
    }
    this.maxBytes = options.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;
    this.maxPendingWrites = options.maxPendingWrites ?? MAX_PENDING_AUDIT_WRITES;
  }

  getDroppedWriteCount(): number {
    return this.droppedWrites;
  }

  private reportAsyncFailure(reason: string): void {
    const now = Date.now();
    if (now - this.lastErrorReportMs < AUDIT_ERROR_LOG_INTERVAL_MS) {
      return;
    }
    this.lastErrorReportMs = now;
    process.stderr.write(
      `${JSON.stringify({ ts: new Date(now).toISOString(), level: 'error', msg: 'HttpAuditLogger write failed', error: reason })}\n`
    );
  }

  private async rotateIfNeededAsync(targetPath: string, incomingBytes: number): Promise<void> {
    const backupPath = `${targetPath}.1`;
    const parentDir = path.dirname(targetPath);
    assertNoSymlinkSegments(parentDir, targetPath);
    assertNoSymlinkSegments(parentDir, backupPath);
    const stat = await fs.promises.lstat(targetPath).catch(() => null);
    if (stat && stat.size + incomingBytes >= this.maxBytes) {
      await fs.promises.rename(targetPath, backupPath);
      await chmod0600IfPosix(backupPath);
    }
  }

  private async writeLineToFile(targetPath: string, line: string): Promise<void> {
    const parentDir = path.dirname(targetPath);
    await fs.promises.mkdir(parentDir, { recursive: true, mode: 0o700 });
    await this.rotateIfNeededAsync(targetPath, Buffer.byteLength(line, 'utf8'));
    await appendLineSecureAsync(targetPath, line);
  }

  private enqueueFileWrite(targetPath: string, line: string): void {
    if (this.pendingWrites >= this.maxPendingWrites) {
      this.droppedWrites += 1;
      this.reportAsyncFailure(`Audit write queue limit (${this.maxPendingWrites}) reached.`);
      return;
    }
    this.pendingWrites += 1;
    this.writeChain = this.writeChain
      .then(() => this.writeLineToFile(targetPath, line))
      .catch((err) => {
        this.droppedWrites += 1;
        this.reportAsyncFailure(redactErrorMessage(err));
      })
      .finally(() => {
        this.pendingWrites = Math.max(0, this.pendingWrites - 1);
      });
  }

  log(event: HttpAuditEvent): void {
    const line = `${JSON.stringify(redactSecrets(event))}\n`;
    if (!this.filePath) {
      process.stderr.write(line);
      return;
    }
    const targetPath = this.filePath;
    const parentDir = path.dirname(targetPath);
    assertNoSymlinkSegments(parentDir, targetPath);
    assertNoSymlinkSegments(parentDir, `${targetPath}.1`);
    this.enqueueFileWrite(targetPath, line);
  }

  async flush(): Promise<void> {
    await this.writeChain;
  }
}
