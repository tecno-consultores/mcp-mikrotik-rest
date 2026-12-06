// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { redactSecrets } from './redactor.js';

const DEFAULT_AUDIT_MAX_BYTES = 10 * 1024 * 1024;
const MAX_TRACKED_RATE_CLIENTS = 10_000;

export interface CidrRule {
  readonly family: 4 | 6;
  readonly network: bigint;
  readonly mask: bigint;
  readonly raw: string;
}

function parseIpv4ToBigInt(ip: string): bigint {
  const octets = ip.split('.');
  let result = 0n;
  for (const octet of octets) {
    result = (result << 8n) | BigInt(Number.parseInt(octet, 10));
  }
  return result;
}

function expandIpv6Groups(ip: string): string[] {
  const halves = ip.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  if (halves.length === 1) {
    return left;
  }
  const missing = 8 - (left.length + right.length);
  return [...left, ...Array<string>(missing).fill('0'), ...right];
}

function normalizeIpv4MappedIpv6(ip: string): string {
  const lower = ip.toLowerCase();
  if (!lower.startsWith('::ffff:')) {
    return lower;
  }
  const tail = lower.slice('::ffff:'.length);
  return net.isIPv4(tail) ? tail : lower;
}

function parseIpv6ToBigInt(ip: string): bigint {
  const groups = expandIpv6Groups(ip);
  let result = 0n;
  for (const group of groups) {
    result = (result << 16n) | BigInt(Number.parseInt(group || '0', 16));
  }
  return result;
}

function buildMask(bits: number, prefix: number): bigint {
  if (prefix === 0) {
    return 0n;
  }
  const shift = BigInt(bits - prefix);
  const allOnes = (1n << BigInt(bits)) - 1n;
  return (allOnes >> shift) << shift;
}

const DIGITS_ONLY_RE = /^\d+$/;

function parseCidrPrefix(rawPrefix: string | undefined, bits: number, raw: string): number {
  if (rawPrefix === undefined) {
    return bits;
  }
  if (!DIGITS_ONLY_RE.test(rawPrefix)) {
    throw new Error(`Invalid CIDR prefix length in '${raw}'`);
  }
  const prefix = Number.parseInt(rawPrefix, 10);
  if (prefix > bits) {
    throw new Error(`Invalid CIDR prefix length in '${raw}'`);
  }
  return prefix;
}

function parseIpFamily(normalizedIp: string, raw: string): 4 | 6 {
  const family = net.isIP(normalizedIp);
  if (family !== 4 && family !== 6) {
    throw new Error(`Invalid CIDR IP address: '${raw}'`);
  }
  return family;
}

function splitCidrToken(trimmed: string): { readonly rawIp: string; readonly rawPrefix?: string } {
  const parts = trimmed.split('/');
  if (parts.length > 2) {
    throw new Error(`Invalid CIDR syntax: '${trimmed}'`);
  }
  return parts[1] !== undefined
    ? { rawIp: parts[0] ?? '', rawPrefix: parts[1] }
    : { rawIp: parts[0] ?? '' };
}

function parseSingleCidr(token: string): CidrRule {
  const trimmed = token.trim();
  const { rawIp, rawPrefix } = splitCidrToken(trimmed);
  const normalizedIp = normalizeIpv4MappedIpv6(rawIp);
  const family = parseIpFamily(normalizedIp, trimmed);
  const bits = family === 4 ? 32 : 128;
  const prefix = parseCidrPrefix(rawPrefix, bits, trimmed);
  const ipInt = family === 4 ? parseIpv4ToBigInt(normalizedIp) : parseIpv6ToBigInt(normalizedIp);
  const mask = buildMask(bits, prefix);
  return { family, network: ipInt & mask, mask, raw: trimmed };
}

export function parseCidrList(raw: string): CidrRule[] {
  const tokens = raw
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (tokens.length === 0) {
    throw new Error('MCP_HTTP_ALLOWED_CIDRS must contain at least one valid CIDR entry.');
  }
  return tokens.map(parseSingleCidr);
}

export function isIpAllowed(clientIp: string, rules: readonly CidrRule[]): boolean {
  const normalized = normalizeIpv4MappedIpv6(clientIp.trim());
  const family = net.isIP(normalized);
  if (family !== 4 && family !== 6) {
    return false;
  }
  const ipInt = family === 4 ? parseIpv4ToBigInt(normalized) : parseIpv6ToBigInt(normalized);
  return rules.some((rule) => rule.family === family && (ipInt & rule.mask) === rule.network);
}

function extractFirstForwardedHop(xForwardedFor: string | undefined): string | undefined {
  if (typeof xForwardedFor !== 'string') {
    return undefined;
  }
  const firstHop = xForwardedFor.split(',')[0]?.trim();
  return firstHop && firstHop.length > 0 ? firstHop : undefined;
}

export function resolveClientIp(
  remoteAddress: string | undefined,
  xForwardedFor: string | undefined,
  trustProxy: boolean
): string {
  const forwarded = trustProxy ? extractFirstForwardedHop(xForwardedFor) : undefined;
  return forwarded ?? remoteAddress?.trim() ?? '';
}

export function validateBearerToken(
  authorizationHeader: string | undefined,
  expectedToken: string
): boolean {
  if (!authorizationHeader || expectedToken.length < 32) {
    return false;
  }
  if (!authorizationHeader.startsWith('Bearer ')) {
    return false;
  }
  const supplied = authorizationHeader.slice('Bearer '.length);
  const a = crypto.createHash('sha256').update(supplied, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expectedToken, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAtMs: number;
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
    this.buckets.set(key, existing);
    return existing;
  }

  check(clientId: string, isMutation: boolean, nowMs: number = Date.now()): RateLimitDecision {
    const limit = isMutation ? this.mutationLimit : this.readLimit;
    const key = `${clientId}:${isMutation ? 'mut' : 'read'}`;
    this.evictIfFull(key);
    const bucket = this.pruneBucket(key, nowMs);
    return this.evaluateBucket(bucket, limit, nowMs);
  }

  private evaluateBucket(bucket: BucketWindow, limit: number, nowMs: number): RateLimitDecision {
    if (bucket.timestamps.length >= limit) {
      const oldest = bucket.timestamps[0] ?? nowMs;
      return { allowed: false, remaining: 0, resetAtMs: oldest + this.windowMs };
    }
    bucket.timestamps.push(nowMs);
    return {
      allowed: true,
      remaining: limit - bucket.timestamps.length,
      resetAtMs: nowMs + this.windowMs,
    };
  }
}

export interface HttpAuditEvent {
  readonly timestamp: string;
  readonly clientIp: string;
  readonly method: string;
  readonly toolName?: string;
  readonly status: number;
  readonly outcome: string;
  readonly durationMs: number;
}

export class HttpAuditLogger {
  private readonly filePath?: string;
  private readonly maxBytes: number;

  constructor(options: { filePath?: string; maxBytes?: number } = {}) {
    if (options.filePath !== undefined) {
      this.filePath = options.filePath;
    }
    this.maxBytes = options.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;
  }

  private rotateIfNeeded(targetPath: string, incomingBytes: number): void {
    if (!fs.existsSync(targetPath)) {
      return;
    }
    const stat = fs.statSync(targetPath);
    if (stat.size + incomingBytes >= this.maxBytes) {
      fs.renameSync(targetPath, `${targetPath}.1`);
    }
  }

  log(event: HttpAuditEvent): void {
    const line = `${JSON.stringify(redactSecrets(event))}\n`;
    if (!this.filePath) {
      process.stderr.write(line);
      return;
    }
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    this.rotateIfNeeded(this.filePath, Buffer.byteLength(line, 'utf8'));
    fs.appendFileSync(this.filePath, line, { encoding: 'utf8', mode: 0o600 });
  }
}
