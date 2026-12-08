// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import type { AuthMethod, OperatorRole } from './rbac.js';
import { redactSecrets } from './redactor.js';
import { assertNoSymlinkSegments } from './symlinkGuard.js';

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
const MAX_TRACKED_RATE_CLIENTS = 10_000;
const DIGITS_ONLY_RE = /^\d+$/;
const HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i;
const SAFE_ZONE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const IPV4_MAPPED_PREFIX_MASK = 0xffffn << 32n;
const IPV4_MAPPED_HIGH_MASK = ~0xffffffffn;
const FE80_LINK_LOCAL_MASK = 0xffc0n << 112n;
const FE80_LINK_LOCAL_NET = 0xfe80n << 112n;

export interface NormalizedIp {
  readonly family: 4 | 6;
  readonly value: bigint;
  readonly wasMappedV6: boolean;
}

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

function ipv4BigIntToString(val: bigint): string {
  const a = (val >> 24n) & 0xffn;
  const b = (val >> 16n) & 0xffn;
  const c = (val >> 8n) & 0xffn;
  const d = val & 0xffn;
  return `${a}.${b}.${c}.${d}`;
}

function replaceEmbeddedIpv4Tail(ip: string): string {
  const lastColon = ip.lastIndexOf(':');
  if (lastColon === -1 || !ip.includes('.')) {
    return ip;
  }
  const tail = ip.slice(lastColon + 1);
  if (!net.isIPv4(tail)) {
    return ip;
  }
  const v4 = parseIpv4ToBigInt(tail);
  const hi = ((v4 >> 16n) & 0xffffn).toString(16);
  const lo = (v4 & 0xffffn).toString(16);
  return `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
}

function splitColonGroups(part: string | undefined): string[] {
  return part ? part.split(':') : [];
}

function expandIpv6Groups(ip: string): string[] | null {
  const pureHex = replaceEmbeddedIpv4Tail(ip.toLowerCase());
  const halves = pureHex.split('::');
  if (halves.length > 2) {
    return null;
  }
  const left = splitColonGroups(halves[0]);
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = splitColonGroups(halves[1]);
  const missing = 8 - (left.length + right.length);
  return missing >= 0 ? [...left, ...Array<string>(missing).fill('0'), ...right] : null;
}

export function parseIpv6ToBigIntSafe(ip: string): bigint | null {
  const groups = expandIpv6Groups(ip);
  if (!groups) {
    return null;
  }
  let result = 0n;
  for (const group of groups) {
    const token = group || '0';
    if (!HEX_GROUP_RE.test(token)) {
      return null;
    }
    result = (result << 16n) | BigInt(Number.parseInt(token, 16));
  }
  return result;
}

function isIpv4MappedBigInt(v6: bigint): boolean {
  return (v6 & IPV4_MAPPED_HIGH_MASK) === IPV4_MAPPED_PREFIX_MASK;
}

function isLinkLocalIpv6BigInt(v6: bigint): boolean {
  return (v6 & FE80_LINK_LOCAL_MASK) === FE80_LINK_LOCAL_NET;
}

function normalizeParsedIpv6(trimmed: string): NormalizedIp | null {
  const v6 = parseIpv6ToBigIntSafe(trimmed);
  if (v6 === null) {
    return null;
  }
  return isIpv4MappedBigInt(v6)
    ? { family: 4, value: v6 & 0xffffffffn, wasMappedV6: true }
    : { family: 6, value: v6, wasMappedV6: false };
}

function parseStrictCidrAddress(rawIp: string): NormalizedIp | null {
  const trimmed = rawIp.trim();
  if (trimmed.includes('%')) {
    return null;
  }
  const fam = net.isIP(trimmed);
  if (fam === 4) {
    return { family: 4, value: parseIpv4ToBigInt(trimmed), wasMappedV6: false };
  }
  return fam === 6 ? normalizeParsedIpv6(trimmed) : null;
}

function isValidZoneSplit(addrPart: string, zonePart: string): boolean {
  return SAFE_ZONE_ID_RE.test(zonePart) && !addrPart.includes('.') && net.isIP(addrPart) === 6;
}

function parseLinkLocalWithZone(trimmed: string): NormalizedIp | null {
  const pctIdx = trimmed.indexOf('%');
  const addrPart = trimmed.slice(0, pctIdx);
  const zonePart = trimmed.slice(pctIdx + 1);
  if (!isValidZoneSplit(addrPart, zonePart)) {
    return null;
  }
  const v6 = parseIpv6ToBigIntSafe(addrPart);
  if (v6 === null || !isLinkLocalIpv6BigInt(v6)) {
    return null;
  }
  return { family: 6, value: v6, wasMappedV6: false };
}

export function parseClientIpForCidr(rawIp: string): NormalizedIp | null {
  const trimmed = rawIp.trim();
  return trimmed.includes('%') ? parseLinkLocalWithZone(trimmed) : parseStrictCidrAddress(trimmed);
}

export function canonicalizeClientIp(rawIp: string): string {
  const parsed = parseClientIpForCidr(rawIp);
  if (!parsed) {
    return rawIp.trim().toLowerCase();
  }
  if (parsed.family === 4) {
    return ipv4BigIntToString(parsed.value);
  }
  return parsed.value.toString(16).padStart(32, '0');
}

function buildMask(bits: number, prefix: number): bigint {
  if (prefix === 0) {
    return 0n;
  }
  const shift = BigInt(bits - prefix);
  const allOnes = (1n << BigInt(bits)) - 1n;
  return (allOnes >> shift) << shift;
}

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

function splitCidrToken(trimmed: string): { readonly rawIp: string; readonly rawPrefix?: string } {
  const parts = trimmed.split('/');
  if (parts.length > 2) {
    throw new Error(`Invalid CIDR syntax: '${trimmed}'`);
  }
  return parts[1] !== undefined
    ? { rawIp: parts[0] ?? '', rawPrefix: parts[1] }
    : { rawIp: parts[0] ?? '' };
}

function resolveMappedPrefix(
  rawPrefix: string | undefined,
  wasMappedV6: boolean,
  trimmed: string
): number {
  if (!wasMappedV6 || rawPrefix === undefined) {
    return parseCidrPrefix(rawPrefix, 32, trimmed);
  }
  const v6Prefix = parseCidrPrefix(rawPrefix, 128, trimmed);
  if (v6Prefix < 96) {
    throw new Error(`Invalid CIDR prefix length in '${trimmed}'`);
  }
  return v6Prefix - 96;
}

function parseSingleCidr(token: string): CidrRule {
  const trimmed = token.trim();
  const { rawIp, rawPrefix } = splitCidrToken(trimmed);
  const parsed = parseStrictCidrAddress(rawIp);
  if (!parsed) {
    throw new Error(`Invalid CIDR IP address: '${trimmed}'`);
  }
  const bits = parsed.family === 4 ? 32 : 128;
  const prefix =
    parsed.family === 4
      ? resolveMappedPrefix(rawPrefix, parsed.wasMappedV6, trimmed)
      : parseCidrPrefix(rawPrefix, 128, trimmed);
  const mask = buildMask(bits, prefix);
  return { family: parsed.family, network: parsed.value & mask, mask, raw: trimmed };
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
  const parsed = parseClientIpForCidr(clientIp);
  if (!parsed) {
    return false;
  }
  return rules.some(
    (rule) => rule.family === parsed.family && (parsed.value & rule.mask) === rule.network
  );
}

function extractTrustedForwardedHop(
  xForwardedFor: string | undefined,
  trustedProxyHops: number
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
  const clampedHops = Math.max(1, Math.trunc(trustedProxyHops));
  const idx = Math.max(0, hops.length - clampedHops);
  return hops[idx];
}

function cleanRemoteAddress(remoteAddress: string | undefined): string {
  return remoteAddress ? remoteAddress.trim() : '';
}

export function resolveClientIp(
  remoteAddress: string | undefined,
  xForwardedFor: string | undefined,
  trustProxy: boolean,
  trustedProxyHops = 1
): string {
  if (!trustProxy) {
    return cleanRemoteAddress(remoteAddress);
  }
  return (
    extractTrustedForwardedHop(xForwardedFor, trustedProxyHops) ?? cleanRemoteAddress(remoteAddress)
  );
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
    return `${canonicalizeClientIp(clientId)}:${isMutation ? 'mut' : 'read'}`;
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
  private writeChain: Promise<void> = Promise.resolve();

  constructor(options: { filePath?: string; maxBytes?: number } = {}) {
    if (options.filePath !== undefined) {
      this.filePath = options.filePath;
    }
    this.maxBytes = options.maxBytes ?? DEFAULT_AUDIT_MAX_BYTES;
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
    this.writeChain = this.writeChain
      .then(() => this.writeLineToFile(targetPath, line))
      .catch(() => undefined);
  }

  async flush(): Promise<void> {
    await this.writeChain;
  }
}
