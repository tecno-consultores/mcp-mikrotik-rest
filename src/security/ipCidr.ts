// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';

const DIGITS_ONLY_RE = /^\d+$/;
const HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i;
const SAFE_ZONE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const IPV4_MAPPED_PREFIX_MASK = 0xffffn << 32n;
const IPV4_MAPPED_HIGH_MASK = ~0xffffffffn;
const IPV4_COMPAT_HIGH_MASK = ~0xffffffffn;
const IPV4_TRANSLATED_PREFIX = 0xffffn << 48n;
const NAT64_WELL_KNOWN_PREFIX = 0x0064ff9bn << 96n;
const NAT64_HIGH_MASK = ~0xffffffffn;
const NAT64_LOCAL_MASK = ((1n << 48n) - 1n) << 80n;
const NAT64_LOCAL_NET = 0x0064ff9b0001n << 80n;
const DISCARD_ONLY_NET = 0x0100000000000000n << 64n;
const TEREDO_MASK = 0xffffffffn << 96n;
const TEREDO_NET = 0x20010000n << 96n;
const SIX_TO_FOUR_MASK = 0xffffn << 112n;
const SIX_TO_FOUR_NET = 0x2002n << 112n;
const SITE_LOCAL_MASK = 0xffc0n << 112n;
const SITE_LOCAL_NET = 0xfec0n << 112n;
const FE80_LINK_LOCAL_MASK = 0xffc0n << 112n;
const FE80_LINK_LOCAL_NET = 0xfe80n << 112n;
const FC00_ULA_MASK = 0xfe00n << 112n;
const FC00_ULA_NET = 0xfc00n << 112n;
const FF00_MULTICAST_MASK = 0xff00n << 112n;
const FF00_MULTICAST_NET = 0xff00n << 112n;
const IPV6_SLASH64_MASK = ((1n << 64n) - 1n) << 64n;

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

export function parseIpv4ToBigInt(ip: string): bigint {
  const octets = ip.split('.');
  let result = 0n;
  for (const octet of octets) {
    result = (result << 8n) | BigInt(Number.parseInt(octet, 10));
  }
  return result;
}

export function ipv4BigIntToString(val: bigint): string {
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
  return missing >= 1 ? [...left, ...Array<string>(missing).fill('0'), ...right] : null;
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

function isNat64BigInt(v6: bigint): boolean {
  return (v6 & NAT64_HIGH_MASK) === NAT64_WELL_KNOWN_PREFIX;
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

export function canonicalizeRateLimitIp(rawIp: string): string {
  const parsed = parseClientIpForCidr(rawIp);
  if (!parsed) {
    return rawIp.trim().toLowerCase();
  }
  if (parsed.family === 4) {
    return ipv4BigIntToString(parsed.value);
  }
  const slash64 = parsed.value & IPV6_SLASH64_MASK;
  return `${slash64.toString(16).padStart(32, '0')}/64`;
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

export function parseCidrList(raw: string, envLabel = 'MCP_HTTP_ALLOWED_CIDRS'): CidrRule[] {
  const tokens = raw
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (tokens.length === 0) {
    throw new Error(`${envLabel} must contain at least one valid CIDR entry.`);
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

export function stripIpv6Brackets(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

const IPV4_PRIVATE_FIRST_OCTETS = new Set([0, 10, 127]);

function isRfc1918Pair(a: number, b: number): boolean {
  if (a === 192) {
    return b === 168;
  }
  return a === 172 && b >= 16 && b <= 31;
}

function isIpv4FirstOctetPrivate(a: number, b: number): boolean {
  return IPV4_PRIVATE_FIRST_OCTETS.has(a) || isRfc1918Pair(a, b);
}

function isCgnatIpv4(a: number, b: number): boolean {
  return a === 100 && b >= 64 && b <= 127;
}

function isIpv4SecondaryReserved(a: number, b: number): boolean {
  return (a === 169 && b === 254) || isCgnatIpv4(a, b) || a >= 224;
}

export function isPrivateOrReservedIpv4BigInt(v4: bigint): boolean {
  const a = Number((v4 >> 24n) & 0xffn);
  const b = Number((v4 >> 16n) & 0xffn);
  return isIpv4FirstOctetPrivate(a, b) || isIpv4SecondaryReserved(a, b);
}

function isReservedIpv6Prefix(v6: bigint): boolean {
  return (
    (v6 & FC00_ULA_MASK) === FC00_ULA_NET ||
    isLinkLocalIpv6BigInt(v6) ||
    (v6 & FF00_MULTICAST_MASK) === FF00_MULTICAST_NET
  );
}

function isSpecialIpv6PrefixA(v6: bigint): boolean {
  const high96 = v6 & IPV4_COMPAT_HIGH_MASK;
  return (
    high96 === 0n ||
    high96 === IPV4_TRANSLATED_PREFIX ||
    (v6 & NAT64_LOCAL_MASK) === NAT64_LOCAL_NET
  );
}

function isSpecialIpv6PrefixB(v6: bigint): boolean {
  return (
    (v6 & IPV6_SLASH64_MASK) === DISCARD_ONLY_NET ||
    (v6 & TEREDO_MASK) === TEREDO_NET ||
    (v6 & SIX_TO_FOUR_MASK) === SIX_TO_FOUR_NET ||
    (v6 & SITE_LOCAL_MASK) === SITE_LOCAL_NET
  );
}

function isBlockedIpv6BigInt(v6: bigint): boolean {
  if (isSpecialIpv6PrefixA(v6) || isSpecialIpv6PrefixB(v6)) {
    return true;
  }
  if (isNat64BigInt(v6)) {
    return isPrivateOrReservedIpv4BigInt(v6 & 0xffffffffn);
  }
  return isReservedIpv6Prefix(v6);
}

export function isLocalhostHostname(hostname: string): boolean {
  const lower = stripIpv6Brackets(hostname.trim().toLowerCase());
  return lower === 'localhost' || lower.endsWith('.localhost');
}

function isLoopbackOrZeroIpv4BigInt(v4: bigint): boolean {
  const firstOctet = Number((v4 >> 24n) & 0xffn);
  return firstOctet === 0 || firstOctet === 127;
}

function isLoopbackOrZeroIpv6BigInt(v6: bigint): boolean {
  if (isNat64BigInt(v6)) {
    return isLoopbackOrZeroIpv4BigInt(v6 & 0xffffffffn);
  }
  return v6 === 0n || v6 === 1n;
}

export function isLoopbackOrUnspecifiedIp(raw: string): boolean {
  if (isLocalhostHostname(raw)) {
    return true;
  }
  const parsed = parseClientIpForCidr(stripIpv6Brackets(raw.trim()));
  if (!parsed) {
    return false;
  }
  return parsed.family === 4
    ? isLoopbackOrZeroIpv4BigInt(parsed.value)
    : isLoopbackOrZeroIpv6BigInt(parsed.value);
}

export function isBlockedNonPublicIp(raw: string): boolean {
  if (isLocalhostHostname(raw)) {
    return true;
  }
  const bare = stripIpv6Brackets(raw.trim());
  const parsed = parseClientIpForCidr(bare);
  if (!parsed) {
    return false;
  }
  return parsed.family === 4
    ? isPrivateOrReservedIpv4BigInt(parsed.value)
    : isBlockedIpv6BigInt(parsed.value);
}

export function isPublicRoutableIp(raw: string): boolean {
  if (isLocalhostHostname(raw)) {
    return false;
  }
  const parsed = parseClientIpForCidr(stripIpv6Brackets(raw.trim()));
  if (!parsed) {
    return false;
  }
  return parsed.family === 4
    ? !isPrivateOrReservedIpv4BigInt(parsed.value)
    : !isBlockedIpv6BigInt(parsed.value);
}
