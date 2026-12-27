// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { isIpAllowed, parseCidrList } from '../../security/httpAuth.js';
import { redactErrorMessage, redactSecrets } from '../../security/redactor.js';

export interface LiveDiagnosticParams {
  readonly tool: 'ping' | 'traceroute';
  readonly target: string;
  readonly count?: number;
  readonly vrf?: string;
  readonly src_address?: string;
  readonly interface?: string;
  readonly size?: number;
  readonly do_not_fragment?: boolean;
  readonly max_hops?: number;
  readonly ip_version?: 'ipv4' | 'ipv6';
}

export interface PingSummary {
  readonly sent: number;
  readonly received: number;
  readonly packet_loss_pct: number;
  readonly rtt_min_ms: number | null;
  readonly rtt_avg_ms: number | null;
  readonly rtt_max_ms: number | null;
}

const RTT_UNIT_MS: Readonly<Record<string, number>> = {
  s: 1000,
  ms: 1,
  us: 0.001,
  ns: 0.000001,
};
const RTT_TOKEN_RE = /([0-9.]{1,16})(ms|us|ns|s)/gi;
const RTT_INT_RE = /^\d{1,12}$/;
const RTT_DEC_RE = /^\d{1,12}\.\d{1,6}$/;
const DIGITS_1_2_RE = /^\d{1,2}$/;
const DIGITS_2_RE = /^\d{2}$/;
const DECIMAL_SECONDS_FRAC_RE = /^\d{2}\.\d{1,6}$/;

function isValidRttNumber(value: string): boolean {
  return RTT_INT_RE.test(value) || RTT_DEC_RE.test(value);
}

function isValidDecimalSeconds(value: string): boolean {
  return DIGITS_2_RE.test(value) || DECIMAL_SECONDS_FRAC_RE.test(value);
}

function accumulateRttToken(match: RegExpMatchArray): number | null {
  const numStr = match[1]!;
  if (!isValidRttNumber(numStr)) {
    return null;
  }
  const multiplier = RTT_UNIT_MS[match[2]!.toLowerCase()] ?? 0;
  return Number(numStr) * multiplier;
}

function parseCompoundRttMs(text: string): number | null {
  const compact = text.replaceAll(/\s+/g, '');
  let totalMs = 0;
  let consumed = 0;
  for (const match of compact.matchAll(RTT_TOKEN_RE)) {
    const partMs = accumulateRttToken(match);
    if (partMs === null) {
      return null;
    }
    totalMs += partMs;
    consumed += match[0].length;
  }
  return consumed === compact.length && consumed > 0 ? Number(totalMs.toFixed(3)) : null;
}

function isValidColonRttParts(parts: readonly string[]): boolean {
  return (
    parts.length === 3 &&
    DIGITS_1_2_RE.test(parts[0]!) &&
    DIGITS_2_RE.test(parts[1]!) &&
    isValidDecimalSeconds(parts[2]!)
  );
}

function parseColonRttMs(trimmed: string): number | null {
  const parts = trimmed.split(':');
  if (!isValidColonRttParts(parts)) {
    return null;
  }
  const seconds = Number(parts[0]) * 3600 + Number(parts[1]) * 60 + Number(parts[2]);
  return Number((seconds * 1000).toFixed(3));
}

export function parseMsValue(raw: unknown): number | null {
  if (typeof raw !== 'string') {
    return parseRouterOsNumber(raw);
  }
  const trimmed = raw.trim();
  if (trimmed.toLowerCase() === '<1ms') {
    return 0.5;
  }
  const plain = parseRouterOsNumber(trimmed.replace(/ms$/i, ''));
  if (plain !== null) {
    return plain;
  }
  return parseColonRttMs(trimmed) ?? parseCompoundRttMs(trimmed);
}

function hasPingErrorStatus(row: Record<string, unknown>): boolean {
  return typeof row.status === 'string' && row.status.trim().length > 0;
}

function extractValidPingRtt(row: Record<string, unknown>): number | null {
  if (hasPingErrorStatus(row)) {
    return null;
  }
  return parseMsValue(row.time);
}

function summarizePingRows(rows: readonly Record<string, unknown>[]): PingSummary {
  const rtts = rows.map(extractValidPingRtt).filter((v): v is number => v !== null);
  const sent = rows.length;
  const received = rtts.length;
  const lossPct = sent > 0 ? Number((((sent - received) / sent) * 100).toFixed(1)) : 100;
  if (rtts.length === 0) {
    return {
      sent,
      received,
      packet_loss_pct: lossPct,
      rtt_min_ms: null,
      rtt_avg_ms: null,
      rtt_max_ms: null,
    };
  }
  const sum = rtts.reduce((acc, v) => acc + v, 0);
  return {
    sent,
    received,
    packet_loss_pct: lossPct,
    rtt_min_ms: Math.min(...rtts),
    rtt_avg_ms: Number((sum / rtts.length).toFixed(3)),
    rtt_max_ms: Math.max(...rtts),
  };
}

function addOptionalParam(
  payload: Record<string, unknown>,
  key: string,
  value: string | number | boolean | undefined
): void {
  if (value !== undefined) {
    payload[key] = value;
  }
}

function unwrapBracketedIpv6(raw: string, trimmed: string, label: string): string {
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) {
    throw new McpError(ErrorCode.InvalidParams, `Invalid bracketed ${label} address '${raw}'.`);
  }
  const inner = trimmed.slice(1, -1);
  if (detectIpv6WithOptionalZone(inner) !== 6) {
    throw new McpError(
      ErrorCode.InvalidParams,
      `Invalid bracketed ${label} '${raw}': brackets are only permitted around IPv6 literals.`
    );
  }
  return inner;
}

function normalizeProbeAddress(raw: string, label = 'target'): string {
  const trimmed = raw.trim();
  const hasBracket = trimmed.startsWith('[') || trimmed.endsWith(']');
  return hasBracket ? unwrapBracketedIpv6(raw, trimmed, label) : trimmed;
}

function buildPingPayload(params: LiveDiagnosticParams): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    address: normalizeProbeAddress(params.target, 'target'),
    count: String(params.count ?? 4),
  };
  addOptionalParam(payload, 'vrf', params.vrf);
  addOptionalParam(
    payload,
    'src-address',
    params.src_address !== undefined
      ? normalizeProbeAddress(params.src_address, 'src_address')
      : undefined
  );
  addOptionalParam(payload, 'interface', params.interface);
  addOptionalParam(payload, 'size', params.size !== undefined ? String(params.size) : undefined);
  addOptionalParam(payload, 'do-not-fragment', params.do_not_fragment ? '' : undefined);
  return payload;
}

function buildTraceroutePayload(params: LiveDiagnosticParams): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    address: normalizeProbeAddress(params.target, 'target'),
    count: String(params.count ?? 3),
    'max-hops': String(params.max_hops ?? 15),
  };
  addOptionalParam(payload, 'vrf', params.vrf);
  addOptionalParam(
    payload,
    'src-address',
    params.src_address !== undefined
      ? normalizeProbeAddress(params.src_address, 'src_address')
      : undefined
  );
  addOptionalParam(payload, 'interface', params.interface);
  return payload;
}

function detectIpv6WithOptionalZone(value: string): 0 | 6 {
  if (net.isIP(value) === 6) {
    return 6;
  }
  const pct = value.indexOf('%');
  return pct > 0 && net.isIP(value.slice(0, pct)) === 6 ? 6 : 0;
}

function detectLiteralIpFamily(raw: string): 0 | 4 | 6 {
  const trimmed = raw.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return detectIpv6WithOptionalZone(trimmed.slice(1, -1));
  }
  const direct = net.isIP(trimmed);
  if (direct !== 0) {
    return direct as 4 | 6;
  }
  return detectIpv6WithOptionalZone(trimmed);
}

function assertAddressMatchesIpVersion(
  label: string,
  value: string,
  ipVersion: 'ipv4' | 'ipv6'
): void {
  const detected = detectLiteralIpFamily(value);
  const expected = ipVersion === 'ipv4' ? 4 : 6;
  if (detected !== 0 && detected !== expected) {
    throw new McpError(
      ErrorCode.InvalidParams,
      `Invalid params: ${label} '${value}' is IPv${detected} and does not match ip_version='${ipVersion}'.`
    );
  }
}

function validateLiveDiagnosticIpVersion(params: LiveDiagnosticParams): void {
  if (params.ip_version === undefined) {
    return;
  }
  assertAddressMatchesIpVersion('target', params.target, params.ip_version);
  if (params.src_address !== undefined) {
    assertAddressMatchesIpVersion('src_address', params.src_address, params.ip_version);
  }
}

function optionalIpVersionProp(ipVersion?: 'ipv4' | 'ipv6'): {
  readonly ip_version?: 'ipv4' | 'ipv6';
} {
  return ipVersion !== undefined ? { ip_version: ipVersion } : {};
}

async function runPingProbe(
  client: MikrotikRestClient,
  params: LiveDiagnosticParams
): Promise<Record<string, unknown>> {
  const raw = await client.postCommand<Record<string, unknown>[]>(
    'ping',
    buildPingPayload(params),
    'diagnostic'
  );
  const rows = Array.isArray(raw) ? raw : [];
  return {
    router_id: client.router.router_id,
    tool: 'ping',
    target: params.target,
    ...optionalIpVersionProp(params.ip_version),
    summary: summarizePingRows(rows),
    samples: redactSecrets(rows),
  };
}

function normalizeNonEmptyStr(val: unknown): string | undefined {
  const text = typeof val === 'string' ? val.trim() : '';
  return text.length > 0 ? text : undefined;
}

function extractTracerouteHopKey(row: Record<string, unknown>): string | undefined {
  const raw = row.hop ?? row['.section'];
  if (typeof raw === 'number') {
    return Number.isFinite(raw) ? String(raw) : undefined;
  }
  return normalizeNonEmptyStr(raw);
}

function deduplicateTracerouteHops(
  hops: readonly Record<string, unknown>[]
): Record<string, unknown>[] {
  const byKey = new Map<string, Record<string, unknown>>();
  const unkeyed: Record<string, unknown>[] = [];
  for (const row of hops) {
    const key = extractTracerouteHopKey(row);
    if (key !== undefined) {
      byKey.set(key, row);
    } else {
      unkeyed.push(row);
    }
  }
  return byKey.size > 0 ? [...byKey.values(), ...unkeyed] : [...hops];
}

async function runTracerouteProbe(
  client: MikrotikRestClient,
  params: LiveDiagnosticParams
): Promise<Record<string, unknown>> {
  const raw = await client.postCommand<Record<string, unknown>[]>(
    'tool/traceroute',
    buildTraceroutePayload(params),
    'diagnostic'
  );
  const deduped = deduplicateTracerouteHops(Array.isArray(raw) ? raw : []);
  return {
    router_id: client.router.router_id,
    tool: 'traceroute',
    target: params.target,
    ...optionalIpVersionProp(params.ip_version),
    hop_count: deduped.length,
    hops: redactSecrets(deduped),
  };
}

export async function runLiveDiagnostic(
  client: MikrotikRestClient,
  params: LiveDiagnosticParams
): Promise<Record<string, unknown>> {
  validateLiveDiagnosticIpVersion(params);
  if (params.tool === 'ping') {
    return runPingProbe(client, params);
  }
  return runTracerouteProbe(client, params);
}

function stripOptionalVrfSuffix(token: string): string {
  const vrfIdx = token.indexOf('@');
  return (vrfIdx > -1 ? token.slice(0, vrfIdx) : token).trim();
}

function extractSuffixedInterface(hop: string, pctIdx: number): string | undefined {
  const tail = stripOptionalVrfSuffix(hop.slice(pctIdx + 1));
  return tail.length > 0 ? tail : undefined;
}

function readFirstGatewayHop(gw: string): string {
  return (gw.split(',', 1)[0] ?? '').trim();
}

function extractInterfaceFromGateway(gw: string): string | undefined {
  const firstHop = readFirstGatewayHop(gw);
  if (firstHop.length === 0) {
    return undefined;
  }
  const pctIdx = firstHop.indexOf('%');
  if (pctIdx > -1) {
    return extractSuffixedInterface(firstHop, pctIdx);
  }
  const bare = stripOptionalVrfSuffix(firstHop);
  return bare.length > 0 && net.isIP(bare) === 0 ? bare : undefined;
}

function readRouteGatewayIface(route: Record<string, unknown>): string | undefined {
  const immGw = typeof route['immediate-gw'] === 'string' ? route['immediate-gw'] : '';
  const fromImm = extractInterfaceFromGateway(immGw);
  if (fromImm) {
    return fromImm;
  }
  const gw = typeof route.gateway === 'string' ? route.gateway : '';
  return extractInterfaceFromGateway(gw);
}

function extractPrefixLength(dst: string, defaultBits: number): number {
  const slashIdx = dst.indexOf('/');
  return slashIdx > -1 ? Number.parseInt(dst.slice(slashIdx + 1), 10) : defaultBits;
}

function parseRoutePrefixMatch(
  route: Record<string, unknown>,
  targetIp: string,
  defaultBits: number
): number | null {
  const dst = typeof route['dst-address'] === 'string' ? route['dst-address'].trim() : '';
  if (dst.length === 0) {
    return null;
  }
  try {
    return isIpAllowed(targetIp, parseCidrList(dst)) ? extractPrefixLength(dst, defaultBits) : null;
  } catch {
    return null;
  }
}

function pickBestLpmRoute(
  routes: readonly Record<string, unknown>[],
  targetIp: string,
  defaultBits: number
): Record<string, unknown> | undefined {
  let bestRoute: Record<string, unknown> | undefined;
  let bestPrefix = -1;
  for (const route of routes) {
    const prefix = parseRoutePrefixMatch(route, targetIp, defaultBits);
    if (prefix !== null && prefix > bestPrefix) {
      bestPrefix = prefix;
      bestRoute = route;
    }
  }
  return bestRoute;
}

function pickFallbackRoute(
  routes: readonly Record<string, unknown>[],
  isIpv6: boolean
): Record<string, unknown> | undefined {
  const defaultDst = isIpv6 ? '::/0' : '0.0.0.0/0';
  return routes.find((r) => r['dst-address'] === defaultDst) ?? routes[0];
}

function pickInterfaceFromRoutes(
  routes: readonly Record<string, unknown>[],
  targetIp: string,
  isIpv6: boolean
): string | undefined {
  const matched =
    pickBestLpmRoute(routes, targetIp, isIpv6 ? 128 : 32) ?? pickFallbackRoute(routes, isIpv6);
  return matched ? readRouteGatewayIface(matched) : undefined;
}

async function resolveFirstRunningInterface(
  client: MikrotikRestClient
): Promise<string | undefined> {
  const ifaces = await client.print<Record<string, unknown>>('interface', {
    query: ['=running=true'],
    proplist: ['name'],
  });
  return typeof ifaces[0]?.name === 'string' ? ifaces[0].name : undefined;
}

async function fetchActiveRoutesBounded(
  client: MikrotikRestClient,
  routeMenu: string,
  isIpv6: boolean
): Promise<Record<string, unknown>[]> {
  const proplist = ['dst-address', 'immediate-gw', 'gateway'];
  try {
    return await client.print<Record<string, unknown>>(routeMenu, {
      query: ['=active=true'],
      proplist,
      timeoutTier: 'diagnostic',
    });
  } catch {
    const defaultDst = isIpv6 ? '::/0' : '0.0.0.0/0';
    return client
      .print<Record<string, unknown>>(routeMenu, {
        query: ['=active=true', `=dst-address=${defaultDst}`],
        proplist,
        timeoutTier: 'diagnostic',
      })
      .catch(() => []);
  }
}

async function resolveDynamicEgressInterface(
  client: MikrotikRestClient,
  targetIp: string,
  explicitInterface?: string
): Promise<string | undefined> {
  if (explicitInterface) {
    return explicitInterface;
  }
  const isIpv6 = detectLiteralIpFamily(targetIp) === 6;
  const routeMenu = isIpv6 ? 'ipv6/route' : 'ip/route';
  const routes = await fetchActiveRoutesBounded(client, routeMenu, isIpv6);
  return pickInterfaceFromRoutes(routes, targetIp, isIpv6) ?? resolveFirstRunningInterface(client);
}

function summarizePingPayload(raw: unknown): PingSummary {
  return summarizePingRows(Array.isArray(raw) ? (raw as Record<string, unknown>[]) : []);
}

async function runSingleMtuPing(
  client: MikrotikRestClient,
  targetIp: string,
  size: number,
  isIpv6: boolean
): Promise<Record<string, unknown>[]> {
  try {
    return await client.postCommand<Record<string, unknown>[]>(
      'ping',
      { address: targetIp, count: '4', size: String(size), 'do-not-fragment': '' },
      'diagnostic'
    );
  } catch (err) {
    if (!isIpv6) {
      throw err;
    }
    return client.postCommand<Record<string, unknown>[]>(
      'ping',
      { address: targetIp, count: '4', size: String(size) },
      'diagnostic'
    );
  }
}

async function runMultiMtuPings(
  client: MikrotikRestClient,
  targetIp: string
): Promise<Record<string, PingSummary>> {
  const isIpv6 = detectLiteralIpFamily(targetIp) === 6;
  const sizes = isIpv6 ? ([64, 512, 1452, 1500] as const) : ([64, 512, 1472, 1500] as const);
  const results = await Promise.all(
    sizes.map((size) => runSingleMtuPing(client, targetIp, size, isIpv6))
  );
  return {
    mtu_64: summarizePingPayload(results[0]),
    mtu_512: summarizePingPayload(results[1]),
    [isIpv6 ? 'mtu_1452_df' : 'mtu_1472_df']: summarizePingPayload(results[2]),
    mtu_1500_df: summarizePingPayload(results[3]),
  };
}

async function runBoundedTorch(
  client: MikrotikRestClient,
  targetIp: string,
  iface: string | undefined
): Promise<{
  readonly interface: string | null;
  readonly entries: readonly Record<string, unknown>[];
  readonly unavailable_reason?: string;
}> {
  if (!iface) {
    return { interface: null, entries: [] };
  }
  const dstKey = detectLiteralIpFamily(targetIp) === 6 ? 'dst-address6' : 'dst-address';
  try {
    const raw = await client.postCommand<Record<string, unknown>[]>(
      'tool/torch',
      { interface: iface, [dstKey]: targetIp, duration: '2s' },
      'diagnostic'
    );
    return { interface: iface, entries: redactSecrets(Array.isArray(raw) ? raw.slice(0, 50) : []) };
  } catch (err) {
    return { interface: iface, entries: [], unavailable_reason: redactErrorMessage(err) };
  }
}

function isMtuBlackholeDetected(mtuPings: Record<string, PingSummary>): boolean {
  const small = mtuPings.mtu_64;
  const fullDf = mtuPings.mtu_1500_df;
  return Boolean(small && fullDf && small.received > 0 && fullDf.packet_loss_pct === 100);
}

function matchesCorrelatedLog(row: Record<string, unknown>, needles: readonly string[]): boolean {
  const text = `${typeof row.topics === 'string' ? row.topics : ''} ${
    typeof row.message === 'string' ? row.message : ''
  }`.toLowerCase();
  return needles.some((needle) => text.includes(needle));
}

function filterCorrelatedLogs(
  logsRaw: readonly Record<string, unknown>[],
  targetIp: string,
  resolvedInterface: string | undefined
): {
  readonly entries: readonly Record<string, unknown>[];
  readonly mode: 'matched' | 'recent_fallback';
} {
  const needles = [targetIp.toLowerCase()];
  if (resolvedInterface) {
    needles.push(resolvedInterface.toLowerCase());
  }
  const matched = logsRaw.filter((row) => matchesCorrelatedLog(row, needles));
  if (matched.length > 0) {
    return { entries: redactSecrets(matched.slice(-20)), mode: 'matched' };
  }
  return { entries: redactSecrets(logsRaw.slice(-20)), mode: 'recent_fallback' };
}

export async function run360Diagnostics(
  client: MikrotikRestClient,
  targetIp: string,
  explicitInterface?: string
): Promise<Record<string, unknown>> {
  const cleanTarget = normalizeProbeAddress(targetIp, 'target_ip');
  const resolvedInterface = await resolveDynamicEgressInterface(
    client,
    cleanTarget,
    explicitInterface
  );
  const [torch, mtuPings, logsRaw] = await Promise.all([
    runBoundedTorch(client, cleanTarget, resolvedInterface),
    runMultiMtuPings(client, cleanTarget),
    client.print<Record<string, unknown>>('log', { timeoutTier: 'diagnostic' }),
  ]);
  const correlated = filterCorrelatedLogs(logsRaw, cleanTarget, resolvedInterface);
  return {
    router_id: client.router.router_id,
    target_ip: cleanTarget,
    resolved_egress_interface: resolvedInterface ?? null,
    mtu_blackhole_detected: isMtuBlackholeDetected(mtuPings),
    mtu_probes: mtuPings,
    torch,
    log_correlation_mode: correlated.mode,
    correlated_logs: correlated.entries,
  };
}
