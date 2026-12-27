// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { ResponseTooLargeError } from '../../security/ssrfGuard.js';

export interface TrafficAnomalyParams {
  readonly threshold_packets?: number;
  readonly threshold_pps?: number;
  readonly threshold_conns?: number;
}

const MAX_CONNTRACK_SAMPLE_ROWS = 2000;
const NON_UNICAST_NOISE_IPS: ReadonlySet<string> = new Set([
  '0.0.0.0',
  '255.255.255.255',
  '::',
  'unknown',
]);

const CONNTRACK_PROPLIST: readonly string[] = Object.freeze([
  'src-address',
  'dst-address',
  'protocol',
  'tcp-state',
  'orig-packets',
  'repl-packets',
  'orig-rate',
  'repl-rate',
]);

interface IpAggregate {
  conns: number;
  packets: number;
  rateBps: number;
}

function stripBracketedIpv6Port(raw: string): string {
  const closeBracket = raw.indexOf(']');
  return closeBracket > 1 ? raw.slice(1, closeBracket) : raw;
}

function stripSingleColonPort(raw: string): string {
  const firstColon = raw.indexOf(':');
  const lastColon = raw.lastIndexOf(':');
  return firstColon > 0 && firstColon === lastColon ? raw.slice(0, lastColon) : raw;
}

function stripPortFromEndpoint(raw: unknown): string {
  if (typeof raw !== 'string') {
    return 'unknown';
  }
  return raw.startsWith('[') ? stripBracketedIpv6Port(raw) : stripSingleColonPort(raw);
}

function addAggregate(
  map: Map<string, IpAggregate>,
  ip: string,
  packets: number,
  rateBps: number
): void {
  const existing = map.get(ip) ?? { conns: 0, packets: 0, rateBps: 0 };
  existing.conns += 1;
  existing.packets += packets;
  existing.rateBps += rateBps;
  map.set(ip, existing);
}

function isNoiseEndpoint(srcIp: string, dstIp: string): boolean {
  return NON_UNICAST_NOISE_IPS.has(srcIp) || NON_UNICAST_NOISE_IPS.has(dstIp);
}

function readPacketPair(row: Record<string, unknown>): {
  readonly orig: number;
  readonly repl: number;
  readonly rateBps: number;
} {
  return {
    orig: parseRouterOsNumber(row['orig-packets']) ?? 0,
    repl: parseRouterOsNumber(row['repl-packets']) ?? 0,
    rateBps:
      (parseRouterOsNumber(row['orig-rate']) ?? 0) + (parseRouterOsNumber(row['repl-rate']) ?? 0),
  };
}

function incrementCounter(counts: Record<string, number>, raw: unknown): void {
  if (typeof raw !== 'string') {
    return;
  }
  const key = raw.trim().toLowerCase();
  if (key.length > 0) {
    counts[key] = (counts[key] ?? 0) + 1;
  }
}

function aggregateConnections(rows: readonly Record<string, unknown>[]): {
  readonly bySrc: Map<string, IpAggregate>;
  readonly byDst: Map<string, IpAggregate>;
  readonly ignoredBroadcastEntries: number;
  readonly protocolBreakdown: Record<string, number>;
  readonly tcpStateBreakdown: Record<string, number>;
} {
  const bySrc = new Map<string, IpAggregate>();
  const byDst = new Map<string, IpAggregate>();
  const protocolBreakdown: Record<string, number> = {};
  const tcpStateBreakdown: Record<string, number> = {};
  let ignoredBroadcastEntries = 0;
  for (const row of rows) {
    incrementCounter(protocolBreakdown, row.protocol);
    incrementCounter(tcpStateBreakdown, row['tcp-state']);
    const srcIp = stripPortFromEndpoint(row['src-address']);
    const dstIp = stripPortFromEndpoint(row['dst-address']);
    if (isNoiseEndpoint(srcIp, dstIp)) {
      ignoredBroadcastEntries += 1;
      continue;
    }
    const pkts = readPacketPair(row);
    const totalPkts = pkts.orig + pkts.repl;
    addAggregate(bySrc, srcIp, totalPkts, pkts.rateBps);
    addAggregate(byDst, dstIp, totalPkts, pkts.rateBps);
  }
  return { bySrc, byDst, ignoredBroadcastEntries, protocolBreakdown, tcpStateBreakdown };
}

interface SpikeRow {
  readonly ip: string;
  readonly connections: number;
  readonly packets: number;
  readonly rate_bps?: number;
  readonly measured_pps?: number;
}

function compareSpikes(a: SpikeRow, b: SpikeRow): number {
  return b.connections - a.connections || b.packets - a.packets;
}

function buildSpikeEntry(ip: string, agg: IpAggregate, measuredPps: number | undefined): SpikeRow {
  return {
    ip,
    connections: agg.conns,
    packets: agg.packets,
    ...(agg.rateBps > 0 ? { rate_bps: agg.rateBps } : {}),
    ...(measuredPps !== undefined ? { measured_pps: measuredPps } : {}),
  };
}

function exceedsSpikeThreshold(
  agg: IpAggregate,
  measuredPps: number | undefined,
  thresholds: { readonly conns: number; readonly packets: number; readonly pps: number | undefined }
): boolean {
  if (agg.conns >= thresholds.conns) {
    return true;
  }
  if (thresholds.pps !== undefined && measuredPps !== undefined) {
    return measuredPps >= thresholds.pps;
  }
  return agg.packets >= thresholds.packets;
}

function extractSpikes(
  map: Map<string, IpAggregate>,
  thresholds: {
    readonly conns: number;
    readonly packets: number;
    readonly pps: number | undefined;
  },
  ppsByIp?: ReadonlyMap<string, number>
): SpikeRow[] {
  const spikes: SpikeRow[] = [];
  for (const [ip, agg] of map.entries()) {
    const measuredPps = ppsByIp?.get(ip);
    if (exceedsSpikeThreshold(agg, measuredPps, thresholds)) {
      spikes.push(buildSpikeEntry(ip, agg, measuredPps));
    }
  }
  return spikes.toSorted(compareSpikes).slice(0, 20);
}

function buildConntrackStats(
  tracking: Record<string, unknown>,
  fallbackCount: number
): {
  readonly total_entries: number;
  readonly total_ip6_entries?: number;
  readonly max_entries: number;
  readonly utilization_pct: number;
  readonly saturation_alert: boolean;
} {
  const totalEntries = parseRouterOsNumber(tracking['total-entries']) ?? fallbackCount;
  const totalIp6 = parseRouterOsNumber(tracking['total-ip6-entries']);
  const maxEntries = parseRouterOsNumber(tracking['max-entries']) ?? 0;
  const utilizationPct =
    maxEntries > 0 ? Number(((totalEntries / maxEntries) * 100).toFixed(2)) : 0;
  return {
    total_entries: totalEntries,
    ...(totalIp6 !== null ? { total_ip6_entries: totalIp6 } : {}),
    max_entries: maxEntries,
    utilization_pct: utilizationPct,
    saturation_alert: utilizationPct >= 80,
  };
}

async function fetchOptionalIpv6ConntrackSample(
  client: MikrotikRestClient
): Promise<{ readonly rows: readonly Record<string, unknown>[]; readonly sizeTruncated: boolean }> {
  try {
    const rows = await client.print<Record<string, unknown>>('ipv6/firewall/connection', {
      proplist: CONNTRACK_PROPLIST,
      timeoutTier: 'diagnostic',
    });
    return { rows, sizeTruncated: false };
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      return { rows: [], sizeTruncated: true };
    }
    return { rows: [], sizeTruncated: false };
  }
}

async function fetchConntrackSample(
  client: MikrotikRestClient
): Promise<{ readonly rows: readonly Record<string, unknown>[]; readonly sizeTruncated: boolean }> {
  try {
    const [v4Rows, v6Res] = await Promise.all([
      client.print<Record<string, unknown>>('ip/firewall/connection', {
        proplist: CONNTRACK_PROPLIST,
        timeoutTier: 'diagnostic',
      }),
      fetchOptionalIpv6ConntrackSample(client),
    ]);
    return { rows: [...v4Rows, ...v6Res.rows], sizeTruncated: v6Res.sizeTruncated };
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      return { rows: [], sizeTruncated: true };
    }
    throw err;
  }
}

function computeDeltaPpsMap(
  first: ReadonlyMap<string, IpAggregate>,
  second: ReadonlyMap<string, IpAggregate>,
  elapsedSeconds: number
): Map<string, number> {
  const ppsMap = new Map<string, number>();
  const dt = Math.max(0.05, elapsedSeconds);
  for (const [ip, agg2] of second.entries()) {
    const agg1 = first.get(ip);
    const delta = Math.max(0, agg2.packets - (agg1?.packets ?? 0));
    ppsMap.set(ip, Number((delta / dt).toFixed(2)));
  }
  return ppsMap;
}

function waitBriefDeltaMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function maybeMeasurePpsMaps(
  client: MikrotikRestClient,
  firstAgg: {
    readonly bySrc: ReadonlyMap<string, IpAggregate>;
    readonly byDst: ReadonlyMap<string, IpAggregate>;
  },
  params: TrafficAnomalyParams,
  sizeTruncated: boolean
): Promise<{
  readonly srcPps?: ReadonlyMap<string, number>;
  readonly dstPps?: ReadonlyMap<string, number>;
}> {
  if (
    params.threshold_pps === undefined ||
    params.threshold_packets !== undefined ||
    sizeTruncated
  ) {
    return {};
  }
  const t0 = Date.now();
  await waitBriefDeltaMs(150);
  const second = await fetchConntrackSample(client);
  const elapsedSeconds = (Date.now() - t0) / 1000;
  const secondAgg = aggregateConnections(second.rows.slice(0, MAX_CONNTRACK_SAMPLE_ROWS));
  return {
    srcPps: computeDeltaPpsMap(firstAgg.bySrc, secondAgg.bySrc, elapsedSeconds),
    dstPps: computeDeltaPpsMap(firstAgg.byDst, secondAgg.byDst, elapsedSeconds),
  };
}

function resolveAnomalyThresholds(params: TrafficAnomalyParams): {
  readonly packets: number;
  readonly pps: number | undefined;
  readonly conns: number;
} {
  return {
    packets: params.threshold_packets ?? params.threshold_pps ?? 1000,
    pps: params.threshold_packets === undefined ? params.threshold_pps : undefined,
    conns: params.threshold_conns ?? 500,
  };
}

export async function detectTrafficAnomalies(
  client: MikrotikRestClient,
  params: TrafficAnomalyParams = {}
): Promise<Record<string, unknown>> {
  const thresholds = resolveAnomalyThresholds(params);
  const [tracking, sampleRes] = await Promise.all([
    client.get<Record<string, unknown>>('ip/firewall/connection/tracking'),
    fetchConntrackSample(client),
  ]);
  const conntrack = buildConntrackStats(tracking, sampleRes.rows.length);
  const sample = sampleRes.rows.slice(0, MAX_CONNTRACK_SAMPLE_ROWS);
  const agg = aggregateConnections(sample);
  const ppsMaps = await maybeMeasurePpsMaps(client, agg, params, sampleRes.sizeTruncated);
  const truncatedMeta = sampleRes.sizeTruncated
    ? {
        sample_truncated_by_size_limit: true,
        warning: 'CONNTRACK_TRUNCATED_OVER_5MIB_UNDER_LOAD',
      }
    : {};
  return {
    router_id: client.router.router_id,
    conntrack,
    sample_size: sample.length,
    sampled: conntrack.total_entries > sample.length || sampleRes.sizeTruncated,
    ...truncatedMeta,
    ignored_broadcast_entries: agg.ignoredBroadcastEntries,
    protocol_breakdown: agg.protocolBreakdown,
    tcp_state_breakdown: agg.tcpStateBreakdown,
    source_spikes: extractSpikes(agg.bySrc, thresholds, ppsMaps.srcPps),
    destination_spikes: extractSpikes(agg.byDst, thresholds, ppsMaps.dstPps),
  };
}
