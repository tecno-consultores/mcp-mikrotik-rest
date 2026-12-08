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

interface IpAggregate {
  conns: number;
  packets: number;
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

function addAggregate(map: Map<string, IpAggregate>, ip: string, packets: number): void {
  const existing = map.get(ip) ?? { conns: 0, packets: 0 };
  existing.conns += 1;
  existing.packets += packets;
  map.set(ip, existing);
}

function isNoiseEndpoint(srcIp: string, dstIp: string): boolean {
  return NON_UNICAST_NOISE_IPS.has(srcIp) || NON_UNICAST_NOISE_IPS.has(dstIp);
}

function readPacketPair(row: Record<string, unknown>): {
  readonly orig: number;
  readonly repl: number;
} {
  return {
    orig: parseRouterOsNumber(row['orig-packets']) ?? 0,
    repl: parseRouterOsNumber(row['repl-packets']) ?? 0,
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
    addAggregate(bySrc, srcIp, pkts.orig);
    addAggregate(byDst, dstIp, pkts.orig + pkts.repl);
  }
  return { bySrc, byDst, ignoredBroadcastEntries, protocolBreakdown, tcpStateBreakdown };
}

function compareSpikes(
  a: { readonly connections: number; readonly packets: number },
  b: { readonly connections: number; readonly packets: number }
): number {
  return b.connections - a.connections || b.packets - a.packets;
}

function extractSpikes(
  map: Map<string, IpAggregate>,
  thresholdConns: number,
  thresholdPps: number
): { readonly ip: string; readonly connections: number; readonly packets: number }[] {
  const spikes: { readonly ip: string; readonly connections: number; readonly packets: number }[] =
    [];
  for (const [ip, agg] of map.entries()) {
    if (agg.conns >= thresholdConns || agg.packets >= thresholdPps) {
      spikes.push({ ip, connections: agg.conns, packets: agg.packets });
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

async function fetchConntrackSample(
  client: MikrotikRestClient
): Promise<{ readonly rows: readonly Record<string, unknown>[]; readonly sizeTruncated: boolean }> {
  try {
    const rows = await client.print<Record<string, unknown>>('ip/firewall/connection', {
      proplist: [
        'src-address',
        'dst-address',
        'protocol',
        'tcp-state',
        'orig-packets',
        'repl-packets',
      ],
      timeoutTier: 'diagnostic',
    });
    return { rows, sizeTruncated: false };
  } catch (err) {
    if (err instanceof ResponseTooLargeError) {
      return { rows: [], sizeTruncated: true };
    }
    throw err;
  }
}

function resolveAnomalyThresholds(params: TrafficAnomalyParams): {
  readonly packets: number;
  readonly conns: number;
} {
  return {
    packets: params.threshold_packets ?? params.threshold_pps ?? 1000,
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
  const { bySrc, byDst, ignoredBroadcastEntries, protocolBreakdown, tcpStateBreakdown } =
    aggregateConnections(sample);
  const truncatedFlag = sampleRes.sizeTruncated ? { sample_truncated_by_size_limit: true } : {};
  return {
    router_id: client.router.router_id,
    conntrack,
    sample_size: sample.length,
    sampled: conntrack.total_entries > sample.length || sampleRes.sizeTruncated,
    ...truncatedFlag,
    ignored_broadcast_entries: ignoredBroadcastEntries,
    protocol_breakdown: protocolBreakdown,
    tcp_state_breakdown: tcpStateBreakdown,
    source_spikes: extractSpikes(bySrc, thresholds.conns, thresholds.packets),
    destination_spikes: extractSpikes(byDst, thresholds.conns, thresholds.packets),
  };
}
