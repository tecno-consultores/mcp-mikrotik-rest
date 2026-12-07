// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsNumber } from '../../mikrotik/normalizers.js';

export interface TrafficAnomalyParams {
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

function aggregateConnections(rows: readonly Record<string, unknown>[]): {
  readonly bySrc: Map<string, IpAggregate>;
  readonly byDst: Map<string, IpAggregate>;
  readonly ignoredBroadcastEntries: number;
} {
  const bySrc = new Map<string, IpAggregate>();
  const byDst = new Map<string, IpAggregate>();
  let ignoredBroadcastEntries = 0;
  for (const row of rows) {
    const srcIp = stripPortFromEndpoint(row['src-address']);
    const dstIp = stripPortFromEndpoint(row['dst-address']);
    if (isNoiseEndpoint(srcIp, dstIp)) {
      ignoredBroadcastEntries += 1;
      continue;
    }
    const pkts = readPacketPair(row);
    addAggregate(bySrc, srcIp, pkts.orig);
    addAggregate(byDst, dstIp, pkts.repl);
  }
  return { bySrc, byDst, ignoredBroadcastEntries };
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
  readonly max_entries: number;
  readonly utilization_pct: number;
  readonly saturation_alert: boolean;
} {
  const totalEntries = parseRouterOsNumber(tracking['total-entries']) ?? fallbackCount;
  const maxEntries = parseRouterOsNumber(tracking['max-entries']) ?? 0;
  const utilizationPct =
    maxEntries > 0 ? Number(((totalEntries / maxEntries) * 100).toFixed(2)) : 0;
  return {
    total_entries: totalEntries,
    max_entries: maxEntries,
    utilization_pct: utilizationPct,
    saturation_alert: utilizationPct >= 80,
  };
}

export async function detectTrafficAnomalies(
  client: MikrotikRestClient,
  params: TrafficAnomalyParams = {}
): Promise<Record<string, unknown>> {
  const thresholdPps = params.threshold_pps ?? 1000;
  const thresholdConns = params.threshold_conns ?? 500;
  const [tracking, rawConns] = await Promise.all([
    client.get<Record<string, unknown>>('ip/firewall/connection/tracking'),
    client.print<Record<string, unknown>>('ip/firewall/connection', {
      proplist: ['src-address', 'dst-address', 'protocol', 'orig-packets', 'repl-packets'],
      timeoutTier: 'diagnostic',
    }),
  ]);
  const conntrack = buildConntrackStats(tracking, rawConns.length);
  const sample = rawConns.slice(0, MAX_CONNTRACK_SAMPLE_ROWS);
  const { bySrc, byDst, ignoredBroadcastEntries } = aggregateConnections(sample);
  return {
    router_id: client.router.router_id,
    conntrack,
    sample_size: sample.length,
    sampled: conntrack.total_entries > sample.length,
    ignored_broadcast_entries: ignoredBroadcastEntries,
    source_spikes: extractSpikes(bySrc, thresholdConns, thresholdPps),
    destination_spikes: extractSpikes(byDst, thresholdConns, thresholdPps),
  };
}
