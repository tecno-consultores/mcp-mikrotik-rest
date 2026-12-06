// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsNumber } from '../../mikrotik/normalizers.js';

export interface TrafficAnomalyParams {
  readonly threshold_pps?: number;
  readonly threshold_conns?: number;
}

const MAX_CONNTRACK_SAMPLE_ROWS = 2000;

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

function aggregateConnections(rows: readonly Record<string, unknown>[]): {
  readonly bySrc: Map<string, IpAggregate>;
  readonly byDst: Map<string, IpAggregate>;
} {
  const bySrc = new Map<string, IpAggregate>();
  const byDst = new Map<string, IpAggregate>();
  for (const row of rows) {
    const srcIp = stripPortFromEndpoint(row['src-address']);
    const dstIp = stripPortFromEndpoint(row['dst-address']);
    const origPkts = parseRouterOsNumber(row['orig-packets']) ?? 0;
    const replPkts = parseRouterOsNumber(row['repl-packets']) ?? 0;
    addAggregate(bySrc, srcIp, origPkts);
    addAggregate(byDst, dstIp, replPkts);
  }
  return { bySrc, byDst };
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
  return spikes.toSorted((a, b) => b.connections - a.connections).slice(0, 20);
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
  const { bySrc, byDst } = aggregateConnections(sample);
  return {
    router_id: client.router.router_id,
    conntrack,
    sample_size: sample.length,
    sampled: conntrack.total_entries > sample.length,
    source_spikes: extractSpikes(bySrc, thresholdConns, thresholdPps),
    destination_spikes: extractSpikes(byDst, thresholdConns, thresholdPps),
  };
}
