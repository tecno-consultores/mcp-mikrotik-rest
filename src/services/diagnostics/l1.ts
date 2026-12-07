// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';

export interface InterfaceL1Summary {
  readonly name: string;
  readonly flags: readonly string[];
  readonly running: boolean;
  readonly disabled: boolean;
  readonly speed: string;
  readonly mtu: number;
  readonly l2mtu: number;
  readonly link_downs: number;
  readonly rx_fcs_errors: number;
  readonly rx_drops: number;
  readonly tx_drops: number;
  readonly anomalies: readonly string[];
  readonly traffic_sample?: {
    readonly rx_bps: number;
    readonly tx_bps: number;
    readonly rx_pps: number;
    readonly tx_pps: number;
  };
}

export interface InspectL1Options {
  readonly interface_names?: readonly string[];
  readonly include_traffic_sample?: boolean;
  readonly only_anomalies?: boolean;
}

const DEGRADED_SPEEDS = new Set(['10mbps', '100mbps', '10m', '100m']);

function computeFlags(row: Record<string, unknown>): string[] {
  const flags: string[] = [];
  if (parseRouterOsBool(row.running)) {
    flags.push('[R]');
  }
  if (parseRouterOsBool(row.dynamic)) {
    flags.push('[D]');
  }
  if (parseRouterOsBool(row.disabled)) {
    flags.push('[X]');
  }
  if (parseRouterOsBool(row.invalid)) {
    flags.push('[I]');
  }
  return flags;
}

function detectSpeedAnomaly(speed: string, running: boolean): string[] {
  if (!running) {
    return [];
  }
  return DEGRADED_SPEEDS.has(speed.toLowerCase()) ? [`DEGRADED_SPEED:${speed}`] : [];
}

function detectCounterAnomalies(counters: {
  readonly fcs: number;
  readonly rxDrops: number;
  readonly txDrops: number;
  readonly linkDowns: number;
}): string[] {
  const anomalies: string[] = [];
  if (counters.fcs > 0) {
    anomalies.push(`CRC_FCS_ERRORS:${counters.fcs}`);
  }
  if (counters.rxDrops > 0 || counters.txDrops > 0) {
    anomalies.push(`DROPS:rx=${counters.rxDrops},tx=${counters.txDrops}`);
  }
  if (counters.linkDowns > 0) {
    anomalies.push(`LINK_FLAPS:${counters.linkDowns}`);
  }
  return anomalies;
}

function numOrZero(val: unknown): number {
  return parseRouterOsNumber(val) ?? 0;
}

function strOrFallback(val: unknown, fallback: string): string {
  return typeof val === 'string' && val.length > 0 ? val : fallback;
}

function mergeInterfaceRow(
  iface: Record<string, unknown>,
  eth: Record<string, unknown> | undefined
): InterfaceL1Summary {
  const running = parseRouterOsBool(iface.running);
  const speed = strOrFallback(eth?.speed, 'unknown');
  const fcs = numOrZero(eth?.['rx-fcs-error']);
  const rxDrops = numOrZero(iface['rx-drop']);
  const txDrops = numOrZero(iface['tx-drop']);
  const linkDowns = numOrZero(iface['link-downs']);
  return {
    name: strOrFallback(iface.name, 'unknown'),
    flags: computeFlags(iface),
    running,
    disabled: parseRouterOsBool(iface.disabled),
    speed,
    mtu: numOrZero(iface.mtu),
    l2mtu: numOrZero(iface.l2mtu),
    link_downs: linkDowns,
    rx_fcs_errors: fcs,
    rx_drops: rxDrops,
    tx_drops: txDrops,
    anomalies: [
      ...detectSpeedAnomaly(speed, running),
      ...detectCounterAnomalies({ fcs, rxDrops, txDrops, linkDowns }),
    ],
  };
}

function parseTrafficRow(row: Record<string, unknown>): InterfaceL1Summary['traffic_sample'] {
  return {
    rx_bps: numOrZero(row['rx-bits-per-second']),
    tx_bps: numOrZero(row['tx-bits-per-second']),
    rx_pps: numOrZero(row['rx-packets-per-second']),
    tx_pps: numOrZero(row['tx-packets-per-second']),
  };
}

async function sampleTraffic(
  client: MikrotikRestClient,
  ifaceName: string
): Promise<InterfaceL1Summary['traffic_sample']> {
  try {
    const res = await client.postCommand<Record<string, unknown>[]>('interface/monitor-traffic', {
      interface: ifaceName,
      once: '',
    });
    const row = Array.isArray(res) ? res[0] : undefined;
    return row ? parseTrafficRow(row) : undefined;
  } catch {
    return undefined;
  }
}

async function attachTrafficIfRequested(
  client: MikrotikRestClient,
  item: InterfaceL1Summary,
  includeTraffic: boolean
): Promise<InterfaceL1Summary> {
  if (!includeTraffic || !item.running) {
    return item;
  }
  const sample = await sampleTraffic(client, item.name);
  return sample ? { ...item, traffic_sample: sample } : item;
}

function indexByName(
  rows: readonly Record<string, unknown>[]
): Map<string, Record<string, unknown>> {
  const map = new Map<string, Record<string, unknown>>();
  for (const row of rows) {
    if (typeof row.name === 'string') {
      map.set(row.name, row);
    }
  }
  return map;
}

function filterByRequestedNames(
  rows: readonly Record<string, unknown>[],
  names?: readonly string[]
): Record<string, unknown>[] {
  if (!names || names.length === 0) {
    return [...rows];
  }
  const allowed = new Set(names);
  return rows.filter((r) => typeof r.name === 'string' && allowed.has(r.name));
}

export async function inspectInterfacesAndL1(
  client: MikrotikRestClient,
  options: InspectL1Options = {}
): Promise<{
  readonly router_id: string;
  readonly total: number;
  readonly total_inspected: number;
  readonly anomaly_count: number;
  readonly interfaces: readonly InterfaceL1Summary[];
}> {
  const [ifaces, ethernets] = await Promise.all([
    client.print<Record<string, unknown>>('interface'),
    client.print<Record<string, unknown>>('interface/ethernet'),
  ]);
  const ethMap = indexByName(ethernets);
  const selected = filterByRequestedNames(ifaces, options.interface_names);
  const merged = selected.map((row) =>
    mergeInterfaceRow(row, typeof row.name === 'string' ? ethMap.get(row.name) : undefined)
  );
  const includeTraffic = options.include_traffic_sample !== false;
  const enriched = await Promise.all(
    merged.slice(0, 32).map((item) => attachTrafficIfRequested(client, item, includeTraffic))
  );
  const finalList = options.only_anomalies
    ? enriched.filter((i) => i.anomalies.length > 0)
    : enriched;
  return {
    router_id: client.router.router_id,
    total: finalList.length,
    total_inspected: enriched.length,
    anomaly_count: enriched.filter((i) => i.anomalies.length > 0).length,
    interfaces: finalList,
  };
}
