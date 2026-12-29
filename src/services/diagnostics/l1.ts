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
  readonly rx_errors: number;
  readonly tx_errors: number;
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

const DEGRADED_SPEED_PREFIXES = ['10mbps', '100mbps', '10m-', '100m-'] as const;
const DEGRADED_SPEED_EXACT = new Set(['10m', '100m']);

function isDegradedEthernetSpeed(speed: string): boolean {
  const lower = speed.trim().toLowerCase();
  return (
    DEGRADED_SPEED_EXACT.has(lower) ||
    DEGRADED_SPEED_PREFIXES.some((prefix) => lower.startsWith(prefix))
  );
}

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
  return isDegradedEthernetSpeed(speed) ? [`DEGRADED_SPEED:${speed}`] : [];
}

function formatPairAnomaly(label: string, rx: number, tx: number): string[] {
  return rx > 0 || tx > 0 ? [`${label}:rx=${rx},tx=${tx}`] : [];
}

function detectCounterAnomalies(counters: {
  readonly fcs: number;
  readonly rxErrors: number;
  readonly txErrors: number;
  readonly rxDrops: number;
  readonly txDrops: number;
  readonly linkDowns: number;
}): string[] {
  const anomalies: string[] = [
    ...formatPairAnomaly('IO_ERRORS', counters.rxErrors, counters.txErrors),
    ...formatPairAnomaly('DROPS', counters.rxDrops, counters.txDrops),
  ];
  if (counters.fcs > 0) {
    anomalies.unshift(`CRC_FCS_ERRORS:${counters.fcs}`);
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

function resolveInitialEthSpeed(eth: Record<string, unknown> | undefined): string {
  if (!eth) {
    return 'unknown';
  }
  const liveRate = strOrFallback(eth.rate, '');
  if (liveRate.length > 0) {
    return liveRate;
  }
  return parseRouterOsBool(eth['auto-negotiation'] ?? 'yes')
    ? 'unknown'
    : strOrFallback(eth.speed, 'unknown');
}

function resolveEffectiveFullDuplex(
  eth: Record<string, unknown> | undefined,
  liveFullDuplex?: boolean
): boolean | undefined {
  if (liveFullDuplex !== undefined) {
    return liveFullDuplex;
  }
  if (!eth || !Object.hasOwn(eth, 'full-duplex')) {
    return undefined;
  }
  return parseRouterOsBool(eth['full-duplex']);
}

function detectDuplexAnomaly(
  eth: Record<string, unknown> | undefined,
  running: boolean,
  liveFullDuplex?: boolean
): string[] {
  if (!running) {
    return [];
  }
  return resolveEffectiveFullDuplex(eth, liveFullDuplex) === false ? ['HALF_DUPLEX'] : [];
}

function mergeInterfaceRow(
  iface: Record<string, unknown>,
  eth: Record<string, unknown> | undefined
): InterfaceL1Summary {
  const running = parseRouterOsBool(iface.running);
  const speed = resolveInitialEthSpeed(eth);
  const fcs = numOrZero(eth?.['rx-fcs-error']);
  const rxErrors = numOrZero(iface['rx-error']);
  const txErrors = numOrZero(iface['tx-error']);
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
    rx_errors: rxErrors,
    tx_errors: txErrors,
    rx_drops: rxDrops,
    tx_drops: txDrops,
    anomalies: [
      ...detectSpeedAnomaly(speed, running),
      ...detectDuplexAnomaly(eth, running),
      ...detectCounterAnomalies({ fcs, rxErrors, txErrors, rxDrops, txDrops, linkDowns }),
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

function resolveRowName(
  row: Record<string, unknown>,
  fallback: string | undefined
): string | undefined {
  return typeof row.name === 'string' && row.name.length > 0 ? row.name : fallback;
}

function indexTrafficByName(
  rows: readonly Record<string, unknown>[],
  names: readonly string[]
): Map<string, InterfaceL1Summary['traffic_sample']> {
  const map = new Map<string, InterfaceL1Summary['traffic_sample']>();
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    const name = resolveRowName(row, names[i]);
    if (name !== undefined) {
      map.set(name, parseTrafficRow(row));
    }
  }
  return map;
}

async function sampleSingleInterfaceTraffic(
  client: MikrotikRestClient,
  name: string
): Promise<readonly [string, InterfaceL1Summary['traffic_sample']] | null> {
  try {
    const res = await client.postCommand<Record<string, unknown>[]>('interface/monitor-traffic', {
      interface: name,
      once: '',
    });
    const first = Array.isArray(res) ? res[0] : undefined;
    return first ? [name, parseTrafficRow(first)] : null;
  } catch {
    return null;
  }
}

async function fallbackPerInterfaceTraffic(
  client: MikrotikRestClient,
  names: readonly string[]
): Promise<Map<string, InterfaceL1Summary['traffic_sample']>> {
  const results = await Promise.all(
    names.map((name) => sampleSingleInterfaceTraffic(client, name))
  );
  const map = new Map<string, InterfaceL1Summary['traffic_sample']>();
  for (const entry of results) {
    if (entry !== null) {
      map.set(entry[0], entry[1]);
    }
  }
  return map;
}

async function fetchTrafficSamplesWithFallback(
  client: MikrotikRestClient,
  runningNames: readonly string[]
): Promise<Map<string, InterfaceL1Summary['traffic_sample']>> {
  try {
    const res = await client.postCommand<Record<string, unknown>[]>('interface/monitor-traffic', {
      interface: runningNames.join(','),
      once: '',
    });
    return indexTrafficByName(Array.isArray(res) ? res : [], runningNames);
  } catch {
    return fallbackPerInterfaceTraffic(client, runningNames);
  }
}

async function batchSampleTraffic(
  client: MikrotikRestClient,
  items: readonly InterfaceL1Summary[],
  includeTraffic: boolean
): Promise<InterfaceL1Summary[]> {
  if (!includeTraffic) {
    return [...items];
  }
  const runningNames = items.filter((i) => i.running).map((i) => i.name);
  if (runningNames.length === 0) {
    return [...items];
  }
  const samples = await fetchTrafficSamplesWithFallback(client, runningNames);
  return items.map((item) => {
    const sample = samples.get(item.name);
    return sample ? { ...item, traffic_sample: sample } : item;
  });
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

interface EthernetMonitorSample {
  readonly rate: string | undefined;
  readonly fullDuplex: boolean | undefined;
}

function strOrUndefined(val: unknown): string | undefined {
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function parseOptionalDuplex(row: Record<string, unknown>): boolean | undefined {
  if (!Object.hasOwn(row, 'full-duplex') || row['full-duplex'] === '') {
    return undefined;
  }
  return parseRouterOsBool(row['full-duplex']);
}

function extractValidRateEntry(
  row: Record<string, unknown>,
  fallbackName: string | undefined
): readonly [string, EthernetMonitorSample] | null {
  const name = resolveRowName(row, fallbackName);
  const rate = strOrUndefined(row.rate);
  const fullDuplex = parseOptionalDuplex(row);
  if (name === undefined || (rate === undefined && fullDuplex === undefined)) {
    return null;
  }
  return [name, { rate, fullDuplex }];
}

function indexRatesByName(
  rows: readonly Record<string, unknown>[],
  names: readonly string[]
): Map<string, EthernetMonitorSample> {
  const rates = new Map<string, EthernetMonitorSample>();
  for (let i = 0; i < rows.length; i += 1) {
    const entry = extractValidRateEntry(rows[i]!, names[i]);
    if (entry !== null) {
      rates.set(entry[0], entry[1]);
    }
  }
  return rates;
}

async function batchSampleEthernetRatesChunk(
  client: MikrotikRestClient,
  chunk: readonly string[]
): Promise<Map<string, EthernetMonitorSample>> {
  try {
    const res = await client.postCommand<Record<string, unknown>[]>('interface/ethernet/monitor', {
      numbers: chunk.join(','),
      once: '',
    });
    return indexRatesByName(Array.isArray(res) ? res : [], chunk);
  } catch {
    return new Map();
  }
}

async function batchSampleEthernetRates(
  client: MikrotikRestClient,
  names: readonly string[]
): Promise<Map<string, EthernetMonitorSample>> {
  const combined = new Map<string, EthernetMonitorSample>();
  for (let i = 0; i < names.length; i += 32) {
    const partial = await batchSampleEthernetRatesChunk(client, names.slice(i, i + 32));
    for (const [k, v] of partial.entries()) {
      combined.set(k, v);
    }
  }
  return combined;
}

function reconcileDuplexAnomalies(
  anomalies: readonly string[],
  running: boolean,
  liveFullDuplex: boolean | undefined
): readonly string[] {
  if (liveFullDuplex === undefined) {
    return anomalies;
  }
  const withoutDuplex = anomalies.filter((a) => a !== 'HALF_DUPLEX');
  return [...withoutDuplex, ...detectDuplexAnomaly(undefined, running, liveFullDuplex)];
}

function applyNegotiatedRate(
  item: InterfaceL1Summary,
  sample: EthernetMonitorSample | undefined
): InterfaceL1Summary {
  if (!sample) {
    return item;
  }
  const nextSpeed = sample.rate ?? item.speed;
  const speedAnomalies = sample.rate ? detectSpeedAnomaly(sample.rate, item.running) : [];
  const withDuplex = reconcileDuplexAnomalies(item.anomalies, item.running, sample.fullDuplex);
  return {
    ...item,
    speed: nextSpeed,
    anomalies: [...withDuplex, ...speedAnomalies],
  };
}

async function enrichNegotiatedEthernetRates(
  client: MikrotikRestClient,
  items: readonly InterfaceL1Summary[],
  ethMap: ReadonlyMap<string, Record<string, unknown>>
): Promise<InterfaceL1Summary[]> {
  const needMonitor = items
    .filter((i) => ethMap.has(i.name) && i.running && i.speed === 'unknown')
    .map((i) => i.name)
    .slice(0, 64);
  const rates = await batchSampleEthernetRates(client, needMonitor);
  return items.map((item) => applyNegotiatedRate(item, rates.get(item.name)));
}

async function fetchEthernetStats(
  client: MikrotikRestClient
): Promise<readonly Record<string, unknown>[]> {
  try {
    const res = await client.postCommand<Record<string, unknown>[]>('interface/ethernet/print', {
      stats: '',
    });
    return Array.isArray(res) ? res : [];
  } catch {
    return client.print<Record<string, unknown>>('interface/ethernet');
  }
}

export async function inspectInterfacesAndL1(
  client: MikrotikRestClient,
  options: InspectL1Options = {}
): Promise<{
  readonly router_id: string;
  readonly total: number;
  readonly total_inspected: number;
  readonly anomaly_count: number;
  readonly truncated: boolean;
  readonly interfaces: readonly InterfaceL1Summary[];
}> {
  const [ifaces, ethernets] = await Promise.all([
    client.print<Record<string, unknown>>('interface'),
    fetchEthernetStats(client),
  ]);
  const ethMap = indexByName(ethernets);
  const selected = filterByRequestedNames(ifaces, options.interface_names);
  const merged = selected.map((row) =>
    mergeInterfaceRow(row, typeof row.name === 'string' ? ethMap.get(row.name) : undefined)
  );
  const rateEnriched = await enrichNegotiatedEthernetRates(client, merged, ethMap);
  const anomalyCount = rateEnriched.filter((i) => i.anomalies.length > 0).length;
  const filtered = options.only_anomalies
    ? rateEnriched.filter((i) => i.anomalies.length > 0)
    : rateEnriched;
  const truncated = filtered.length > 32;
  const includeTraffic = options.include_traffic_sample !== false;
  const finalList = await batchSampleTraffic(client, filtered.slice(0, 32), includeTraffic);
  return {
    router_id: client.router.router_id,
    total: finalList.length,
    total_inspected: rateEnriched.length,
    anomaly_count: anomalyCount,
    truncated,
    interfaces: finalList,
  };
}
