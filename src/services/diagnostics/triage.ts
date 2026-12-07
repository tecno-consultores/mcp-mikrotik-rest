// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { redactSecrets } from '../../security/redactor.js';
import { getRouterHealth } from './health.js';
import { inspectInterfacesAndL1 } from './l1.js';
import { getRouterLogs } from './logs.js';

function hasQueueDrops(row: Record<string, unknown>): boolean {
  const dropped = row.dropped;
  if (typeof dropped === 'string') {
    return dropped.split('/').some((part) => (parseRouterOsNumber(part) ?? 0) > 0);
  }
  return (parseRouterOsNumber(dropped) ?? 0) > 0;
}

function stateMatches(row: Record<string, unknown>, expected: string): boolean {
  return typeof row.state === 'string' && row.state.toLowerCase() === expected;
}

interface RoutingCountsSummary {
  readonly bgp_sessions_total: number;
  readonly bgp_sessions_established: number;
  readonly ospf_neighbors_total: number;
  readonly ospf_neighbors_full: number;
  readonly bfd_sessions_total: number;
  readonly bfd_sessions_up: number;
}

interface ConntrackSummary {
  readonly total_entries: number;
  readonly max_entries: number;
  readonly utilization_pct: number;
}

function summarizeRoutingCounts(
  bgp: readonly Record<string, unknown>[],
  ospf: readonly Record<string, unknown>[],
  bfd: readonly Record<string, unknown>[]
): RoutingCountsSummary {
  return {
    bgp_sessions_total: bgp.length,
    bgp_sessions_established: bgp.filter((s) => parseRouterOsBool(s.established)).length,
    ospf_neighbors_total: ospf.length,
    ospf_neighbors_full: ospf.filter((n) => stateMatches(n, 'full')).length,
    bfd_sessions_total: bfd.length,
    bfd_sessions_up: bfd.filter((b) => stateMatches(b, 'up')).length,
  };
}

function summarizeConntrack(tracking: Record<string, unknown>): ConntrackSummary {
  const total = parseRouterOsNumber(tracking['total-entries']) ?? 0;
  const max = parseRouterOsNumber(tracking['max-entries']) ?? 0;
  const pct = max > 0 ? Number(((total / max) * 100).toFixed(2)) : 0;
  return { total_entries: total, max_entries: max, utilization_pct: pct };
}

function collectResourceAlerts(cpuPct: number, memUsedPct: number, conntrackPct: number): string[] {
  const alerts: string[] = [];
  if (cpuPct >= 85) {
    alerts.push(`HIGH_CPU_LOAD:${cpuPct}%`);
  }
  if (memUsedPct >= 80) {
    alerts.push(`HIGH_MEMORY_USAGE:${memUsedPct}%`);
  }
  if (conntrackPct >= 80) {
    alerts.push(`CONNTRACK_SATURATION:${conntrackPct}%`);
  }
  return alerts;
}

function collectRoutingAlerts(routing: RoutingCountsSummary): string[] {
  const alerts: string[] = [];
  const bgpDown = routing.bgp_sessions_total - routing.bgp_sessions_established;
  if (bgpDown > 0) {
    alerts.push(`BGP_PEERS_DOWN:${bgpDown}/${routing.bgp_sessions_total}`);
  }
  const ospfDown = routing.ospf_neighbors_total - routing.ospf_neighbors_full;
  if (ospfDown > 0) {
    alerts.push(`OSPF_NEIGHBORS_NOT_FULL:${ospfDown}/${routing.ospf_neighbors_total}`);
  }
  const bfdDown = routing.bfd_sessions_total - routing.bfd_sessions_up;
  if (bfdDown > 0) {
    alerts.push(`BFD_SESSIONS_DOWN:${bfdDown}/${routing.bfd_sessions_total}`);
  }
  return alerts;
}

function hasUncleanRebootLog(entries: readonly Record<string, unknown>[]): boolean {
  return entries.some(
    (row) =>
      typeof row.message === 'string' &&
      row.message.toLowerCase().includes('without proper shutdown')
  );
}

function collectOperationalAlerts(
  l1AnomalyCount: number,
  qosDropsCount: number,
  criticalLogs: readonly Record<string, unknown>[]
): string[] {
  const alerts: string[] = [];
  if (l1AnomalyCount > 0) {
    alerts.push(`L1_ANOMALIES:${l1AnomalyCount}`);
  }
  if (qosDropsCount > 0) {
    alerts.push(`QOS_DROPS:${qosDropsCount}`);
  }
  if (hasUncleanRebootLog(criticalLogs)) {
    alerts.push('UNCLEAN_REBOOT_DETECTED');
  }
  if (criticalLogs.length > 0) {
    alerts.push(`CRITICAL_LOGS:${criticalLogs.length}`);
  }
  return alerts;
}

async function safePrintTable(
  client: MikrotikRestClient,
  menu: string
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu);
  } catch {
    return [];
  }
}

export async function getRouterTriageSnapshot(
  client: MikrotikRestClient
): Promise<Record<string, unknown>> {
  const [health, l1, bgp, ospf, bfd, tracking, simpleQ, treeQ, criticalLogs] = await Promise.all([
    getRouterHealth(client),
    inspectInterfacesAndL1(client, { include_traffic_sample: false, only_anomalies: true }),
    safePrintTable(client, 'routing/bgp/session'),
    safePrintTable(client, 'routing/ospf/neighbor'),
    safePrintTable(client, 'routing/bfd/session'),
    client.get<Record<string, unknown>>('ip/firewall/connection/tracking').catch(() => ({})),
    safePrintTable(client, 'queue/simple'),
    safePrintTable(client, 'queue/tree'),
    getRouterLogs(client, { limit: 15, severity_min: 'error' }),
  ]);
  const queuesWithDrops = redactSecrets([...simpleQ, ...treeQ].filter(hasQueueDrops).slice(0, 20));
  const routing = summarizeRoutingCounts(bgp, ospf, bfd);
  const conntrack = summarizeConntrack(tracking);
  const alerts = [
    ...collectResourceAlerts(
      health.cpu_load_pct,
      health.memory.used_pct,
      conntrack.utilization_pct
    ),
    ...collectRoutingAlerts(routing),
    ...collectOperationalAlerts(l1.anomaly_count, queuesWithDrops.length, criticalLogs.entries),
  ];
  return {
    router_id: client.router.router_id,
    captured_at: new Date().toISOString(),
    alerts,
    health,
    l1_anomalies: l1,
    routing,
    conntrack,
    qos_drops_count: queuesWithDrops.length,
    qos_drops: queuesWithDrops,
    critical_logs: criticalLogs.entries,
  };
}
