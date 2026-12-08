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
  readonly bgp_connections_enabled: number;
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
  bgpConns: readonly Record<string, unknown>[],
  bgp: readonly Record<string, unknown>[],
  ospf: readonly Record<string, unknown>[],
  bfd: readonly Record<string, unknown>[]
): RoutingCountsSummary {
  return {
    bgp_connections_enabled: bgpConns.filter((c) => !parseRouterOsBool(c.disabled)).length,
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
  const bgpExpected = Math.max(routing.bgp_sessions_total, routing.bgp_connections_enabled);
  const bgpDown = bgpExpected - routing.bgp_sessions_established;
  if (bgpDown > 0) {
    alerts.push(`BGP_PEERS_DOWN:${bgpDown}/${bgpExpected}`);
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
  menu: string,
  degradedProbes: string[]
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu);
  } catch {
    degradedProbes.push(menu);
    return [];
  }
}

async function safeGetTracking(
  client: MikrotikRestClient,
  degradedProbes: string[]
): Promise<Record<string, unknown>> {
  try {
    return await client.get<Record<string, unknown>>('ip/firewall/connection/tracking');
  } catch {
    degradedProbes.push('ip/firewall/connection/tracking');
    return {};
  }
}

async function safeInspectL1(
  client: MikrotikRestClient,
  degradedProbes: string[]
): Promise<Awaited<ReturnType<typeof inspectInterfacesAndL1>>> {
  try {
    return await inspectInterfacesAndL1(client, {
      include_traffic_sample: false,
      only_anomalies: true,
    });
  } catch {
    degradedProbes.push('interface/l1');
    return {
      router_id: client.router.router_id,
      total: 0,
      total_inspected: 0,
      anomaly_count: 0,
      truncated: false,
      interfaces: [],
    };
  }
}

async function safeGetCriticalLogs(
  client: MikrotikRestClient,
  degradedProbes: string[]
): Promise<Awaited<ReturnType<typeof getRouterLogs>>> {
  try {
    return await getRouterLogs(client, { limit: 15, severity_min: 'error' });
  } catch {
    degradedProbes.push('log');
    return {
      router_id: client.router.router_id,
      total_matched: 0,
      returned: 0,
      entries: [],
    };
  }
}

export async function getRouterTriageSnapshot(
  client: MikrotikRestClient
): Promise<Record<string, unknown>> {
  const degradedProbes: string[] = [];
  const [health, l1, bgpConns, bgp, ospf, bfd, tracking, simpleQ, treeQ, criticalLogs] =
    await Promise.all([
      getRouterHealth(client),
      safeInspectL1(client, degradedProbes),
      safePrintTable(client, 'routing/bgp/connection', degradedProbes),
      safePrintTable(client, 'routing/bgp/session', degradedProbes),
      safePrintTable(client, 'routing/ospf/neighbor', degradedProbes),
      safePrintTable(client, 'routing/bfd/session', degradedProbes),
      safeGetTracking(client, degradedProbes),
      safePrintTable(client, 'queue/simple', degradedProbes),
      safePrintTable(client, 'queue/tree', degradedProbes),
      safeGetCriticalLogs(client, degradedProbes),
    ]);
  const allQueuesWithDrops = [...simpleQ, ...treeQ].filter(hasQueueDrops);
  const queuesWithDrops = redactSecrets(allQueuesWithDrops.slice(0, 20));
  const routing = summarizeRoutingCounts(bgpConns, bgp, ospf, bfd);
  const conntrack = summarizeConntrack(tracking);
  const alerts = [
    ...collectResourceAlerts(
      health.cpu_load_pct,
      health.memory.used_pct,
      conntrack.utilization_pct
    ),
    ...collectRoutingAlerts(routing),
    ...collectOperationalAlerts(l1.anomaly_count, allQueuesWithDrops.length, criticalLogs.entries),
  ];
  return {
    router_id: client.router.router_id,
    captured_at: new Date().toISOString(),
    alerts,
    degraded_probes: degradedProbes,
    health,
    l1_anomalies: l1,
    routing,
    conntrack,
    qos_drops_count: allQueuesWithDrops.length,
    qos_drops: queuesWithDrops,
    critical_logs: criticalLogs.entries,
  };
}
