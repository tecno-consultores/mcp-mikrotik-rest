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

function summarizeRoutingCounts(
  bgp: readonly Record<string, unknown>[],
  ospf: readonly Record<string, unknown>[],
  bfd: readonly Record<string, unknown>[]
): Record<string, unknown> {
  return {
    bgp_sessions_total: bgp.length,
    bgp_sessions_established: bgp.filter((s) => parseRouterOsBool(s.established)).length,
    ospf_neighbors_total: ospf.length,
    ospf_neighbors_full: ospf.filter((n) => stateMatches(n, 'full')).length,
    bfd_sessions_total: bfd.length,
    bfd_sessions_up: bfd.filter((b) => stateMatches(b, 'up')).length,
  };
}

function summarizeConntrack(tracking: Record<string, unknown>): Record<string, unknown> {
  const total = parseRouterOsNumber(tracking['total-entries']) ?? 0;
  const max = parseRouterOsNumber(tracking['max-entries']) ?? 0;
  const pct = max > 0 ? Number(((total / max) * 100).toFixed(2)) : 0;
  return { total_entries: total, max_entries: max, utilization_pct: pct };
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
  return {
    router_id: client.router.router_id,
    captured_at: new Date().toISOString(),
    health,
    l1_anomalies: l1,
    routing: summarizeRoutingCounts(bgp, ospf, bfd),
    conntrack: summarizeConntrack(tracking),
    qos_drops_count: queuesWithDrops.length,
    qos_drops: queuesWithDrops,
    critical_logs: criticalLogs.entries,
  };
}
