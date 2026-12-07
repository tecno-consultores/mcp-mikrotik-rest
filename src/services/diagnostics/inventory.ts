// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { RouterRole } from '../../config/env.js';
import type { FleetInventory, RouterMetadata } from '../../config/inventory.js';
import type { MikrotikClientRegistry } from '../../mikrotik/client.js';
import { redactErrorMessage } from '../../security/redactor.js';

export type RouterStatus = 'online' | 'offline' | 'unknown';

export interface FleetRouterStatusSummary {
  readonly router_id: string;
  readonly name: string;
  readonly host: string;
  readonly port: number;
  readonly role: RouterRole;
  readonly tags: readonly string[];
  readonly tls_mode: RouterMetadata['tls_mode'];
  readonly allow_writes: boolean;
  readonly status: RouterStatus;
  readonly identity?: string;
  readonly routeros_version?: string;
  readonly board_name?: string;
  readonly error?: string;
  readonly checked_at?: string;
}

export interface ListRoutersFilter {
  readonly status_filter?: 'online' | 'offline' | 'all';
  readonly role_filter?: RouterRole;
  readonly tag?: string;
}

const MAX_PROBE_CONCURRENCY = 5;

export class FleetStatusCache {
  private readonly entries = new Map<string, FleetRouterStatusSummary>();

  set(summary: FleetRouterStatusSummary): void {
    this.entries.set(summary.router_id, summary);
  }

  get(routerId: string): FleetRouterStatusSummary | undefined {
    return this.entries.get(routerId);
  }

  getPassiveSummary(inventory: FleetInventory): FleetRouterStatusSummary[] {
    return inventory.listRouters().map((router) => {
      const cached = this.entries.get(router.router_id);
      if (cached) {
        return cached;
      }
      return buildBaseSummary(router, 'unknown');
    });
  }
}

function buildBaseSummary(
  router: RouterMetadata,
  status: RouterStatus,
  extra: Partial<FleetRouterStatusSummary> = {}
): FleetRouterStatusSummary {
  return {
    router_id: router.router_id,
    name: router.name,
    host: router.host,
    port: router.port,
    role: router.role,
    tags: router.tags,
    tls_mode: router.tls_mode,
    allow_writes: router.allow_writes,
    status,
    ...(status !== 'unknown' ? { checked_at: new Date().toISOString() } : {}),
    ...extra,
  };
}

function readOptionalString(record: Record<string, unknown>, key: string): string | undefined {
  const val = record[key];
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

async function probeSingleRouter(
  router: RouterMetadata,
  clients: MikrotikClientRegistry
): Promise<FleetRouterStatusSummary> {
  try {
    const client = clients.getClient(router.router_id);
    const [resource, identity] = await Promise.all([
      client.get<Record<string, unknown>>('system/resource'),
      client.get<Record<string, unknown>>('system/identity'),
    ]);
    const idName = readOptionalString(identity, 'name');
    const ver = readOptionalString(resource, 'version');
    const board = readOptionalString(resource, 'board-name');
    return buildBaseSummary(router, 'online', {
      ...(idName ? { identity: idName } : {}),
      ...(ver ? { routeros_version: ver } : {}),
      ...(board ? { board_name: board } : {}),
    });
  } catch (err) {
    return buildBaseSummary(router, 'offline', { error: redactErrorMessage(err) });
  }
}

async function runBoundedProbes(
  routers: readonly RouterMetadata[],
  clients: MikrotikClientRegistry
): Promise<FleetRouterStatusSummary[]> {
  const results: FleetRouterStatusSummary[] = [];
  for (let i = 0; i < routers.length; i += MAX_PROBE_CONCURRENCY) {
    const batch = routers.slice(i, i + MAX_PROBE_CONCURRENCY);
    const batchResults = await Promise.all(batch.map((r) => probeSingleRouter(r, clients)));
    results.push(...batchResults);
  }
  return results;
}

function matchesRouterFilter(router: RouterMetadata, filter: ListRoutersFilter): boolean {
  if (filter.role_filter && router.role !== filter.role_filter) {
    return false;
  }
  if (filter.tag && !router.tags.includes(filter.tag)) {
    return false;
  }
  return true;
}

function matchesStatusFilter(
  summary: FleetRouterStatusSummary,
  statusFilter: ListRoutersFilter['status_filter']
): boolean {
  if (!statusFilter || statusFilter === 'all') {
    return true;
  }
  return summary.status === statusFilter;
}

export async function listFleetRouters(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  statusCache: FleetStatusCache,
  filter: ListRoutersFilter = {}
): Promise<{
  readonly total: number;
  readonly source_mode: FleetInventory['sourceMode'];
  readonly routers: readonly FleetRouterStatusSummary[];
}> {
  const candidates = inventory.listRouters().filter((r) => matchesRouterFilter(r, filter));
  const probed = await runBoundedProbes(candidates, clients);
  for (const entry of probed) {
    statusCache.set(entry);
  }
  const filtered = probed.filter((entry) => matchesStatusFilter(entry, filter.status_filter));
  return { total: filtered.length, source_mode: inventory.sourceMode, routers: filtered };
}
