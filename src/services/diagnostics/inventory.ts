// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { RouterRole } from '../../config/env.js';
import type { FleetInventory, RouterMetadata } from '../../config/inventory.js';
import type {
  CircuitBreakerSnapshot,
  MikrotikClientRegistry,
  MikrotikRestClient,
} from '../../mikrotik/client.js';
import type { ScopedPrincipal } from '../../security/rbac.js';
import { redactErrorMessage } from '../../security/redactor.js';

export type RouterStatus = 'online' | 'offline' | 'unknown';

export type CircuitSnapshotLookup =
  | Pick<MikrotikClientRegistry, 'getClient'>
  | ((routerId: string) => CircuitBreakerSnapshot | undefined);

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
  readonly circuit_breaker: CircuitBreakerSnapshot;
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
  readonly principal?: ScopedPrincipal;
  readonly circuit_breaker_lookup?: CircuitSnapshotLookup;
}

const MAX_PROBE_CONCURRENCY = 5;

const DEFAULT_CLOSED_CIRCUIT_SNAPSHOT: CircuitBreakerSnapshot = Object.freeze({
  state: 'CLOSED',
  consecutiveFailures: 0,
  openUntilMs: null,
});

function readClientCircuitSnapshot(client: MikrotikRestClient | undefined): CircuitBreakerSnapshot {
  if (client && typeof client.getCircuitSnapshot === 'function') {
    return client.getCircuitSnapshot();
  }
  return DEFAULT_CLOSED_CIRCUIT_SNAPSHOT;
}

function lookupRegistryCircuitSnapshot(
  routerId: string,
  registry: Pick<MikrotikClientRegistry, 'getClient'>
): CircuitBreakerSnapshot {
  try {
    return readClientCircuitSnapshot(registry.getClient(routerId));
  } catch {
    return DEFAULT_CLOSED_CIRCUIT_SNAPSHOT;
  }
}

function resolveCircuitSnapshot(
  routerId: string,
  lookup?: CircuitSnapshotLookup
): CircuitBreakerSnapshot {
  if (!lookup) {
    return DEFAULT_CLOSED_CIRCUIT_SNAPSHOT;
  }
  if (typeof lookup === 'function') {
    return lookup(routerId) ?? DEFAULT_CLOSED_CIRCUIT_SNAPSHOT;
  }
  return lookupRegistryCircuitSnapshot(routerId, lookup);
}

function readCircuitAfterProbe(
  routerId: string,
  client: MikrotikRestClient | undefined,
  circuitLookup?: CircuitSnapshotLookup
): CircuitBreakerSnapshot {
  if (circuitLookup !== undefined) {
    return resolveCircuitSnapshot(routerId, circuitLookup);
  }
  return readClientCircuitSnapshot(client);
}

export class FleetStatusCache {
  private readonly entries = new Map<string, FleetRouterStatusSummary>();

  set(summary: FleetRouterStatusSummary): void {
    this.entries.set(summary.router_id, summary);
  }

  get(routerId: string): FleetRouterStatusSummary | undefined {
    return this.entries.get(routerId);
  }

  getPassiveSummary(
    inventory: FleetInventory,
    principal?: ScopedPrincipal,
    circuitLookup?: CircuitSnapshotLookup
  ): FleetRouterStatusSummary[] {
    return inventory.filterVisibleRouters(principal).map((router) => {
      const cached = this.entries.get(router.router_id);
      if (cached) {
        return circuitLookup
          ? {
              ...cached,
              circuit_breaker: resolveCircuitSnapshot(router.router_id, circuitLookup),
            }
          : cached;
      }
      return buildBaseSummary(router, 'unknown', {
        circuit_breaker: resolveCircuitSnapshot(router.router_id, circuitLookup),
      });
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
    circuit_breaker: extra.circuit_breaker ?? DEFAULT_CLOSED_CIRCUIT_SNAPSHOT,
  };
}

function readOptionalString(record: Record<string, unknown>, key: string): string | undefined {
  const val = record[key];
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function buildOnlineSummary(
  router: RouterMetadata,
  resource: Record<string, unknown>,
  identity: Record<string, unknown>,
  circuitBreaker: CircuitBreakerSnapshot
): FleetRouterStatusSummary {
  const idName = readOptionalString(identity, 'name');
  const ver = readOptionalString(resource, 'version');
  const board = readOptionalString(resource, 'board-name');
  return buildBaseSummary(router, 'online', {
    circuit_breaker: circuitBreaker,
    ...(idName ? { identity: idName } : {}),
    ...(ver ? { routeros_version: ver } : {}),
    ...(board ? { board_name: board } : {}),
  });
}

async function fetchResourceAndIdentity(client: MikrotikRestClient): Promise<{
  readonly resource: Record<string, unknown>;
  readonly identity: Record<string, unknown>;
}> {
  if (readClientCircuitSnapshot(client).state === 'HALF_OPEN') {
    const resource = await client.get<Record<string, unknown>>('system/resource');
    const identity = await client.get<Record<string, unknown>>('system/identity');
    return { resource, identity };
  }
  const [resource, identity] = await Promise.all([
    client.get<Record<string, unknown>>('system/resource'),
    client.get<Record<string, unknown>>('system/identity'),
  ]);
  return { resource, identity };
}

async function probeSingleRouter(
  router: RouterMetadata,
  clients: MikrotikClientRegistry,
  circuitLookup?: CircuitSnapshotLookup
): Promise<FleetRouterStatusSummary> {
  let client: MikrotikRestClient | undefined;
  try {
    client = clients.getClient(router.router_id);
    const { resource, identity } = await fetchResourceAndIdentity(client);
    const circuit = readCircuitAfterProbe(router.router_id, client, circuitLookup);
    return buildOnlineSummary(router, resource, identity, circuit);
  } catch (err) {
    const circuit = readCircuitAfterProbe(router.router_id, client, circuitLookup);
    return buildBaseSummary(router, 'offline', {
      error: redactErrorMessage(err),
      circuit_breaker: circuit,
    });
  }
}

async function runBoundedProbes(
  routers: readonly RouterMetadata[],
  clients: MikrotikClientRegistry,
  circuitLookup?: CircuitSnapshotLookup
): Promise<FleetRouterStatusSummary[]> {
  const results: FleetRouterStatusSummary[] = [];
  for (let i = 0; i < routers.length; i += MAX_PROBE_CONCURRENCY) {
    const batch = routers.slice(i, i + MAX_PROBE_CONCURRENCY);
    const batchResults = await Promise.all(
      batch.map((r) => probeSingleRouter(r, clients, circuitLookup))
    );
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
  const visible = inventory.filterVisibleRouters(filter.principal);
  const candidates = visible.filter((r) => matchesRouterFilter(r, filter));
  const probed = await runBoundedProbes(candidates, clients, filter.circuit_breaker_lookup);
  for (const entry of probed) {
    statusCache.set(entry);
  }
  const filtered = probed.filter((entry) => matchesStatusFilter(entry, filter.status_filter));
  return { total: filtered.length, source_mode: inventory.sourceMode, routers: filtered };
}
