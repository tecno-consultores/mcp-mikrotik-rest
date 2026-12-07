// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry, MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsNumber } from '../mikrotik/normalizers.js';
import { redactSecrets } from '../security/redactor.js';

export interface L2TopologyEdge {
  readonly source_router_id: string;
  readonly local_interface: string;
  readonly neighbor_identity: string;
  readonly neighbor_address: string;
  readonly neighbor_mac: string;
  readonly neighbor_board: string;
  readonly poe_powered: boolean;
  readonly poe_power_w: number | null;
}

export interface RouterL2Topology {
  readonly router_id: string;
  readonly identity: string;
  readonly poe_supported: boolean;
  readonly edges: readonly L2TopologyEdge[];
}

function readStr(row: Record<string, unknown>, key: string): string {
  const val = row[key];
  return typeof val === 'string' ? val : '';
}

function indexPoePorts(
  rows: readonly Record<string, unknown>[]
): Map<string, { readonly powered: boolean; readonly watts: number | null }> {
  const map = new Map<string, { readonly powered: boolean; readonly watts: number | null }>();
  for (const row of rows) {
    const name = readStr(row, 'name');
    if (!name) {
      continue;
    }
    const status = readStr(row, 'poe-out-status').toLowerCase();
    map.set(name, {
      powered: status === 'powered-on',
      watts: parseRouterOsNumber(row['poe-out-power']),
    });
  }
  return map;
}

function buildEdge(
  routerId: string,
  neighbor: Record<string, unknown>,
  poeMap: Map<string, { readonly powered: boolean; readonly watts: number | null }>
): L2TopologyEdge {
  const localIface = readStr(neighbor, 'interface');
  const poe = poeMap.get(localIface);
  return {
    source_router_id: routerId,
    local_interface: localIface,
    neighbor_identity: readStr(neighbor, 'identity'),
    neighbor_address: readStr(neighbor, 'address'),
    neighbor_mac: readStr(neighbor, 'mac-address'),
    neighbor_board: readStr(neighbor, 'board'),
    poe_powered: poe?.powered ?? false,
    poe_power_w: poe?.watts ?? null,
  };
}

function isSelfLoopNeighbor(
  neighbor: Record<string, unknown>,
  selfIdentity: string,
  selfHost: string
): boolean {
  const nId = readStr(neighbor, 'identity');
  const nAddr = readStr(neighbor, 'address');
  return nId !== '' && nAddr !== '' && nId === selfIdentity && nAddr === selfHost;
}

async function fetchSingleRouterTopology(
  client: MikrotikRestClient,
  includePoe: boolean
): Promise<RouterL2Topology> {
  const [identityObj, neighbors, poeRes] = await Promise.all([
    client.get<Record<string, unknown>>('system/identity'),
    client.print<Record<string, unknown>>('ip/neighbor'),
    includePoe
      ? client.getHardwareOptional<Record<string, unknown>[]>('interface/ethernet/poe')
      : Promise.resolve({ supported: false as const, reason: 'UNSUPPORTED_ON_HARDWARE' as const }),
  ]);
  const selfIdentity = readStr(identityObj, 'name') || client.router.name;
  const poeRows = poeRes.supported && Array.isArray(poeRes.data) ? poeRes.data : [];
  const poeMap = indexPoePorts(poeRows);
  const peerNeighbors = neighbors.filter(
    (n) => !isSelfLoopNeighbor(n, selfIdentity, client.router.host)
  );
  return {
    router_id: client.router.router_id,
    identity: selfIdentity,
    poe_supported: poeRes.supported,
    edges: redactSecrets(peerNeighbors.map((n) => buildEdge(client.router.router_id, n, poeMap))),
  };
}

export async function getL2Topology(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  options: { readonly router_id?: string; readonly include_poe?: boolean } = {}
): Promise<{
  readonly scope: string;
  readonly router_count: number;
  readonly nodes: readonly RouterL2Topology[];
}> {
  const includePoe = options.include_poe !== false;
  const targetIds = options.router_id
    ? [inventory.getRouter(options.router_id).router_id]
    : inventory.listRouters().map((r) => r.router_id);
  const nodes = await Promise.all(
    targetIds.map((id) => fetchSingleRouterTopology(clients.getClient(id), includePoe))
  );
  return {
    scope: options.router_id ?? 'fleet',
    router_count: nodes.length,
    nodes,
  };
}

export interface PoeUpgradePlanParams {
  readonly router_ids: readonly string[];
  readonly channel?: 'stable' | 'long-term' | 'testing' | 'development';
  readonly safety_stop_threshold_percent?: number;
  readonly check_for_updates?: boolean;
}

export class WriteGateDeniedError extends Error {
  readonly code = 'WRITE_GATE_DENIED';
  constructor(message: string) {
    super(message);
    this.name = 'WriteGateDeniedError';
  }
}

interface RouterUpgradeProbe {
  readonly router_id: string;
  readonly identity: string;
  readonly current_channel: string;
  readonly installed_version: string;
  readonly latest_version: string;
  readonly channel_mismatch: boolean;
  readonly poe_dependents: readonly string[];
}

function assertAllRoutersAllowWrites(
  inventory: FleetInventory,
  routerIds: readonly string[]
): void {
  const blocked = routerIds.filter((id) => !inventory.canMutateRouter(id));
  if (blocked.length > 0) {
    throw new WriteGateDeniedError(
      `check_for_updates=true denied by double-lock write gate for router(s): ${blocked.join(', ')}.`
    );
  }
}

async function probeRouterForUpgrade(
  client: MikrotikRestClient,
  desiredChannel: string,
  checkForUpdates: boolean
): Promise<RouterUpgradeProbe> {
  if (checkForUpdates) {
    await client.postCommand('system/package/update/check-for-updates', {}, 'diagnostic');
  }
  const [pkgUpdate, topo] = await Promise.all([
    client.get<Record<string, unknown>>('system/package/update'),
    fetchSingleRouterTopology(client, true),
  ]);
  const currentChannel = readStr(pkgUpdate, 'channel') || 'stable';
  const dependents = topo.edges
    .filter((e) => e.poe_powered && e.neighbor_identity.length > 0)
    .map((e) => e.neighbor_identity);
  return {
    router_id: client.router.router_id,
    identity: topo.identity,
    current_channel: currentChannel,
    installed_version: readStr(pkgUpdate, 'installed-version') || 'unknown',
    latest_version: readStr(pkgUpdate, 'latest-version') || 'unknown',
    channel_mismatch: currentChannel !== desiredChannel,
    poe_dependents: dependents,
  };
}

type UpgradeWave = {
  readonly wave: number;
  readonly role: 'poe_leaves' | 'poe_parents_and_core';
  readonly router_ids: readonly string[];
};

function buildIdentityLookup(probes: readonly RouterUpgradeProbe[]): Map<string, string> {
  const lookup = new Map<string, string>();
  for (const probe of probes) {
    lookup.set(probe.router_id.toLowerCase(), probe.router_id);
    if (probe.identity.length > 0) {
      lookup.set(probe.identity.toLowerCase(), probe.router_id);
    }
  }
  return lookup;
}

function resolveInPlanDeps(
  probe: RouterUpgradeProbe,
  lookup: ReadonlyMap<string, string>
): string[] {
  const deps = new Set<string>();
  for (const depName of probe.poe_dependents) {
    const matched = lookup.get(depName.toLowerCase());
    if (matched && matched !== probe.router_id) {
      deps.add(matched);
    }
  }
  return [...deps];
}

function pickNextWaveBatch(
  remaining: readonly RouterUpgradeProbe[],
  depsByRouter: ReadonlyMap<string, readonly string[]>,
  scheduled: ReadonlySet<string>
): RouterUpgradeProbe[] {
  const ready = remaining.filter((p) =>
    (depsByRouter.get(p.router_id) ?? []).every((dep) => scheduled.has(dep))
  );
  return ready.length > 0 ? ready : [...remaining];
}

function peelParentWaves(
  initialRemaining: readonly RouterUpgradeProbe[],
  depsByRouter: ReadonlyMap<string, readonly string[]>,
  scheduled: Set<string>,
  waves: UpgradeWave[]
): void {
  let remaining = [...initialRemaining];
  while (remaining.length > 0) {
    const batch = pickNextWaveBatch(remaining, depsByRouter, scheduled);
    const batchIds = batch.map((p) => p.router_id);
    waves.push({ wave: waves.length + 1, role: 'poe_parents_and_core', router_ids: batchIds });
    for (const id of batchIds) {
      scheduled.add(id);
    }
    remaining = remaining.filter((p) => !scheduled.has(p.router_id));
  }
}

function computeReverseDagWaves(probes: readonly RouterUpgradeProbe[]): UpgradeWave[] {
  const lookup = buildIdentityLookup(probes);
  const depsByRouter = new Map<string, readonly string[]>(
    probes.map((p) => [p.router_id, resolveInPlanDeps(p, lookup)])
  );
  const waves: UpgradeWave[] = [];
  const scheduled = new Set<string>();
  const leafIds = probes.filter((p) => p.poe_dependents.length === 0).map((p) => p.router_id);
  if (leafIds.length > 0) {
    waves.push({ wave: 1, role: 'poe_leaves', router_ids: leafIds });
    for (const id of leafIds) {
      scheduled.add(id);
    }
  }
  const parents = probes.filter((p) => !scheduled.has(p.router_id));
  peelParentWaves(parents, depsByRouter, scheduled, waves);
  return waves;
}

function validateUpgradeTargets(
  inventory: FleetInventory,
  routerIds: readonly string[],
  checkForUpdates: boolean
): void {
  for (const id of routerIds) {
    inventory.getRouter(id);
  }
  if (checkForUpdates) {
    assertAllRoutersAllowWrites(inventory, routerIds);
  }
}

export async function planPoeAwareUpgrade(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  params: PoeUpgradePlanParams
): Promise<Record<string, unknown>> {
  const desiredChannel = params.channel ?? 'stable';
  const checkForUpdates = params.check_for_updates === true;
  const threshold = params.safety_stop_threshold_percent ?? 1.0;
  validateUpgradeTargets(inventory, params.router_ids, checkForUpdates);
  const probes = await Promise.all(
    params.router_ids.map((id) =>
      probeRouterForUpgrade(clients.getClient(id), desiredChannel, checkForUpdates)
    )
  );
  return {
    mode: checkForUpdates ? 'active_check_for_updates' : 'passive_readonly',
    reboots_executed: false,
    desired_channel: desiredChannel,
    safety_stop_threshold_percent: threshold,
    waves: computeReverseDagWaves(probes),
    routers: probes,
  };
}
