// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry, MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsNumber } from '../mikrotik/normalizers.js';
import { redactErrorMessage, redactSecrets } from '../security/redactor.js';

const MAX_TOPOLOGY_CONCURRENCY = 5;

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

type PoePortReading = { readonly powered: boolean; readonly watts: number | null };

function resolvePoePowered(status: string, prev: PoePortReading | undefined): boolean {
  return status ? status === 'powered-on' : (prev?.powered ?? false);
}

function mergePoeEntry(map: Map<string, PoePortReading>, row: Record<string, unknown>): void {
  const name = readStr(row, 'name');
  if (!name) {
    return;
  }
  const prev = map.get(name);
  const powered = resolvePoePowered(readStr(row, 'poe-out-status').toLowerCase(), prev);
  const watts = parseRouterOsNumber(row['poe-out-power']) ?? prev?.watts ?? null;
  map.set(name, { powered, watts });
}

function indexPoePorts(
  configRows: readonly Record<string, unknown>[],
  monitorRows: readonly Record<string, unknown>[] = []
): Map<string, { readonly powered: boolean; readonly watts: number | null }> {
  const map = new Map<string, { readonly powered: boolean; readonly watts: number | null }>();
  for (const row of configRows) {
    mergePoeEntry(map, row);
  }
  for (const row of monitorRows) {
    mergePoeEntry(map, row);
  }
  return map;
}

function lookupPoeForInterface(
  localIface: string,
  poeMap: ReadonlyMap<string, { readonly powered: boolean; readonly watts: number | null }>
): { readonly powered: boolean; readonly watts: number | null } | undefined {
  const direct = poeMap.get(localIface);
  if (direct) {
    return direct;
  }
  for (const segment of localIface.split(',')) {
    const found = poeMap.get(segment.trim());
    if (found) {
      return found;
    }
  }
  return undefined;
}

function buildEdge(
  routerId: string,
  neighbor: Record<string, unknown>,
  poeMap: ReadonlyMap<string, { readonly powered: boolean; readonly watts: number | null }>
): L2TopologyEdge {
  const localIface = readStr(neighbor, 'interface');
  const poe = lookupPoeForInterface(localIface, poeMap);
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

function stripBrackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function isSelfLoopNeighbor(
  neighbor: Record<string, unknown>,
  selfIdentity: string,
  selfHost: string
): boolean {
  const nId = readStr(neighbor, 'identity');
  const nAddr = readStr(neighbor, 'address');
  if (nId === '' || nId !== selfIdentity) {
    return false;
  }
  return nAddr !== '' && nAddr === stripBrackets(selfHost);
}

async function fetchLivePoeMonitor(
  client: MikrotikRestClient,
  configRows: readonly Record<string, unknown>[]
): Promise<readonly Record<string, unknown>[]> {
  const names = configRows.map((r) => readStr(r, 'name')).filter((n) => n.length > 0);
  if (names.length === 0) {
    return [];
  }
  try {
    const res = await client.postCommand<Record<string, unknown>[]>(
      'interface/ethernet/poe/monitor',
      {
        numbers: names.join(','),
        once: '',
      }
    );
    return Array.isArray(res) ? res : [];
  } catch {
    return [];
  }
}

async function loadPoePortMap(
  client: MikrotikRestClient,
  includePoe: boolean
): Promise<{ readonly supported: boolean; readonly map: ReadonlyMap<string, PoePortReading> }> {
  if (!includePoe) {
    return { supported: false, map: new Map() };
  }
  const poeRes =
    await client.getHardwareOptional<Record<string, unknown>[]>('interface/ethernet/poe');
  if (!poeRes.supported || !Array.isArray(poeRes.data)) {
    return { supported: false, map: new Map() };
  }
  const monitorRows = await fetchLivePoeMonitor(client, poeRes.data);
  return { supported: true, map: indexPoePorts(poeRes.data, monitorRows) };
}

async function fetchSingleRouterTopology(
  client: MikrotikRestClient,
  includePoe: boolean
): Promise<RouterL2Topology> {
  const [identityObj, neighbors, poe] = await Promise.all([
    client.get<Record<string, unknown>>('system/identity'),
    client.print<Record<string, unknown>>('ip/neighbor'),
    loadPoePortMap(client, includePoe),
  ]);
  const selfIdentity = readStr(identityObj, 'name') || client.router.name;
  const peerNeighbors = neighbors.filter(
    (n) => !isSelfLoopNeighbor(n, selfIdentity, client.router.host)
  );
  return {
    router_id: client.router.router_id,
    identity: selfIdentity,
    poe_supported: poe.supported,
    edges: redactSecrets(peerNeighbors.map((n) => buildEdge(client.router.router_id, n, poe.map))),
  };
}

async function runBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = [];
  for (let i = 0; i < items.length; i += limit) {
    const batch = items.slice(i, i + limit);
    results.push(...(await Promise.all(batch.map(fn))));
  }
  return results;
}

export async function getL2Topology(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  options: { readonly router_id?: string; readonly include_poe?: boolean } = {}
): Promise<{
  readonly scope: string;
  readonly router_count: number;
  readonly nodes: readonly RouterL2Topology[];
  readonly unreachable_routers?: readonly { readonly router_id: string; readonly error: string }[];
}> {
  const includePoe = options.include_poe !== false;
  if (options.router_id) {
    const id = inventory.getRouter(options.router_id).router_id;
    const node = await fetchSingleRouterTopology(clients.getClient(id), includePoe);
    return { scope: options.router_id, router_count: 1, nodes: [node] };
  }
  const targetIds = inventory.listRouters().map((r) => r.router_id);
  const settled = await runBounded(targetIds, MAX_TOPOLOGY_CONCURRENCY, async (id) => {
    try {
      return {
        ok: true as const,
        node: await fetchSingleRouterTopology(clients.getClient(id), includePoe),
      };
    } catch (err) {
      return { ok: false as const, router_id: id, error: redactErrorMessage(err) };
    }
  });
  const nodes = settled.filter((s) => s.ok).map((s) => s.node);
  const unreachable = settled
    .filter((s) => !s.ok)
    .map((s) => ({ router_id: s.router_id, error: s.error }));
  return {
    scope: 'fleet',
    router_count: nodes.length,
    nodes,
    ...(unreachable.length > 0 ? { unreachable_routers: unreachable } : {}),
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
): { readonly batch: RouterUpgradeProbe[]; readonly cycleDetected: boolean } {
  const ready = remaining.filter((p) =>
    (depsByRouter.get(p.router_id) ?? []).every((dep) => scheduled.has(dep))
  );
  return ready.length > 0
    ? { batch: ready, cycleDetected: false }
    : { batch: [...remaining], cycleDetected: true };
}

function peelParentWaves(
  initialRemaining: readonly RouterUpgradeProbe[],
  depsByRouter: ReadonlyMap<string, readonly string[]>,
  scheduled: Set<string>,
  waves: UpgradeWave[]
): boolean {
  let remaining = [...initialRemaining];
  let cycleDetected = false;
  while (remaining.length > 0) {
    const picked = pickNextWaveBatch(remaining, depsByRouter, scheduled);
    if (picked.cycleDetected) {
      cycleDetected = true;
    }
    const batchIds = picked.batch.map((p) => p.router_id);
    waves.push({ wave: waves.length + 1, role: 'poe_parents_and_core', router_ids: batchIds });
    for (const id of batchIds) {
      scheduled.add(id);
    }
    remaining = remaining.filter((p) => !scheduled.has(p.router_id));
  }
  return cycleDetected;
}

function computeReverseDagWaves(probes: readonly RouterUpgradeProbe[]): {
  readonly waves: UpgradeWave[];
  readonly cycleDetected: boolean;
} {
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
  const cycleDetected = peelParentWaves(parents, depsByRouter, scheduled, waves);
  return { waves, cycleDetected };
}

function buildSafetyGate(thresholdPct: number, totalRouters: number): Record<string, unknown> {
  const maxFailures = Math.floor((totalRouters * thresholdPct) / 100);
  return {
    threshold_percent: thresholdPct,
    max_failures_before_halt: maxFailures,
    halt_action: 'ABORT_NEXT_WAVES_IF_EXCEEDED',
  };
}

function validateUpgradeTargets(
  inventory: FleetInventory,
  routerIds: readonly string[],
  checkForUpdates: boolean
): string[] {
  const uniqueIds = [...new Set(routerIds)];
  for (const id of uniqueIds) {
    inventory.getRouter(id);
  }
  if (checkForUpdates) {
    assertAllRoutersAllowWrites(inventory, uniqueIds);
  }
  return uniqueIds;
}

type UpgradeProbeOutcome =
  | { readonly ok: true; readonly probe: RouterUpgradeProbe }
  | { readonly ok: false; readonly router_id: string; readonly error: string };

async function probeUpgradeSafe(
  client: MikrotikRestClient,
  desiredChannel: string,
  checkForUpdates: boolean
): Promise<UpgradeProbeOutcome> {
  try {
    const probe = await probeRouterForUpgrade(client, desiredChannel, checkForUpdates);
    return { ok: true, probe };
  } catch (err) {
    return { ok: false, router_id: client.router.router_id, error: redactErrorMessage(err) };
  }
}

function buildPlanOptionalFields(
  cycleDetected: boolean,
  unreachable: readonly { readonly router_id: string; readonly error: string }[]
): Record<string, unknown> {
  return {
    ...(cycleDetected
      ? {
          warnings: [
            'POE_DEPENDENCY_CYCLE_DETECTED: Cyclic PoE neighbor topology detected; verify cabling before rebooting waves.',
          ],
        }
      : {}),
    ...(unreachable.length > 0 ? { partial_plan: true, unreachable_routers: unreachable } : {}),
  };
}

export async function planPoeAwareUpgrade(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  params: PoeUpgradePlanParams
): Promise<Record<string, unknown>> {
  const desiredChannel = params.channel ?? 'stable';
  const checkForUpdates = params.check_for_updates === true;
  const threshold = params.safety_stop_threshold_percent ?? 1.0;
  const uniqueIds = validateUpgradeTargets(inventory, params.router_ids, checkForUpdates);
  const settled = await runBounded(uniqueIds, MAX_TOPOLOGY_CONCURRENCY, (id) =>
    probeUpgradeSafe(clients.getClient(id), desiredChannel, checkForUpdates)
  );
  const probes = settled.filter((s) => s.ok).map((s) => s.probe);
  const unreachable = settled
    .filter((s) => !s.ok)
    .map((s) => ({ router_id: s.router_id, error: s.error }));
  const dag = computeReverseDagWaves(probes);
  return {
    mode: checkForUpdates ? 'active_check_for_updates' : 'passive_readonly',
    reboots_executed: false,
    desired_channel: desiredChannel,
    safety_stop_threshold_percent: threshold,
    safety_gate: buildSafetyGate(threshold, probes.length),
    cycle_detected: dag.cycleDetected,
    ...buildPlanOptionalFields(dag.cycleDetected, unreachable),
    waves: dag.waves,
    routers: probes,
  };
}
