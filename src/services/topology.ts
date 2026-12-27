// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry, MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsNumber } from '../mikrotik/normalizers.js';
import { stripIpv6Brackets } from '../security/ipCidr.js';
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

function isSelfLoopNeighbor(
  neighbor: Record<string, unknown>,
  selfIdentity: string,
  selfHost: string
): boolean {
  const nId = readStr(neighbor, 'identity');
  const nAddr = readStr(neighbor, 'address').trim().toLowerCase();
  if (nId === '' || nId !== selfIdentity) {
    return false;
  }
  return nAddr !== '' && nAddr === stripIpv6Brackets(selfHost).trim().toLowerCase();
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

function pickFirstNonEmpty(a: string, b: string): string {
  return a.length > 0 ? a : b;
}

function normalizeEdgePortKey(localIface: string): string {
  const segments = localIface
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  return segments.at(-1) ?? localIface.trim().toLowerCase();
}

function buildEdgeDedupKey(edge: L2TopologyEdge): string {
  const iface = normalizeEdgePortKey(edge.local_interface);
  const peerKey =
    edge.neighbor_mac.trim().toLowerCase() ||
    edge.neighbor_address.trim().toLowerCase() ||
    edge.neighbor_identity.trim().toLowerCase();
  return `${iface}|${peerKey}`;
}

function mergeDuplicateEdges(prev: L2TopologyEdge, next: L2TopologyEdge): L2TopologyEdge {
  return {
    source_router_id: prev.source_router_id,
    local_interface: pickFirstNonEmpty(prev.local_interface, next.local_interface),
    neighbor_identity: pickFirstNonEmpty(prev.neighbor_identity, next.neighbor_identity),
    neighbor_address: pickFirstNonEmpty(prev.neighbor_address, next.neighbor_address),
    neighbor_mac: pickFirstNonEmpty(prev.neighbor_mac, next.neighbor_mac),
    neighbor_board: pickFirstNonEmpty(prev.neighbor_board, next.neighbor_board),
    poe_powered: prev.poe_powered || next.poe_powered,
    poe_power_w: prev.poe_power_w ?? next.poe_power_w,
  };
}

function deduplicateTopologyEdges(edges: readonly L2TopologyEdge[]): L2TopologyEdge[] {
  const byLink = new Map<string, L2TopologyEdge>();
  for (const edge of edges) {
    const key = buildEdgeDedupKey(edge);
    const existing = byLink.get(key);
    byLink.set(key, existing ? mergeDuplicateEdges(existing, edge) : edge);
  }
  return [...byLink.values()];
}

function edgeMatchesPoePort(edge: L2TopologyEdge, portName: string): boolean {
  if (edge.local_interface === portName) {
    return true;
  }
  return edge.local_interface.split(',').some((segment) => segment.trim() === portName);
}

function isActivePoeReading(reading: PoePortReading): boolean {
  return reading.powered || (reading.watts !== null && reading.watts > 0);
}

function hasIdentifiableNeighbor(edge: L2TopologyEdge): boolean {
  return edge.neighbor_identity.trim().length > 0 || edge.neighbor_address.trim().length > 0;
}

function findUnknownPoeLoadPorts(
  poeMap: ReadonlyMap<string, PoePortReading>,
  edges: readonly L2TopologyEdge[]
): string[] {
  const unknown: string[] = [];
  for (const [portName, reading] of poeMap.entries()) {
    const identified = edges.some(
      (e) => edgeMatchesPoePort(e, portName) && hasIdentifiableNeighbor(e)
    );
    if (isActivePoeReading(reading) && !identified) {
      unknown.push(portName);
    }
  }
  return unknown;
}

interface SingleRouterTopologyInternal {
  readonly node: RouterL2Topology;
  readonly unknownPoeLoadPorts: readonly string[];
}

async function fetchSingleRouterTopologyInternal(
  client: MikrotikRestClient,
  includePoe: boolean
): Promise<SingleRouterTopologyInternal> {
  const [identityObj, neighbors, poe] = await Promise.all([
    client.get<Record<string, unknown>>('system/identity'),
    client.print<Record<string, unknown>>('ip/neighbor'),
    loadPoePortMap(client, includePoe),
  ]);
  const selfIdentity = readStr(identityObj, 'name') || client.router.name;
  const peerNeighbors = neighbors.filter(
    (n) => !isSelfLoopNeighbor(n, selfIdentity, client.router.host)
  );
  const dedupedEdges = deduplicateTopologyEdges(
    peerNeighbors.map((n) => buildEdge(client.router.router_id, n, poe.map))
  );
  const unknownPoeLoadPorts = findUnknownPoeLoadPorts(poe.map, dedupedEdges);
  return {
    node: {
      router_id: client.router.router_id,
      identity: selfIdentity,
      poe_supported: poe.supported,
      edges: redactSecrets(dedupedEdges),
    },
    unknownPoeLoadPorts,
  };
}

async function fetchSingleRouterTopology(
  client: MikrotikRestClient,
  includePoe: boolean
): Promise<RouterL2Topology> {
  return (await fetchSingleRouterTopologyInternal(client, includePoe)).node;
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

interface PoeDependentRef {
  readonly identity: string;
  readonly address: string;
}

interface RouterUpgradeProbe {
  readonly router_id: string;
  readonly identity: string;
  readonly host_address: string;
  readonly current_channel: string;
  readonly installed_version: string;
  readonly latest_version: string;
  readonly channel_mismatch: boolean;
  readonly poe_dependents: readonly string[];
  readonly poe_dependent_refs: readonly PoeDependentRef[];
  readonly unknown_poe_load_ports: readonly string[];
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
  const [pkgUpdate, topoInternal] = await Promise.all([
    client.get<Record<string, unknown>>('system/package/update'),
    fetchSingleRouterTopologyInternal(client, true),
  ]);
  const topo = topoInternal.node;
  const currentChannel = readStr(pkgUpdate, 'channel') || 'stable';
  const poeEdges = topo.edges.filter((e) => e.poe_powered);
  const dependents = poeEdges
    .filter((e) => e.neighbor_identity.length > 0)
    .map((e) => e.neighbor_identity);
  const dependentRefs = poeEdges.map((e) => ({
    identity: e.neighbor_identity,
    address: e.neighbor_address,
  }));
  return {
    router_id: client.router.router_id,
    identity: topo.identity,
    host_address: stripIpv6Brackets(client.router.host),
    current_channel: currentChannel,
    installed_version: readStr(pkgUpdate, 'installed-version') || 'unknown',
    latest_version: readStr(pkgUpdate, 'latest-version') || 'unknown',
    channel_mismatch: currentChannel !== desiredChannel,
    poe_dependents: dependents,
    poe_dependent_refs: dependentRefs,
    unknown_poe_load_ports: topoInternal.unknownPoeLoadPorts,
  };
}

type UpgradeWave = {
  readonly wave: number;
  readonly role: 'poe_leaves' | 'poe_parents_and_core';
  readonly router_ids: readonly string[];
};

function countLowercaseValues(values: readonly string[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const val of values) {
    const key = val.trim().toLowerCase();
    if (key.length > 0) {
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
  }
  return counts;
}

function setIfUniqueKey(
  map: Map<string, string>,
  rawKey: string,
  counts: ReadonlyMap<string, number>,
  routerId: string
): void {
  const key = rawKey.trim().toLowerCase();
  if (key.length > 0 && counts.get(key) === 1) {
    map.set(key, routerId);
  }
}

function buildUniqueProbeLookups(probes: readonly RouterUpgradeProbe[]): {
  readonly byName: Map<string, string>;
  readonly byAddress: Map<string, string>;
} {
  const idCounts = countLowercaseValues(probes.map((p) => p.identity));
  const addrCounts = countLowercaseValues(probes.map((p) => p.host_address));
  const byName = new Map<string, string>();
  const byAddress = new Map<string, string>();
  for (const probe of probes) {
    byName.set(probe.router_id.toLowerCase(), probe.router_id);
    setIfUniqueKey(byName, probe.identity, idCounts, probe.router_id);
    setIfUniqueKey(byAddress, probe.host_address, addrCounts, probe.router_id);
  }
  return { byName, byAddress };
}

function matchDependentRefToRouterId(
  ref: PoeDependentRef,
  lookups: {
    readonly byName: ReadonlyMap<string, string>;
    readonly byAddress: ReadonlyMap<string, string>;
  }
): string | undefined {
  const byId = ref.identity.length > 0 ? lookups.byName.get(ref.identity.toLowerCase()) : undefined;
  if (byId !== undefined) {
    return byId;
  }
  return ref.address.length > 0 ? lookups.byAddress.get(ref.address.toLowerCase()) : undefined;
}

function resolveInPlanDeps(
  probe: RouterUpgradeProbe,
  lookups: {
    readonly byName: ReadonlyMap<string, string>;
    readonly byAddress: ReadonlyMap<string, string>;
  }
): string[] {
  const deps = new Set<string>();
  for (const ref of probe.poe_dependent_refs) {
    const matched = matchDependentRefToRouterId(ref, lookups);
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

interface WavePeelState {
  readonly depsByRouter: ReadonlyMap<string, readonly string[]>;
  readonly scheduled: Set<string>;
  readonly waves: UpgradeWave[];
}

function appendParentWave(batchIds: readonly string[], state: WavePeelState): void {
  state.waves.push({
    wave: state.waves.length + 1,
    role: 'poe_parents_and_core',
    router_ids: batchIds,
  });
  for (const id of batchIds) {
    state.scheduled.add(id);
  }
}

function areDepsScheduled(probe: RouterUpgradeProbe, state: WavePeelState): boolean {
  return (state.depsByRouter.get(probe.router_id) ?? []).every((dep) => state.scheduled.has(dep));
}

function peelKnownParentsBeforeUnknown(
  initialRemaining: readonly RouterUpgradeProbe[],
  unknownSet: ReadonlySet<string>,
  state: WavePeelState
): RouterUpgradeProbe[] {
  let pool = [...initialRemaining];
  for (;;) {
    const readyKnown = pool.filter(
      (p) => !unknownSet.has(p.router_id) && areDepsScheduled(p, state)
    );
    if (readyKnown.length === 0) {
      return pool;
    }
    appendParentWave(
      readyKnown.map((p) => p.router_id),
      state
    );
    pool = pool.filter((p) => !state.scheduled.has(p.router_id));
  }
}

function peelParentWaves(
  initialRemaining: readonly RouterUpgradeProbe[],
  state: WavePeelState
): boolean {
  let remaining = [...initialRemaining];
  let cycleDetected = false;
  while (remaining.length > 0) {
    const picked = pickNextWaveBatch(remaining, state.depsByRouter, state.scheduled);
    if (picked.cycleDetected) {
      cycleDetected = true;
    }
    appendParentWave(
      picked.batch.map((p) => p.router_id),
      state
    );
    remaining = remaining.filter((p) => !state.scheduled.has(p.router_id));
  }
  return cycleDetected;
}

function isPureLeafProbe(probe: RouterUpgradeProbe, state: WavePeelState): boolean {
  const inPlanDeps = state.depsByRouter.get(probe.router_id)?.length ?? 0;
  return (
    inPlanDeps === 0 &&
    probe.poe_dependent_refs.length === 0 &&
    probe.unknown_poe_load_ports.length === 0
  );
}

function computeReverseDagWaves(probes: readonly RouterUpgradeProbe[]): {
  readonly waves: UpgradeWave[];
  readonly cycleDetected: boolean;
  readonly unknownPoeLoadParents: readonly string[];
} {
  const lookups = buildUniqueProbeLookups(probes);
  const state: WavePeelState = {
    depsByRouter: new Map<string, readonly string[]>(
      probes.map((p) => [p.router_id, resolveInPlanDeps(p, lookups)])
    ),
    scheduled: new Set<string>(),
    waves: [],
  };
  const leafIds = probes.filter((p) => isPureLeafProbe(p, state)).map((p) => p.router_id);
  if (leafIds.length > 0) {
    state.waves.push({ wave: 1, role: 'poe_leaves', router_ids: leafIds });
    for (const id of leafIds) {
      state.scheduled.add(id);
    }
  }
  const unknownPoeLoadParents = probes
    .filter((p) => p.unknown_poe_load_ports.length > 0)
    .map((p) => p.router_id);
  const parents = probes.filter((p) => !state.scheduled.has(p.router_id));
  const afterKnown = peelKnownParentsBeforeUnknown(parents, new Set(unknownPoeLoadParents), state);
  const cycleDetected = peelParentWaves(afterKnown, state);
  return { waves: state.waves, cycleDetected, unknownPoeLoadParents };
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

function buildPlanWarnings(
  cycleDetected: boolean,
  unknownPoeLoadParents: readonly string[]
): string[] {
  const warnings: string[] = [];
  if (cycleDetected) {
    warnings.push(
      'POE_DEPENDENCY_CYCLE_DETECTED: Cyclic PoE neighbor topology detected; verify cabling before rebooting waves.'
    );
  }
  if (unknownPoeLoadParents.length > 0) {
    warnings.push(
      `UNKNOWN_POE_LOAD_PARENTS: Router(s) ${unknownPoeLoadParents.join(', ')} report active PoE-out draw with zero discovered L2 neighbors (e.g. CIS-1.09); promoted to final parent wave to avoid blind power loss.`
    );
  }
  return warnings;
}

function buildPlanOptionalFields(
  warnings: readonly string[],
  unreachable: readonly { readonly router_id: string; readonly error: string }[]
): Record<string, unknown> {
  return {
    ...(warnings.length > 0 ? { warnings } : {}),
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
  const warnings = buildPlanWarnings(dag.cycleDetected, dag.unknownPoeLoadParents);
  return {
    mode: checkForUpdates ? 'active_check_for_updates' : 'passive_readonly',
    reboots_executed: false,
    desired_channel: desiredChannel,
    safety_stop_threshold_percent: threshold,
    safety_gate: buildSafetyGate(threshold, probes.length),
    cycle_detected: dag.cycleDetected,
    unknown_poe_load_parents: dag.unknownPoeLoadParents,
    ...buildPlanOptionalFields(warnings, unreachable),
    waves: dag.waves,
    routers: probes,
  };
}
