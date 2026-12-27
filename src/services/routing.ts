// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsBool } from '../mikrotik/normalizers.js';
import {
  BGP_COMMUNITY_ALLOWLIST,
  redactErrorMessage,
  redactSecrets,
} from '../security/redactor.js';

export type RoutingProtocolScope = 'bgp' | 'ospf' | 'all';

async function inspectBgp(client: MikrotikRestClient): Promise<Record<string, unknown>> {
  const [sessions, connections] = await Promise.all([
    client.print<Record<string, unknown>>('routing/bgp/session'),
    client.print<Record<string, unknown>>('routing/bgp/connection'),
  ]);
  return {
    sessions_count: sessions.length,
    established_count: sessions.filter((s) => parseRouterOsBool(s.established)).length,
    sessions: redactSecrets(sessions),
    connections: redactSecrets(connections),
  };
}

async function inspectOspf(client: MikrotikRestClient): Promise<Record<string, unknown>> {
  const [neighbors, instances] = await Promise.all([
    client.print<Record<string, unknown>>('routing/ospf/neighbor'),
    client.print<Record<string, unknown>>('routing/ospf/instance'),
  ]);
  return {
    neighbors_count: neighbors.length,
    neighbors: redactSecrets(neighbors),
    instances: redactSecrets(instances),
  };
}

export async function inspectRoutingBgpOspf(
  client: MikrotikRestClient,
  protocol: RoutingProtocolScope = 'all'
): Promise<Record<string, unknown>> {
  if (protocol === 'bgp') {
    return { router_id: client.router.router_id, protocol, bgp: await inspectBgp(client) };
  }
  if (protocol === 'ospf') {
    return { router_id: client.router.router_id, protocol, ospf: await inspectOspf(client) };
  }
  const [bgp, ospf] = await Promise.all([inspectBgp(client), inspectOspf(client)]);
  return { router_id: client.router.router_id, protocol, bgp, ospf };
}

export interface BgpLookingGlassParams {
  readonly query_type?: 'route' | 'advertised';
  readonly prefix?: string;
  readonly peer_session?: string;
}

function readStringField(row: Record<string, unknown>, key: string): string {
  return typeof row[key] === 'string' ? row[key] : '';
}

function hasPrefixBoundary(val: string, prefix: string): boolean {
  if (!val.startsWith(prefix)) {
    return false;
  }
  const next = val[prefix.length];
  return next === '/' || next === '.' || next === ':';
}

function matchesSinglePrefixCandidate(val: string, prefix: string): boolean {
  if (val.length === 0) {
    return false;
  }
  if (prefix.includes('/')) {
    return val === prefix;
  }
  return val === prefix || hasPrefixBoundary(val, prefix);
}

function matchesPrefix(row: Record<string, unknown>, prefix: string | undefined): boolean {
  if (!prefix) {
    return true;
  }
  const candidates = [
    readStringField(row, 'dst-address'),
    readStringField(row, 'prefix'),
    readStringField(row, 'dst'),
  ];
  return candidates.some((val) => matchesSinglePrefixCandidate(val, prefix));
}

function matchesPeer(row: Record<string, unknown>, peer: string | undefined): boolean {
  if (!peer) {
    return true;
  }
  const rowPeer = readStringField(row, 'peer');
  const gw = readStringField(row, 'gateway');
  const bgpPeer = readStringField(row, 'belongs-to');
  return rowPeer === peer || gw.includes(peer) || bgpPeer.includes(peer);
}

const BGP_ROUTE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'dst-address',
  'dst',
  'prefix',
  'peer',
  'gateway',
  'immediate-gw',
  'distance',
  'scope',
  'active',
  'bgp',
  'belongs-to',
  'routing-table',
  'bgp-as-path',
  'bgp.as-path',
  'bgp-communities',
  'bgp.communities',
  'ext-communities',
  'bgp-ext-communities',
  'bgp.ext-communities',
  'large-communities',
  'bgp-large-communities',
  'bgp.large-communities',
  'bgp-local-pref',
  'bgp.local-pref',
  'bgp-med',
  'bgp.med',
  'bgp.origin',
]);

const INACTIVE_ROUTE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'dst-address',
  'gateway',
  'routing-table',
  'distance',
  'active',
  'disabled',
  'comment',
]);

const BGP_ADVERTISEMENT_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'peer',
  'prefix',
  'dst',
  'dst-address',
  'nexthop',
  'as-path',
  'communities',
  'bgp-communities',
  'bgp.communities',
  'ext-communities',
  'large-communities',
  'local-pref',
  'med',
  'origin',
]);

async function tryFetchUnifiedBgpRoutes(
  client: MikrotikRestClient,
  opts: {
    readonly query: readonly string[];
    readonly proplist: readonly string[];
    readonly timeoutTier: 'diagnostic';
  },
  hasPrefix: boolean
): Promise<Record<string, unknown>[] | null> {
  try {
    const unified = await client.print<Record<string, unknown>>('routing/route', opts);
    return unified.length > 0 || hasPrefix ? unified : null;
  } catch {
    return null;
  }
}

async function fetchBgpRoutes(
  client: MikrotikRestClient,
  prefix: string | undefined
): Promise<Record<string, unknown>[]> {
  const exactPrefixQuery = prefix?.includes('/') ? [`=dst-address=${prefix}`] : [];
  const opts = {
    query: ['=bgp=true', ...exactPrefixQuery],
    proplist: BGP_ROUTE_PROPLIST,
    timeoutTier: 'diagnostic' as const,
  };
  const unified = await tryFetchUnifiedBgpRoutes(client, opts, prefix !== undefined);
  return unified ?? client.print<Record<string, unknown>>('ip/route', opts);
}

async function fetchBgpAdvertisements(
  client: MikrotikRestClient,
  params: BgpLookingGlassParams
): Promise<Record<string, unknown>[]> {
  const query: string[] = [];
  if (params.peer_session) {
    query.push(`=peer=${params.peer_session}`);
  }
  return client.print<Record<string, unknown>>('routing/bgp/advertisements', {
    ...(query.length > 0 ? { query } : {}),
    proplist: BGP_ADVERTISEMENT_PROPLIST,
    timeoutTier: 'diagnostic',
  });
}

export async function queryBgpLookingGlass(
  client: MikrotikRestClient,
  params: BgpLookingGlassParams = {}
): Promise<Record<string, unknown>> {
  const queryType = params.query_type ?? 'route';
  const rows =
    queryType === 'advertised'
      ? await fetchBgpAdvertisements(client, params)
      : await fetchBgpRoutes(client, params.prefix);
  const filtered = rows
    .filter((r) => matchesPrefix(r, params.prefix) && matchesPeer(r, params.peer_session))
    .slice(0, 100);
  const sanitized = redactSecrets(filtered, { allowlistKeys: BGP_COMMUNITY_ALLOWLIST });
  return {
    router_id: client.router.router_id,
    query_type: queryType,
    total_returned: sanitized.length,
    entries: sanitized,
  };
}

interface DegradedProbeError {
  readonly menu: string;
  readonly error: string;
}

async function safePrintOptional(
  client: MikrotikRestClient,
  menu: string,
  degraded: DegradedProbeError[],
  opts?: {
    readonly query?: readonly string[];
    readonly proplist?: readonly string[];
    readonly timeoutTier?: 'standard' | 'diagnostic';
  }
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu, opts ?? {});
  } catch (err) {
    degraded.push({ menu, error: redactErrorMessage(err) });
    return [];
  }
}

async function inspectPassiveDns(
  client: MikrotikRestClient,
  degraded: DegradedProbeError[],
  domain?: string
): Promise<Record<string, unknown>> {
  const dnsConfig = await client.get<Record<string, unknown>>('ip/dns').catch((err: unknown) => {
    degraded.push({ menu: 'ip/dns', error: redactErrorMessage(err) });
    return {};
  });
  const opts = domain ? { query: [`=name=${domain}`] } : undefined;
  const cacheEntries = await safePrintOptional(client, 'ip/dns/cache', degraded, opts);
  return {
    config: redactSecrets(dnsConfig),
    queried_domain: domain ?? null,
    cache_hits: cacheEntries.length,
    cache_entries: redactSecrets(cacheEntries.slice(0, 25)),
    fallback_note: cacheEntries.length === 0 ? 'NO_CACHE_ENTRY_OR_UNAVAILABLE' : null,
  };
}

export async function inspectRoutingDeep(
  client: MikrotikRestClient,
  options: { readonly dns_test_domain?: string; readonly limit?: number } = {}
): Promise<Record<string, unknown>> {
  const limit = Math.min(Math.max(1, options.limit ?? 50), 100);
  const degraded: DegradedProbeError[] = [];
  const inactiveRouteOpts = {
    query: ['=active=false'],
    proplist: INACTIVE_ROUTE_PROPLIST,
    timeoutTier: 'diagnostic' as const,
  };
  const [bfd, bgpConn, filters, v4Inactive, v6Inactive, ldp, vpls, radius, dns] = await Promise.all(
    [
      safePrintOptional(client, 'routing/bfd/session', degraded),
      safePrintOptional(client, 'routing/bgp/connection', degraded),
      safePrintOptional(client, 'routing/filter/rule', degraded),
      safePrintOptional(client, 'ip/route', degraded, inactiveRouteOpts),
      safePrintOptional(client, 'ipv6/route', degraded, inactiveRouteOpts),
      safePrintOptional(client, 'mpls/ldp/neighbor', degraded),
      safePrintOptional(client, 'interface/vpls', degraded),
      safePrintOptional(client, 'radius', degraded),
      inspectPassiveDns(client, degraded, options.dns_test_domain),
    ]
  );
  return {
    router_id: client.router.router_id,
    limit,
    degraded_probes: degraded,
    bfd_sessions: redactSecrets(bfd.slice(0, limit)),
    bgp_connections: redactSecrets(bgpConn.slice(0, limit)),
    routing_filters: redactSecrets(filters.slice(0, limit)),
    inactive_ipv4_routes: redactSecrets(v4Inactive.slice(0, limit)),
    inactive_ipv6_routes: redactSecrets(v6Inactive.slice(0, limit)),
    mpls_ldp_neighbors: redactSecrets(ldp.slice(0, limit)),
    vpls_interfaces: redactSecrets(vpls.slice(0, limit)),
    radius_servers: redactSecrets(radius.slice(0, limit)),
    dns_passive: dns,
  };
}
