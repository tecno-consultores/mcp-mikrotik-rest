// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsBool } from '../mikrotik/normalizers.js';
import { BGP_COMMUNITY_ALLOWLIST, redactSecrets } from '../security/redactor.js';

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
  const result: Record<string, unknown> = { router_id: client.router.router_id, protocol };
  if (protocol !== 'ospf') {
    result.bgp = await inspectBgp(client);
  }
  if (protocol !== 'bgp') {
    result.ospf = await inspectOspf(client);
  }
  return result;
}

export interface BgpLookingGlassParams {
  readonly query_type?: 'route' | 'advertised';
  readonly prefix?: string;
  readonly peer_session?: string;
}

function matchesPrefix(row: Record<string, unknown>, prefix: string | undefined): boolean {
  if (!prefix) {
    return true;
  }
  const dst = typeof row['dst-address'] === 'string' ? row['dst-address'] : '';
  const pfx = typeof row.prefix === 'string' ? row.prefix : '';
  return dst.includes(prefix) || pfx.includes(prefix);
}

function matchesPeer(row: Record<string, unknown>, peer: string | undefined): boolean {
  if (!peer) {
    return true;
  }
  const rowPeer = typeof row.peer === 'string' ? row.peer : '';
  const gw = typeof row.gateway === 'string' ? row.gateway : '';
  return rowPeer === peer || gw.includes(peer);
}

export async function queryBgpLookingGlass(
  client: MikrotikRestClient,
  params: BgpLookingGlassParams = {}
): Promise<Record<string, unknown>> {
  const queryType = params.query_type ?? 'route';
  const rows =
    queryType === 'advertised'
      ? await client.print<Record<string, unknown>>('routing/bgp/advertisements')
      : await client.print<Record<string, unknown>>('ip/route', { query: ['=bgp=true'] });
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

async function safePrintOptional(
  client: MikrotikRestClient,
  menu: string,
  query?: readonly string[]
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu, query ? { query } : {});
  } catch {
    return [];
  }
}

async function inspectPassiveDns(
  client: MikrotikRestClient,
  domain?: string
): Promise<Record<string, unknown>> {
  const dnsConfig = await client.get<Record<string, unknown>>('ip/dns').catch(() => ({}));
  const query = domain ? [`=name=${domain}`] : undefined;
  const cacheEntries = await safePrintOptional(client, 'ip/dns/cache', query);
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
  const [bfd, bgpConn, filters, v4Inactive, v6Inactive, ldp, vpls, radius, dns] = await Promise.all(
    [
      safePrintOptional(client, 'routing/bfd/session'),
      safePrintOptional(client, 'routing/bgp/connection'),
      safePrintOptional(client, 'routing/filter/rule'),
      safePrintOptional(client, 'ip/route', ['=active=false']),
      safePrintOptional(client, 'ipv6/route', ['=active=false']),
      safePrintOptional(client, 'mpls/ldp/neighbor'),
      safePrintOptional(client, 'interface/vpls'),
      safePrintOptional(client, 'radius'),
      inspectPassiveDns(client, options.dns_test_domain),
    ]
  );
  return {
    router_id: client.router.router_id,
    limit,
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
