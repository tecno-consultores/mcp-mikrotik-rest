// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { redactSecrets } from '../../security/redactor.js';

export const ISP_METADATA_ALLOWLIST: ReadonlySet<string> = new Set([
  'configured_secrets',
  'configured_secrets_count',
]);

export type IspServiceScope =
  'ppp_bras' | 'ipam_pools' | 'qos_queues' | 'switching_rogue_dhcp' | 'sdwan_tunnels' | 'wifi_rf';

const PPP_ACTIVE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'service',
  'caller-id',
  'address',
  'uptime',
  'encoding',
  'session-id',
  'limit-bytes-in',
  'limit-bytes-out',
]);

const PPP_SECRET_SAFE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'service',
  'profile',
  'local-address',
  'remote-address',
  'routes',
  'caller-id',
  'limit-bytes-in',
  'limit-bytes-out',
  'disabled',
  'comment',
  'last-logged-out',
]);

const DHCP_LEASE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'address',
  'mac-address',
  'client-id',
  'server',
  'status',
  'host-name',
  'expires-after',
  'dynamic',
  'disabled',
  'blocked',
  'comment',
]);

async function inspectPppBras(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [active, secrets] = await Promise.all([
    client.print<Record<string, unknown>>('ppp/active', {
      proplist: PPP_ACTIVE_PROPLIST,
      timeoutTier: 'diagnostic',
    }),
    client.print<Record<string, unknown>>('ppp/secret', {
      proplist: PPP_SECRET_SAFE_PROPLIST,
      timeoutTier: 'diagnostic',
    }),
  ]);
  return {
    active_sessions_count: active.length,
    active_sessions: redactSecrets(active.slice(0, limit)),
    configured_secrets_count: secrets.length,
    configured_secrets: redactSecrets(secrets.slice(0, limit)),
  };
}

async function inspectIpamPools(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [pools, poolUsed, leases, dhcpServers, dhcpNetworks] = await Promise.all([
    client.print<Record<string, unknown>>('ip/pool'),
    safePrintOptional(client, 'ip/pool/used'),
    client.print<Record<string, unknown>>('ip/dhcp-server/lease', {
      proplist: DHCP_LEASE_PROPLIST,
      timeoutTier: 'diagnostic',
    }),
    safePrintOptional(client, 'ip/dhcp-server'),
    safePrintOptional(client, 'ip/dhcp-server/network'),
  ]);
  return {
    pools: redactSecrets(pools.slice(0, limit)),
    pool_used_count: poolUsed.length,
    pool_used: redactSecrets(poolUsed.slice(0, limit)),
    dhcp_servers: redactSecrets(dhcpServers.slice(0, limit)),
    dhcp_networks: redactSecrets(dhcpNetworks.slice(0, limit)),
    leases_count: leases.length,
    leases: redactSecrets(leases.slice(0, limit)),
  };
}

async function inspectQosQueues(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [simple, tree] = await Promise.all([
    client.print<Record<string, unknown>>('queue/simple'),
    client.print<Record<string, unknown>>('queue/tree'),
  ]);
  return {
    simple_queues: redactSecrets(simple.slice(0, limit)),
    queue_trees: redactSecrets(tree.slice(0, limit)),
  };
}

async function inspectSwitchingRogueDhcp(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [bridges, ports, bridgeVlans, alerts] = await Promise.all([
    client.print<Record<string, unknown>>('interface/bridge'),
    client.print<Record<string, unknown>>('interface/bridge/port'),
    safePrintOptional(client, 'interface/bridge/vlan'),
    client.print<Record<string, unknown>>('ip/dhcp-server/alert'),
  ]);
  return {
    bridges: redactSecrets(bridges.slice(0, limit)),
    bridge_ports: redactSecrets(ports.slice(0, limit)),
    bridge_vlans: redactSecrets(bridgeVlans.slice(0, limit)),
    dhcp_alerts: redactSecrets(alerts.slice(0, limit)),
  };
}

async function safePrintOptional(
  client: MikrotikRestClient,
  menu: string
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu);
  } catch {
    return [];
  }
}

async function inspectSdwanTunnels(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [wireguard, wgPeers, ipsecPeers] = await Promise.all([
    safePrintOptional(client, 'interface/wireguard'),
    safePrintOptional(client, 'interface/wireguard/peers'),
    safePrintOptional(client, 'ip/ipsec/active-peers'),
  ]);
  return {
    wireguard_interfaces: redactSecrets(wireguard.slice(0, limit)),
    wireguard_peers: redactSecrets(wgPeers.slice(0, limit)),
    ipsec_active_peers: redactSecrets(ipsecPeers.slice(0, limit)),
  };
}

function optionalListSlice(
  res: { readonly supported: boolean; readonly data?: unknown },
  limit: number
): Record<string, unknown>[] {
  if (!res.supported || !Array.isArray(res.data)) {
    return [];
  }
  return redactSecrets(res.data.slice(0, limit) as Record<string, unknown>[]);
}

function optionalObject(res: {
  readonly supported: boolean;
  readonly data?: Record<string, unknown>;
}): Record<string, unknown> | null {
  return res.supported && res.data ? redactSecrets(res.data) : null;
}

async function inspectWifiRf(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [wifi, capsman, remoteCaps, registrations] = await Promise.all([
    client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi'),
    client.getHardwareOptional<Record<string, unknown>>('interface/wifi/capsman'),
    client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi/capsman/remote-cap'),
    client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi/registration-table'),
  ]);
  if (!wifi.supported && !capsman.supported) {
    const legacyWifi =
      await client.getHardwareOptional<Record<string, unknown>[]>('interface/wireless');
    if (legacyWifi.supported) {
      return {
        supported: true,
        interfaces: optionalListSlice(legacyWifi, limit),
        capsman: null,
        remote_caps: [],
        registration_table: [],
      };
    }
    return {
      supported: false,
      reason: wifi.reason,
      interfaces: [],
      capsman: null,
      remote_caps: [],
      registration_table: [],
    };
  }
  return {
    supported: true,
    interfaces: optionalListSlice(wifi, limit),
    capsman: optionalObject(capsman),
    remote_caps: optionalListSlice(remoteCaps, limit),
    registration_table: optionalListSlice(registrations, limit),
  };
}

const SCOPE_HANDLERS: Readonly<
  Record<
    IspServiceScope,
    (client: MikrotikRestClient, limit: number) => Promise<Record<string, unknown>>
  >
> = {
  ppp_bras: inspectPppBras,
  ipam_pools: inspectIpamPools,
  qos_queues: inspectQosQueues,
  switching_rogue_dhcp: inspectSwitchingRogueDhcp,
  sdwan_tunnels: inspectSdwanTunnels,
  wifi_rf: inspectWifiRf,
};

export async function inspectIspServices(
  client: MikrotikRestClient,
  scope: IspServiceScope,
  limit = 50
): Promise<Record<string, unknown>> {
  const effectiveLimit = Math.min(Math.max(1, limit), 100);
  const data = await SCOPE_HANDLERS[scope](client, effectiveLimit);
  return { router_id: client.router.router_id, scope, limit: effectiveLimit, ...data };
}
