// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { redactSecrets } from '../../security/redactor.js';

export type IspServiceScope =
  'ppp_bras' | 'ipam_pools' | 'qos_queues' | 'switching_rogue_dhcp' | 'sdwan_tunnels' | 'wifi_rf';

async function inspectPppBras(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [active, secrets] = await Promise.all([
    client.print<Record<string, unknown>>('ppp/active'),
    client.print<Record<string, unknown>>('ppp/secret'),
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
  const [pools, leases] = await Promise.all([
    client.print<Record<string, unknown>>('ip/pool'),
    client.print<Record<string, unknown>>('ip/dhcp-server/lease'),
  ]);
  return {
    pools: redactSecrets(pools.slice(0, limit)),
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
  const [bridges, ports, alerts] = await Promise.all([
    client.print<Record<string, unknown>>('interface/bridge'),
    client.print<Record<string, unknown>>('interface/bridge/port'),
    client.print<Record<string, unknown>>('ip/dhcp-server/alert'),
  ]);
  return {
    bridges: redactSecrets(bridges.slice(0, limit)),
    bridge_ports: redactSecrets(ports.slice(0, limit)),
    dhcp_alerts: redactSecrets(alerts.slice(0, limit)),
  };
}

async function inspectSdwanTunnels(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const [wireguard, ipsecPeers] = await Promise.all([
    client.print<Record<string, unknown>>('interface/wireguard'),
    client.print<Record<string, unknown>>('ip/ipsec/active-peers'),
  ]);
  return {
    wireguard_interfaces: redactSecrets(wireguard.slice(0, limit)),
    ipsec_active_peers: redactSecrets(ipsecPeers.slice(0, limit)),
  };
}

async function inspectWifiRf(
  client: MikrotikRestClient,
  limit: number
): Promise<Record<string, unknown>> {
  const wifi = await client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi');
  if (!wifi.supported) {
    return { supported: false, reason: wifi.reason, interfaces: [] };
  }
  const list = Array.isArray(wifi.data) ? wifi.data.slice(0, limit) : [];
  return { supported: true, interfaces: redactSecrets(list) };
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
