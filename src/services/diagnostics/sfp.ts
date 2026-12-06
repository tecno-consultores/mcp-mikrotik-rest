// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';

export type OpticalSemaphore = 'OPTIMAL' | 'WARNING' | 'CRITICAL' | 'NO_SIGNAL';

export interface SfpOpticalReading {
  readonly interface_name: string;
  readonly supported: boolean;
  readonly reason?: string;
  readonly module_present: boolean;
  readonly status: string;
  readonly semaphore: OpticalSemaphore;
  readonly rx_power_dbm: number | null;
  readonly tx_power_dbm: number | null;
  readonly bias_current_ma: number | null;
  readonly temperature_c: number | null;
  readonly supply_voltage_v: number | null;
}

const MAX_SFP_PORTS = 16;

function isSfpInterfaceName(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.includes('sfp') || lower.includes('qsfp');
}

function classifyPresentSignal(rxPowerDbm: number): OpticalSemaphore {
  if (rxPowerDbm < -24 || rxPowerDbm > -1) {
    return 'CRITICAL';
  }
  if (rxPowerDbm < -18 || rxPowerDbm > -3) {
    return 'WARNING';
  }
  return 'OPTIMAL';
}

export function classifyOpticalSemaphore(rxPowerDbm: number | null): OpticalSemaphore {
  if (rxPowerDbm === null || rxPowerDbm <= -30) {
    return 'NO_SIGNAL';
  }
  return classifyPresentSignal(rxPowerDbm);
}

function buildUnsupportedReading(iface: string, status: string): SfpOpticalReading {
  return {
    interface_name: iface,
    supported: false,
    reason: 'UNSUPPORTED_ON_HARDWARE',
    module_present: false,
    status,
    semaphore: 'NO_SIGNAL',
    rx_power_dbm: null,
    tx_power_dbm: null,
    bias_current_ma: null,
    temperature_c: null,
    supply_voltage_v: null,
  };
}

function hasDdmTelemetry(row: Record<string, unknown>): boolean {
  return (
    Object.hasOwn(row, 'sfp-rx-power') ||
    Object.hasOwn(row, 'sfp-tx-power') ||
    Object.hasOwn(row, 'sfp-module-present')
  );
}

function parseMonitorRow(iface: string, row: Record<string, unknown>): SfpOpticalReading {
  const status = typeof row.status === 'string' ? row.status : 'unknown';
  if (!hasDdmTelemetry(row)) {
    return buildUnsupportedReading(iface, status);
  }
  const rxPower = parseRouterOsNumber(row['sfp-rx-power']);
  return {
    interface_name: iface,
    supported: true,
    module_present: parseRouterOsBool(row['sfp-module-present']),
    status,
    semaphore: classifyOpticalSemaphore(rxPower),
    rx_power_dbm: rxPower,
    tx_power_dbm: parseRouterOsNumber(row['sfp-tx-power']),
    bias_current_ma: parseRouterOsNumber(row['sfp-tx-bias-current']),
    temperature_c: parseRouterOsNumber(row['sfp-temperature']),
    supply_voltage_v: parseRouterOsNumber(row['sfp-supply-voltage']),
  };
}

async function discoverSfpTargets(
  client: MikrotikRestClient,
  requestedInterface?: string
): Promise<string[]> {
  if (requestedInterface) {
    return [requestedInterface];
  }
  const ethernets = await client.print<Record<string, unknown>>('interface/ethernet', {
    proplist: ['name'],
  });
  return ethernets
    .map((row) => (typeof row.name === 'string' ? row.name : ''))
    .filter((name) => name.length > 0 && isSfpInterfaceName(name))
    .slice(0, MAX_SFP_PORTS);
}

async function monitorSingleSfp(
  client: MikrotikRestClient,
  iface: string
): Promise<SfpOpticalReading> {
  try {
    const result = await client.postCommand<Record<string, unknown>[]>(
      'interface/ethernet/monitor',
      { numbers: iface, once: '' }
    );
    const first = Array.isArray(result) ? result[0] : undefined;
    return first ? parseMonitorRow(iface, first) : buildUnsupportedReading(iface, 'no-data');
  } catch {
    return buildUnsupportedReading(iface, 'error');
  }
}

export async function checkSfpOpticalDdm(
  client: MikrotikRestClient,
  interfaceName?: string
): Promise<{
  readonly router_id: string;
  readonly inspected_count: number;
  readonly readings: readonly SfpOpticalReading[];
}> {
  const targets = await discoverSfpTargets(client, interfaceName);
  const readings = await Promise.all(targets.map((iface) => monitorSingleSfp(client, iface)));
  return { router_id: client.router.router_id, inspected_count: readings.length, readings };
}
