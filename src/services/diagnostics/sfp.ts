// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { MikrotikRestError, type MikrotikRestClient } from '../../mikrotik/client.js';
import {
  parseMultiLaneNumbers,
  parseRouterOsBool,
  parseRouterOsNumber,
} from '../../mikrotik/normalizers.js';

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
  readonly lanes_rx_power_dbm?: readonly number[];
  readonly lanes_tx_power_dbm?: readonly number[];
  readonly bias_current_ma: number | null;
  readonly temperature_c: number | null;
  readonly supply_voltage_v: number | null;
}

const MAX_SFP_PORTS = 16;

function isSfpInterfaceName(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.includes('sfp') || lower.includes('qsfp') || lower.includes('combo');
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

function buildUnsupportedReading(
  iface: string,
  status: string,
  reason = 'UNSUPPORTED_ON_HARDWARE'
): SfpOpticalReading {
  return {
    interface_name: iface,
    supported: false,
    reason,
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

const SEMAPHORE_SEVERITY_RANK: Readonly<Record<OpticalSemaphore, number>> = {
  OPTIMAL: 0,
  WARNING: 1,
  NO_SIGNAL: 2,
  CRITICAL: 3,
};

function minLaneOrNull(lanes: readonly number[]): number | null {
  return lanes.length > 0 ? Math.min(...lanes) : null;
}

function maxLaneOrNull(lanes: readonly number[]): number | null {
  return lanes.length > 0 ? Math.max(...lanes) : null;
}

function opticalBandDeviation(powerDbm: number): number {
  if (powerDbm < -18) {
    return -18 - powerDbm;
  }
  return powerDbm > -3 ? powerDbm - -3 : 0;
}

function isWorseLane(
  candidate: { readonly semaphore: OpticalSemaphore; readonly power: number },
  current: { readonly semaphore: OpticalSemaphore; readonly power: number }
): boolean {
  const cRank = SEMAPHORE_SEVERITY_RANK[candidate.semaphore];
  const curRank = SEMAPHORE_SEVERITY_RANK[current.semaphore];
  if (cRank !== curRank) {
    return cRank > curRank;
  }
  const cDev = opticalBandDeviation(candidate.power);
  const curDev = opticalBandDeviation(current.power);
  return cDev !== curDev ? cDev > curDev : candidate.power < current.power;
}

function classifyWorstRxLane(lanes: readonly number[]): {
  readonly semaphore: OpticalSemaphore;
  readonly rxPower: number | null;
} {
  if (lanes.length === 0) {
    return { semaphore: 'NO_SIGNAL', rxPower: null };
  }
  let worst = { semaphore: classifyOpticalSemaphore(lanes[0]!), power: lanes[0]! };
  for (const lane of lanes.slice(1)) {
    const candidate = { semaphore: classifyOpticalSemaphore(lane), power: lane };
    if (isWorseLane(candidate, worst)) {
      worst = candidate;
    }
  }
  return { semaphore: worst.semaphore, rxPower: worst.power };
}

function buildLaneFields(
  rxLanes: readonly number[],
  txLanes: readonly number[]
): Pick<SfpOpticalReading, 'lanes_rx_power_dbm' | 'lanes_tx_power_dbm'> {
  return {
    ...(rxLanes.length > 1 ? { lanes_rx_power_dbm: rxLanes } : {}),
    ...(txLanes.length > 1 ? { lanes_tx_power_dbm: txLanes } : {}),
  };
}

function buildModuleReason(
  modulePresent: boolean,
  rxPower: number | null,
  txPower: number | null
): Pick<SfpOpticalReading, 'reason'> {
  if (!modulePresent) {
    return { reason: 'MODULE_NOT_PRESENT' };
  }
  return rxPower === null && txPower === null ? { reason: 'COPPER_DAC_OR_NO_DDM' } : {};
}

function parseMonitorRow(iface: string, row: Record<string, unknown>): SfpOpticalReading {
  const status = typeof row.status === 'string' ? row.status : 'unknown';
  if (!hasDdmTelemetry(row)) {
    return buildUnsupportedReading(iface, status);
  }
  const modulePresent = parseRouterOsBool(row['sfp-module-present']);
  const rxLanes = parseMultiLaneNumbers(row['sfp-rx-power']);
  const txLanes = parseMultiLaneNumbers(row['sfp-tx-power']);
  const worstRx = classifyWorstRxLane(rxLanes);
  const txPower = minLaneOrNull(txLanes);
  return {
    interface_name: iface,
    supported: true,
    ...buildModuleReason(modulePresent, worstRx.rxPower, txPower),
    module_present: modulePresent,
    status,
    semaphore: worstRx.semaphore,
    rx_power_dbm: worstRx.rxPower,
    tx_power_dbm: txPower,
    ...buildLaneFields(rxLanes, txLanes),
    bias_current_ma: maxLaneOrNull(parseMultiLaneNumbers(row['sfp-tx-bias-current'])),
    temperature_c: parseRouterOsNumber(row['sfp-temperature']),
    supply_voltage_v: parseRouterOsNumber(row['sfp-supply-voltage']),
  };
}

function matchesSfpRow(row: Record<string, unknown>): boolean {
  const name = typeof row.name === 'string' ? row.name : '';
  const defName = typeof row['default-name'] === 'string' ? row['default-name'] : '';
  return name.length > 0 && (isSfpInterfaceName(name) || isSfpInterfaceName(defName));
}

async function discoverSfpTargets(
  client: MikrotikRestClient,
  requestedInterface?: string
): Promise<string[]> {
  if (requestedInterface) {
    return [requestedInterface];
  }
  const ethernets = await client.print<Record<string, unknown>>('interface/ethernet', {
    proplist: ['name', 'default-name'],
  });
  return ethernets
    .filter(matchesSfpRow)
    .map((row) => String(row.name))
    .slice(0, MAX_SFP_PORTS);
}

const MONITOR_ERROR_BY_STATUS: Readonly<Record<number, string>> = {
  400: 'UNSUPPORTED_ON_HARDWARE',
  401: 'INSUFFICIENT_PERMISSIONS',
  403: 'INSUFFICIENT_PERMISSIONS',
  404: 'UNSUPPORTED_ON_HARDWARE',
};

function classifyRestStatusReason(status: number | undefined): string {
  if (status === undefined) {
    return 'MONITOR_TIMEOUT_OR_ERROR';
  }
  return MONITOR_ERROR_BY_STATUS[status] ?? 'MONITOR_TIMEOUT_OR_ERROR';
}

function classifyMonitorErrorReason(err: unknown): string {
  if (!(err instanceof MikrotikRestError)) {
    return 'MONITOR_TIMEOUT_OR_ERROR';
  }
  if (err.code === 'INSUFFICIENT_POLICY') {
    return 'INSUFFICIENT_PERMISSIONS';
  }
  return classifyRestStatusReason(err.status);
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
  } catch (err) {
    return buildUnsupportedReading(iface, 'error', classifyMonitorErrorReason(err));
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
