// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { HardwareOptionalResult, MikrotikRestClient } from '../../mikrotik/client.js';
import { parseRouterOsNumber, parseRouterOsUptimeSeconds } from '../../mikrotik/normalizers.js';
import { redactSecrets } from '../../security/redactor.js';
import {
  getBestEffortCertificatesSummary,
  type CertificateAuditOptions,
  type CertificatesHealthSummary,
} from '../certLifecycle.js';

export interface RouterHealthReport {
  readonly router_id: string;
  readonly identity: string;
  readonly routeros_version: string;
  readonly architecture: string;
  readonly board_name: string;
  readonly uptime: string;
  readonly uptime_seconds: number;
  readonly cpu_count: number;
  readonly cpu_load_pct: number;
  readonly memory: {
    readonly total_bytes: number;
    readonly free_bytes: number;
    readonly used_bytes: number;
    readonly used_pct: number;
  };
  readonly hdd: {
    readonly total_bytes: number;
    readonly free_bytes: number;
  };
  readonly sensors: HardwareOptionalResult<readonly Record<string, unknown>[]>;
  readonly routerboard: HardwareOptionalResult<Record<string, unknown>>;
  readonly certificates_summary: CertificatesHealthSummary;
}

function strField(obj: Record<string, unknown>, key: string, fallback = 'unknown'): string {
  const val = obj[key];
  return typeof val === 'string' && val.length > 0 ? val : fallback;
}

function numField(obj: Record<string, unknown>, key: string): number {
  return parseRouterOsNumber(obj[key]) ?? 0;
}

function buildMemoryStats(resource: Record<string, unknown>): RouterHealthReport['memory'] {
  const total = numField(resource, 'total-memory');
  const free = numField(resource, 'free-memory');
  const used = Math.max(0, total - free);
  const usedPct = total > 0 ? Number(((used / total) * 100).toFixed(2)) : 0;
  return { total_bytes: total, free_bytes: free, used_bytes: used, used_pct: usedPct };
}

function normalizeSensorResult(
  raw: HardwareOptionalResult<unknown>
): HardwareOptionalResult<readonly Record<string, unknown>[]> {
  if (!raw.supported) {
    return raw;
  }
  const list = Array.isArray(raw.data) ? (raw.data as Record<string, unknown>[]) : [];
  return { supported: true, data: redactSecrets(list) };
}

function normalizeRouterboardResult(
  raw: HardwareOptionalResult<unknown>
): HardwareOptionalResult<Record<string, unknown>> {
  if (!raw.supported) {
    return raw;
  }
  const obj =
    typeof raw.data === 'object' && raw.data !== null ? (raw.data as Record<string, unknown>) : {};
  return { supported: true, data: redactSecrets(obj) };
}

export async function getRouterHealth(
  client: MikrotikRestClient,
  certOptions?: CertificateAuditOptions
): Promise<RouterHealthReport> {
  const [resource, identity, sensorsRaw, rbRaw, certificatesSummary] = await Promise.all([
    client.get<Record<string, unknown>>('system/resource'),
    client.get<Record<string, unknown>>('system/identity'),
    client.getHardwareOptional<unknown>('system/health'),
    client.getHardwareOptional<unknown>('system/routerboard'),
    getBestEffortCertificatesSummary(client, client.router.router_id, certOptions),
  ]);
  const uptime = strField(resource, 'uptime', '0s');
  return {
    router_id: client.router.router_id,
    identity: strField(identity, 'name', client.router.name),
    routeros_version: strField(resource, 'version'),
    architecture: strField(resource, 'architecture-name'),
    board_name: strField(resource, 'board-name'),
    uptime,
    uptime_seconds: parseRouterOsUptimeSeconds(uptime),
    cpu_count: numField(resource, 'cpu-count'),
    cpu_load_pct: numField(resource, 'cpu-load'),
    memory: buildMemoryStats(resource),
    hdd: {
      total_bytes: numField(resource, 'total-hdd-space'),
      free_bytes: numField(resource, 'free-hdd-space'),
    },
    sensors: normalizeSensorResult(sensorsRaw),
    routerboard: normalizeRouterboardResult(rbRaw),
    certificates_summary: certificatesSummary,
  };
}
