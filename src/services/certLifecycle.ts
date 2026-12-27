// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../mikrotik/client.js';
import {
  parseRouterOsBool,
  parseRouterOsClock,
  parseRouterOsNumber,
  parseRouterOsUptimeSeconds,
} from '../mikrotik/normalizers.js';
import { redactErrorMessage, scrubSecretStrings } from '../security/redactor.js';

export type CertificateSeverity = 'OK' | 'WARN' | 'CRITICAL';

export type CertificateUsage = 'www-ssl' | 'api-ssl' | 'ipsec' | 'acme' | 'ca' | 'unused';

export interface CertificateAuditOptions {
  readonly nowMs?: number;
  readonly warnDays?: number;
  readonly criticalDays?: number;
}

export interface CertificateLifecycleFinding {
  readonly id?: string;
  readonly name: string;
  readonly common_name: string | null;
  readonly issuer: string | null;
  readonly invalid_after: string | null;
  readonly days_until_expiry: number | null;
  readonly expired: boolean;
  readonly revoked: boolean;
  readonly trusted: boolean;
  readonly key_type: string;
  readonly key_size: string | null;
  readonly key_size_bits: number | null;
  readonly usage: readonly CertificateUsage[];
  readonly severity: CertificateSeverity;
  readonly reasons: readonly string[];
}

export interface CertificateAuditSummary {
  readonly ok: number;
  readonly warn: number;
  readonly critical: number;
  readonly expired: number;
  readonly expiring_soon: number;
  readonly status: CertificateSeverity;
}

export interface CertificateAuditReport {
  readonly router_id: string;
  readonly audited_at: string;
  readonly thresholds: {
    readonly warn_days: number;
    readonly critical_days: number;
  };
  readonly total_certificates: number;
  readonly summary: CertificateAuditSummary;
  readonly findings: readonly CertificateLifecycleFinding[];
}

export interface CertificatesHealthSummary {
  readonly available: boolean;
  readonly total: number;
  readonly ok: number;
  readonly warn: number;
  readonly critical: number;
  readonly expired: number;
  readonly expiring_soon: number;
  readonly status: CertificateSeverity | 'UNAVAILABLE';
  readonly soonest_expiry_days: number | null;
  readonly error?: string;
}

export const DEFAULT_CERT_WARN_DAYS = 30;
export const DEFAULT_CERT_CRITICAL_DAYS = 7;
export const MIN_SAFE_RSA_KEY_BITS = 2048;

const MS_PER_DAY = 86_400_000;
const MIN_RSA_IMPLIED_BITS = 528;

export const CERTIFICATE_SAFE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'common-name',
  'subject-alt-name',
  'issuer',
  'key-type',
  'key-size',
  'digest-algorithm',
  'invalid-before',
  'invalid-after',
  'expires-after',
  'expired',
  'revoked',
  'trusted',
  'ca',
  'acme',
  'fingerprint',
  'serial-number',
  'days-valid',
]);

const SERVICE_USAGE_PROPLIST: readonly string[] = Object.freeze([
  'name',
  'disabled',
  'certificate',
  'port',
]);

const IPSEC_IDENTITY_USAGE_PROPLIST: readonly string[] = Object.freeze([
  'peer',
  'certificate',
  'remote-certificate',
  'disabled',
]);

interface ServiceCertUsageSets {
  readonly wwwSslCerts: ReadonlySet<string>;
  readonly apiSslCerts: ReadonlySet<string>;
}

interface UsageCrossReference {
  readonly wwwSslCerts: ReadonlySet<string>;
  readonly apiSslCerts: ReadonlySet<string>;
  readonly ipsecCerts: ReadonlySet<string>;
}

interface ResolvedThresholds {
  readonly nowMs: number;
  readonly warnDays: number;
  readonly criticalDays: number;
}

interface ClassificationInput {
  readonly expired: boolean;
  readonly revoked: boolean;
  readonly rawDays: number | null;
  readonly weakRsa: boolean;
  readonly thresholds: ResolvedThresholds;
}

interface CertClassificationResult {
  readonly severity: CertificateSeverity;
  readonly reasons: readonly string[];
}

interface ParsedKeyInfo {
  readonly keyType: string;
  readonly keySize: string | null;
  readonly keySizeBits: number | null;
}

function readCleanString(row: Record<string, unknown>, key: string): string | null {
  const val = row[key];
  if (typeof val !== 'string') {
    return null;
  }
  const trimmed = scrubSecretStrings(val).trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeThresholdDays(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isFinite(value) || value < 0) {
    return fallback;
  }
  return value;
}

function resolveAuditThresholds(options: CertificateAuditOptions): ResolvedThresholds {
  const nowMs =
    options.nowMs !== undefined && Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const criticalDays = normalizeThresholdDays(options.criticalDays, DEFAULT_CERT_CRITICAL_DAYS);
  const warnDays = Math.max(
    criticalDays,
    normalizeThresholdDays(options.warnDays, DEFAULT_CERT_WARN_DAYS)
  );
  return { nowMs, warnDays, criticalDays };
}

function parseClockSafe(datePart: string, timePart: string): number | null {
  try {
    return parseRouterOsClock(datePart, timePart).epochMs;
  } catch {
    return null;
  }
}

function tryParseRouterOsClockString(trimmed: string): number | null {
  const parts = trimmed.split(/\s+/);
  if (parts.length === 1) {
    return parseClockSafe(parts[0]!, '00:00:00');
  }
  return parts.length === 2 ? parseClockSafe(parts[0]!, parts[1]!) : null;
}

function parseTimestampMs(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const clockMs = tryParseRouterOsClockString(trimmed);
  if (clockMs !== null) {
    return clockMs;
  }
  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed : null;
}

function parseDurationOffsetMs(body: string, negative: boolean): number | null {
  const seconds = parseRouterOsUptimeSeconds(body);
  if (seconds <= 0 && body !== '0s') {
    return null;
  }
  return (negative ? -seconds : seconds) * 1000;
}

function resolveExpiryMsFromDuration(raw: string, nowMs: number): number | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const negative = trimmed.startsWith('-');
  const offsetMs = parseDurationOffsetMs(negative ? trimmed.slice(1).trim() : trimmed, negative);
  return offsetMs !== null ? nowMs + offsetMs : null;
}

function parseDaysFromInvalidAfter(row: Record<string, unknown>, nowMs: number): number | null {
  const invalidAfter = readCleanString(row, 'invalid-after');
  if (invalidAfter === null) {
    return null;
  }
  const expiryMs = parseTimestampMs(invalidAfter);
  return expiryMs !== null ? (expiryMs - nowMs) / MS_PER_DAY : null;
}

function parseDaysFromExpiresAfter(row: Record<string, unknown>, nowMs: number): number | null {
  const expiresAfter = readCleanString(row, 'expires-after');
  if (expiresAfter === null) {
    return null;
  }
  const durationMs = resolveExpiryMsFromDuration(expiresAfter, nowMs);
  return durationMs !== null ? (durationMs - nowMs) / MS_PER_DAY : null;
}

function computeDaysUntilExpiry(row: Record<string, unknown>, nowMs: number): number | null {
  const fromInvalidAfter = parseDaysFromInvalidAfter(row, nowMs);
  if (fromInvalidAfter !== null) {
    return fromInvalidAfter;
  }
  return parseDaysFromExpiresAfter(row, nowMs);
}

function parseKeySizeBits(rawKeySize: string | null): number | null {
  if (rawKeySize === null) {
    return null;
  }
  const parsed = parseRouterOsNumber(rawKeySize);
  return parsed !== null && parsed > 0 ? Math.trunc(parsed) : null;
}

function resolveKeyInfo(row: Record<string, unknown>): ParsedKeyInfo {
  const rawType = readCleanString(row, 'key-type');
  const keyType = rawType ? rawType.toLowerCase() : 'unknown';
  const keySize = readCleanString(row, 'key-size');
  return { keyType, keySize, keySizeBits: parseKeySizeBits(keySize) };
}

function isWeakRsaKey(keyType: string, keySizeBits: number | null): boolean {
  if (keySizeBits === null || keySizeBits >= MIN_SAFE_RSA_KEY_BITS) {
    return false;
  }
  return keyType === 'rsa' || (keyType === 'unknown' && keySizeBits >= MIN_RSA_IMPLIED_BITS);
}

function addNonEmptyCert(target: Set<string>, value: unknown): void {
  if (typeof value !== 'string') {
    return;
  }
  const trimmed = value.trim();
  if (trimmed.length > 0 && trimmed.toLowerCase() !== 'none') {
    target.add(trimmed);
  }
}

function recordServiceCertRow(
  row: Record<string, unknown>,
  wwwSslCerts: Set<string>,
  apiSslCerts: Set<string>
): void {
  if (parseRouterOsBool(row.disabled)) {
    return;
  }
  if (row.name === 'www-ssl') {
    addNonEmptyCert(wwwSslCerts, row.certificate);
  }
  if (row.name === 'api-ssl') {
    addNonEmptyCert(apiSslCerts, row.certificate);
  }
}

function collectServiceCertUsage(rows: readonly Record<string, unknown>[]): ServiceCertUsageSets {
  const wwwSslCerts = new Set<string>();
  const apiSslCerts = new Set<string>();
  for (const row of rows) {
    recordServiceCertRow(row, wwwSslCerts, apiSslCerts);
  }
  return { wwwSslCerts, apiSslCerts };
}

function collectIpsecCertUsage(rows: readonly Record<string, unknown>[]): ReadonlySet<string> {
  const ipsecCerts = new Set<string>();
  for (const row of rows) {
    if (parseRouterOsBool(row.disabled)) {
      continue;
    }
    addNonEmptyCert(ipsecCerts, row.certificate);
    addNonEmptyCert(ipsecCerts, row['remote-certificate']);
  }
  return ipsecCerts;
}

async function safeBestEffortPrint(
  client: MikrotikRestClient,
  menu: string,
  proplist: readonly string[]
): Promise<Record<string, unknown>[]> {
  try {
    return await client.print<Record<string, unknown>>(menu, { proplist });
  } catch {
    return [];
  }
}

async function loadUsageCrossReference(client: MikrotikRestClient): Promise<UsageCrossReference> {
  const [services, ipsecIdentities] = await Promise.all([
    safeBestEffortPrint(client, 'ip/service', SERVICE_USAGE_PROPLIST),
    safeBestEffortPrint(client, 'ip/ipsec/identity', IPSEC_IDENTITY_USAGE_PROPLIST),
  ]);
  const { wwwSslCerts, apiSslCerts } = collectServiceCertUsage(services);
  return {
    wwwSslCerts,
    apiSslCerts,
    ipsecCerts: collectIpsecCertUsage(ipsecIdentities),
  };
}

function collectBoundUsages(certName: string, xref: UsageCrossReference): CertificateUsage[] {
  const usages: CertificateUsage[] = [];
  if (xref.wwwSslCerts.has(certName)) {
    usages.push('www-ssl');
  }
  if (xref.apiSslCerts.has(certName)) {
    usages.push('api-ssl');
  }
  if (xref.ipsecCerts.has(certName)) {
    usages.push('ipsec');
  }
  return usages;
}

function resolveCertificateUsage(
  certName: string,
  row: Record<string, unknown>,
  xref: UsageCrossReference
): readonly CertificateUsage[] {
  const usages = collectBoundUsages(certName, xref);
  if (parseRouterOsBool(row.acme)) {
    usages.push('acme');
  }
  if (parseRouterOsBool(row.ca)) {
    usages.push('ca');
  }
  return usages.length > 0 ? usages : ['unused'];
}

function collectExpiryReasons(
  expired: boolean,
  rawDays: number | null,
  thresholds: ResolvedThresholds
): string[] {
  if (expired) {
    return ['EXPIRED'];
  }
  if (rawDays === null || rawDays >= thresholds.warnDays) {
    return [];
  }
  return rawDays < thresholds.criticalDays ? ['EXPIRING_CRITICAL'] : ['EXPIRING_SOON'];
}

function isCriticalCertificate(input: ClassificationInput): boolean {
  if (input.expired || input.revoked) {
    return true;
  }
  return input.rawDays !== null && input.rawDays < input.thresholds.criticalDays;
}

function isWarnCertificate(input: ClassificationInput): boolean {
  if (input.weakRsa) {
    return true;
  }
  return input.rawDays !== null && input.rawDays < input.thresholds.warnDays;
}

function collectCertReasons(input: ClassificationInput): readonly string[] {
  const reasons = collectExpiryReasons(input.expired, input.rawDays, input.thresholds);
  if (input.revoked) {
    reasons.push('REVOKED');
  }
  if (input.weakRsa) {
    reasons.push('WEAK_RSA_KEY');
  }
  return reasons;
}

function classifyCertificate(input: ClassificationInput): CertClassificationResult {
  const reasons = collectCertReasons(input);
  if (isCriticalCertificate(input)) {
    return { severity: 'CRITICAL', reasons };
  }
  return { severity: isWarnCertificate(input) ? 'WARN' : 'OK', reasons };
}

function roundDays(rawDays: number | null): number | null {
  return rawDays !== null ? Number(rawDays.toFixed(2)) : null;
}

function resolveCertName(row: Record<string, unknown>): string {
  const name = readCleanString(row, 'name');
  if (name !== null) {
    return name;
  }
  return readCleanString(row, 'common-name') ?? 'unnamed';
}

function isCertExpired(row: Record<string, unknown>, rawDays: number | null): boolean {
  if (parseRouterOsBool(row.expired)) {
    return true;
  }
  return rawDays !== null && rawDays <= 0;
}

function evaluateCertificateRow(
  row: Record<string, unknown>,
  xref: UsageCrossReference,
  thresholds: ResolvedThresholds
): CertificateLifecycleFinding {
  const id = readCleanString(row, '.id');
  const name = resolveCertName(row);
  const rawDays = computeDaysUntilExpiry(row, thresholds.nowMs);
  const expired = isCertExpired(row, rawDays);
  const revoked = parseRouterOsBool(row.revoked);
  const keyInfo = resolveKeyInfo(row);
  const classification = classifyCertificate({
    expired,
    revoked,
    rawDays,
    weakRsa: isWeakRsaKey(keyInfo.keyType, keyInfo.keySizeBits),
    thresholds,
  });
  return {
    ...(id !== null ? { id } : {}),
    name,
    common_name: readCleanString(row, 'common-name'),
    issuer: readCleanString(row, 'issuer'),
    invalid_after: readCleanString(row, 'invalid-after'),
    days_until_expiry: roundDays(rawDays),
    expired,
    revoked,
    trusted: parseRouterOsBool(row.trusted),
    key_type: keyInfo.keyType,
    key_size: keyInfo.keySize,
    key_size_bits: keyInfo.keySizeBits,
    usage: resolveCertificateUsage(name, row, xref),
    severity: classification.severity,
    reasons: classification.reasons,
  };
}

function computeOverallSeverity(critical: number, warn: number): CertificateSeverity {
  if (critical > 0) {
    return 'CRITICAL';
  }
  return warn > 0 ? 'WARN' : 'OK';
}

function isExpiringSoonFinding(finding: CertificateLifecycleFinding): boolean {
  return (
    !finding.expired &&
    (finding.reasons.includes('EXPIRING_CRITICAL') || finding.reasons.includes('EXPIRING_SOON'))
  );
}

function buildAuditSummary(
  findings: readonly CertificateLifecycleFinding[]
): CertificateAuditSummary {
  const ok = findings.filter((f) => f.severity === 'OK').length;
  const warn = findings.filter((f) => f.severity === 'WARN').length;
  const critical = findings.filter((f) => f.severity === 'CRITICAL').length;
  const expired = findings.filter((f) => f.expired).length;
  const expiringSoon = findings.filter(isExpiringSoonFinding).length;
  return {
    ok,
    warn,
    critical,
    expired,
    expiring_soon: expiringSoon,
    status: computeOverallSeverity(critical, warn),
  };
}

function pickSoonerDays(current: number | null, candidate: number | null): number | null {
  if (candidate === null) {
    return current;
  }
  if (current === null) {
    return candidate;
  }
  return candidate < current ? candidate : current;
}

function findSoonestExpiryDays(findings: readonly CertificateLifecycleFinding[]): number | null {
  return findings.reduce<number | null>(
    (soonest, finding) => pickSoonerDays(soonest, finding.days_until_expiry),
    null
  );
}

export function summarizeCertificateReport(
  report: CertificateAuditReport
): CertificatesHealthSummary {
  return {
    available: true,
    total: report.total_certificates,
    ok: report.summary.ok,
    warn: report.summary.warn,
    critical: report.summary.critical,
    expired: report.summary.expired,
    expiring_soon: report.summary.expiring_soon,
    status: report.summary.status,
    soonest_expiry_days: findSoonestExpiryDays(report.findings),
  };
}

export async function auditRouterCertificates(
  client: MikrotikRestClient,
  routerId: string,
  options: CertificateAuditOptions = {}
): Promise<CertificateAuditReport> {
  const thresholds = resolveAuditThresholds(options);
  const [certRows, xref] = await Promise.all([
    client.print<Record<string, unknown>>('certificate', { proplist: CERTIFICATE_SAFE_PROPLIST }),
    loadUsageCrossReference(client),
  ]);
  const findings = certRows.map((row) => evaluateCertificateRow(row, xref, thresholds));
  return {
    router_id: routerId,
    audited_at: new Date(thresholds.nowMs).toISOString(),
    thresholds: {
      warn_days: thresholds.warnDays,
      critical_days: thresholds.criticalDays,
    },
    total_certificates: findings.length,
    summary: buildAuditSummary(findings),
    findings,
  };
}

export async function getBestEffortCertificatesSummary(
  client: MikrotikRestClient,
  routerId: string,
  options: CertificateAuditOptions = {}
): Promise<CertificatesHealthSummary> {
  try {
    const report = await auditRouterCertificates(client, routerId, options);
    return summarizeCertificateReport(report);
  } catch (err) {
    return {
      available: false,
      total: 0,
      ok: 0,
      warn: 0,
      critical: 0,
      expired: 0,
      expiring_soon: 0,
      status: 'UNAVAILABLE',
      soonest_expiry_days: null,
      error: redactErrorMessage(err),
    };
  }
}
