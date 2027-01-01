// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { FleetInventory, RouterMetadata } from '../config/inventory.js';
import type { MikrotikClientRegistry, MikrotikRestClient } from '../mikrotik/client.js';
import type { ScopedPrincipal } from '../security/rbac.js';
import { hasControlCharacters, redactErrorMessage, redactSecrets } from '../security/redactor.js';
import {
  PathGuardError,
  assertNoNullByte,
  assertNoSymlinkSegments,
  isPathInsideRoot,
  resolveCanonicalSymlinkTarget,
  resolveSafeRootDir,
} from '../utils/pathGuard.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import { auditRouterCertificates, type CertificateLifecycleFinding } from './certLifecycle.js';
import { runCisAudit, type CisAuditReport } from './cis/evaluator.js';
import { CIS_METADATA_ALLOWLIST } from './cis/helpers.js';
import type { CisDirectiveFinding, CisProfile } from './cis/types.js';
import {
  CveFeedCache,
  loadCveCatalog,
  matchRouterVersionAgainstCves,
  type NormalizedCveRecord,
} from './cveMatcher.js';

export type ComplianceExportFormat = 'sarif' | 'rosgrid-bundle';
export type ComplianceCertificateSeverity = 'OK' | 'WARN' | 'CRITICAL';

export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const ROSGRID_BUNDLE_SCHEMA_VERSION = 'rosgrid-federation-bundle/v1';

const TOOL_INFORMATION_URI = 'https://mcp-mikrotik-rest.tecnoconsultores.net/';
const SECURE_FILE_MODE = 0o600;

export class ComplianceExportError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ComplianceExportError';
    this.code = code;
  }
}

export interface ComplianceCertificateFinding {
  readonly router_id?: string;
  readonly name: string;
  readonly severity: ComplianceCertificateSeverity;
  readonly reason?: string;
  readonly reasons?: readonly string[];
  readonly common_name?: string;
  readonly days_remaining?: number | null;
  readonly usage?: readonly string[];
  readonly key_size?: number | null;
  readonly expired?: boolean;
  readonly revoked?: boolean;
}

export interface ComplianceCertificateAuditLike {
  readonly router_id?: string;
  readonly findings: readonly ComplianceCertificateFinding[];
}

export type CertificateAuditCallback = (
  client: MikrotikRestClient,
  routerId: string
) => Promise<ComplianceCertificateAuditLike | readonly ComplianceCertificateFinding[]>;

export interface ComplianceFleetSummary {
  readonly routers_total: number;
  readonly routers_online: number;
  readonly routers_offline: number;
  readonly average_cis_score: number;
  readonly cis_failed_total: number;
  readonly cis_warned_total: number;
  readonly cve_matches_total: number;
  readonly cert_critical_total: number;
  readonly cert_warn_total: number;
}

export interface ExportFleetComplianceOptions {
  readonly format: ComplianceExportFormat;
  readonly router_id?: string;
  readonly principal?: ScopedPrincipal;
  readonly cis_profile?: CisProfile;
  readonly include_cve?: boolean;
  readonly offline_cve_only?: boolean;
  readonly cve_cache?: CveFeedCache;
  readonly nvd_fetch_fn?: typeof fetch;
  readonly certificate_findings_by_router?: Readonly<
    Record<string, readonly ComplianceCertificateFinding[]>
  >;
  readonly auditCertificates?: CertificateAuditCallback;
  readonly generated_at?: string;
  readonly output_path?: string;
  readonly output_base_dir?: string;
}

export interface WrittenComplianceExportFile {
  readonly path: string;
  readonly bytes_written: number;
  readonly sha256_digest: string;
  readonly mode: '0600';
}

export interface ComplianceExportResult {
  readonly format: ComplianceExportFormat;
  readonly schema_version: string;
  readonly generated_at: string;
  readonly sha256_digest: string;
  readonly routers_evaluated: number;
  readonly findings_count: number;
  readonly summary: ComplianceFleetSummary;
  readonly document: Record<string, unknown>;
  readonly serialized_json: string;
  readonly written_path?: string;
}

interface RouterComplianceSnapshot {
  readonly router: RouterMetadata;
  readonly status: 'online' | 'offline';
  readonly routeros_version: string;
  readonly error?: string;
  readonly cis_report: CisAuditReport | null;
  readonly cve_feed_source: string;
  readonly matched_cves: readonly NormalizedCveRecord[];
  readonly unanalyzed_cve_count: number;
  readonly certificate_findings: readonly ComplianceCertificateFinding[];
}

type SarifLevel = 'error' | 'warning' | 'note';

interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
  readonly fullDescription: { readonly text: string };
  readonly help: { readonly text: string };
  readonly defaultConfiguration: { readonly level: SarifLevel };
  readonly properties: { readonly tags: readonly string[] };
}

interface SarifResult {
  readonly ruleId: string;
  readonly level: SarifLevel;
  readonly message: { readonly text: string };
  readonly locations: readonly Record<string, unknown>[];
  readonly fingerprints: { readonly primaryLocationLineHash: string };
  readonly properties: Record<string, unknown>;
}

function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function assertValidExportFormat(format: string): asserts format is ComplianceExportFormat {
  if (format !== 'sarif' && format !== 'rosgrid-bundle') {
    throw new ComplianceExportError(
      'INVALID_EXPORT_FORMAT',
      `Unsupported compliance export format '${format}'. Expected 'sarif' or 'rosgrid-bundle'.`
    );
  }
}

function hasRawTraversalSegment(rawPath: string): boolean {
  return rawPath.split(/[/\\]/).includes('..');
}

function tryLstat(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function isRealDirectory(stat: fs.Stats | null): boolean {
  return stat !== null && !stat.isSymbolicLink() && stat.isDirectory();
}

function assertSafeExportParent(
  parentDir: string,
  boundary: string,
  displayParentDir: string
): void {
  if (!isRealDirectory(tryLstat(parentDir))) {
    throw new PathGuardError(
      `Parent directory '${displayParentDir}' must exist and be a real non-symlink directory.`
    );
  }
  assertNoSymlinkSegments(boundary, parentDir);
}

function assertTargetNotSymlinkOrDir(resolvedTarget: string): void {
  const stat = tryLstat(resolvedTarget);
  if (!stat) {
    return;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new PathGuardError(
      `Export target '${resolvedTarget}' must not be a symlink or directory.`
    );
  }
}

function assertCleanExportPath(filePath: string): void {
  assertNoNullByte(filePath);
  if (hasControlCharacters(filePath) || filePath.trim().length === 0) {
    throw new PathGuardError('Compliance export path must be non-empty without control chars.');
  }
  if (hasRawTraversalSegment(filePath)) {
    throw new PathGuardError('Path traversal ("..") is forbidden in compliance export path.');
  }
}

function assertBaseDirContainment(baseDir: string | undefined, resolvedTarget: string): void {
  if (baseDir === undefined) {
    return;
  }
  assertNoSymlinkSegments(resolveSafeRootDir(baseDir), resolvedTarget);
}

function unlinkQuietly(filePath: string): void {
  try {
    fs.unlinkSync(filePath);
  } catch {
    // Best-effort temp cleanup
  }
}

function writeTempFileMode0600(tmpPath: string, content: string): void {
  const { O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW } = fs.constants;
  const flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
  const fd = fs.openSync(tmpPath, flags, SECURE_FILE_MODE);
  try {
    fs.writeFileSync(fd, content, 'utf8');
    fs.fchmodSync(fd, SECURE_FILE_MODE);
  } finally {
    fs.closeSync(fd);
  }
}

function resolveChildUnderRoot(root: string, filePath: string): string | null {
  const resolved = path.resolve(root, filePath);
  if (!isPathInsideRoot(root, resolved)) {
    return null;
  }
  if (resolved === root) {
    throw new PathGuardError('Compliance export path must name a file inside baseDir.');
  }
  return resolved;
}

function resolveExportTargetPath(
  filePath: string,
  baseDir?: string
): { readonly resolved: string; readonly boundary: string; readonly displayParent: string } {
  if (baseDir === undefined) {
    const lexicalTarget = path.resolve(filePath);
    const canonical = resolveCanonicalSymlinkTarget(lexicalTarget, {
      homeDir: process.env.HOME || os.homedir(),
      cwd: process.cwd(),
    });
    return {
      resolved: canonical.targetPath,
      boundary: canonical.boundary,
      displayParent: path.dirname(lexicalTarget),
    };
  }
  const resolvedBase = path.resolve(baseDir);
  const realBase = resolveSafeRootDir(resolvedBase);
  const fromReal = resolveChildUnderRoot(realBase, filePath);
  if (fromReal !== null) {
    return { resolved: fromReal, boundary: realBase, displayParent: path.dirname(fromReal) };
  }
  const fromLexical = resolveChildUnderRoot(resolvedBase, filePath);
  if (fromLexical !== null) {
    const rebased = path.join(realBase, path.relative(resolvedBase, fromLexical));
    return { resolved: rebased, boundary: realBase, displayParent: path.dirname(rebased) };
  }
  const escaped = path.resolve(realBase, filePath);
  return { resolved: escaped, boundary: realBase, displayParent: path.dirname(escaped) };
}

const FORBIDDEN_EXPORT_EXTENSIONS: ReadonlySet<string> = new Set([
  '.rsc',
  '.sha256',
  '.sig',
  '.pem',
  '.pub',
  '.key',
]);
const ALLOWED_CONTAINED_EXPORT_EXTENSIONS: ReadonlySet<string> = new Set(['.sarif', '.json']);

function assertExportFileExtension(resolvedTarget: string, requireContainedExt: boolean): void {
  const ext = path.extname(resolvedTarget).toLowerCase();
  if (FORBIDDEN_EXPORT_EXTENSIONS.has(ext)) {
    throw new PathGuardError(
      `Refusing to write compliance export to protected baseline extension '${ext}'.`
    );
  }
  if (requireContainedExt && !ALLOWED_CONTAINED_EXPORT_EXTENSIONS.has(ext)) {
    throw new PathGuardError(
      `Compliance export output_file must end with .sarif or .json (got '${ext || 'none'}').`
    );
  }
}

export function writeComplianceExportFile(
  filePath: string,
  content: string,
  options: { readonly baseDir?: string } = {}
): WrittenComplianceExportFile {
  assertCleanExportPath(filePath);
  const { resolved, boundary, displayParent } = resolveExportTargetPath(filePath, options.baseDir);
  assertBaseDirContainment(options.baseDir, resolved);
  assertExportFileExtension(resolved, options.baseDir !== undefined);
  assertSafeExportParent(path.dirname(resolved), boundary, displayParent);
  assertTargetNotSymlinkOrDir(resolved);
  const tmpPath = `${resolved}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  try {
    writeTempFileMode0600(tmpPath, content);
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    unlinkQuietly(tmpPath);
    throw err;
  }
  return {
    path: resolved,
    bytes_written: Buffer.byteLength(content, 'utf8'),
    sha256_digest: sha256Hex(content),
    mode: '0600',
  };
}

function resolveTargetRouters(
  inventory: FleetInventory,
  options: ExportFleetComplianceOptions
): readonly RouterMetadata[] {
  if (options.router_id !== undefined) {
    return [inventory.assertRouterVisible(options.router_id, options.principal)];
  }
  return inventory.filterVisibleRouters(options.principal);
}

function normalizeCertCallbackResult(
  raw: ComplianceCertificateAuditLike | readonly ComplianceCertificateFinding[]
): readonly ComplianceCertificateFinding[] {
  if ('findings' in raw) {
    return raw.findings;
  }
  return raw;
}

function toComplianceCertFinding(
  routerId: string,
  finding: CertificateLifecycleFinding
): ComplianceCertificateFinding {
  return {
    router_id: routerId,
    name: finding.name,
    severity: finding.severity,
    reasons: finding.reasons,
    ...(finding.common_name !== null ? { common_name: finding.common_name } : {}),
    days_remaining: finding.days_until_expiry,
    usage: finding.usage,
    key_size: finding.key_size_bits,
    expired: finding.expired,
    revoked: finding.revoked,
  };
}

export async function auditCertificatesForCompliance(
  client: MikrotikRestClient,
  routerId: string
): Promise<readonly ComplianceCertificateFinding[]> {
  const report = await auditRouterCertificates(client, routerId);
  return report.findings.map((finding) => toComplianceCertFinding(routerId, finding));
}

async function resolveRouterCertificates(
  client: MikrotikRestClient,
  routerId: string,
  options: ExportFleetComplianceOptions
): Promise<readonly ComplianceCertificateFinding[]> {
  const staticList = options.certificate_findings_by_router?.[routerId];
  if (staticList !== undefined) {
    return staticList;
  }
  const auditFn = options.auditCertificates ?? auditCertificatesForCompliance;
  try {
    const raw = await auditFn(client, routerId);
    return normalizeCertCallbackResult(raw);
  } catch (err) {
    return [
      {
        router_id: routerId,
        name: '__certificate_audit_error__',
        severity: 'CRITICAL',
        reason: `FAIL_CLOSED: Certificate audit collection failed (${redactErrorMessage(err)}).`,
      },
    ];
  }
}

const MAX_COMPLIANCE_CONCURRENCY = 5;

async function resolveRouterCves(
  inventory: FleetInventory,
  ctx: {
    readonly routerosVersion: string;
    readonly cache: CveFeedCache;
    readonly options: ExportFleetComplianceOptions;
  }
): Promise<{
  readonly feedSource: string;
  readonly matched: readonly NormalizedCveRecord[];
  readonly unanalyzedCount: number;
}> {
  if (ctx.options.include_cve === false) {
    return { feedSource: 'disabled', matched: [], unanalyzedCount: 0 };
  }
  const feed = await loadCveCatalog({
    offlineOnly: ctx.options.offline_cve_only !== false || inventory.runtimeConfig.offline,
    cache: ctx.cache,
    ...(inventory.runtimeConfig.nvdApiKey ? { nvdApiKey: inventory.runtimeConfig.nvdApiKey } : {}),
    ...(ctx.options.nvd_fetch_fn !== undefined ? { fetchFn: ctx.options.nvd_fetch_fn } : {}),
  });
  const res = matchRouterVersionAgainstCves(ctx.routerosVersion, feed.records);
  return {
    feedSource: feed.source,
    matched: res.matched_cves,
    unanalyzedCount: res.unanalyzed_cves.length,
  };
}

function buildOfflineRouterSnapshot(
  router: RouterMetadata,
  options: ExportFleetComplianceOptions,
  err: unknown
): RouterComplianceSnapshot {
  return {
    router,
    status: 'offline',
    routeros_version: 'unknown',
    error: redactErrorMessage(err),
    cis_report: null,
    cve_feed_source: options.include_cve === false ? 'disabled' : 'unavailable',
    matched_cves: [],
    unanalyzed_cve_count: 0,
    certificate_findings: options.certificate_findings_by_router?.[router.router_id] ?? [],
  };
}

async function collectSingleRouterSnapshot(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  router: RouterMetadata,
  shared: { readonly cache: CveFeedCache; readonly options: ExportFleetComplianceOptions }
): Promise<RouterComplianceSnapshot> {
  const client = clients.getClient(router.router_id);
  const profile = shared.options.cis_profile ?? 'all';
  try {
    const cisReport = await runCisAudit(client, profile);
    const [cveRes, certFindings] = await Promise.all([
      resolveRouterCves(inventory, {
        routerosVersion: cisReport.routeros_version,
        cache: shared.cache,
        options: shared.options,
      }),
      resolveRouterCertificates(client, router.router_id, shared.options),
    ]);
    return {
      router,
      status: 'online',
      routeros_version: cisReport.routeros_version,
      cis_report: cisReport,
      cve_feed_source: cveRes.feedSource,
      matched_cves: cveRes.matched,
      unanalyzed_cve_count: cveRes.unanalyzedCount,
      certificate_findings: certFindings,
    };
  } catch (err) {
    return buildOfflineRouterSnapshot(router, shared.options, err);
  }
}

const ACTIONABLE_CIS_STATUSES: ReadonlySet<string> = new Set(['FAIL', 'FAIL_CLOSED', 'WARN']);

function isActionableCisFinding(finding: CisDirectiveFinding): boolean {
  return ACTIONABLE_CIS_STATUSES.has(finding.status);
}

function countCertSeverities(findings: readonly ComplianceCertificateFinding[]): {
  readonly critical: number;
  readonly warn: number;
  readonly ok: number;
} {
  const counts = { CRITICAL: 0, WARN: 0, OK: 0 };
  for (const cert of findings) {
    counts[cert.severity] += 1;
  }
  return { critical: counts.CRITICAL, warn: counts.WARN, ok: counts.OK };
}

function accumulateRouterSummary(
  acc: {
    online: number;
    scoreSum: number;
    cisFailed: number;
    cisWarned: number;
    cveMatches: number;
    certCritical: number;
    certWarn: number;
  },
  snap: RouterComplianceSnapshot
): void {
  if (snap.status === 'online' && snap.cis_report !== null) {
    acc.online += 1;
    acc.scoreSum += snap.cis_report.score;
    acc.cisFailed += snap.cis_report.summary.failed + snap.cis_report.summary.fail_closed;
    acc.cisWarned += snap.cis_report.summary.warned;
  }
  acc.cveMatches += snap.matched_cves.length;
  const certs = countCertSeverities(snap.certificate_findings);
  acc.certCritical += certs.critical;
  acc.certWarn += certs.warn;
}

function computeFleetSummary(
  snapshots: readonly RouterComplianceSnapshot[]
): ComplianceFleetSummary {
  const acc = {
    online: 0,
    scoreSum: 0,
    cisFailed: 0,
    cisWarned: 0,
    cveMatches: 0,
    certCritical: 0,
    certWarn: 0,
  };
  for (const snap of snapshots) {
    accumulateRouterSummary(acc, snap);
  }
  return {
    routers_total: snapshots.length,
    routers_online: acc.online,
    routers_offline: snapshots.length - acc.online,
    average_cis_score: acc.online > 0 ? Math.round(acc.scoreSum / acc.online) : 0,
    cis_failed_total: acc.cisFailed,
    cis_warned_total: acc.cisWarned,
    cve_matches_total: acc.cveMatches,
    cert_critical_total: acc.certCritical,
    cert_warn_total: acc.certWarn,
  };
}

function mapCisSarifLevel(status: CisDirectiveFinding['status']): 'error' | 'warning' {
  return status === 'WARN' ? 'warning' : 'error';
}

function mapCveSarifLevel(severity: string): SarifLevel {
  const upper = severity.toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH') {
    return 'error';
  }
  return upper === 'MEDIUM' ? 'warning' : 'note';
}

function makeSarifLocation(
  routerId: string,
  domain: string,
  target: string
): Record<string, unknown> {
  return {
    physicalLocation: {
      artifactLocation: { uri: `routeros://${routerId}/${domain}/${encodeURIComponent(target)}` },
    },
    logicalLocations: [
      {
        name: routerId,
        fullyQualifiedName: `${routerId}/${domain}/${target}`,
        kind: 'resource',
      },
    ],
  };
}

function addRuleIfMissing(rulesMap: Map<string, SarifRule>, rule: SarifRule): void {
  if (!rulesMap.has(rule.id)) {
    rulesMap.set(rule.id, rule);
  }
}

function appendCisSarifFindings(
  snap: RouterComplianceSnapshot,
  rulesMap: Map<string, SarifRule>,
  results: SarifResult[]
): void {
  if (snap.cis_report === null) {
    return;
  }
  const actionable = snap.cis_report.findings.filter(isActionableCisFinding);
  for (const finding of actionable) {
    const level = mapCisSarifLevel(finding.status);
    addRuleIfMissing(rulesMap, {
      id: finding.id,
      name: finding.id,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.title },
      help: { text: finding.remediation },
      defaultConfiguration: { level },
      properties: { tags: ['mikrotik', 'cis', finding.category] },
    });
    results.push({
      ruleId: finding.id,
      level,
      message: { text: `${finding.title}: ${finding.reason}` },
      locations: [makeSarifLocation(snap.router.router_id, 'cis', finding.id)],
      fingerprints: {
        primaryLocationLineHash: sha256Hex(`${snap.router.router_id}|cis|${finding.id}`),
      },
      properties: {
        router_id: snap.router.router_id,
        domain: 'cis',
        status: finding.status,
        category: finding.category,
        routeros_version: snap.routeros_version,
        remediation: finding.remediation,
      },
    });
  }
}

function formatCveSarifMessage(cve: NormalizedCveRecord, routerosVersion: string): string {
  const score = cve.cvss_score ?? 'n/a';
  return `${cve.cve_id} (${cve.severity}, CVSS ${cve.cvss_version}=${score}) affects RouterOS ${routerosVersion}: ${cve.summary}`;
}

function appendCveSarifFindings(
  snap: RouterComplianceSnapshot,
  rulesMap: Map<string, SarifRule>,
  results: SarifResult[]
): void {
  for (const cve of snap.matched_cves) {
    const level = mapCveSarifLevel(cve.severity);
    addRuleIfMissing(rulesMap, {
      id: cve.cve_id,
      name: cve.cve_id,
      shortDescription: { text: `${cve.cve_id} (${cve.severity})` },
      fullDescription: { text: cve.summary },
      help: { text: 'Upgrade RouterOS to a patched release addressing this CVE.' },
      defaultConfiguration: { level },
      properties: { tags: ['mikrotik', 'cve', 'nvd', cve.severity.toLowerCase()] },
    });
    results.push({
      ruleId: cve.cve_id,
      level,
      message: { text: formatCveSarifMessage(cve, snap.routeros_version) },
      locations: [makeSarifLocation(snap.router.router_id, 'cve', cve.cve_id)],
      fingerprints: {
        primaryLocationLineHash: sha256Hex(`${snap.router.router_id}|cve|${cve.cve_id}`),
      },
      properties: {
        router_id: snap.router.router_id,
        domain: 'cve',
        severity: cve.severity,
        cvss_version: cve.cvss_version,
        cvss_score: cve.cvss_score,
        source: cve.source,
        routeros_version: snap.routeros_version,
      },
    });
  }
}

function describeCertificateFinding(cert: ComplianceCertificateFinding): string {
  const direct = cert.reason?.trim();
  if (direct) {
    return direct;
  }
  const joined = cert.reasons?.join('; ').trim();
  return joined || `TLS certificate '${cert.name}' flagged as ${cert.severity}.`;
}

function buildCertSarifProperties(
  routerId: string,
  cert: ComplianceCertificateFinding
): Record<string, unknown> {
  const props: Record<string, unknown> = {
    router_id: routerId,
    domain: 'certificate',
    certificate_name: cert.name,
    severity: cert.severity,
  };
  const optionalPairs: readonly [string, unknown][] = [
    ['common_name', cert.common_name],
    ['days_remaining', cert.days_remaining],
    ['usage', cert.usage],
    ['key_size', cert.key_size],
  ];
  for (const [key, val] of optionalPairs) {
    if (val !== undefined) {
      props[key] = val;
    }
  }
  return props;
}

function buildCertSarifRule(severity: 'CRITICAL' | 'WARN'): SarifRule {
  const isCritical = severity === 'CRITICAL';
  const ruleId = isCritical ? 'TLS-CERT-CRITICAL' : 'TLS-CERT-WARN';
  const level: SarifLevel = isCritical ? 'error' : 'warning';
  return {
    id: ruleId,
    name: ruleId,
    shortDescription: { text: `RouterOS TLS certificate ${severity} lifecycle alert` },
    fullDescription: {
      text: 'RouterOS /certificate entry is expired, revoked, expiring soon, or uses a weak key.',
    },
    help: { text: 'Renew and re-bind the affected TLS certificate in RouterOS /certificate.' },
    defaultConfiguration: { level },
    properties: { tags: ['mikrotik', 'tls', 'certificate'] },
  };
}

function appendCertSarifFindings(
  snap: RouterComplianceSnapshot,
  rulesMap: Map<string, SarifRule>,
  results: SarifResult[]
): void {
  for (const cert of snap.certificate_findings) {
    if (cert.severity === 'OK') {
      continue;
    }
    const rule = buildCertSarifRule(cert.severity);
    addRuleIfMissing(rulesMap, rule);
    const fpKey = `${snap.router.router_id}|cert|${cert.name}|${rule.id}`;
    results.push({
      ruleId: rule.id,
      level: rule.defaultConfiguration.level,
      message: { text: `Certificate '${cert.name}': ${describeCertificateFinding(cert)}` },
      locations: [makeSarifLocation(snap.router.router_id, 'certificate', cert.name)],
      fingerprints: {
        primaryLocationLineHash: sha256Hex(fpKey),
      },
      properties: buildCertSarifProperties(snap.router.router_id, cert),
    });
  }
}

function appendOfflineSarifFinding(
  snap: RouterComplianceSnapshot,
  rulesMap: Map<string, SarifRule>,
  results: SarifResult[]
): void {
  if (snap.status !== 'offline') {
    return;
  }
  addRuleIfMissing(rulesMap, {
    id: 'ROUTER-OFFLINE',
    name: 'ROUTER-OFFLINE',
    shortDescription: { text: 'Router unreachable during compliance evaluation' },
    fullDescription: { text: 'Target RouterOS device could not be queried for compliance audit.' },
    help: { text: 'Verify management reachability, TLS pin, and REST credentials.' },
    defaultConfiguration: { level: 'warning' },
    properties: { tags: ['mikrotik', 'availability'] },
  });
  results.push({
    ruleId: 'ROUTER-OFFLINE',
    level: 'warning',
    message: {
      text: `Router '${snap.router.router_id}' unreachable: ${snap.error ?? 'connection failed'}`,
    },
    locations: [makeSarifLocation(snap.router.router_id, 'availability', 'offline')],
    fingerprints: {
      primaryLocationLineHash: sha256Hex(`${snap.router.router_id}|availability|offline`),
    },
    properties: { router_id: snap.router.router_id, domain: 'availability', status: 'offline' },
  });
}

function buildSarifDocument(
  snapshots: readonly RouterComplianceSnapshot[],
  summary: ComplianceFleetSummary,
  generatedAt: string
): { readonly document: Record<string, unknown>; readonly findingsCount: number } {
  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];
  for (const snap of snapshots) {
    appendOfflineSarifFinding(snap, rulesMap, results);
    appendCisSarifFindings(snap, rulesMap, results);
    appendCveSarifFindings(snap, rulesMap, results);
    appendCertSarifFindings(snap, rulesMap, results);
  }
  const rules = Array.from(rulesMap.values()).sort((a, b) => a.id.localeCompare(b.id));
  const rawDoc: Record<string, unknown> = {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: TOOL_INFORMATION_URI,
            rules,
          },
        },
        invocations: [
          { executionSuccessful: summary.routers_offline === 0, endTimeUtc: generatedAt },
        ],
        results,
        properties: { fleet_summary: summary, generated_at: generatedAt },
      },
    ],
  };
  return {
    document: redactSecrets(rawDoc, { allowlistKeys: CIS_METADATA_ALLOWLIST }),
    findingsCount: results.length,
  };
}

function buildRosGridRouterEntry(snap: RouterComplianceSnapshot): Record<string, unknown> {
  const certs = countCertSeverities(snap.certificate_findings);
  const nonPassingCis = snap.cis_report
    ? snap.cis_report.findings.filter(isActionableCisFinding)
    : [];
  return {
    router_id: snap.router.router_id,
    name: snap.router.name,
    role: snap.router.role,
    tags: snap.router.tags,
    status: snap.status,
    routeros_version: snap.routeros_version,
    ...(snap.error !== undefined ? { error: snap.error } : {}),
    cis: snap.cis_report
      ? {
          profile: snap.cis_report.profile,
          score: snap.cis_report.score,
          summary: snap.cis_report.summary,
          non_passing_findings: nonPassingCis,
        }
      : null,
    cves: {
      feed_source: snap.cve_feed_source,
      matched_cves: snap.matched_cves,
      unanalyzed_count: snap.unanalyzed_cve_count,
    },
    certificates: {
      total: snap.certificate_findings.length,
      critical: certs.critical,
      warn: certs.warn,
      ok: certs.ok,
      findings: snap.certificate_findings,
    },
  };
}

function countBundleFindings(snapshots: readonly RouterComplianceSnapshot[]): number {
  let count = 0;
  for (const snap of snapshots) {
    const cisCount = snap.cis_report
      ? snap.cis_report.findings.filter(isActionableCisFinding).length
      : 1;
    const certCount = snap.certificate_findings.filter((c) => c.severity !== 'OK').length;
    count += cisCount + snap.matched_cves.length + certCount;
  }
  return count;
}

function buildRosGridBundleDocument(
  snapshots: readonly RouterComplianceSnapshot[],
  summary: ComplianceFleetSummary,
  generatedAt: string
): { readonly document: Record<string, unknown>; readonly findingsCount: number } {
  const payloadBody = redactSecrets(
    {
      schema_version: ROSGRID_BUNDLE_SCHEMA_VERSION,
      generator: { name: PACKAGE_NAME, version: PACKAGE_VERSION },
      generated_at: generatedAt,
      fleet_summary: summary,
      routers: snapshots.map(buildRosGridRouterEntry),
    },
    { allowlistKeys: CIS_METADATA_ALLOWLIST }
  );
  const payloadDigest = sha256Hex(JSON.stringify(payloadBody));
  const document: Record<string, unknown> = {
    ...payloadBody,
    integrity: {
      algorithm: 'sha256',
      payload_digest_sha256: payloadDigest,
    },
  };
  return { document, findingsCount: countBundleFindings(snapshots) };
}

function writeOptionalOutputFile(
  options: ExportFleetComplianceOptions,
  serializedJson: string
): string | undefined {
  if (options.output_path === undefined) {
    return undefined;
  }
  const written = writeComplianceExportFile(options.output_path, serializedJson, {
    ...(options.output_base_dir !== undefined ? { baseDir: options.output_base_dir } : {}),
  });
  return written.path;
}

function buildFormattedComplianceDoc(
  format: ComplianceExportFormat,
  snapshots: readonly RouterComplianceSnapshot[],
  summary: ComplianceFleetSummary,
  generatedAt: string
): {
  readonly document: Record<string, unknown>;
  readonly findingsCount: number;
  readonly schemaVersion: string;
} {
  if (format === 'sarif') {
    return {
      ...buildSarifDocument(snapshots, summary, generatedAt),
      schemaVersion: SARIF_VERSION,
    };
  }
  return {
    ...buildRosGridBundleDocument(snapshots, summary, generatedAt),
    schemaVersion: ROSGRID_BUNDLE_SCHEMA_VERSION,
  };
}

async function collectSnapshotsBounded(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  routers: readonly RouterMetadata[],
  shared: { readonly cache: CveFeedCache; readonly options: ExportFleetComplianceOptions }
): Promise<RouterComplianceSnapshot[]> {
  const snapshots: RouterComplianceSnapshot[] = [];
  for (let i = 0; i < routers.length; i += MAX_COMPLIANCE_CONCURRENCY) {
    const batch = routers.slice(i, i + MAX_COMPLIANCE_CONCURRENCY);
    const results = await Promise.all(
      batch.map((router) => collectSingleRouterSnapshot(inventory, clients, router, shared))
    );
    snapshots.push(...results);
  }
  return snapshots;
}

export async function exportFleetCompliance(
  inventory: FleetInventory,
  clients: MikrotikClientRegistry,
  options: ExportFleetComplianceOptions
): Promise<ComplianceExportResult> {
  assertValidExportFormat(options.format);
  const routers = resolveTargetRouters(inventory, options);
  const generatedAt = options.generated_at ?? new Date().toISOString();
  const cache = options.cve_cache ?? new CveFeedCache();
  const snapshots = await collectSnapshotsBounded(inventory, clients, routers, { cache, options });
  const summary = computeFleetSummary(snapshots);
  const built = buildFormattedComplianceDoc(options.format, snapshots, summary, generatedAt);
  const serializedJson = JSON.stringify(built.document, null, 2);
  const writtenPath = writeOptionalOutputFile(options, serializedJson);
  return {
    format: options.format,
    schema_version: built.schemaVersion,
    generated_at: generatedAt,
    sha256_digest: sha256Hex(serializedJson),
    routers_evaluated: snapshots.length,
    findings_count: built.findingsCount,
    summary,
    document: built.document,
    serialized_json: serializedJson,
    ...(writtenPath !== undefined ? { written_path: writtenPath } : {}),
  };
}
