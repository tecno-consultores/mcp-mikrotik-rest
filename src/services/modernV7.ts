// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { MikrotikRestError, type MikrotikRestClient } from '../mikrotik/client.js';
import { parseRouterOsBool, parseRouterOsUptimeSeconds } from '../mikrotik/normalizers.js';
import { parseIpv4ToBigInt, parseIpv6ToBigIntSafe } from '../security/ipCidr.js';
import { redactSecrets } from '../security/redactor.js';
import { auditRouterCertificates } from './certLifecycle.js';

export const MODERN_V7_DOMAINS = [
  'certificates',
  'wireguard_vpn',
  'ipsec_ikev2',
  'containers',
  'netwatch_v7',
  'bgp_evpn_rpki',
  'doh',
  'vrf',
  'ipv6_nd',
] as const;

export type ModernV7Domain = (typeof MODERN_V7_DOMAINS)[number];

export type ModernV7Status = 'OK' | 'UNSUPPORTED_ON_HARDWARE';

export interface ModernV7InspectOptions {
  readonly nowMs?: number;
  readonly staleHandshakeSeconds?: number;
}

export interface ModernV7InspectionResult {
  readonly status: ModernV7Status;
  readonly router_id: string;
  readonly domain: ModernV7Domain;
  readonly inspected_at: string;
  readonly reason?: string;
  readonly summary?: Record<string, unknown>;
  readonly findings?: readonly Record<string, unknown>[];
  readonly data?: Record<string, unknown>;
}

export const DEFAULT_STALE_HANDSHAKE_SECONDS = 180;

const UNSUPPORTED_HARDWARE_STATUSES: ReadonlySet<number> = new Set([400, 404, 501]);

const WG_INTERFACE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'mtu',
  'listen-port',
  'public-key',
  'running',
  'disabled',
  'comment',
]);

const WG_PEER_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'interface',
  'public-key',
  'endpoint-address',
  'endpoint-port',
  'current-endpoint-address',
  'current-endpoint-port',
  'allowed-address',
  'last-handshake',
  'persistent-keepalive',
  'rx',
  'tx',
  'disabled',
  'comment',
]);

const IPSEC_PROFILE_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'hash-algorithm',
  'enc-algorithm',
  'dh-group',
  'lifetime',
  'dpd-interval',
  'disabled',
]);

const IPSEC_PROPOSAL_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'auth-algorithms',
  'enc-algorithms',
  'pfs-group',
  'lifetime',
  'disabled',
]);

const IPSEC_PEER_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'address',
  'local-address',
  'profile',
  'exchange-mode',
  'passive',
  'send-initial-contact',
  'disabled',
  'comment',
]);

const IPSEC_ACTIVE_PEERS_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'local-address',
  'remote-address',
  'state',
  'side',
  'uptime',
  'rx-bytes',
  'tx-bytes',
  'ph2-total',
]);

const IPSEC_POLICY_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'peer',
  'src-address',
  'dst-address',
  'protocol',
  'action',
  'level',
  'proposal',
  'tunnel',
  'active',
  'ph2-state',
  'disabled',
  'comment',
]);

const CONTAINER_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'tag',
  'interface',
  'root-dir',
  'hostname',
  'status',
  'running',
  'stopped',
  'start-on-boot',
  'logging',
  'mounts',
  'envlist',
  'comment',
]);

const NETWATCH_PROPLIST: readonly string[] = Object.freeze([
  '.id',
  'name',
  'host',
  'type',
  'port',
  'status',
  'since',
  'interval',
  'timeout',
  'rtt-avg',
  'rtt-min',
  'rtt-max',
  'rtt-jitter',
  'rtt-stdev',
  'loss-percent',
  'loss-count',
  'sent-count',
  'response-count',
  'http-status-code',
  'disabled',
  'comment',
]);

const CRITICAL_WEAK_IPSEC_ALGS: ReadonlySet<string> = new Set([
  'des',
  '3des',
  'blowfish',
  'md5',
  'modp768',
  'modp1024',
  'null',
]);

const WARN_WEAK_IPSEC_ALGS: ReadonlySet<string> = new Set(['sha1', 'modp1536', 'none']);

const RPKI_DEGRADED_STATES: ReadonlySet<string> = new Set([
  'down',
  'error',
  'disconnected',
  'expired',
  'failed',
  'idle',
  'connecting',
]);

const DIGITS_ONLY_RE = /^\d+$/;

interface OptionalTableResult {
  readonly supported: boolean;
  readonly rows: readonly Record<string, unknown>[];
}

interface OptionalSingletonResult {
  readonly supported: boolean;
  readonly data: Record<string, unknown> | null;
}

interface CidrRange {
  readonly raw: string;
  readonly family: 4 | 6;
  readonly start: bigint;
  readonly end: bigint;
}

interface SplitCidrToken {
  readonly raw: string;
  readonly parts: readonly string[];
}

interface ParsedPeerCidrs {
  readonly label: string;
  readonly cidrs: readonly CidrRange[];
}

interface WeakAlgorithmClassification {
  readonly weak: readonly string[];
  readonly severity: 'CRITICAL' | 'WARN';
}

interface InspectionContext {
  readonly client: MikrotikRestClient;
  readonly routerId: string;
  readonly nowMs: number;
  readonly inspectedAt: string;
  readonly staleHandshakeSeconds: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readOptionalString(row: Record<string, unknown>, key: string): string | null {
  const val = row[key];
  if (typeof val !== 'string') {
    return null;
  }
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function resolveResourceName(
  row: Record<string, unknown>,
  primaryKey: string,
  secondaryKey: string,
  fallback: string
): string {
  const primary = readOptionalString(row, primaryKey);
  if (primary !== null) {
    return primary;
  }
  return readOptionalString(row, secondaryKey) ?? fallback;
}

function isHardwareUnsupportedRestError(err: unknown): boolean {
  return (
    err instanceof MikrotikRestError &&
    err.status !== undefined &&
    UNSUPPORTED_HARDWARE_STATUSES.has(err.status)
  );
}

function buildUnsupportedResult(
  ctx: InspectionContext,
  domain: ModernV7Domain,
  reason: string
): ModernV7InspectionResult {
  return {
    status: 'UNSUPPORTED_ON_HARDWARE',
    router_id: ctx.routerId,
    domain,
    inspected_at: ctx.inspectedAt,
    reason,
  };
}

async function printOptionalTable(
  client: MikrotikRestClient,
  menu: string,
  proplist?: readonly string[]
): Promise<OptionalTableResult> {
  try {
    const opts = proplist ? { proplist } : {};
    const rows = await client.print<Record<string, unknown>>(menu, opts);
    return { supported: true, rows };
  } catch (err) {
    if (isHardwareUnsupportedRestError(err)) {
      return { supported: false, rows: [] };
    }
    throw err;
  }
}

async function getOptionalSingleton(
  client: MikrotikRestClient,
  menu: string
): Promise<OptionalSingletonResult> {
  try {
    const raw = await client.get<unknown>(menu);
    return { supported: true, data: isPlainRecord(raw) ? raw : {} };
  } catch (err) {
    if (isHardwareUnsupportedRestError(err)) {
      return { supported: false, data: null };
    }
    throw err;
  }
}

function parsePrefixLen(rawPrefix: string | undefined, maxBits: number): number | null {
  if (rawPrefix === undefined) {
    return maxBits;
  }
  if (!DIGITS_ONLY_RE.test(rawPrefix)) {
    return null;
  }
  const parsed = Number.parseInt(rawPrefix, 10);
  return parsed <= maxBits ? parsed : null;
}

function buildCidrRange(raw: string, family: 4 | 6, addr: bigint, prefix: number): CidrRange {
  const bits = family === 4 ? 32 : 128;
  const shift = BigInt(bits - prefix);
  const start = (addr >> shift) << shift;
  const end = start + (1n << shift) - 1n;
  return { raw, family, start, end };
}

function parseAddressByFamily(ip: string, family: 4 | 6): bigint | null {
  return family === 4 ? parseIpv4ToBigInt(ip) : parseIpv6ToBigIntSafe(ip);
}

function parseCidrForFamily(
  raw: string,
  ip: string,
  family: 4 | 6,
  rawPrefix: string | undefined
): CidrRange | null {
  const prefix = parsePrefixLen(rawPrefix, family === 4 ? 32 : 128);
  if (prefix === null) {
    return null;
  }
  const addr = parseAddressByFamily(ip, family);
  return addr !== null ? buildCidrRange(raw, family, addr, prefix) : null;
}

function splitCidrToken(rawToken: string): SplitCidrToken | null {
  const trimmed = rawToken.trim();
  const parts = trimmed.split('/');
  if (trimmed.length === 0 || parts.length > 2) {
    return null;
  }
  return { raw: trimmed, parts };
}

function parseCidrRange(rawToken: string): CidrRange | null {
  const token = splitCidrToken(rawToken);
  if (!token) {
    return null;
  }
  const ip = token.parts[0]!;
  const family = net.isIP(ip);
  if (family !== 4 && family !== 6) {
    return null;
  }
  return parseCidrForFamily(token.raw, ip, family, token.parts[1]);
}

function cidrRangesOverlap(a: CidrRange, b: CidrRange): boolean {
  return a.family === b.family && a.start <= b.end && b.start <= a.end;
}

function resolvePeerLabel(peer: Record<string, unknown>): string {
  const name = readOptionalString(peer, 'name');
  if (name !== null) {
    return name;
  }
  return resolveResourceName(peer, 'public-key', '.id', 'peer');
}

const EXPLICIT_ZERO_DURATIONS: ReadonlySet<string> = new Set([
  '0',
  '0s',
  '0m',
  '0h',
  '0d',
  '0w',
  '00:00:00',
]);

const SUB_SECOND_UNIT_RE = /^\d{1,9}(?:ms|us|ns)$/;
const SUB_SECOND_DECIMAL_UNIT_RE = /^\d{1,9}\.\d{1,9}(?:ms|us|ns)$/;
const SUB_SECOND_SECONDS_RE = /^0\.\d{1,9}s$/;
const SUB_SECOND_HMS_RE = /^00:00:00\.\d{1,9}$/;

function isSubSecondDuration(lower: string): boolean {
  return (
    SUB_SECOND_UNIT_RE.test(lower) ||
    SUB_SECOND_DECIMAL_UNIT_RE.test(lower) ||
    SUB_SECOND_SECONDS_RE.test(lower) ||
    SUB_SECOND_HMS_RE.test(lower)
  );
}

function isExplicitZeroDuration(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return EXPLICIT_ZERO_DURATIONS.has(lower) || isSubSecondDuration(lower);
}

function parseHandshakeAge(rawHandshake: string | null): number | null {
  if (rawHandshake === null || rawHandshake.toLowerCase() === 'never') {
    return null;
  }
  const parsed = parseRouterOsUptimeSeconds(rawHandshake);
  return parsed === 0 && !isExplicitZeroDuration(rawHandshake) ? null : parsed;
}

function buildStaleHandshakeFinding(
  peer: Record<string, unknown>,
  lastHandshake: string | null,
  ageSeconds: number | null,
  thresholdSeconds: number
): Record<string, unknown> {
  const reason =
    ageSeconds === null
      ? 'No WireGuard handshake recorded for enabled peer.'
      : `WireGuard handshake age (${ageSeconds}s) exceeds stale threshold (${thresholdSeconds}s).`;
  return {
    type: 'STALE_HANDSHAKE',
    severity: 'WARN',
    interface: readOptionalString(peer, 'interface') ?? 'unknown',
    peer: resolvePeerLabel(peer),
    last_handshake: lastHandshake ?? 'never',
    handshake_age_seconds: ageSeconds,
    threshold_seconds: thresholdSeconds,
    reason,
  };
}

function evaluateStaleHandshake(
  peer: Record<string, unknown>,
  thresholdSeconds: number
): Record<string, unknown> | null {
  if (parseRouterOsBool(peer.disabled)) {
    return null;
  }
  const rawHandshake = readOptionalString(peer, 'last-handshake');
  const ageSeconds = parseHandshakeAge(rawHandshake);
  if (ageSeconds !== null && ageSeconds <= thresholdSeconds) {
    return null;
  }
  return buildStaleHandshakeFinding(peer, rawHandshake, ageSeconds, thresholdSeconds);
}

function parsePeerAllowedCidrs(peer: Record<string, unknown>): readonly CidrRange[] {
  const raw = readOptionalString(peer, 'allowed-address');
  if (raw === null) {
    return [];
  }
  return raw
    .split(',')
    .map(parseCidrRange)
    .filter((entry): entry is CidrRange => entry !== null);
}

function appendPeerToGroup(
  grouped: Map<string, ParsedPeerCidrs[]>,
  peer: Record<string, unknown>
): void {
  if (parseRouterOsBool(peer.disabled)) {
    return;
  }
  const iface = readOptionalString(peer, 'interface') ?? 'unknown';
  const list = grouped.get(iface) ?? [];
  list.push({ label: resolvePeerLabel(peer), cidrs: parsePeerAllowedCidrs(peer) });
  grouped.set(iface, list);
}

function groupEnabledPeerCidrsByInterface(
  peers: readonly Record<string, unknown>[]
): Map<string, ParsedPeerCidrs[]> {
  const grouped = new Map<string, ParsedPeerCidrs[]>();
  for (const peer of peers) {
    appendPeerToGroup(grouped, peer);
  }
  return grouped;
}

function buildOverlapFinding(
  iface: string,
  peerA: ParsedPeerCidrs,
  peerB: ParsedPeerCidrs,
  pair: { readonly cidrA: string; readonly cidrB: string }
): Record<string, unknown> {
  return {
    type: 'OVERLAPPING_ALLOWED_ADDRESS',
    severity: 'CRITICAL',
    interface: iface,
    peer_a: peerA.label,
    peer_b: peerB.label,
    cidr_a: pair.cidrA,
    cidr_b: pair.cidrB,
    reason: `Overlapping WireGuard CIDRs (${pair.cidrA} vs ${pair.cidrB}) on '${iface}'.`,
  };
}

function findOverlapsBetweenPeers(
  iface: string,
  peerA: ParsedPeerCidrs,
  peerB: ParsedPeerCidrs
): Record<string, unknown>[] {
  const findings: Record<string, unknown>[] = [];
  for (const cidrA of peerA.cidrs) {
    const match = peerB.cidrs.find((cidrB) => cidrRangesOverlap(cidrA, cidrB));
    if (match) {
      const pair = { cidrA: cidrA.raw, cidrB: match.raw };
      findings.push(buildOverlapFinding(iface, peerA, peerB, pair));
    }
  }
  return findings;
}

function findInterfaceCidrOverlaps(
  iface: string,
  peers: readonly ParsedPeerCidrs[]
): Record<string, unknown>[] {
  const findings: Record<string, unknown>[] = [];
  for (let i = 0; i < peers.length; i += 1) {
    for (let j = i + 1; j < peers.length; j += 1) {
      findings.push(...findOverlapsBetweenPeers(iface, peers[i]!, peers[j]!));
    }
  }
  return findings;
}

function collectWireguardOverlapFindings(
  peers: readonly Record<string, unknown>[]
): Record<string, unknown>[] {
  const grouped = groupEnabledPeerCidrsByInterface(peers);
  const findings: Record<string, unknown>[] = [];
  for (const [iface, list] of grouped.entries()) {
    findings.push(...findInterfaceCidrOverlaps(iface, list));
  }
  return findings;
}

async function inspectCertificatesDomain(
  ctx: InspectionContext
): Promise<ModernV7InspectionResult> {
  try {
    const report = await auditRouterCertificates(ctx.client, ctx.routerId, { nowMs: ctx.nowMs });
    return {
      status: 'OK',
      router_id: ctx.routerId,
      domain: 'certificates',
      inspected_at: report.audited_at,
      summary: {
        total_certificates: report.total_certificates,
        ...report.summary,
      },
      findings: report.findings as unknown as readonly Record<string, unknown>[],
      data: report as unknown as Record<string, unknown>,
    };
  } catch (err) {
    if (isHardwareUnsupportedRestError(err)) {
      return buildUnsupportedResult(
        ctx,
        'certificates',
        'RouterOS /certificate endpoint is not supported on this hardware.'
      );
    }
    throw err;
  }
}

function collectDisabledWireguardInterfaces(
  ifaces: readonly Record<string, unknown>[]
): Set<string> {
  const disabled = new Set<string>();
  for (const row of ifaces) {
    const name = readOptionalString(row, 'name');
    if (name !== null && parseRouterOsBool(row.disabled)) {
      disabled.add(name);
    }
  }
  return disabled;
}

function isPeerOnDisabledInterface(
  peer: Record<string, unknown>,
  disabledIfaces: ReadonlySet<string>
): boolean {
  const iface = readOptionalString(peer, 'interface');
  return iface !== null && disabledIfaces.has(iface);
}

async function inspectWireguardDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const [ifacesRes, peersRes] = await Promise.all([
    printOptionalTable(ctx.client, 'interface/wireguard', WG_INTERFACE_PROPLIST),
    printOptionalTable(ctx.client, 'interface/wireguard/peers', WG_PEER_PROPLIST),
  ]);
  if (!ifacesRes.supported && !peersRes.supported) {
    return buildUnsupportedResult(
      ctx,
      'wireguard_vpn',
      'WireGuard endpoints are not supported on this RouterOS device.'
    );
  }
  const disabledIfaces = collectDisabledWireguardInterfaces(ifacesRes.rows);
  const activePeers = peersRes.rows.filter((p) => !isPeerOnDisabledInterface(p, disabledIfaces));
  const staleFindings = activePeers
    .map((peer) => evaluateStaleHandshake(peer, ctx.staleHandshakeSeconds))
    .filter((item): item is Record<string, unknown> => item !== null);
  const overlapFindings = collectWireguardOverlapFindings(activePeers);
  const findings = [...staleFindings, ...overlapFindings];
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'wireguard_vpn',
    inspected_at: ctx.inspectedAt,
    summary: {
      interfaces_count: ifacesRes.rows.length,
      peers_count: peersRes.rows.length,
      stale_handshakes: staleFindings.length,
      overlapping_allowed_addresses: overlapFindings.length,
    },
    findings,
    data: {
      interfaces: redactSecrets(ifacesRes.rows),
      peers: redactSecrets(peersRes.rows),
    },
  };
}

function splitAlgorithmTokens(raw: string | null): string[] {
  if (raw === null) {
    return [];
  }
  return raw
    .split(/[,;\s]+/)
    .map((tok) => tok.trim().toLowerCase())
    .filter((tok) => tok.length > 0);
}

function classifyWeakAlgorithmTokens(
  tokens: readonly string[]
): WeakAlgorithmClassification | null {
  const critical = tokens.filter((tok) => CRITICAL_WEAK_IPSEC_ALGS.has(tok));
  const warn = tokens.filter((tok) => WARN_WEAK_IPSEC_ALGS.has(tok));
  if (critical.length === 0 && warn.length === 0) {
    return null;
  }
  return {
    weak: [...critical, ...warn],
    severity: critical.length > 0 ? 'CRITICAL' : 'WARN',
  };
}

function buildWeakIpsecFinding(
  resourceType: 'profile' | 'proposal',
  resourceName: string,
  field: string,
  result: WeakAlgorithmClassification
): Record<string, unknown> {
  const list = result.weak.join(', ');
  return {
    type: 'WEAK_IPSEC_CRYPTO',
    severity: result.severity,
    resource_type: resourceType,
    resource_name: resourceName,
    field,
    weak_algorithms: result.weak,
    reason: `Weak IPsec ${resourceType} '${resourceName}' uses ${field}: ${list}.`,
  };
}

function inspectIpsecCryptoRow(
  resourceType: 'profile' | 'proposal',
  row: Record<string, unknown>,
  fields: readonly string[]
): Record<string, unknown>[] {
  if (parseRouterOsBool(row.disabled)) {
    return [];
  }
  const resourceName = resolveResourceName(row, 'name', '.id', 'unnamed');
  const findings: Record<string, unknown>[] = [];
  for (const field of fields) {
    const tokens = splitAlgorithmTokens(readOptionalString(row, field));
    const result = classifyWeakAlgorithmTokens(tokens);
    if (result) {
      findings.push(buildWeakIpsecFinding(resourceType, resourceName, field, result));
    }
  }
  return findings;
}

function inspectIpsecPeerExchangeMode(
  peer: Record<string, unknown>
): Record<string, unknown> | null {
  if (parseRouterOsBool(peer.disabled)) {
    return null;
  }
  const mode = readOptionalString(peer, 'exchange-mode')?.toLowerCase();
  if (mode !== 'main' && mode !== 'aggressive') {
    return null;
  }
  const name = resolveResourceName(peer, 'name', '.id', 'peer');
  return {
    type: 'LEGACY_IKEV1_EXCHANGE',
    severity: 'WARN',
    resource_type: 'peer',
    resource_name: name,
    exchange_mode: mode,
    reason: `IPsec peer '${name}' uses legacy IKEv1 exchange-mode '${mode}' instead of 'ike2'.`,
  };
}

function collectIpsecFindings(
  profiles: readonly Record<string, unknown>[],
  proposals: readonly Record<string, unknown>[],
  peers: readonly Record<string, unknown>[]
): Record<string, unknown>[] {
  const profileFields = ['enc-algorithm', 'hash-algorithm', 'dh-group'] as const;
  const proposalFields = ['enc-algorithms', 'auth-algorithms', 'pfs-group'] as const;
  const profileFindings = profiles.flatMap((row) =>
    inspectIpsecCryptoRow('profile', row, profileFields)
  );
  const proposalFindings = proposals.flatMap((row) =>
    inspectIpsecCryptoRow('proposal', row, proposalFields)
  );
  const peerFindings = peers
    .map(inspectIpsecPeerExchangeMode)
    .filter((item): item is Record<string, unknown> => item !== null);
  return [...profileFindings, ...proposalFindings, ...peerFindings];
}

function anyTableSupported(results: readonly OptionalTableResult[]): boolean {
  return results.some((res) => res.supported);
}

async function inspectIpsecDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const [profiles, proposals, peers, activePeers, policies] = await Promise.all([
    printOptionalTable(ctx.client, 'ip/ipsec/profile', IPSEC_PROFILE_PROPLIST),
    printOptionalTable(ctx.client, 'ip/ipsec/proposal', IPSEC_PROPOSAL_PROPLIST),
    printOptionalTable(ctx.client, 'ip/ipsec/peer', IPSEC_PEER_PROPLIST),
    printOptionalTable(ctx.client, 'ip/ipsec/active-peers', IPSEC_ACTIVE_PEERS_PROPLIST),
    printOptionalTable(ctx.client, 'ip/ipsec/policy', IPSEC_POLICY_PROPLIST),
  ]);
  if (!anyTableSupported([profiles, proposals, peers, activePeers, policies])) {
    return buildUnsupportedResult(
      ctx,
      'ipsec_ikev2',
      'IPsec endpoints are not supported on this RouterOS device.'
    );
  }
  const findings = collectIpsecFindings(profiles.rows, proposals.rows, peers.rows);
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'ipsec_ikev2',
    inspected_at: ctx.inspectedAt,
    summary: {
      profiles_count: profiles.rows.length,
      proposals_count: proposals.rows.length,
      peers_count: peers.rows.length,
      active_peers_count: activePeers.rows.length,
      policies_count: policies.rows.length,
      weak_crypto_findings: findings.length,
    },
    findings,
    data: {
      profiles: redactSecrets(profiles.rows),
      proposals: redactSecrets(proposals.rows),
      peers: redactSecrets(peers.rows),
      active_peers: redactSecrets(activePeers.rows),
      policies: redactSecrets(policies.rows),
    },
  };
}

function isRunningContainer(row: Record<string, unknown>): boolean {
  if (parseRouterOsBool(row.running)) {
    return true;
  }
  return readOptionalString(row, 'status')?.toLowerCase() === 'running';
}

function inspectContainerRegistry(
  config: Record<string, unknown> | null
): Record<string, unknown>[] {
  if (!config) {
    return [];
  }
  const url = readOptionalString(config, 'registry-url');
  if (url && url.toLowerCase().startsWith('http://')) {
    return [
      {
        type: 'INSECURE_CONTAINER_REGISTRY',
        severity: 'WARN',
        registry_url: url,
        reason: 'Container registry URL uses plaintext HTTP instead of HTTPS.',
      },
    ];
  }
  return [];
}

async function inspectContainersDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  // Strictly query ONLY /container and /container/config — NEVER query /container/envs
  const [containersRes, configRes] = await Promise.all([
    printOptionalTable(ctx.client, 'container', CONTAINER_PROPLIST),
    getOptionalSingleton(ctx.client, 'container/config'),
  ]);
  if (!containersRes.supported && !configRes.supported) {
    return buildUnsupportedResult(
      ctx,
      'containers',
      'RouterOS container package is not installed or supported on this hardware.'
    );
  }
  const runningCount = containersRes.rows.filter(isRunningContainer).length;
  const envlistRefs = containersRes.rows.filter(
    (row) => readOptionalString(row, 'envlist') !== null
  ).length;
  const findings = inspectContainerRegistry(configRes.data);
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'containers',
    inspected_at: ctx.inspectedAt,
    summary: {
      containers_count: containersRes.rows.length,
      running_count: runningCount,
      stopped_count: containersRes.rows.length - runningCount,
      envlist_refs_count: envlistRefs,
      envs_queried: false,
    },
    findings,
    data: {
      containers: redactSecrets(containersRes.rows),
      config: configRes.data ? redactSecrets(configRes.data) : null,
    },
  };
}

function evaluateNetwatchRow(row: Record<string, unknown>): Record<string, unknown> | null {
  if (parseRouterOsBool(row.disabled)) {
    return null;
  }
  const status = readOptionalString(row, 'status')?.toLowerCase();
  if (status !== 'down') {
    return null;
  }
  return {
    type: 'NETWATCH_PROBE_DOWN',
    severity: 'CRITICAL',
    probe: resolveResourceName(row, 'name', 'host', 'netwatch'),
    host: readOptionalString(row, 'host'),
    probe_type: readOptionalString(row, 'type') ?? 'icmp',
    status: 'down',
    since: readOptionalString(row, 'since'),
    rtt_avg: readOptionalString(row, 'rtt-avg'),
    loss_percent: readOptionalString(row, 'loss-percent'),
  };
}

function matchesEnabledStatus(row: Record<string, unknown>, expected: string): boolean {
  if (parseRouterOsBool(row.disabled)) {
    return false;
  }
  return readOptionalString(row, 'status')?.toLowerCase() === expected;
}

function countNetwatchStatus(rows: readonly Record<string, unknown>[], expected: string): number {
  return rows.filter((row) => matchesEnabledStatus(row, expected)).length;
}

async function inspectNetwatchDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const res = await printOptionalTable(ctx.client, 'tool/netwatch', NETWATCH_PROPLIST);
  if (!res.supported) {
    return buildUnsupportedResult(
      ctx,
      'netwatch_v7',
      'RouterOS /tool/netwatch endpoint is not supported on this hardware.'
    );
  }
  const enabledCount = res.rows.filter((row) => !parseRouterOsBool(row.disabled)).length;
  const upCount = countNetwatchStatus(res.rows, 'up');
  const downCount = countNetwatchStatus(res.rows, 'down');
  const findings = res.rows
    .map(evaluateNetwatchRow)
    .filter((item): item is Record<string, unknown> => item !== null);
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'netwatch_v7',
    inspected_at: ctx.inspectedAt,
    summary: {
      total_probes: res.rows.length,
      enabled_probes: enabledCount,
      up_probes: upCount,
      down_probes: downCount,
      unknown_probes: Math.max(0, enabledCount - upCount - downCount),
    },
    findings,
    data: {
      probes: redactSecrets(res.rows),
    },
  };
}

function readRpkiState(row: Record<string, unknown>): string | null {
  return readOptionalString(row, 'state') ?? readOptionalString(row, 'status');
}

function evaluateRpkiRow(row: Record<string, unknown>): Record<string, unknown> | null {
  if (parseRouterOsBool(row.disabled)) {
    return null;
  }
  const rawState = readRpkiState(row);
  if (!rawState || !RPKI_DEGRADED_STATES.has(rawState.toLowerCase())) {
    return null;
  }
  return {
    type: 'RPKI_CACHE_DEGRADED',
    severity: 'WARN',
    group: resolveResourceName(row, 'group', 'name', 'rpki'),
    address: readOptionalString(row, 'address'),
    state: rawState,
    reason: `RPKI validator cache is in degraded state '${rawState}'.`,
  };
}

async function fetchRpkiRowsWithSessionFallback(
  client: MikrotikRestClient
): Promise<OptionalTableResult> {
  const sessions = await printOptionalTable(client, 'routing/rpki/session');
  if (sessions.supported && sessions.rows.length > 0) {
    return sessions;
  }
  const legacy = await printOptionalTable(client, 'routing/rpki');
  return legacy.supported ? legacy : sessions;
}

async function inspectBgpEvpnRpkiDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const [evpn, rpki] = await Promise.all([
    printOptionalTable(ctx.client, 'routing/bgp/evpn'),
    fetchRpkiRowsWithSessionFallback(ctx.client),
  ]);
  if (!evpn.supported && !rpki.supported) {
    return buildUnsupportedResult(
      ctx,
      'bgp_evpn_rpki',
      'RouterOS BGP EVPN and RPKI endpoints are not supported on this hardware or version.'
    );
  }
  const findings = rpki.rows
    .map(evaluateRpkiRow)
    .filter((item): item is Record<string, unknown> => item !== null);
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'bgp_evpn_rpki',
    inspected_at: ctx.inspectedAt,
    summary: {
      evpn_supported: evpn.supported,
      evpn_count: evpn.rows.length,
      rpki_supported: rpki.supported,
      rpki_count: rpki.rows.length,
      degraded_rpki_count: findings.length,
    },
    findings,
    data: {
      evpn: {
        supported: evpn.supported,
        entries: redactSecrets(evpn.rows),
      },
      rpki: {
        supported: rpki.supported,
        entries: redactSecrets(rpki.rows),
      },
    },
  };
}

function evaluateDohSettings(dnsData: Record<string, unknown>): Record<string, unknown>[] {
  const dohUrl = readOptionalString(dnsData, 'use-doh-server');
  if (dohUrl === null) {
    return [];
  }
  const findings: Record<string, unknown>[] = [];
  if (!dohUrl.toLowerCase().startsWith('https://')) {
    findings.push({
      severity: 'HIGH',
      code: 'DOH_NON_HTTPS_URL',
      message: 'Configured use-doh-server does not use HTTPS scheme.',
    });
  }
  if (!parseRouterOsBool(dnsData['verify-doh-cert'])) {
    findings.push({
      severity: 'HIGH',
      code: 'DOH_CERT_VERIFICATION_DISABLED',
      message: 'DNS-over-HTTPS is enabled with verify-doh-cert=false (vulnerable to MITM).',
    });
  }
  if (parseRouterOsBool(dnsData['allow-remote-requests'])) {
    findings.push({
      severity: 'LOW',
      code: 'DOH_REMOTE_REQUESTS_ENABLED',
      message: 'allow-remote-requests=true with DoH; ensure WAN UDP/TCP 53 is firewalled.',
    });
  }
  return findings;
}

async function inspectDohDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const dnsRes = await getOptionalSingleton(ctx.client, 'ip/dns');
  if (!dnsRes.supported || dnsRes.data === null) {
    return buildUnsupportedResult(
      ctx,
      'doh',
      'RouterOS /ip/dns endpoint is not supported on this hardware or version.'
    );
  }
  const dohUrl = readOptionalString(dnsRes.data, 'use-doh-server');
  const verifyCert = parseRouterOsBool(dnsRes.data['verify-doh-cert']);
  const findings = evaluateDohSettings(dnsRes.data);
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'doh',
    inspected_at: ctx.inspectedAt,
    summary: {
      doh_enabled: dohUrl !== null,
      verify_doh_cert: verifyCert,
      allow_remote_requests: parseRouterOsBool(dnsRes.data['allow-remote-requests']),
      finding_count: findings.length,
    },
    findings,
    data: { dns: redactSecrets(dnsRes.data) },
  };
}

function evaluateVrfEntry(row: Record<string, unknown>): Record<string, unknown> | null {
  if (parseRouterOsBool(row.disabled)) {
    return null;
  }
  const name = resolveResourceName(row, 'name', '.id', 'unnamed-vrf');
  const ifaces = readOptionalString(row, 'interfaces');
  if (ifaces === null) {
    return {
      severity: 'MEDIUM',
      code: 'VRF_NO_INTERFACES',
      vrf: name,
      message: `Enabled VRF '${name}' has no member interfaces assigned.`,
    };
  }
  return null;
}

function isCustomOrphanTableName(
  name: string | null,
  vrfNames: ReadonlySet<string>
): name is string {
  return name !== null && name !== 'main' && !vrfNames.has(name);
}

function buildOrphanTableFinding(
  row: Record<string, unknown>,
  vrfNames: ReadonlySet<string>
): Record<string, unknown> | null {
  if (parseRouterOsBool(row.disabled) || parseRouterOsBool(row.dynamic)) {
    return null;
  }
  const name = readOptionalString(row, 'name');
  if (!isCustomOrphanTableName(name, vrfNames)) {
    return null;
  }
  return {
    severity: 'LOW',
    code: 'ROUTING_TABLE_UNREFERENCED_BY_VRF',
    table: name,
    message: `Custom routing table '${name}' is not referenced by an active VRF.`,
  };
}

function findOrphanCustomTables(
  tables: readonly Record<string, unknown>[],
  vrfNames: ReadonlySet<string>
): Record<string, unknown>[] {
  return tables
    .map((row) => buildOrphanTableFinding(row, vrfNames))
    .filter((item): item is Record<string, unknown> => item !== null);
}

async function inspectVrfDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const [vrfs, tables] = await Promise.all([
    printOptionalTable(ctx.client, 'ip/vrf'),
    printOptionalTable(ctx.client, 'routing/table'),
  ]);
  if (!vrfs.supported && !tables.supported) {
    return buildUnsupportedResult(
      ctx,
      'vrf',
      'RouterOS VRF and routing/table endpoints are not supported on this hardware or version.'
    );
  }
  const vrfNames = new Set(
    vrfs.rows.map((r) => readOptionalString(r, 'name')).filter((n): n is string => n !== null)
  );
  const vrfFindings = vrfs.rows
    .map(evaluateVrfEntry)
    .filter((item): item is Record<string, unknown> => item !== null);
  const findings = [...vrfFindings, ...findOrphanCustomTables(tables.rows, vrfNames)];
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'vrf',
    inspected_at: ctx.inspectedAt,
    summary: {
      vrf_supported: vrfs.supported,
      vrf_count: vrfs.rows.length,
      routing_table_count: tables.rows.length,
      finding_count: findings.length,
    },
    findings,
    data: {
      vrfs: { supported: vrfs.supported, entries: redactSecrets(vrfs.rows) },
      routing_tables: { supported: tables.supported, entries: redactSecrets(tables.rows) },
    },
  };
}

function hasSlaacWithoutDns(row: Record<string, unknown>): boolean {
  return (
    !parseRouterOsBool(row['managed-address-configuration']) &&
    !parseRouterOsBool(row['other-configuration']) &&
    !parseRouterOsBool(row['advertise-dns'])
  );
}

function evaluateIpv6NdEntry(row: Record<string, unknown>): Record<string, unknown>[] {
  if (parseRouterOsBool(row.disabled)) {
    return [];
  }
  const iface = resolveResourceName(row, 'interface', '.id', 'unknown');
  const findings: Record<string, unknown>[] = [];
  if (hasSlaacWithoutDns(row)) {
    findings.push({
      severity: 'MEDIUM',
      code: 'IPV6_ND_SLAAC_WITHOUT_DNS',
      interface: iface,
      message: `IPv6 ND on '${iface}' advertises SLAAC without RDNSS or DHCPv6 (managed/other/advertise-dns all false).`,
    });
  }
  if (readOptionalString(row, 'ra-lifetime') === 'none') {
    findings.push({
      severity: 'LOW',
      code: 'IPV6_ND_ZERO_RA_LIFETIME',
      interface: iface,
      message: `IPv6 ND on '${iface}' has ra-lifetime=none (router will not be used as default gateway).`,
    });
  }
  return findings;
}

function evaluateIpv6PrefixEntry(row: Record<string, unknown>): Record<string, unknown> | null {
  if (parseRouterOsBool(row.disabled)) {
    return null;
  }
  const prefix = resolveResourceName(row, 'prefix', '.id', 'unknown');
  if (parseRouterOsBool(row.autonomous) && !parseRouterOsBool(row['on-link'])) {
    return {
      severity: 'LOW',
      code: 'IPV6_PREFIX_AUTONOMOUS_OFFLINK',
      prefix,
      message: `IPv6 ND prefix '${prefix}' sets autonomous=true with on-link=false.`,
    };
  }
  return null;
}

async function inspectIpv6NdDomain(ctx: InspectionContext): Promise<ModernV7InspectionResult> {
  const [nd, prefixes] = await Promise.all([
    printOptionalTable(ctx.client, 'ipv6/nd'),
    printOptionalTable(ctx.client, 'ipv6/nd/prefix'),
  ]);
  if (!nd.supported && !prefixes.supported) {
    return buildUnsupportedResult(
      ctx,
      'ipv6_nd',
      'RouterOS IPv6 Neighbor Discovery endpoints are not supported on this hardware or version.'
    );
  }
  const ndFindings = nd.rows.flatMap(evaluateIpv6NdEntry);
  const prefixFindings = prefixes.rows
    .map(evaluateIpv6PrefixEntry)
    .filter((item): item is Record<string, unknown> => item !== null);
  const findings = [...ndFindings, ...prefixFindings];
  return {
    status: 'OK',
    router_id: ctx.routerId,
    domain: 'ipv6_nd',
    inspected_at: ctx.inspectedAt,
    summary: {
      nd_supported: nd.supported,
      nd_count: nd.rows.length,
      prefix_count: prefixes.rows.length,
      finding_count: findings.length,
    },
    findings,
    data: {
      nd: { supported: nd.supported, entries: redactSecrets(nd.rows) },
      prefixes: { supported: prefixes.supported, entries: redactSecrets(prefixes.rows) },
    },
  };
}

const DOMAIN_HANDLERS: Readonly<
  Record<ModernV7Domain, (ctx: InspectionContext) => Promise<ModernV7InspectionResult>>
> = {
  certificates: inspectCertificatesDomain,
  wireguard_vpn: inspectWireguardDomain,
  ipsec_ikev2: inspectIpsecDomain,
  containers: inspectContainersDomain,
  netwatch_v7: inspectNetwatchDomain,
  bgp_evpn_rpki: inspectBgpEvpnRpkiDomain,
  doh: inspectDohDomain,
  vrf: inspectVrfDomain,
  ipv6_nd: inspectIpv6NdDomain,
};

function resolveStaleSeconds(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw) || raw < 0) {
    return DEFAULT_STALE_HANDSHAKE_SECONDS;
  }
  return Math.trunc(raw);
}

export async function inspectModernRouterOsV7(
  client: MikrotikRestClient,
  routerId: string,
  domain: ModernV7Domain,
  options: ModernV7InspectOptions = {}
): Promise<ModernV7InspectionResult> {
  const nowMs =
    options.nowMs !== undefined && Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const ctx: InspectionContext = {
    client,
    routerId,
    nowMs,
    inspectedAt: new Date(nowMs).toISOString(),
    staleHandshakeSeconds: resolveStaleSeconds(options.staleHandshakeSeconds),
  };
  return DOMAIN_HANDLERS[domain](ctx);
}
