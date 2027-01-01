// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import { isValidNonLoopbackSyslogTarget } from '../changeBlueprints.js';
import {
  hasNonEmptyRestriction,
  isEnabledOrAuto,
  isNonDynamicActive,
  makeFinding,
  probeActiveIpv6Firewall,
  readStr,
} from './helpers.js';
import type {
  CisAuditContext,
  CisDirectiveFinding,
  CisDirectiveMeta,
  CisRuleEvaluator,
} from './types.js';

const CLEARTEXT_SERVICES = new Set(['telnet', 'ftp', 'www', 'api']);
const TLS_SERVICES = new Set(['www-ssl', 'api-ssl']);

async function evalCis101(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const users = await ctx.client.print<Record<string, unknown>>('user');
  const activeAdmin = users.find(
    (u) => readStr(u, 'name') === 'admin' && !parseRouterOsBool(u.disabled)
  );
  if (activeAdmin) {
    return makeFinding(meta, 'FAIL', 'Default user "admin" is still enabled.', [activeAdmin]);
  }
  return makeFinding(meta, 'PASS', 'Default admin user is disabled or removed.');
}

async function evalCis102(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const users = await ctx.client.print<Record<string, unknown>>('user');
  const active = users.filter((u) => !parseRouterOsBool(u.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'FAIL', 'No active local users found (fail-closed).');
  }
  const unrestricted = active.filter((u) => !hasNonEmptyRestriction(u.address));
  if (unrestricted.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unrestricted.length} active user(s) lack source CIDR restriction.`,
      unrestricted
    );
  }
  return makeFinding(meta, 'PASS', 'All active users have source CIDR restrictions.');
}

async function evalCis103(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const settings = await ctx.client.get<Record<string, unknown>>('user/settings');
  const minLen = parseRouterOsNumber(settings['minimum-password-length']) ?? 0;
  const minCat = parseRouterOsNumber(settings['minimum-categories']) ?? 0;
  if (minLen >= 12 && minCat >= 3) {
    return makeFinding(
      meta,
      'PASS',
      `Password policy enforced (minLen=${minLen}, categories=${minCat}).`,
      [settings]
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    `Weak password policy (minLen=${minLen}, categories=${minCat}).`,
    [settings]
  );
}

async function evalCis104(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const services = await ctx.client.print<Record<string, unknown>>('ip/service');
  const exposed = services.filter(
    (s) => CLEARTEXT_SERVICES.has(readStr(s, 'name')) && isNonDynamicActive(s)
  );
  if (exposed.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `Insecure cleartext service(s) enabled: ${exposed.map((s) => readStr(s, 'name')).join(', ')}.`,
      exposed
    );
  }
  return makeFinding(meta, 'PASS', 'All cleartext management services are disabled.');
}

const STRONG_TLS_VERSIONS = new Set(['only-1.2', 'only-1.3', 'only-1.2-or-later']);
const MIN_IMPLIED_RSA_BITS = 528;

function hasWeakTlsVersion(svc: Record<string, unknown>): boolean {
  const tlsVer = readStr(svc, 'tls-version').toLowerCase();
  return !STRONG_TLS_VERSIONS.has(tlsVer);
}

function isWeakRsaCert(cert: Record<string, unknown>): boolean {
  const keyType = readStr(cert, 'key-type').toLowerCase();
  const keySize = parseRouterOsNumber(cert['key-size']);
  if (keySize === null || keySize >= 2048) {
    return false;
  }
  return keyType === 'rsa' || (keyType === '' && keySize >= MIN_IMPLIED_RSA_BITS);
}

function isCertificateUnhealthy(cert: Record<string, unknown> | undefined): boolean {
  if (!cert) {
    return true;
  }
  return parseRouterOsBool(cert.expired) || parseRouterOsBool(cert.revoked) || isWeakRsaCert(cert);
}

function indexCertificatesByName(
  rows: readonly Record<string, unknown>[]
): Map<string, Record<string, unknown>> {
  const map = new Map<string, Record<string, unknown>>();
  for (const row of rows) {
    const name = readStr(row, 'name');
    if (name.length > 0) {
      map.set(name, row);
    }
  }
  return map;
}

function isTlsServiceMisconfigured(
  svc: Record<string, unknown>,
  certsByName: ReadonlyMap<string, Record<string, unknown>>
): boolean {
  const certName = readStr(svc, 'certificate');
  if (certName === '' || certName === 'none' || hasWeakTlsVersion(svc)) {
    return true;
  }
  return isCertificateUnhealthy(certsByName.get(certName));
}

async function fetchCertIndexForCis105(
  ctx: CisAuditContext
): Promise<Map<string, Record<string, unknown>>> {
  const rows = await ctx.client.print<Record<string, unknown>>('certificate', {
    proplist: ['.id', 'name', 'expired', 'revoked', 'key-type', 'key-size'],
  });
  return indexCertificatesByName(rows);
}

async function evalCis105(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const services = await ctx.client.print<Record<string, unknown>>('ip/service');
  const activeTls = services.filter(
    (s) => TLS_SERVICES.has(readStr(s, 'name')) && isNonDynamicActive(s)
  );
  if (activeTls.length === 0) {
    return makeFinding(
      meta,
      'NOT_APPLICABLE',
      'No active TLS management services (www-ssl/api-ssl) enabled.',
      activeTls
    );
  }
  const certsByName = await fetchCertIndexForCis105(ctx);
  const bad = activeTls.filter((s) => isTlsServiceMisconfigured(s, certsByName));
  if (bad.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Encrypted management service missing valid/healthy TLS certificate or allows weak TLS version.',
      bad
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'Active TLS management services enforce healthy certificates and modern TLS.',
    activeTls
  );
}

function isServiceRestricted(svc: Record<string, unknown>, atLeast724: boolean): boolean {
  const hasAddress = hasNonEmptyRestriction(svc.address);
  if (!atLeast724) {
    return hasAddress;
  }
  return hasAddress || hasNonEmptyRestriction(svc['available-from']);
}

async function evalCis106(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const services = await ctx.client.print<Record<string, unknown>>('ip/service');
  const active = services.filter(isNonDynamicActive);
  const unrestricted = active.filter((s) => !isServiceRestricted(s, ctx.isAtLeast724));
  if (unrestricted.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unrestricted.length} active management service(s) lack IP restriction.`,
      unrestricted
    );
  }
  return makeFinding(meta, 'PASS', 'All active management services restrict source addresses.');
}

function isSshForwardingDisabled(ssh: Record<string, unknown>): boolean {
  const forwarding = readStr(ssh, 'forwarding-enabled').toLowerCase();
  return forwarding === '' || forwarding === 'no' || forwarding === 'false';
}

async function evalCis107(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const ssh = await ctx.client.get<Record<string, unknown>>('ip/ssh');
  const strongCrypto = parseRouterOsBool(ssh['strong-crypto']);
  const noneCrypto = parseRouterOsBool(ssh['allow-none-crypto']);
  if (strongCrypto && !noneCrypto && isSshForwardingDisabled(ssh)) {
    return makeFinding(meta, 'PASS', 'SSH strong-crypto enabled and forwarding disabled.', [ssh]);
  }
  return makeFinding(
    meta,
    'FAIL',
    'SSH is missing strong-crypto, allows none-crypto, or allows forwarding.',
    [ssh]
  );
}

function isInterfaceListRestricted(listName: string): boolean {
  const lower = listName.toLowerCase();
  return lower !== '' && lower !== 'all';
}

async function evalCis108(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const [macSrv, macWinbox, macPing] = await Promise.all([
    ctx.client.get<Record<string, unknown>>('tool/mac-server'),
    ctx.client.get<Record<string, unknown>>('tool/mac-server/mac-winbox'),
    ctx.client.get<Record<string, unknown>>('tool/mac-server/ping'),
  ]);
  const ok =
    isInterfaceListRestricted(readStr(macSrv, 'allowed-interface-list')) &&
    isInterfaceListRestricted(readStr(macWinbox, 'allowed-interface-list')) &&
    !parseRouterOsBool(macPing.enabled);
  const ev = [{ mac_server: macSrv, mac_winbox: macWinbox, mac_ping: macPing }];
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? 'MAC-Server triple probe restricted.' : 'MAC-Server or MAC-Ping unrestricted.',
    ev
  );
}

async function evalCis109(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const disc = await ctx.client.get<Record<string, unknown>>('ip/neighbor/discovery-settings');
  const list = readStr(disc, 'discover-interface-list');
  const ok = isInterfaceListRestricted(list);
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? `Neighbor discovery restricted to ${list}.` : 'Neighbor discovery unrestricted.',
    [disc]
  );
}

async function evalCis110(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const bw = await ctx.client.get<Record<string, unknown>>('tool/bandwidth-server');
  const enabled = parseRouterOsBool(bw.enabled);
  return makeFinding(
    meta,
    enabled ? 'FAIL' : 'PASS',
    enabled ? 'Bandwidth-test server is enabled.' : 'Bandwidth-test server disabled.',
    [bw]
  );
}

async function evalCis111(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const dns = await ctx.client.get<Record<string, unknown>>('ip/dns');
  const remote = parseRouterOsBool(dns['allow-remote-requests']);
  return makeFinding(
    meta,
    remote ? 'FAIL' : 'PASS',
    remote ? 'DNS allow-remote-requests is enabled.' : 'DNS remote requests disabled.',
    [dns]
  );
}

async function evalCis112(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const cloud = await ctx.client.get<Record<string, unknown>>('ip/cloud');
  const ddns = isEnabledOrAuto(cloud['ddns-enabled']);
  return makeFinding(
    meta,
    ddns ? 'FAIL' : 'PASS',
    ddns ? 'IP Cloud DDNS is enabled or auto.' : 'IP Cloud DDNS disabled.',
    [cloud]
  );
}

async function evalCis113(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  if (ctx.isChr) {
    return makeFinding(meta, 'EXEMPT_CHR', 'Automatic CHR/x86 exemption for protected-routerboot.');
  }
  const settings = await ctx.client.getHardwareOptional<Record<string, unknown>>(
    'system/routerboard/settings'
  );
  if (!settings.supported) {
    return makeFinding(
      meta,
      'EXEMPT_CHR',
      'RouterBOARD settings unavailable on virtual/non-RB platform.'
    );
  }
  const enabled = readStr(settings.data, 'protected-routerboot').toLowerCase() === 'enabled';
  return makeFinding(
    meta,
    enabled ? 'PASS' : 'FAIL',
    enabled ? 'protected-routerboot enabled.' : 'protected-routerboot disabled.',
    [settings.data]
  );
}

async function evalCis114(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const ntp = await ctx.client.get<Record<string, unknown>>('system/ntp/client');
  const enabled = parseRouterOsBool(ntp.enabled);
  const synced = readStr(ntp, 'status').toLowerCase() === 'synchronized';
  const ok = enabled && synced;
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? 'NTP client enabled and synchronized.' : 'NTP client disabled or unsynchronized.',
    [ntp]
  );
}

const SECURITY_SYSLOG_TOPICS: ReadonlySet<string> = new Set([
  'critical',
  'error',
  'account',
  'system',
]);

const SYSLOG_SEVERITY_TOPICS: ReadonlySet<string> = new Set([
  'critical',
  'error',
  'warning',
  'info',
  'debug',
]);

const NEGATED_SECURITY_TOPICS: ReadonlySet<string> = new Set([
  '!critical',
  '!error',
  '!account',
  '!system',
]);

function extractRuleTopicTokens(rule: Record<string, unknown>): string[] {
  const raw = rule.topics;
  const list = Array.isArray(raw) ? raw.map(String) : readStr(rule, 'topics').split(',');
  return list.map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0);
}

function hasMutuallyExclusiveSeverities(tokens: readonly string[]): boolean {
  const severities = new Set(tokens.filter((tok) => SYSLOG_SEVERITY_TOPICS.has(tok)));
  return severities.size > 1;
}

function isDebugOnlySecurityRule(tokens: readonly string[]): boolean {
  return tokens.includes('debug');
}

function hasSecuritySyslogTopics(rule: Record<string, unknown>): boolean {
  const tokens = extractRuleTopicTokens(rule);
  if (tokens.some((tok) => NEGATED_SECURITY_TOPICS.has(tok))) {
    return false;
  }
  if (hasMutuallyExclusiveSeverities(tokens) || isDebugOnlySecurityRule(tokens)) {
    return false;
  }
  return tokens.some((tok) => SECURITY_SYSLOG_TOPICS.has(tok));
}

function hasConfiguredRemoteSyslog(action: Record<string, unknown>): boolean {
  if (!isNonDynamicActive(action) || readStr(action, 'target') !== 'remote') {
    return false;
  }
  return isValidNonLoopbackSyslogTarget(readStr(action, 'remote'));
}

function isActiveSecuritySyslogRule(
  rule: Record<string, unknown>,
  remoteNames: ReadonlySet<string>
): boolean {
  return (
    isNonDynamicActive(rule) &&
    remoteNames.has(readStr(rule, 'action')) &&
    hasSecuritySyslogTopics(rule)
  );
}

async function evalCis115(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const [actions, rules] = await Promise.all([
    ctx.client.print<Record<string, unknown>>('system/logging/action'),
    ctx.client.print<Record<string, unknown>>('system/logging'),
  ]);
  const remotes = actions.filter(hasConfiguredRemoteSyslog);
  const remoteNames = new Set(remotes.map((a) => readStr(a, 'name')).filter(Boolean));
  const activeRules = rules.filter((r) => isActiveSecuritySyslogRule(r, remoteNames));
  if (remotes.length === 0) {
    return makeFinding(
      meta,
      'FAIL',
      'No valid non-loopback remote syslog target configured.',
      actions
    );
  }
  if (activeRules.length === 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Remote syslog action exists but no active /system/logging rule sends critical/error/account logs to it.',
      actions
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'Remote syslog target configured and bound to security logging rule(s).',
    [...remotes, ...activeRules]
  );
}

function hasNoAddressOrPortScope(rule: Record<string, unknown>): boolean {
  return (
    readStr(rule, 'src-address') === '' &&
    readStr(rule, 'src-address-list') === '' &&
    readStr(rule, 'dst-address') === '' &&
    readStr(rule, 'dst-address-list') === ''
  );
}

function hasNoInterfaceScope(rule: Record<string, unknown>): boolean {
  return (
    readStr(rule, 'in-interface') === '' &&
    readStr(rule, 'in-interface-list') === '' &&
    readStr(rule, 'out-interface') === '' &&
    readStr(rule, 'out-interface-list') === ''
  );
}

function hasNoExtraMatcherScope(rule: Record<string, unknown>): boolean {
  return (
    readStr(rule, 'src-port') === '' &&
    readStr(rule, 'packet-mark') === '' &&
    readStr(rule, 'limit') === '' &&
    readStr(rule, 'src-mac-address') === '' &&
    readStr(rule, 'time') === ''
  );
}

function hasNoProtoOrInterfaceScope(rule: Record<string, unknown>): boolean {
  return (
    readStr(rule, 'protocol') === '' &&
    readStr(rule, 'connection-state') === '' &&
    readStr(rule, 'dst-port') === '' &&
    hasNoInterfaceScope(rule) &&
    hasNoExtraMatcherScope(rule)
  );
}

function isUnscopedInputRule(rule: Record<string, unknown>, action: string): boolean {
  return (
    isNonDynamicActive(rule) &&
    readStr(rule, 'chain') === 'input' &&
    readStr(rule, 'action') === action &&
    hasNoAddressOrPortScope(rule) &&
    hasNoProtoOrInterfaceScope(rule)
  );
}

function isDropShadowedByAccept(dropIdx: number, acceptAllIdx: number): boolean {
  return dropIdx !== -1 && acceptAllIdx !== -1 && acceptAllIdx < dropIdx;
}

function evaluateInputDropRules(rules: readonly Record<string, unknown>[]): {
  readonly ok: boolean;
  readonly shadowed: boolean;
  readonly evidence: Record<string, unknown>[];
} {
  const dropIdx = rules.findIndex((r) => isUnscopedInputRule(r, 'drop'));
  const acceptAllIdx = rules.findIndex((r) => isUnscopedInputRule(r, 'accept'));
  const shadowed = isDropShadowedByAccept(dropIdx, acceptAllIdx);
  return {
    ok: dropIdx !== -1 && !shadowed,
    shadowed,
    evidence: dropIdx !== -1 && !shadowed ? [rules[dropIdx]!] : [],
  };
}

function finalizeCis116WithIpv6(
  meta: CisDirectiveMeta,
  v4Evidence: readonly Record<string, unknown>[],
  ipv6Rules: readonly Record<string, unknown>[]
): CisDirectiveFinding {
  const v6 = evaluateInputDropRules(ipv6Rules);
  if (v6.ok) {
    return makeFinding(
      meta,
      'PASS',
      'Explicit non-dynamic IPv4 and IPv6 default input drop rules present.',
      [...v4Evidence, ...v6.evidence]
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    v6.shadowed
      ? 'IPv6 input default drop rule is shadowed by an earlier unscoped accept rule.'
      : 'Missing explicit non-dynamic IPv6 default drop rule in input chain.'
  );
}

async function evalCis116(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const rules = await ctx.client.print<Record<string, unknown>>('ip/firewall/filter');
  const v4 = evaluateInputDropRules(rules);
  if (!v4.ok) {
    return makeFinding(
      meta,
      'FAIL',
      v4.shadowed
        ? 'Input default drop rule is shadowed by an earlier unscoped accept rule.'
        : 'Missing explicit non-dynamic default drop rule in input chain.'
    );
  }
  const ipv6 = await probeActiveIpv6Firewall(ctx.client);
  if (!ipv6.active) {
    return makeFinding(
      meta,
      'PASS',
      'Explicit non-dynamic default input drop rule present.',
      v4.evidence
    );
  }
  return finalizeCis116WithIpv6(meta, v4.evidence, ipv6.rules);
}

export const BASE_RULE_EVALUATORS: Readonly<Record<string, CisRuleEvaluator>> = {
  'CIS-1.01': evalCis101,
  'CIS-1.02': evalCis102,
  'CIS-1.03': evalCis103,
  'CIS-1.04': evalCis104,
  'CIS-1.05': evalCis105,
  'CIS-1.06': evalCis106,
  'CIS-1.07': evalCis107,
  'CIS-1.08': evalCis108,
  'CIS-1.09': evalCis109,
  'CIS-1.10': evalCis110,
  'CIS-1.11': evalCis111,
  'CIS-1.12': evalCis112,
  'CIS-1.13': evalCis113,
  'CIS-1.14': evalCis114,
  'CIS-1.15': evalCis115,
  'CIS-1.16': evalCis116,
};
