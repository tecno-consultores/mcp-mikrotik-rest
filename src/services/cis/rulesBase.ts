// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
import {
  hasNonEmptyRestriction,
  isEnabledOrAuto,
  isNonDynamicActive,
  makeFinding,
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
  const unrestricted = active.filter((u) => !hasNonEmptyRestriction(u.address));
  if (active.length === 0 || unrestricted.length > 0) {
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

function hasWeakTlsVersion(svc: Record<string, unknown>): boolean {
  if (!Object.hasOwn(svc, 'tls-version')) {
    return false;
  }
  const tlsVer = readStr(svc, 'tls-version').toLowerCase();
  return tlsVer === '' || !STRONG_TLS_VERSIONS.has(tlsVer);
}

function isTlsServiceMisconfigured(svc: Record<string, unknown>): boolean {
  const cert = readStr(svc, 'certificate');
  return cert === '' || cert === 'none' || hasWeakTlsVersion(svc);
}

async function evalCis105(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const services = await ctx.client.print<Record<string, unknown>>('ip/service');
  const activeTls = services.filter(
    (s) => TLS_SERVICES.has(readStr(s, 'name')) && isNonDynamicActive(s)
  );
  const bad = activeTls.filter(isTlsServiceMisconfigured);
  if (bad.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Encrypted management service missing valid TLS certificate or allows weak TLS version.',
      bad
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'Active TLS management services enforce certificates and modern TLS.',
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

async function evalCis107(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const ssh = await ctx.client.get<Record<string, unknown>>('ip/ssh');
  const strongCrypto = parseRouterOsBool(ssh['strong-crypto']);
  const forwarding = readStr(ssh, 'forwarding-enabled').toLowerCase();
  if (strongCrypto && (forwarding === '' || forwarding === 'no' || forwarding === 'false')) {
    return makeFinding(meta, 'PASS', 'SSH strong-crypto enabled and forwarding disabled.', [ssh]);
  }
  return makeFinding(meta, 'FAIL', 'SSH is missing strong-crypto or allows forwarding.', [ssh]);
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

function hasConfiguredRemoteSyslog(action: Record<string, unknown>): boolean {
  if (readStr(action, 'target') !== 'remote') {
    return false;
  }
  const remote = readStr(action, 'remote');
  return remote !== '' && remote !== '0.0.0.0' && remote !== '::';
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
  const activeRules = rules.filter(
    (r) => !parseRouterOsBool(r.disabled) && remoteNames.has(readStr(r, 'action'))
  );
  if (remotes.length === 0) {
    return makeFinding(meta, 'FAIL', 'No remote syslog target configured.');
  }
  if (activeRules.length === 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Remote syslog action exists but no active /system/logging rule sends logs to it.',
      remotes
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'Remote syslog target configured and bound to logging rule(s).',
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

function hasNoProtoOrInterfaceScope(rule: Record<string, unknown>): boolean {
  return (
    readStr(rule, 'protocol') === '' &&
    readStr(rule, 'connection-state') === '' &&
    readStr(rule, 'dst-port') === '' &&
    readStr(rule, 'in-interface') === ''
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
  return acceptAllIdx !== -1 && (dropIdx === -1 || acceptAllIdx < dropIdx);
}

async function evalCis116(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const rules = await ctx.client.print<Record<string, unknown>>('ip/firewall/filter');
  const dropIdx = rules.findIndex((r) => isUnscopedInputRule(r, 'drop'));
  const acceptAllIdx = rules.findIndex(
    (r) => isUnscopedInputRule(r, 'accept') && readStr(r, 'in-interface-list') === ''
  );
  const shadowed = isDropShadowedByAccept(dropIdx, acceptAllIdx);
  if (dropIdx !== -1 && !shadowed) {
    return makeFinding(meta, 'PASS', 'Explicit non-dynamic default input drop rule present.', [
      rules[dropIdx]!,
    ]);
  }
  return makeFinding(
    meta,
    'FAIL',
    shadowed
      ? 'Input default drop rule is shadowed by an earlier unscoped accept rule.'
      : 'Missing explicit non-dynamic default drop rule in input chain.'
  );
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
