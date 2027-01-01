// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool } from '../../mikrotik/normalizers.js';
import {
  isEnabledOrAuto,
  isNonDynamicActive,
  makeFinding,
  mergeNonEmptyAttrs,
  probeActiveIpv6Firewall,
  readStr,
} from './helpers.js';
import type {
  CisAuditContext,
  CisDirectiveFinding,
  CisDirectiveMeta,
  CisRuleEvaluator,
} from './types.js';

async function evalCis301(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const smb = await ctx.client.get<Record<string, unknown>>('ip/smb');
  const on = isEnabledOrAuto(smb.enabled);
  return makeFinding(meta, on ? 'FAIL' : 'PASS', on ? 'SMB is enabled or auto.' : 'SMB disabled.', [
    smb,
  ]);
}

async function evalCis302(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const upnp = await ctx.client.get<Record<string, unknown>>('ip/upnp');
  const on = parseRouterOsBool(upnp.enabled);
  return makeFinding(meta, on ? 'FAIL' : 'PASS', on ? 'UPnP is enabled.' : 'UPnP disabled.', [
    upnp,
  ]);
}

async function evalCis303(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const [proxy, socks] = await Promise.all([
    ctx.client.get<Record<string, unknown>>('ip/proxy'),
    ctx.client.get<Record<string, unknown>>('ip/socks'),
  ]);
  const anyOn = parseRouterOsBool(proxy.enabled) || parseRouterOsBool(socks.enabled);
  return makeFinding(
    meta,
    anyOn ? 'FAIL' : 'PASS',
    anyOn ? 'Proxy or SOCKS enabled.' : 'Proxy and SOCKS disabled.',
    [{ proxy, socks }]
  );
}

const STRONG_WIFI_AUTH_TYPES = new Set([
  'wpa2-psk',
  'wpa3-psk',
  'wpa2-eap',
  'wpa3-eap',
  'wpa3-eap-192',
]);

function indexNamedRows(
  rows: readonly Record<string, unknown>[]
): Map<string, Record<string, unknown>> {
  const map = new Map<string, Record<string, unknown>>();
  for (const row of rows) {
    const name = readStr(row, 'name');
    if (name) {
      map.set(name, row);
    }
  }
  return map;
}

function prefixSecurityFields(sec: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!sec) {
    return {};
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(sec)) {
    const key = k.startsWith('security.') ? k : `security.${k}`;
    out[key] = v;
  }
  return out;
}

function resolveSecurityProfile(
  row: Record<string, unknown> | undefined,
  secProfiles: ReadonlyMap<string, Record<string, unknown>>
): Record<string, unknown> {
  const secName = row ? readStr(row, 'security') : '';
  return prefixSecurityFields(secProfiles.get(secName));
}

function resolveWifiSecurityRow(
  iface: Record<string, unknown>,
  configs: ReadonlyMap<string, Record<string, unknown>>,
  secProfiles: ReadonlyMap<string, Record<string, unknown>>
): Record<string, unknown> {
  const cfg = configs.get(readStr(iface, 'configuration'));
  const merged: Record<string, unknown> = {};
  mergeNonEmptyAttrs(merged, resolveSecurityProfile(cfg, secProfiles));
  mergeNonEmptyAttrs(merged, cfg);
  mergeNonEmptyAttrs(merged, resolveSecurityProfile(iface, secProfiles));
  mergeNonEmptyAttrs(merged, iface);
  return merged;
}

function extractOptionalArray(res: {
  readonly supported: boolean;
  readonly data?: unknown;
}): readonly Record<string, unknown>[] {
  return res.supported && Array.isArray(res.data) ? (res.data as Record<string, unknown>[]) : [];
}

async function fetchActiveWifiInterfaces(
  ctx: CisAuditContext
): Promise<readonly Record<string, unknown>[] | null> {
  const [wifi, cfgRes, secRes] = await Promise.all([
    ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi'),
    ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi/configuration'),
    ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi/security'),
  ]);
  const wifiRows = extractOptionalArray(wifi);
  if (wifiRows.length === 0) {
    return fetchLegacyWirelessInterfaces(ctx);
  }
  const configs = indexNamedRows(extractOptionalArray(cfgRes));
  const secs = indexNamedRows(extractOptionalArray(secRes));
  const active = wifiRows
    .filter((w) => !parseRouterOsBool(w.disabled))
    .map((w) => resolveWifiSecurityRow(w, configs, secs));
  return active.length > 0 ? active : null;
}

async function fetchLegacyWirelessInterfaces(
  ctx: CisAuditContext
): Promise<readonly Record<string, unknown>[] | null> {
  const [wl, profiles] = await Promise.all([
    ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wireless'),
    ctx.client.getHardwareOptional<Record<string, unknown>[]>(
      'interface/wireless/security-profiles'
    ),
  ]);
  const wlRows = extractOptionalArray(wl);
  if (wlRows.length === 0) {
    return null;
  }
  const profMap = indexNamedRows(extractOptionalArray(profiles));
  const active = wlRows
    .filter((w) => !parseRouterOsBool(w.disabled))
    .map((w) => mapLegacyWirelessRow(w, profMap.get(readStr(w, 'security-profile') || 'default')));
  return active.length > 0 ? active : null;
}

function readOptionalProfileStr(profile: Record<string, unknown> | undefined, key: string): string {
  return profile ? readStr(profile, key) : '';
}

function mapLegacyWirelessRow(
  iface: Record<string, unknown>,
  profile: Record<string, unknown> | undefined
): Record<string, unknown> {
  const wpsMode = readStr(iface, 'wps-mode') || 'push-button';
  return {
    ...iface,
    'security.mode': readOptionalProfileStr(profile, 'mode'),
    'security.unicast-ciphers': readOptionalProfileStr(profile, 'unicast-ciphers'),
    'security.group-ciphers': readOptionalProfileStr(profile, 'group-ciphers'),
    'security.authentication-types': readOptionalProfileStr(profile, 'authentication-types'),
    'security.wps': wpsMode === 'disabled' ? 'disable' : wpsMode,
    'security.management-protection': readOptionalProfileStr(profile, 'management-protection'),
    'security.ft': 'false',
  };
}

function hasInsecureLegacyModeOrCipher(row: Record<string, unknown>): boolean {
  const mode = readStr(row, 'security.mode').toLowerCase();
  if (mode !== '' && mode !== 'dynamic-keys') {
    return true;
  }
  const ciphers = [
    readStr(row, 'security.unicast-ciphers'),
    readStr(row, 'security.group-ciphers'),
    readStr(row, 'security.encryption'),
    readStr(row, 'encryption'),
  ].join(' ');
  return ciphers.toLowerCase().includes('tkip');
}

function isWifiStrongAuthAndNoWps(row: Record<string, unknown>): boolean {
  if (hasInsecureLegacyModeOrCipher(row)) {
    return false;
  }
  const tokens = readStr(row, 'security.authentication-types')
    .toLowerCase()
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  const strongOnly = tokens.length > 0 && tokens.every((t) => STRONG_WIFI_AUTH_TYPES.has(t));
  const wps = readStr(row, 'security.wps').toLowerCase();
  const wpsDisabled = wps === 'disable' || wps === 'disabled';
  return strongOnly && wpsDisabled;
}

async function evalCis304(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const active = await fetchActiveWifiInterfaces(ctx);
  if (active === null) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No Wi-Fi hardware/interfaces present.');
  }
  const weak = active.filter((w) => !isWifiStrongAuthAndNoWps(w));
  if (weak.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Active Wi-Fi interface lacks strict WPA2/WPA3-only auth or leaves WPS enabled.',
      weak
    );
  }
  return makeFinding(meta, 'PASS', 'Active Wi-Fi interfaces enforce WPA3/WPA2 with WPS disabled.');
}

function isWifiMgmtProtected(row: Record<string, unknown>): boolean {
  const mgmt = readStr(row, 'security.management-protection').toLowerCase();
  const ft = parseRouterOsBool(row['security.ft']);
  return (mgmt === 'required' || mgmt === 'allowed') && !ft;
}

async function evalCis305(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const active = await fetchActiveWifiInterfaces(ctx);
  if (active === null) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No Wi-Fi hardware/interfaces present.');
  }
  const weak = active.filter((w) => !isWifiMgmtProtected(w));
  if (weak.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Wi-Fi interface missing management-protection or enables FT/PMKID caching.',
      weak
    );
  }
  return makeFinding(meta, 'PASS', 'Wi-Fi management protection enabled and FT caching disabled.');
}

async function evalCis306(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const poe =
    await ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/ethernet/poe');
  if (!poe.supported || !Array.isArray(poe.data) || poe.data.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No PoE-out ports supported on this hardware.');
  }
  const forced = poe.data.filter((p) => readStr(p, 'poe-out').toLowerCase() === 'forced-on');
  if (forced.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${forced.length} PoE port(s) configured with unsafe forced-on mode.`,
      forced
    );
  }
  return makeFinding(meta, 'PASS', 'No PoE ports use unsafe forced-on mode.');
}

async function evalCis307(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const bridges = await ctx.client.print<Record<string, unknown>>('interface/bridge');
  const active = bridges.filter((b) => !parseRouterOsBool(b.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active L2 bridges configured.');
  }
  const bad = active.filter((b) => !parseRouterOsBool(b['vlan-filtering']));
  if (bad.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${bad.length} active bridge(s) lack vlan-filtering=yes.`,
      bad
    );
  }
  return makeFinding(meta, 'PASS', 'All active L2 bridges enforce vlan-filtering=yes.');
}

async function evalCis308(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const bridges = await ctx.client.print<Record<string, unknown>>('interface/bridge');
  const active = bridges.filter((b) => !parseRouterOsBool(b.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active L2 bridges configured.');
  }
  const bad = active.filter((b) => !parseRouterOsBool(b['dhcp-snooping']));
  if (bad.length > 0) {
    return makeFinding(meta, 'FAIL', `${bad.length} active bridge(s) lack dhcp-snooping=yes.`, bad);
  }
  return makeFinding(meta, 'PASS', 'All active bridges enable dhcp-snooping=yes.');
}

async function evalCis309(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const eths = await ctx.client.print<Record<string, unknown>>('interface/ethernet');
  const unusedEnabled = eths.filter(
    (e) => !parseRouterOsBool(e.running) && !parseRouterOsBool(e.disabled)
  );
  if (unusedEnabled.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unusedEnabled.length} non-running Ethernet port(s) remain administratively enabled.`,
      unusedEnabled
    );
  }
  return makeFinding(meta, 'PASS', 'All unused Ethernet ports are administratively disabled.');
}

function hasExactInvalidConnState(rule: Record<string, unknown>): boolean {
  return readStr(rule, 'connection-state')
    .toLowerCase()
    .split(',')
    .map((token) => token.trim())
    .includes('invalid');
}

const FORWARD_SCOPE_KEYS: readonly string[] = [
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'in-interface',
  'in-interface-list',
  'out-interface',
  'out-interface-list',
  'protocol',
  'dst-port',
  'src-port',
  'packet-mark',
  'limit',
  'src-mac-address',
  'time',
];

function hasNoForwardTrafficScope(rule: Record<string, unknown>): boolean {
  return FORWARD_SCOPE_KEYS.every((key) => readStr(rule, key) === '');
}

function isActiveForwardAction(rule: Record<string, unknown>, action: string): boolean {
  return (
    isNonDynamicActive(rule) &&
    readStr(rule, 'chain') === 'forward' &&
    readStr(rule, 'action') === action
  );
}

function isForwardInvalidDrop(rule: Record<string, unknown>): boolean {
  return (
    isActiveForwardAction(rule, 'drop') &&
    hasExactInvalidConnState(rule) &&
    hasNoForwardTrafficScope(rule)
  );
}

function acceptsInvalidConnState(rule: Record<string, unknown>): boolean {
  return readStr(rule, 'connection-state') === '' || hasExactInvalidConnState(rule);
}

function isShadowingForwardAccept(rule: Record<string, unknown>): boolean {
  return (
    isActiveForwardAction(rule, 'accept') &&
    hasNoForwardTrafficScope(rule) &&
    acceptsInvalidConnState(rule)
  );
}

function isForwardDropShadowed(dropIdx: number, acceptAllIdx: number): boolean {
  return dropIdx !== -1 && acceptAllIdx !== -1 && acceptAllIdx < dropIdx;
}

function buildCis310FailEvidence(
  rules: readonly Record<string, unknown>[],
  dropIdx: number
): Record<string, unknown>[] {
  if (dropIdx !== -1) {
    return [];
  }
  const firstForwardAccept = rules.find((rule) => isActiveForwardAction(rule, 'accept'));
  return firstForwardAccept ? [firstForwardAccept] : [];
}

function evaluateForwardInvalidRules(rules: readonly Record<string, unknown>[]) {
  const dropIdx = rules.findIndex(isForwardInvalidDrop);
  const acceptAllIdx = rules.findIndex(isShadowingForwardAccept);
  const shadowed = isForwardDropShadowed(dropIdx, acceptAllIdx);
  return {
    ok: dropIdx !== -1 && !shadowed,
    shadowed,
    dropIdx,
    evidence:
      dropIdx !== -1 && !shadowed ? [rules[dropIdx]!] : buildCis310FailEvidence(rules, dropIdx),
  };
}

function finalizeCis310WithIpv6(
  meta: CisDirectiveMeta,
  v4Evidence: readonly Record<string, unknown>[],
  ipv6Rules: readonly Record<string, unknown>[]
): CisDirectiveFinding {
  const v6 = evaluateForwardInvalidRules(ipv6Rules);
  if (v6.ok) {
    return makeFinding(
      meta,
      'PASS',
      'Non-dynamic IPv4 and IPv6 forward chain invalid packet drop rules present.',
      [...v4Evidence, ...v6.evidence]
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    v6.shadowed
      ? 'IPv6 forward invalid drop rule is shadowed by an earlier unscoped accept rule.'
      : 'Missing non-dynamic IPv6 forward chain rule dropping connection-state=invalid.',
    v6.evidence
  );
}

async function evalCis310(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const rules = await ctx.client.print<Record<string, unknown>>('ip/firewall/filter');
  const v4 = evaluateForwardInvalidRules(rules);
  if (!v4.ok) {
    return makeFinding(
      meta,
      'FAIL',
      v4.shadowed
        ? 'Forward invalid drop rule is shadowed by an earlier unscoped accept rule.'
        : 'Missing non-dynamic forward chain rule dropping connection-state=invalid.',
      v4.evidence
    );
  }
  const ipv6 = await probeActiveIpv6Firewall(ctx.client);
  if (!ipv6.active) {
    return makeFinding(
      meta,
      'PASS',
      'Non-dynamic forward chain invalid packet drop rule present.',
      v4.evidence
    );
  }
  return finalizeCis310WithIpv6(meta, v4.evidence, ipv6.rules);
}

export const CORP_RULE_EVALUATORS: Readonly<Record<string, CisRuleEvaluator>> = {
  'CIS-3.01': evalCis301,
  'CIS-3.02': evalCis302,
  'CIS-3.03': evalCis303,
  'CIS-3.04': evalCis304,
  'CIS-3.05': evalCis305,
  'CIS-3.06': evalCis306,
  'CIS-3.07': evalCis307,
  'CIS-3.08': evalCis308,
  'CIS-3.09': evalCis309,
  'CIS-3.10': evalCis310,
};
