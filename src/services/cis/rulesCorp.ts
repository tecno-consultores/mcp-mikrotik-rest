// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool } from '../../mikrotik/normalizers.js';
import { isNonDynamicActive, makeFinding, readStr } from './helpers.js';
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
  const on = parseRouterOsBool(smb.enabled);
  return makeFinding(meta, on ? 'FAIL' : 'PASS', on ? 'SMB is enabled.' : 'SMB disabled.', [smb]);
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

function isWifiStrongAuthAndNoWps(row: Record<string, unknown>): boolean {
  const auth = readStr(row, 'security.authentication-types').toLowerCase();
  const wps = readStr(row, 'security.wps').toLowerCase();
  const strongAuth = auth.includes('wpa3') || auth.includes('wpa2-psk');
  return strongAuth && (wps === '' || wps === 'disable' || wps === 'disabled');
}

async function evalCis304(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const wifi = await ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi');
  if (!wifi.supported || !Array.isArray(wifi.data) || wifi.data.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No Wi-Fi hardware/interfaces present.');
  }
  const active = wifi.data.filter((w) => !parseRouterOsBool(w.disabled));
  const weak = active.filter((w) => !isWifiStrongAuthAndNoWps(w));
  if (weak.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Active Wi-Fi interface lacks WPA3/WPA2 or leaves WPS enabled.',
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
  const wifi = await ctx.client.getHardwareOptional<Record<string, unknown>[]>('interface/wifi');
  if (!wifi.supported || !Array.isArray(wifi.data) || wifi.data.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No Wi-Fi hardware/interfaces present.');
  }
  const active = wifi.data.filter((w) => !parseRouterOsBool(w.disabled));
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

function isForwardInvalidDrop(rule: Record<string, unknown>): boolean {
  return (
    isNonDynamicActive(rule) &&
    readStr(rule, 'chain') === 'forward' &&
    readStr(rule, 'action') === 'drop' &&
    readStr(rule, 'connection-state').toLowerCase().includes('invalid')
  );
}

async function evalCis310(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const rules = await ctx.client.print<Record<string, unknown>>('ip/firewall/filter');
  const found = rules.find(isForwardInvalidDrop);
  if (found) {
    return makeFinding(
      meta,
      'PASS',
      'Non-dynamic forward chain invalid packet drop rule present.',
      [found]
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    'Missing non-dynamic forward chain rule dropping connection-state=invalid.'
  );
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
