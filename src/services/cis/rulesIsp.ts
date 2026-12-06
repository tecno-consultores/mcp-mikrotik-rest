// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool } from '../../mikrotik/normalizers.js';
import {
  hasNonEmptyRestriction,
  isNonDynamicActive,
  makeFinding,
  readStr,
  scrubSnmpCommunityEvidence,
} from './helpers.js';
import type {
  CisAuditContext,
  CisDirectiveFinding,
  CisDirectiveMeta,
  CisRuleEvaluator,
} from './types.js';

async function evalCis201(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const settings = await ctx.client.get<Record<string, unknown>>('ip/settings');
  const rpf = readStr(settings, 'rp-filter').toLowerCase();
  const ok = rpf === 'strict' || rpf === 'loose';
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? `rp-filter=${rpf} enabled.` : 'rp-filter is disabled.',
    [settings]
  );
}

async function evalCis202(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const settings = await ctx.client.get<Record<string, unknown>>('ip/settings');
  const sendRedir = parseRouterOsBool(settings['send-redirects']);
  const acceptRedir = parseRouterOsBool(settings['accept-redirects']);
  const ok = !sendRedir && !acceptRedir;
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? 'ICMP redirects disabled.' : 'ICMP redirects enabled.',
    [settings]
  );
}

async function evalCis203(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const settings = await ctx.client.get<Record<string, unknown>>('ip/settings');
  const ok = parseRouterOsBool(settings['tcp-syncookies']);
  return makeFinding(
    meta,
    ok ? 'PASS' : 'FAIL',
    ok ? 'TCP SYN cookies enabled.' : 'TCP SYN cookies disabled.',
    [settings]
  );
}

function isBogonDropRule(rule: Record<string, unknown>): boolean {
  if (!isNonDynamicActive(rule) || readStr(rule, 'action') !== 'drop') {
    return false;
  }
  const hay = `${readStr(rule, 'src-address-list')} ${readStr(rule, 'comment')}`.toLowerCase();
  return hay.includes('bogon') || hay.includes('martian');
}

async function evalCis204(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const [rawRules, filterRules] = await Promise.all([
    ctx.client.print<Record<string, unknown>>('ip/firewall/raw'),
    ctx.client.print<Record<string, unknown>>('ip/firewall/filter'),
  ]);
  const found = [...rawRules, ...filterRules].find(isBogonDropRule);
  if (found) {
    return makeFinding(meta, 'PASS', 'Bogon/martian ingress drop rule found.', [found]);
  }
  return makeFinding(meta, 'FAIL', 'No bogon/martian ingress filtering rule found.');
}

function hasBgpOperationalHardening(conn: Record<string, unknown>): boolean {
  const bfd = parseRouterOsBool(conn['use-bfd']);
  const hasLimit =
    readStr(conn, 'input.limit-process-routes-ipv4') !== '' ||
    readStr(conn, 'input.limit-process-routes-ipv6') !== '';
  const hasFilter = readStr(conn, 'input.filter') !== '' || readStr(conn, 'in-filter') !== '';
  return bfd && hasLimit && hasFilter;
}

async function evalCis205(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const conns = await ctx.client.print<Record<string, unknown>>('routing/bgp/connection');
  const active = conns.filter((c) => !parseRouterOsBool(c.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active BGP connections configured.');
  }
  const missingCore = active.filter((c) => !hasBgpOperationalHardening(c));
  if (missingCore.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Active BGP peer(s) missing BFD, prefix limit, or input filter.',
      missingCore
    );
  }
  const missingMd5 = active.some(
    (c) => !Object.hasOwn(c, 'tcp-md5-key') || readStr(c, 'tcp-md5-key') === ''
  );
  if (missingMd5) {
    return makeFinding(
      meta,
      'WARN',
      'INSUFFICIENT_POLICY_SENSITIVE: BGP BFD/limits/filters verified; tcp-md5-key not visible (least-privilege policy without sensitive is recommended).',
      active
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'All active BGP connections hardened with BFD, limits, filters, and MD5.',
    active
  );
}

function hasBgpInOutFilters(conn: Record<string, unknown>): boolean {
  const hasIn = readStr(conn, 'input.filter') !== '' || readStr(conn, 'in-filter') !== '';
  const hasOut = readStr(conn, 'output.filter') !== '' || readStr(conn, 'out-filter') !== '';
  return hasIn && hasOut;
}

async function evalCis206(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const conns = await ctx.client.print<Record<string, unknown>>('routing/bgp/connection');
  const active = conns.filter((c) => !parseRouterOsBool(c.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active BGP connections configured.');
  }
  const unfiltered = active.filter((c) => !hasBgpInOutFilters(c));
  if (unfiltered.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unfiltered.length} active BGP peer(s) lack input/output route filters.`,
      unfiltered
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'All active BGP peers attach explicit input and output route filters.'
  );
}

async function evalCis207(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const templates = await ctx.client.print<Record<string, unknown>>(
    'routing/ospf/interface-template'
  );
  const active = templates.filter((t) => !parseRouterOsBool(t.disabled));
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active OSPF interface templates configured.');
  }
  const unauth = active.filter((t) => {
    const auth = readStr(t, 'auth').toLowerCase();
    return auth === '' || auth === 'none';
  });
  if (unauth.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unauth.length} OSPF interface template(s) lack authentication.`,
      unauth
    );
  }
  return makeFinding(meta, 'PASS', 'All active OSPF interface templates enforce authentication.');
}

function isSnmpCommunityHardened(row: Record<string, unknown>): boolean {
  const name = readStr(row, 'name').toLowerCase();
  const isDefault = name === 'public' || name === 'private' || name === '';
  const sec = readStr(row, 'security').toLowerCase();
  return !isDefault && sec === 'private' && hasNonEmptyRestriction(row.addresses);
}

async function evalCis208(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const snmp = await ctx.client.get<Record<string, unknown>>('snmp');
  if (!parseRouterOsBool(snmp.enabled)) {
    return makeFinding(meta, 'PASS', 'SNMP is disabled.', [snmp]);
  }
  const communities = await ctx.client.print<Record<string, unknown>>('snmp/community');
  const evidence = scrubSnmpCommunityEvidence(communities);
  const v3 = readStr(snmp, 'trap-version') === '3';
  const allHardened = communities.length > 0 && communities.every(isSnmpCommunityHardened);
  if (v3 && allHardened) {
    return makeFinding(
      meta,
      'PASS',
      'SNMP restricted to SNMPv3 private with restricted addresses.',
      evidence
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    'SNMP enabled without strict SNMPv3 authPriv and restricted addresses.',
    evidence
  );
}

function isControlPlaneProtectedRule(rule: Record<string, unknown>): boolean {
  if (!isNonDynamicActive(rule) || readStr(rule, 'chain') !== 'input') {
    return false;
  }
  return (
    readStr(rule, 'limit') !== '' ||
    readStr(rule, 'dst-limit') !== '' ||
    readStr(rule, 'in-interface-list').toLowerCase().includes('mgmt')
  );
}

async function evalCis209(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const rules = await ctx.client.print<Record<string, unknown>>('ip/firewall/filter');
  const protectedRule = rules.find(isControlPlaneProtectedRule);
  if (protectedRule) {
    return makeFinding(
      meta,
      'PASS',
      'Control-plane input rate-limiting or MGMT isolation present.',
      [protectedRule]
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    'No control-plane rate-limiting or management isolation rule detected.'
  );
}

async function evalCis210(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const [proxy, socks, upnp, romon] = await Promise.all([
    ctx.client.get<Record<string, unknown>>('ip/proxy'),
    ctx.client.get<Record<string, unknown>>('ip/socks'),
    ctx.client.get<Record<string, unknown>>('ip/upnp'),
    ctx.client.get<Record<string, unknown>>('tool/romon'),
  ]);
  const anyOn = [proxy, socks, upnp, romon].some((x) => parseRouterOsBool(x.enabled));
  const ev = [{ proxy, socks, upnp, romon }];
  return makeFinding(
    meta,
    anyOn ? 'FAIL' : 'PASS',
    anyOn
      ? 'One or more of proxy/socks/upnp/romon is enabled.'
      : 'Proxy, SOCKS, UPnP, and RoMON disabled.',
    ev
  );
}

export const ISP_RULE_EVALUATORS: Readonly<Record<string, CisRuleEvaluator>> = {
  'CIS-2.01': evalCis201,
  'CIS-2.02': evalCis202,
  'CIS-2.03': evalCis203,
  'CIS-2.04': evalCis204,
  'CIS-2.05': evalCis205,
  'CIS-2.06': evalCis206,
  'CIS-2.07': evalCis207,
  'CIS-2.08': evalCis208,
  'CIS-2.09': evalCis209,
  'CIS-2.10': evalCis210,
};
