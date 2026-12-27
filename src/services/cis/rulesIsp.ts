// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool, parseRouterOsNumber } from '../../mikrotik/normalizers.js';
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

const BOGON_INGRESS_CHAINS: ReadonlySet<string> = new Set(['prerouting', 'input', 'forward']);

function isActiveIngressDropRule(rule: Record<string, unknown>): boolean {
  return (
    isNonDynamicActive(rule) &&
    readStr(rule, 'action') === 'drop' &&
    BOGON_INGRESS_CHAINS.has(readStr(rule, 'chain'))
  );
}

function isBogonDropRule(rule: Record<string, unknown>): boolean {
  const srcList = readStr(rule, 'src-address-list');
  if (!isActiveIngressDropRule(rule) || srcList === '') {
    return false;
  }
  const hay = `${srcList} ${readStr(rule, 'comment')}`.toLowerCase();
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

async function fetchBgpTemplatesMap(
  ctx: CisAuditContext
): Promise<Map<string, Record<string, unknown>>> {
  const rows = await ctx.client.print<Record<string, unknown>>('routing/bgp/template');
  const map = new Map<string, Record<string, unknown>>();
  for (const row of rows) {
    const name = readStr(row, 'name');
    if (name) {
      map.set(name, row);
    }
  }
  return map;
}

async function loadActiveBgpConnectionsWithTemplates(
  ctx: CisAuditContext
): Promise<readonly Record<string, unknown>[]> {
  const conns = await ctx.client.print<Record<string, unknown>>('routing/bgp/connection');
  const activeRaw = conns.filter((c) => !parseRouterOsBool(c.disabled));
  if (activeRaw.length === 0) {
    return [];
  }
  const templates = await fetchBgpTemplatesMap(ctx);
  return activeRaw.map((c) => resolveBgpEffective(c, templates));
}

function resolveBgpEffective(
  conn: Record<string, unknown>,
  templates: ReadonlyMap<string, Record<string, unknown>>
): Record<string, unknown> {
  const parsedNames = readStr(conn, 'templates')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const tplNames = parsedNames.length > 0 ? parsedNames : ['default'];
  const merged: Record<string, unknown> = {};
  for (const name of tplNames) {
    Object.assign(merged, templates.get(name));
  }
  return { ...merged, ...conn };
}

function hasPositiveRouteLimit(conn: Record<string, unknown>): boolean {
  const v4 = parseRouterOsNumber(conn['input.limit-process-routes-ipv4']) ?? 0;
  const v6 = parseRouterOsNumber(conn['input.limit-process-routes-ipv6']) ?? 0;
  return v4 > 0 || v6 > 0;
}

function hasBgpInputFilter(conn: Record<string, unknown>): boolean {
  return readStr(conn, 'input.filter') !== '' || readStr(conn, 'in-filter') !== '';
}

function hasBgpOutputFilter(conn: Record<string, unknown>): boolean {
  return (
    readStr(conn, 'output.filter-chain') !== '' ||
    readStr(conn, 'output.filter') !== '' ||
    readStr(conn, 'out-filter') !== ''
  );
}

function hasBgpOperationalHardening(conn: Record<string, unknown>): boolean {
  return (
    parseRouterOsBool(conn['use-bfd']) && hasPositiveRouteLimit(conn) && hasBgpInputFilter(conn)
  );
}

function classifyBgpMd5State(
  rows: readonly Record<string, unknown>[]
): 'ok' | 'explicit_empty' | 'hidden_sensitive' {
  if (rows.some((c) => Object.hasOwn(c, 'tcp-md5-key') && readStr(c, 'tcp-md5-key') === '')) {
    return 'explicit_empty';
  }
  if (rows.some((c) => !Object.hasOwn(c, 'tcp-md5-key'))) {
    return 'hidden_sensitive';
  }
  return 'ok';
}

async function evalCis205(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const active = await loadActiveBgpConnectionsWithTemplates(ctx);
  if (active.length === 0) {
    return makeFinding(meta, 'NOT_APPLICABLE', 'No active BGP connections configured.');
  }
  const missingCore = active.filter((c) => !hasBgpOperationalHardening(c));
  if (missingCore.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      'Active BGP peer(s) missing BFD, positive prefix limit, or input filter.',
      missingCore
    );
  }
  const md5State = classifyBgpMd5State(active);
  if (md5State === 'explicit_empty') {
    return makeFinding(meta, 'FAIL', 'Active BGP peer(s) have empty tcp-md5-key.', active);
  }
  if (md5State === 'hidden_sensitive') {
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
  return hasBgpInputFilter(conn) && hasBgpOutputFilter(conn);
}

async function evalCis206(
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
): Promise<CisDirectiveFinding> {
  const active = await loadActiveBgpConnectionsWithTemplates(ctx);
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

const WEAK_OSPF_AUTH = new Set(['', 'none', 'simple']);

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
  const unauth = active.filter((t) => WEAK_OSPF_AUTH.has(readStr(t, 'auth').toLowerCase()));
  if (unauth.length > 0) {
    return makeFinding(
      meta,
      'FAIL',
      `${unauth.length} OSPF interface template(s) lack cryptographic authentication.`,
      unauth
    );
  }
  return makeFinding(
    meta,
    'PASS',
    'All active OSPF interface templates enforce cryptographic authentication.'
  );
}

const DEFAULT_SNMP_NAMES = new Set(['', 'public', 'private']);

function hasStrongSnmpCrypto(row: Record<string, unknown>): boolean {
  const authProto = readStr(row, 'authentication-protocol').toLowerCase();
  const encProto = readStr(row, 'encryption-protocol').toLowerCase();
  const authOk = authProto === '' || authProto.startsWith('sha');
  const encOk = encProto === '' || encProto.startsWith('aes');
  return authOk && encOk;
}

function isSnmpCommunityHardened(row: Record<string, unknown>): boolean {
  const name = readStr(row, 'name').toLowerCase();
  const sec = readStr(row, 'security').toLowerCase();
  return (
    !DEFAULT_SNMP_NAMES.has(name) &&
    sec === 'private' &&
    !parseRouterOsBool(row['write-access']) &&
    hasNonEmptyRestriction(row.addresses) &&
    hasStrongSnmpCrypto(row)
  );
}

function isSnmpTrapVersionSafe(snmp: Record<string, unknown>): boolean {
  const trapTarget = readStr(snmp, 'trap-target');
  const hasTrapTarget = trapTarget !== '' && trapTarget !== '0.0.0.0' && trapTarget !== '::';
  return !hasTrapTarget || readStr(snmp, 'trap-version') === '3';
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
  const activeCommunities = communities.filter((c) => !parseRouterOsBool(c.disabled));
  const evidence = scrubSnmpCommunityEvidence(activeCommunities);
  const trapOk = isSnmpTrapVersionSafe(snmp);
  const allHardened =
    activeCommunities.length > 0 && activeCommunities.every(isSnmpCommunityHardened);
  if (trapOk && allHardened) {
    return makeFinding(
      meta,
      'PASS',
      'SNMP restricted to read-only SNMPv3 private with restricted addresses.',
      evidence
    );
  }
  return makeFinding(
    meta,
    'FAIL',
    'SNMP enabled without strict read-only SNMPv3 authPriv and restricted addresses.',
    evidence
  );
}

const ENFORCING_CP_ACTIONS: ReadonlySet<string> = new Set(['accept', 'drop', 'tarpit', 'reject']);

function isEnforcingInputRule(rule: Record<string, unknown>): boolean {
  return (
    isNonDynamicActive(rule) &&
    readStr(rule, 'chain') === 'input' &&
    ENFORCING_CP_ACTIONS.has(readStr(rule, 'action'))
  );
}

function isControlPlaneProtectedRule(rule: Record<string, unknown>): boolean {
  if (!isEnforcingInputRule(rule)) {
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
