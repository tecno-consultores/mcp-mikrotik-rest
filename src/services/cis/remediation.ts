// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parseRouterOsBool } from '../../mikrotik/normalizers.js';
import {
  DESTRUCTIVE_MUTATION_DENYLIST,
  SafeModeError,
  type SafeModeStepInput,
} from '../../mikrotik/safeMode.js';
import { hasControlCharacters, isSecretKey } from '../../security/redactor.js';
import {
  compileChangeBlueprint,
  isValidHostname,
  isValidNonLoopbackSyslogTarget,
  isValidRouterOsId,
  isValidStrictCidr,
  isValidStrictIp,
} from '../changeBlueprints.js';
import type { CisAuditReport } from './evaluator.js';
import {
  getFindingFullEvidence,
  hasNonEmptyRestriction,
  isNonDynamicActive,
  isVersionAtLeast724,
  readStr,
} from './helpers.js';
import type { CisDirectiveFinding, CisDirectiveStatus } from './types.js';

export type ManualDirectiveCategory =
  'protected_menu' | 'high_risk' | 'manual_configuration' | 'evaluation_blocked';

export interface CisRemediationProposal {
  readonly control_id: string;
  readonly title: string;
  readonly description: string;
  readonly step: SafeModeStepInput;
  readonly version_note?: string;
}

export interface ManualRemediationDirective {
  readonly control_id: string;
  readonly title: string;
  readonly status: CisDirectiveStatus;
  readonly category: ManualDirectiveCategory;
  readonly reason: string;
  readonly remediation: string;
  readonly affected_menu?: string;
}

export interface CisRemediationOptions {
  readonly routerosVersion?: string;
  readonly controlIds?: readonly string[];
  readonly maxSteps?: number;
  readonly managementCidr?: string;
  readonly mgmtInterfaceList?: string;
  readonly ntpServers?: readonly string[];
  readonly syslogServer?: string;
  readonly syslogPort?: number;
}

export interface CisRemediationPlanResult {
  readonly router_id: string;
  readonly routeros_version: string;
  readonly is_at_least_7_24: boolean;
  readonly max_steps: number;
  readonly proposals: readonly CisRemediationProposal[];
  readonly steps: readonly SafeModeStepInput[];
  readonly manual_only_directives: readonly ManualRemediationDirective[];
  readonly deferred_controls: readonly string[];
  readonly skipped_passing_count: number;
}

export const PROTECTED_REMEDIATION_MENUS: readonly string[] = Object.freeze(
  Array.from(new Set([...DESTRUCTIVE_MUTATION_DENYLIST, 'system/routerboard']))
);

const MIN_REMEDIATION_STEPS = 1;
const MAX_REMEDIATION_STEPS = 10;
const SAFE_LIST_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

interface ManualRuleMeta {
  readonly category: ManualDirectiveCategory;
  readonly affected_menu: string;
  readonly reason: string;
}

const STATIC_MANUAL_RULES: Readonly<Record<string, ManualRuleMeta>> = Object.freeze({
  'CIS-1.01': {
    category: 'protected_menu',
    affected_menu: 'user',
    reason: 'Protected /user menu cannot be auto-mutated; manage admin accounts manually.',
  },
  'CIS-1.02': {
    category: 'protected_menu',
    affected_menu: 'user',
    reason: 'Protected /user menu cannot be auto-mutated; set per-user source CIDRs manually.',
  },
  'CIS-1.03': {
    category: 'protected_menu',
    affected_menu: 'user/settings',
    reason: 'Protected /user/settings password policy requires manual operator configuration.',
  },
  'CIS-1.05': {
    category: 'protected_menu',
    affected_menu: 'certificate',
    reason: 'TLS certificate issuance and binding touches protected /certificate PKI assets.',
  },
  'CIS-1.07': {
    category: 'high_risk',
    affected_menu: 'ip/ssh',
    reason: 'Hardening /ip/ssh requires manual verification to preserve remote admin access.',
  },
  'CIS-1.13': {
    category: 'protected_menu',
    affected_menu: 'system/routerboard',
    reason: 'Protected /system/routerboard/settings requires physical hardware confirmation.',
  },
  'CIS-1.16': {
    category: 'high_risk',
    affected_menu: 'ip/firewall/filter',
    reason: 'Adding a default input drop rule requires verifying preceding MGMT allow rules.',
  },
  'CIS-2.04': {
    category: 'high_risk',
    affected_menu: 'ip/firewall/raw',
    reason: 'Bogon ingress filtering requires verifying WAN interface lists and transit prefixes.',
  },
  'CIS-2.05': {
    category: 'protected_menu',
    affected_menu: 'routing/bgp/connection',
    reason: 'BGP hardening involves tcp-md5-key secrets and bilateral peer coordination.',
  },
  'CIS-2.06': {
    category: 'high_risk',
    affected_menu: 'routing/bgp/connection',
    reason: 'BGP routing filter attachment requires validated site-specific filter chains.',
  },
  'CIS-2.07': {
    category: 'protected_menu',
    affected_menu: 'routing/ospf/interface-template',
    reason: 'OSPF cryptographic authentication involves shared keys coordinated with neighbors.',
  },
  'CIS-2.08': {
    category: 'protected_menu',
    affected_menu: 'snmp',
    reason: 'SNMPv3 authPriv hardening involves authentication/privacy credentials and NMS sync.',
  },
  'CIS-2.09': {
    category: 'high_risk',
    affected_menu: 'ip/firewall/filter',
    reason: 'Control-plane rate-limiting requires site-specific MGMT lists and traffic budgets.',
  },
  'CIS-3.04': {
    category: 'high_risk',
    affected_menu: 'interface/wifi',
    reason: 'Wi-Fi WPA3/WPA2 profile updates involve wireless passphrases and client roam impact.',
  },
  'CIS-3.05': {
    category: 'high_risk',
    affected_menu: 'interface/wifi',
    reason: 'Wi-Fi management-protection/FT changes require validating station compatibility.',
  },
  'CIS-3.07': {
    category: 'high_risk',
    affected_menu: 'interface/bridge',
    reason: 'Enabling bridge vlan-filtering=yes without prior VLAN tables causes L2 lockout.',
  },
  'CIS-3.08': {
    category: 'high_risk',
    affected_menu: 'interface/bridge',
    reason: 'Enabling bridge dhcp-snooping=yes requires verifying trusted uplink ports first.',
  },
});

const PASSING_STATUSES: ReadonlySet<CisDirectiveStatus> = new Set([
  'PASS',
  'EXEMPT_CHR',
  'NOT_APPLICABLE',
]);

function normalizeStepPath(rawPath: string): string {
  let clean = rawPath.trim().toLowerCase();
  while (clean.startsWith('/')) {
    clean = clean.slice(1);
  }
  return clean;
}

function matchesProtectedPrefix(cleanPath: string, prefix: string): boolean {
  return cleanPath === prefix || cleanPath.startsWith(`${prefix}/`);
}

export function isProtectedRemediationStep(step: SafeModeStepInput): boolean {
  const cleanPath = normalizeStepPath(step.rosPath);
  const touchesProtectedMenu = PROTECTED_REMEDIATION_MENUS.some((prefix) =>
    matchesProtectedPrefix(cleanPath, prefix)
  );
  if (touchesProtectedMenu) {
    return true;
  }
  return Object.keys(step.payload).some((key) => isSecretKey(key));
}

function isStepCountInRange(count: number): boolean {
  return (
    Number.isInteger(count) && count >= MIN_REMEDIATION_STEPS && count <= MAX_REMEDIATION_STEPS
  );
}

function validateMaxSteps(maxSteps: number | undefined): number {
  const resolved = maxSteps ?? MAX_REMEDIATION_STEPS;
  if (!isStepCountInRange(resolved)) {
    throw new SafeModeError(
      'INVALID_MULTI_STEP_COUNT',
      `CIS remediation maxSteps must be an integer between ${MIN_REMEDIATION_STEPS} and ${MAX_REMEDIATION_STEPS}.`
    );
  }
  return resolved;
}

function parseManagementCidrTokens(raw: string): readonly string[] {
  return raw
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function validateOptionalManagementCidr(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const tokens = parseManagementCidrTokens(raw);
  const allValid =
    tokens.length > 0 &&
    hasNonEmptyRestriction(raw) &&
    tokens.every((tok) => isValidStrictCidr(tok, 'any', false));
  if (!allValid) {
    throw new SafeModeError(
      'INVALID_MANAGEMENT_CIDR',
      'managementCidr must be one or more comma-separated non-wildcard IPv4/IPv6 addresses or CIDRs.'
    );
  }
  return tokens.join(',');
}

function isInvalidMgmtListSyntax(raw: string): boolean {
  return hasControlCharacters(raw) || !SAFE_LIST_NAME_RE.test(raw);
}

function validateOptionalMgmtList(raw: string | undefined): string {
  if (raw === undefined) {
    return 'none';
  }
  if (isInvalidMgmtListSyntax(raw)) {
    throw new SafeModeError(
      'INVALID_INTERFACE_LIST',
      'mgmtInterfaceList must be a valid RouterOS interface-list identifier.'
    );
  }
  if (raw.toLowerCase() === 'all') {
    throw new SafeModeError(
      'INVALID_INTERFACE_LIST',
      'mgmtInterfaceList cannot be "all" (violates CIS-1.08/CIS-1.09 interface-list restriction).'
    );
  }
  return raw;
}

function isValidNtpServerEntry(entry: string): boolean {
  return isValidStrictIp(entry) || isValidHostname(entry);
}

function hasValidNtpServerList(raw: readonly string[]): boolean {
  return raw.length >= 1 && raw.length <= 4 && raw.every(isValidNtpServerEntry);
}

function validateOptionalNtpServers(
  raw: readonly string[] | undefined
): readonly string[] | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!hasValidNtpServerList(raw)) {
    throw new SafeModeError(
      'INVALID_NTP_SERVERS',
      'ntpServers must contain 1..4 valid IP literals or RFC 1123 hostnames.'
    );
  }
  return raw;
}

function validateOptionalSyslogServer(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (hasControlCharacters(raw) || !isValidNonLoopbackSyslogTarget(raw)) {
    throw new SafeModeError(
      'INVALID_SYSLOG_SERVER',
      'syslogServer must be a valid non-loopback IPv4/IPv6 literal or RFC 1123 hostname.'
    );
  }
  return raw;
}

function validateOptionalSyslogPort(raw: number | undefined): number {
  if (raw === undefined) {
    return 514;
  }
  if (!Number.isInteger(raw) || raw < 1 || raw > 65535) {
    throw new SafeModeError('INVALID_SYSLOG_PORT', 'syslogPort must be an integer 1..65535.');
  }
  return raw;
}

interface RemediationContext {
  readonly isAtLeast724: boolean;
  readonly routerosVersion: string;
  readonly managementCidr: string | undefined;
  readonly mgmtInterfaceList: string;
  readonly ntpServers: readonly string[] | undefined;
  readonly syslogServer: string | undefined;
  readonly syslogPort: number;
}

interface ControlTranslationOutput {
  readonly proposals: readonly CisRemediationProposal[];
  readonly manualDirectives: readonly ManualRemediationDirective[];
  readonly atomic?: boolean;
}

function makeManualDirective(
  finding: CisDirectiveFinding,
  meta: {
    readonly category: ManualDirectiveCategory;
    readonly reason: string;
    readonly remediation?: string;
    readonly affected_menu?: string;
  }
): ManualRemediationDirective {
  return {
    control_id: finding.id,
    title: finding.title,
    status: finding.status,
    category: meta.category,
    reason: meta.reason,
    remediation: meta.remediation ?? finding.remediation,
    ...(meta.affected_menu !== undefined ? { affected_menu: meta.affected_menu } : {}),
  };
}

function readRowId(row: Record<string, unknown>): string | undefined {
  const raw = row['.id'];
  return typeof raw === 'string' && isValidRouterOsId(raw) ? raw : undefined;
}

function collectRowProposals(
  evidence: readonly Record<string, unknown>[],
  buildStep: (id: string, row: Record<string, unknown>) => CisRemediationProposal
): { readonly proposals: CisRemediationProposal[]; readonly missingIdCount: number } {
  const proposals: CisRemediationProposal[] = [];
  let missingIdCount = 0;
  for (const row of evidence) {
    const id = readRowId(row);
    if (id === undefined) {
      missingIdCount += 1;
    } else {
      proposals.push(buildStep(id, row));
    }
  }
  return { proposals, missingIdCount };
}

function buildRowBasedRemediation(
  finding: CisDirectiveFinding,
  buildStep: (id: string, row: Record<string, unknown>) => CisRemediationProposal,
  affectedMenu: string
): ControlTranslationOutput {
  const { proposals, missingIdCount } = collectRowProposals(
    getFindingFullEvidence(finding),
    buildStep
  );
  if (proposals.length > 0 && missingIdCount === 0) {
    return { proposals, manualDirectives: [] };
  }
  return {
    proposals,
    manualDirectives: [
      makeManualDirective(finding, {
        category: 'manual_configuration',
        affected_menu: affectedMenu,
        reason: `Evidence for ${finding.id} lacks .id; inspect /${affectedMenu} manually.`,
      }),
    ],
  };
}

function remediateCis104(finding: CisDirectiveFinding): ControlTranslationOutput {
  return buildRowBasedRemediation(
    finding,
    (id, row) => {
      const svcName = readStr(row, 'name') || id;
      return {
        control_id: finding.id,
        title: finding.title,
        description: `Disable insecure cleartext service '${svcName}' (${id}) in /ip/service.`,
        step: { rosPath: `ip/service/${id}`, httpMethod: 'PATCH', payload: { disabled: 'true' } },
      };
    },
    'ip/service'
  );
}

function buildCis106VersionNote(isAtLeast724: boolean): string {
  return isAtLeast724
    ? 'RouterOS >= 7.24 uses /ip/service attribute "available-from" instead of legacy "address".'
    : 'RouterOS 7.13-7.23 uses /ip/service attribute "address" for source CIDR restrictions.';
}

function remediateCis106(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  const attrName = ctx.isAtLeast724 ? 'available-from' : 'address';
  const versionNote = buildCis106VersionNote(ctx.isAtLeast724);
  if (ctx.managementCidr === undefined) {
    return {
      proposals: [],
      manualDirectives: [
        makeManualDirective(finding, {
          category: 'high_risk',
          affected_menu: 'ip/service',
          reason: `Provide managementCidr to avoid admin lockout. ${versionNote}`,
          remediation: `Set ${attrName}=<MGMT_CIDR> on all active /ip/service entries.`,
        }),
      ],
    };
  }
  const cidr = ctx.managementCidr;
  return buildRowBasedRemediation(
    finding,
    (id, row) => {
      const svcName = readStr(row, 'name') || id;
      return {
        control_id: finding.id,
        title: finding.title,
        description: `Restrict /ip/service '${svcName}' (${id}) via ${attrName}="${cidr}".`,
        step: { rosPath: `ip/service/${id}`, httpMethod: 'PATCH', payload: { [attrName]: cidr } },
        version_note: versionNote,
      };
    },
    'ip/service'
  );
}

function readSubRecord(
  parent: Record<string, unknown> | undefined,
  key: string
): Record<string, unknown> | undefined {
  const val = parent?.[key];
  return typeof val === 'object' && val !== null && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : undefined;
}

function isMacListUnrestricted(record: Record<string, unknown> | undefined): boolean {
  if (record === undefined) {
    return true;
  }
  const val = readStr(record, 'allowed-interface-list').toLowerCase();
  return val === '' || val === 'all';
}

function makeMacListProposal(
  finding: CisDirectiveFinding,
  rosPath: string,
  listName: string
): CisRemediationProposal {
  return {
    control_id: finding.id,
    title: finding.title,
    description: `Restrict /${rosPath.replace('/set', '')} interface-list to "${listName}".`,
    step: { rosPath, httpMethod: 'POST', payload: { 'allowed-interface-list': listName } },
  };
}

function isMacPingEnabled(record: Record<string, unknown> | undefined): boolean {
  return record === undefined || parseRouterOsBool(record.enabled);
}

function remediateCis108(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  const ev = finding.evidence[0];
  const proposals: CisRemediationProposal[] = [];
  if (isMacListUnrestricted(readSubRecord(ev, 'mac_server'))) {
    proposals.push(makeMacListProposal(finding, 'tool/mac-server/set', ctx.mgmtInterfaceList));
  }
  if (isMacListUnrestricted(readSubRecord(ev, 'mac_winbox'))) {
    proposals.push(
      makeMacListProposal(finding, 'tool/mac-server/mac-winbox/set', ctx.mgmtInterfaceList)
    );
  }
  if (isMacPingEnabled(readSubRecord(ev, 'mac_ping'))) {
    proposals.push({
      control_id: finding.id,
      title: finding.title,
      description: 'Disable /tool/mac-server/ping (enabled=false).',
      step: {
        rosPath: 'tool/mac-server/ping/set',
        httpMethod: 'POST',
        payload: { enabled: 'false' },
      },
    });
  }
  return { proposals, manualDirectives: [] };
}

function makeSingletonProposal(
  finding: CisDirectiveFinding,
  description: string,
  rosPath: string,
  payload: Record<string, unknown>
): ControlTranslationOutput {
  return {
    proposals: [
      {
        control_id: finding.id,
        title: finding.title,
        description,
        step: { rosPath, httpMethod: 'POST', payload },
      },
    ],
    manualDirectives: [],
  };
}

function remediateCis109(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  return makeSingletonProposal(
    finding,
    `Restrict /ip/neighbor/discovery-settings to "${ctx.mgmtInterfaceList}".`,
    'ip/neighbor/discovery-settings/set',
    { 'discover-interface-list': ctx.mgmtInterfaceList }
  );
}

function hasExistingNtpServers(finding: CisDirectiveFinding): boolean {
  const row = finding.evidence[0];
  return row !== undefined && readStr(row, 'servers').length > 0;
}

function isNtpAlreadyEnabledWithServers(finding: CisDirectiveFinding): boolean {
  const row = finding.evidence[0];
  return row !== undefined && parseRouterOsBool(row.enabled) && readStr(row, 'servers').length > 0;
}

function resolveCis114ManualReason(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): string | null {
  if (ctx.ntpServers !== undefined) {
    return null;
  }
  if (!hasExistingNtpServers(finding)) {
    return 'Provide ntp_servers (1..4 IPs or hostnames) because router has no NTP servers configured.';
  }
  return isNtpAlreadyEnabledWithServers(finding)
    ? 'NTP client is already enabled with servers configured but unsynchronized; verify UDP/123 reachability or supply new ntp_servers.'
    : null;
}

function remediateCis114(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  const manualReason = resolveCis114ManualReason(finding, ctx);
  if (manualReason !== null) {
    return {
      proposals: [],
      manualDirectives: [
        makeManualDirective(finding, {
          category: 'manual_configuration',
          affected_menu: 'system/ntp/client',
          reason: manualReason,
        }),
      ],
    };
  }
  const payload: Record<string, unknown> = { enabled: 'true' };
  if (ctx.ntpServers !== undefined) {
    payload.servers = ctx.ntpServers.join(',');
  }
  return makeSingletonProposal(
    finding,
    'Enable /system/ntp/client for time synchronization.',
    'system/ntp/client/set',
    payload
  );
}

const SYSLOG_ACTION_NAME_RE = /^[A-Za-z0-9]{1,64}$/;

function readExistingSyslogActionNames(finding: CisDirectiveFinding): Set<string> {
  const names = new Set<string>();
  for (const row of getFindingFullEvidence(finding)) {
    const name = readStr(row, 'name');
    if (name.length > 0) {
      names.add(name);
    }
  }
  return names;
}

function isReusableRemoteSyslogAction(row: Record<string, unknown>): boolean {
  return (
    isNonDynamicActive(row) &&
    readStr(row, 'target').toLowerCase() === 'remote' &&
    SYSLOG_ACTION_NAME_RE.test(readStr(row, 'name'))
  );
}

function matchesRequestedSyslogAction(
  row: Record<string, unknown>,
  syslogServer: string,
  syslogPort: number
): boolean {
  if (!isReusableRemoteSyslogAction(row)) {
    return false;
  }
  const remote = readStr(row, 'remote').toLowerCase();
  const port = readStr(row, 'remote-port') || '514';
  return remote === syslogServer.toLowerCase() && port === String(syslogPort);
}

function findMatchingSyslogActionName(
  finding: CisDirectiveFinding,
  syslogServer: string,
  syslogPort: number
): string | undefined {
  const match = getFindingFullEvidence(finding).find((row) =>
    matchesRequestedSyslogAction(row, syslogServer, syslogPort)
  );
  return match ? readStr(match, 'name') : undefined;
}

function pickUniqueSyslogActionName(existingNames: ReadonlySet<string>): string {
  if (!existingNames.has('siem')) {
    return 'siem';
  }
  let suffix = 2;
  while (existingNames.has(`siem${suffix}`)) {
    suffix += 1;
  }
  return `siem${suffix}`;
}

function describeCis115Step(step: SafeModeStepInput, ctx: RemediationContext): string {
  if (step.rosPath === 'system/logging/action') {
    return `Create remote syslog action pointing to ${ctx.syslogServer}:${ctx.syslogPort}.`;
  }
  const topic = typeof step.payload.topics === 'string' ? step.payload.topics : 'security';
  return `Bind '${topic}' logging topic to remote SIEM action (OR rule).`;
}

function buildCis115Proposals(
  finding: CisDirectiveFinding,
  ctx: RemediationContext,
  syslogServer: string
): readonly CisRemediationProposal[] {
  const matchedName = findMatchingSyslogActionName(finding, syslogServer, ctx.syslogPort);
  const actionName =
    matchedName ?? pickUniqueSyslogActionName(readExistingSyslogActionNames(finding));
  const compiled = compileChangeBlueprint(
    'remote_syslog_siem',
    {
      action_name: actionName,
      remote_address: syslogServer,
      remote_port: ctx.syslogPort,
    },
    { routerosVersion: ctx.routerosVersion }
  );
  const steps = matchedName !== undefined ? compiled.steps.slice(1) : compiled.steps;
  return steps.map((step) => ({
    control_id: finding.id,
    title: finding.title,
    description: describeCis115Step(step, ctx),
    step,
  }));
}

function remediateCis115(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  if (ctx.syslogServer === undefined) {
    return {
      proposals: [],
      manualDirectives: [
        makeManualDirective(finding, {
          category: 'manual_configuration',
          affected_menu: 'system/logging/action',
          reason:
            'Provide syslog_server (non-loopback SIEM address) to auto-configure remote syslog.',
        }),
      ],
    };
  }
  return {
    proposals: buildCis115Proposals(finding, ctx, ctx.syslogServer),
    manualDirectives: [],
    atomic: true,
  };
}

const EDGE_SERVICE_SINGLETONS: readonly {
  readonly key: string;
  readonly rosPath: string;
  readonly label: string;
}[] = [
  { key: 'upnp', rosPath: 'ip/upnp/set', label: '/ip/upnp' },
  { key: 'proxy', rosPath: 'ip/proxy/set', label: '/ip/proxy' },
  { key: 'socks', rosPath: 'ip/socks/set', label: '/ip/socks' },
  { key: 'romon', rosPath: 'tool/romon/set', label: '/tool/romon' },
];

function collectEnabledSingletonProposals(
  finding: CisDirectiveFinding,
  entries: readonly { readonly key: string; readonly rosPath: string; readonly label: string }[]
): CisRemediationProposal[] {
  const ev = finding.evidence[0];
  const proposals: CisRemediationProposal[] = [];
  for (const item of entries) {
    const rec = readSubRecord(ev, item.key);
    if (rec === undefined || parseRouterOsBool(rec.enabled)) {
      proposals.push({
        control_id: finding.id,
        title: finding.title,
        description: `Disable ${item.label} (enabled=false).`,
        step: { rosPath: item.rosPath, httpMethod: 'POST', payload: { enabled: 'false' } },
      });
    }
  }
  return proposals;
}

function remediateCis210(finding: CisDirectiveFinding): ControlTranslationOutput {
  return {
    proposals: collectEnabledSingletonProposals(finding, EDGE_SERVICE_SINGLETONS),
    manualDirectives: [],
  };
}

function remediateCis303(finding: CisDirectiveFinding): ControlTranslationOutput {
  return {
    proposals: collectEnabledSingletonProposals(finding, EDGE_SERVICE_SINGLETONS.slice(1, 3)),
    manualDirectives: [],
  };
}

function remediateCis306(finding: CisDirectiveFinding): ControlTranslationOutput {
  return buildRowBasedRemediation(
    finding,
    (id, row) => {
      const portName = readStr(row, 'name') || id;
      return {
        control_id: finding.id,
        title: finding.title,
        description: `Switch PoE port '${portName}' (${id}) from forced-on to auto-on.`,
        step: {
          rosPath: `interface/ethernet/poe/${id}`,
          httpMethod: 'PATCH',
          payload: { 'poe-out': 'auto-on' },
        },
      };
    },
    'interface/ethernet/poe'
  );
}

function remediateCis309(finding: CisDirectiveFinding): ControlTranslationOutput {
  return buildRowBasedRemediation(
    finding,
    (id, row) => {
      const portName = readStr(row, 'name') || id;
      return {
        control_id: finding.id,
        title: finding.title,
        description: `Administratively disable unused Ethernet port '${portName}' (${id}).`,
        step: {
          rosPath: `interface/ethernet/${id}`,
          httpMethod: 'PATCH',
          payload: { disabled: 'true' },
        },
      };
    },
    'interface/ethernet'
  );
}

function buildCis310FilterStep(
  firstAcceptId: string | undefined,
  menuBase: 'ip/firewall/filter' | 'ipv6/firewall/filter'
): SafeModeStepInput {
  const basePayload: Record<string, unknown> = {
    chain: 'forward',
    action: 'drop',
    'connection-state': 'invalid',
    comment: 'CIS-3.10 drop invalid forward',
  };
  if (firstAcceptId !== undefined) {
    return {
      rosPath: `${menuBase}/add`,
      httpMethod: 'POST',
      payload: { ...basePayload, 'place-before': firstAcceptId },
    };
  }
  return { rosPath: menuBase, httpMethod: 'PUT', payload: basePayload };
}

function formatCis310Description(isIpv6: boolean, firstAcceptId: string | undefined): string {
  const family = isIpv6 ? 'IPv6 ' : '';
  return firstAcceptId !== undefined
    ? `Insert ${family}forward chain invalid drop rule before ${firstAcceptId}.`
    : `Add ${family}forward chain rule dropping connection-state=invalid.`;
}

function buildCis310ShadowedManual(
  finding: CisDirectiveFinding,
  isIpv6: boolean,
  menuBase: 'ip/firewall/filter' | 'ipv6/firewall/filter'
): ControlTranslationOutput {
  const prefix = isIpv6 ? 'IPv6 f' : 'F';
  return {
    proposals: [],
    manualDirectives: [
      makeManualDirective(finding, {
        category: 'high_risk',
        affected_menu: menuBase,
        reason: `${prefix}orward invalid drop rule is shadowed by an accept rule; reorder manually.`,
      }),
    ],
  };
}

function remediateCis310(finding: CisDirectiveFinding): ControlTranslationOutput {
  const lowerReason = finding.reason.toLowerCase();
  const isIpv6 = lowerReason.includes('ipv6');
  const menuBase = isIpv6 ? 'ipv6/firewall/filter' : 'ip/firewall/filter';
  if (lowerReason.includes('shadowed')) {
    return buildCis310ShadowedManual(finding, isIpv6, menuBase);
  }
  const firstAcceptRow = getFindingFullEvidence(finding)[0];
  const firstAcceptId = firstAcceptRow ? readRowId(firstAcceptRow) : undefined;
  return {
    proposals: [
      {
        control_id: finding.id,
        title: finding.title,
        description: formatCis310Description(isIpv6, firstAcceptId),
        step: buildCis310FilterStep(firstAcceptId, menuBase),
      },
    ],
    manualDirectives: [],
  };
}

type AutoTranslator = (
  finding: CisDirectiveFinding,
  ctx: RemediationContext
) => ControlTranslationOutput;

function singletonTranslator(
  description: string,
  rosPath: string,
  payload: Record<string, unknown>
): AutoTranslator {
  return (finding) => makeSingletonProposal(finding, description, rosPath, payload);
}

const AUTO_TRANSLATORS: Readonly<Record<string, AutoTranslator>> = Object.freeze({
  'CIS-1.04': remediateCis104,
  'CIS-1.06': remediateCis106,
  'CIS-1.08': remediateCis108,
  'CIS-1.09': remediateCis109,
  'CIS-1.10': singletonTranslator('Disable /tool/bandwidth-server.', 'tool/bandwidth-server/set', {
    enabled: 'false',
  }),
  'CIS-1.11': singletonTranslator('Disable DNS allow-remote-requests.', 'ip/dns/set', {
    'allow-remote-requests': 'false',
  }),
  'CIS-1.12': singletonTranslator('Disable IP Cloud DDNS.', 'ip/cloud/set', {
    'ddns-enabled': 'false',
  }),
  'CIS-1.14': remediateCis114,
  'CIS-1.15': remediateCis115,
  'CIS-2.01': singletonTranslator('Enable rp-filter=loose in /ip/settings.', 'ip/settings/set', {
    'rp-filter': 'loose',
  }),
  'CIS-2.02': singletonTranslator('Disable ICMP redirects in /ip/settings.', 'ip/settings/set', {
    'send-redirects': 'false',
    'accept-redirects': 'false',
  }),
  'CIS-2.03': singletonTranslator('Enable TCP SYN cookies in /ip/settings.', 'ip/settings/set', {
    'tcp-syncookies': 'true',
  }),
  'CIS-2.10': remediateCis210,
  'CIS-3.01': singletonTranslator('Disable SMB file sharing in /ip/smb.', 'ip/smb/set', {
    enabled: 'false',
  }),
  'CIS-3.02': singletonTranslator('Disable UPnP in /ip/upnp.', 'ip/upnp/set', {
    enabled: 'false',
  }),
  'CIS-3.03': remediateCis303,
  'CIS-3.06': remediateCis306,
  'CIS-3.09': remediateCis309,
  'CIS-3.10': remediateCis310,
});

function translateFailedControl(
  finding: CisDirectiveFinding,
  ctx: RemediationContext
): ControlTranslationOutput {
  const autoFn = Object.hasOwn(AUTO_TRANSLATORS, finding.id)
    ? AUTO_TRANSLATORS[finding.id]
    : undefined;
  if (autoFn !== undefined) {
    return autoFn(finding, ctx);
  }
  const manualMeta = Object.hasOwn(STATIC_MANUAL_RULES, finding.id)
    ? STATIC_MANUAL_RULES[finding.id]
    : undefined;
  if (manualMeta !== undefined) {
    return { proposals: [], manualDirectives: [makeManualDirective(finding, manualMeta)] };
  }
  return {
    proposals: [],
    manualDirectives: [
      makeManualDirective(finding, {
        category: 'manual_configuration',
        reason: `No automated Safe Mode remediator for ${finding.id}; remediate manually.`,
      }),
    ],
  };
}

function buildStepSignature(step: SafeModeStepInput): string {
  const sortedKeys = Object.keys(step.payload).sort((a, b) => a.localeCompare(b));
  const canonical = sortedKeys.map((k) => [k, step.payload[k]]);
  return `${step.httpMethod}:${normalizeStepPath(step.rosPath)}:${JSON.stringify(canonical)}`;
}

interface BatchAccumulator {
  readonly proposals: CisRemediationProposal[];
  readonly manualDirectives: ManualRemediationDirective[];
  readonly deferredControls: Set<string>;
  readonly seenSteps: Set<string>;
  readonly disabledServicePaths: Set<string>;
  readonly maxSteps: number;
}

function isRedundantCis106OnDisabledService(
  proposal: CisRemediationProposal,
  acc: BatchAccumulator
): boolean {
  if (proposal.control_id !== 'CIS-1.06') {
    return false;
  }
  return acc.disabledServicePaths.has(normalizeStepPath(proposal.step.rosPath));
}

function trackDisabledServiceIfCis104(
  proposal: CisRemediationProposal,
  acc: BatchAccumulator
): void {
  if (proposal.control_id === 'CIS-1.04' && proposal.step.payload.disabled === 'true') {
    acc.disabledServicePaths.add(normalizeStepPath(proposal.step.rosPath));
  }
}

function tryMergeIpSettingsProposal(
  proposal: CisRemediationProposal,
  acc: BatchAccumulator
): boolean {
  if (normalizeStepPath(proposal.step.rosPath) !== 'ip/settings/set') {
    return false;
  }
  const idx = acc.proposals.findIndex(
    (p) => normalizeStepPath(p.step.rosPath) === 'ip/settings/set'
  );
  if (idx === -1) {
    return false;
  }
  const existing = acc.proposals[idx]!;
  acc.proposals[idx] = {
    ...existing,
    description: `${existing.description} ${proposal.description}`,
    step: {
      ...existing.step,
      payload: { ...existing.step.payload, ...proposal.step.payload },
    },
  };
  return true;
}

function isDuplicateOrRedundantProposal(
  proposal: CisRemediationProposal,
  sig: string,
  acc: BatchAccumulator
): boolean {
  return acc.seenSteps.has(sig) || isRedundantCis106OnDisabledService(proposal, acc);
}

function recordProposalIntoBatch(
  proposal: CisRemediationProposal,
  finding: CisDirectiveFinding,
  acc: BatchAccumulator
): void {
  if (isProtectedRemediationStep(proposal.step)) {
    acc.manualDirectives.push(
      makeManualDirective(finding, {
        category: 'protected_menu',
        affected_menu: proposal.step.rosPath,
        reason: 'Blocked by protected-menu/secret-key remediation guard.',
      })
    );
    return;
  }
  const sig = buildStepSignature(proposal.step);
  if (
    tryMergeIpSettingsProposal(proposal, acc) ||
    isDuplicateOrRedundantProposal(proposal, sig, acc)
  ) {
    return;
  }
  if (acc.proposals.length >= acc.maxSteps) {
    acc.deferredControls.add(proposal.control_id);
    return;
  }
  acc.seenSteps.add(sig);
  trackDisabledServiceIfCis104(proposal, acc);
  acc.proposals.push(proposal);
}

function recordTranslatedProposals(
  translated: ControlTranslationOutput,
  finding: CisDirectiveFinding,
  acc: BatchAccumulator
): void {
  if (translated.atomic && acc.proposals.length + translated.proposals.length > acc.maxSteps) {
    acc.deferredControls.add(finding.id);
    return;
  }
  for (const proposal of translated.proposals) {
    recordProposalIntoBatch(proposal, finding, acc);
  }
}

function processSingleFinding(
  finding: CisDirectiveFinding,
  ctx: RemediationContext,
  acc: BatchAccumulator
): boolean {
  if (PASSING_STATUSES.has(finding.status)) {
    return true;
  }
  if (finding.status !== 'FAIL') {
    acc.manualDirectives.push(
      makeManualDirective(finding, {
        category: 'evaluation_blocked',
        reason: `Status is ${finding.status} (${finding.reason}); manual review required.`,
      })
    );
    return false;
  }
  const translated = translateFailedControl(finding, ctx);
  acc.manualDirectives.push(...translated.manualDirectives);
  recordTranslatedProposals(translated, finding, acc);
  return false;
}

function selectTargetFindings(
  findings: readonly CisDirectiveFinding[],
  controlIds: readonly string[] | undefined
): readonly CisDirectiveFinding[] {
  if (controlIds === undefined || controlIds.length === 0) {
    return findings;
  }
  const allowed = new Set(controlIds);
  return findings.filter((f) => allowed.has(f.id));
}

function resolveEffectiveVersion(
  auditReport: CisAuditReport,
  explicitVersion: string | undefined
): string {
  const trimmed = explicitVersion?.trim();
  return trimmed || auditReport.routeros_version;
}

function evaluateFindingsIntoBatch(
  findings: readonly CisDirectiveFinding[],
  ctx: RemediationContext,
  acc: BatchAccumulator
): number {
  let skippedPassingCount = 0;
  for (const finding of findings) {
    if (processSingleFinding(finding, ctx, acc)) {
      skippedPassingCount += 1;
    }
  }
  return skippedPassingCount;
}

export function buildCisRemediationSteps(
  auditReport: CisAuditReport,
  options: CisRemediationOptions = {}
): CisRemediationPlanResult {
  const maxSteps = validateMaxSteps(options.maxSteps);
  const routerosVersion = resolveEffectiveVersion(auditReport, options.routerosVersion);
  const { atLeast724 } = isVersionAtLeast724(routerosVersion);
  const managementCidr = validateOptionalManagementCidr(options.managementCidr);
  const ctx: RemediationContext = {
    isAtLeast724: atLeast724,
    routerosVersion,
    managementCidr,
    mgmtInterfaceList: validateOptionalMgmtList(options.mgmtInterfaceList),
    ntpServers: validateOptionalNtpServers(options.ntpServers),
    syslogServer: validateOptionalSyslogServer(options.syslogServer),
    syslogPort: validateOptionalSyslogPort(options.syslogPort),
  };
  const acc: BatchAccumulator = {
    proposals: [],
    manualDirectives: [],
    deferredControls: new Set<string>(),
    seenSteps: new Set<string>(),
    disabledServicePaths: new Set<string>(),
    maxSteps,
  };
  const targetFindings = selectTargetFindings(auditReport.findings, options.controlIds);
  const skippedPassingCount = evaluateFindingsIntoBatch(targetFindings, ctx, acc);
  return {
    router_id: auditReport.router_id,
    routeros_version: routerosVersion,
    is_at_least_7_24: atLeast724,
    max_steps: maxSteps,
    proposals: acc.proposals,
    steps: acc.proposals.map((p) => p.step),
    manual_only_directives: acc.manualDirectives,
    deferred_controls: Array.from(acc.deferredControls),
    skipped_passing_count: skippedPassingCount,
  };
}
