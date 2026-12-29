// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { z } from 'zod';
import type { SafeModeStepInput } from '../mikrotik/safeMode.js';
import { isLoopbackOrUnspecifiedIp } from '../security/ipCidr.js';
import { hasControlCharacters } from '../security/redactor.js';

export const BLUEPRINT_NAMES = [
  'firewall_address_list_entry',
  'wireguard_peer_onboard',
  'vlan_interface_provision',
  'nat_port_forward',
  'bgp_peer_admin_state',
  'dhcp_static_lease',
  'dns_static_record',
  'ntp_client_hardening',
  'remote_syslog_siem',
] as const;

export type BlueprintName = (typeof BLUEPRINT_NAMES)[number];

export interface BlueprintDescriptor {
  readonly name: BlueprintName;
  readonly summary: string;
  readonly target_menus: readonly string[];
  readonly required_params: readonly string[];
  readonly optional_params: readonly string[];
}

export interface BlueprintCompilationResult {
  readonly blueprint: BlueprintName;
  readonly summary: string;
  readonly steps: readonly SafeModeStepInput[];
}

export class ChangeBlueprintError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ChangeBlueprintError';
    this.code = code;
  }
}

const SAFE_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;
const ROUTEROS_ID_RE = /^\*[0-9A-Fa-f]+$/;
const STRICT_IPV4_CHARS_RE = /^[\d.]+$/;
const STRICT_IP_CHARS_RE = /^[0-9a-fA-F.:]+$/;
const DIGITS_ONLY_RE = /^\d{1,5}$/;
const MAC_OCTET_RE = /^[0-9A-Fa-f]{2}$/;
const WIREGUARD_B64_RE = /^[A-Za-z0-9+/]{43}=$/;
const HOSTNAME_LABEL_RE = /^[A-Za-z0-9-]+$/;
const NUMERIC_OR_HEX_LABEL_RE = /^(?:0x[0-9a-f]*|\d+)$/i;
const DURATION_RE = /^\d{1,6}[smhdw]$/;
const HMS_DURATION_RE = /^([01]?\d|2[0-3]):[0-5]\d:[0-5]\d$/;
const ROS_INJECTION_RE = /[$;\\"`{}[\]]/;

function isCleanBlueprintString(value: string): boolean {
  return !hasControlCharacters(value) && !ROS_INJECTION_RE.test(value);
}

export function isValidRouterOsId(value: string): boolean {
  return isCleanBlueprintString(value) && ROUTEROS_ID_RE.test(value);
}

export function isValidStrictIpv4(value: string): boolean {
  return STRICT_IPV4_CHARS_RE.test(value) && net.isIPv4(value);
}

export function isValidStrictIpv6(value: string): boolean {
  return STRICT_IP_CHARS_RE.test(value) && net.isIPv6(value);
}

export function isValidStrictIp(value: string): boolean {
  return STRICT_IP_CHARS_RE.test(value) && net.isIP(value) !== 0;
}

function parseStrictPrefix(prefixStr: string, maxBits: number): boolean {
  if (!DIGITS_ONLY_RE.test(prefixStr)) {
    return false;
  }
  const bits = Number(prefixStr);
  return bits >= 0 && bits <= maxBits;
}

type IpFamilyOption = 4 | 6 | 'any';
type IpVersionFamily = 4 | 6;
type DetectedIpFamily = IpVersionFamily | 0;

function detectStrictIpFamily(host: string): DetectedIpFamily {
  if (isValidStrictIpv4(host)) {
    return 4;
  }
  return isValidStrictIpv6(host) ? 6 : 0;
}

function matchesIpFamily(detected: DetectedIpFamily, family: IpFamilyOption): boolean {
  if (detected === 0) {
    return false;
  }
  return family === 'any' || detected === family;
}

function isValidCidrPrefixPart(prefix: string | undefined, detected: IpVersionFamily): boolean {
  if (prefix === undefined) {
    return true;
  }
  return parseStrictPrefix(prefix, detected === 4 ? 32 : 128);
}

function hasAllowedSlashCount(count: number, requirePrefix: boolean): boolean {
  if (requirePrefix) {
    return count === 2;
  }
  return count === 1 || count === 2;
}

function checkCidrParts(parts: readonly string[], family: IpFamilyOption): boolean {
  const host = parts[0];
  if (host === undefined) {
    return false;
  }
  const detected = detectStrictIpFamily(host);
  if (!matchesIpFamily(detected, family)) {
    return false;
  }
  return isValidCidrPrefixPart(parts[1], detected as IpVersionFamily);
}

export function isValidStrictCidr(
  value: string,
  family: IpFamilyOption = 'any',
  requirePrefix = true
): boolean {
  const parts = value.split('/');
  if (!hasAllowedSlashCount(parts.length, requirePrefix)) {
    return false;
  }
  return checkCidrParts(parts, family);
}

export function isValidMacAddress(value: string): boolean {
  if (!isCleanBlueprintString(value)) {
    return false;
  }
  const octets = value.split(':');
  return octets.length === 6 && octets.every((octet) => MAC_OCTET_RE.test(octet));
}

export function isValidWireGuardKey(value: string): boolean {
  if (!WIREGUARD_B64_RE.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 32 && decoded.toString('base64') === value;
}

function hasValidLabelLength(label: string): boolean {
  return label.length >= 1 && label.length <= 63;
}

function isValidHostnameLabel(label: string): boolean {
  if (!hasValidLabelLength(label) || !HOSTNAME_LABEL_RE.test(label)) {
    return false;
  }
  return !label.startsWith('-') && !label.endsWith('-');
}

function hasValidHostnameBounds(value: string): boolean {
  return value.length >= 1 && value.length <= 253 && isCleanBlueprintString(value);
}

export function isValidHostname(value: string): boolean {
  if (!hasValidHostnameBounds(value) || isValidStrictIpv4(value)) {
    return false;
  }
  const labels = value.split('.');
  const lastLabel = labels[labels.length - 1]!;
  if (NUMERIC_OR_HEX_LABEL_RE.test(lastLabel)) {
    return false;
  }
  return labels.every(isValidHostnameLabel);
}

function isPortInRange(num: number): boolean {
  return num >= 1 && num <= 65535;
}

function parseSinglePort(raw: string | undefined): number | null {
  if (raw === undefined || !DIGITS_ONLY_RE.test(raw)) {
    return null;
  }
  const num = Number(raw);
  return isPortInRange(num) ? num : null;
}

function parsePortPair(startRaw: string | undefined, endRaw: string | undefined): boolean {
  const start = parseSinglePort(startRaw);
  const end = parseSinglePort(endRaw);
  return start !== null && end !== null && start <= end;
}

function isValidPortRangeString(value: string): boolean {
  const parts = value.split('-');
  if (parts.length === 1) {
    return parseSinglePort(parts[0]) !== null;
  }
  return parts.length === 2 && parsePortPair(parts[0], parts[1]);
}

function normalizePortSpec(value: number | string): string {
  return typeof value === 'number' ? String(value) : value;
}

function isValidDuration(value: string): boolean {
  return isCleanBlueprintString(value) && (DURATION_RE.test(value) || HMS_DURATION_RE.test(value));
}

function formatRouterOsBool(value: boolean): 'true' | 'false' {
  return value ? 'true' : 'false';
}

function assignOptional(target: Record<string, unknown>, key: string, value: unknown): void {
  if (value !== undefined) {
    target[key] = value;
  }
}

function assignOptionalBool(
  target: Record<string, unknown>,
  key: string,
  value: boolean | undefined
): void {
  if (value !== undefined) {
    target[key] = formatRouterOsBool(value);
  }
}

function assignOptionalNumber(
  target: Record<string, unknown>,
  key: string,
  value: number | undefined
): void {
  if (value !== undefined) {
    target[key] = String(value);
  }
}

function assignOptionalPort(
  target: Record<string, unknown>,
  key: string,
  value: number | string | undefined
): void {
  if (value !== undefined) {
    target[key] = normalizePortSpec(value);
  }
}

function isValidSafeIdent(value: string): boolean {
  return isCleanBlueprintString(value) && SAFE_IDENT_RE.test(value);
}

function isValidIpOrHostname(value: string): boolean {
  return isValidStrictIp(value) || isValidHostname(value);
}

function isLoopbackOrUnspecifiedTarget(lower: string): boolean {
  return isLoopbackOrUnspecifiedIp(lower);
}

export function isValidNonLoopbackSyslogTarget(value: string): boolean {
  if (hasControlCharacters(value) || value !== value.trim()) {
    return false;
  }
  if (!isValidIpOrHostname(value)) {
    return false;
  }
  return !isLoopbackOrUnspecifiedTarget(value.toLowerCase());
}

const SAFE_IDENT_SCHEMA = z
  .string()
  .min(1)
  .max(64)
  .refine(isValidSafeIdent, 'Invalid RouterOS identifier.');

const ROUTEROS_ID_SCHEMA = z
  .string()
  .refine(isValidRouterOsId, 'Must be a valid RouterOS .id (*hex).');

const SAFE_COMMENT_SCHEMA = z
  .string()
  .min(1)
  .max(200)
  .refine(isCleanBlueprintString, 'Comment contains forbidden control or RouterOS CLI chars.');

const DURATION_SCHEMA = z
  .string()
  .refine(isValidDuration, 'Duration must match RouterOS format (e.g. 30s, 5m, 1h, 00:05:00).');

const STRICT_IPV4_SCHEMA = z
  .string()
  .refine(isValidStrictIpv4, 'Must be a strict IPv4 literal address.');

const STRICT_IPV4_OR_CIDR_SCHEMA = z
  .string()
  .refine((v) => isValidStrictCidr(v, 4, false), 'Must be a valid IPv4 address or CIDR.');

const STRICT_IPV4_CIDR_SCHEMA = z
  .string()
  .refine((v) => isValidStrictCidr(v, 4, true), 'Must be a valid IPv4 CIDR (address/prefix).');

const STRICT_ANY_CIDR_SCHEMA = z
  .string()
  .refine((v) => isValidStrictCidr(v, 'any', true), 'Must be a valid IPv4 or IPv6 CIDR.');

const HOSTNAME_SCHEMA = z
  .string()
  .refine(isValidHostname, 'Must be a valid RFC 1123 DNS hostname.');

const IP_OR_HOSTNAME_SCHEMA = z
  .string()
  .refine(isValidIpOrHostname, 'Must be a strict IPv4/IPv6 literal or valid DNS hostname.');

const WIREGUARD_KEY_SCHEMA = z
  .string()
  .refine(isValidWireGuardKey, 'Must be a canonical 32-byte base64 WireGuard key.');

const MAC_SCHEMA = z
  .string()
  .refine(isValidMacAddress, 'Must be a valid 6-octet colon-separated MAC address.');

const PORT_SPEC_SCHEMA = z.union([
  z.number().int().min(1).max(65535),
  z.string().refine(isValidPortRangeString, 'Must be a valid TCP/UDP port or start-end range.'),
]);

const FIREWALL_ADDRESS_LIST_SCHEMA = z
  .object({
    action: z.enum(['add', 'remove']).default('add'),
    ip_version: z.enum(['ipv4', 'ipv6']).default('ipv4'),
    list: SAFE_IDENT_SCHEMA.optional(),
    address: z.string().optional(),
    item_id: ROUTEROS_ID_SCHEMA.optional(),
    timeout: DURATION_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const KEEPALIVE_SECONDS_SCHEMA = z.number().int().min(1).max(65535);

const WIREGUARD_PEER_SCHEMA = z
  .object({
    interface: SAFE_IDENT_SCHEMA,
    public_key: WIREGUARD_KEY_SCHEMA,
    allowed_address: z.union([
      STRICT_ANY_CIDR_SCHEMA,
      z.array(STRICT_ANY_CIDR_SCHEMA).min(1).max(16),
    ]),
    name: SAFE_IDENT_SCHEMA.optional(),
    endpoint_address: IP_OR_HOSTNAME_SCHEMA.optional(),
    endpoint_port: z.number().int().min(1).max(65535).optional(),
    persistent_keepalive: z.union([DURATION_SCHEMA, KEEPALIVE_SECONDS_SCHEMA]).optional(),
    preshared_key: WIREGUARD_KEY_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const VLAN_PROVISION_SCHEMA = z
  .object({
    name: SAFE_IDENT_SCHEMA,
    vlan_id: z.number().int().min(1).max(4094),
    interface: SAFE_IDENT_SCHEMA,
    mtu: z.number().int().min(68).max(9216).optional(),
    ip_address: STRICT_IPV4_CIDR_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const NAT_PORT_FORWARD_SCHEMA = z
  .object({
    protocol: z.enum(['tcp', 'udp']),
    dst_port: PORT_SPEC_SCHEMA,
    to_addresses: STRICT_IPV4_SCHEMA,
    to_ports: PORT_SPEC_SCHEMA.optional(),
    in_interface: SAFE_IDENT_SCHEMA.optional(),
    in_interface_list: SAFE_IDENT_SCHEMA.optional(),
    dst_address: STRICT_IPV4_SCHEMA.optional(),
    src_address: STRICT_IPV4_OR_CIDR_SCHEMA.optional(),
    src_address_list: SAFE_IDENT_SCHEMA.optional(),
    place_before: ROUTEROS_ID_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const BGP_PEER_ADMIN_SCHEMA = z
  .object({
    connection_id: ROUTEROS_ID_SCHEMA,
    disabled: z.boolean(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const DHCP_STATIC_LEASE_SCHEMA = z
  .object({
    address: STRICT_IPV4_SCHEMA,
    mac_address: MAC_SCHEMA,
    server: SAFE_IDENT_SCHEMA.optional(),
    lease_time: DURATION_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const DNS_STATIC_RECORD_SCHEMA = z
  .object({
    name: HOSTNAME_SCHEMA,
    type: z.enum(['A', 'AAAA', 'CNAME', 'TXT']).default('A'),
    address: z.string().optional(),
    cname: HOSTNAME_SCHEMA.optional(),
    text: z
      .string()
      .min(1)
      .max(255)
      .refine(isCleanBlueprintString, 'TXT value contains forbidden characters.')
      .optional(),
    ttl: DURATION_SCHEMA.optional(),
    disabled: z.boolean().optional(),
    comment: SAFE_COMMENT_SCHEMA.optional(),
  })
  .strict();

const SYSLOG_TARGET_SCHEMA = z
  .string()
  .refine(
    isValidNonLoopbackSyslogTarget,
    'Must be a valid non-loopback IPv4/IPv6 literal or RFC 1123 hostname.'
  );

const LOGGING_ACTION_NAME_SCHEMA = z
  .string()
  .regex(
    /^[A-Za-z0-9]{1,64}$/,
    'RouterOS /system/logging/action name may contain only ASCII letters and numbers.'
  );

const REMOTE_SYSLOG_SIEM_SCHEMA = z
  .object({
    action_name: LOGGING_ACTION_NAME_SCHEMA.default('siem'),
    remote_address: SYSLOG_TARGET_SCHEMA,
    remote_port: z.number().int().min(1).max(65535).default(514),
    topics: z
      .array(z.enum(['critical', 'error', 'warning', 'account']))
      .min(1)
      .max(4)
      .default(['critical', 'error', 'account']),
    bsd_syslog: z.boolean().default(true),
  })
  .strict();

const NTP_CLIENT_HARDENING_SCHEMA = z
  .object({
    servers: z.array(IP_OR_HOSTNAME_SCHEMA).min(1).max(4),
    enabled: z.boolean().default(true),
    mode: z.enum(['unicast', 'broadcast', 'manycast', 'multicast']).default('unicast'),
    vrf: SAFE_IDENT_SCHEMA.optional(),
  })
  .strict();

interface ZodIssueLike {
  readonly path: readonly PropertyKey[];
  readonly message: string;
}

function formatZodIssue(issue: ZodIssueLike): string {
  const field = issue.path.join('.') || 'params';
  return `${field}: ${issue.message}`;
}

function parseBlueprintParams<T>(
  blueprint: BlueprintName,
  schema: z.ZodType<T>,
  raw: Record<string, unknown>
): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues.map(formatZodIssue).join('; ');
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      `Invalid parameters for blueprint '${blueprint}': ${details}`
    );
  }
  return parsed.data;
}

type FirewallAddressListInput = z.infer<typeof FIREWALL_ADDRESS_LIST_SCHEMA>;

function hasAddressListAddOnlyFields(data: FirewallAddressListInput): boolean {
  return (
    data.list !== undefined ||
    data.address !== undefined ||
    data.timeout !== undefined ||
    data.disabled !== undefined ||
    data.comment !== undefined
  );
}

function assertAddressListRemoveParams(data: FirewallAddressListInput): string {
  if (!data.item_id) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'firewall_address_list_entry requires item_id when action="remove".'
    );
  }
  if (hasAddressListAddOnlyFields(data)) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'firewall_address_list_entry forbids add-only fields (list, address, timeout, disabled, comment) when action="remove".'
    );
  }
  return data.item_id;
}

function resolveIpVersionFamily(ipVersion: 'ipv4' | 'ipv6'): IpVersionFamily {
  return ipVersion === 'ipv6' ? 6 : 4;
}

function assertNoItemIdOnAdd(itemId: string | undefined): void {
  if (itemId !== undefined) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'firewall_address_list_entry forbids item_id when action="add".'
    );
  }
}

function assertAddressListAddParams(data: FirewallAddressListInput): {
  readonly list: string;
  readonly address: string;
} {
  assertNoItemIdOnAdd(data.item_id);
  if (!data.list) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'firewall_address_list_entry requires list when action="add".'
    );
  }
  const family = resolveIpVersionFamily(data.ip_version);
  if (!data.address || !isValidStrictCidr(data.address, family, false)) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      `firewall_address_list_entry requires a valid ${data.ip_version.toUpperCase()} address or CIDR.`
    );
  }
  return { list: data.list, address: data.address };
}

function compileFirewallAddressList(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams(
    'firewall_address_list_entry',
    FIREWALL_ADDRESS_LIST_SCHEMA,
    raw
  );
  const menu =
    data.ip_version === 'ipv6' ? 'ipv6/firewall/address-list' : 'ip/firewall/address-list';
  if (data.action === 'remove') {
    const id = assertAddressListRemoveParams(data);
    return [{ rosPath: `${menu}/${id}`, httpMethod: 'DELETE', payload: {} }];
  }
  const { list, address } = assertAddressListAddParams(data);
  const payload: Record<string, unknown> = { list, address };
  assignOptional(payload, 'timeout', data.timeout);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
  return [{ rosPath: menu, httpMethod: 'PUT', payload }];
}

function formatKeepalive(raw: string | number | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  return typeof raw === 'number' ? `${raw}s` : raw;
}

function formatAllowedAddresses(raw: string | readonly string[]): string {
  return typeof raw === 'string' ? raw : raw.join(',');
}

function compileWireGuardPeer(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('wireguard_peer_onboard', WIREGUARD_PEER_SCHEMA, raw);
  const payload: Record<string, unknown> = {
    interface: data.interface,
    'public-key': data.public_key,
    'allowed-address': formatAllowedAddresses(data.allowed_address),
  };
  assignOptional(payload, 'name', data.name);
  assignOptional(payload, 'endpoint-address', data.endpoint_address);
  assignOptionalNumber(payload, 'endpoint-port', data.endpoint_port);
  assignOptional(payload, 'persistent-keepalive', formatKeepalive(data.persistent_keepalive));
  assignOptional(payload, 'preshared-key', data.preshared_key);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
  return [{ rosPath: 'interface/wireguard/peers', httpMethod: 'PUT', payload }];
}

function buildVlanIpStep(
  vlanName: string,
  ipAddress: string,
  comment: string | undefined
): SafeModeStepInput {
  const payload: Record<string, unknown> = { address: ipAddress, interface: vlanName };
  assignOptional(payload, 'comment', comment);
  return { rosPath: 'ip/address', httpMethod: 'PUT', payload };
}

function compileVlanProvision(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('vlan_interface_provision', VLAN_PROVISION_SCHEMA, raw);
  const payload: Record<string, unknown> = {
    name: data.name,
    'vlan-id': String(data.vlan_id),
    interface: data.interface,
  };
  assignOptionalNumber(payload, 'mtu', data.mtu);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
  const steps: SafeModeStepInput[] = [{ rosPath: 'interface/vlan', httpMethod: 'PUT', payload }];
  if (data.ip_address !== undefined) {
    steps.push(buildVlanIpStep(data.name, data.ip_address, data.comment));
  }
  return steps;
}

function assignNatOptionalFields(
  payload: Record<string, unknown>,
  data: z.infer<typeof NAT_PORT_FORWARD_SCHEMA>
): void {
  assignOptionalPort(payload, 'to-ports', data.to_ports);
  assignOptional(payload, 'in-interface', data.in_interface);
  assignOptional(payload, 'in-interface-list', data.in_interface_list);
  assignOptional(payload, 'dst-address', data.dst_address);
  assignOptional(payload, 'src-address', data.src_address);
  assignOptional(payload, 'src-address-list', data.src_address_list);
  assignOptional(payload, 'place-before', data.place_before);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
}

function compileNatPortForward(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('nat_port_forward', NAT_PORT_FORWARD_SCHEMA, raw);
  const payload: Record<string, unknown> = {
    chain: 'dstnat',
    action: 'dst-nat',
    protocol: data.protocol,
    'dst-port': normalizePortSpec(data.dst_port),
    'to-addresses': data.to_addresses,
  };
  assignNatOptionalFields(payload, data);
  if (data.place_before !== undefined) {
    return [{ rosPath: 'ip/firewall/nat/add', httpMethod: 'POST', payload }];
  }
  return [{ rosPath: 'ip/firewall/nat', httpMethod: 'PUT', payload }];
}

function compileBgpPeerAdminState(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('bgp_peer_admin_state', BGP_PEER_ADMIN_SCHEMA, raw);
  const payload: Record<string, unknown> = { disabled: formatRouterOsBool(data.disabled) };
  assignOptional(payload, 'comment', data.comment);
  return [
    {
      rosPath: `routing/bgp/connection/${data.connection_id}`,
      httpMethod: 'PATCH',
      payload,
    },
  ];
}

function compileDhcpStaticLease(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('dhcp_static_lease', DHCP_STATIC_LEASE_SCHEMA, raw);
  const payload: Record<string, unknown> = {
    address: data.address,
    'mac-address': data.mac_address.toUpperCase(),
  };
  assignOptional(payload, 'server', data.server);
  assignOptional(payload, 'lease-time', data.lease_time);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
  return [{ rosPath: 'ip/dhcp-server/lease', httpMethod: 'PUT', payload }];
}

type DnsStaticRecordInput = z.infer<typeof DNS_STATIC_RECORD_SCHEMA>;

function assertNoForbiddenDnsFields(forbiddenPresent: boolean, message: string): void {
  if (forbiddenPresent) {
    throw new ChangeBlueprintError('INVALID_BLUEPRINT_PARAMS', message);
  }
}

function assertValidDnsA(data: DnsStaticRecordInput): void {
  if (!data.address || !isValidStrictIpv4(data.address)) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'dns_static_record type="A" requires a strict IPv4 address.'
    );
  }
  assertNoForbiddenDnsFields(
    data.cname !== undefined || data.text !== undefined,
    'dns_static_record type="A" forbids cname and text fields.'
  );
}

function assertValidDnsAaaa(data: DnsStaticRecordInput): void {
  if (!data.address || !isValidStrictIpv6(data.address)) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'dns_static_record type="AAAA" requires a strict IPv6 address.'
    );
  }
  assertNoForbiddenDnsFields(
    data.cname !== undefined || data.text !== undefined,
    'dns_static_record type="AAAA" forbids cname and text fields.'
  );
}

function assertValidDnsCname(data: DnsStaticRecordInput): void {
  if (!data.cname) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'dns_static_record type="CNAME" requires cname target hostname.'
    );
  }
  assertNoForbiddenDnsFields(
    data.address !== undefined || data.text !== undefined,
    'dns_static_record type="CNAME" forbids address and text fields.'
  );
}

function assertValidDnsTxt(data: DnsStaticRecordInput): void {
  if (!data.text) {
    throw new ChangeBlueprintError(
      'INVALID_BLUEPRINT_PARAMS',
      'dns_static_record type="TXT" requires text value.'
    );
  }
  assertNoForbiddenDnsFields(
    data.address !== undefined || data.cname !== undefined,
    'dns_static_record type="TXT" forbids address and cname fields.'
  );
}

function assertValidDnsTarget(data: DnsStaticRecordInput): void {
  if (data.type === 'A') {
    assertValidDnsA(data);
    return;
  }
  if (data.type === 'AAAA') {
    assertValidDnsAaaa(data);
    return;
  }
  if (data.type === 'CNAME') {
    assertValidDnsCname(data);
    return;
  }
  assertValidDnsTxt(data);
}

function compileDnsStaticRecord(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('dns_static_record', DNS_STATIC_RECORD_SCHEMA, raw);
  assertValidDnsTarget(data);
  const payload: Record<string, unknown> = { name: data.name, type: data.type };
  assignOptional(payload, 'address', data.address);
  assignOptional(payload, 'cname', data.cname);
  assignOptional(payload, 'text', data.text);
  assignOptional(payload, 'ttl', data.ttl);
  assignOptionalBool(payload, 'disabled', data.disabled);
  assignOptional(payload, 'comment', data.comment);
  return [{ rosPath: 'ip/dns/static', httpMethod: 'PUT', payload }];
}

function compileNtpClientHardening(raw: Record<string, unknown>): SafeModeStepInput[] {
  const data = parseBlueprintParams('ntp_client_hardening', NTP_CLIENT_HARDENING_SCHEMA, raw);
  const payload: Record<string, unknown> = {
    enabled: formatRouterOsBool(data.enabled),
    mode: data.mode,
    servers: data.servers.join(','),
  };
  assignOptional(payload, 'vrf', data.vrf);
  return [{ rosPath: 'system/ntp/client/set', httpMethod: 'POST', payload }];
}

export interface BlueprintCompileOptions {
  readonly routerosVersion?: string;
}

const ROUTEROS_MAJOR_MINOR_RE = /^(\d+)\.(\d+)/;

function isLegacyBsdSyslogVersion(version: string | undefined): boolean {
  if (version === undefined) {
    return false;
  }
  const match = ROUTEROS_MAJOR_MINOR_RE.exec(version.trim());
  if (!match) {
    return false;
  }
  const major = Number.parseInt(match[1]!, 10);
  const minor = Number.parseInt(match[2]!, 10);
  return major === 7 && minor < 18;
}

function buildSyslogFormatFields(
  bsdSyslog: boolean,
  routerosVersion: string | undefined
): Record<string, string> {
  if (isLegacyBsdSyslogVersion(routerosVersion)) {
    return { 'bsd-syslog': formatRouterOsBool(bsdSyslog) };
  }
  return bsdSyslog
    ? { 'remote-log-format': 'syslog', 'syslog-time-format': 'bsd-syslog' }
    : { 'remote-log-format': 'default' };
}

function buildRemoteSyslogTopicSteps(
  topics: readonly string[],
  actionName: string
): SafeModeStepInput[] {
  return Array.from(new Set(topics)).map((topic) => ({
    rosPath: 'system/logging',
    httpMethod: 'PUT',
    payload: {
      topics: topic,
      action: actionName,
      disabled: 'false',
    },
  }));
}

function compileRemoteSyslogSiem(
  raw: Record<string, unknown>,
  options?: BlueprintCompileOptions
): SafeModeStepInput[] {
  const data = parseBlueprintParams('remote_syslog_siem', REMOTE_SYSLOG_SIEM_SCHEMA, raw);
  return [
    {
      rosPath: 'system/logging/action',
      httpMethod: 'PUT',
      payload: {
        name: data.action_name,
        target: 'remote',
        remote: data.remote_address,
        'remote-port': String(data.remote_port),
        ...buildSyslogFormatFields(data.bsd_syslog, options?.routerosVersion),
      },
    },
    ...buildRemoteSyslogTopicSteps(data.topics, data.action_name),
  ];
}

interface BlueprintSpec {
  readonly descriptor: BlueprintDescriptor;
  readonly compile: (
    params: Record<string, unknown>,
    options?: BlueprintCompileOptions
  ) => SafeModeStepInput[];
}

const BLUEPRINT_REGISTRY: Readonly<Record<BlueprintName, BlueprintSpec>> = Object.freeze({
  firewall_address_list_entry: {
    descriptor: {
      name: 'firewall_address_list_entry',
      summary: 'Add or remove an IPv4/IPv6 entry in a RouterOS firewall address-list.',
      target_menus: ['ip/firewall/address-list', 'ipv6/firewall/address-list'],
      required_params: ['list (add) + address (add) | item_id (remove)'],
      optional_params: ['action', 'ip_version', 'timeout', 'disabled', 'comment'],
    },
    compile: compileFirewallAddressList,
  },
  wireguard_peer_onboard: {
    descriptor: {
      name: 'wireguard_peer_onboard',
      summary: 'Onboard a WireGuard peer with validated 32-byte base64 key and allowed CIDRs.',
      target_menus: ['interface/wireguard/peers'],
      required_params: ['interface', 'public_key', 'allowed_address'],
      optional_params: [
        'name',
        'endpoint_address',
        'endpoint_port',
        'persistent_keepalive',
        'preshared_key',
        'disabled',
        'comment',
      ],
    },
    compile: compileWireGuardPeer,
  },
  vlan_interface_provision: {
    descriptor: {
      name: 'vlan_interface_provision',
      summary: 'Provision an 802.1Q VLAN interface and optionally assign an IPv4 CIDR.',
      target_menus: ['interface/vlan', 'ip/address'],
      required_params: ['name', 'vlan_id', 'interface'],
      optional_params: ['mtu', 'ip_address', 'disabled', 'comment'],
    },
    compile: compileVlanProvision,
  },
  nat_port_forward: {
    descriptor: {
      name: 'nat_port_forward',
      summary: 'Create a dstnat port-forwarding rule in /ip/firewall/nat.',
      target_menus: ['ip/firewall/nat'],
      required_params: ['protocol', 'dst_port', 'to_addresses'],
      optional_params: [
        'to_ports',
        'in_interface',
        'in_interface_list',
        'dst_address',
        'src_address',
        'src_address_list',
        'place_before',
        'disabled',
        'comment',
      ],
    },
    compile: compileNatPortForward,
  },
  bgp_peer_admin_state: {
    descriptor: {
      name: 'bgp_peer_admin_state',
      summary: 'Administratively enable or disable a BGP connection by RouterOS .id.',
      target_menus: ['routing/bgp/connection'],
      required_params: ['connection_id', 'disabled'],
      optional_params: ['comment'],
    },
    compile: compileBgpPeerAdminState,
  },
  dhcp_static_lease: {
    descriptor: {
      name: 'dhcp_static_lease',
      summary: 'Create a static IPv4 DHCP lease bound to a validated MAC address.',
      target_menus: ['ip/dhcp-server/lease'],
      required_params: ['address', 'mac_address'],
      optional_params: ['server', 'lease_time', 'disabled', 'comment'],
    },
    compile: compileDhcpStaticLease,
  },
  dns_static_record: {
    descriptor: {
      name: 'dns_static_record',
      summary: 'Create a validated static DNS A, AAAA, CNAME, or TXT record.',
      target_menus: ['ip/dns/static'],
      required_params: ['name', 'address (A/AAAA) | cname (CNAME) | text (TXT)'],
      optional_params: ['type', 'ttl', 'disabled', 'comment'],
    },
    compile: compileDnsStaticRecord,
  },
  ntp_client_hardening: {
    descriptor: {
      name: 'ntp_client_hardening',
      summary: 'Harden /system/ntp/client with explicit trusted NTP servers and mode.',
      target_menus: ['system/ntp/client'],
      required_params: ['servers'],
      optional_params: ['enabled', 'mode', 'vrf'],
    },
    compile: compileNtpClientHardening,
  },
  remote_syslog_siem: {
    descriptor: {
      name: 'remote_syslog_siem',
      summary:
        'Configure a non-loopback remote SIEM syslog target in /system/logging/action and bind security topics in /system/logging.',
      target_menus: ['system/logging/action', 'system/logging'],
      required_params: ['remote_address'],
      optional_params: ['action_name', 'remote_port', 'topics', 'bsd_syslog'],
    },
    compile: compileRemoteSyslogSiem,
  },
});

const BLUEPRINT_CATALOG: readonly BlueprintDescriptor[] = Object.freeze(
  BLUEPRINT_NAMES.map((name) => BLUEPRINT_REGISTRY[name].descriptor)
);

const BLUEPRINT_NAME_SET: ReadonlySet<string> = new Set(BLUEPRINT_NAMES);

export function listChangeBlueprints(): readonly BlueprintDescriptor[] {
  return BLUEPRINT_CATALOG;
}

export function compileChangeBlueprint(
  name: string,
  params: Record<string, unknown>,
  options?: BlueprintCompileOptions
): BlueprintCompilationResult {
  if (!BLUEPRINT_NAME_SET.has(name)) {
    throw new ChangeBlueprintError(
      'UNKNOWN_BLUEPRINT',
      `Unknown change blueprint '${name}'. Supported blueprints: ${BLUEPRINT_NAMES.join(', ')}.`
    );
  }
  const blueprintName = name as BlueprintName;
  const spec = BLUEPRINT_REGISTRY[blueprintName];
  return {
    blueprint: blueprintName,
    summary: spec.descriptor.summary,
    steps: spec.compile(params, options),
  };
}
