// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { hasControlCharacters } from '../security/redactor.js';
import { MikrotikRestError, type MikrotikRestClient } from './client.js';
import { parseRouterOsVersion, type ParsedRouterOsVersion } from './normalizers.js';

export interface MenuSchemaInspection {
  readonly menu_path: string;
  readonly routeros_version: string;
  readonly source: 'live_console_inspect' | 'static_compatibility_dictionary';
  readonly attributes: readonly string[];
  readonly child_commands: readonly string[];
  readonly version_notes: readonly string[];
  readonly warning?: string;
}

export interface PayloadValidationResult {
  readonly valid: boolean;
  readonly unknownKeys: readonly string[];
  readonly suggestions: readonly string[];
  readonly warning?: string;
}

export interface ConsoleSchemaInspectorOptions {
  readonly maxEntries?: number;
  readonly ttlMs?: number;
  readonly now?: () => number;
}

export const DEFAULT_SCHEMA_CACHE_MAX_ENTRIES = 128;
export const DEFAULT_SCHEMA_CACHE_TTL_MS = 3_600_000;

interface CachedMenuSchemaEntry {
  readonly value: MenuSchemaInspection;
  readonly expiresAtMs: number;
}

const MENU_SEGMENT_RE = /^[a-z0-9-]+$/;
const ATTR_NAME_RE = /^[a-z][a-z0-9.-]*$/;
const DEGRADABLE_INSPECT_STATUSES: ReadonlySet<number> = new Set([400, 403, 404]);

export class ConsoleInspectError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ConsoleInspectError';
    this.code = code;
  }
}

interface RenamedAttrRule {
  readonly legacyKey: string;
  readonly modernKey: string;
  readonly sinceMajor: number;
  readonly sinceMinor: number;
  readonly note: string;
}

interface StaticMenuSchemaDef {
  readonly attributes: readonly string[];
  readonly childCommands: readonly string[];
  readonly versionNotes: readonly string[];
  readonly renames?: readonly RenamedAttrRule[];
}

const STANDARD_CRUD_COMMANDS = ['add', 'set', 'remove', 'print', 'enable', 'disable'] as const;
const ORDERED_CRUD_COMMANDS = [
  'add',
  'set',
  'remove',
  'print',
  'enable',
  'disable',
  'move',
] as const;

const FIREWALL_FILTER_ATTRS = [
  'chain',
  'action',
  'protocol',
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'src-port',
  'dst-port',
  'in-interface',
  'out-interface',
  'in-interface-list',
  'out-interface-list',
  'connection-state',
  'connection-nat-state',
  'icmp-options',
  'jump-target',
  'limit',
  'dst-limit',
  'tcp-flags',
  'hw-offload',
  'log',
  'log-prefix',
  'place-before',
  'disabled',
  'comment',
] as const;

const FIREWALL_NAT_ATTRS = [
  'chain',
  'action',
  'protocol',
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'src-port',
  'dst-port',
  'in-interface',
  'out-interface',
  'in-interface-list',
  'out-interface-list',
  'to-addresses',
  'to-ports',
  'log',
  'log-prefix',
  'place-before',
  'disabled',
  'comment',
] as const;

const FIREWALL_MANGLE_ATTRS = [
  'chain',
  'action',
  'protocol',
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'src-port',
  'dst-port',
  'in-interface',
  'out-interface',
  'in-interface-list',
  'out-interface-list',
  'connection-state',
  'new-connection-mark',
  'new-packet-mark',
  'new-routing-mark',
  'passthrough',
  'log',
  'log-prefix',
  'place-before',
  'disabled',
  'comment',
] as const;

const FIREWALL_RAW_ATTRS = [
  'chain',
  'action',
  'protocol',
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'src-port',
  'dst-port',
  'in-interface',
  'out-interface',
  'in-interface-list',
  'out-interface-list',
  'log',
  'log-prefix',
  'place-before',
  'disabled',
  'comment',
] as const;

const ORDERED_CHAIN_NOTE =
  'Ordered chain menu; use place-before to preserve exact rule order during inserts and rollbacks.';

const STATIC_SCHEMA_DICTIONARY: Readonly<Record<string, StaticMenuSchemaDef>> = Object.freeze({
  'ip/service': {
    attributes: ['name', 'port', 'certificate', 'tls-version', 'vrf', 'disabled'],
    childCommands: ['set', 'print', 'enable', 'disable'],
    versionNotes: [
      'RouterOS >= 7.24 renamed /ip/service "address" to "available-from".',
      'RouterOS >= 7.13 enforces tls-version="only-1.2" or "any" for www-ssl/api-ssl.',
    ],
    renames: [
      {
        legacyKey: 'address',
        modernKey: 'available-from',
        sinceMajor: 7,
        sinceMinor: 24,
        note: 'RouterOS >= 7.24 renamed /ip/service "address" to "available-from".',
      },
    ],
  },
  'interface/wifi': {
    attributes: [
      'name',
      'configuration',
      'security',
      'channel',
      'datapath',
      'master-interface',
      'mac-address',
      'arp',
      'mtu',
      'l2mtu',
      'disabled',
      'comment',
    ],
    childCommands: [
      ...STANDARD_CRUD_COMMANDS,
      'security',
      'configuration',
      'channel',
      'datapath',
      'provisioning',
      'capsman',
      'registration-table',
    ],
    versionNotes: [
      'RouterOS >= 7.13 replaced /interface/wifiwave2 with /interface/wifi; legacy /interface/wireless applies only to older wireless packages.',
    ],
  },
  'interface/wifiwave2': {
    attributes: ['name', 'configuration', 'security', 'channel', 'datapath', 'disabled', 'comment'],
    childCommands: ['print', 'set'],
    versionNotes: [
      'Deprecated in RouterOS >= 7.13; migrate references from /interface/wifiwave2 to /interface/wifi.',
    ],
  },
  'ip/firewall/filter': {
    attributes: FIREWALL_FILTER_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ip/firewall/nat': {
    attributes: FIREWALL_NAT_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ip/firewall/mangle': {
    attributes: FIREWALL_MANGLE_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ip/firewall/raw': {
    attributes: FIREWALL_RAW_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ipv6/firewall/filter': {
    attributes: FIREWALL_FILTER_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ipv6/firewall/nat': {
    attributes: FIREWALL_NAT_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ipv6/firewall/mangle': {
    attributes: FIREWALL_MANGLE_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ipv6/firewall/raw': {
    attributes: FIREWALL_RAW_ATTRS,
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'ip/firewall/address-list': {
    attributes: ['list', 'address', 'timeout', 'disabled', 'comment'],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['Supports comment markers and timeout durations on RouterOS 7.13..7.25+.'],
  },
  'ip/address': {
    attributes: ['address', 'network', 'interface', 'disabled', 'comment'],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['Standard IPv4 interface addressing table in RouterOS v7.'],
  },
  'ip/route': {
    attributes: [
      'dst-address',
      'gateway',
      'distance',
      'scope',
      'target-scope',
      'vrf-interface',
      'check-gateway',
      'blackhole',
      'suppress-hw-offload',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RouterOS v7 uses "routing-table" instead of legacy v6 "routing-mark".',
      'blackhole is a bare flag attribute on RouterOS v7 CLI.',
    ],
    renames: [
      {
        legacyKey: 'routing-mark',
        modernKey: 'routing-table',
        sinceMajor: 7,
        sinceMinor: 0,
        note: 'RouterOS v7 replaced "routing-mark" with "routing-table".',
      },
    ],
  },
  'ip/dns': {
    attributes: [
      'servers',
      'allow-remote-requests',
      'use-doh-server',
      'verify-doh-cert',
      'cache-size',
      'cache-max-ttl',
      'max-udp-packet-size',
      'max-concurrent-queries',
      'max-concurrent-tcp-sessions',
      'mdns-repeat-ifaces',
      'vrf',
    ],
    childCommands: ['set', 'print', 'static', 'cache', 'adlist'],
    versionNotes: ['RouterOS >= 7.15 added /ip/dns/adlist and vrf support on /ip/dns.'],
  },
  'ip/dns/static': {
    attributes: [
      'name',
      'regexp',
      'type',
      'address',
      'cname',
      'text',
      'ttl',
      'match-subdomain',
      'forward-to',
      'address-list',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['RouterOS >= 7.14 expanded static DNS record types including FWD and NXDOMAIN.'],
  },
  'ip/dhcp-server/lease': {
    attributes: [
      'address',
      'mac-address',
      'client-id',
      'server',
      'address-lists',
      'lease-time',
      'rate-limit',
      'dhcp-option',
      'dhcp-option-set',
      'block-access',
      'use-src-mac',
      'disabled',
      'comment',
    ],
    childCommands: [...STANDARD_CRUD_COMMANDS, 'make-static'],
    versionNotes: ['Static DHCPv4 reservations in RouterOS 7.13..7.25+.'],
  },
  'interface/vlan': {
    attributes: [
      'name',
      'vlan-id',
      'interface',
      'mtu',
      'arp',
      'arp-timeout',
      'use-service-tag',
      'loop-protect',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['IEEE 802.1Q / 802.1ad VLAN interface table.'],
  },
  'interface/wireguard': {
    attributes: ['name', 'listen-port', 'mtu', 'private-key', 'disabled', 'comment'],
    childCommands: [...STANDARD_CRUD_COMMANDS, 'peers'],
    versionNotes: ['public-key is derived read-only on /interface/wireguard.'],
  },
  'interface/wireguard/peers': {
    attributes: [
      'interface',
      'name',
      'public-key',
      'preshared-key',
      'allowed-address',
      'endpoint-address',
      'endpoint-port',
      'persistent-keepalive',
      'client-address',
      'client-dns',
      'client-endpoint',
      'client-keepalive',
      'client-listen-port',
      'responder',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RouterOS >= 7.14 added peer "name", "responder", and "client-*" provisioning fields on /interface/wireguard/peers.',
    ],
  },
  'routing/bgp/connection': {
    attributes: [
      'name',
      'remote.address',
      'remote.as',
      'remote.port',
      'local.role',
      'local.address',
      'local.port',
      'as',
      'templates',
      'routing-table',
      'vrf',
      'address-families',
      'use-bfd',
      'hold-time',
      'keepalive-time',
      'connect',
      'listen',
      'multihop',
      'nexthop-choice',
      'output.network',
      'output.filter-chain',
      'output.redistribute',
      'output.default-originate',
      'input.filter',
      'input.limit-process-routes-ipv4',
      'input.limit-process-routes-ipv6',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RouterOS v7 uses dotted attribute namespaces (remote.*, local.*, input.*, output.*).',
      'RouterOS >= 7.17 expanded BGP EVPN and RPKI integration options.',
    ],
  },
  'routing/filter/rule': {
    attributes: ['chain', 'rule', 'disabled', 'comment', 'place-before'],
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'queue/simple': {
    attributes: [
      'name',
      'target',
      'dst',
      'parent',
      'priority',
      'queue',
      'limit-at',
      'max-limit',
      'burst-limit',
      'burst-threshold',
      'burst-time',
      'bucket-size',
      'packet-marks',
      'place-before',
      'disabled',
      'comment',
    ],
    childCommands: ORDERED_CRUD_COMMANDS,
    versionNotes: [ORDERED_CHAIN_NOTE],
  },
  'system/ntp/client': {
    attributes: ['enabled', 'mode', 'servers', 'vrf'],
    childCommands: ['set', 'print', 'servers'],
    versionNotes: [
      'RouterOS >= 7.13 supports comma-separated "servers" on /system/ntp/client or /system/ntp/client/servers.',
    ],
  },
  'ip/ipsec/profile': {
    attributes: [
      'name',
      'hash-algorithm',
      'enc-algorithm',
      'dh-group',
      'lifetime',
      'nat-traversal',
      'dpd-interval',
      'dpd-maximum-failures',
      'proposal-check',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['IKE/IPsec Phase 1 profile parameters in RouterOS v7.'],
  },
  'ip/ipsec/proposal': {
    attributes: [
      'name',
      'auth-algorithms',
      'enc-algorithms',
      'lifetime',
      'pfs-group',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: ['IPsec Phase 2 proposal parameters in RouterOS v7.'],
  },
  container: {
    attributes: [
      'name',
      'remote-image',
      'file',
      'interface',
      'root-dir',
      'envlist',
      'mounts',
      'dns',
      'hostname',
      'domain-name',
      'cmd',
      'entrypoint',
      'workdir',
      'logging',
      'start-on-boot',
      'ram-high',
      'stop-signal',
      'comment',
    ],
    childCommands: ['add', 'set', 'remove', 'print', 'start', 'stop', 'config', 'mounts'],
    versionNotes: [
      'RouterOS >= 7.16 added ram-high and stop-signal on /container; /container/envs remains blocked for secret safety.',
    ],
  },
  'tool/netwatch': {
    attributes: [
      'name',
      'host',
      'type',
      'interval',
      'timeout',
      'port',
      'http-codes',
      'thr-avg',
      'thr-loss-percent',
      'thr-max',
      'src-address',
      'startup-delay',
      'test-script',
      'up-script',
      'down-script',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RouterOS v7 extended /tool/netwatch with icmp, tcp-conn, http-get, https-get, dns, and simple probe types.',
    ],
  },
  certificate: {
    attributes: [
      'name',
      'common-name',
      'days-valid',
      'key-size',
      'key-type',
      'key-usage',
      'subject-alt-name',
      'trusted',
      'crl-host',
    ],
    childCommands: ['print'],
    versionNotes: [
      'Read-only certificate lifecycle metadata only; certificate mutations remain permanently denylisted.',
    ],
  },
  'system/logging/action': {
    attributes: [
      'name',
      'target',
      'remote',
      'remote-port',
      'remote-protocol',
      'src-address',
      'syslog-facility',
      'syslog-severity',
      'syslog-time-format',
      'vrf',
      'memory-lines',
      'memory-stop-on-full',
      'disk-file-count',
      'disk-file-name',
      'disk-lines-per-file',
      'disk-stop-on-full',
      'remember',
      'comment',
    ],
    renames: [
      {
        legacyKey: 'bsd-syslog',
        modernKey: 'remote-log-format',
        sinceMajor: 7,
        sinceMinor: 18,
        note: 'RouterOS >= 7.18 replaced bsd-syslog with remote-log-format=syslog and syslog-time-format=bsd-syslog.',
      },
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RouterOS >= 7.18 replaced boolean bsd-syslog with remote-log-format ("default"|"syslog"|"cef") and syslog-time-format ("bsd-syslog"|"iso8601").',
    ],
  },
  'ipv6/nd/prefix': {
    attributes: [
      'prefix',
      'interface',
      'autonomous',
      'on-link',
      'preferred-lifetime',
      'valid-lifetime',
      '6to4-interface',
      'disabled',
      'comment',
    ],
    childCommands: STANDARD_CRUD_COMMANDS,
    versionNotes: [
      'RFC 4861 IPv6 Neighbor Discovery prefix table; on-link and autonomous are strict boolean flags (yes|no|true|false).',
    ],
  },
  'ipv6/nd/prefix/default': {
    attributes: ['autonomous', 'on-link', 'preferred-lifetime', 'valid-lifetime'],
    childCommands: ['set', 'print'],
    versionNotes: [
      'Singleton menu defining default IPv6 ND prefix flags and lifetimes; mutate via POST ipv6/nd/prefix/default/set.',
    ],
  },
  'interface/bridge/settings': {
    attributes: [
      'use-ip-firewall',
      'use-ip-firewall-for-vlan',
      'use-ip-firewall-for-pppoe',
      'allow-fast-path',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for global bridge firewall and fast-path settings.'],
  },
  'ip/dhcp-server/config': {
    attributes: ['store-leases-disk', 'radius-password', 'accounting', 'interim-update'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for global DHCPv4 server persistence and RADIUS accounting.'],
  },
  'ip/tftp/settings': {
    attributes: ['max-block-size'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for TFTP server settings.'],
  },
  'ip/ipsec/settings': {
    attributes: ['accounting', 'interim-update', 'xauth-use-radius'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for IPsec global accounting and XAuth settings.'],
  },
  'ip/traffic-flow': {
    attributes: [
      'enabled',
      'interfaces',
      'cache-entries',
      'active-flow-timeout',
      'inactive-flow-timeout',
      'packet-sampling',
      'sampling-interval',
      'sampling-space',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for NetFlow/IPFIX traffic-flow collector export.'],
  },
  'system/ntp/server': {
    attributes: [
      'enabled',
      'broadcast',
      'broadcast-addresses',
      'multicast',
      'manycast',
      'use-local-clock',
      'local-clock-stratum',
      'vrf',
      'auth-key',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for RouterOS v7 built-in NTP server.'],
  },
  'system/note': {
    attributes: ['note', 'show-at-login', 'show-at-cli-login'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for login banner note configuration.'],
  },
  'system/health/settings': {
    attributes: [
      'cpu-overtemp-check',
      'cpu-overtemp-threshold',
      'cpu-overtemp-startup-delay',
      'fan-full-speed-temp',
      'fan-min-speed-percent',
      'fan-target-temp',
      'fan-control-interval',
      'fan-mode',
      'use-fan',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for hardware thermal and fan control settings.'],
  },
  'routing/settings': {
    attributes: ['single-process', 'dynamic-in-chain'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for RouterOS v7 routing engine global settings.'],
  },
  'mpls/settings': {
    attributes: ['allow-fast-path', 'dynamic-label-range', 'propagate-ttl'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for MPLS global settings.'],
  },
  'interface/detect-internet': {
    attributes: [
      'detect-interface-list',
      'lan-interface-list',
      'wan-interface-list',
      'internet-interface-list',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for Detect Internet interface-list bindings.'],
  },
  'interface/wifi/cap': {
    attributes: [
      'enabled',
      'discovery-interfaces',
      'caps-man-addresses',
      'caps-man-names',
      'caps-man-certificate-common-names',
      'certificate',
      'lock-to-caps-man',
      'slaves-static',
      'slaves-datapath',
    ],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for RouterOS v7 Wi-Fi CAP (CAPsMAN client) configuration.'],
  },
  'interface/bridge/mlag': {
    attributes: ['bridge', 'peer-port', 'priority'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for Multi-Chassis Link Aggregation (MLAG).'],
  },
  'tool/graphing': {
    attributes: ['store-every', 'page-refresh'],
    childCommands: ['set', 'print'],
    versionNotes: ['Singleton menu for RouterOS resource/interface graphing settings.'],
  },
});

function trimEdgeSlashes(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === '/') {
    start += 1;
  }
  while (end > start && value[end - 1] === '/') {
    end -= 1;
  }
  return value.slice(start, end);
}

function hasForbiddenInspectChars(raw: string): boolean {
  return hasControlCharacters(raw) || raw.includes('\\') || raw.includes('?') || raw.includes('#');
}

function assertValidInspectSegments(segments: readonly string[]): void {
  if (!segments.every((seg) => MENU_SEGMENT_RE.test(seg))) {
    throw new ConsoleInspectError(
      'INVALID_MENU_PATH',
      'menuPath must consist of lowercase RouterOS menu segments separated by "/".'
    );
  }
  if (segments[0] === 'rest' || segments.at(-1) === 'rest') {
    throw new ConsoleInspectError('INVALID_MENU_PATH', 'Omit "rest/" prefix from menuPath.');
  }
}

export function normalizeInspectMenuPath(rawMenuPath: string): string {
  if (hasForbiddenInspectChars(rawMenuPath)) {
    throw new ConsoleInspectError('INVALID_MENU_PATH', 'menuPath contains forbidden characters.');
  }
  const trimmed = trimEdgeSlashes(rawMenuPath.trim());
  const segments = trimmed.split('/');
  assertValidInspectSegments(segments);
  return segments.join('/');
}

function normalizeCacheCap(maxEntries: number | undefined): number {
  if (maxEntries === undefined) {
    return DEFAULT_SCHEMA_CACHE_MAX_ENTRIES;
  }
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError('maxEntries must be a positive integer.');
  }
  return maxEntries;
}

function isVersionAtLeast(parsed: ParsedRouterOsVersion, major: number, minor: number): boolean {
  if (parsed.major !== major) {
    return parsed.major > major;
  }
  return parsed.minor >= minor;
}

function applyRenameRuleToSet(
  attrSet: Set<string>,
  rule: RenamedAttrRule,
  parsed: ParsedRouterOsVersion | null
): void {
  if (parsed === null) {
    attrSet.add(rule.legacyKey);
    attrSet.add(rule.modernKey);
    return;
  }
  if (isVersionAtLeast(parsed, rule.sinceMajor, rule.sinceMinor)) {
    attrSet.add(rule.modernKey);
    attrSet.delete(rule.legacyKey);
    return;
  }
  attrSet.add(rule.legacyKey);
  attrSet.delete(rule.modernKey);
}

function resolveStaticAttributes(
  def: StaticMenuSchemaDef,
  parsed: ParsedRouterOsVersion | null
): string[] {
  const attrSet = new Set(def.attributes);
  for (const rule of def.renames ?? []) {
    applyRenameRuleToSet(attrSet, rule, parsed);
  }
  return Array.from(attrSet).sort((a, b) => a.localeCompare(b));
}

function lookupStaticSchemaDef(menuPath: string): StaticMenuSchemaDef | undefined {
  return Object.hasOwn(STATIC_SCHEMA_DICTIONARY, menuPath)
    ? STATIC_SCHEMA_DICTIONARY[menuPath]
    : undefined;
}

function buildStaticInspection(
  menuPath: string,
  routerosVersion: string,
  warning: string
): MenuSchemaInspection {
  const def = lookupStaticSchemaDef(menuPath);
  if (!def) {
    return {
      menu_path: menuPath,
      routeros_version: routerosVersion,
      source: 'static_compatibility_dictionary',
      attributes: [],
      child_commands: [],
      version_notes: [
        `No offline static schema entry exists for '/${menuPath}'; payload attribute validation degraded safely.`,
      ],
      warning,
    };
  }
  const parsed = parseRouterOsVersion(routerosVersion);
  return {
    menu_path: menuPath,
    routeros_version: routerosVersion,
    source: 'static_compatibility_dictionary',
    attributes: resolveStaticAttributes(def, parsed),
    child_commands: [...def.childCommands].sort((a, b) => a.localeCompare(b)),
    version_notes: [...def.versionNotes],
    warning,
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readRowString(row: Record<string, unknown>, key: string): string | undefined {
  const val = row[key];
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function isSyntaxRowExcluded(row: Record<string, unknown>, allowExplanations: boolean): boolean {
  const symType = row['symbol-type'];
  if (symType === 'collection') {
    return true;
  }
  return !allowExplanations && symType === 'explanation';
}

function readValidAttrName(candidate: string | undefined): string | undefined {
  return candidate !== undefined && ATTR_NAME_RE.test(candidate) ? candidate : undefined;
}

function extractSyntaxAttribute(
  row: Record<string, unknown>,
  allowSubcommandExplanations: boolean
): string | undefined {
  if (isSyntaxRowExcluded(row, allowSubcommandExplanations)) {
    return undefined;
  }
  return readValidAttrName(readRowString(row, 'symbol') ?? readRowString(row, 'name'));
}

function collectSyntaxAttribute(
  entry: unknown,
  attrs: Set<string>,
  allowSubcommandExplanations: boolean
): void {
  if (!isPlainRecord(entry)) {
    return;
  }
  const attr = extractSyntaxAttribute(entry, allowSubcommandExplanations);
  if (attr !== undefined) {
    attrs.add(attr);
  }
}

function extractSyntaxAttributes(raw: unknown, allowSubcommandExplanations = false): string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const attrs = new Set<string>();
  for (const entry of raw) {
    collectSyntaxAttribute(entry, attrs, allowSubcommandExplanations);
  }
  return Array.from(attrs).sort((a, b) => a.localeCompare(b));
}

function isSelfChildRow(row: Record<string, unknown>): boolean {
  return readRowString(row, 'type') === 'self';
}

function classifyNamedChildRow(
  name: string,
  nodeType: string | undefined,
  commands: Set<string>,
  argAttrs: Set<string>
): void {
  if (nodeType === 'arg' && ATTR_NAME_RE.test(name)) {
    argAttrs.add(name);
    return;
  }
  if (MENU_SEGMENT_RE.test(name)) {
    commands.add(name);
  }
}

function classifyChildRow(
  row: Record<string, unknown>,
  commands: Set<string>,
  argAttrs: Set<string>
): void {
  const name = isSelfChildRow(row) ? undefined : readRowString(row, 'name');
  if (name === undefined) {
    return;
  }
  classifyNamedChildRow(name, readRowString(row, 'node-type'), commands, argAttrs);
}

function parseChildInspectResponse(raw: unknown): {
  readonly commands: string[];
  readonly argAttrs: string[];
} {
  if (!Array.isArray(raw)) {
    return { commands: [], argAttrs: [] };
  }
  const commands = new Set<string>();
  const argAttrs = new Set<string>();
  for (const entry of raw) {
    if (isPlainRecord(entry)) {
      classifyChildRow(entry, commands, argAttrs);
    }
  }
  return {
    commands: Array.from(commands).sort((a, b) => a.localeCompare(b)),
    argAttrs: Array.from(argAttrs).sort((a, b) => a.localeCompare(b)),
  };
}

function pickMutatingSubcommands(commands: readonly string[]): string[] {
  const found: string[] = [];
  if (commands.includes('set')) {
    found.push('set');
  }
  if (commands.includes('add')) {
    found.push('add');
  }
  return found;
}

async function fetchSingleSubcommandChildAttrs(
  client: MikrotikRestClient,
  commaPath: string,
  subCmd: string
): Promise<string[]> {
  try {
    const raw = await client.postCommand<unknown>('console/inspect', {
      request: 'child',
      path: `${commaPath},${subCmd}`,
    });
    return parseChildInspectResponse(raw).argAttrs;
  } catch {
    return [];
  }
}

async function fetchSubcommandFallbackSyntaxAttrs(
  client: MikrotikRestClient,
  commaPath: string,
  subCmd: string
): Promise<string[]> {
  try {
    const raw = await client.postCommand<unknown>('console/inspect', {
      request: 'syntax',
      path: `${commaPath},${subCmd}`,
    });
    return extractSyntaxAttributes(raw, true);
  } catch {
    return [];
  }
}

async function fetchSubcommandSyntaxAttrs(
  client: MikrotikRestClient,
  commaPath: string,
  commands: readonly string[]
): Promise<string[]> {
  const subCmds = pickMutatingSubcommands(commands);
  if (subCmds.length === 0) {
    return [];
  }
  const childLists = await Promise.all(
    subCmds.map((subCmd) => fetchSingleSubcommandChildAttrs(client, commaPath, subCmd))
  );
  const childMerged = childLists.reduce<string[]>((acc, list) => mergeUniqueSorted(acc, list), []);
  if (childMerged.length > 0) {
    return childMerged;
  }
  return fetchSubcommandFallbackSyntaxAttrs(client, commaPath, subCmds[0]!);
}

function mergeUniqueSorted(first: readonly string[], second: readonly string[]): string[] {
  return Array.from(new Set([...first, ...second])).sort((a, b) => a.localeCompare(b));
}

function readDegradableHttpStatus(err: unknown): number | undefined {
  if (!(err instanceof MikrotikRestError) || err.status === undefined) {
    return undefined;
  }
  if (err.code === 'INSUFFICIENT_POLICY' || DEGRADABLE_INSPECT_STATUSES.has(err.status)) {
    return err.status;
  }
  return undefined;
}

function extractResourceVersion(res: Record<string, unknown>): string {
  const raw = res.version;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim();
  }
  return 'unknown';
}

async function resolveRouterOsVersion(
  client: MikrotikRestClient,
  explicitVersion?: string
): Promise<string> {
  const trimmed = explicitVersion?.trim();
  if (trimmed) {
    return trimmed;
  }
  try {
    const res = await client.get<Record<string, unknown>>('system/resource');
    return extractResourceVersion(res);
  } catch {
    return 'unknown';
  }
}

async function queryLiveMenuSchema(
  client: MikrotikRestClient,
  menuPath: string,
  routerosVersion: string
): Promise<MenuSchemaInspection> {
  const commaPath = menuPath.replaceAll('/', ',');
  const [syntaxRaw, childRaw] = await Promise.all([
    client.postCommand<unknown>('console/inspect', { request: 'syntax', path: commaPath }),
    client.postCommand<unknown>('console/inspect', { request: 'child', path: commaPath }),
  ]);
  const parsedChild = parseChildInspectResponse(childRaw);
  let attributes = mergeUniqueSorted(extractSyntaxAttributes(syntaxRaw), parsedChild.argAttrs);
  if (attributes.length === 0) {
    attributes = await fetchSubcommandSyntaxAttrs(client, commaPath, parsedChild.commands);
  }
  const staticNotes = lookupStaticSchemaDef(menuPath)?.versionNotes ?? [];
  return {
    menu_path: menuPath,
    routeros_version: routerosVersion,
    source: 'live_console_inspect',
    attributes,
    child_commands: parsedChild.commands,
    version_notes: [...staticNotes],
  };
}

function matchRenameSuggestion(
  key: string,
  rule: RenamedAttrRule,
  allowedAttrs: ReadonlySet<string>
): string | undefined {
  if (key === rule.legacyKey && allowedAttrs.has(rule.modernKey)) {
    return `Use "${rule.modernKey}" instead of "${key}" (${rule.note})`;
  }
  if (key === rule.modernKey && allowedAttrs.has(rule.legacyKey)) {
    return `Use "${rule.legacyKey}" instead of "${key}" on RouterOS < ${rule.sinceMajor}.${rule.sinceMinor}.`;
  }
  return undefined;
}

function findRenameSuggestion(
  menuPath: string,
  key: string,
  allowedAttrs: ReadonlySet<string>
): string | undefined {
  const rules = lookupStaticSchemaDef(menuPath)?.renames ?? [];
  for (const rule of rules) {
    const match = matchRenameSuggestion(key, rule, allowedAttrs);
    if (match !== undefined) {
      return match;
    }
  }
  return undefined;
}

function isPrefixLikeMatch(normalizedKey: string, attr: string): boolean {
  if (normalizedKey.length < 3) {
    return false;
  }
  return attr.startsWith(normalizedKey) || normalizedKey.startsWith(attr);
}

function findFuzzySuggestion(
  key: string,
  allowedAttrs: ReadonlySet<string>,
  attributes: readonly string[]
): string | undefined {
  const normalized = key.replaceAll('_', '-').toLowerCase();
  if (allowedAttrs.has(normalized)) {
    return `Did you mean "${normalized}" instead of "${key}"?`;
  }
  const candidate = attributes.find((attr) => isPrefixLikeMatch(normalized, attr));
  return candidate !== undefined ? `Did you mean "${candidate}" instead of "${key}"?` : undefined;
}

function buildSuggestionForUnknownKey(
  menuPath: string,
  key: string,
  allowedAttrs: ReadonlySet<string>,
  attributes: readonly string[]
): string | undefined {
  return (
    findRenameSuggestion(menuPath, key, allowedAttrs) ??
    findFuzzySuggestion(key, allowedAttrs, attributes)
  );
}

function buildValidationOutcome(
  menuPath: string,
  payload: Record<string, unknown>,
  inspection: MenuSchemaInspection
): PayloadValidationResult {
  if (inspection.attributes.length === 0) {
    return {
      valid: true,
      unknownKeys: [],
      suggestions: [],
      ...(inspection.warning !== undefined ? { warning: inspection.warning } : {}),
    };
  }
  const allowedAttrs = new Set(inspection.attributes);
  const unknownKeys = Object.keys(payload).filter((k) => k !== '.id' && !allowedAttrs.has(k));
  const suggestions = unknownKeys
    .map((k) => buildSuggestionForUnknownKey(menuPath, k, allowedAttrs, inspection.attributes))
    .filter((s): s is string => s !== undefined);
  return {
    valid: unknownKeys.length === 0,
    unknownKeys,
    suggestions,
    ...(inspection.warning !== undefined ? { warning: inspection.warning } : {}),
  };
}

function normalizeCacheTtlMs(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw) || raw < 1) {
    return DEFAULT_SCHEMA_CACHE_TTL_MS;
  }
  return Math.trunc(raw);
}

interface CachedRouterVersionEntry {
  readonly version: string;
  readonly expiresAtMs: number;
}

export class ConsoleSchemaInspector {
  private readonly cache = new Map<string, CachedMenuSchemaEntry>();
  private readonly versionCache = new Map<string, CachedRouterVersionEntry>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(options: ConsoleSchemaInspectorOptions = {}) {
    this.maxEntries = normalizeCacheCap(options.maxEntries);
    this.ttlMs = normalizeCacheTtlMs(options.ttlMs);
    this.now = options.now ?? (() => Date.now());
  }

  getCacheSize(): number {
    return this.cache.size;
  }

  clearCache(): void {
    this.cache.clear();
    this.versionCache.clear();
  }

  private getCachedVersion(routerId: string): string | undefined {
    const hit = this.versionCache.get(routerId);
    if (!hit) {
      return undefined;
    }
    if (this.now() >= hit.expiresAtMs) {
      this.versionCache.delete(routerId);
      return undefined;
    }
    return hit.version;
  }

  private async resolveCachedRouterOsVersion(
    client: MikrotikRestClient,
    explicitVersion?: string
  ): Promise<string> {
    const trimmed = explicitVersion?.trim();
    if (trimmed) {
      return trimmed;
    }
    const cachedVer = this.getCachedVersion(client.router.router_id);
    if (cachedVer !== undefined) {
      return cachedVer;
    }
    const liveVer = await resolveRouterOsVersion(client);
    if (liveVer !== 'unknown') {
      this.versionCache.set(client.router.router_id, {
        version: liveVer,
        expiresAtMs: this.now() + this.ttlMs,
      });
    }
    return liveVer;
  }

  private getCached(cacheKey: string): MenuSchemaInspection | undefined {
    const hit = this.cache.get(cacheKey);
    if (hit === undefined) {
      return undefined;
    }
    this.cache.delete(cacheKey);
    if (this.now() >= hit.expiresAtMs) {
      return undefined;
    }
    this.cache.set(cacheKey, hit);
    return hit.value;
  }

  private evictOldestIfFull(): void {
    if (this.cache.size < this.maxEntries) {
      return;
    }
    const oldestKey = this.cache.keys().next().value;
    if (oldestKey !== undefined) {
      this.cache.delete(oldestKey);
    }
  }

  private setCached(cacheKey: string, value: MenuSchemaInspection): void {
    this.cache.delete(cacheKey);
    this.evictOldestIfFull();
    this.cache.set(cacheKey, { value, expiresAtMs: this.now() + this.ttlMs });
  }

  private lookupCachedForVersion(
    cacheKey: string,
    resolvedVersion: string
  ): MenuSchemaInspection | undefined {
    return resolvedVersion === 'unknown' ? undefined : this.getCached(cacheKey);
  }

  private storeCachedForVersion(
    cacheKey: string,
    resolvedVersion: string,
    inspection: MenuSchemaInspection
  ): void {
    if (resolvedVersion !== 'unknown') {
      this.setCached(cacheKey, inspection);
    }
  }

  async inspectMenu(
    client: MikrotikRestClient,
    menuPath: string,
    routerosVersion?: string
  ): Promise<MenuSchemaInspection> {
    const normalizedPath = normalizeInspectMenuPath(menuPath);
    const resolvedVersion = await this.resolveCachedRouterOsVersion(client, routerosVersion);
    const cacheKey = `${client.router.router_id}::${resolvedVersion}::${normalizedPath}`;
    const cached = this.lookupCachedForVersion(cacheKey, resolvedVersion);
    if (cached !== undefined) {
      return cached;
    }
    const inspection = await this.fetchWithGracefulDegradation(
      client,
      normalizedPath,
      resolvedVersion
    );
    this.storeCachedForVersion(cacheKey, resolvedVersion, inspection);
    return inspection;
  }

  private async fetchWithGracefulDegradation(
    client: MikrotikRestClient,
    menuPath: string,
    routerosVersion: string
  ): Promise<MenuSchemaInspection> {
    try {
      return await queryLiveMenuSchema(client, menuPath, routerosVersion);
    } catch (err) {
      const status = readDegradableHttpStatus(err);
      if (status !== undefined) {
        const warning = `Live /rest/console/inspect unavailable (HTTP ${status}); degraded to static offline compatibility dictionary for RouterOS 7.13..7.25+.`;
        return buildStaticInspection(menuPath, routerosVersion, warning);
      }
      throw err;
    }
  }

  async validateMutationPayload(
    client: MikrotikRestClient,
    menuPath: string,
    payload: Record<string, unknown>,
    routerosVersion?: string
  ): Promise<PayloadValidationResult> {
    const normalizedPath = normalizeInspectMenuPath(menuPath);
    const inspection = await this.inspectMenu(client, normalizedPath, routerosVersion);
    return buildValidationOutcome(normalizedPath, payload, inspection);
  }
}
