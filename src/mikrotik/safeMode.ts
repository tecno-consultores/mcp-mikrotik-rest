// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import {
  BGP_COMMUNITY_ALLOWLIST,
  hasControlCharacters,
  isSecretKey,
  normalizeSecretKey,
  REDACTED_VALUE,
  redactErrorMessage,
} from '../security/redactor.js';
import {
  CANONICAL_SINGLETON_MENUS,
  MikrotikRestError,
  runWithoutRequestAbortSignal,
  type MikrotikRestClient,
} from './client.js';
import {
  addSecondsToRouterOsClock,
  parseRouterOsBool,
  parseRouterOsClock,
  parseRouterOsNumber,
} from './normalizers.js';

export type MutationHttpMethod = 'POST' | 'PATCH' | 'PUT' | 'DELETE';

export const DESTRUCTIVE_MUTATION_DENYLIST: readonly string[] = Object.freeze([
  'system/reset-configuration',
  'system/license',
  'disk/format-drive',
  'user',
  'certificate',
  'system/reboot',
  'system/shutdown',
  'system/backup',
  'system/package',
  'system/console',
  'system/clock',
  'system/routerboard/settings',
  'file',
  'console',
  'import',
  'system/script',
  'system/scheduler',
  'snmp/community',
  'container',
  'container/envs',
  'ip/ipsec/key',
  'tool/fetch',
  'tool/e-mail',
  'tool/sms',
]);

export const FORBIDDEN_SCRIPT_PAYLOAD_ATTRS: ReadonlySet<string> = new Set([
  'up-script',
  'down-script',
  'test-script',
  'lease-script',
  'binding-script',
  'on-up',
  'on-down',
  'on-login',
  'on-logout',
  'on-master',
  'on-backup',
  'on-fail',
  'script',
  'on-event',
]);

const FORBIDDEN_SCRIPT_ATTR_RE = /^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/;

export const SAFE_NON_SCRIPT_MENU_ATTRS: Readonly<Record<string, ReadonlySet<string>>> =
  Object.freeze({
    'ipv6/nd/prefix': new Set(['on-link']),
    'ipv6/nd/prefix/default': new Set(['on-link']),
  });

const STRICT_ROUTEROS_BOOL_VALUES: ReadonlySet<unknown> = new Set([
  true,
  false,
  'true',
  'false',
  'yes',
  'no',
]);

export const READONLY_RUNTIME_ATTRS: ReadonlySet<string> = new Set([
  '.id',
  'dynamic',
  'running',
  'invalid',
  'bytes',
  'packets',
  'actual-mtu',
  'last-link-up-time',
  'link-downs',
  'creation-time',
  'complete',
  'active',
  'inactive',
  'actual-interface',
  'last-seen',
  'last-logged-in',
  'expired',
  'connection',
  'local',
  'remote',
  'expires-after',
  'tx-byte',
  'rx-byte',
  'tx-packet',
  'rx-packet',
  'immediate-gw',
  'static',
  'ecmp',
  'hw-offloaded',
  'bgp',
  'ospf',
  'rip',
  'vpn',
  'dhcp',
  'modem',
  'is-is',
  'bgp-mpls-vpn',
  'current-endpoint-address',
  'current-endpoint-port',
  'last-handshake',
  'rx',
  'tx',
  'fp-rx-byte',
  'fp-tx-byte',
  'fp-rx-packet',
  'fp-tx-packet',
  'rx-drop',
  'tx-drop',
  'rx-error',
  'tx-error',
  'last-link-down-time',
  'default',
  'builtin',
  'slave',
]);

export const READONLY_MENU_ATTRS: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  'interface/wireguard': new Set(['public-key']),
  'interface/vlan': new Set(['mac-address']),
  'interface/bridge/port': new Set([
    'role',
    'edge-port',
    'point-to-point-port',
    'external-fdb-status',
    'sending-rstp',
    'learning',
    'forwarding',
    'hw-offload-group',
    'status',
    'designated-bridge',
    'designated-port-number',
    'designated-cost',
    'root-path-cost',
  ]),
  'ip/dhcp-server/lease': new Set([
    'status',
    'host-name',
    'active-address',
    'active-mac-address',
    'active-client-id',
    'active-server',
    'agent-circuit-id',
    'agent-remote-id',
    'radius',
    'blocked',
  ]),
  'ip/route': new Set(['local-address', 'connect']),
  'ipv6/route': new Set(['local-address', 'connect']),
});

const UNSET_FALLBACK_EMPTY_MENUS: ReadonlySet<string> = new Set(['ip/service']);

const BARE_FLAG_MENU_ATTRS: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  'ip/route': new Set(['blackhole']),
  'ipv6/route': new Set(['blackhole']),
});

const ACTIVE_BARE_FLAG_VALUES: ReadonlySet<unknown> = new Set(['', true, 'true']);

function lookupMenuAttrSet(
  table: Readonly<Record<string, ReadonlySet<string>>>,
  menuPath: string
): ReadonlySet<string> | undefined {
  return Object.hasOwn(table, menuPath) ? table[menuPath] : undefined;
}

function isReadonlyAttr(menuPath: string, key: string): boolean {
  if (READONLY_RUNTIME_ATTRS.has(key)) {
    return true;
  }
  return lookupMenuAttrSet(READONLY_MENU_ATTRS, menuPath)?.has(key) ?? false;
}

function isBareFlagMenuAttr(menuPath: string, key: string): boolean {
  return lookupMenuAttrSet(BARE_FLAG_MENU_ATTRS, menuPath)?.has(key) ?? false;
}

function isActiveBareFlag(menuPath: string, key: string, value: unknown): boolean {
  return isBareFlagMenuAttr(menuPath, key) && ACTIVE_BARE_FLAG_VALUES.has(value);
}

export const ORDERED_CHAIN_MENUS: ReadonlySet<string> = new Set([
  'ip/firewall/filter',
  'ip/firewall/nat',
  'ip/firewall/mangle',
  'ip/firewall/raw',
  'ipv6/firewall/filter',
  'ipv6/firewall/nat',
  'ipv6/firewall/mangle',
  'ipv6/firewall/raw',
  'routing/filter/rule',
  'queue/simple',
]);

const COMMENT_UNSUPPORTED_TABLES: ReadonlySet<string> = new Set([
  'system/logging',
  'interface/bridge/host',
  'ip/firewall/connection',
  'ip/arp',
]);

const MENU_SEGMENT_RE = /^[a-z0-9-]+$/;
const SHORT_ID_RE = /^[a-zA-Z0-9_-]{4,32}$/;
const ROUTEROS_ID_RE = /^\*[0-9A-Fa-f]+$/;
const STRICT_IP_CHARS_RE = /^[0-9a-fA-F.:]+$/;
const COMMENT_MARKER_RE = /\[mcp-sm:[a-zA-Z0-9_-]{4,32}\]/;
const SAFE_MODE_SCHEDULER_POLICY = 'read,write,policy,test';
const MIN_MULTI_STEP_COUNT = 1;
const MAX_MULTI_STEP_COUNT = 10;
const VERIFY_PING_PACKET_COUNT = 2;

function isValidAttrKey(key: string): boolean {
  return key.length > 0 && key.split('.').every((seg) => MENU_SEGMENT_RE.test(seg));
}

export class SafeModeError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'SafeModeError';
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

function isPrimitiveCliScalar(val: unknown): val is string | number | boolean {
  return typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean';
}

function isPrimitiveCliArray(val: unknown): val is readonly (string | number | boolean)[] {
  return Array.isArray(val) && val.every(isPrimitiveCliScalar);
}

function serializeCliRawValue(raw: unknown): string {
  if (isPrimitiveCliArray(raw)) {
    return raw.map((item) => String(item)).join(',');
  }
  if (typeof raw === 'object' && raw !== null) {
    throw new SafeModeError(
      'CLI_INJECTION_BLOCKED',
      'Mutation CLI values must be primitive scalars.'
    );
  }
  return typeof raw === 'string' ? raw : String(raw);
}

export function escapeRouterOsCliValue(raw: unknown): string {
  const str = serializeCliRawValue(raw);
  if (hasControlCharacters(str)) {
    throw new SafeModeError(
      'CLI_INJECTION_BLOCKED',
      'Mutation values must not contain NUL, CR, LF, or ASCII control characters.'
    );
  }
  // Inside RouterOS double quotes, \[ and \] are invalid escape sequences; escaping $ neutralizes $[...] substitution
  return str
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll('$', '\\$')
    .replaceAll('?', '\\?');
}

function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new SafeModeError('INVALID_MUTATION_PATH', 'Malformed percent-encoding in ros_path.');
  }
}

function decodeUpToThree(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodeOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function trimEdgeSlashes(val: string): string {
  let start = 0;
  let end = val.length;
  while (start < end && val[start] === '/') {
    start += 1;
  }
  while (end > start && val[end - 1] === '/') {
    end -= 1;
  }
  return val.slice(start, end);
}

function hasForbiddenPathChars(val: string): boolean {
  return hasControlCharacters(val) || val.includes('\\') || val.includes('?') || val.includes('#');
}

function assertCleanSegments(segments: readonly string[]): void {
  if (segments.length === 0 || segments.some((s) => s === '' || s === '.' || s === '..')) {
    throw new SafeModeError('PATH_TRAVERSAL', 'Invalid or traversal segment in mutation ros_path.');
  }
  if (segments[0] === 'rest' || segments.at(-1) === 'rest') {
    throw new SafeModeError('INVALID_MUTATION_PATH', 'Omit "rest/" prefix from mutation ros_path.');
  }
}

function assertNotDestructive(menuPath: string): void {
  const blocked = DESTRUCTIVE_MUTATION_DENYLIST.some(
    (entry) => menuPath === entry || menuPath.startsWith(`${entry}/`)
  );
  if (blocked) {
    throw new SafeModeError(
      'DESTRUCTIVE_PATH_BLOCKED',
      `Mutation path '${menuPath}' is permanently blocked by the destructive denylist.`
    );
  }
}

export interface ParsedMutationTarget {
  readonly menuPath: string;
  readonly effectiveOp: 'create' | 'update' | 'delete';
  readonly isSingleton: boolean;
  readonly itemId?: string;
  readonly restPath: string;
}

export function normalizeRouterOsId(rawId: string): string {
  return rawId.toUpperCase();
}

function isStrictRouterOsBoolValue(value: unknown): boolean {
  return STRICT_ROUTEROS_BOOL_VALUES.has(value);
}

function isSafeNonScriptMenuAttr(key: string, menuPath?: string): boolean {
  if (menuPath === undefined) {
    return false;
  }
  const norm = key.normalize('NFKC').toLowerCase();
  return lookupMenuAttrSet(SAFE_NON_SCRIPT_MENU_ATTRS, menuPath)?.has(norm) ?? false;
}

function isForbiddenScriptAttr(key: string, menuPath?: string): boolean {
  if (isSafeNonScriptMenuAttr(key, menuPath)) {
    return false;
  }
  const norm = key.normalize('NFKC').toLowerCase();
  return FORBIDDEN_SCRIPT_PAYLOAD_ATTRS.has(norm) || FORBIDDEN_SCRIPT_ATTR_RE.test(norm);
}

function isUnsafeScriptAttrValue(menuPath: string, key: string, value: unknown): boolean {
  if (isSafeNonScriptMenuAttr(key, menuPath)) {
    return !isStrictRouterOsBoolValue(value);
  }
  return isForbiddenScriptAttr(key);
}

function buildBlockedScriptAttrMessage(menuPath: string, key: string): string {
  if (isSafeNonScriptMenuAttr(key, menuPath)) {
    return `SCRIPT_ATTRIBUTE_BLOCKED: Mutation attribute '${key}' on '${menuPath}' only accepts strict boolean values (yes|no|true|false).`;
  }
  return `SCRIPT_ATTRIBUTE_BLOCKED: Mutation attribute '${key}' executes RouterOS scripts and is forbidden.`;
}

function isRoutingCommunityMenu(menuPath: string): boolean {
  return menuPath.startsWith('routing/') || menuPath === 'ip/route' || menuPath === 'ipv6/route';
}

function isAllowedRoutingCommunityAttr(key: string, menuPath: string): boolean {
  return isRoutingCommunityMenu(menuPath) && BGP_COMMUNITY_ALLOWLIST.has(normalizeSecretKey(key));
}

function assertNotSensitiveRollbackAttr(key: string, menuPath: string): void {
  if (isSecretKey(key) && !isAllowedRoutingCommunityAttr(key, menuPath)) {
    throw new SafeModeError(
      'SENSITIVE_ROLLBACK_BLOCKED',
      `Refusing to serialize sensitive attribute '${key}' into RouterOS Safe Mode rollback scheduler on-event.`
    );
  }
}

function assertNoForbiddenScriptAttrs(
  httpMethod: MutationHttpMethod,
  menuPath: string,
  payload: Record<string, unknown>
): void {
  if (httpMethod === 'DELETE') {
    return;
  }
  for (const [key, value] of Object.entries(payload)) {
    if (isUnsafeScriptAttrValue(menuPath, key, value)) {
      throw new SafeModeError(
        'SCRIPT_ATTRIBUTE_BLOCKED',
        buildBlockedScriptAttrMessage(menuPath, key)
      );
    }
  }
}

function redactScriptAttrsInBeforeState(
  menuPath: string,
  before: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(before)) {
    out[key] = isUnsafeScriptAttrValue(menuPath, key, value) ? REDACTED_VALUE : value;
  }
  return out;
}

function extractOptionalPayloadId(payload: Record<string, unknown>): string | undefined {
  const raw = payload['.id'];
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== 'string' || !ROUTEROS_ID_RE.test(raw)) {
    throw new SafeModeError('INVALID_ITEM_ID', 'payload[".id"] must match ^\\*[0-9A-Fa-f]+$.');
  }
  return normalizeRouterOsId(raw);
}

function assertValidMenuSegments(segments: readonly string[]): string {
  if (segments.length === 0 || !segments.every((s) => MENU_SEGMENT_RE.test(s))) {
    throw new SafeModeError(
      'INVALID_MUTATION_PATH',
      'Invalid RouterOS menu segment in mutation path.'
    );
  }
  const menu = segments.join('/');
  assertNotDestructive(menu);
  return menu;
}

function resolvePostSetTarget(
  menu: string,
  payload: Record<string, unknown>
): ParsedMutationTarget {
  const isSingleton = CANONICAL_SINGLETON_MENUS.has(menu);
  const itemId = extractOptionalPayloadId(payload);
  if (!isSingleton && !itemId) {
    throw new SafeModeError(
      'MISSING_ITEM_ID',
      `POST ${menu}/set requires payload[".id"] for non-singleton menus.`
    );
  }
  return {
    menuPath: menu,
    effectiveOp: 'update',
    isSingleton,
    ...(itemId ? { itemId } : {}),
    restPath: `${menu}/set`,
  };
}

function resolvePostTarget(
  segments: readonly string[],
  payload: Record<string, unknown>
): ParsedMutationTarget {
  const verb = segments.at(-1);
  if (verb !== 'set' && verb !== 'add') {
    throw new SafeModeError(
      'INVALID_POST_COMMAND',
      'Bare POST /rest/<menu> is unsupported in RouterOS v7; use PUT (create), PATCH (update), DELETE (remove), or POST /<menu>/set|add.'
    );
  }
  const menu = assertValidMenuSegments(segments.slice(0, -1));
  if (verb === 'add') {
    return { menuPath: menu, effectiveOp: 'create', isSingleton: false, restPath: `${menu}/add` };
  }
  return resolvePostSetTarget(menu, payload);
}

function splitTrailingItemId(segments: readonly string[]): {
  readonly menuSegments: readonly string[];
  readonly pathId?: string;
} {
  const last = segments.at(-1) ?? '';
  if (ROUTEROS_ID_RE.test(last)) {
    return { menuSegments: segments.slice(0, -1), pathId: normalizeRouterOsId(last) };
  }
  return { menuSegments: segments };
}

function assertIdsConsistent(pathId: string | undefined, payloadId: string | undefined): void {
  if (pathId && payloadId && pathId !== payloadId) {
    throw new SafeModeError(
      'CONFLICTING_ITEM_ID',
      `Conflicting RouterOS .id: ros_path specifies '${pathId}' while payload[".id"] specifies '${payloadId}'.`
    );
  }
}

function resolveEffectiveItemId(
  menu: string,
  effectiveOp: 'update' | 'delete',
  pathId: string | undefined,
  payloadId: string | undefined
): string {
  assertIdsConsistent(pathId, payloadId);
  const itemId = pathId ?? payloadId;
  if (!itemId) {
    throw new SafeModeError(
      'MISSING_ITEM_ID',
      `${effectiveOp.toUpperCase()} on '${menu}' requires a RouterOS .id (*hex) at end of ros_path or in payload[".id"].`
    );
  }
  return itemId;
}

function assertNotSingletonItemOp(menu: string, effectiveOp: 'update' | 'delete'): void {
  if (!CANONICAL_SINGLETON_MENUS.has(menu)) {
    return;
  }
  if (effectiveOp === 'delete') {
    throw new SafeModeError(
      'SINGLETON_DELETE_UNSUPPORTED',
      `Singleton menu '${menu}' cannot be deleted; use http_method='POST' with ros_path='${menu}/set' to update or reset its attributes.`
    );
  }
  throw new SafeModeError(
    'SINGLETON_REQUIRES_POST_SET',
    `Singleton menu '${menu}' does not use a RouterOS .id; use http_method='POST' with ros_path='${menu}/set' instead of PATCH.`
  );
}

function resolveItemTargetedOp(
  segments: readonly string[],
  effectiveOp: 'update' | 'delete',
  payload: Record<string, unknown>
): ParsedMutationTarget {
  const { menuSegments, pathId } = splitTrailingItemId(segments);
  const menu = assertValidMenuSegments(menuSegments);
  assertNotSingletonItemOp(menu, effectiveOp);
  const payloadId = extractOptionalPayloadId(payload);
  const itemId = resolveEffectiveItemId(menu, effectiveOp, pathId, payloadId);
  return {
    menuPath: menu,
    effectiveOp,
    isSingleton: false,
    itemId,
    restPath: `${menu}/${itemId}`,
  };
}

function dispatchMutationMethod(
  segments: readonly string[],
  httpMethod: MutationHttpMethod,
  payload: Record<string, unknown>
): ParsedMutationTarget {
  if (httpMethod === 'POST') {
    return resolvePostTarget(segments, payload);
  }
  if (httpMethod === 'PUT') {
    const menu = assertValidMenuSegments(segments);
    return { menuPath: menu, effectiveOp: 'create', isSingleton: false, restPath: menu };
  }
  return resolveItemTargetedOp(segments, httpMethod === 'PATCH' ? 'update' : 'delete', payload);
}

export function validateMutationTarget(
  rawPath: string,
  httpMethod: MutationHttpMethod,
  payload: Record<string, unknown>
): ParsedMutationTarget {
  const decoded = decodeUpToThree(rawPath).normalize('NFKC');
  if (hasForbiddenPathChars(rawPath) || hasForbiddenPathChars(decoded)) {
    throw new SafeModeError(
      'INVALID_MUTATION_PATH',
      'Mutation ros_path contains forbidden characters.'
    );
  }
  const segments = trimEdgeSlashes(decoded.trim()).split('/');
  assertCleanSegments(segments);
  const target = dispatchMutationMethod(segments, httpMethod, payload);
  assertNoForbiddenScriptAttrs(httpMethod, target.menuPath, payload);
  return target;
}

function assertWritableTargetNotDynamic(
  before: Record<string, unknown>,
  target: ParsedMutationTarget
): void {
  if (parseRouterOsBool(before.dynamic)) {
    throw new SafeModeError(
      'DYNAMIC_ENTRY_BLOCKED',
      `Cannot mutate or delete dynamic [D] entry '${target.itemId ?? target.menuPath}'.`
    );
  }
}

const LITERAL_TEXT_ATTRS: ReadonlySet<string> = new Set(['comment', 'name', 'list']);
const CLI_BOOL_MAP = new Map<unknown, 'yes' | 'no'>([
  [true, 'yes'],
  ['true', 'yes'],
  [false, 'no'],
  ['false', 'no'],
]);

function assertValidAttrKey(key: string): void {
  if (!isValidAttrKey(key)) {
    throw new SafeModeError('CLI_INJECTION_BLOCKED', `Invalid RouterOS attribute key '${key}'.`);
  }
}

function formatCliAttrPair(key: string, value: unknown): string {
  assertValidAttrKey(key);
  const boolLiteral = LITERAL_TEXT_ATTRS.has(key) ? undefined : CLI_BOOL_MAP.get(value);
  return boolLiteral !== undefined
    ? `${key}=${boolLiteral}`
    : `${key}="${escapeRouterOsCliValue(value)}"`;
}

function formatUpdateRestoreToken(menuPath: string, key: string, prevVal: unknown): string {
  if (isBareFlagMenuAttr(menuPath, key)) {
    return ACTIVE_BARE_FLAG_VALUES.has(prevVal) ? key : `${key}=no`;
  }
  return formatCliAttrPair(key, prevVal);
}

function formatTargetSelector(target: ParsedMutationTarget): string {
  return target.isSingleton ? '' : `[find .id="${escapeRouterOsCliValue(target.itemId!)}"] `;
}

function usesEmptyStringSetFallback(target: ParsedMutationTarget): boolean {
  return target.isSingleton || UNSET_FALLBACK_EMPTY_MENUS.has(target.menuPath);
}

function classifyUpdateRollbackKey(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  key: string
): { readonly kind: 'set' | 'unset'; readonly token: string } {
  assertValidAttrKey(key);
  assertNotSensitiveRollbackAttr(key, target.menuPath);
  if (Object.hasOwn(before, key) && before[key] !== undefined) {
    return { kind: 'set', token: formatUpdateRestoreToken(target.menuPath, key, before[key]) };
  }
  if (isBareFlagMenuAttr(target.menuPath, key)) {
    return { kind: 'set', token: `${key}=no` };
  }
  return usesEmptyStringSetFallback(target)
    ? { kind: 'set', token: formatCliAttrPair(key, '') }
    : { kind: 'unset', token: key };
}

function buildUpdateRollbackCli(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  payload: Record<string, unknown>
): string {
  assertWritableTargetNotDynamic(before, target);
  const keys = Object.keys(payload).filter((k) => k !== '.id');
  if (keys.length === 0) {
    throw new SafeModeError(
      'EMPTY_MUTATION_PAYLOAD',
      'Update payload must specify at least one attribute.'
    );
  }
  const selector = formatTargetSelector(target);
  const classified = keys.map((k) => classifyUpdateRollbackKey(target, before, k));
  const setPairs = classified.filter((c) => c.kind === 'set').map((c) => c.token);
  const unsetCmds = classified
    .filter((c) => c.kind === 'unset')
    .map((c) => `/${target.menuPath} unset ${selector}${c.token}`);
  const setCmd =
    setPairs.length > 0 ? [`/${target.menuPath} set ${selector}${setPairs.join(' ')}`] : [];
  return [...setCmd, ...unsetCmds].join('; ');
}

function assertValidShortId(shortId: string): void {
  if (!SHORT_ID_RE.test(shortId)) {
    throw new SafeModeError(
      'CLI_INJECTION_BLOCKED',
      'Safe Mode shortId must match ^[a-zA-Z0-9_-]{4,32}$.'
    );
  }
}

function readTrimmedStr(payload: Record<string, unknown>, key: string): string {
  const val = payload[key];
  return typeof val === 'string' ? val.trim() : '';
}

function readTopicsAttr(payload: Record<string, unknown>): string {
  const val = payload.topics;
  if (typeof val === 'string') {
    return val.trim();
  }
  if (!Array.isArray(val) || !val.every(isPrimitiveCliScalar)) {
    return '';
  }
  return val
    .map((item) => String(item).trim())
    .filter((item) => item.length > 0)
    .join(',');
}

function mergeSafeModeMarker(existing: string, shortId: string): string {
  const marker = `[mcp-sm:${shortId}]`;
  const merged = existing ? `${existing} ${marker}` : marker;
  escapeRouterOsCliValue(merged);
  return merged;
}

function tryBuildLoggingActionRollback(payload: Record<string, unknown>): {
  readonly rollbackScript: string;
  readonly enrichedPayload: Record<string, unknown>;
} {
  const name = readTrimmedStr(payload, 'name');
  if (name.length === 0) {
    throw new SafeModeError(
      'MISSING_LOGGING_ACTION_NAME',
      "Creating '/system/logging/action' requires a non-empty 'name' attribute for deterministic Safe Mode rollback."
    );
  }
  return {
    rollbackScript: `/system/logging/action remove [find name="${escapeRouterOsCliValue(name)}"]`,
    enrichedPayload: { ...payload },
  };
}

function tryBuildLoggingRuleRollback(
  payload: Record<string, unknown>,
  shortId: string
): { readonly rollbackScript: string; readonly enrichedPayload: Record<string, unknown> } | null {
  if (readTrimmedStr(payload, 'action').length === 0 || readTopicsAttr(payload).length === 0) {
    return null;
  }
  const mergedPrefix = mergeSafeModeMarker(readTrimmedStr(payload, 'prefix'), shortId);
  const token = escapeRouterOsCliValue(`mcp-sm:${shortId}\\]`);
  return {
    rollbackScript: `/system/logging remove [find prefix~"${token}"]`,
    enrichedPayload: { ...payload, prefix: mergedPrefix },
  };
}

function tryBuildSpecialCreateRollback(
  menuPath: string,
  payload: Record<string, unknown>,
  shortId: string
): { readonly rollbackScript: string; readonly enrichedPayload: Record<string, unknown> } | null {
  if (menuPath === 'system/logging/action') {
    return tryBuildLoggingActionRollback(payload);
  }
  return menuPath === 'system/logging' ? tryBuildLoggingRuleRollback(payload, shortId) : null;
}

function assertCommentCreateSupported(menuPath: string): void {
  if (CANONICAL_SINGLETON_MENUS.has(menuPath) || COMMENT_UNSUPPORTED_TABLES.has(menuPath)) {
    throw new SafeModeError(
      'COMMENT_MARKER_UNSUPPORTED',
      `Menu '${menuPath}' does not support comment-based Safe Mode create rollback.`
    );
  }
}

function buildCreateRollbackCli(
  target: ParsedMutationTarget,
  payload: Record<string, unknown>,
  shortId: string
): { readonly rollbackScript: string; readonly enrichedPayload: Record<string, unknown> } {
  assertValidShortId(shortId);
  const special = tryBuildSpecialCreateRollback(target.menuPath, payload, shortId);
  if (special !== null) {
    return special;
  }
  assertCommentCreateSupported(target.menuPath);
  const mergedComment = mergeSafeModeMarker(readTrimmedStr(payload, 'comment'), shortId);
  const token = escapeRouterOsCliValue(`mcp-sm:${shortId}\\]`);
  return {
    rollbackScript: `/${target.menuPath} remove [find comment~"${token}"]`,
    enrichedPayload: { ...payload, comment: mergedComment },
  };
}

function isNonEmptyAttrValue(value: unknown): boolean {
  return value !== undefined && value !== '';
}

function isPermittedBySchemaAllowlist(
  key: string,
  writableAttrs: ReadonlySet<string> | undefined
): boolean {
  return writableAttrs === undefined || writableAttrs.size === 0 || writableAttrs.has(key);
}

function isAllowedDeleteAttrKey(
  menuPath: string,
  key: string,
  writableAttrs: ReadonlySet<string> | undefined
): boolean {
  if (isReadonlyAttr(menuPath, key) || isForbiddenScriptAttr(key, menuPath)) {
    return false;
  }
  return isValidAttrKey(key) && isPermittedBySchemaAllowlist(key, writableAttrs);
}

function isWritableDeleteAttr(
  menuPath: string,
  key: string,
  value: unknown,
  writableAttrs?: ReadonlySet<string>
): boolean {
  if (!isAllowedDeleteAttrKey(menuPath, key, writableAttrs)) {
    return false;
  }
  return isBareFlagMenuAttr(menuPath, key)
    ? ACTIVE_BARE_FLAG_VALUES.has(value)
    : isNonEmptyAttrValue(value);
}

function formatDeleteAttr(menuPath: string, key: string, value: unknown): string {
  return isActiveBareFlag(menuPath, key, value) ? key : formatCliAttrPair(key, value);
}

function isRouterOsId(value: unknown): value is string {
  return typeof value === 'string' && ROUTEROS_ID_RE.test(value);
}

function isSurvivingNextId(normId: string, excludedIds?: ReadonlySet<string>): boolean {
  return excludedIds === undefined || !excludedIds.has(normId);
}

interface OrderedDeleteAnchor {
  readonly placeBeforeId?: string;
  readonly originalChainIndex?: number;
  readonly candidatePlaceBeforeIds?: readonly string[];
  readonly uniqueBeforeComment?: string;
}

function readStaticAnchorId(row: Record<string, unknown>): string | null {
  if (parseRouterOsBool(row.dynamic)) {
    return null;
  }
  const rawId = row['.id'];
  return isRouterOsId(rawId) ? normalizeRouterOsId(rawId) : null;
}

function collectCandidateAnchors(
  rows: readonly Record<string, unknown>[],
  startIndex: number,
  excludedIds?: ReadonlySet<string>
): { readonly placeBeforeId?: string; readonly candidates: readonly string[] } {
  const candidates: string[] = [];
  for (let i = startIndex + 1; i < rows.length; i += 1) {
    const normId = readStaticAnchorId(rows[i]!);
    if (normId === null) {
      continue;
    }
    candidates.push(normId);
    if (isSurvivingNextId(normId, excludedIds)) {
      return { placeBeforeId: normId, candidates };
    }
  }
  return { candidates };
}

function extractUniqueComment(
  rows: readonly Record<string, unknown>[],
  before: Record<string, unknown>
): string | undefined {
  const comment = before.comment;
  if (typeof comment !== 'string' || comment.length === 0) {
    return undefined;
  }
  const matches = rows.filter((r) => r.comment === comment).length;
  return matches === 1 ? comment : undefined;
}

function formatOrderedDeleteAnchor(
  idx: number,
  collected: { readonly placeBeforeId?: string; readonly candidates: readonly string[] },
  uniqueBeforeComment: string | undefined
): OrderedDeleteAnchor {
  return {
    originalChainIndex: idx,
    ...(collected.placeBeforeId !== undefined ? { placeBeforeId: collected.placeBeforeId } : {}),
    ...(collected.candidates.length > 0 ? { candidatePlaceBeforeIds: collected.candidates } : {}),
    ...(uniqueBeforeComment !== undefined ? { uniqueBeforeComment } : {}),
  };
}

function findRowIndexByRouterOsId(
  rows: readonly Record<string, unknown>[],
  targetId: string
): number {
  return rows.findIndex(
    (row) => isRouterOsId(row['.id']) && normalizeRouterOsId(row['.id']) === targetId
  );
}

async function resolveOrderedDeleteAnchor(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  excludedIds?: ReadonlySet<string>
): Promise<OrderedDeleteAnchor> {
  if (!ORDERED_CHAIN_MENUS.has(target.menuPath) || target.itemId === undefined) {
    return {};
  }
  const rows = await client.print<Record<string, unknown>>(target.menuPath, {
    proplist: ['.id', 'comment', 'dynamic'],
  });
  const idx = findRowIndexByRouterOsId(rows, target.itemId);
  if (idx === -1) {
    return {};
  }
  return formatOrderedDeleteAnchor(
    idx,
    collectCandidateAnchors(rows, idx, excludedIds),
    extractUniqueComment(rows, before)
  );
}

function assertNoNonEmptyScriptAttrsOnDelete(
  target: ParsedMutationTarget,
  before: Record<string, unknown>
): void {
  const scriptKey = Object.entries(before).find(
    ([k, v]) => isUnsafeScriptAttrValue(target.menuPath, k, v) && isNonEmptyAttrValue(v)
  )?.[0];
  if (scriptKey !== undefined) {
    throw new SafeModeError(
      'NON_RECONSTRUCTIBLE_DELETE',
      `Refusing DELETE on '${target.itemId ?? target.menuPath}': non-empty script attribute '${scriptKey}' cannot be reconstructed safely during Safe Mode rollback.`
    );
  }
}

function buildBaseDeleteAddCli(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  writableAttrs?: ReadonlySet<string>
): string {
  assertNoNonEmptyScriptAttrsOnDelete(target, before);
  const writableEntries = Object.entries(before).filter(([k, v]) =>
    isWritableDeleteAttr(target.menuPath, k, v, writableAttrs)
  );
  if (writableEntries.length === 0) {
    throw new SafeModeError(
      'NON_RECONSTRUCTIBLE_DELETE',
      `Entry '${target.itemId ?? target.menuPath}' has no reconstructible writable attributes for Safe Mode rollback.`
    );
  }
  for (const [key] of writableEntries) {
    assertNotSensitiveRollbackAttr(key, target.menuPath);
  }
  const attrs = writableEntries.map(([k, v]) => formatDeleteAttr(target.menuPath, k, v));
  return `/${target.menuPath} add ${attrs.join(' ')}`;
}

function buildChainedAnchorAddCli(
  menuPath: string,
  baseAdd: string,
  candidates: readonly string[],
  fallbackPlaceBefore?: string
): string {
  const fallback =
    fallbackPlaceBefore !== undefined ? `${baseAdd} place-before=${fallbackPlaceBefore}` : baseAdd;
  const intermediate = candidates.filter((id) => id !== fallbackPlaceBefore);
  let cmd = fallback;
  for (let i = intermediate.length - 1; i >= 0; i -= 1) {
    const id = intermediate[i]!;
    cmd = `:if ([:len [/${menuPath} find .id="${id}"]] > 0) do={ ${baseAdd} place-before=${id} } else={ ${cmd} }`;
  }
  return cmd;
}

function wrapIdempotentDeleteCli(
  menuPath: string,
  itemId: string,
  uniqueComment: string | undefined,
  innerCmd: string
): string {
  const guardedByComment =
    uniqueComment !== undefined
      ? `:if ([:len [/${menuPath} find comment="${escapeRouterOsCliValue(uniqueComment)}"]] = 0) do={ ${innerCmd} }`
      : innerCmd;
  return `:if ([:len [/${menuPath} find .id="${itemId}"]] = 0) do={ ${guardedByComment} }`;
}

function buildDeleteInnerAddCli(
  menuPath: string,
  baseAdd: string,
  anchor: OrderedDeleteAnchor,
  isMultiOrderedDelete: boolean
): string {
  if (isMultiOrderedDelete) {
    return buildChainedAnchorAddCli(
      menuPath,
      baseAdd,
      anchor.candidatePlaceBeforeIds ?? [],
      anchor.placeBeforeId
    );
  }
  return anchor.placeBeforeId !== undefined
    ? `${baseAdd} place-before=${anchor.placeBeforeId}`
    : baseAdd;
}

function buildDeleteRollbackCli(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  anchor: OrderedDeleteAnchor,
  opts: { readonly isMultiOrderedDelete: boolean; readonly writableAttrs?: ReadonlySet<string> }
): string {
  const baseAdd = buildBaseDeleteAddCli(target, before, opts.writableAttrs);
  const innerCmd = buildDeleteInnerAddCli(
    target.menuPath,
    baseAdd,
    anchor,
    opts.isMultiOrderedDelete
  );
  if (target.itemId === undefined) {
    return innerCmd;
  }
  return wrapIdempotentDeleteCli(
    target.menuPath,
    target.itemId,
    anchor.uniqueBeforeComment,
    innerCmd
  );
}

export interface BuiltRollbackPlan {
  readonly target: ParsedMutationTarget;
  readonly beforeState: Record<string, unknown> | null;
  readonly effectivePayload: Record<string, unknown>;
  readonly rollbackScript: string;
  readonly placeBeforeId?: string;
  readonly originalChainIndex?: number;
  readonly candidatePlaceBeforeIds?: readonly string[];
  readonly originalLoggingPrefix?: string;
  readonly writableAttrs?: readonly string[];
}

export interface SafeModeStepInput {
  readonly rosPath: string;
  readonly httpMethod: MutationHttpMethod;
  readonly payload: Record<string, unknown>;
}

export interface BuiltMultiStepRollbackPlan {
  readonly steps: readonly BuiltRollbackPlan[];
  readonly combinedRollbackScript: string;
}

export interface MultiStepExecutionStep {
  readonly httpMethod: MutationHttpMethod;
  readonly plan: BuiltRollbackPlan;
}

export interface ExecuteMultiStepSafeModeOptions {
  readonly steps: readonly MultiStepExecutionStep[];
  readonly combinedRollbackScript: string;
  readonly shortId: string;
  readonly safemodeSeconds: number;
  readonly verifyPingTarget?: string;
  readonly maxVerifyTimeoutMs?: number;
}

export function wrapSafeModeRollbackStep(command: string): string {
  return `:do { ${command} } on-error={}`;
}

function isOrderedChainDeletePlan(plan: BuiltRollbackPlan): boolean {
  return plan.target.effectiveOp === 'delete' && ORDERED_CHAIN_MENUS.has(plan.target.menuPath);
}

function compareByOriginalChainIndex(a: BuiltRollbackPlan, b: BuiltRollbackPlan): number {
  return (a.originalChainIndex ?? 0) - (b.originalChainIndex ?? 0);
}

function groupOrderedDeleteItems<T>(
  items: readonly T[],
  getPlan: (item: T) => BuiltRollbackPlan
): Map<string, T[]> {
  const grouped = new Map<string, T[]>();
  for (const item of items) {
    const plan = getPlan(item);
    if (!isOrderedChainDeletePlan(plan)) {
      continue;
    }
    const list = grouped.get(plan.target.menuPath) ?? [];
    list.push(item);
    grouped.set(plan.target.menuPath, list);
  }
  for (const list of grouped.values()) {
    list.sort((a, b) => compareByOriginalChainIndex(getPlan(a), getPlan(b)));
  }
  return grouped;
}

function appendLifoOrOrderedGroup<T>(
  item: T,
  plan: BuiltRollbackPlan,
  state: {
    readonly grouped: ReadonlyMap<string, readonly T[]>;
    readonly emittedMenus: Set<string>;
    readonly ordered: T[];
  }
): void {
  const menu = plan.target.menuPath;
  const group = isOrderedChainDeletePlan(plan) ? state.grouped.get(menu) : undefined;
  if (!group || group.length < 2) {
    state.ordered.push(item);
    return;
  }
  if (!state.emittedMenus.has(menu)) {
    state.emittedMenus.add(menu);
    state.ordered.push(...group);
  }
}

function orderLifoWithAscendingOrderedDeletes<T>(
  items: readonly T[],
  getPlan: (item: T) => BuiltRollbackPlan
): T[] {
  const state = {
    grouped: groupOrderedDeleteItems(items, getPlan),
    emittedMenus: new Set<string>(),
    ordered: [] as T[],
  };
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i]!;
    appendLifoOrOrderedGroup(item, getPlan(item), state);
  }
  return state.ordered;
}

export function buildLifoRollbackScript(steps: readonly BuiltRollbackPlan[]): string {
  return orderLifoWithAscendingOrderedDeletes(steps, (step) => step)
    .map((step) => wrapSafeModeRollbackStep(step.rollbackScript))
    .join('; ');
}

function assertValidMultiStepCount(count: number): void {
  if (!Number.isInteger(count) || count < MIN_MULTI_STEP_COUNT || count > MAX_MULTI_STEP_COUNT) {
    throw new SafeModeError(
      'INVALID_MULTI_STEP_COUNT',
      `Multi-step Safe Mode requires between ${MIN_MULTI_STEP_COUNT} and ${MAX_MULTI_STEP_COUNT} steps (received ${count}).`
    );
  }
}

export function assertValidVerifyPingTarget(target: string): void {
  if (!STRICT_IP_CHARS_RE.test(target) || net.isIP(target) === 0) {
    throw new SafeModeError(
      'INVALID_VERIFY_PING_TARGET',
      'verifyPingTarget must be a strict IPv4 or IPv6 literal address.'
    );
  }
}

function buildEffectiveMutationPayload(
  httpMethod: MutationHttpMethod,
  payload: Record<string, unknown>
): Record<string, unknown> {
  if (httpMethod !== 'PATCH' || !Object.hasOwn(payload, '.id')) {
    return payload;
  }
  const copy = { ...payload };
  delete copy['.id'];
  return copy;
}

function isMultiOrderedChainDelete(
  menuPath: string,
  excludedIds: ReadonlySet<string> | undefined
): boolean {
  return ORDERED_CHAIN_MENUS.has(menuPath) && (excludedIds?.size ?? 0) >= 2;
}

async function buildDeletePlanResult(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  opts: {
    readonly excludedIds?: ReadonlySet<string>;
    readonly writableAttrs?: ReadonlySet<string>;
  } = {}
): Promise<{ readonly rollbackScript: string; readonly anchor: OrderedDeleteAnchor }> {
  assertWritableTargetNotDynamic(before, target);
  const anchor = await resolveOrderedDeleteAnchor(client, target, before, opts.excludedIds);
  const rollbackScript = buildDeleteRollbackCli(target, before, anchor, {
    isMultiOrderedDelete: isMultiOrderedChainDelete(target.menuPath, opts.excludedIds),
    ...(opts.writableAttrs !== undefined ? { writableAttrs: opts.writableAttrs } : {}),
  });
  return { rollbackScript, anchor };
}

function formatAnchorPlanFields(anchor: OrderedDeleteAnchor): Partial<BuiltRollbackPlan> {
  return {
    ...(anchor.placeBeforeId !== undefined ? { placeBeforeId: anchor.placeBeforeId } : {}),
    ...(anchor.originalChainIndex !== undefined
      ? { originalChainIndex: anchor.originalChainIndex }
      : {}),
    ...(anchor.candidatePlaceBeforeIds !== undefined
      ? { candidatePlaceBeforeIds: anchor.candidatePlaceBeforeIds }
      : {}),
  };
}

function buildDeletePlanLookupOpts(
  menuPath: string,
  deletedIdsByMenu?: ReadonlyMap<string, ReadonlySet<string>>,
  writableAttrsByMenu?: ReadonlyMap<string, ReadonlySet<string>>
): {
  readonly excludedIds?: ReadonlySet<string>;
  readonly writableAttrs?: ReadonlySet<string>;
} {
  const excludedIds = deletedIdsByMenu?.get(menuPath);
  const writableAttrs = writableAttrsByMenu?.get(menuPath);
  return {
    ...(excludedIds !== undefined ? { excludedIds } : {}),
    ...(writableAttrs !== undefined ? { writableAttrs } : {}),
  };
}

function optionalWritableAttrsField(
  writableAttrs: ReadonlySet<string> | undefined
): Partial<BuiltRollbackPlan> {
  return writableAttrs !== undefined ? { writableAttrs: [...writableAttrs] } : {};
}

async function prepareNonCreatePlan(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  input: {
    readonly httpMethod: MutationHttpMethod;
    readonly payload: Record<string, unknown>;
    readonly deletedIdsByMenu?: ReadonlyMap<string, ReadonlySet<string>>;
    readonly writableAttrsByMenu?: ReadonlyMap<string, ReadonlySet<string>>;
  }
): Promise<BuiltRollbackPlan> {
  const fetchPath = target.isSingleton ? target.menuPath : `${target.menuPath}/${target.itemId!}`;
  const before = await client.get<Record<string, unknown>>(fetchPath);
  const sanitizedBefore = redactScriptAttrsInBeforeState(target.menuPath, before);
  const effectivePayload = buildEffectiveMutationPayload(input.httpMethod, input.payload);
  if (target.effectiveOp === 'update') {
    const rollbackScript = buildUpdateRollbackCli(target, before, input.payload);
    return { target, beforeState: sanitizedBefore, effectivePayload, rollbackScript };
  }
  const lookupOpts = buildDeletePlanLookupOpts(
    target.menuPath,
    input.deletedIdsByMenu,
    input.writableAttrsByMenu
  );
  const del = await buildDeletePlanResult(client, target, before, lookupOpts);
  return {
    target,
    beforeState: sanitizedBefore,
    effectivePayload,
    rollbackScript: del.rollbackScript,
    ...formatAnchorPlanFields(del.anchor),
    ...optionalWritableAttrsField(lookupOpts.writableAttrs),
  };
}

async function assertLoggingActionNameNotExists(
  client: MikrotikRestClient,
  payload: Record<string, unknown>
): Promise<void> {
  const name = readTrimmedStr(payload, 'name');
  const existing = await client.print<Record<string, unknown>>('system/logging/action', {
    proplist: ['.id', 'name'],
  });
  if (existing.some((row) => readTrimmedStr(row, 'name') === name)) {
    throw new SafeModeError(
      'ACTION_NAME_ALREADY_EXISTS',
      `Logging action '${name}' already exists in /system/logging/action; choose a distinct action_name to preserve Safe Mode rollback isolation.`
    );
  }
}

async function prepareCreateRollbackPlan(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  payload: Record<string, unknown>,
  shortId: string
): Promise<BuiltRollbackPlan> {
  const created = buildCreateRollbackCli(target, payload, shortId);
  if (target.menuPath === 'system/logging/action') {
    await assertLoggingActionNameNotExists(client, payload);
  }
  const isLoggingRule = target.menuPath === 'system/logging';
  return {
    target,
    beforeState: null,
    effectivePayload: created.enrichedPayload,
    rollbackScript: created.rollbackScript,
    ...(isLoggingRule ? { originalLoggingPrefix: readTrimmedStr(payload, 'prefix') } : {}),
  };
}

async function prepareSingleRollbackPlan(
  client: MikrotikRestClient,
  input: {
    readonly rosPath: string;
    readonly httpMethod: MutationHttpMethod;
    readonly payload: Record<string, unknown>;
    readonly shortId: string;
    readonly writableAttrsByMenu?: ReadonlyMap<string, ReadonlySet<string>>;
  },
  deletedIdsByMenu?: ReadonlyMap<string, ReadonlySet<string>>
): Promise<BuiltRollbackPlan> {
  const target = validateMutationTarget(input.rosPath, input.httpMethod, input.payload);
  if (target.effectiveOp === 'create') {
    return prepareCreateRollbackPlan(client, target, input.payload, input.shortId);
  }
  return prepareNonCreatePlan(client, target, {
    httpMethod: input.httpMethod,
    payload: input.payload,
    ...(deletedIdsByMenu !== undefined ? { deletedIdsByMenu } : {}),
    ...(input.writableAttrsByMenu !== undefined
      ? { writableAttrsByMenu: input.writableAttrsByMenu }
      : {}),
  });
}

export async function prepareRollbackPlan(
  client: MikrotikRestClient,
  input: {
    readonly rosPath: string;
    readonly httpMethod: MutationHttpMethod;
    readonly payload: Record<string, unknown>;
    readonly shortId: string;
    readonly writableAttrsByMenu?: ReadonlyMap<string, ReadonlySet<string>>;
  }
): Promise<BuiltRollbackPlan> {
  return prepareSingleRollbackPlan(client, input);
}

function buildStepShortId(baseShortId: string, stepIndex: number): string {
  const suffix = `-s${String(stepIndex + 1).padStart(2, '0')}`;
  const maxBaseLen = 32 - suffix.length;
  return `${baseShortId.slice(0, maxBaseLen)}${suffix}`;
}

function addBatchDeletedId(map: Map<string, Set<string>>, step: SafeModeStepInput): void {
  const target = validateMutationTarget(step.rosPath, step.httpMethod, step.payload);
  if (target.effectiveOp !== 'delete' || target.itemId === undefined) {
    return;
  }
  const set = map.get(target.menuPath) ?? new Set<string>();
  set.add(target.itemId);
  map.set(target.menuPath, set);
}

function collectBatchDeletedIdsByMenu(
  steps: readonly SafeModeStepInput[]
): Map<string, Set<string>> {
  const deletedByMenu = new Map<string, Set<string>>();
  for (const step of steps) {
    addBatchDeletedId(deletedByMenu, step);
  }
  return deletedByMenu;
}

export async function prepareMultiStepRollbackPlan(
  client: MikrotikRestClient,
  input: {
    readonly steps: readonly SafeModeStepInput[];
    readonly shortId: string;
    readonly writableAttrsByMenu?: ReadonlyMap<string, ReadonlySet<string>>;
  }
): Promise<BuiltMultiStepRollbackPlan> {
  assertValidMultiStepCount(input.steps.length);
  assertValidShortId(input.shortId);
  const deletedIdsByMenu = collectBatchDeletedIdsByMenu(input.steps);
  const builtSteps: BuiltRollbackPlan[] = [];
  for (let i = 0; i < input.steps.length; i += 1) {
    const step = input.steps[i]!;
    const stepPlan = await prepareSingleRollbackPlan(
      client,
      {
        ...step,
        shortId: buildStepShortId(input.shortId, i),
        ...(input.writableAttrsByMenu !== undefined
          ? { writableAttrsByMenu: input.writableAttrsByMenu }
          : {}),
      },
      deletedIdsByMenu
    );
    builtSteps.push(stepPlan);
  }
  return {
    steps: builtSteps,
    combinedRollbackScript: buildLifoRollbackScript(builtSteps),
  };
}

function readClockField(raw: Record<string, unknown>, key: string): string {
  const val = raw[key];
  return typeof val === 'string' ? val : '';
}

function readNonEmptyStringField(obj: Record<string, unknown>, key: string): string | undefined {
  const val = obj[key];
  return typeof val === 'string' && val.length > 0 ? val : undefined;
}

function extractCreatedId(created: Record<string, unknown>, fallback: string): string {
  return (
    readNonEmptyStringField(created, 'ret') ?? readNonEmptyStringField(created, '.id') ?? fallback
  );
}

function ensureIsolatedRollbackScript(script: string): string {
  const trimmed = script.trim();
  if (trimmed.length === 0) {
    throw new SafeModeError('EMPTY_ROLLBACK_SCRIPT', 'Rollback script must not be empty.');
  }
  return trimmed.startsWith(':do {') ? trimmed : wrapSafeModeRollbackStep(trimmed);
}

async function armRollbackScheduler(
  client: MikrotikRestClient,
  schedulerName: string,
  rollbackScript: string,
  safemodeSeconds: number
): Promise<{
  readonly schedulerId: string;
  readonly startDate: string;
  readonly startTime: string;
}> {
  const isolatedRollback = ensureIsolatedRollbackScript(rollbackScript);
  const clockRaw = await client.get<Record<string, unknown>>('system/clock');
  const clock = parseRouterOsClock(
    readClockField(clockRaw, 'date'),
    readClockField(clockRaw, 'time')
  );
  const trigger = addSecondsToRouterOsClock(clock, safemodeSeconds);
  const selfClean = `/system/scheduler remove [find name="${escapeRouterOsCliValue(schedulerName)}"]`;
  const onEvent = `${isolatedRollback}; ${selfClean}`;
  const created = await client.postCommand<Record<string, unknown>>('system/scheduler/add', {
    name: schedulerName,
    'start-date': trigger.startDate,
    'start-time': trigger.startTime,
    interval: '0s',
    policy: SAFE_MODE_SCHEDULER_POLICY,
    'on-event': onEvent,
  });
  const schedulerId = extractCreatedId(created, schedulerName);
  return { schedulerId, startDate: trigger.startDate, startTime: trigger.startTime };
}

async function applyRestMutation(
  client: MikrotikRestClient,
  httpMethod: MutationHttpMethod,
  plan: BuiltRollbackPlan
): Promise<unknown> {
  if (httpMethod === 'PUT') {
    return client.put(plan.target.restPath, plan.effectivePayload);
  }
  if (httpMethod === 'PATCH') {
    return client.patch(plan.target.restPath, plan.effectivePayload);
  }
  if (httpMethod === 'DELETE') {
    await client.delete(plan.target.restPath);
    return { deleted: plan.target.restPath };
  }
  return client.postCommand(plan.target.restPath, plan.effectivePayload);
}

export interface SafeModeExecutionResult {
  readonly status: 'APPLIED_AND_VERIFIED';
  readonly scheduler_name: string;
  readonly router_identity: string;
  readonly mutation_result: unknown;
  readonly verify_ping_target?: string;
  readonly ping_replies_received?: number;
}

interface ArmedSchedulerRef {
  readonly schedulerName: string;
  readonly schedulerId: string;
  readonly safemodeSeconds: number;
  readonly armedAtMs: number;
}

interface AppliedStepRecord {
  readonly stepIndex: number;
  readonly httpMethod: MutationHttpMethod;
  readonly plan: BuiltRollbackPlan;
  readonly result: unknown;
}

interface CompensationFailure {
  readonly step_index: number;
  readonly error: string;
}

interface VerifiedSafeModeOutcome {
  readonly routerIdentity: string;
  readonly pingReplies?: number;
}

const NON_DEFINITIVE_CLIENT_STATUSES = new Set([408, 429]);

function isDefinitive4xxStatus(status: number): boolean {
  return status >= 400 && status < 500 && !NON_DEFINITIVE_CLIENT_STATUSES.has(status);
}

function isDefinitiveClientRejection(err: unknown): boolean {
  if (!(err instanceof MikrotikRestError) || err.status === undefined) {
    return false;
  }
  return (
    isDefinitive4xxStatus(err.status) || (err.status === 500 && err.code === 'INSUFFICIENT_POLICY')
  );
}

function makeRollbackTriggeredError(
  prefix: string,
  err: unknown,
  ref: ArmedSchedulerRef,
  extraDetails?: Record<string, unknown>
): SafeModeError {
  return new SafeModeError(
    'SAFE_MODE_ROLLBACK_TRIGGERED',
    `${prefix} (${redactErrorMessage(err)}). Rollback scheduler '${ref.schedulerName}' preserved and will revert automatically within ~${ref.safemodeSeconds}s.`,
    {
      scheduler_name: ref.schedulerName,
      scheduler_id: ref.schedulerId,
      rollback_seconds: ref.safemodeSeconds,
      ...extraDetails,
    }
  );
}

async function disarmSchedulerBestEffort(
  client: MikrotikRestClient,
  schedulerId: string
): Promise<void> {
  try {
    await runWithoutRequestAbortSignal(() => client.delete(`system/scheduler/${schedulerId}`));
  } catch {
    // Best-effort cleanup after definitive 4xx rejection
  }
}

async function disarmSchedulerStrict(
  client: MikrotikRestClient,
  ref: ArmedSchedulerRef
): Promise<void> {
  try {
    await client.delete(`system/scheduler/${ref.schedulerId}`);
  } catch (err) {
    if (err instanceof MikrotikRestError && err.status === 404) {
      throw new SafeModeError(
        'SAFE_MODE_ALREADY_REVERTED',
        `Rollback scheduler '${ref.schedulerName}' returned HTTP 404 during disarm (scheduler likely already fired and reverted the router).`,
        { scheduler_name: ref.schedulerName, scheduler_id: ref.schedulerId }
      );
    }
    throw new SafeModeError(
      'SAFE_MODE_DISARM_FAILED',
      `Mutation applied and router reachable, but failed to disarm rollback scheduler '${ref.schedulerName}' (${redactErrorMessage(err)}); router will auto-revert in ~${ref.safemodeSeconds}s unless disarmed manually.`,
      { scheduler_name: ref.schedulerName, scheduler_id: ref.schedulerId }
    );
  }
}

async function applyArmedMutation(
  client: MikrotikRestClient,
  httpMethod: MutationHttpMethod,
  plan: BuiltRollbackPlan,
  ref: ArmedSchedulerRef
): Promise<unknown> {
  try {
    return await applyRestMutation(client, httpMethod, plan);
  } catch (err) {
    if (isDefinitiveClientRejection(err)) {
      await disarmSchedulerBestEffort(client, ref.schedulerId);
      throw err;
    }
    throw makeRollbackTriggeredError(
      'Mutation apply interrupted by network/server failure',
      err,
      ref
    );
  }
}

export function assertValidSafemodeSeconds(seconds: number): void {
  if (!Number.isInteger(seconds) || seconds < 10 || seconds > 300) {
    throw new SafeModeError(
      'INVALID_SAFEMODE_WINDOW',
      'safemodeSeconds must be an integer between 10 and 300 seconds.'
    );
  }
}

function buildPingVerificationFields(
  target: string | undefined,
  pingReplies: number | undefined
): { readonly verify_ping_target?: string; readonly ping_replies_received?: number } {
  if (target === undefined || pingReplies === undefined) {
    return {};
  }
  return { verify_ping_target: target, ping_replies_received: pingReplies };
}

function runInOptionalSpan<T>(
  span: { runInContext<R>(fn: () => R): R } | undefined,
  fn: () => Promise<T>
): Promise<T> {
  return span ? span.runInContext(fn) : fn();
}

async function withSafeModeSpan<T>(
  client: MikrotikRestClient,
  stepsCount: number,
  fn: () => Promise<T>
): Promise<T> {
  const span = client.otlpRecorder?.startSpan(
    'mikrotik.safe_mode.execute',
    {
      'mikrotik.router_id': client.router.router_id,
      'mikrotik.router.role': client.router.role,
      'mikrotik.safe_mode.steps': stepsCount,
      'mikrotik.circuit.state': client.getCircuitSnapshot().state,
    },
    'internal'
  );
  try {
    const result = await runInOptionalSpan(span, fn);
    span?.end({
      status: 'ok',
      attributes: { 'mikrotik.circuit.state': client.getCircuitSnapshot().state },
    });
    return result;
  } catch (err) {
    span?.end({
      status: 'error',
      statusMessage: redactErrorMessage(err),
      attributes: { 'mikrotik.circuit.state': client.getCircuitSnapshot().state },
    });
    throw err;
  }
}

function needsLoggingPrefixStrip(plan: BuiltRollbackPlan): boolean {
  return (
    plan.target.effectiveOp === 'create' &&
    plan.target.menuPath === 'system/logging' &&
    plan.originalLoggingPrefix !== undefined
  );
}

async function stripSingleLoggingPrefixBestEffort(
  client: MikrotikRestClient,
  plan: BuiltRollbackPlan,
  result: unknown
): Promise<void> {
  if (!needsLoggingPrefixStrip(plan)) {
    return;
  }
  try {
    const itemId =
      extractCreatedItemId(result) ??
      (await resolveLoggingRuleCompensationId(client, plan.effectivePayload));
    await client.patch(`system/logging/${itemId}`, { prefix: plan.originalLoggingPrefix });
  } catch {
    // Best-effort post-disarm cleanup so SIEM logs stay clean
  }
}

async function stripAppliedLoggingPrefixesBestEffort(
  client: MikrotikRestClient,
  items: readonly { readonly plan: BuiltRollbackPlan; readonly result: unknown }[]
): Promise<void> {
  await runWithoutRequestAbortSignal(async () => {
    for (const item of items) {
      await stripSingleLoggingPrefixBestEffort(client, item.plan, item.result);
    }
  });
}

export async function executeSafeModeMutation(
  client: MikrotikRestClient,
  options: {
    readonly httpMethod: MutationHttpMethod;
    readonly plan: BuiltRollbackPlan;
    readonly shortId: string;
    readonly safemodeSeconds: number;
    readonly verifyPingTarget?: string;
    readonly maxVerifyTimeoutMs?: number;
  }
): Promise<SafeModeExecutionResult> {
  assertValidShortId(options.shortId);
  assertValidSafemodeSeconds(options.safemodeSeconds);
  if (options.verifyPingTarget !== undefined) {
    assertValidVerifyPingTarget(options.verifyPingTarget);
  }
  return withSafeModeSpan(client, 1, async () => {
    const schedulerName = `mcp-safemode-${options.shortId}`;
    const armedAtMs = Date.now();
    const armed = await armRollbackScheduler(
      client,
      schedulerName,
      options.plan.rollbackScript,
      options.safemodeSeconds
    );
    const ref: ArmedSchedulerRef = {
      schedulerName,
      schedulerId: armed.schedulerId,
      safemodeSeconds: options.safemodeSeconds,
      armedAtMs,
    };
    const mutationResult = await applyArmedMutation(client, options.httpMethod, options.plan, ref);
    const verified = await verifyConnectivityAndDisarm(client, ref, {
      armedAtMs,
      ...(options.verifyPingTarget !== undefined
        ? { verifyPingTarget: options.verifyPingTarget }
        : {}),
      ...(options.maxVerifyTimeoutMs !== undefined
        ? { maxVerifyTimeoutMs: options.maxVerifyTimeoutMs }
        : {}),
    });
    await stripAppliedLoggingPrefixesBestEffort(client, [
      { plan: options.plan, result: mutationResult },
    ]);
    return {
      status: 'APPLIED_AND_VERIFIED',
      scheduler_name: ref.schedulerName,
      router_identity: verified.routerIdentity,
      mutation_result: mutationResult,
      ...buildPingVerificationFields(options.verifyPingTarget, verified.pingReplies),
    };
  });
}

function pickFirstRouterOsId(rec: Record<string, unknown>): string | undefined {
  if (isRouterOsId(rec.ret)) {
    return normalizeRouterOsId(rec.ret);
  }
  return isRouterOsId(rec['.id']) ? normalizeRouterOsId(rec['.id']) : undefined;
}

function extractCreatedItemId(result: unknown): string | undefined {
  if (typeof result !== 'object' || result === null) {
    return undefined;
  }
  return pickFirstRouterOsId(result as Record<string, unknown>);
}

function extractCommentMarker(comment: unknown): string | undefined {
  return typeof comment === 'string' ? COMMENT_MARKER_RE.exec(comment)?.[0] : undefined;
}

function findCreatedIdByFieldMatch(
  rows: readonly Record<string, unknown>[],
  field: string,
  predicate: (value: string) => boolean
): string | undefined {
  const match = rows.find((row) => typeof row[field] === 'string' && predicate(row[field]));
  return match && isRouterOsId(match['.id']) ? match['.id'] : undefined;
}

async function resolveLoggingActionCompensationId(
  client: MikrotikRestClient,
  payload: Record<string, unknown>
): Promise<string> {
  const name = readTrimmedStr(payload, 'name');
  if (name.length === 0) {
    throw new Error('Cannot resolve created .id for system/logging/action compensation.');
  }
  const rows = await client.print<Record<string, unknown>>('system/logging/action', {
    proplist: ['.id', 'name'],
  });
  const found = findCreatedIdByFieldMatch(rows, 'name', (val) => val === name);
  if (found === undefined) {
    throw new Error(`Created logging action '${name}' not found for compensation.`);
  }
  return found;
}

async function resolveLoggingRuleCompensationId(
  client: MikrotikRestClient,
  payload: Record<string, unknown>
): Promise<string> {
  const marker = extractCommentMarker(payload.prefix);
  if (marker === undefined) {
    throw new Error('Cannot resolve created .id for system/logging compensation.');
  }
  const rows = await client.print<Record<string, unknown>>('system/logging', {
    proplist: ['.id', 'prefix'],
  });
  const found = findCreatedIdByFieldMatch(rows, 'prefix', (val) => val.includes(marker));
  if (found === undefined) {
    throw new Error(`Created logging rule with marker '${marker}' not found for compensation.`);
  }
  return found;
}

async function resolveCommentMarkedCompensationId(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<string> {
  const marker = extractCommentMarker(record.plan.effectivePayload.comment);
  if (marker === undefined) {
    throw new Error('Cannot resolve created .id for create compensation.');
  }
  const rows = await client.print<Record<string, unknown>>(record.plan.target.menuPath, {
    proplist: ['.id', 'comment'],
  });
  const found = findCreatedIdByFieldMatch(rows, 'comment', (val) => val.includes(marker));
  if (found === undefined) {
    throw new Error(`Created entry with marker '${marker}' not found for compensation.`);
  }
  return found;
}

async function resolveCreatedCompensationId(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<string> {
  const directId = extractCreatedItemId(record.result);
  if (directId !== undefined) {
    return directId;
  }
  const menuPath = record.plan.target.menuPath;
  if (menuPath === 'system/logging/action') {
    return resolveLoggingActionCompensationId(client, record.plan.effectivePayload);
  }
  if (menuPath === 'system/logging') {
    return resolveLoggingRuleCompensationId(client, record.plan.effectivePayload);
  }
  return resolveCommentMarkedCompensationId(client, record);
}

async function compensateCreateStep(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<void> {
  const createdId = await resolveCreatedCompensationId(client, record);
  await client.delete(`${record.plan.target.menuPath}/${createdId}`);
}

function classifyCompensationAttr(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  key: string,
  out: { readonly restoreSet: Record<string, unknown>; readonly unsetKeys: string[] }
): void {
  if (Object.hasOwn(before, key) && before[key] !== undefined) {
    out.restoreSet[key] = before[key];
    return;
  }
  if (isBareFlagMenuAttr(target.menuPath, key)) {
    out.restoreSet[key] = 'false';
    return;
  }
  if (usesEmptyStringSetFallback(target)) {
    out.restoreSet[key] = '';
    return;
  }
  out.unsetKeys.push(key);
}

function partitionUpdateCompensation(
  target: ParsedMutationTarget,
  before: Record<string, unknown>,
  effectivePayload: Record<string, unknown>
): { readonly restoreSet: Record<string, unknown>; readonly unsetKeys: string[] } {
  const restoreSet: Record<string, unknown> = {};
  const unsetKeys: string[] = [];
  for (const key of Object.keys(effectivePayload)) {
    if (key === '.id') {
      continue;
    }
    classifyCompensationAttr(target, before, key, { restoreSet, unsetKeys });
  }
  return { restoreSet, unsetKeys };
}

async function applyRestoreSet(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  restoreSet: Record<string, unknown>
): Promise<void> {
  if (Object.keys(restoreSet).length === 0) {
    return;
  }
  if (target.isSingleton) {
    await client.postCommand(`${target.menuPath}/set`, restoreSet);
    return;
  }
  await client.patch(`${target.menuPath}/${target.itemId!}`, restoreSet);
}

async function applyUnsetKeys(
  client: MikrotikRestClient,
  target: ParsedMutationTarget,
  unsetKeys: readonly string[]
): Promise<void> {
  if (target.isSingleton) {
    return;
  }
  for (const key of unsetKeys) {
    await client.postCommand(`${target.menuPath}/unset`, {
      '.id': target.itemId!,
      'value-name': key,
    });
  }
}

async function compensateUpdateStep(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<void> {
  const before = record.plan.beforeState;
  if (before === null) {
    throw new Error('Missing beforeState for update compensation.');
  }
  const { restoreSet, unsetKeys } = partitionUpdateCompensation(
    record.plan.target,
    before,
    record.plan.effectivePayload
  );
  await applyRestoreSet(client, record.plan.target, restoreSet);
  await applyUnsetKeys(client, record.plan.target, unsetKeys);
}

function formatRestDeleteAttrValue(menuPath: string, key: string, value: unknown): unknown {
  return isActiveBareFlag(menuPath, key, value) ? 'true' : value;
}

function buildDeleteRestorePayload(
  menuPath: string,
  before: Record<string, unknown>,
  placeBeforeId?: string,
  writableAttrs?: ReadonlySet<string>
): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(before)) {
    if (isWritableDeleteAttr(menuPath, key, val, writableAttrs)) {
      payload[key] = formatRestDeleteAttrValue(menuPath, key, val);
    }
  }
  if (placeBeforeId !== undefined) {
    payload['place-before'] = placeBeforeId;
  }
  return payload;
}

function hasUnresolvedAnchorCandidate(
  candidates: readonly string[] | undefined,
  fallbackId: string | undefined
): candidates is readonly string[] {
  if (!candidates?.length) {
    return false;
  }
  return candidates.length > 1 || candidates[0] !== fallbackId;
}

async function resolveLiveDeleteCompensationAnchor(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<string | undefined> {
  const candidates = record.plan.candidatePlaceBeforeIds;
  if (!hasUnresolvedAnchorCandidate(candidates, record.plan.placeBeforeId)) {
    return record.plan.placeBeforeId;
  }
  const rows = await client.print<Record<string, unknown>>(record.plan.target.menuPath, {
    proplist: ['.id'],
  });
  const liveIds = new Set(
    rows
      .map((r) => r['.id'])
      .filter(isRouterOsId)
      .map(normalizeRouterOsId)
  );
  return candidates.find((id) => liveIds.has(id)) ?? record.plan.placeBeforeId;
}

async function compensateDeleteStep(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<void> {
  const before = record.plan.beforeState;
  if (before === null) {
    throw new Error('Missing beforeState for delete compensation.');
  }
  const placeBeforeId = await resolveLiveDeleteCompensationAnchor(client, record);
  const writableSet = record.plan.writableAttrs ? new Set(record.plan.writableAttrs) : undefined;
  const payload = buildDeleteRestorePayload(
    record.plan.target.menuPath,
    before,
    placeBeforeId,
    writableSet
  );
  await client.postCommand(`${record.plan.target.menuPath}/add`, payload);
}

async function compensateSingleStep(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<void> {
  const op = record.plan.target.effectiveOp;
  if (op === 'create') {
    await compensateCreateStep(client, record);
    return;
  }
  if (op === 'update') {
    await compensateUpdateStep(client, record);
    return;
  }
  await compensateDeleteStep(client, record);
}

async function tryCompensateOneStep(
  client: MikrotikRestClient,
  record: AppliedStepRecord
): Promise<CompensationFailure | null> {
  try {
    await compensateSingleStep(client, record);
    return null;
  } catch (err) {
    return { step_index: record.stepIndex, error: redactErrorMessage(err) };
  }
}

function computeLifoCleanupBudgetMs(ref: ArmedSchedulerRef, stepsCount: number): number {
  const remainingMs = Math.max(5_000, ref.safemodeSeconds * 1000 - (Date.now() - ref.armedAtMs));
  const proportionalMs = Math.max(15_000, stepsCount * 5_000);
  return Math.min(proportionalMs, remainingMs);
}

async function compensateAppliedStepsLifo(
  client: MikrotikRestClient,
  appliedSteps: readonly AppliedStepRecord[],
  ref: ArmedSchedulerRef
): Promise<{
  readonly compensatedCount: number;
  readonly failures: CompensationFailure[];
  readonly uncompensatedSteps: readonly AppliedStepRecord[];
}> {
  const budgetMs = computeLifoCleanupBudgetMs(ref, appliedSteps.length);
  return runWithoutRequestAbortSignal(async () => {
    let compensatedCount = 0;
    const failures: CompensationFailure[] = [];
    const uncompensatedSteps: AppliedStepRecord[] = [];
    for (const rec of orderLifoWithAscendingOrderedDeletes(appliedSteps, (r) => r.plan)) {
      const failure = await tryCompensateOneStep(client, rec);
      if (failure === null) {
        compensatedCount += 1;
      } else {
        failures.push(failure);
        uncompensatedSteps.push(rec);
      }
    }
    return { compensatedCount, failures, uncompensatedSteps };
  }, budgetMs);
}

async function updateSchedulerForUncompensatedBestEffort(
  client: MikrotikRestClient,
  ref: ArmedSchedulerRef,
  uncompensatedSteps: readonly AppliedStepRecord[]
): Promise<void> {
  const orderedPlans = [...uncompensatedSteps]
    .sort((a, b) => a.stepIndex - b.stepIndex)
    .map((s) => s.plan);
  const remainingScript = buildLifoRollbackScript(orderedPlans);
  const selfClean = `/system/scheduler remove [find name="${escapeRouterOsCliValue(ref.schedulerName)}"]`;
  try {
    await runWithoutRequestAbortSignal(() =>
      client.patch(`system/scheduler/${ref.schedulerId}`, {
        'on-event': `${remainingScript}; ${selfClean}`,
      })
    );
  } catch {
    // Best-effort narrowing of armed scheduler after partial REST compensation
  }
}

async function handleMultiStepClientRejection(
  client: MikrotikRestClient,
  ctx: {
    readonly failedStepIndex: number;
    readonly triggerError: unknown;
    readonly appliedSteps: readonly AppliedStepRecord[];
    readonly ref: ArmedSchedulerRef;
  }
): Promise<never> {
  if (ctx.appliedSteps.length === 0) {
    await disarmSchedulerBestEffort(client, ctx.ref.schedulerId);
    throw ctx.triggerError;
  }
  const comp = await compensateAppliedStepsLifo(client, ctx.appliedSteps, ctx.ref);
  if (comp.failures.length > 0) {
    if (comp.compensatedCount > 0) {
      await updateSchedulerForUncompensatedBestEffort(client, ctx.ref, comp.uncompensatedSteps);
    }
    throw makeRollbackTriggeredError(
      `Multi-step mutation rejected at step ${ctx.failedStepIndex + 1} and REST compensation was incomplete`,
      ctx.triggerError,
      ctx.ref,
      {
        failed_step_index: ctx.failedStepIndex,
        compensated_steps: comp.compensatedCount,
        failed_compensations: comp.failures,
        scheduler_disarmed: false,
      }
    );
  }
  await runWithoutRequestAbortSignal(() => disarmSchedulerStrict(client, ctx.ref));
  throw new SafeModeError(
    'SAFE_MODE_MULTI_STEP_COMPENSATED',
    `Multi-step mutation rejected at step ${ctx.failedStepIndex + 1} (${redactErrorMessage(ctx.triggerError)}); compensated ${comp.compensatedCount} prior step(s) via REST in LIFO order and disarmed scheduler '${ctx.ref.schedulerName}'.`,
    {
      failed_step_index: ctx.failedStepIndex,
      compensated_steps: comp.compensatedCount,
      scheduler_disarmed: true,
      scheduler_name: ctx.ref.schedulerName,
    }
  );
}

async function applyOneMultiStep(
  client: MikrotikRestClient,
  ctx: {
    readonly step: MultiStepExecutionStep;
    readonly stepIndex: number;
    readonly applied: readonly AppliedStepRecord[];
    readonly ref: ArmedSchedulerRef;
  }
): Promise<unknown> {
  try {
    return await applyRestMutation(client, ctx.step.httpMethod, ctx.step.plan);
  } catch (err) {
    if (isDefinitiveClientRejection(err)) {
      return handleMultiStepClientRejection(client, {
        failedStepIndex: ctx.stepIndex,
        triggerError: err,
        appliedSteps: ctx.applied,
        ref: ctx.ref,
      });
    }
    throw makeRollbackTriggeredError(
      `Multi-step mutation interrupted at step ${ctx.stepIndex + 1} by network/server failure`,
      err,
      ctx.ref,
      { failed_step_index: ctx.stepIndex, applied_steps_count: ctx.applied.length }
    );
  }
}

const MIN_REMAINING_STEP_MARGIN_MS = 5_000;

function assertRemainingSafemodeBudget(
  ref: ArmedSchedulerRef,
  stepIndex: number,
  appliedCount: number
): void {
  const remainingMs = ref.safemodeSeconds * 1000 - (Date.now() - ref.armedAtMs);
  if (remainingMs <= MIN_REMAINING_STEP_MARGIN_MS) {
    throw makeRollbackTriggeredError(
      `Remaining Safe Mode window (${Math.max(0, remainingMs)}ms) exhausted before step ${stepIndex + 1}`,
      'Safe Mode window nearly elapsed',
      ref,
      { failed_step_index: stepIndex, applied_steps_count: appliedCount }
    );
  }
}

async function applyMultiStepArmedMutations(
  client: MikrotikRestClient,
  steps: readonly MultiStepExecutionStep[],
  ref: ArmedSchedulerRef
): Promise<AppliedStepRecord[]> {
  const applied: AppliedStepRecord[] = [];
  for (let i = 0; i < steps.length; i += 1) {
    assertRemainingSafemodeBudget(ref, i, applied.length);
    const step = steps[i]!;
    const result = await applyOneMultiStep(client, { step, stepIndex: i, applied, ref });
    applied.push({ stepIndex: i, httpMethod: step.httpMethod, plan: step.plan, result });
  }
  return applied;
}

export async function executeMultiStepSafeMode(
  client: MikrotikRestClient,
  options: ExecuteMultiStepSafeModeOptions
): Promise<Record<string, unknown>> {
  assertValidShortId(options.shortId);
  assertValidSafemodeSeconds(options.safemodeSeconds);
  assertValidMultiStepCount(options.steps.length);
  if (options.verifyPingTarget !== undefined) {
    assertValidVerifyPingTarget(options.verifyPingTarget);
  }
  return withSafeModeSpan(client, options.steps.length, async () => {
    const schedulerName = `mcp-safemode-${options.shortId}`;
    const armedAtMs = Date.now();
    const armed = await armRollbackScheduler(
      client,
      schedulerName,
      options.combinedRollbackScript,
      options.safemodeSeconds
    );
    const ref: ArmedSchedulerRef = {
      schedulerName,
      schedulerId: armed.schedulerId,
      safemodeSeconds: options.safemodeSeconds,
      armedAtMs,
    };
    const appliedSteps = await applyMultiStepArmedMutations(client, options.steps, ref);
    const verified = await verifyConnectivityAndDisarm(client, ref, {
      armedAtMs,
      ...(options.verifyPingTarget !== undefined
        ? { verifyPingTarget: options.verifyPingTarget }
        : {}),
      ...(options.maxVerifyTimeoutMs !== undefined
        ? { maxVerifyTimeoutMs: options.maxVerifyTimeoutMs }
        : {}),
    });
    await stripAppliedLoggingPrefixesBestEffort(client, appliedSteps);
    return {
      status: 'APPLIED_AND_VERIFIED',
      scheduler_name: ref.schedulerName,
      router_identity: verified.routerIdentity,
      steps_applied: appliedSteps.length,
      step_results: appliedSteps.map((s) => s.result),
      ...buildPingVerificationFields(options.verifyPingTarget, verified.pingReplies),
    };
  });
}

async function runWithTimeout<T>(
  operation: (signal: AbortSignal) => Promise<T>,
  maxWaitMs: number,
  timeoutMessage: string,
  routerId: string
): Promise<T> {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      operation(controller.signal),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const timeoutErr = new MikrotikRestError({
            code: 'TIMEOUT',
            message: timeoutMessage,
            routerId,
          });
          controller.abort(timeoutErr);
          reject(timeoutErr);
        }, maxWaitMs);
      }),
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

function isNonEmptyString(value: unknown): boolean {
  return typeof value === 'string' && value.trim().length > 0;
}

function hasPingRowReplyMetric(row: Record<string, unknown>): boolean {
  if (isNonEmptyString(row.time)) {
    return true;
  }
  const received = parseRouterOsNumber(row.received);
  return received !== null && received > 0;
}

function isSuccessfulPingRow(entry: unknown): boolean {
  if (typeof entry !== 'object' || entry === null) {
    return false;
  }
  const row = entry as Record<string, unknown>;
  return !isNonEmptyString(row.status) && hasPingRowReplyMetric(row);
}

function countPingReplies(raw: unknown): number {
  if (!Array.isArray(raw)) {
    return 0;
  }
  return raw.filter(isSuccessfulPingRow).length;
}

async function verifyPingConnectivity(
  client: MikrotikRestClient,
  target: string,
  maxWaitMs: number,
  ref: ArmedSchedulerRef
): Promise<number> {
  let raw: unknown;
  try {
    raw = await runWithTimeout(
      (signal) =>
        client.postCommand<unknown>(
          'ping',
          { address: target, count: String(VERIFY_PING_PACKET_COUNT) },
          'standard',
          signal
        ),
      maxWaitMs,
      `Safe Mode ping verification timed out after ${maxWaitMs}ms`,
      client.router.router_id
    );
  } catch (err) {
    throw makeRollbackTriggeredError(`Post-change ping probe to '${target}' failed`, err, ref, {
      verify_ping_target: target,
      ping_replies_received: 0,
    });
  }
  const replies = countPingReplies(raw);
  if (replies < 1) {
    throw makeRollbackTriggeredError(
      `Post-change ping probe to '${target}' received 0 replies`,
      '0 ping replies received',
      ref,
      { verify_ping_target: target, ping_replies_received: 0 }
    );
  }
  return replies;
}

async function fetchIdentityOrRollback(
  client: MikrotikRestClient,
  maxVerifyMs: number,
  ref: ArmedSchedulerRef
): Promise<Record<string, unknown>> {
  try {
    return await runWithTimeout(
      (signal) => client.get<Record<string, unknown>>('system/identity', 'standard', signal),
      maxVerifyMs,
      `Safe Mode verification timed out after ${maxVerifyMs}ms`,
      client.router.router_id
    );
  } catch (err) {
    // Preserve rollback scheduler untouched so RouterOS reverts automatically
    throw makeRollbackTriggeredError('Post-change connectivity check failed', err, ref);
  }
}

interface VerifyDisarmOptions {
  readonly armedAtMs: number;
  readonly verifyPingTarget?: string;
  readonly maxVerifyTimeoutMs?: number;
}

function computeVerifyBudgetMs(safemodeSeconds: number, opts: VerifyDisarmOptions): number {
  const elapsedMutationMs = Math.max(0, Date.now() - opts.armedAtMs);
  const remaining = Math.max(500, (safemodeSeconds - 5) * 1000 - elapsedMutationMs);
  return opts.maxVerifyTimeoutMs !== undefined
    ? Math.max(50, Math.min(opts.maxVerifyTimeoutMs, remaining))
    : remaining;
}

async function runOptionalPingVerification(
  client: MikrotikRestClient,
  ctx: {
    readonly target: string | undefined;
    readonly remainingMs: number;
    readonly ref: ArmedSchedulerRef;
  }
): Promise<number | undefined> {
  if (ctx.target === undefined) {
    return undefined;
  }
  return verifyPingConnectivity(client, ctx.target, ctx.remainingMs, ctx.ref);
}

async function verifyConnectivityAndDisarm(
  client: MikrotikRestClient,
  ref: ArmedSchedulerRef,
  opts: VerifyDisarmOptions
): Promise<VerifiedSafeModeOutcome> {
  const maxVerifyMs = computeVerifyBudgetMs(ref.safemodeSeconds, opts);
  return runWithoutRequestAbortSignal(async () => {
    const startedAt = Date.now();
    const identity = await fetchIdentityOrRollback(client, maxVerifyMs, ref);
    const pingReplies = await runOptionalPingVerification(client, {
      target: opts.verifyPingTarget,
      remainingMs: Math.min(maxVerifyMs, Math.max(50, maxVerifyMs - (Date.now() - startedAt))),
      ref,
    });
    await disarmSchedulerStrict(client, ref);
    const routerIdentity = typeof identity.name === 'string' ? identity.name : client.router.name;
    return {
      routerIdentity,
      ...(pingReplies !== undefined ? { pingReplies } : {}),
    };
  }, maxVerifyMs + 5_000);
}
