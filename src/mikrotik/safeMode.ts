// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { hasControlCharacters, redactErrorMessage } from '../security/redactor.js';
import { CANONICAL_SINGLETON_MENUS, MikrotikRestError, type MikrotikRestClient } from './client.js';
import { addSecondsToRouterOsClock, parseRouterOsBool, parseRouterOsClock } from './normalizers.js';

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
  'file',
  'console',
  'import',
  'system/script',
  'system/scheduler',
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
  'local-address',
  'static',
  'connect',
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
});

const BARE_FLAG_MENU_ATTRS: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  'ip/route': new Set(['blackhole']),
  'ipv6/route': new Set(['blackhole']),
});

const ACTIVE_BARE_FLAG_VALUES: ReadonlySet<unknown> = new Set(['', true, 'true']);

function isReadonlyAttr(menuPath: string, key: string): boolean {
  return READONLY_RUNTIME_ATTRS.has(key) || (READONLY_MENU_ATTRS[menuPath]?.has(key) ?? false);
}

function isBareFlagMenuAttr(menuPath: string, key: string): boolean {
  return BARE_FLAG_MENU_ATTRS[menuPath]?.has(key) ?? false;
}

function isActiveBareFlag(menuPath: string, key: string, value: unknown): boolean {
  return isBareFlagMenuAttr(menuPath, key) && ACTIVE_BARE_FLAG_VALUES.has(value);
}

const COMMENT_UNSUPPORTED_TABLES: ReadonlySet<string> = new Set([
  'system/logging',
  'interface/bridge/host',
  'ip/firewall/connection',
  'ip/arp',
]);

const MENU_SEGMENT_RE = /^[a-z0-9-]+$/;
const SHORT_ID_RE = /^[a-zA-Z0-9_-]{4,32}$/;
const ROUTEROS_ID_RE = /^\*[0-9A-Fa-f]+$/;
const SAFE_MODE_SCHEDULER_POLICY = 'read,write,policy,test';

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

export function escapeRouterOsCliValue(raw: unknown): string {
  if (typeof raw === 'object' && raw !== null) {
    throw new SafeModeError(
      'CLI_INJECTION_BLOCKED',
      'Mutation CLI values must be primitive scalars.'
    );
  }
  const str = typeof raw === 'string' ? raw : String(raw);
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

function extractOptionalPayloadId(payload: Record<string, unknown>): string | undefined {
  const raw = payload['.id'];
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== 'string' || !ROUTEROS_ID_RE.test(raw)) {
    throw new SafeModeError('INVALID_ITEM_ID', 'payload[".id"] must match ^\\*[0-9A-Fa-f]+$.');
  }
  return raw;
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
    return { menuSegments: segments.slice(0, -1), pathId: last };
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

function resolveItemTargetedOp(
  segments: readonly string[],
  effectiveOp: 'update' | 'delete',
  payload: Record<string, unknown>
): ParsedMutationTarget {
  const { menuSegments, pathId } = splitTrailingItemId(segments);
  const menu = assertValidMenuSegments(menuSegments);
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
  return dispatchMutationMethod(segments, httpMethod, payload);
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

function classifyUpdateRollbackKey(
  menuPath: string,
  before: Record<string, unknown>,
  key: string
): { readonly kind: 'set' | 'unset'; readonly token: string } {
  assertValidAttrKey(key);
  if (Object.hasOwn(before, key) && before[key] !== undefined) {
    return { kind: 'set', token: formatUpdateRestoreToken(menuPath, key, before[key]) };
  }
  if (isBareFlagMenuAttr(menuPath, key)) {
    return { kind: 'set', token: `${key}=no` };
  }
  return { kind: 'unset', token: key };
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
  const classified = keys.map((k) => classifyUpdateRollbackKey(target.menuPath, before, k));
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

function buildCreateRollbackCli(
  target: ParsedMutationTarget,
  payload: Record<string, unknown>,
  shortId: string
): { readonly rollbackScript: string; readonly enrichedPayload: Record<string, unknown> } {
  assertValidShortId(shortId);
  if (
    CANONICAL_SINGLETON_MENUS.has(target.menuPath) ||
    COMMENT_UNSUPPORTED_TABLES.has(target.menuPath)
  ) {
    throw new SafeModeError(
      'COMMENT_MARKER_UNSUPPORTED',
      `Menu '${target.menuPath}' does not support comment-based Safe Mode create rollback.`
    );
  }
  const marker = `[mcp-sm:${shortId}]`;
  const regexToken = `mcp-sm:${shortId}`;
  const existingComment = typeof payload.comment === 'string' ? payload.comment.trim() : '';
  const mergedComment = existingComment ? `${existingComment} ${marker}` : marker;
  escapeRouterOsCliValue(mergedComment);
  const enrichedPayload = { ...payload, comment: mergedComment };
  // Use regex-safe token without brackets so RouterOS POSIX ERE never parses [...] as a character class
  const rollbackScript = `/${target.menuPath} remove [find comment~"${escapeRouterOsCliValue(regexToken)}"]`;
  return { rollbackScript, enrichedPayload };
}

function isNonEmptyAttrValue(value: unknown): boolean {
  return value !== undefined && value !== '';
}

function isWritableDeleteAttr(menuPath: string, key: string, value: unknown): boolean {
  if (isReadonlyAttr(menuPath, key) || !isValidAttrKey(key)) {
    return false;
  }
  return isBareFlagMenuAttr(menuPath, key)
    ? ACTIVE_BARE_FLAG_VALUES.has(value)
    : isNonEmptyAttrValue(value);
}

function formatDeleteAttr(menuPath: string, key: string, value: unknown): string {
  return isActiveBareFlag(menuPath, key, value) ? key : formatCliAttrPair(key, value);
}

function buildDeleteRollbackCli(
  target: ParsedMutationTarget,
  before: Record<string, unknown>
): string {
  assertWritableTargetNotDynamic(before, target);
  const writableEntries = Object.entries(before).filter(([k, v]) =>
    isWritableDeleteAttr(target.menuPath, k, v)
  );
  if (writableEntries.length === 0) {
    throw new SafeModeError(
      'NON_RECONSTRUCTIBLE_DELETE',
      `Entry '${target.itemId ?? target.menuPath}' has no reconstructible writable attributes for Safe Mode rollback.`
    );
  }
  const attrs = writableEntries.map(([k, v]) => formatDeleteAttr(target.menuPath, k, v));
  return `/${target.menuPath} add ${attrs.join(' ')}`;
}

export interface BuiltRollbackPlan {
  readonly target: ParsedMutationTarget;
  readonly beforeState: Record<string, unknown> | null;
  readonly effectivePayload: Record<string, unknown>;
  readonly rollbackScript: string;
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

export async function prepareRollbackPlan(
  client: MikrotikRestClient,
  input: {
    readonly rosPath: string;
    readonly httpMethod: MutationHttpMethod;
    readonly payload: Record<string, unknown>;
    readonly shortId: string;
  }
): Promise<BuiltRollbackPlan> {
  const target = validateMutationTarget(input.rosPath, input.httpMethod, input.payload);
  if (target.effectiveOp === 'create') {
    const created = buildCreateRollbackCli(target, input.payload, input.shortId);
    return {
      target,
      beforeState: null,
      effectivePayload: created.enrichedPayload,
      rollbackScript: created.rollbackScript,
    };
  }
  const fetchPath = target.isSingleton ? target.menuPath : `${target.menuPath}/${target.itemId!}`;
  const before = await client.get<Record<string, unknown>>(fetchPath);
  const rollbackScript =
    target.effectiveOp === 'update'
      ? buildUpdateRollbackCli(target, before, input.payload)
      : buildDeleteRollbackCli(target, before);
  const effectivePayload = buildEffectiveMutationPayload(input.httpMethod, input.payload);
  return { target, beforeState: before, effectivePayload, rollbackScript };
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
  const clockRaw = await client.get<Record<string, unknown>>('system/clock');
  const clock = parseRouterOsClock(
    readClockField(clockRaw, 'date'),
    readClockField(clockRaw, 'time')
  );
  const trigger = addSecondsToRouterOsClock(clock, safemodeSeconds);
  const selfClean = `/system/scheduler remove [find name="${escapeRouterOsCliValue(schedulerName)}"]`;
  const onEvent = `${rollbackScript}; ${selfClean}`;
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
}

interface ArmedSchedulerRef {
  readonly schedulerName: string;
  readonly schedulerId: string;
  readonly safemodeSeconds: number;
}

const NON_DEFINITIVE_CLIENT_STATUSES = new Set([408, 429]);

function isDefinitiveClientRejection(err: unknown): boolean {
  if (!(err instanceof MikrotikRestError) || err.status === undefined) {
    return false;
  }
  return err.status >= 400 && err.status < 500 && !NON_DEFINITIVE_CLIENT_STATUSES.has(err.status);
}

function makeRollbackTriggeredError(
  prefix: string,
  err: unknown,
  ref: ArmedSchedulerRef
): SafeModeError {
  return new SafeModeError(
    'SAFE_MODE_ROLLBACK_TRIGGERED',
    `${prefix} (${redactErrorMessage(err)}). Rollback scheduler '${ref.schedulerName}' preserved and will revert automatically within ~${ref.safemodeSeconds}s.`,
    {
      scheduler_name: ref.schedulerName,
      scheduler_id: ref.schedulerId,
      rollback_seconds: ref.safemodeSeconds,
    }
  );
}

async function disarmSchedulerBestEffort(
  client: MikrotikRestClient,
  schedulerId: string
): Promise<void> {
  try {
    await client.delete(`system/scheduler/${schedulerId}`);
  } catch {
    // Best-effort cleanup after definitive 4xx rejection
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

function assertValidSafemodeSeconds(seconds: number): void {
  if (!Number.isInteger(seconds) || seconds < 10 || seconds > 300) {
    throw new SafeModeError(
      'INVALID_SAFEMODE_WINDOW',
      'safemodeSeconds must be an integer between 10 and 300 seconds.'
    );
  }
}

export async function executeSafeModeMutation(
  client: MikrotikRestClient,
  options: {
    readonly httpMethod: MutationHttpMethod;
    readonly plan: BuiltRollbackPlan;
    readonly shortId: string;
    readonly safemodeSeconds: number;
  }
): Promise<SafeModeExecutionResult> {
  assertValidShortId(options.shortId);
  assertValidSafemodeSeconds(options.safemodeSeconds);
  const schedulerName = `mcp-safemode-${options.shortId}`;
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
  };
  const mutationResult = await applyArmedMutation(client, options.httpMethod, options.plan, ref);
  return verifyAndDisarmSafeMode(client, { ...ref, mutationResult });
}

async function fetchIdentityBounded(
  client: MikrotikRestClient,
  maxWaitMs: number
): Promise<Record<string, unknown>> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      client.get<Record<string, unknown>>('system/identity'),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`Safe Mode verification timed out after ${maxWaitMs}ms`)),
          maxWaitMs
        );
      }),
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

async function verifyAndDisarmSafeMode(
  client: MikrotikRestClient,
  ctx: ArmedSchedulerRef & { readonly mutationResult: unknown }
): Promise<SafeModeExecutionResult> {
  const maxVerifyMs = Math.max(3000, (ctx.safemodeSeconds - 5) * 1000);
  let identity: Record<string, unknown>;
  try {
    identity = await fetchIdentityBounded(client, maxVerifyMs);
  } catch (err) {
    // Preserve rollback scheduler untouched so RouterOS reverts automatically
    throw makeRollbackTriggeredError('Post-change connectivity check failed', err, ctx);
  }
  try {
    await client.delete(`system/scheduler/${ctx.schedulerId}`);
  } catch (err) {
    throw new SafeModeError(
      'SAFE_MODE_DISARM_FAILED',
      `Mutation applied and router reachable, but failed to disarm rollback scheduler '${ctx.schedulerName}' (${redactErrorMessage(err)}); router will auto-revert in ~${ctx.safemodeSeconds}s unless disarmed manually.`,
      { scheduler_name: ctx.schedulerName, scheduler_id: ctx.schedulerId }
    );
  }
  return {
    status: 'APPLIED_AND_VERIFIED',
    scheduler_name: ctx.schedulerName,
    router_identity: typeof identity.name === 'string' ? identity.name : client.router.name,
    mutation_result: ctx.mutationResult,
  };
}
