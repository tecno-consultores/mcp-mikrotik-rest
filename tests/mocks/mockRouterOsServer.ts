// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  createDefaultMockState,
  type MockRouterState,
  type MockRow,
} from './mockRouterOsFixtures.js';

export interface RecordedRequest {
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}

export interface MockRouterOsOptions {
  readonly username?: string;
  readonly password?: string;
  readonly chrMode?: boolean;
  readonly identity?: string;
  readonly version?: string;
  readonly boardName?: string;
}

const CHR_UNSUPPORTED_PREFIXES = [
  'interface/ethernet/poe',
  'interface/wifi',
  'system/routerboard',
  'system/health',
];

const STRICT_SINGLETON_MENUS = new Set<string>([
  'ip/dns',
  'system/ntp/client',
  'ip/settings',
  'ipv6/settings',
  'ip/ssh',
  'user/settings',
  'ip/proxy',
  'ip/socks',
  'tool/romon',
  'tool/bandwidth-server',
  'ip/neighbor/discovery-settings',
  'ip/cloud',
  'ip/smb',
  'ip/upnp',
  'snmp',
  'system/identity',
  'system/clock',
  'system/routerboard/settings',
  'tool/mac-server',
  'tool/mac-server/mac-winbox',
  'tool/mac-server/ping',
  'ip/firewall/connection/tracking',
  'ipv6/nd/prefix/default',
  'interface/bridge/settings',
  'ip/dhcp-server/config',
  'ip/tftp/settings',
  'ip/ipsec/settings',
  'ip/traffic-flow',
  'system/ntp/server',
  'system/note',
  'system/health/settings',
  'routing/settings',
  'mpls/settings',
  'interface/detect-internet',
  'interface/wifi/cap',
  'interface/bridge/mlag',
  'tool/graphing',
]);

function asStr(value: unknown, fallback = ''): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return fallback;
}

function isValidRpnToken(token: string): boolean {
  return (
    token === '#|' ||
    token === '#&' ||
    token === '#!' ||
    token.startsWith('?') ||
    token.startsWith('=') ||
    token.startsWith('<') ||
    token.startsWith('>')
  );
}

function compareNumericOrLexical(actualRaw: unknown, expectedRaw: string, op: '<' | '>'): boolean {
  const actualStr = asStr(actualRaw);
  const actualNum = Number(actualStr);
  const expectedNum = Number(expectedRaw);
  if (
    actualStr !== '' &&
    expectedRaw !== '' &&
    Number.isFinite(actualNum) &&
    Number.isFinite(expectedNum)
  ) {
    return op === '<' ? actualNum < expectedNum : actualNum > expectedNum;
  }
  return op === '<' ? actualStr < expectedRaw : actualStr > expectedRaw;
}

function evaluateRpnComparison(row: MockRow, token: string): boolean {
  const op = token[0] as '<' | '>';
  const rest = token.slice(1);
  const eqIdx = rest.indexOf('=');
  if (eqIdx === -1) {
    return false;
  }
  const key = rest.slice(0, eqIdx);
  const expected = rest.slice(eqIdx + 1);
  return compareNumericOrLexical(row[key], expected, op);
}

function evaluateRpnEquality(row: MockRow, token: string): boolean {
  const rest = token.slice(1);
  const eqIdx = rest.indexOf('=');
  if (eqIdx === -1) {
    return Boolean(row[rest]);
  }
  const key = rest.slice(0, eqIdx);
  const expected = rest.slice(eqIdx + 1);
  return asStr(row[key]) === expected;
}

function evaluateRpnQuery(row: MockRow, query: readonly string[]): boolean {
  if (query.length === 0) {
    return true;
  }
  const stack: boolean[] = [];
  for (const token of query) {
    if (token === '#|') {
      const b = stack.pop() ?? false;
      const a = stack.pop() ?? false;
      stack.push(a || b);
    } else if (token === '#&') {
      const b = stack.pop() ?? false;
      const a = stack.pop() ?? false;
      stack.push(a && b);
    } else if (token === '#!') {
      const a = stack.pop() ?? false;
      stack.push(!a);
    } else if (token.startsWith('?')) {
      const key = token.slice(1);
      stack.push(Object.hasOwn(row, key) && row[key] !== undefined && row[key] !== '');
    } else if (token.startsWith('=')) {
      stack.push(evaluateRpnEquality(row, token));
    } else if (token.startsWith('<') || token.startsWith('>')) {
      stack.push(evaluateRpnComparison(row, token));
    } else {
      stack.push(false);
    }
  }
  return stack.every(Boolean);
}

function projectProplist(row: MockRow, proplist: unknown): MockRow {
  if (!proplist) {
    return { ...row };
  }
  let keys: string[] = [];
  if (Array.isArray(proplist)) {
    keys = proplist.map((v) => asStr(v));
  } else if (typeof proplist === 'string') {
    keys = proplist.split(',').map((s) => s.trim());
  }
  if (keys.length === 0) {
    return { ...row };
  }
  const out: MockRow = {};
  for (const key of keys) {
    if (Object.hasOwn(row, key)) {
      out[key] = row[key];
    }
  }
  return out;
}

function unescapeRouterOsValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replaceAll('\\"', '"')
      .replaceAll('\\$', '$')
      .replaceAll('\\\\', '\\');
  }
  return trimmed;
}

function splitTopLevelSemicolons(script: string): string[] {
  const parts: string[] = [];
  let current = '';
  let depthBrace = 0;
  let depthBracket = 0;
  let inQuotes = false;
  let escaped = false;
  for (const ch of script) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === '{') depthBrace += 1;
      else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
      else if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (ch === ';' && depthBrace === 0 && depthBracket === 0) {
        const trimmed = current.trim();
        if (trimmed.length > 0) parts.push(trimmed);
        current = '';
        continue;
      }
    }
    current += ch;
  }
  const tail = current.trim();
  if (tail.length > 0) parts.push(tail);
  return parts;
}

function extractBalancedBlock(
  src: string,
  openIndex: number
): { readonly content: string; readonly endIndex: number } | null {
  if (src[openIndex] !== '{') {
    return null;
  }
  let depth = 0;
  let inQuotes = false;
  let escaped = false;
  for (let i = openIndex; i < src.length; i += 1) {
    const ch = src[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes) {
      if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          return { content: src.slice(openIndex + 1, i), endIndex: i };
        }
      }
    }
  }
  return null;
}

function findUnquotedCloseBrackets(src: string, startIndex: number): number {
  let inQuotes = false;
  let escaped = false;
  for (let i = startIndex; i < src.length - 1; i += 1) {
    const ch = src[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes && ch === ']' && src[i + 1] === ']') {
      return i;
    }
  }
  return -1;
}

function parseIfCondition(trimmed: string): {
  readonly menu: string;
  readonly findExpr: string;
  readonly operator: '=' | '>';
  readonly threshold: number;
  readonly afterDoIdx: number;
} | null {
  const head = /^:if\s*\(\[:len\s+\[\/([a-zA-Z0-9/_-]+)\s+find\s+/.exec(trimmed);
  if (!head) {
    return null;
  }
  const closeIdx = findUnquotedCloseBrackets(trimmed, head[0].length);
  if (closeIdx <= head[0].length) {
    return null;
  }
  const tail = /^\]\]\s*([=>])\s*(\d+)\)\s*do=/.exec(trimmed.slice(closeIdx));
  if (!tail) {
    return null;
  }
  return {
    menu: head[1]!,
    findExpr: `[find ${trimmed.slice(head[0].length, closeIdx).trim()}]`,
    operator: tail[1] as '=' | '>',
    threshold: Number.parseInt(tail[2]!, 10),
    afterDoIdx: closeIdx + tail[0].length,
  };
}

function parseIfStatement(trimmed: string): {
  readonly menu: string;
  readonly findExpr: string;
  readonly operator: '=' | '>';
  readonly threshold: number;
  readonly thenBody: string;
  readonly elseBody?: string;
} | null {
  const cond = parseIfCondition(trimmed);
  if (!cond) {
    return null;
  }
  const thenBlock = extractBalancedBlock(trimmed, cond.afterDoIdx);
  if (!thenBlock) {
    return null;
  }
  const tail = trimmed.slice(thenBlock.endIndex + 1).trim();
  if (!tail.startsWith('else=')) {
    return { ...cond, thenBody: thenBlock.content };
  }
  const elseBlock = extractBalancedBlock(tail, 'else='.length);
  return elseBlock
    ? { ...cond, thenBody: thenBlock.content, elseBody: elseBlock.content }
    : { ...cond, thenBody: thenBlock.content };
}

function unwrapDoBlock(statement: string): string[] {
  const trimmed = statement.trim();
  const doMatch = /^:do\s*\{([\s\S]*)\}\s*on-error=\{\s*\}$/.exec(trimmed);
  if (doMatch?.[1] !== undefined) {
    return splitTopLevelSemicolons(doMatch[1]).flatMap(unwrapDoBlock);
  }
  return [trimmed];
}

function parseRollbackBlocks(onEvent: string): string[] {
  return splitTopLevelSemicolons(onEvent).flatMap(unwrapDoBlock);
}

function tokenizeCliArgs(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inQuotes = false;
  let depthBracket = 0;
  let escaped = false;
  for (const ch of input) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (/\s/.test(ch) && depthBracket === 0) {
        if (current.length > 0) {
          tokens.push(current);
          current = '';
        }
        continue;
      }
    }
    current += ch;
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function matchTildePattern(haystack: string, pattern: string): boolean {
  const literal = pattern.endsWith('\\]') ? `${pattern.slice(0, -2)}]` : pattern;
  return haystack.includes(literal);
}

function matchFindExpression(row: MockRow, findExpr: string): boolean {
  const inner = findExpr
    .replace(/^\[find\s+/i, '')
    .replace(/\]$/, '')
    .trim();
  const tildeMatch = /^([a-zA-Z0-9._-]+)~(.+)$/.exec(inner);
  if (tildeMatch) {
    const key = tildeMatch[1]!;
    const pattern = unescapeRouterOsValue(tildeMatch[2]!);
    return matchTildePattern(asStr(row[key]), pattern);
  }
  const eqMatch = /^([a-zA-Z0-9._-]+)=(.+)$/.exec(inner);
  if (eqMatch) {
    const key = eqMatch[1]!;
    const expected = unescapeRouterOsValue(eqMatch[2]!);
    return asStr(row[key]) === expected;
  }
  return false;
}

const CLI_BOOL_REST_KEYS = new Set<string>(['disabled', 'blackhole']);

function normalizeCliAttrValue(key: string, val: string): string {
  if (!CLI_BOOL_REST_KEYS.has(key)) {
    return val;
  }
  if (val === 'yes') return 'true';
  if (val === 'no') return 'false';
  return val;
}

const DEFAULT_DISABLED_FALSE_MENUS = new Set<string>([
  'ip/dns/static',
  'ip/firewall/address-list',
  'ip/firewall/filter',
  'ip/route',
  'interface/wireguard',
  'interface/wireguard/peers',
]);

function applyRouterOsRowDefaults(menu: string, row: MockRow): void {
  if (DEFAULT_DISABLED_FALSE_MENUS.has(menu) && !Object.hasOwn(row, 'disabled')) {
    row.disabled = 'false';
  }
  if (menu !== 'interface/wireguard') {
    return;
  }
  const existingPriv = typeof row['private-key'] === 'string' ? row['private-key'] : '';
  const privateKey =
    existingPriv.length > 0 ? existingPriv : crypto.randomBytes(32).toString('base64');
  row['private-key'] = privateKey;
  row['public-key'] = crypto.createHash('sha256').update(privateKey).digest('base64');
}

function parseCliKeyValueTokens(tokens: readonly string[]): {
  readonly attrs: MockRow;
  readonly placeBefore?: string;
} {
  const attrs: MockRow = {};
  let placeBefore: string | undefined;
  for (const tok of tokens) {
    const eqIdx = tok.indexOf('=');
    if (eqIdx === -1) {
      attrs[tok] = 'true';
      continue;
    }
    const key = tok.slice(0, eqIdx);
    const val = unescapeRouterOsValue(tok.slice(eqIdx + 1));
    if (key === 'place-before') {
      placeBefore = val;
    } else {
      attrs[key] = normalizeCliAttrValue(key, val);
    }
  }
  return placeBefore !== undefined ? { attrs, placeBefore } : { attrs };
}

function insertRowPositionally(
  rows: MockRow[],
  created: MockRow,
  placeBefore?: string
): { readonly ok: true } | { readonly ok: false; readonly detail: string } {
  if (placeBefore === undefined || placeBefore === '') {
    rows.push(created);
    return { ok: true };
  }
  const idx = rows.findIndex((r) => r['.id'] === placeBefore);
  if (idx === -1) {
    return { ok: false, detail: `no such item (${placeBefore})` };
  }
  rows.splice(idx, 0, created);
  return { ok: true };
}

function generateSelfSignedCert(): {
  readonly certDir: string;
  readonly certPath: string;
  readonly keyPath: string;
  readonly certPem: string;
  readonly keyPem: string;
  readonly fingerprintSha256: string;
} {
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-mikrotik-cert-'));
  const keyPath = path.join(certDir, 'key.pem');
  const certPath = path.join(certDir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1,DNS:localhost',
    ],
    { stdio: 'ignore' }
  );
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  const fingerprintSha256 = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return { certDir, certPath, keyPath, certPem, keyPem, fingerprintSha256 };
}

export interface SyslogSinkOverride {
  readonly host: string;
  readonly port: number;
  readonly protocol: 'udp' | 'tcp';
}

function sendUdpSyslogPacket(host: string, port: number, payload: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    socket.send(Buffer.from(payload, 'utf8'), port, host, (err) => {
      socket.close();
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

function sendTcpSyslogPacket(host: string, port: number, payload: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => {
      sock.end(`${payload}\n`, 'utf8', () => resolve());
    });
    sock.once('error', (err) => {
      sock.destroy();
      reject(err);
    });
  });
}

export class MockRouterOsServer {
  readonly state: MockRouterState;
  readonly requests: RecordedRequest[] = [];
  readonly username: string;
  readonly password: string;
  private syslogSinkOverride: SyslogSinkOverride | null = null;
  chrMode: boolean;
  strictSingletonUnset = true;
  simulateBlackoutOnPath: string | null = null;
  oversizedResponsePath: string | null = null;
  exportTruncate4k = false;
  pingDropSizeThreshold: number | null = null;
  readonly forcedStatusByPath = new Map<string, number>();
  readonly forcedDelayByPath = new Map<string, number>();
  readonly customPostHandlers = new Map<string, (body: Record<string, unknown>) => unknown>();
  private readonly policyDeniedPaths = new Set<string>();

  private server: https.Server | null = null;
  private certDir = '';
  caCertPath = '';
  fingerprintSha256 = '';
  port = 0;
  host = '127.0.0.1';

  constructor(options: MockRouterOsOptions = {}) {
    this.state = createDefaultMockState();
    this.username = options.username ?? 'mcp-ro';
    this.password = options.password ?? 'TestPass!2026#Secret';
    this.chrMode = options.chrMode ?? false;
    if (options.identity) {
      this.state.singletons['system/identity'] = { name: options.identity };
    }
    if (options.version && this.state.singletons['system/resource']) {
      this.state.singletons['system/resource'].version = options.version;
    }
    if (options.boardName && this.state.singletons['system/resource']) {
      this.state.singletons['system/resource']['board-name'] = options.boardName;
    }
    if (this.chrMode && this.state.singletons['system/resource']) {
      this.state.singletons['system/resource']['board-name'] = 'CHR';
      this.state.singletons['system/resource']['architecture-name'] = 'x86_64';
    }
  }

  get origin(): string {
    return `https://${this.host}:${this.port}`;
  }

  setSimulatedPolicyDeniedPaths(paths: readonly string[]): void {
    this.policyDeniedPaths.clear();
    for (const p of paths) {
      this.policyDeniedPaths.add(p.replace(/^\/+|\/+$/g, ''));
    }
  }

  triggerDueSchedulers(schedulerName?: string): number {
    const schedulers = [...(this.state.tables['system/scheduler'] ?? [])];
    let executed = 0;
    for (const entry of schedulers) {
      const name = asStr(entry.name);
      if (schedulerName !== undefined && name !== schedulerName) {
        continue;
      }
      if (asStr(entry.disabled) === 'true' || asStr(entry.disabled) === 'yes') {
        continue;
      }
      const onEvent = asStr(entry['on-event']);
      for (const stmt of parseRollbackBlocks(onEvent)) {
        this.applyRollbackCommand(stmt);
      }
      executed += 1;
    }
    return executed;
  }

  private applyRollbackCommand(stmt: string): void {
    const trimmed = stmt.trim();
    const parsedIf = parseIfStatement(trimmed);
    if (parsedIf) {
      const rows = this.state.tables[parsedIf.menu] ?? [];
      const matchCount = rows.filter((r) => matchFindExpression(r, parsedIf.findExpr)).length;
      const holds =
        parsedIf.operator === '='
          ? matchCount === parsedIf.threshold
          : matchCount > parsedIf.threshold;
      const chosen = holds ? parsedIf.thenBody : parsedIf.elseBody;
      if (chosen !== undefined) {
        for (const inner of parseRollbackBlocks(chosen)) {
          this.applyRollbackCommand(inner);
        }
      }
      return;
    }

    const tokens = tokenizeCliArgs(trimmed);
    if (tokens.length < 2 || !tokens[0]!.startsWith('/')) {
      throw new Error(`Invalid RouterOS CLI rollback statement: '${trimmed}'`);
    }
    const menu = tokens[0]!.slice(1);
    const verb = tokens[1]!;
    const rest = tokens.slice(2);

    if (verb === 'add') {
      this.applyCliAdd(menu, rest);
    } else if (verb === 'set') {
      this.applyCliSet(menu, rest);
    } else if (verb === 'remove') {
      this.applyCliRemove(menu, rest);
    } else if (verb === 'unset') {
      this.applyCliUnset(menu, rest);
    } else {
      throw new Error(`Unsupported RouterOS CLI rollback verb '${verb}' in '${trimmed}'`);
    }
  }

  setSyslogSinkOverride(sink: SyslogSinkOverride | null): void {
    this.syslogSinkOverride = sink;
  }

  async emitSyslogEvent(topics: string, message: string): Promise<void> {
    const actions = this.state.tables['system/logging/action'] ?? [];
    const rules = this.state.tables['system/logging'] ?? [];
    const incomingTopics = topics
      .split(',')
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    const matchingRule = rules.find((r) => {
      if (asStr(r.disabled) === 'true') {
        return false;
      }
      const ruleTopics = asStr(r.topics)
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      if (ruleTopics.length === 0) {
        return false;
      }
      return ruleTopics.every((t) =>
        t.startsWith('!') ? !incomingTopics.includes(t.slice(1)) : incomingTopics.includes(t)
      );
    });
    if (!matchingRule) {
      return;
    }
    const actionName = asStr(matchingRule.action);
    const remoteAction = actions.find(
      (a) => asStr(a.name) === actionName && asStr(a.target) === 'remote'
    );
    if (!remoteAction) {
      return;
    }
    const host = this.syslogSinkOverride?.host ?? asStr(remoteAction.remote);
    const port = this.syslogSinkOverride?.port ?? Number(asStr(remoteAction['remote-port'], '514'));
    const protocol = this.syslogSinkOverride?.protocol ?? 'udp';
    if (host !== '127.0.0.1' && host !== '::1') {
      return;
    }
    const identity = asStr(this.state.singletons['system/identity']?.name, 'MikroTik');
    const bsd =
      asStr(remoteAction['remote-log-format']) === 'syslog' ||
      asStr(remoteAction['syslog-time-format']) === 'bsd-syslog' ||
      asStr(remoteAction['bsd-syslog']) === 'true';
    const packet = bsd
      ? `<134>${new Date().toISOString()} ${identity} ${topics}: ${message}`
      : `<134>1 ${new Date().toISOString()} ${identity} routeros - - [${topics}] ${message}`;
    if (protocol === 'tcp') {
      await sendTcpSyslogPacket(host, port, packet);
    } else {
      await sendUdpSyslogPacket(host, port, packet);
    }
  }

  private applyCliAdd(menu: string, rest: readonly string[]): void {
    const rows = this.state.tables[menu] ?? [];
    const { attrs, placeBefore } = parseCliKeyValueTokens(rest);
    const newId = `*${(++this.state.nextIdCounter).toString(16).toUpperCase()}`;
    const created: MockRow = { '.id': newId, ...attrs };
    applyRouterOsRowDefaults(menu, created);
    const inserted = insertRowPositionally(rows, created, placeBefore);
    if (!inserted.ok) {
      throw new Error(`Rollback CLI add failed on /${menu}: ${inserted.detail}`);
    }
    this.state.tables[menu] = rows;
  }

  private applyCliSet(menu: string, rest: readonly string[]): void {
    const hasFind = rest[0]?.startsWith('[find ') ?? false;
    const findExpr = hasFind ? rest[0]! : undefined;
    const attrTokens = hasFind ? rest.slice(1) : rest;
    const { attrs } = parseCliKeyValueTokens(attrTokens);
    if (Object.hasOwn(this.state.singletons, menu)) {
      this.state.singletons[menu] = { ...this.state.singletons[menu], ...attrs };
      return;
    }
    const rows = this.state.tables[menu] ?? [];
    for (const row of rows) {
      if (findExpr === undefined || matchFindExpression(row, findExpr)) {
        Object.assign(row, attrs);
      }
    }
  }

  private applyCliRemove(menu: string, rest: readonly string[]): void {
    const findExpr = rest[0];
    if (!findExpr?.startsWith('[find ')) {
      return;
    }
    const rows = this.state.tables[menu];
    if (!rows) {
      return;
    }
    this.state.tables[menu] = rows.filter((r) => !matchFindExpression(r, findExpr));
  }

  private applyCliUnset(menu: string, rest: readonly string[]): void {
    if (this.isSingletonMenu(menu)) {
      return;
    }
    const hasFind = rest[0]?.startsWith('[find ') ?? false;
    const findExpr = hasFind ? rest[0]! : undefined;
    const attrName = hasFind ? rest[1] : rest[0];
    if (!attrName) {
      return;
    }
    const rows = this.state.tables[menu] ?? [];
    for (const row of rows) {
      if (findExpr === undefined || matchFindExpression(row, findExpr)) {
        delete row[attrName];
      }
    }
  }

  private isSingletonMenu(menu: string): boolean {
    return Object.hasOwn(this.state.singletons, menu) || STRICT_SINGLETON_MENUS.has(menu);
  }

  async start(): Promise<void> {
    const cert = generateSelfSignedCert();
    this.certDir = cert.certDir;
    this.caCertPath = cert.certPath;
    this.fingerprintSha256 = cert.fingerprintSha256;

    this.server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(0, this.host, () => {
        const addr = this.server!.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
        }
        resolve();
      });
    });
  }

  async close(): Promise<void> {
    if (this.server) {
      await new Promise<void>((resolve) => {
        this.server!.close(() => resolve());
      });
      this.server = null;
    }
    if (this.certDir && fs.existsSync(this.certDir)) {
      fs.rmSync(this.certDir, { recursive: true, force: true });
    }
  }

  private isAuthorized(req: IncomingMessage): boolean {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Basic ')) {
      return false;
    }
    const decoded = Buffer.from(auth.slice(6), 'base64').toString('utf8');
    return decoded === `${this.username}:${this.password}`;
  }

  private async readRequestBody(req: IncomingMessage): Promise<unknown> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
    }
    const text = Buffer.concat(chunks).toString('utf8');
    if (text.trim() === '') {
      return undefined;
    }
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  private sendJson(res: ServerResponse, status: number, payload: unknown): void {
    const data = JSON.stringify(payload);
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(data);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';
    const rawPathname = rawUrl.split('?')[0]!;
    if (rawPathname !== '/rest' && !rawPathname.startsWith('/rest/')) {
      this.sendJson(res, 404, { error: 404, detail: 'REST endpoint path must start with /rest/' });
      return;
    }
    const restPath = rawPathname.replace(/^\/rest\/?/, '');
    const body = await this.readRequestBody(req);
    this.requests.push({ method, path: restPath, body });

    if (!this.isAuthorized(req)) {
      this.sendJson(res, 401, { error: 401, message: 'Unauthorized' });
      return;
    }

    if (this.simulateBlackoutOnPath === restPath) {
      req.socket.destroy(new Error('Simulated router network blackout'));
      return;
    }

    const forcedDelay = this.forcedDelayByPath.get(restPath);
    if (forcedDelay !== undefined && forcedDelay > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, forcedDelay);
        timer.unref();
        res.once('close', () => {
          clearTimeout(timer);
          resolve();
        });
      });
      if (res.destroyed || res.writableEnded) {
        return;
      }
    }

    if (this.oversizedResponsePath === restPath) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ blob: 'A'.repeat(6 * 1024 * 1024) }));
      return;
    }

    if (this.policyDeniedPaths.has(restPath)) {
      this.sendJson(res, 500, {
        error: 500,
        message: 'Internal Server Error',
        detail: 'std failure: not allowed (9)',
      });
      return;
    }

    const forced = this.forcedStatusByPath.get(restPath);
    if (forced !== undefined) {
      this.sendJson(res, forced, {
        error: forced,
        detail: `Forced error ${forced} on ${restPath}`,
      });
      return;
    }

    if (
      this.chrMode &&
      CHR_UNSUPPORTED_PREFIXES.some((p) => restPath === p || restPath.startsWith(`${p}/`))
    ) {
      this.sendJson(res, 400, { error: 400, detail: 'no such command or unsupported on CHR' });
      return;
    }

    this.dispatchRest(method, restPath, body, res);
  }

  private dispatchRest(method: string, restPath: string, body: unknown, res: ServerResponse): void {
    if (method === 'GET') {
      this.handleGet(restPath, res);
      return;
    }
    if (method === 'POST') {
      this.handlePost(restPath, (body as MockRow | undefined) ?? {}, res);
      return;
    }
    if (method === 'PUT') {
      this.handlePut(restPath, (body as MockRow | undefined) ?? {}, res);
      return;
    }
    if (method === 'PATCH') {
      this.handlePatch(restPath, (body as MockRow | undefined) ?? {}, res);
      return;
    }
    if (method === 'DELETE') {
      this.handleDelete(restPath, res);
      return;
    }
    this.sendJson(res, 405, { error: 405, detail: 'Method not allowed' });
  }

  private handleGet(restPath: string, res: ServerResponse): void {
    if (Object.hasOwn(this.state.singletons, restPath)) {
      this.sendJson(res, 200, this.state.singletons[restPath]);
      return;
    }
    if (Object.hasOwn(this.state.tables, restPath)) {
      this.sendJson(res, 200, this.state.tables[restPath]);
      return;
    }
    const lastSlash = restPath.lastIndexOf('/');
    if (lastSlash > 0) {
      const menu = restPath.slice(0, lastSlash);
      const id = restPath.slice(lastSlash + 1);
      const rows = this.state.tables[menu];
      if (rows) {
        const found = rows.find((r) => r['.id'] === id || r.name === id);
        if (found) {
          this.sendJson(res, 200, found);
          return;
        }
      }
    }
    this.sendJson(res, 404, { error: 404, detail: `Not found: ${restPath}` });
  }

  private handlePost(restPath: string, body: MockRow, res: ServerResponse): void {
    const customHandler = this.customPostHandlers.get(restPath);
    if (customHandler) {
      this.sendJson(res, 200, customHandler(body));
      return;
    }

    if (restPath.endsWith('/print')) {
      const menu = restPath.slice(0, -'/print'.length);
      if (Object.hasOwn(this.state.singletons, menu)) {
        this.sendJson(res, 200, { ...this.state.singletons[menu] });
        return;
      }
      const rows = this.state.tables[menu];
      if (!rows) {
        this.sendJson(res, 404, { error: 404, detail: `Unknown menu ${menu}` });
        return;
      }
      const query = Array.isArray(body['.query']) ? body['.query'].map(String) : [];
      if (query.some((tok) => !isValidRpnToken(tok))) {
        this.sendJson(res, 400, { error: 400, detail: 'Invalid .query RPN token' });
        return;
      }
      const filtered = rows
        .filter((r) => evaluateRpnQuery(r, query))
        .map((r) => projectProplist(r, body['.proplist']));
      this.sendJson(res, 200, filtered);
      return;
    }

    if (restPath === 'interface/ethernet/poe/monitor') {
      if (body.once === undefined) {
        this.sendJson(res, 400, { error: 400, detail: 'once parameter required for poe/monitor' });
        return;
      }
      const poeRows = this.state.tables['interface/ethernet/poe'] ?? [];
      this.sendJson(res, 200, poeRows);
      return;
    }

    if (restPath === 'ping') {
      const count = Number(body.count ?? 4);
      const target = asStr(body.address, '1.1.1.1');
      const sizeNum = Number(body.size ?? 56);
      const dropped = this.pingDropSizeThreshold !== null && sizeNum >= this.pingDropSizeThreshold;
      const results = Array.from({ length: count }, (_, idx) =>
        dropped
          ? {
              seq: String(idx),
              host: target,
              size: asStr(body.size, '56'),
              status: 'timeout',
              sent: String(idx + 1),
              received: '0',
              'packet-loss': '100',
            }
          : {
              seq: String(idx),
              host: target,
              size: asStr(body.size, '56'),
              ttl: '57',
              time: `${12 + idx}ms`,
              sent: String(idx + 1),
              received: String(idx + 1),
              'packet-loss': '0',
              'min-rtt': '12ms',
              'avg-rtt': '13ms',
              'max-rtt': '15ms',
            }
      );
      this.sendJson(res, 200, results);
      return;
    }

    if (restPath === 'tool/traceroute') {
      const target = asStr(body.address, '1.1.1.1');
      this.sendJson(res, 200, [
        {
          address: '198.51.100.1',
          loss: '0',
          sent: '1',
          last: '1.2ms',
          avg: '1.2ms',
          best: '1.1ms',
          worst: '1.4ms',
        },
        {
          address: target,
          loss: '0',
          sent: '1',
          last: '12.4ms',
          avg: '12.4ms',
          best: '12.1ms',
          worst: '12.9ms',
        },
      ]);
      return;
    }

    if (restPath === 'tool/torch') {
      if (typeof body.duration !== 'string' || body.duration.length === 0) {
        this.sendJson(res, 400, { error: 400, detail: 'duration required for tool/torch' });
        return;
      }
      const dstVal = asStr(body['dst-address'] ?? body['dst-address6'], '1.1.1.1');
      this.sendJson(res, 200, [
        {
          'src-address': '10.10.0.25',
          'dst-address': dstVal,
          tx: '120000',
          rx: '340000',
          'tx-packets': '150',
          'rx-packets': '240',
        },
      ]);
      return;
    }

    if (restPath === 'tool/profile') {
      if (typeof body.duration !== 'string' || body.duration.length === 0) {
        this.sendJson(res, 400, { error: 400, detail: 'duration required for tool/profile' });
        return;
      }
      this.sendJson(res, 200, [
        { name: 'routing', usage: '6.5' },
        { name: 'firewall', usage: '4.2' },
        { name: 'idle', usage: '89.3' },
      ]);
      return;
    }

    if (restPath === 'interface/ethernet/monitor') {
      if (body.once === undefined) {
        this.sendJson(res, 400, {
          error: 400,
          detail: 'once parameter required for ethernet/monitor',
        });
        return;
      }
      const iface = asStr(body.numbers, 'sfp-sfpplus1');
      const names = iface
        .split(',')
        .map((n) => n.trim())
        .filter((n) => n.length > 0);
      if (this.chrMode) {
        this.sendJson(
          res,
          200,
          names.map((name) => ({ name, status: 'link-ok', rate: '1Gbps' }))
        );
        return;
      }
      this.sendJson(
        res,
        200,
        names.map((name) => ({
          name,
          status: 'link-ok',
          rate: '10Gbps',
          'sfp-module-present': 'true',
          'sfp-rx-power': '-5.2',
          'sfp-tx-power': '-2.1',
          'sfp-tx-bias-current': '28',
          'sfp-temperature': '41',
          'sfp-supply-voltage': '3.31',
          'sfp-vendor-name': 'MikroTik',
        }))
      );
      return;
    }

    if (restPath === 'interface/monitor-traffic') {
      if (body.once === undefined) {
        this.sendJson(res, 400, {
          error: 400,
          detail: 'once parameter required for monitor-traffic',
        });
        return;
      }
      const iface = asStr(body.interface, 'ether1');
      const names = iface
        .split(',')
        .map((n) => n.trim())
        .filter((n) => n.length > 0);
      this.sendJson(
        res,
        200,
        names.map((name) => ({
          name,
          'rx-bits-per-second': '12500000',
          'tx-bits-per-second': '8400000',
          'rx-packets-per-second': '1400',
          'tx-packets-per-second': '980',
        }))
      );
      return;
    }

    if (restPath === 'export') {
      const fileName = asStr(body.file, 'mcp-export');
      const fullName = fileName.endsWith('.rsc') ? fileName : `${fileName}.rsc`;
      const baseExport = [
        '# 2026-12-06 12:00:00 by RouterOS 7.24.1',
        '# software id = ABCD-1234',
        '# serial number = HCA08123456',
        '/system identity',
        `set name=${asStr(this.state.singletons['system/identity']?.name, 'edge-01')}`,
        '/ip dns',
        'set allow-remote-requests=no servers=1.1.1.1,9.9.9.9',
        '/radius',
        'add address=10.10.0.60 secret=RadiusExportLeak!2026 service=ppp',
      ].join('\n');
      const fileTable = this.state.tables.file ?? [];
      if (this.exportTruncate4k) {
        // Real RouterOS v7 omits `contents` completely when file size exceeds 4095 bytes
        fileTable.push({
          '.id': `*F${++this.state.nextIdCounter}`,
          name: fullName,
          type: 'script',
          size: '8192',
        });
      } else {
        fileTable.push({
          '.id': `*F${++this.state.nextIdCounter}`,
          name: fullName,
          type: 'script',
          size: String(Buffer.byteLength(baseExport, 'utf8')),
          contents: baseExport,
        });
      }
      this.state.tables.file = fileTable;
      this.sendJson(res, 200, []);
      return;
    }

    if (restPath === 'system/package/update/check-for-updates') {
      this.sendJson(res, 200, [this.state.singletons['system/package/update']]);
      return;
    }

    if (restPath.endsWith('/unset')) {
      const menu = restPath.slice(0, -'/unset'.length);
      if (this.strictSingletonUnset && this.isSingletonMenu(menu)) {
        this.sendJson(res, 400, {
          error: 400,
          message: 'Bad Request',
          detail: 'bad command name unset',
        });
        return;
      }
      const targetId = asStr(body['.id'] ?? body.numbers);
      const valueName = asStr(body['value-name']);
      const rows = this.state.tables[menu];
      const existing = rows?.find((r) => r['.id'] === targetId);
      if (existing && valueName) {
        delete existing[valueName];
        this.sendJson(res, 200, []);
        return;
      }
      this.sendJson(res, 400, { error: 400, detail: `Invalid unset on ${menu}` });
      return;
    }

    if (restPath.endsWith('/add')) {
      const menu = restPath.slice(0, -'/add'.length);
      const rows = this.state.tables[menu] ?? [];
      const rowData: MockRow = { ...body };
      const placeBefore =
        typeof rowData['place-before'] === 'string' ? rowData['place-before'] : undefined;
      delete rowData['place-before'];
      const newId = `*${(++this.state.nextIdCounter).toString(16).toUpperCase()}`;
      const created: MockRow = { '.id': newId, ...rowData };
      applyRouterOsRowDefaults(menu, created);
      const inserted = insertRowPositionally(rows, created, placeBefore);
      if (!inserted.ok) {
        this.sendJson(res, 400, { error: 400, message: 'Bad Request', detail: inserted.detail });
        return;
      }
      this.state.tables[menu] = rows;
      // Real RouterOS v7 POST /<menu>/add returns HTTP 200 { "ret": "*XX" }
      this.sendJson(res, 200, { ret: newId });
      return;
    }

    if (restPath.endsWith('/set')) {
      const menu = restPath.slice(0, -'/set'.length);
      if (Object.hasOwn(this.state.singletons, menu)) {
        const merged = { ...this.state.singletons[menu], ...body };
        if (
          menu === 'system/ntp/client' &&
          asStr(merged.enabled) === 'true' &&
          asStr(merged.servers).trim().length > 0
        ) {
          merged.status = 'synchronized';
        }
        this.state.singletons[menu] = merged;
        // Real RouterOS v7 POST /<menu>/set returns HTTP 200 []
        this.sendJson(res, 200, []);
        return;
      }
      const targetId = asStr(body['.id'] ?? body.numbers);
      const rows = this.state.tables[menu];
      const existing = rows?.find((r) => r['.id'] === targetId);
      if (existing) {
        Object.assign(existing, body);
        this.sendJson(res, 200, []);
        return;
      }
      this.sendJson(res, 404, { error: 404, detail: `Item not found for set on ${menu}` });
      return;
    }

    this.sendJson(res, 400, { error: 400, detail: `Invalid POST command path '${restPath}'` });
  }

  private isAtLeastRouterOs718(): boolean {
    const ver = asStr(this.state.singletons['system/resource']?.version);
    const match = /^(\d+)\.(\d+)/.exec(ver.trim());
    if (!match) {
      return false;
    }
    const major = Number.parseInt(match[1]!, 10);
    const minor = Number.parseInt(match[2]!, 10);
    return major > 7 || (major === 7 && minor >= 18);
  }

  private handlePut(menu: string, body: MockRow, res: ServerResponse): void {
    if (menu === 'system/logging/action') {
      const actionName = asStr(body.name);
      if (actionName.length > 0 && !/^[A-Za-z0-9]+$/.test(actionName)) {
        this.sendJson(res, 400, {
          error: 400,
          message: 'Bad Request',
          detail: 'failure: action name can contain only letters and numbers',
        });
        return;
      }
      if (Object.hasOwn(body, 'bsd-syslog') && this.isAtLeastRouterOs718()) {
        this.sendJson(res, 400, {
          error: 400,
          message: 'Bad Request',
          detail: 'unknown parameter bsd-syslog',
        });
        return;
      }
    }
    if (Object.hasOwn(body, 'place-before')) {
      this.sendJson(res, 400, {
        error: 400,
        message: 'Bad Request',
        detail: 'unknown parameter place-before (use POST /<menu>/add)',
      });
      return;
    }
    const rows = this.state.tables[menu] ?? [];
    const newId = `*${(++this.state.nextIdCounter).toString(16).toUpperCase()}`;
    const created: MockRow = { '.id': newId, ...body };
    applyRouterOsRowDefaults(menu, created);
    rows.push(created);
    this.state.tables[menu] = rows;
    this.sendJson(res, 201, created);
  }

  private handlePatch(restPath: string, body: MockRow, res: ServerResponse): void {
    if (Object.hasOwn(body, '.id')) {
      this.sendJson(res, 400, { error: 400, detail: 'unknown parameter .id in PATCH body' });
      return;
    }
    const lastSlash = restPath.lastIndexOf('/');
    const menu = lastSlash > 0 ? restPath.slice(0, lastSlash) : restPath;
    const id = lastSlash > 0 ? restPath.slice(lastSlash + 1) : '';
    const rows = this.state.tables[menu];
    const existing = rows?.find((r) => r['.id'] === id);
    if (!existing) {
      this.sendJson(res, 404, { error: 404, detail: `Item ${id} not found in ${menu}` });
      return;
    }
    Object.assign(existing, body);
    this.sendJson(res, 200, existing);
  }

  private handleDelete(restPath: string, res: ServerResponse): void {
    const lastSlash = restPath.lastIndexOf('/');
    if (lastSlash <= 0) {
      this.sendJson(res, 400, { error: 400, detail: 'DELETE requires item .id' });
      return;
    }
    const menu = restPath.slice(0, lastSlash);
    const id = restPath.slice(lastSlash + 1);
    const rows = this.state.tables[menu];
    if (!rows) {
      this.sendJson(res, 404, { error: 404, detail: `Unknown menu ${menu}` });
      return;
    }
    const idx = rows.findIndex((r) => r['.id'] === id);
    if (idx === -1) {
      this.sendJson(res, 404, { error: 404, detail: `Item ${id} not found in ${menu}` });
      return;
    }
    const targetRow = rows[idx]!;
    if (asStr(targetRow.dynamic) === 'true') {
      this.sendJson(res, 400, {
        error: 400,
        message: 'Bad Request',
        detail: 'cannot remove dynamic item',
      });
      return;
    }
    rows.splice(idx, 1);
    res.writeHead(204);
    res.end();
  }
}
