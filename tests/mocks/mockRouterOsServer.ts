// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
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
      const rest = token.slice(1);
      const eqIdx = rest.indexOf('=');
      if (eqIdx === -1) {
        stack.push(Boolean(row[rest]));
      } else {
        const key = rest.slice(0, eqIdx);
        const expected = rest.slice(eqIdx + 1);
        stack.push(asStr(row[key]) === expected);
      }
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
      'rsa:2048',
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

export class MockRouterOsServer {
  readonly state: MockRouterState;
  readonly requests: RecordedRequest[] = [];
  readonly username: string;
  readonly password: string;
  chrMode: boolean;
  simulateBlackoutOnPath: string | null = null;
  oversizedResponsePath: string | null = null;
  exportTruncate4k = false;
  pingDropSizeThreshold: number | null = null;
  readonly forcedStatusByPath = new Map<string, number>();
  readonly customPostHandlers = new Map<string, (body: Record<string, unknown>) => unknown>();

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
    const restPath = rawUrl.split('?')[0]!.replace(/^\/rest\/?/, '');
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

    if (this.oversizedResponsePath === restPath) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ blob: 'A'.repeat(6 * 1024 * 1024) }));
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
        this.sendJson(res, 200, [this.state.singletons[menu]]);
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
      if (this.chrMode) {
        this.sendJson(res, 200, [{ name: iface, status: 'link-ok', rate: '1Gbps' }]);
        return;
      }
      this.sendJson(res, 200, [
        {
          name: iface,
          status: 'link-ok',
          rate: '10Gbps',
          'sfp-module-present': 'true',
          'sfp-rx-power': '-5.2',
          'sfp-tx-power': '-2.1',
          'sfp-tx-bias-current': '28',
          'sfp-temperature': '41',
          'sfp-supply-voltage': '3.31',
          'sfp-vendor-name': 'MikroTik',
        },
      ]);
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
      this.sendJson(res, 200, [
        {
          name: iface,
          'rx-bits-per-second': '12500000',
          'tx-bits-per-second': '8400000',
          'rx-packets-per-second': '1400',
          'tx-packets-per-second': '980',
        },
      ]);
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

    if (restPath.endsWith('/add')) {
      const menu = restPath.slice(0, -'/add'.length);
      const rows = this.state.tables[menu] ?? [];
      const newId = `*${(++this.state.nextIdCounter).toString(16).toUpperCase()}`;
      rows.push({ '.id': newId, ...body });
      this.state.tables[menu] = rows;
      // Real RouterOS v7 POST /<menu>/add returns HTTP 200 { "ret": "*XX" }
      this.sendJson(res, 200, { ret: newId });
      return;
    }

    if (restPath.endsWith('/set')) {
      const menu = restPath.slice(0, -'/set'.length);
      if (Object.hasOwn(this.state.singletons, menu)) {
        this.state.singletons[menu] = { ...this.state.singletons[menu], ...body };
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

  private handlePut(menu: string, body: MockRow, res: ServerResponse): void {
    const rows = this.state.tables[menu] ?? [];
    const newId = `*${(++this.state.nextIdCounter).toString(16).toUpperCase()}`;
    const created: MockRow = { '.id': newId, ...body };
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
    const idx = rows.findIndex((r) => r['.id'] === id || r.name === id);
    if (idx === -1) {
      this.sendJson(res, 404, { error: 404, detail: `Item ${id} not found in ${menu}` });
      return;
    }
    rows.splice(idx, 1);
    res.writeHead(204);
    res.end();
  }
}
