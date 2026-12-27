#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
//
// Extensive Live MikroTik RouterOS v7 CHR Verification Suite (v2.0.0)
// Exercises all 29 MCP tools (25 RO + 4 Mut), 10 SOP prompts (9 RO / 10 RW), 6 resources (5 RO / 6 RW),
// CLI doctor, TOFU pinning (match & mismatch), 5-barrier adversarial security,
// Safe Mode 60s (PUT/PATCH/POST-singleton/DELETE + live scheduler rollback execution),
// dual-mode config diff, Scenarios 31-35 (menu schema, modern v7, SARIF/rosgrid-bundle,
// CIS remediation + remote_syslog_siem + ephemeral UDP syslog, live HTTP OTLP, UI widgets),
// dual CSV formats (10-col RoSGrid & 6-col simple), dynamic 1..N fleet scaling, and --self-test-mock.
//
// Usage:
//   node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6
//   node scripts/live-chr-suite.mjs --self-test-mock

import { spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as dgram from 'node:dgram';
import * as fs from 'node:fs';
import * as http from 'node:http';
import { registerHooks } from 'node:module';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { stringify as stringifyYaml } from 'yaml';
import { runDoctorCli } from '../dist/cli/doctor.js';
import { runExportComplianceCli } from '../dist/cli/exportCompliance.js';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { addSecondsToRouterOsClock, parseRouterOsClock } from '../dist/mikrotik/normalizers.js';
import { prepareRollbackPlan } from '../dist/mikrotik/safeMode.js';
import { redactSecrets } from '../dist/security/redactor.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

function parseCliArgs(argv) {
  let csvPath = '.local-lab/routers.csv';
  let writeRouters = new Set(['r5', 'r6']);
  let includeExternal = true;
  let selfTestMock = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      console.log(
        'Usage: node scripts/live-chr-suite.mjs [--csv <path>] [--write-routers <ids>] [--offline-external] [--self-test-mock] [--help]'
      );
      process.exit(0);
    } else if (arg === '--csv' && argv[i + 1]) {
      csvPath = argv[i + 1];
      i += 1;
    } else if (arg === '--write-routers' && argv[i + 1]) {
      writeRouters = new Set(
        argv[i + 1]
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      );
      i += 1;
    } else if (arg === '--offline-external') {
      includeExternal = false;
    } else if (arg === '--self-test-mock') {
      selfTestMock = true;
      includeExternal = false;
    } else {
      console.error(`ERROR: Unknown option: ${arg}`);
      process.exit(1);
    }
  }
  return { csvPath: path.resolve(csvPath), writeRouters, includeExternal, selfTestMock };
}

function mapRole(rawRole) {
  const upper = String(rawRole ?? '')
    .trim()
    .toUpperCase();
  if (['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'].includes(upper)) return upper;
  if (upper === 'CAPS') return 'CAPSMAN';
  return 'ACCESS';
}

function splitCsvLine(line) {
  const cols = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cols.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  cols.push(cur.trim());
  return cols;
}

function normalizeCsvRow(rec) {
  const rawName = rec.display_name || rec.router_id || rec.name || '';
  const routerId = (rec.router_id || rawName).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const displayName = rec.display_name || rec.router_id || routerId;
  const host = (rec.ip_address || rec.host || '').replace(/^https?:\/\//i, '');
  const port = Number(rec.api_port || rec.port || 443);
  const username = rec.ros_username || rec.ros_user || rec.username || '';
  const password = rec.ros_password || rec.password || '';
  const networkRole = rec.network_role || rec.role || 'ACCESS';
  const rawTags = rec.tags || '';
  const allowWritesRaw = String(rec.allow_writes ?? '')
    .trim()
    .toLowerCase();
  const allowWrites =
    allowWritesRaw === 'true' || allowWritesRaw === '1' || allowWritesRaw === 'yes';
  const tlsFingerprint = String(rec.tls_fingerprint_sha256 ?? '').trim();
  return {
    router_id: routerId,
    display_name: displayName,
    ip_address: host,
    api_port: port,
    ros_username: username,
    ros_password: password,
    network_role: networkRole,
    tags: rawTags,
    allow_writes: allowWrites,
    tls_fingerprint_sha256: tlsFingerprint,
  };
}

function parseCsvText(content) {
  const lines = content
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0 && !l.trim().startsWith('#'));
  if (lines.length < 2) {
    throw new Error('CSV file must contain a header row and at least one router row');
  }
  const headers = splitCsvLine(lines[0]).map((h) => h.trim().toLowerCase());
  return lines.slice(1).map((line) => {
    const cols = splitCsvLine(line);
    const rec = {};
    headers.forEach((h, i) => {
      rec[h] = cols[i] ?? '';
    });
    return normalizeCsvRow(rec);
  });
}

function parseCsv(filePath) {
  return parseCsvText(fs.readFileSync(filePath, 'utf8'));
}

function configureSelfTestMockFixtures(mock, routerSpec) {
  mock.state.singletons['system/routerboard'] = { routerboard: 'false' };
  mock.state.singletons['ip/dns'] = {
    ...mock.state.singletons['ip/dns'],
    'max-concurrent-queries': '100',
  };
  mock.state.tables['system/package'] = [
    { '.id': '*1', name: 'routeros', version: '7.24.1', disabled: 'false' },
  ];
  mock.state.tables.certificate = [
    {
      '.id': '*1',
      name: 'router-tls',
      'common-name': `${routerSpec.id}.lab.local`,
      'key-size': '2048',
      expired: 'false',
      revoked: 'false',
      'invalid-after': '2030-01-01 00:00:00',
      trusted: 'true',
    },
  ];
  mock.state.tables.interface.push({
    '.id': '*4',
    name: 'ether3',
    type: 'ether',
    running: 'true',
    disabled: 'false',
    mtu: '1500',
    l2mtu: '1580',
    'link-downs': '0',
    'rx-drop': '0',
    'tx-drop': '0',
    'rx-error': '0',
    'tx-error': '0',
  });
  mock.state.tables['interface/list'] = [
    { '.id': '*1', name: 'MGMT' },
    { '.id': '*2', name: 'WAN' },
  ];
  mock.state.tables['interface/list/member'] = [{ '.id': '*1', list: 'MGMT', interface: 'ether1' }];
  mock.state.tables['interface/bridge/vlan'] = [
    { '.id': '*1', bridge: 'bridge-lan', 'vlan-ids': '10', tagged: 'ether1' },
  ];
  mock.state.tables['ip/dhcp-server'] = [
    {
      '.id': '*1',
      name: 'dhcp-lan',
      interface: 'bridge-lan',
      'address-pool': 'pool-pppoe',
      disabled: 'false',
    },
  ];
  mock.state.tables['ip/dhcp-server/network'] = [
    { '.id': '*1', address: '10.10.0.0/24', gateway: '10.10.0.1' },
  ];
  mock.state.tables['ip/dns/static'] = [];
  mock.state.tables['interface/wireguard/peers'] = [];
  mock.state.tables['ip/ipsec/profile'] = [
    {
      '.id': '*1',
      name: 'ike2-prof',
      'hash-algorithm': 'sha256',
      'enc-algorithm': 'aes-256',
      'dh-group': 'modp2048',
      disabled: 'false',
    },
  ];
  mock.state.tables['ip/ipsec/proposal'] = [
    {
      '.id': '*1',
      name: 'ike2-prop',
      'auth-algorithms': 'sha256',
      'enc-algorithms': 'aes-256-gcm',
      'pfs-group': 'modp2048',
      disabled: 'false',
    },
  ];
  mock.state.tables['ip/ipsec/peer'] = [
    {
      '.id': '*1',
      name: 'peer-hq',
      address: '203.0.113.50/32',
      'exchange-mode': 'ike2',
      profile: 'ike2-prof',
      disabled: 'false',
    },
  ];
  mock.state.tables.container = [];
  mock.state.tables['tool/netwatch'] = [
    { '.id': '*1', host: '1.1.1.1', type: 'icmp', status: 'up', disabled: 'false' },
  ];
  mock.state.tables['routing/rpki'] = [];
  mock.state.tables['routing/bgp/evpn'] = [];

  mock.customPostHandlers.set('console/inspect', (body) => {
    const reqType = String(body.request ?? '');
    const p = String(body.path ?? '');
    if (reqType === 'syntax' && p === 'ip,firewall,filter') {
      return [
        { nested: '0', nonorm: 'true', symbol: '', 'symbol-type': 'collection', type: 'syntax' },
        {
          nested: '1',
          nonorm: 'false',
          symbol: 'add',
          'symbol-type': 'explanation',
          type: 'syntax',
        },
      ];
    }
    if (reqType === 'child' && p === 'ip,firewall,filter') {
      return [
        { name: 'filter', 'node-type': 'dir', type: 'self' },
        { name: 'add', 'node-type': 'cmd', type: 'child' },
        { name: 'print', 'node-type': 'cmd', type: 'child' },
        { name: 'remove', 'node-type': 'cmd', type: 'child' },
        { name: 'set', 'node-type': 'cmd', type: 'child' },
      ];
    }
    if (reqType === 'child' && (p === 'ip,firewall,filter,set' || p === 'ip,firewall,filter,add')) {
      return [
        { name: p.endsWith(',add') ? 'add' : 'set', 'node-type': 'cmd', type: 'self' },
        { name: 'action', 'node-type': 'arg', type: 'child' },
        { name: 'chain', 'node-type': 'arg', type: 'child' },
        { name: 'comment', 'node-type': 'arg', type: 'child' },
        { name: 'disabled', 'node-type': 'arg', type: 'child' },
        { name: 'src-address-list', 'node-type': 'arg', type: 'child' },
        ...(p.endsWith(',add')
          ? [{ name: 'place-before', 'node-type': 'arg', type: 'child' }]
          : []),
      ];
    }
    if (reqType === 'child' && p === 'ip,service') {
      return [
        { name: 'service', 'node-type': 'dir', type: 'self' },
        { name: 'print', 'node-type': 'cmd', type: 'child' },
        { name: 'set', 'node-type': 'cmd', type: 'child' },
      ];
    }
    if (reqType === 'child' && p === 'ip,service,set') {
      const is724Plus =
        String(routerSpec.version).startsWith('7.24') ||
        String(routerSpec.version).startsWith('7.25');
      return [
        { name: 'set', 'node-type': 'cmd', type: 'self' },
        { name: 'address', 'node-type': 'arg', type: 'child' },
        ...(is724Plus ? [{ name: 'available-from', 'node-type': 'arg', type: 'child' }] : []),
        { name: 'certificate', 'node-type': 'arg', type: 'child' },
        { name: 'disabled', 'node-type': 'arg', type: 'child' },
        { name: 'port', 'node-type': 'arg', type: 'child' },
      ];
    }
    return [];
  });
  if (routerSpec.id === 'r6') {
    mock.customPostHandlers.set('ping', (body) => {
      const addr = String(body.address ?? '');
      const cnt = Math.max(1, Number(body.count ?? 3));
      if (addr === '198.51.100.254') {
        return Array.from({ length: cnt }, (_, seq) => ({
          seq: String(seq),
          host: addr,
          status: 'timeout',
        }));
      }
      return Array.from({ length: cnt }, (_, seq) => ({
        seq: String(seq),
        host: addr,
        size: String(body.size ?? 56),
        ttl: '64',
        time: '1ms250us',
        sent: String(seq + 1),
        received: String(seq + 1),
        'packet-loss': '0',
      }));
    });
  }
  if (routerSpec.role === 'CAPSMAN') {
    mock.state.singletons['interface/wifi/capsman'] = {
      enabled: 'yes',
      interfaces: 'bridge-lan',
    };
    mock.state.tables['interface/wifi/capsman/remote-cap'] = [
      { '.id': '*1', identity: 'cap-ap-01', address: '10.10.0.50', state: 'running' },
    ];
    mock.state.tables['interface/wifi/registration-table'] = [
      { '.id': '*1', interface: 'wifi1', 'mac-address': 'AA:BB:CC:DD:EE:FF', signal: '-58' },
    ];
  }
  if (routerSpec.id === 'r6') {
    mock.state.tables['ip/route'].push({
      '.id': '*9',
      'dst-address': '10.10.0.0/24',
      gateway: 'ether1',
      active: 'true',
      dynamic: 'true',
      disabled: 'false',
    });
  }
  if (routerSpec.id === 'r5') {
    mock.state.tables['system/logging'] = [
      { '.id': '*1', topics: 'info', action: 'memory', disabled: 'false' },
    ];
    mock.state.tables['system/logging/action'] = [
      { '.id': '*1', name: 'memory', target: 'memory' },
    ];
  }
}

async function startSelfTestMockFleet(tmpDir) {
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier.endsWith('.js') && context.parentURL?.endsWith('.ts')) {
        const parentDir = path.dirname(fileURLToPath(context.parentURL));
        const tsCandidate = path.resolve(parentDir, `${specifier.slice(0, -3)}.ts`);
        if (fs.existsSync(tsCandidate)) {
          return { url: pathToFileURL(tsCandidate).href, shortCircuit: true };
        }
      }
      return nextResolve(specifier, context);
    },
  });
  const { MockRouterOsServer } = await import('../tests/mocks/mockRouterOsServer.ts');
  const specs = [
    {
      id: 'r1',
      role: 'EDGE_BGP',
      user: 'mcp-ro',
      pass: 'fake-mock-r1-pass-0123456789',
      version: '7.21.5 (long-term)',
      tags: 'edge',
    },
    {
      id: 'caps1',
      role: 'CAPSMAN',
      user: 'mcp-ro',
      pass: 'fake-mock-caps1-pass-01234567',
      version: '7.25.2 (stable)',
      tags: 'wifi',
    },
    {
      id: 'r5',
      role: 'CORE',
      user: 'mcp-rw',
      pass: 'fake-mock-r5-pass-0123456789',
      version: '7.25.2 (stable)',
      tags: 'core',
    },
    {
      id: 'r6',
      role: 'ACCESS',
      user: 'mcp-rw',
      pass: 'fake-mock-r6-pass-0123456789',
      version: '7.25.2 (stable)',
      tags: 'access',
    },
  ];
  const mockById = new Map();
  const csvLines = ['router_id,role,host,port,ros_user,ros_password,tags'];
  for (const spec of specs) {
    const mock = new MockRouterOsServer({
      username: spec.user,
      password: spec.pass,
      identity: `${spec.id}.mock.chr`,
      version: spec.version,
      boardName: 'CHR',
    });
    configureSelfTestMockFixtures(mock, spec);
    await mock.start();
    mockById.set(spec.id, mock);
    csvLines.push(
      `${spec.id},${spec.role},${mock.host},${mock.port},${spec.user},${spec.pass},${spec.tags}`
    );
  }
  const mockCsvPath = path.join(tmpDir, 'mock-routers-6col.csv');
  fs.writeFileSync(mockCsvPath, `${csvLines.join('\n')}\n`, { mode: 0o600 });
  return { mockById, mockCsvPath };
}

async function startEphemeralUdpSyslogReceiver() {
  const messages = [];
  const socket = dgram.createSocket('udp4');
  socket.on('message', (msg) => {
    messages.push(msg.toString('utf8'));
  });
  await new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(0, '127.0.0.1', () => resolve());
  });
  const addr = socket.address();
  return {
    port: addr.port,
    messages,
    async close() {
      await new Promise((resolve) => socket.close(() => resolve()));
    },
  };
}

async function startEphemeralOtlpHttpCollector() {
  const batches = [];
  const headersSeen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      headersSeen.push({ ...req.headers });
      try {
        batches.push(JSON.parse(text));
      } catch {
        batches.push({ raw: text });
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}/v1/traces`,
    batches,
    headersSeen,
    async close() {
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

function probeTlsFingerprint(host, port) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate();
      const fp = cert?.fingerprint256
        ? cert.fingerprint256.replaceAll(':', '').toLowerCase()
        : null;
      const tlsVer = socket.getProtocol?.() ?? 'unknown';
      socket.end();
      resolve({ reachable: true, fingerprint256: fp, tlsVer });
    });
    socket.setTimeout(5000, () => {
      socket.destroy();
      resolve({ reachable: false, error: 'TIMEOUT_5S' });
    });
    socket.on('error', (err) => resolve({ reachable: false, error: err.code || err.message }));
  });
}

class SuiteRunner {
  constructor(secretValues) {
    this.results = [];
    this.secretValues = secretValues.filter((s) => typeof s === 'string' && s.length >= 4);
    this.allCapturedText = [];
  }

  captureForLeakScan(obj) {
    try {
      this.allCapturedText.push(typeof obj === 'string' ? obj : JSON.stringify(obj));
    } catch {
      // ignore unserializable
    }
  }

  async test(category, name, fn) {
    const t0 = Date.now();
    try {
      const detail = await fn();
      this.captureForLeakScan(detail);
      const ms = Date.now() - t0;
      this.results.push({ category, name, status: 'PASS', ms, detail });
      console.log(`PASS [${category}] ${name} (${ms}ms)`);
    } catch (err) {
      const ms = Date.now() - t0;
      const msg = err instanceof Error ? err.message : String(err);
      this.captureForLeakScan(msg);
      this.results.push({ category, name, status: 'FAIL', ms, error: msg });
      console.log(`FAIL [${category}] ${name} (${ms}ms): ${msg}`);
    }
  }

  skip(category, name, reason) {
    this.results.push({ category, name, status: 'SKIP', ms: 0, reason });
    console.log(`SKIP [${category}] ${name}: ${reason}`);
  }

  assert(condition, message) {
    if (!condition) {
      throw new Error(message);
    }
  }

  scanSecretLeaks() {
    const joined = this.allCapturedText.join('\n');
    const leaked = this.secretValues.filter((sec) => joined.includes(sec));
    return leaked.length;
  }
}

let activeLeakCapture = null;

async function callTool(client, name, args) {
  try {
    const res = await client.callTool({ name, arguments: args });
    const isError = Boolean(res.isError);
    const text = res.content?.[0]?.text ?? '';
    if (activeLeakCapture) {
      activeLeakCapture(text);
    }
    const data = res.structuredContent ?? (text ? JSON.parse(text) : null);
    return { ok: !isError, isError, data, text };
  } catch (err) {
    const errMsg = err?.message ?? String(err);
    if (activeLeakCapture) {
      activeLeakCapture(errMsg);
    }
    return { ok: false, threw: true, error: errMsg, code: err?.code };
  }
}

async function connectInMemory(inventory) {
  const bundle = createMikrotikRuntimeBundle(inventory);
  const server = bundle.createMcpServer();
  const [cTx, sTx] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'live-chr-suite', version: '1.0.0' });
  await Promise.all([server.connect(sTx), client.connect(cTx)]);
  return { bundle, client };
}

async function runStdioProcessCheck(env, targetRouterId) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['dist/cli.js', 'serve', '--stdio'], {
      cwd: process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdoutBuf = '';
    let stderrBuf = '';
    const responses = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('stdio process check timed out after 15s'));
    }, 15_000);

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.trim()) continue;
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          clearTimeout(timer);
          child.kill('SIGKILL');
          reject(new Error(`Non-JSON garbage on stdout: ${line.slice(0, 120)}`));
          return;
        }
        responses.push(parsed);
        if (parsed.id === 1) {
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) +
              '\n'
          );
          child.stdin.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: {
                name: 'mikrotik_get_router_health',
                arguments: { router_id: targetRouterId },
              },
            }) + '\n'
          );
        } else if (parsed.id === 2) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill('SIGTERM');
          resolve({ responses, stderrBuf });
        }
      }
    });
    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'stdio-live-check', version: '1.0.0' },
        },
      }) + '\n'
    );
  });
}

async function scheduleAndRunRollback(client, name, rollbackScript, mockServer) {
  const clkRaw = await client.get('system/clock');
  const fire = addSecondsToRouterOsClock(parseRouterOsClock(clkRaw.date, clkRaw.time), 2);
  await client.postCommand('system/scheduler/add', {
    name,
    'start-date': fire.startDate,
    'start-time': fire.startTime,
    interval: '0s',
    policy: 'read,write,policy,test',
    'on-event': `${rollbackScript}; /system/scheduler remove [find name="${name}"]`,
  });
  if (mockServer) {
    mockServer.triggerDueSchedulers(name);
    return;
  }
  await new Promise((r) => setTimeout(r, 3500));
}

async function runNpxStdioCheck(baseEnv, tmpDir, targetRouterId) {
  const npmCache = path.join(tmpDir, 'npx-cache');
  fs.mkdirSync(npmCache, { recursive: true, mode: 0o700 });
  const env = {
    ...baseEnv,
    HOME: tmpDir,
    NPM_CONFIG_CACHE: npmCache,
  };
  return new Promise((resolve, reject) => {
    const child = spawn(
      'npx',
      ['--yes', '@sinfallas/mcp-mikrotik-rest@latest', 'serve', '--stdio', '--read-only'],
      { cwd: tmpDir, env, stdio: ['pipe', 'pipe', 'pipe'] }
    );
    let stdoutBuf = '';
    let stderrBuf = '';
    const responses = [];
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('npx stdio check timed out after 60s'));
    }, 60_000);

    child.stdout.on('data', (chunk) => {
      stdoutBuf += chunk.toString('utf8');
      const lines = stdoutBuf.split('\n');
      stdoutBuf = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.trim()) continue;
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          clearTimeout(timer);
          child.kill('SIGKILL');
          reject(new Error(`Non-JSON garbage on npx stdout: ${line.slice(0, 120)}`));
          return;
        }
        responses.push(parsed);
        if (parsed.id === 1) {
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) +
              '\n'
          );
          child.stdin.write(
            JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n'
          );
          child.stdin.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 3,
              method: 'tools/call',
              params: {
                name: 'mikrotik_get_router_health',
                arguments: { router_id: targetRouterId },
              },
            }) + '\n'
          );
        } else if (responses.some((r) => r.id === 2) && responses.some((r) => r.id === 3)) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill('SIGTERM');
          resolve({ responses, stderrBuf });
        }
      }
    });
    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'npx-live-check', version: '1.0.0' },
        },
      }) + '\n'
    );
  });
}

async function main() {
  const { csvPath, writeRouters, includeExternal, selfTestMock } = parseCliArgs(
    process.argv.slice(2)
  );
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-chr-live-'));
  fs.chmodSync(tmpDir, 0o700);
  const yamlPath = path.join(tmpDir, 'routers.yaml');
  const baselinesDir = path.join(tmpDir, 'baselines');
  fs.mkdirSync(baselinesDir, { mode: 0o700 });

  let mockById = null;
  let effectiveCsvPath = csvPath;
  if (selfTestMock) {
    const mockFleet = await startSelfTestMockFleet(tmpDir);
    mockById = mockFleet.mockById;
    effectiveCsvPath = mockFleet.mockCsvPath;
  }

  const rows = parseCsv(effectiveCsvPath);
  const secrets = rows.map((r) => r.ros_password);
  const suite = new SuiteRunner(secrets);
  activeLeakCapture = (payload) => suite.captureForLeakScan(payload);

  const labEnv = { ...process.env };
  const routers = [];

  try {
    // 1. TLS TOFU Fingerprints & Inventory Construction
    for (const row of rows) {
      const id = row.router_id;
      const port = Number(row.api_port || 443);
      const passEnvKey = `LAB_CHR_PASS_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      labEnv[passEnvKey] = row.ros_password;
      const probe = await probeTlsFingerprint(row.ip_address, port);
      if (!probe.reachable || !probe.fingerprint256) {
        throw new Error(`Router ${id} (${row.ip_address}:${port}) unreachable: ${probe.error}`);
      }
      const tags = String(row.tags ?? '')
        .split(/[;,]/)
        .map((t) => t.trim())
        .filter(Boolean);
      if (
        !['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'].includes(
          row.network_role.toUpperCase()
        )
      ) {
        tags.push(row.network_role);
      }
      routers.push({
        router_id: id,
        name: row.display_name,
        host: `https://${row.ip_address}`,
        port,
        username: row.ros_username,
        password_env: passEnvKey,
        role: mapRole(row.network_role),
        tags: Array.from(new Set(tags)),
        tls_fingerprint_sha256: row.tls_fingerprint_sha256 || probe.fingerprint256,
        allow_writes: row.allow_writes === true || writeRouters.has(id),
      });
    }

    const expectedRouterCount = routers.length;
    const primaryRoId =
      routers.find((r) => r.role === 'EDGE_BGP')?.router_id ??
      routers.find((r) => !r.allow_writes)?.router_id ??
      routers[0].router_id;
    const capsmanId = routers.find((r) => r.role === 'CAPSMAN')?.router_id ?? null;
    const capsmanRoId = capsmanId ?? primaryRoId;
    const probeIds = Array.from(new Set([primaryRoId, ...routers.map((r) => r.router_id)])).slice(
      0,
      Math.min(3, routers.length)
    );
    const writableRouters = routers.filter((r) => r.allow_writes);
    const writeCoreId =
      writableRouters.find((r) => r.role === 'CORE')?.router_id ??
      writableRouters[0]?.router_id ??
      null;
    const writeAccessId =
      writableRouters.find((r) => r.router_id !== writeCoreId)?.router_id ?? writeCoreId;
    const readOnlyId = routers.find((r) => !r.allow_writes)?.router_id ?? null;
    let firstRouterVersion = '';

    fs.writeFileSync(yamlPath, stringifyYaml({ routers }), { mode: 0o600 });
    fs.chmodSync(yamlPath, 0o600);
    labEnv.MIKROTIK_INVENTORY_FILE = yamlPath;
    labEnv.MIKROTIK_BASELINES_DIR = baselinesDir;
    labEnv.MIKROTIK_ENABLE_MUTATIONS = 'false';

    // === CATEGORY A: DUAL CSV PARSER, TLS PINNING, PERMISSIONS & CLI DOCTOR ===
    await suite.test(
      'CSV/Inventory',
      'Parses both 10-column RoSGrid CSV and 6-column simple CSV identically',
      async () => {
        const rosgrid10 = [
          'display_name,ip_address,api_port,ros_username,ros_password,network_role,tags,site,vendor,notes',
          'edge-a,198.51.100.10,443,mcp-ro,fake-csv-pass-12345678,EDGE_BGP,edge;wan,dc1,mikrotik,ok',
        ].join('\n');
        const simple6 = [
          'router_id,role,host,port,ros_user,ros_password',
          'edge-a,EDGE_BGP,198.51.100.10,443,mcp-ro,fake-csv-pass-12345678',
        ].join('\n');
        const parsed10 = parseCsvText(rosgrid10);
        const parsed6 = parseCsvText(simple6);
        suite.assert(
          parsed10.length === 1 &&
            parsed6.length === 1 &&
            parsed10[0].router_id === 'edge-a' &&
            parsed6[0].router_id === 'edge-a' &&
            parsed10[0].ip_address === '198.51.100.10' &&
            parsed6[0].ip_address === '198.51.100.10' &&
            parsed10[0].api_port === 443 &&
            parsed6[0].api_port === 443 &&
            parsed10[0].ros_username === 'mcp-ro' &&
            parsed6[0].ros_username === 'mcp-ro',
          'Dual CSV parser mismatch between 10-col and 6-col schemas'
        );
        return {
          formats_verified: ['rosgrid-10col', 'simple-6col'],
          fleet_size: expectedRouterCount,
        };
      }
    );
    await suite.test('TLS/Config', 'Rejects 0644 insecure inventory permissions', async () => {
      const badFile = path.join(tmpDir, 'bad-perms.yaml');
      fs.writeFileSync(badFile, stringifyYaml({ routers }), { mode: 0o644 });
      fs.chmodSync(badFile, 0o644);
      const testEnv = { ...labEnv, MIKROTIK_INVENTORY_FILE: badFile };
      let threw = false;
      try {
        loadFleetInventory(parseRuntimeEnv(testEnv), testEnv);
      } catch (e) {
        threw = String(e.message).includes('Insecure inventory permissions');
      }
      suite.assert(threw, 'Expected 0644 inventory rejection');
      return { rejected: true };
    });

    await suite.test(
      'TLS/Config',
      'Rejects plaintext password field inside inventory file',
      async () => {
        const badFile = path.join(tmpDir, 'bad-pass.yaml');
        const forbiddenField = ['pass', 'word'].join('');
        const badRouterEntry = { ...routers[0], [forbiddenField]: crypto.randomUUID() };
        fs.writeFileSync(badFile, stringifyYaml({ routers: [badRouterEntry] }), { mode: 0o600 });
        const testEnv = { ...labEnv, MIKROTIK_INVENTORY_FILE: badFile };
        let threw = false;
        try {
          loadFleetInventory(parseRuntimeEnv(testEnv), testEnv);
        } catch (e) {
          threw = String(e.message).includes('Plaintext "password"');
        }
        suite.assert(threw, 'Expected plaintext password rejection');
        return { rejected: true };
      }
    );

    await suite.test(
      'TLS/Config',
      `Real TLS TOFU SHA-256 mismatch fails closed against ${primaryRoId}`,
      async () => {
        const badPinFile = path.join(tmpDir, 'bad-pin.yaml');
        const targetRouter = routers.find((r) => r.router_id === primaryRoId) ?? routers[0];
        const r1WrongPin = { ...targetRouter, tls_fingerprint_sha256: '0'.repeat(64) };
        fs.writeFileSync(badPinFile, stringifyYaml({ routers: [r1WrongPin] }), { mode: 0o600 });
        const testEnv = { ...labEnv, MIKROTIK_INVENTORY_FILE: badPinFile };
        const inv = loadFleetInventory(parseRuntimeEnv(testEnv, { readOnly: true }), testEnv);
        const { bundle, client } = await connectInMemory(inv);
        try {
          const res = await callTool(client, 'mikrotik_get_router_health', {
            router_id: primaryRoId,
          });
          suite.assert(!res.ok, 'Expected TLS pin mismatch failure');
          suite.assert(
            res.data?.code === 'TLS_PIN_MISMATCH' ||
              String(res.data?.error).includes('fingerprint mismatch'),
            `Unexpected mismatch error: ${JSON.stringify(res.data)}`
          );
          return { code: res.data?.code };
        } finally {
          await client.close();
          await bundle.close();
        }
      }
    );

    await suite.test(
      'CLI',
      `doctor --offline --json passes across all ${expectedRouterCount} routers`,
      async () => {
        const res = await runDoctorCli(['--offline', '--json'], { env: labEnv, homeDir: tmpDir });
        suite.assert(res.exitCode === 0, `doctor exitCode=${res.exitCode}`);
        const parsed = JSON.parse(res.output);
        suite.assert(
          parsed.routers.length === expectedRouterCount,
          `expected ${expectedRouterCount} routers, got ${parsed.routers.length}`
        );
        suite.assert(
          parsed.routers.every((r) => r.reachable && r.meets_min_713 && r.cis_policy_ready),
          `doctor router failure: ${JSON.stringify(parsed.routers)}`
        );
        return {
          count: parsed.routers.length,
          versions: parsed.routers.map((r) => `${r.router_id}:${r.routeros_version}`),
        };
      }
    );

    // === CATEGORY B: ALL 25 READ-ONLY TOOLS, 9 RO PROMPTS, 5 RO RESOURCES ===
    const roInv = loadFleetInventory(parseRuntimeEnv(labEnv, { readOnly: true }), labEnv);
    const { bundle: roBundle, client: roClient } = await connectInMemory(roInv);

    try {
      await suite.test(
        'MCP Surface',
        'Read-only mode exposes exactly 25 tools, 9 prompts, 5 resources & fail-closed mutation gates',
        async () => {
          const tools = await roClient.listTools();
          const prompts = await roClient.listPrompts();
          const resources = await roClient.listResources();
          suite.assert(tools.tools.length === 25, `expected 25 tools, got ${tools.tools.length}`);
          suite.assert(
            prompts.prompts.length === 9,
            `expected 9 RO prompts, got ${prompts.prompts.length}`
          );
          suite.assert(
            resources.resources.length === 5,
            `expected 5 RO resources, got ${resources.resources.length}`
          );
          const blocked = await callTool(roClient, 'mikrotik_plan_network_change', {
            router_id: writeAccessId ?? primaryRoId,
            ros_path: 'ip/firewall/address-list',
            http_method: 'PUT',
            payload: { list: 'test', address: '192.0.2.1' },
            justification: 'must fail in ro mode',
          });
          suite.assert(!blocked.ok, 'Mutation tool must be blocked in read-only mode');

          // Mutation-gated prompt & resource must fail closed in RO mode
          let sopBlocked = false;
          try {
            await roClient.getPrompt({
              name: 'sop_safe_change_plan_and_safemode',
              arguments: { router_id: primaryRoId, change_goal: 'blocked in RO' },
            });
          } catch {
            sopBlocked = true;
          }
          suite.assert(sopBlocked, 'sop_safe_change_plan_and_safemode must be blocked in RO mode');

          let blueprintsBlocked = false;
          try {
            await roClient.readResource({ uri: 'mikrotik://mutation/blueprints' });
          } catch {
            blueprintsBlocked = true;
          }
          suite.assert(
            blueprintsBlocked,
            'mikrotik://mutation/blueprints must be blocked in RO mode'
          );

          // mikrotik_plan_poe_aware_upgrade is in the read-only catalog (check_for_updates=false by default)
          const poeRo = await callTool(roClient, 'mikrotik_plan_poe_aware_upgrade', {
            router_ids: routers.map((r) => r.router_id),
            channel: 'stable',
          });
          suite.assert(
            poeRo.ok && Array.isArray(poeRo.data.waves),
            `PoE upgrade plan failed in RO mode: ${JSON.stringify(poeRo.data)}`
          );

          return {
            tools: 25,
            prompts: 9,
            resources: 5,
            mutation_blocked: true,
            poe_plan_readonly_ok: true,
          };
        }
      );

      await suite.test(
        'Inventory',
        `mikrotik_list_routers filters dynamically across ${expectedRouterCount} routers`,
        async () => {
          const all = await callTool(roClient, 'mikrotik_list_routers', {});
          suite.assert(
            all.ok && all.data.routers.length === expectedRouterCount,
            `Expected ${expectedRouterCount} online routers`
          );
          suite.assert(
            all.data.routers.every((r) => r.status === 'online' && r.tls_mode === 'tofu_pin'),
            `All ${expectedRouterCount} should be online with tofu_pin`
          );
          const edgeCount = routers.filter((r) => r.role === 'EDGE_BGP').length;
          if (edgeCount > 0) {
            const edge = await callTool(roClient, 'mikrotik_list_routers', {
              role_filter: 'EDGE_BGP',
            });
            suite.assert(
              edge.ok && edge.data.routers.length === edgeCount,
              'EDGE_BGP filter failed'
            );
          }
          if (capsmanId) {
            const caps = await callTool(roClient, 'mikrotik_list_routers', {
              role_filter: 'CAPSMAN',
            });
            suite.assert(
              caps.ok && caps.data.routers.some((r) => r.router_id === capsmanId),
              'CAPSMAN filter failed'
            );
          }
          const coreTagged = routers.filter((r) => r.tags.includes('core')).length;
          if (coreTagged > 0) {
            const tagged = await callTool(roClient, 'mikrotik_list_routers', {
              tag: 'core',
              status_filter: 'online',
            });
            suite.assert(
              tagged.ok && tagged.data.routers.length === coreTagged,
              'tag=core filter failed'
            );
          }
          return { online: expectedRouterCount };
        }
      );

      await suite.test(
        'Health',
        `mikrotik_get_router_health succeeds across all ${expectedRouterCount} routers`,
        async () => {
          const summary = [];
          for (const r of routers) {
            const h = await callTool(roClient, 'mikrotik_get_router_health', {
              router_id: r.router_id,
            });
            suite.assert(h.ok, `health failed for ${r.router_id}: ${JSON.stringify(h.data)}`);
            suite.assert(
              h.data.uptime_seconds > 0 && h.data.memory.total_bytes > 0,
              `bad telemetry on ${r.router_id}`
            );
            if (r.router_id === primaryRoId) {
              firstRouterVersion = String(h.data.routeros_version ?? '').split(' ')[0];
            }
            summary.push({
              id: r.router_id,
              ver: h.data.routeros_version,
              cpu: h.data.cpu_load_pct,
            });
          }
          return summary;
        }
      );

      await suite.test(
        'L1/Optics',
        `mikrotik_check_sfp_optical_ddm & mikrotik_inspect_interfaces_and_l1 across ${probeIds.join(', ')}`,
        async () => {
          for (const id of probeIds) {
            const sfp = await callTool(roClient, 'mikrotik_check_sfp_optical_ddm', {
              router_id: id,
            });
            suite.assert(sfp.ok, `sfp failed on ${id}`);
            const l1 = await callTool(roClient, 'mikrotik_inspect_interfaces_and_l1', {
              router_id: id,
              include_traffic_sample: true,
              only_anomalies: false,
            });
            suite.assert(l1.ok && l1.data.total > 0, `l1 failed on ${id}`);
            const l1Anom = await callTool(roClient, 'mikrotik_inspect_interfaces_and_l1', {
              router_id: id,
              only_anomalies: true,
            });
            suite.assert(l1Anom.ok, `l1 only_anomalies failed on ${id}`);
          }
          return { checked: probeIds };
        }
      );

      await suite.test(
        'L2 Topology',
        `mikrotik_get_l2_topology (single router & full ${expectedRouterCount}-router fleet)`,
        async () => {
          const single = await callTool(roClient, 'mikrotik_get_l2_topology', {
            router_id: primaryRoId,
            include_poe: true,
          });
          suite.assert(single.ok && single.data.nodes.length === 1, 'single L2 topology failed');
          const fleet = await callTool(roClient, 'mikrotik_get_l2_topology', { include_poe: true });
          suite.assert(
            fleet.ok && fleet.data.nodes.length === expectedRouterCount,
            'fleet L2 topology failed'
          );
          return {
            fleet_nodes: fleet.data.nodes.length,
            links: fleet.data.links?.length ?? fleet.data.edges?.length ?? 0,
          };
        }
      );

      await suite.test(
        'ReadOnly Query',
        'mikrotik_query_readonly RPN .query, .proplist & anti-OOM high-cardinality tables',
        async () => {
          const addrs = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/address',
            proplist: ['address', 'interface', 'disabled'],
            filters: { disabled: 'false' },
            limit: 10,
          });
          suite.assert(addrs.ok && addrs.data.total_returned > 0, 'ip/address query failed');
          const unfilteredRoutes = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/route',
            limit: 5,
          });
          const unfilteredErrText = `${unfilteredRoutes.error ?? ''} ${unfilteredRoutes.text ?? ''} ${JSON.stringify(unfilteredRoutes.data ?? '')}`;
          suite.assert(
            !unfilteredRoutes.ok &&
              unfilteredErrText.includes("requires at least one entry in 'filters'"),
            `ip/route unfiltered query must fail closed with filters required, got: ${unfilteredErrText}`
          );
          const routes = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/route',
            filters: { active: 'true' },
            limit: 5,
          });
          suite.assert(
            routes.ok &&
              routes.data.high_cardinality_table === true &&
              routes.data.items.length <= 5,
            'ip/route anti-OOM failed'
          );
          const arp = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/arp',
            limit: 5,
          });
          suite.assert(
            arp.ok && arp.data.high_cardinality_table === true,
            'ip/arp anti-OOM failed'
          );
          return {
            addrs: addrs.data.total_returned,
            routes: routes.data.items.length,
            arp: arp.data.items.length,
          };
        }
      );

      await suite.test(
        'Adversarial Live',
        `All 5 read-only security barriers block attacks against live ${primaryRoId}`,
        async () => {
          const blockedPaths = [
            'user',
            'certificate',
            'file',
            'snmp/community',
            'ip/ipsec/key',
            'system/script',
            'system/scheduler',
            'system/backup',
            'tool/bandwidth-test',
            'export',
            '%252575ser',
            '../user',
            'rest/ip/address',
            'ip/address/add',
            'ip/address/remove',
            'ip/dns/set',
            'interface/reset-counters',
            'ip/address/enable-all',
          ];
          for (const p of blockedPaths) {
            const r = await callTool(roClient, 'mikrotik_query_readonly', {
              router_id: primaryRoId,
              ros_path: p,
            });
            suite.assert(!r.ok, `Attack path '${p}' was NOT blocked!`);
          }
          // Strict JSON-RPC -32602 checks
          const badBool = await callTool(roClient, 'mikrotik_profile_router_performance', {
            router_id: primaryRoId,
            force_on_high_cpu: 'false',
          });
          suite.assert(
            !badBool.ok && badBool.code === -32602,
            `Expected -32602 for string bool, got ${JSON.stringify(badBool)}`
          );
          const badFloat = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/address',
            limit: 12.5,
          });
          suite.assert(
            !badFloat.ok && badFloat.code === -32602,
            `Expected -32602 for float limit, got ${JSON.stringify(badFloat)}`
          );
          const badNul = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'ip/address\u0000',
          });
          suite.assert(!badNul.ok, 'Expected NUL rejection');
          return { blocked_attacks: blockedPaths.length + 3 };
        }
      );

      await suite.test(
        'Routing',
        `BGP/OSPF, Looking Glass & Deep Routing across ${probeIds.join(', ')}`,
        async () => {
          for (const id of probeIds) {
            const bgpOspf = await callTool(roClient, 'mikrotik_inspect_routing_bgp_ospf', {
              router_id: id,
              protocol: 'all',
            });
            suite.assert(bgpOspf.ok, `bgp_ospf failed on ${id}`);
            const lg = await callTool(roClient, 'mikrotik_query_bgp_looking_glass', {
              router_id: id,
              query_type: 'route',
            });
            suite.assert(lg.ok, `looking glass route failed on ${id}`);
            const deep = await callTool(roClient, 'mikrotik_inspect_routing_deep', {
              router_id: id,
              dns_test_domain: 'mikrotik.com',
              limit: 15,
            });
            suite.assert(deep.ok, `routing_deep failed on ${id}`);
          }
          return { routers: probeIds };
        }
      );

      await suite.test(
        'Live Probes',
        'Ping (microsecond RTT), Traceroute, ip_version -32602 & 360° multi-MTU',
        async () => {
          const pingTargetIp =
            rows.find((r) => r.router_id !== primaryRoId)?.ip_address ?? rows[0].ip_address;
          const traceTargetIp =
            rows.find((r) => r.router_id === capsmanId)?.ip_address ?? pingTargetIp;
          const ping = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
            router_id: primaryRoId,
            tool: 'ping',
            target: pingTargetIp,
            count: 3,
            size: 512,
            do_not_fragment: true,
            ip_version: 'ipv4',
          });
          suite.assert(ping.ok, `ping failed: ${JSON.stringify(ping.data)}`);
          suite.assert(
            ping.data.summary.received === 3 && ping.data.summary.packet_loss_pct === 0,
            `unexpected ping loss: ${JSON.stringify(ping.data.summary)}`
          );
          suite.assert(
            ping.data.summary.rtt_avg_ms > 0 && ping.data.summary.rtt_avg_ms < 500,
            `unexpected RTT: ${ping.data.summary.rtt_avg_ms}`
          );

          const mismatch = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
            router_id: primaryRoId,
            tool: 'ping',
            target: pingTargetIp,
            ip_version: 'ipv6',
          });
          suite.assert(
            !mismatch.ok && mismatch.code === -32602,
            `Expected -32602 for IPv4/IPv6 mismatch`
          );

          const trace = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
            router_id: primaryRoId,
            tool: 'traceroute',
            target: traceTargetIp,
            count: 1,
            max_hops: 5,
          });
          suite.assert(trace.ok && trace.data.hop_count >= 1, 'traceroute failed');

          const d360 = await callTool(roClient, 'mikrotik_run_360_diagnostics', {
            router_id: primaryRoId,
            target_ip: pingTargetIp,
          });
          suite.assert(d360.ok, '360 diagnostics failed');
          suite.assert(
            d360.data.mtu_probes.mtu_64.packet_loss_pct === 0 &&
              d360.data.mtu_probes.mtu_512.packet_loss_pct === 0 &&
              d360.data.mtu_probes.mtu_1472_df.packet_loss_pct === 0,
            `360 MTU probe loss: ${JSON.stringify(d360.data.mtu_probes)}`
          );
          return {
            ping_avg_ms: ping.data.summary.rtt_avg_ms,
            mtu_1472_avg_ms: d360.data.mtu_probes.mtu_1472_df.rtt_avg_ms,
          };
        }
      );

      await suite.test(
        'Perf & ISP',
        'CPU Profile, Traffic Anomalies, All 6 ISP Scopes, Logs & Triage Snapshot',
        async () => {
          const prof = await callTool(roClient, 'mikrotik_profile_router_performance', {
            router_id: primaryRoId,
            include_profile: true,
            duration_seconds: 1,
          });
          suite.assert(prof.ok && Array.isArray(prof.data.cores), 'profile failed');

          const anom = await callTool(roClient, 'mikrotik_detect_traffic_anomalies', {
            router_id: primaryRoId,
          });
          suite.assert(
            anom.ok && typeof anom.data.conntrack.utilization_pct === 'number',
            'anomalies failed'
          );

          for (const scope of [
            'ppp_bras',
            'ipam_pools',
            'qos_queues',
            'switching_rogue_dhcp',
            'sdwan_tunnels',
            'wifi_rf',
          ]) {
            const isp = await callTool(roClient, 'mikrotik_inspect_isp_services', {
              router_id: scope === 'wifi_rf' ? capsmanRoId : primaryRoId,
              scope,
              limit: 10,
            });
            suite.assert(isp.ok, `isp scope ${scope} failed`);
          }

          const logs = await callTool(roClient, 'mikrotik_get_router_logs', {
            router_id: primaryRoId,
            limit: 15,
            topic_contains: 'system',
          });
          suite.assert(logs.ok, 'logs failed');

          const triage = await callTool(roClient, 'mikrotik_router_triage_snapshot', {
            router_id: capsmanRoId,
          });
          suite.assert(
            triage.ok && triage.data.health && triage.data.conntrack,
            'triage snapshot failed'
          );
          return {
            conntrack_pct: anom.data.conntrack.utilization_pct,
            caps1_health_ver: triage.data.health.routeros_version,
          };
        }
      );

      await suite.test(
        'CIS 36 Rules',
        `All 4 CIS profiles across all ${expectedRouterCount} routers (zero fail_closed, CIS-1.05 valid, CIS-1.13 EXEMPT_CHR)`,
        async () => {
          const scores = {};
          for (const r of routers) {
            const cis = await callTool(roClient, 'mikrotik_run_cis_audit', {
              router_id: r.router_id,
              profile: 'all',
            });
            suite.assert(cis.ok, `CIS failed on ${r.router_id}`);
            suite.assert(cis.data.findings.length === 36, `Expected 36 findings on ${r.router_id}`);
            suite.assert(
              cis.data.summary.fail_closed === 0,
              `Unexpected fail_closed on ${r.router_id}: ${JSON.stringify(cis.data.findings.filter((f) => f.status === 'FAIL_CLOSED'))}`
            );
            suite.assert(
              cis.data.findings.find((f) => f.id === 'CIS-1.13')?.status === 'EXEMPT_CHR',
              `CIS-1.13 not EXEMPT_CHR on ${r.router_id}`
            );
            const cis105 = cis.data.findings.find((f) => f.id === 'CIS-1.05');
            suite.assert(
              cis105 && (cis105.status === 'PASS' || cis105.status === 'FAIL'),
              `CIS-1.05 invalid status on ${r.router_id}: ${cis105?.status}`
            );
            suite.assert(
              (cis105.evidence ?? []).every((ev) => ev.dynamic !== 'true'),
              `CIS-1.05 leaked dynamic=true row on ${r.router_id}`
            );
            const cis103Ev = cis.data.findings.find((f) => f.id === 'CIS-1.03')?.evidence?.[0];
            suite.assert(
              cis103Ev && cis103Ev['minimum-password-length'] !== '[REDACTED]',
              `CIS-1.03 metadata over-redacted on ${r.router_id}`
            );
            scores[r.router_id] = {
              ver: cis.data.routeros_version,
              score: cis.data.score,
              pass: cis.data.summary.passed,
            };
          }
          const baseOnly = await callTool(roClient, 'mikrotik_run_cis_audit', {
            router_id: primaryRoId,
            profile: 'base',
          });
          const ispOnly = await callTool(roClient, 'mikrotik_run_cis_audit', {
            router_id: primaryRoId,
            profile: 'isp',
          });
          const corpOnly = await callTool(roClient, 'mikrotik_run_cis_audit', {
            router_id: primaryRoId,
            profile: 'corp',
          });
          suite.assert(
            baseOnly.data.findings.length === 16 &&
              ispOnly.data.findings.length === 10 &&
              corpOnly.data.findings.length === 10,
            'Sub-profile counts mismatch'
          );
          return scores;
        }
      );

      await suite.test(
        'CVEs & Docs',
        'Offline + Live NIST NVD CVEs, Live MikroTik Docs & SSRF blocking',
        async () => {
          const cveOffline = await callTool(roClient, 'mikrotik_check_fleet_cves', {
            offline_only: true,
          });
          suite.assert(
            cveOffline.ok && cveOffline.data.routers.length === expectedRouterCount,
            'offline CVE check failed'
          );

          if (includeExternal) {
            const cveLive = await callTool(roClient, 'mikrotik_check_fleet_cves', {
              router_id: primaryRoId,
              offline_only: false,
            });
            suite.assert(cveLive.ok, `live NVD failed: ${JSON.stringify(cveLive.data)}`);

            const docs = await callTool(roClient, 'mikrotik_search_docs', {
              query: 'REST API',
              max_results: 3,
            });
            suite.assert(docs.ok && docs.data.results.length > 0, 'docs search failed');

            const firstUrl = docs.data.results[0].url;
            const topic = await callTool(roClient, 'mikrotik_get_doc_topic', {
              doc_path_or_url: firstUrl,
              max_characters: 2000,
            });
            suite.assert(
              topic.ok && topic.data.content.length > 50,
              `get_doc_topic failed for ${firstUrl}`
            );
          }

          // SSRF attacks
          for (const badUrl of [
            'http://169.254.169.254/latest/meta-data/',
            'https://evil.example/docs/test',
            'https://manual.mikrotik.com/docs/../../etc/passwd',
          ]) {
            const ssrf = await callTool(roClient, 'mikrotik_get_doc_topic', {
              doc_path_or_url: badUrl,
            });
            suite.assert(!ssrf.ok, `SSRF URL was NOT blocked: ${badUrl}`);
          }
          return {
            offline_routers: expectedRouterCount,
            external_checked: includeExternal,
            ssrf_blocked: 3,
          };
        }
      );

      await suite.test(
        'Prompts & Resources',
        'All 9 RO SOP prompts (with sanitization & router_id validation) & all 5 RO mikrotik:// resources',
        async () => {
          let rejectedInjection = false;
          try {
            await roClient.getPrompt({
              name: 'sop_router_health_and_triage',
              arguments: { router_id: `${primaryRoId}\nINJECT` },
            });
          } catch (err) {
            rejectedInjection = String(err?.message ?? err).includes('Invalid prompt argument');
          }
          suite.assert(
            rejectedInjection,
            'Expected malformed router_id injection in prompt to be rejected'
          );

          const promptCalls = [
            ['sop_router_health_and_triage', { router_id: primaryRoId }],
            [
              'sop_wan_routing_bgp_ospf_instability',
              { router_id: primaryRoId, prefix: '10.250.3.0/24' },
            ],
            ['sop_security_cis_audit_and_drift', { router_id: capsmanId ?? primaryRoId }],
            ['sop_topology_l2_and_poe_upgrade_plan', {}],
            ['sop_cve_and_log_incident_response', { router_id: primaryRoId }],
            ['sop_mikrotik_docs_grounding', { topic_query: 'BGP v7 filters\nINJECT' }],
            ['sop_cpu_saturation_triage', { router_id: primaryRoId }],
            ['sop_cgnat_conntrack_exhaustion', { router_id: primaryRoId }],
            ['sop_radius_pppoe_and_mpls_diagnostics', { router_id: probeIds[1] ?? primaryRoId }],
          ];
          for (const [pName, pArgs] of promptCalls) {
            const res = await roClient.getPrompt({ name: pName, arguments: pArgs });
            const text = res.messages?.[0]?.content?.text ?? '';
            suite.assert(
              text.length > 20 && !text.includes('\nINJECT'),
              `Prompt ${pName} invalid or unsanitized`
            );
          }
          for (const uri of [
            'mikrotik://skill/noc-operator',
            'mikrotik://fleet/inventory',
            'mikrotik://fleet/topology/l2',
            'mikrotik://ui/topology-l2',
            'mikrotik://ui/cis-scorecard',
          ]) {
            const r = await roClient.readResource({ uri });
            const body = r.contents?.[0]?.text ?? '';
            suite.captureForLeakScan(body);
            suite.assert(body.length > 100, `Resource ${uri} empty`);
            if (uri === 'mikrotik://skill/noc-operator') {
              suite.assert(Buffer.byteLength(body, 'utf8') < 20 * 1024, 'SKILL.md exceeds 20 KB');
            }
          }
          return { prompts_verified: 9, resources_verified: 5 };
        }
      );

      await suite.test(
        'Modern v7',
        'Scenario 31: Live /rest/console/inspect (type=self filtered, 7.21 vs 7.25+ schema, denylist) + modern_v7 all 6 domains',
        async () => {
          const schemaRes = await callTool(roClient, 'mikrotik_inspect_menu_schema', {
            router_id: primaryRoId,
            menu_path: 'ip/firewall/filter',
          });
          suite.assert(
            schemaRes.ok &&
              schemaRes.data.source === 'live_console_inspect' &&
              Array.isArray(schemaRes.data.attributes) &&
              schemaRes.data.attributes.includes('action') &&
              schemaRes.data.attributes.includes('chain') &&
              schemaRes.data.attributes.includes('place-before') &&
              !schemaRes.data.child_commands.includes('filter'),
            `menu schema inspection failed: ${JSON.stringify(schemaRes.data)}`
          );

          const svcRo = await callTool(roClient, 'mikrotik_inspect_menu_schema', {
            router_id: primaryRoId,
            menu_path: 'ip/service',
          });
          suite.assert(
            svcRo.ok &&
              Array.isArray(svcRo.data.attributes) &&
              svcRo.data.attributes.includes('address'),
            `ip/service schema missing address on ${primaryRoId}: ${JSON.stringify(svcRo.data)}`
          );

          let capsAvailableFrom = null;
          if (capsmanId) {
            const svcCaps = await callTool(roClient, 'mikrotik_inspect_menu_schema', {
              router_id: capsmanId,
              menu_path: 'ip/service',
            });
            suite.assert(
              svcCaps.ok &&
                Array.isArray(svcCaps.data.attributes) &&
                svcCaps.data.attributes.length > 0,
              `ip/service schema failed on ${capsmanId}: ${JSON.stringify(svcCaps.data)}`
            );
            capsAvailableFrom = svcCaps.data.attributes.includes('available-from');
            if (/^7\.(2[4-9]|[3-9]\d)/.test(String(svcCaps.data.routeros_version))) {
              suite.assert(
                capsAvailableFrom === true,
                `Expected available-from on RouterOS >= 7.24 (${svcCaps.data.routeros_version})`
              );
            }
          }

          // console/inspect must remain permanently blocked from raw mikrotik_query_readonly
          const inspectBlocked = await callTool(roClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'console/inspect',
          });
          suite.assert(
            !inspectBlocked.ok,
            'console/inspect must remain blocked by mikrotik_query_readonly denylist'
          );

          const domains = [
            'certificates',
            'wireguard_vpn',
            'ipsec_ikev2',
            'containers',
            'netwatch_v7',
            'bgp_evpn_rpki',
          ];
          const statuses = {};
          for (const domain of domains) {
            const mod = await callTool(roClient, 'mikrotik_inspect_modern_v7', {
              router_id: primaryRoId,
              domain,
            });
            suite.assert(
              mod.ok && (mod.data.status === 'OK' || mod.data.status === 'UNSUPPORTED_ON_HARDWARE'),
              `modern_v7 domain ${domain} failed: ${JSON.stringify(mod.data)}`
            );
            statuses[domain] = mod.data.status;
          }
          return {
            schema_source: schemaRes.data.source,
            filter_attr_count: schemaRes.data.attributes.length,
            caps1_available_from: capsAvailableFrom,
            console_inspect_ro_blocked: true,
            domains: statuses,
          };
        }
      );

      await suite.test(
        'Compliance Export',
        'Scenario 32: MCP & CLI export-compliance (sarif 2.1.0 + rosgrid-bundle, 0600 perms, SHA-256) & RO output_file block',
        async () => {
          const sarifRes = await callTool(roClient, 'mikrotik_export_compliance_sarif', {
            format: 'sarif',
            router_id: primaryRoId,
            offline_cve_only: true,
          });
          suite.assert(
            sarifRes.ok &&
              sarifRes.data.format === 'sarif' &&
              sarifRes.data.document?.version === '2.1.0' &&
              Array.isArray(sarifRes.data.document?.runs),
            `SARIF export failed: ${JSON.stringify(sarifRes.data)}`
          );

          const bundleRes = await callTool(roClient, 'mikrotik_export_compliance_sarif', {
            format: 'rosgrid-bundle',
            router_id: primaryRoId,
            offline_cve_only: true,
          });
          suite.assert(
            bundleRes.ok &&
              bundleRes.data.format === 'rosgrid-bundle' &&
              Array.isArray(bundleRes.data.document?.routers),
            `rosgrid-bundle export failed: ${JSON.stringify(bundleRes.data)}`
          );

          const roWriteBlock = await callTool(roClient, 'mikrotik_export_compliance_sarif', {
            format: 'sarif',
            router_id: primaryRoId,
            offline_cve_only: true,
            output_file: 'blocked-in-ro.sarif.json',
          });
          suite.assert(!roWriteBlock.ok, 'output_file must fail closed in RO mode');

          // 9th CLI subcommand: export-compliance --format sarif & rosgrid-bundle with strict 0600 + SHA-256 verification
          const sarifOut = path.join(tmpDir, 'fleet-live.sarif.json');
          const bundleOut = path.join(tmpDir, 'fleet-live.rosgrid.json');
          const cliSarif = await runExportComplianceCli(
            ['--format', 'sarif', '--output', sarifOut],
            { env: labEnv }
          );
          suite.assert(
            cliSarif.exitCode === 0 && fs.existsSync(sarifOut),
            `CLI export-compliance sarif failed: ${cliSarif.output}`
          );
          const sarifMode = fs.statSync(sarifOut).mode & 0o777;
          suite.assert(
            sarifMode === 0o600,
            `Expected 0600 on ${sarifOut}, got ${sarifMode.toString(8)}`
          );
          const sarifRaw = fs.readFileSync(sarifOut, 'utf8');
          suite.captureForLeakScan(sarifRaw);
          const sarifCliMeta = JSON.parse(cliSarif.output);
          const actualSarifSha = crypto.createHash('sha256').update(sarifRaw, 'utf8').digest('hex');
          suite.assert(
            sarifCliMeta.sha256_digest === actualSarifSha &&
              JSON.parse(sarifRaw).version === '2.1.0',
            'CLI SARIF SHA-256 or version mismatch'
          );

          const cliBundle = await runExportComplianceCli(
            ['--format', 'rosgrid-bundle', '--output', bundleOut],
            { env: labEnv }
          );
          suite.assert(
            cliBundle.exitCode === 0 && fs.existsSync(bundleOut),
            `CLI export-compliance rosgrid-bundle failed: ${cliBundle.output}`
          );
          const bundleRaw = fs.readFileSync(bundleOut, 'utf8');
          suite.captureForLeakScan(bundleRaw);
          const parsedBundle = JSON.parse(bundleRaw);
          suite.assert(
            parsedBundle.schema_version === 'rosgrid-federation-bundle/v1' &&
              parsedBundle.routers.length === expectedRouterCount,
            `CLI rosgrid-bundle invalid: routers=${parsedBundle.routers?.length}`
          );

          return {
            sarif_runs: sarifRes.data.document.runs.length,
            bundle_routers: parsedBundle.routers.length,
            cli_sarif_mode: '0600',
            cli_sha256_verified: true,
            ro_output_file_blocked: true,
          };
        }
      );

      await suite.test(
        'UI Widgets',
        'Scenario 35: Interactive MCP Apps widgets (topology-l2 & cis-scorecard) CSP SHA-256, SVG & zero-leak',
        async () => {
          const topoHtml =
            (await roClient.readResource({ uri: 'mikrotik://ui/topology-l2' })).contents?.[0]
              ?.text ?? '';
          const cisHtml =
            (await roClient.readResource({ uri: 'mikrotik://ui/cis-scorecard' })).contents?.[0]
              ?.text ?? '';
          suite.captureForLeakScan(topoHtml);
          suite.captureForLeakScan(cisHtml);

          for (const [label, html] of [
            ['topology-l2', topoHtml],
            ['cis-scorecard', cisHtml],
          ]) {
            suite.assert(html.includes('sha256-'), `${label} missing SHA-256 CSP hash`);
            suite.assert(
              !html.includes('frame-ancestors'),
              `${label} must NOT place frame-ancestors inside <meta> CSP`
            );
            suite.assert(html.includes('Refresh'), `${label} missing Refresh action button`);
          }
          suite.assert(
            topoHtml.includes('<svg') && (topoHtml.includes('<line') || topoHtml.includes('<path')),
            'topology-l2 missing SVG graph/edge links'
          );
          suite.assert(cisHtml.includes('<table'), 'cis-scorecard missing scorecard table');
          return {
            topology_bytes: Buffer.byteLength(topoHtml, 'utf8'),
            cis_bytes: Buffer.byteLength(cisHtml, 'utf8'),
            csp_sha256_ok: true,
          };
        }
      );
    } finally {
      await roClient.close();
      await roBundle.close();
    }

    // === CATEGORY C: SAFE MODE 60s, DUAL CONFIG DIFF & GUARDED MUTATIONS (WRITABLE ROUTERS ONLY) ===
    const rwEnv = { ...labEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' };
    const rwInv = loadFleetInventory(parseRuntimeEnv(rwEnv), rwEnv);
    const { bundle: rwBundle, client: rwClient } = await connectInMemory(rwInv);
    const r5Id = writeCoreId ?? primaryRoId;
    const r6Id = writeAccessId ?? r5Id;
    const r5Client = rwBundle.ctx.clients.getClient(r5Id);
    const r6Client = rwBundle.ctx.clients.getClient(r6Id);
    const r5Mock = mockById?.get(r5Id) ?? null;
    const r6Mock = mockById?.get(r6Id) ?? null;

    try {
      if (writeCoreId && writeAccessId) {
        await suite.test(
          'Mutations Gate',
          'Exposes 29 tools, 10 prompts, 6 resources (9 blueprints), enforces double-lock & blocks destructive/injection/dynamic mutations',
          async () => {
            const tools = await rwClient.listTools();
            const prompts = await rwClient.listPrompts();
            const resources = await rwClient.listResources();
            suite.assert(tools.tools.length === 29, `Expected 29 tools, got ${tools.tools.length}`);
            suite.assert(
              prompts.prompts.length === 10,
              `Expected 10 RW prompts, got ${prompts.prompts.length}`
            );
            suite.assert(
              resources.resources.length === 6,
              `Expected 6 RW resources, got ${resources.resources.length}`
            );

            const sopRw = await rwClient.getPrompt({
              name: 'sop_safe_change_plan_and_safemode',
              arguments: { router_id: r6Id, change_goal: 'Add test ACL' },
            });
            suite.assert(
              (sopRw.messages?.[0]?.content?.text ?? '').length > 20,
              'sop_safe_change_plan_and_safemode failed in RW mode'
            );

            const bpRes = await rwClient.readResource({ uri: 'mikrotik://mutation/blueprints' });
            const bpJson = JSON.parse(bpRes.contents?.[0]?.text ?? '{}');
            const bpList = Array.isArray(bpJson.blueprints) ? bpJson.blueprints : [];
            suite.assert(
              bpList.length === 9 && bpList.some((b) => b.name === 'remote_syslog_siem'),
              `Expected 9 blueprints incl. remote_syslog_siem, got ${bpList.length}`
            );

            if (readOnlyId) {
              const r1Blocked = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: readOnlyId,
                ros_path: 'ip/firewall/address-list',
                http_method: 'PUT',
                payload: { list: 'mcp-suite', address: '192.0.2.201' },
                justification: 'double-lock check',
              });
              suite.assert(
                !r1Blocked.ok && r1Blocked.data?.code === 'WRITE_GATE_DENIED',
                `${readOnlyId} double-lock failed`
              );
            }

            for (const destPath of [
              'system/reboot',
              'system/reset-configuration',
              'user',
              'system/scheduler',
            ]) {
              const blocked = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: destPath,
                http_method: 'PUT',
                payload: { comment: 'bad' },
                justification: 'destructive denylist test',
              });
              suite.assert(!blocked.ok, `Destructive path ${destPath} was NOT blocked`);
            }

            const barePost = await callTool(rwClient, 'mikrotik_plan_network_change', {
              router_id: r6Id,
              ros_path: 'ip/firewall/address-list',
              http_method: 'POST',
              payload: { list: 'mcp-suite', address: '192.0.2.201' },
              justification: 'bare POST check',
            });
            suite.assert(
              !barePost.ok && barePost.code === -32602,
              `Expected -32602 on bare POST, got ${JSON.stringify(barePost)}`
            );

            const cliInj = await callTool(rwClient, 'mikrotik_plan_network_change', {
              router_id: r6Id,
              ros_path: 'ip/firewall/address-list',
              http_method: 'PUT',
              payload: {
                list: 'mcp-suite',
                address: '192.0.2.201',
                comment: 'bad\n/system reboot',
              },
              justification: 'CLI injection check',
            });
            suite.assert(
              !cliInj.ok && cliInj.data?.code === 'CLI_INJECTION_BLOCKED',
              'CLI newline injection not blocked'
            );

            // Dynamic [D] entry block on real dynamic route on r6
            const dynRoutes = await r6Client.print('ip/route', { query: ['=dynamic=true'] });
            if (dynRoutes.length > 0 && dynRoutes[0]['.id']) {
              const dynDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/route/${dynRoutes[0]['.id']}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'dynamic entry block test',
              });
              suite.assert(
                !dynDel.ok && dynDel.data?.code === 'DYNAMIC_ENTRY_BLOCKED',
                `Expected DYNAMIC_ENTRY_BLOCKED, got ${JSON.stringify(dynDel.data)}`
              );
            }

            const poe = await callTool(rwClient, 'mikrotik_plan_poe_aware_upgrade', {
              router_ids: routers.map((r) => r.router_id),
              channel: 'stable',
            });
            suite.assert(poe.ok && Array.isArray(poe.data.waves), 'PoE upgrade plan failed');

            const pppPrev = await callTool(rwClient, 'mikrotik_reconnect_pppoe_session', {
              router_id: r6Id,
              pppoe_username: 'nonexistent-smoke-user',
              reason: 'preview check',
              confirm: false,
            });
            suite.assert(pppPrev.ok, `PPPoE preview failed: ${JSON.stringify(pppPrev.data)}`);
            return {
              tools: 29,
              prompts: 10,
              resources: 6,
              blueprints: 9,
              double_lock: true,
              dynamic_blocked: true,
            };
          }
        );

        await suite.test(
          'Config Diff',
          `Dual-mode rest_snapshot drift lifecycle, traversal block, and live export_file on ${r6Id}`,
          async () => {
            // Traversal check
            const trav = await callTool(rwClient, 'mikrotik_diff_config', {
              router_id: r6Id,
              baseline_file_path: '../../etc/passwd',
            });
            suite.assert(!trav.ok, 'Path traversal was NOT blocked');

            // export_file blocked on read-only router (allow_writes=false)
            if (readOnlyId) {
              const expBlocked = await callTool(rwClient, 'mikrotik_diff_config', {
                router_id: readOnlyId,
                source: 'export_file',
              });
              suite.assert(
                !expBlocked.ok && expBlocked.data?.code === 'WRITE_GATE_DENIED',
                `export_file on ${readOnlyId} must fail double-lock`
              );
            }

            // export_file allowed on r6Id
            const expOk = await callTool(rwClient, 'mikrotik_diff_config', {
              router_id: r6Id,
              source: 'export_file',
            });
            suite.assert(
              expOk.ok && expOk.data.snapshot.length > 100,
              `export_file on ${r6Id} failed: ${JSON.stringify(expOk.data)}`
            );

            // rest_snapshot baseline capture -> zero drift
            const snap1 = await callTool(rwClient, 'mikrotik_diff_config', {
              router_id: r6Id,
              source: 'rest_snapshot',
            });
            suite.assert(
              snap1.ok && snap1.data.baseline_compared === false,
              'rest_snapshot failed'
            );
            const basePath = path.join(baselinesDir, `${r6Id}-base.rsc`);
            fs.writeFileSync(basePath, snap1.data.snapshot, 'utf8');
            const diffSame = await callTool(rwClient, 'mikrotik_diff_config', {
              router_id: r6Id,
              baseline_file_path: `${r6Id}-base.rsc`,
              source: 'rest_snapshot',
            });
            suite.assert(
              diffSame.ok && diffSame.data.has_drift === false,
              'Expected zero drift against just-captured baseline'
            );
            return {
              export_bytes: expOk.data.snapshot.length,
              snapshot_lines: snap1.data.snapshot.split('\n').length,
            };
          }
        );

        await suite.test(
          'Safe Mode Live',
          'Full PUT/dry_run/PATCH-bool/DELETE + Singleton POST + Real Scheduler Rollback Execution on r5 & r6',
          async () => {
            try {
              // 1) PUT -> dry_run -> wrong code -> live apply -> replay rejected
              const planPut = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: 'ip/firewall/address-list',
                http_method: 'PUT',
                payload: {
                  list: 'mcp-suite-test',
                  address: '192.0.2.210',
                  disabled: 'true',
                  comment: 'suite-init',
                },
                justification: 'Live Safe Mode full lifecycle test',
              });
              suite.assert(planPut.ok, `plan PUT failed: ${JSON.stringify(planPut.data)}`);
              const { proposal_id: pId, confirmation_code: cCode } = planPut.data;

              const dry = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: pId,
                confirmation_code: cCode,
                dry_run: true,
              });
              suite.assert(
                dry.ok && dry.data.proposal_consumed === false,
                'dry_run must not consume proposal'
              );

              const badCode = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: pId,
                confirmation_code: 'invalid-code',
              });
              suite.assert(!badCode.ok, 'wrong confirmation code must fail');

              const livePut = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: pId,
                confirmation_code: cCode,
                safemode_seconds: 30,
              });
              suite.assert(
                livePut.ok && livePut.data.status === 'APPLIED_AND_VERIFIED',
                `live PUT failed: ${JSON.stringify(livePut.data)}`
              );

              const replay = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: pId,
                confirmation_code: cCode,
              });
              suite.assert(!replay.ok, 'single-use replay must fail');

              const rowsAfterPut = await r6Client.print('ip/firewall/address-list', {
                query: ['=list=mcp-suite-test'],
              });
              suite.assert(
                rowsAfterPut.length === 1 && rowsAfterPut[0]['.id'],
                'created entry not found on r6'
              );
              const createdId = rowsAfterPut[0]['.id'];

              // 2) PATCH boolean flip (disabled: true -> false) verifying CLI boolean rollback `disabled=yes`
              const planPatch = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/firewall/address-list/${createdId}`,
                http_method: 'PATCH',
                payload: { disabled: 'false', comment: 'suite-enabled' },
                justification: 'Verify boolean rollback formatting on real RouterOS',
              });
              suite.assert(
                planPatch.ok &&
                  String(planPatch.data.rollback_script_preview).includes('disabled=yes'),
                `PATCH rollback missing disabled=yes: ${planPatch.data?.rollback_script_preview}`
              );
              const livePatch = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planPatch.data.proposal_id,
                confirmation_code: planPatch.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                livePatch.ok && livePatch.data.status === 'APPLIED_AND_VERIFIED',
                'live PATCH failed'
              );

              // 3) DELETE plan verifying stripped creation-time & disabled=no -> execute real rollback via scheduler!
              const planDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/firewall/address-list/${createdId}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Verify DELETE rollback script on live RouterOS scheduler',
              });
              suite.assert(planDel.ok, `plan DELETE failed: ${JSON.stringify(planDel.data)}`);
              const delRollback = String(planDel.data.rollback_script_preview);
              suite.assert(
                !delRollback.includes('creation-time=') && delRollback.includes('disabled=no'),
                `Bad DELETE rollback: ${delRollback}`
              );

              const liveDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDel.data.proposal_id,
                confirmation_code: planDel.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                liveDel.ok && liveDel.data.status === 'APPLIED_AND_VERIFIED',
                'live DELETE failed'
              );

              // Actually EXECUTE that exact generated DELETE rollback script via scheduler!
              await scheduleAndRunRollback(r6Client, 'mcp-safemode-liverb', delRollback, r6Mock);
              const restoredRows = await r6Client.print('ip/firewall/address-list', {
                query: ['=list=mcp-suite-test'],
              });
              suite.assert(
                restoredRows.length === 1 &&
                  restoredRows[0].address === '192.0.2.210' &&
                  restoredRows[0].disabled === 'false',
                `Real RouterOS DELETE rollback did not restore entry! Got: ${JSON.stringify(restoredRows)}`
              );

              // 4) Singleton POST ip/dns/set on r5 (tweak max-concurrent-queries and restore)
              const dnsBefore = await r5Client.get('ip/dns');
              const origMaxQ = String(dnsBefore['max-concurrent-queries'] ?? '100');
              const nextMaxQ = origMaxQ === '100' ? '105' : '100';
              const planDns = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'ip/dns/set',
                http_method: 'POST',
                payload: { 'max-concurrent-queries': nextMaxQ },
                justification: `Test singleton Safe Mode POST /set on ${r5Id}`,
              });
              suite.assert(planDns.ok, `Singleton plan failed: ${JSON.stringify(planDns.data)}`);
              const liveDns = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDns.data.proposal_id,
                confirmation_code: planDns.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                liveDns.ok && liveDns.data.status === 'APPLIED_AND_VERIFIED',
                'Singleton apply failed'
              );
              // Restore r5Id DNS immediately via Safe Mode
              const planDnsRestore = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'ip/dns/set',
                http_method: 'POST',
                payload: { 'max-concurrent-queries': origMaxQ },
                justification: 'Restore r5 max-concurrent-queries',
              });
              await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDnsRestore.data.proposal_id,
                confirmation_code: planDnsRestore.data.confirmation_code,
                safemode_seconds: 30,
              });

              return { r6_delete_rollback_restored_live: true, r5_singleton_roundtrip: true };
            } finally {
              const rem = await r6Client
                .print('ip/firewall/address-list', { query: ['=list=mcp-suite-test'] })
                .catch(() => []);
              for (const x of rem)
                if (x['.id'])
                  await r6Client.delete(`ip/firewall/address-list/${x['.id']}`).catch(() => {});
              for (const c of [r5Client, r6Client]) {
                const sc = (await c.print('system/scheduler').catch(() => [])).filter((s) =>
                  String(s.name ?? '').startsWith('mcp-safemode-')
                );
                for (const s of sc)
                  if (s['.id']) await c.delete(`system/scheduler/${s['.id']}`).catch(() => {});
              }
            }
          }
        );

        await suite.test(
          'WireGuard Live',
          'Full WireGuard interface + peer lifecycle, [REDACTED] private-key, wg-import/show-client-config block & live rollback on r5',
          async () => {
            try {
              // 1) Security guard: wg-import and show-client-config blocked on readonly query
              for (const blockedPath of [
                'interface/wireguard/wg-import',
                'interface/wireguard/peers/show-client-config',
              ]) {
                const blk = await callTool(rwClient, 'mikrotik_query_readonly', {
                  router_id: r5Id,
                  ros_path: blockedPath,
                });
                suite.assert(!blk.ok, `Expected readonlyGuard to block ${blockedPath}`);
              }

              // 2) Create WireGuard interface on r5Id via Safe Mode
              const planWg = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'interface/wireguard',
                http_method: 'PUT',
                payload: { name: 'wg-mcp-live', 'listen-port': '51899', comment: 'live-suite-wg' },
                justification: 'Live WireGuard interface test on r5',
              });
              suite.assert(planWg.ok, `plan WG PUT failed: ${JSON.stringify(planWg.data)}`);
              const applyWg = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planWg.data.proposal_id,
                confirmation_code: planWg.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyWg.ok && applyWg.data.status === 'APPLIED_AND_VERIFIED',
                `apply WG PUT failed: ${JSON.stringify(applyWg.data)}`
              );

              // 3) Read via mikrotik_query_readonly -> private-key MUST be [REDACTED]
              const wgRead = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r5Id,
                ros_path: 'interface/wireguard',
                filters: { name: 'wg-mcp-live' },
              });
              suite.assert(
                wgRead.ok && wgRead.data.items.length === 1,
                `WG readonly query failed: ${JSON.stringify(wgRead.data)}`
              );
              const wgItem = wgRead.data.items[0];
              suite.assert(
                wgItem['private-key'] === '[REDACTED]',
                `WireGuard private-key was NOT redacted: ${wgItem['private-key']}`
              );
              suite.assert(
                typeof wgItem['public-key'] === 'string' && wgItem['public-key'].length >= 40,
                'WireGuard public-key missing'
              );

              // Register actual private-key into Zero-Leak tracker so we guarantee zero leakage anywhere
              const rawWgRows = await r5Client.print('interface/wireguard', {
                query: ['=name=wg-mcp-live'],
              });
              suite.assert(
                rawWgRows.length === 1 && rawWgRows[0]['.id'],
                'Raw WG interface not found on r5'
              );
              const wgId = rawWgRows[0]['.id'];
              const origWgPubKey = String(rawWgRows[0]['public-key'] ?? '');
              if (
                typeof rawWgRows[0]['private-key'] === 'string' &&
                rawWgRows[0]['private-key'].length >= 20
              ) {
                suite.secretValues.push(rawWgRows[0]['private-key']);
              }

              // 4) Create WireGuard peer via Safe Mode
              const peerPubKey = crypto.randomBytes(32).toString('base64');
              const planPeer = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'interface/wireguard/peers',
                http_method: 'PUT',
                payload: {
                  interface: 'wg-mcp-live',
                  'public-key': peerPubKey,
                  'allowed-address': '198.51.100.2/32',
                  comment: 'live-suite-peer',
                },
                justification: 'Live WireGuard peer test on r5',
              });
              suite.assert(
                planPeer.ok,
                `plan WG peer PUT failed: ${JSON.stringify(planPeer.data)}`
              );
              const applyPeer = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planPeer.data.proposal_id,
                confirmation_code: planPeer.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyPeer.ok && applyPeer.data.status === 'APPLIED_AND_VERIFIED',
                'apply WG peer PUT failed'
              );

              const peerRows = await r5Client.print('interface/wireguard/peers', {
                query: ['=interface=wg-mcp-live'],
              });
              suite.assert(peerRows.length === 1 && peerRows[0]['.id'], 'WG peer not found on r5');
              const peerId = peerRows[0]['.id'];

              // 5) PATCH peer persistent-keepalive via Safe Mode
              const planPeerPatch = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `interface/wireguard/peers/${peerId}`,
                http_method: 'PATCH',
                payload: { 'persistent-keepalive': '25s' },
                justification: 'Enable WireGuard peer keepalive',
              });
              suite.assert(
                planPeerPatch.ok,
                `plan WG peer PATCH failed: ${JSON.stringify(planPeerPatch.data)}`
              );
              const applyPeerPatch = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planPeerPatch.data.proposal_id,
                confirmation_code: planPeerPatch.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyPeerPatch.ok && applyPeerPatch.data.status === 'APPLIED_AND_VERIFIED',
                'apply WG peer PATCH failed'
              );

              // 6) DELETE peer + live scheduler rollback verifying writable public-key IS preserved
              const planPeerDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `interface/wireguard/peers/${peerId}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Verify WireGuard peer DELETE rollback preserves public-key',
              });
              suite.assert(
                planPeerDel.ok,
                `plan WG peer DELETE failed: ${JSON.stringify(planPeerDel.data)}`
              );
              const peerDelRb = String(planPeerDel.data.rollback_script_preview);
              suite.assert(
                peerDelRb.includes(`public-key="${peerPubKey}"`) &&
                  !peerDelRb.includes('rx=') &&
                  !peerDelRb.includes('tx='),
                `Unexpected peer DELETE rollback: ${peerDelRb}`
              );
              const applyPeerDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planPeerDel.data.proposal_id,
                confirmation_code: planPeerDel.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyPeerDel.ok && applyPeerDel.data.status === 'APPLIED_AND_VERIFIED',
                'apply WG peer DELETE failed'
              );
              await scheduleAndRunRollback(r5Client, 'mcp-safemode-wgp-rb', peerDelRb, r5Mock);
              const restoredPeers = await r5Client.print('interface/wireguard/peers', {
                query: ['=interface=wg-mcp-live'],
              });
              suite.assert(
                restoredPeers.length === 1 && restoredPeers[0]['public-key'] === peerPubKey,
                `Live WireGuard peer rollback failed! Got: ${JSON.stringify(restoredPeers)}`
              );

              // Remove peer before interface deletion rollback test
              for (const p of restoredPeers) {
                if (p['.id']) await r5Client.delete(`interface/wireguard/peers/${p['.id']}`);
              }

              // 7) DELETE interface/wireguard with exposed private-key MUST fail closed (SENSITIVE_ROLLBACK_BLOCKED)
              // so plaintext private-key is never serialized into /system/scheduler on-event.
              suite.assert(origWgPubKey.length > 0, 'Missing WireGuard public-key on r5');
              let sensitiveBlocked = false;
              try {
                await prepareRollbackPlan(r5Client, {
                  rosPath: `interface/wireguard/${wgId}`,
                  httpMethod: 'DELETE',
                  payload: {},
                  shortId: 'wgrb0001',
                });
              } catch (err) {
                sensitiveBlocked =
                  err instanceof Error && err.message.includes('Refusing to serialize sensitive');
              }
              suite.assert(
                sensitiveBlocked,
                'Expected prepareRollbackPlan to block serializing WireGuard private-key into scheduler on-event'
              );
              const planWgDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `interface/wireguard/${wgId}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Verify WireGuard interface DELETE blocks sensitive rollback',
              });
              suite.assert(
                !planWgDel.ok && planWgDel.data.code === 'SENSITIVE_ROLLBACK_BLOCKED',
                `Expected SENSITIVE_ROLLBACK_BLOCKED on WG DELETE, got: ${JSON.stringify(planWgDel.data)}`
              );
              return {
                sensitive_rollback_blocked: true,
                peer_rollback_restored: true,
                private_key_redacted: true,
              };
            } finally {
              const peers = await r5Client
                .print('interface/wireguard/peers', { query: ['=interface=wg-mcp-live'] })
                .catch(() => []);
              for (const p of peers)
                if (p['.id'])
                  await r5Client.delete(`interface/wireguard/peers/${p['.id']}`).catch(() => {});
              const wgs = await r5Client
                .print('interface/wireguard', { query: ['=name=wg-mcp-live'] })
                .catch(() => []);
              for (const w of wgs)
                if (w['.id'])
                  await r5Client.delete(`interface/wireguard/${w['.id']}`).catch(() => {});
              const sc = (await r5Client.print('system/scheduler').catch(() => [])).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              for (const s of sc)
                if (s['.id']) await r5Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
            }
          }
        );

        await suite.test(
          'Static Routes Live',
          'RFC 5737 blackhole /ip/route anti-OOM query, PUT/PATCH/DELETE & live rollback on r5',
          async () => {
            try {
              // 1) Anti-OOM high-cardinality table cap on ip/route (with mandatory filter)
              const capped = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r5Id,
                ros_path: 'ip/route',
                filters: { active: 'true' },
                limit: 5,
              });
              suite.assert(
                capped.ok &&
                  capped.data.high_cardinality_table === true &&
                  capped.data.total_returned <= 5,
                `ip/route anti-OOM check failed: ${JSON.stringify(capped.data)}`
              );

              // 2) Create RFC 5737 TEST-NET-2 blackhole route (zero routing impact)
              const planRt = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'ip/route',
                http_method: 'PUT',
                payload: {
                  'dst-address': '198.51.100.0/24',
                  blackhole: 'true',
                  distance: '250',
                  comment: 'live-suite-route',
                },
                justification: `Live static route lifecycle test on ${r5Id}`,
              });
              suite.assert(planRt.ok, `plan route PUT failed: ${JSON.stringify(planRt.data)}`);
              const applyRt = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planRt.data.proposal_id,
                confirmation_code: planRt.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyRt.ok && applyRt.data.status === 'APPLIED_AND_VERIFIED',
                'apply route PUT failed'
              );

              // 3) Read back via filtered mikrotik_query_readonly
              const readRt = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r5Id,
                ros_path: 'ip/route',
                filters: { 'dst-address': '198.51.100.0/24' },
                limit: 10,
              });
              suite.assert(
                readRt.ok &&
                  readRt.data.items.length === 1 &&
                  readRt.data.items[0].distance === '250',
                `route readonly read failed: ${JSON.stringify(readRt.data)}`
              );
              const routeId = readRt.data.items[0]['.id'];

              // 4) PATCH distance 250 -> 240
              const planRtPatch = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `ip/route/${routeId}`,
                http_method: 'PATCH',
                payload: { distance: '240' },
                justification: 'Update test route distance',
              });
              suite.assert(
                planRtPatch.ok,
                `plan route PATCH failed: ${JSON.stringify(planRtPatch.data)}`
              );
              const applyRtPatch = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planRtPatch.data.proposal_id,
                confirmation_code: planRtPatch.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyRtPatch.ok && applyRtPatch.data.status === 'APPLIED_AND_VERIFIED',
                'apply route PATCH failed'
              );

              // 5) DELETE + execute exact generated rollback via live r5Id scheduler
              const planRtDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `ip/route/${routeId}`,
                http_method: 'DELETE',
                payload: {},
                justification:
                  'Verify static route DELETE rollback strips immediate-gw/static/ecmp',
              });
              suite.assert(
                planRtDel.ok,
                `plan route DELETE failed: ${JSON.stringify(planRtDel.data)}`
              );
              const rtRb = String(planRtDel.data.rollback_script_preview);
              suite.assert(
                rtRb.includes(' blackhole') &&
                  !rtRb.includes('blackhole=') &&
                  !rtRb.includes('immediate-gw=') &&
                  !rtRb.includes('static=') &&
                  !rtRb.includes('ecmp='),
                `Bad route DELETE rollback script: ${rtRb}`
              );
              const applyRtDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planRtDel.data.proposal_id,
                confirmation_code: planRtDel.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyRtDel.ok && applyRtDel.data.status === 'APPLIED_AND_VERIFIED',
                'apply route DELETE failed'
              );

              await scheduleAndRunRollback(r5Client, 'mcp-safemode-rt-rb', rtRb, r5Mock);
              const restoredRt = await r5Client.print('ip/route', {
                query: ['=dst-address=198.51.100.0/24'],
              });
              suite.assert(
                restoredRt.length === 1 && restoredRt[0].distance === '240',
                `Live static route rollback failed! Got: ${JSON.stringify(restoredRt)}`
              );
              return { route_restored_live: true, distance: restoredRt[0].distance };
            } finally {
              const rts = await r5Client
                .print('ip/route', { query: ['=dst-address=198.51.100.0/24'] })
                .catch(() => []);
              for (const r of rts)
                if (r['.id']) await r5Client.delete(`ip/route/${r['.id']}`).catch(() => {});
              const sc = (await r5Client.print('system/scheduler').catch(() => [])).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              for (const s of sc)
                if (s['.id']) await r5Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
            }
          }
        );

        await suite.test(
          'Firewall ACL & Drift Live',
          'Address-list batch + passthrough filter rule triggers positive drift and returns to zero drift on r6',
          async () => {
            try {
              const snapBase = await callTool(rwClient, 'mikrotik_diff_config', {
                router_id: r6Id,
                source: 'rest_snapshot',
              });
              suite.assert(snapBase.ok, 'baseline snapshot failed');
              fs.writeFileSync(
                path.join(baselinesDir, `${r6Id}-acl-base.rsc`),
                snapBase.data.snapshot,
                'utf8'
              );

              // Create two RFC 5737 TEST-NET-3 address-list entries
              for (const ip of ['203.0.113.10', '203.0.113.20']) {
                const p = await callTool(rwClient, 'mikrotik_plan_network_change', {
                  router_id: r6Id,
                  ros_path: 'ip/firewall/address-list',
                  http_method: 'PUT',
                  payload: { list: 'mcp-acl-live', address: ip, comment: 'live-suite-acl' },
                  justification: `Add ACL test IP on ${r6Id}`,
                });
                suite.assert(p.ok, `ACL PUT plan failed for ${ip}`);
                const a = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                  proposal_id: p.data.proposal_id,
                  confirmation_code: p.data.confirmation_code,
                  safemode_seconds: 30,
                });
                suite.assert(
                  a.ok && a.data.status === 'APPLIED_AND_VERIFIED',
                  `ACL PUT apply failed for ${ip}`
                );
              }

              // Create harmless forward passthrough filter rule referencing the address-list
              const planRule = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: 'ip/firewall/filter',
                http_method: 'PUT',
                payload: {
                  chain: 'forward',
                  action: 'passthrough',
                  'src-address-list': 'mcp-acl-live',
                  comment: 'live-suite-acl-rule',
                },
                justification: `Verify firewall filter rule + positive config drift on ${r6Id}`,
              });
              suite.assert(
                planRule.ok,
                `Filter rule PUT plan failed: ${JSON.stringify(planRule.data)}`
              );
              const applyRule = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planRule.data.proposal_id,
                confirmation_code: planRule.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyRule.ok && applyRule.data.status === 'APPLIED_AND_VERIFIED',
                'Filter rule PUT apply failed'
              );

              // Verify filtered readonly query returns both address-list entries
              const aclRead = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r6Id,
                ros_path: 'ip/firewall/address-list',
                filters: { list: 'mcp-acl-live' },
              });
              suite.assert(
                aclRead.ok && aclRead.data.items.length === 2,
                `Expected 2 ACL entries, got ${JSON.stringify(aclRead.data)}`
              );

              // Positive drift MUST be detected in mikrotik_diff_config
              const driftPos = await callTool(rwClient, 'mikrotik_diff_config', {
                router_id: r6Id,
                baseline_file_path: `${r6Id}-acl-base.rsc`,
                source: 'rest_snapshot',
              });
              suite.assert(
                driftPos.ok &&
                  driftPos.data.has_drift === true &&
                  String(driftPos.data.diff).includes('mcp-acl-live'),
                `Expected positive config drift mentioning mcp-acl-live, got: ${JSON.stringify(driftPos.data)}`
              );

              // Remove the filter rule via Safe Mode and verify drift returns to zero
              const rules = (await r6Client.print('ip/firewall/filter')).filter((r) =>
                String(r.comment ?? '').includes('live-suite-acl-rule')
              );
              suite.assert(
                rules.length === 1 && rules[0]['.id'],
                `Test filter rule not found on ${r6Id}`
              );
              const planDelRule = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/firewall/filter/${rules[0]['.id']}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Clean up passthrough test rule',
              });
              suite.assert(planDelRule.ok, 'plan filter rule DELETE failed');
              const applyDelRule = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDelRule.data.proposal_id,
                confirmation_code: planDelRule.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyDelRule.ok && applyDelRule.data.status === 'APPLIED_AND_VERIFIED',
                'apply filter rule DELETE failed'
              );

              const driftZero = await callTool(rwClient, 'mikrotik_diff_config', {
                router_id: r6Id,
                baseline_file_path: `${r6Id}-acl-base.rsc`,
                source: 'rest_snapshot',
              });
              suite.assert(
                driftZero.ok && driftZero.data.has_drift === false,
                `Expected zero drift after cleanup, got: ${JSON.stringify(driftZero.data)}`
              );
              return {
                acl_entries: 2,
                positive_drift_detected: true,
                returned_to_zero_drift: true,
              };
            } finally {
              const rules = (await r6Client.print('ip/firewall/filter').catch(() => [])).filter(
                (r) => String(r.comment ?? '').includes('live-suite-acl-rule')
              );
              for (const r of rules)
                if (r['.id'])
                  await r6Client.delete(`ip/firewall/filter/${r['.id']}`).catch(() => {});
              const acls = await r6Client
                .print('ip/firewall/address-list', { query: ['=list=mcp-acl-live'] })
                .catch(() => []);
              for (const a of acls)
                if (a['.id'])
                  await r6Client.delete(`ip/firewall/address-list/${a['.id']}`).catch(() => {});
            }
          }
        );

        await suite.test(
          'DNS Static & Interface Lists Live',
          'Static DNS PUT/PATCH/DELETE live rollback + interface/list inspection on r6',
          async () => {
            try {
              // 1) Read interface/list and interface/list/member via mikrotik_query_readonly
              const ifLists = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r6Id,
                ros_path: 'interface/list',
              });
              suite.assert(
                ifLists.ok && Array.isArray(ifLists.data.items),
                'interface/list query failed'
              );
              const ifMembers = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r6Id,
                ros_path: 'interface/list/member',
              });
              suite.assert(
                ifMembers.ok && Array.isArray(ifMembers.data.items),
                'interface/list/member query failed'
              );

              // 2) Create static DNS record on r6Id (.invalid RFC 2606 + 192.0.2.55 RFC 5737)
              const planDns = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: 'ip/dns/static',
                http_method: 'PUT',
                payload: {
                  name: 'mcp-live-check.invalid',
                  address: '192.0.2.55',
                  ttl: '5m',
                  comment: 'live-suite-dns',
                },
                justification: `Live static DNS lifecycle test on ${r6Id}`,
              });
              suite.assert(
                planDns.ok,
                `plan DNS static PUT failed: ${JSON.stringify(planDns.data)}`
              );
              const applyDns = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDns.data.proposal_id,
                confirmation_code: planDns.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyDns.ok && applyDns.data.status === 'APPLIED_AND_VERIFIED',
                'apply DNS static PUT failed'
              );

              const dnsRead = await callTool(rwClient, 'mikrotik_query_readonly', {
                router_id: r6Id,
                ros_path: 'ip/dns/static',
                filters: { name: 'mcp-live-check.invalid' },
              });
              suite.assert(
                dnsRead.ok &&
                  dnsRead.data.items.length === 1 &&
                  dnsRead.data.items[0].address === '192.0.2.55',
                'DNS static read failed'
              );
              const dnsId = dnsRead.data.items[0]['.id'];

              // 3) PATCH disabled=true
              const planDnsPatch = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/dns/static/${dnsId}`,
                http_method: 'PATCH',
                payload: { disabled: 'true' },
                justification: 'Disable test static DNS entry',
              });
              suite.assert(
                planDnsPatch.ok &&
                  String(planDnsPatch.data.rollback_script_preview).includes('disabled=no'),
                'DNS static PATCH rollback missing disabled=no'
              );
              const applyDnsPatch = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDnsPatch.data.proposal_id,
                confirmation_code: planDnsPatch.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyDnsPatch.ok && applyDnsPatch.data.status === 'APPLIED_AND_VERIFIED',
                'apply DNS static PATCH failed'
              );

              // 4) DELETE + live scheduler rollback
              const planDnsDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                ros_path: `ip/dns/static/${dnsId}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Verify static DNS DELETE rollback on r6',
              });
              suite.assert(planDnsDel.ok, 'plan DNS static DELETE failed');
              const dnsRb = String(planDnsDel.data.rollback_script_preview);
              const applyDnsDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planDnsDel.data.proposal_id,
                confirmation_code: planDnsDel.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyDnsDel.ok && applyDnsDel.data.status === 'APPLIED_AND_VERIFIED',
                'apply DNS static DELETE failed'
              );

              await scheduleAndRunRollback(r6Client, 'mcp-safemode-dns-rb', dnsRb, r6Mock);
              const restoredDns = await r6Client.print('ip/dns/static', {
                query: ['=name=mcp-live-check.invalid'],
              });
              suite.assert(
                restoredDns.length === 1 &&
                  restoredDns[0].address === '192.0.2.55' &&
                  restoredDns[0].disabled === 'true',
                `Live static DNS rollback failed! Got: ${JSON.stringify(restoredDns)}`
              );
              return { interface_lists: ifLists.data.items.length, dns_static_restored_live: true };
            } finally {
              const entries = await r6Client
                .print('ip/dns/static', { query: ['=name=mcp-live-check.invalid'] })
                .catch(() => []);
              for (const e of entries)
                if (e['.id']) await r6Client.delete(`ip/dns/static/${e['.id']}`).catch(() => {});
              const sc = (await r6Client.print('system/scheduler').catch(() => [])).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              for (const s of sc)
                if (s['.id']) await r6Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
            }
          }
        );
        await suite.test(
          'Safe Mode Real Auto-Rollback',
          `Scenario 30: Executes real mikrotik_apply_planned_change with unreachable verify_ping_target on ${r5Id}, verifies natural auto-rollback & self-clean`,
          async () => {
            const listName = 'mcp-live-autorollback-test';
            const safemodeSec = 30;
            const prevDropThreshold = r5Mock ? r5Mock.pingDropSizeThreshold : null;
            try {
              const plan = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'ip/firewall/address-list',
                http_method: 'PUT',
                payload: { list: listName, address: '192.0.2.250', timeout: '5m' },
                verify_ping_target: '198.51.100.254',
                justification: 'Live Scenario 30 natural 30s Safe Mode auto-rollback verification',
              });
              suite.assert(
                plan.ok && typeof plan.data?.rollback_script_preview === 'string',
                `Scenario 30 plan failed: ${JSON.stringify(plan)}`
              );

              // Run through REAL mikrotik_apply_planned_change -> executeSafeModeMutation arms scheduler,
              // applies PUT, fails verify_ping_target probe (unreachable TEST-NET-2), and preserves scheduler!
              if (r5Mock) {
                r5Mock.pingDropSizeThreshold = 1;
              }
              const applyRes = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: plan.data.proposal_id,
                confirmation_code: plan.data.confirmation_code,
                safemode_seconds: safemodeSec,
              });
              suite.assert(
                !applyRes.ok,
                `Expected applyPlannedChange verification failure to trigger Safe Mode rollback, got: ${JSON.stringify(applyRes.data)}`
              );

              const beforeRows = await r5Client.print('ip/firewall/address-list', {
                query: [`=list=${listName}`],
              });
              const beforeScheds = (await r5Client.print('system/scheduler')).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              suite.assert(
                beforeRows.length === 1 && beforeScheds.length >= 1,
                `Expected armed entry + real mcp-safemode-* scheduler on ${r5Id}: rows=${beforeRows.length}, scheds=${beforeScheds.length}`
              );
              const armedSchedName = String(beforeScheds[0].name);

              // Wait for RouterOS's 30s scheduler (or fire immediately in --self-test-mock)
              let reverted = false;
              let schedCleaned = false;
              const startedAt = Date.now();
              if (r5Mock) {
                r5Mock.triggerDueSchedulers(armedSchedName);
                const currRows = await r5Client.print('ip/firewall/address-list', {
                  query: [`=list=${listName}`],
                });
                const currSched = await r5Client.print('system/scheduler', {
                  query: [`=name=${armedSchedName}`],
                });
                reverted = currRows.length === 0;
                schedCleaned = currSched.length === 0;
              } else {
                while (Date.now() - startedAt < 40_000) {
                  await new Promise((r) => setTimeout(r, 2000));
                  const currRows = await r5Client.print('ip/firewall/address-list', {
                    query: [`=list=${listName}`],
                  });
                  const currSched = await r5Client.print('system/scheduler', {
                    query: [`=name=${armedSchedName}`],
                  });
                  reverted = currRows.length === 0;
                  schedCleaned = currSched.length === 0;
                  if (reverted && schedCleaned) {
                    break;
                  }
                }
              }
              const elapsedSec = Math.round((Date.now() - startedAt) / 1000);
              suite.assert(
                reverted && schedCleaned,
                `Natural 30s auto-rollback did not complete within ${elapsedSec}s (reverted=${reverted}, schedCleaned=${schedCleaned})`
              );
              return {
                router_id: r5Id,
                safemode_seconds: safemodeSec,
                elapsed_seconds: elapsedSec,
                via_apply_planned_change: true,
                entry_reverted_automatically: true,
                scheduler_self_cleaned: true,
              };
            } finally {
              if (r5Mock) {
                r5Mock.pingDropSizeThreshold = prevDropThreshold;
              }
              const leftover = await r5Client
                .print('ip/firewall/address-list', { query: [`=list=${listName}`] })
                .catch(() => []);
              for (const row of leftover) {
                if (row['.id']) {
                  await r5Client.delete(`ip/firewall/address-list/${row['.id']}`).catch(() => {});
                }
              }
              const leftoverScheds = (
                await r5Client.print('system/scheduler').catch(() => [])
              ).filter((s) => String(s.name ?? '').startsWith('mcp-safemode-'));
              for (const s of leftoverScheds) {
                if (s['.id']) {
                  await r5Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
                }
              }
            }
          }
        );
        await suite.test(
          'CIS Remediation & Syslog SIEM',
          'Scenario 33: mikrotik_plan_cis_remediation + 9th blueprint remote_syslog_siem + ephemeral UDP syslog receiver',
          async () => {
            const actionName = 'mcpsuitesiem';
            const udpReceiver = await startEphemeralUdpSyslogReceiver();
            try {
              // 1) Automated CIS remediation planner on writable router
              const remPlan = await callTool(rwClient, 'mikrotik_plan_cis_remediation', {
                router_id: r5Id,
                profile: 'base',
                syslog_server: '198.51.100.50',
                syslog_port: 5514,
                justification: 'Scenario 33 CIS remediation planning verification',
              });
              suite.assert(
                remPlan.ok &&
                  Array.isArray(remPlan.data.remediation_proposals) &&
                  remPlan.data.remediation_proposals.length >= 1,
                `mikrotik_plan_cis_remediation failed: ${JSON.stringify(remPlan.data)}`
              );

              // 2) Apply 9th blueprint remote_syslog_siem via Safe Mode
              const planSyslog = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                blueprint: {
                  name: 'remote_syslog_siem',
                  params: {
                    remote_address: '198.51.100.50',
                    remote_port: 5514,
                    action_name: actionName,
                    topics: ['critical', 'error', 'account'],
                    bsd_syslog: true,
                  },
                },
                justification: 'Scenario 33 remote_syslog_siem blueprint apply + UDP verification',
              });
              suite.assert(
                planSyslog.ok && planSyslog.data.plan_mode === 'blueprint',
                `remote_syslog_siem plan failed: ${JSON.stringify(planSyslog.data)}`
              );
              const applySyslog = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planSyslog.data.proposal_id,
                confirmation_code: planSyslog.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applySyslog.ok && applySyslog.data.status === 'APPLIED_AND_VERIFIED',
                `remote_syslog_siem apply failed: ${JSON.stringify(applySyslog.data)}`
              );

              // Verify real RouterOS >= 7.18 remote-log-format + syslog-time-format created on r5
              const createdActions = (
                await r5Client.print('system/logging/action').catch(() => [])
              ).filter((a) => String(a.name ?? '') === actionName);
              suite.assert(
                createdActions.length === 1 &&
                  createdActions[0].target === 'remote' &&
                  createdActions[0].remote === '198.51.100.50' &&
                  String(createdActions[0]['remote-port']) === '5514' &&
                  createdActions[0]['remote-log-format'] === 'syslog' &&
                  createdActions[0]['syslog-time-format'] === 'bsd-syslog',
                `Unexpected live system/logging/action on ${r5Id}: ${JSON.stringify(createdActions)}`
              );
              const createdRules = (await r5Client.print('system/logging').catch(() => [])).filter(
                (r) => String(r.action ?? '') === actionName
              );
              suite.assert(
                createdRules.length >= 1,
                `Expected live /system/logging rule bound to ${actionName}`
              );

              // Pre-flight typo detection via live /rest/console/inspect (act -> suggests action)
              const typoPlan = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: 'ip/firewall/filter',
                http_method: 'PUT',
                payload: { chain: 'forward', act: 'passthrough', comment: 'typo-preflight' },
                justification: 'Verify pre-flight console/inspect typo suggestion',
              });
              suite.assert(
                typoPlan.ok &&
                  typoPlan.data.schema_validation?.valid === false &&
                  typoPlan.data.schema_validation?.unknown_keys?.includes('act') &&
                  typoPlan.data.schema_validation?.suggestions?.some((s) => s.includes('action')),
                `Pre-flight typo detection failed: ${JSON.stringify(typoPlan.data?.schema_validation)}`
              );

              // 3) Verify real UDP syslog packet receipt in mock mode (no tautological 127.0.0.1 self-ping in live CHR mode)
              let deliveryMode = 'rest_verified_only';
              if (r5Mock) {
                r5Mock.setSyslogSinkOverride({
                  host: '127.0.0.1',
                  port: udpReceiver.port,
                  protocol: 'udp',
                });
                await r5Mock.emitSyslogEvent('critical,error,account', 'v140-live-syslog-check');
                r5Mock.setSyslogSinkOverride(null);
                const deadline = Date.now() + 2000;
                while (udpReceiver.messages.length === 0 && Date.now() < deadline) {
                  await new Promise((r) => setTimeout(r, 25));
                }
                suite.assert(
                  udpReceiver.messages.some(
                    (m) => /^<\d{1,3}>/.test(m) && m.includes('v140-live-syslog-check')
                  ),
                  `Ephemeral UDP syslog receiver got 0 RFC-formatted packets: ${JSON.stringify(udpReceiver.messages)}`
                );
                deliveryMode = 'mock_udp_verified';
              }
              return {
                remediation_proposals_count: remPlan.data.remediation_proposals.length,
                blueprint_applied: 'remote_syslog_siem',
                syslog_delivery_mode: deliveryMode,
                udp_packets_received: udpReceiver.messages.length,
              };
            } finally {
              await udpReceiver.close();
              const rules = (await r5Client.print('system/logging').catch(() => [])).filter(
                (r) => String(r.action ?? '') === actionName
              );
              for (const r of rules) {
                if (r['.id']) await r5Client.delete(`system/logging/${r['.id']}`).catch(() => {});
              }
              const actions = (
                await r5Client.print('system/logging/action').catch(() => [])
              ).filter((a) => String(a.name ?? '') === actionName);
              for (const a of actions) {
                if (a['.id'])
                  await r5Client.delete(`system/logging/action/${a['.id']}`).catch(() => {});
              }
            }
          }
        );

        await suite.test(
          'Ordered Chain & Idempotent Rollback',
          'Scenario 36: Middle firewall rule DELETE restores exact place-before order & stays idempotent across 2 scheduler runs on r5',
          async () => {
            const tagPrefix = 'mcp-ord-v140-';
            const comments = [`${tagPrefix}top`, `${tagPrefix}mid`, `${tagPrefix}bot`];
            try {
              for (const comment of comments) {
                const p = await callTool(rwClient, 'mikrotik_plan_network_change', {
                  router_id: r5Id,
                  ros_path: 'ip/firewall/filter',
                  http_method: 'PUT',
                  payload: { chain: 'forward', action: 'passthrough', comment },
                  justification: `Seed ordered firewall rule ${comment}`,
                });
                suite.assert(
                  p.ok,
                  `Seed rule plan failed for ${comment}: ${JSON.stringify(p.data)}`
                );
                const a = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                  proposal_id: p.data.proposal_id,
                  confirmation_code: p.data.confirmation_code,
                  safemode_seconds: 30,
                });
                suite.assert(
                  a.ok && a.data.status === 'APPLIED_AND_VERIFIED',
                  `Seed rule apply failed for ${comment}`
                );
              }

              const beforeAll = await r5Client.print('ip/firewall/filter');
              const seededBefore = beforeAll.filter((r) =>
                String(r.comment ?? '').startsWith(tagPrefix)
              );
              suite.assert(
                seededBefore.length === 3,
                `Expected 3 seeded rules on ${r5Id}, got ${seededBefore.length}`
              );
              const midRule = seededBefore.find((r) =>
                String(r.comment ?? '').includes(`${tagPrefix}mid`)
              );
              suite.assert(midRule && midRule['.id'], 'Middle ordered rule not found');

              const planMidDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r5Id,
                ros_path: `ip/firewall/filter/${midRule['.id']}`,
                http_method: 'DELETE',
                payload: {},
                justification: 'Scenario 36 place-before & idempotent DELETE rollback check',
              });
              suite.assert(
                planMidDel.ok,
                `plan middle DELETE failed: ${JSON.stringify(planMidDel.data)}`
              );
              const midRb = String(planMidDel.data.rollback_script_preview);
              suite.assert(
                midRb.includes(':if ([:len [/ip/firewall/filter find .id=') &&
                  midRb.includes('place-before='),
                `Middle DELETE rollback missing idempotent guard or place-before: ${midRb}`
              );

              const applyMidDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planMidDel.data.proposal_id,
                confirmation_code: planMidDel.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyMidDel.ok && applyMidDel.data.status === 'APPLIED_AND_VERIFIED',
                'apply middle DELETE failed'
              );

              // Run exact rollback script TWICE on real RouterOS scheduler -> proves order + idempotency
              await scheduleAndRunRollback(r5Client, 'mcp-safemode-ord-rb1', midRb, r5Mock);
              await scheduleAndRunRollback(r5Client, 'mcp-safemode-ord-rb2', midRb, r5Mock);

              const afterAll = await r5Client.print('ip/firewall/filter');
              const seededAfter = afterAll.filter((r) =>
                String(r.comment ?? '').startsWith(tagPrefix)
              );
              suite.assert(
                seededAfter.length === 3,
                `Idempotent rollback expected exactly 3 rules, got ${seededAfter.length}: ${JSON.stringify(seededAfter)}`
              );
              const idxTop = afterAll.findIndex((r) =>
                String(r.comment ?? '').includes(`${tagPrefix}top`)
              );
              const idxMid = afterAll.findIndex((r) =>
                String(r.comment ?? '').includes(`${tagPrefix}mid`)
              );
              const idxBot = afterAll.findIndex((r) =>
                String(r.comment ?? '').includes(`${tagPrefix}bot`)
              );
              suite.assert(
                idxTop >= 0 && idxTop < idxMid && idxMid < idxBot,
                `Restored rule order mismatch: top=${idxTop}, mid=${idxMid}, bot=${idxBot}`
              );
              return { restored_order: [idxTop, idxMid, idxBot], idempotent_after_2_runs: true };
            } finally {
              const leftover = (await r5Client.print('ip/firewall/filter').catch(() => [])).filter(
                (r) => String(r.comment ?? '').startsWith(tagPrefix)
              );
              for (const r of leftover) {
                if (r['.id'])
                  await r5Client.delete(`ip/firewall/filter/${r['.id']}`).catch(() => {});
              }
              const sc = (await r5Client.print('system/scheduler').catch(() => [])).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              for (const s of sc) {
                if (s['.id']) await r5Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
              }
            }
          }
        );

        await suite.test(
          'Multi-Step LIFO & Ping Verify',
          'Scenario 37: 3-op LIFO transaction (:do {} on-error={}) with reachable & unreachable verify_ping_target auto-rollback on r6',
          async () => {
            const listName = 'mcp-multistep-v140';
            const dnsNameOk = 'mcp-multi-ok.invalid';
            const dnsNameFail = 'mcp-multi-fail.invalid';
            const reachableIp =
              rows.find((r) => r.router_id === primaryRoId)?.ip_address ?? rows[0].ip_address;
            try {
              // Part A: Reachable verify_ping_target -> APPLIED_AND_VERIFIED + disarmed scheduler
              const planOk = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                steps: [
                  {
                    ros_path: 'ip/firewall/address-list',
                    http_method: 'PUT',
                    payload: { list: listName, address: '198.51.100.11', comment: 'ms-ok-1' },
                  },
                  {
                    ros_path: 'ip/firewall/address-list',
                    http_method: 'PUT',
                    payload: { list: listName, address: '198.51.100.12', comment: 'ms-ok-2' },
                  },
                  {
                    ros_path: 'ip/dns/static',
                    http_method: 'PUT',
                    payload: { name: dnsNameOk, address: '198.51.100.13', comment: 'ms-ok-3' },
                  },
                ],
                verify_ping_target: reachableIp,
                justification:
                  'Scenario 37A 3-step LIFO transaction with reachable verify_ping_target',
              });
              suite.assert(
                planOk.ok &&
                  planOk.data.plan_mode === 'multi_step' &&
                  planOk.data.steps_count === 3,
                `Multi-step plan failed: ${JSON.stringify(planOk.data)}`
              );
              const rbPreview = String(planOk.data.rollback_script_preview);
              suite.assert(
                rbPreview.includes(':do {') &&
                  rbPreview.includes('on-error={}') &&
                  rbPreview.indexOf('/ip/dns/static') <
                    rbPreview.indexOf('/ip/firewall/address-list'),
                `Expected LIFO :do {} on-error={} rollback preview: ${rbPreview}`
              );

              const dryOk = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planOk.data.proposal_id,
                confirmation_code: planOk.data.confirmation_code,
                dry_run: true,
              });
              suite.assert(
                dryOk.ok && dryOk.data.proposal_consumed === false,
                'Multi-step dry_run must not consume proposal'
              );

              const applyOk = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planOk.data.proposal_id,
                confirmation_code: planOk.data.confirmation_code,
                safemode_seconds: 30,
              });
              suite.assert(
                applyOk.ok && applyOk.data.status === 'APPLIED_AND_VERIFIED',
                `Multi-step live apply failed: ${JSON.stringify(applyOk.data)}`
              );

              const aclAfterOk = await r6Client.print('ip/firewall/address-list', {
                query: [`=list=${listName}`],
              });
              const dnsAfterOk = await r6Client.print('ip/dns/static', {
                query: [`=name=${dnsNameOk}`],
              });
              suite.assert(
                aclAfterOk.length === 2 && dnsAfterOk.length === 1,
                `Expected 2 ACL + 1 DNS rows after 3-step apply, got ${aclAfterOk.length}/${dnsAfterOk.length}`
              );

              // Part B: Unreachable RFC 5737 verify_ping_target -> keeps scheduler armed & auto-reverts all 3 ops in LIFO
              const listFail = 'mcp-multistep-revert';
              const planFail = await callTool(rwClient, 'mikrotik_plan_network_change', {
                router_id: r6Id,
                steps: [
                  {
                    ros_path: 'ip/firewall/address-list',
                    http_method: 'PUT',
                    payload: { list: listFail, address: '198.51.100.21', comment: 'ms-rb-1' },
                  },
                  {
                    ros_path: 'ip/firewall/address-list',
                    http_method: 'PUT',
                    payload: { list: listFail, address: '198.51.100.22', comment: 'ms-rb-2' },
                  },
                  {
                    ros_path: 'ip/dns/static',
                    http_method: 'PUT',
                    payload: { name: dnsNameFail, address: '198.51.100.23', comment: 'ms-rb-3' },
                  },
                ],
                verify_ping_target: '198.51.100.254',
                justification: 'Scenario 37B unreachable verify_ping_target auto-rollback check',
              });
              suite.assert(
                planFail.ok,
                `Multi-step fail-plan failed: ${JSON.stringify(planFail.data)}`
              );

              const applyFail = await callTool(rwClient, 'mikrotik_apply_planned_change', {
                proposal_id: planFail.data.proposal_id,
                confirmation_code: planFail.data.confirmation_code,
                safemode_seconds: 12,
              });
              suite.assert(
                !applyFail.ok,
                `Expected unreachable verify_ping_target to fail verification, got: ${JSON.stringify(applyFail.data)}`
              );

              if (r6Mock) {
                r6Mock.triggerDueSchedulers();
              } else {
                const deadline = Date.now() + 25_000;
                while (Date.now() < deadline) {
                  await new Promise((r) => setTimeout(r, 1500));
                  const remAcl = await r6Client.print('ip/firewall/address-list', {
                    query: [`=list=${listFail}`],
                  });
                  const remDns = await r6Client.print('ip/dns/static', {
                    query: [`=name=${dnsNameFail}`],
                  });
                  const remSched = (await r6Client.print('system/scheduler')).filter((s) =>
                    String(s.name ?? '').startsWith('mcp-safemode-')
                  );
                  if (remAcl.length === 0 && remDns.length === 0 && remSched.length === 0) {
                    break;
                  }
                }
              }

              const finalAclFail = await r6Client.print('ip/firewall/address-list', {
                query: [`=list=${listFail}`],
              });
              const finalDnsFail = await r6Client.print('ip/dns/static', {
                query: [`=name=${dnsNameFail}`],
              });
              suite.assert(
                finalAclFail.length === 0 && finalDnsFail.length === 0,
                `Unreachable ping auto-rollback left entries behind: acl=${finalAclFail.length}, dns=${finalDnsFail.length}`
              );
              return {
                reachable_ping_verified: true,
                unreachable_ping_auto_reverted_lifo: true,
              };
            } finally {
              for (const l of [listName, 'mcp-multistep-revert']) {
                const rowsAcl = await r6Client
                  .print('ip/firewall/address-list', { query: [`=list=${l}`] })
                  .catch(() => []);
                for (const row of rowsAcl) {
                  if (row['.id'])
                    await r6Client.delete(`ip/firewall/address-list/${row['.id']}`).catch(() => {});
                }
              }
              for (const d of [dnsNameOk, dnsNameFail]) {
                const rowsDns = await r6Client
                  .print('ip/dns/static', { query: [`=name=${d}`] })
                  .catch(() => []);
                for (const row of rowsDns) {
                  if (row['.id'])
                    await r6Client.delete(`ip/dns/static/${row['.id']}`).catch(() => {});
                }
              }
              const sc = (await r6Client.print('system/scheduler').catch(() => [])).filter((s) =>
                String(s.name ?? '').startsWith('mcp-safemode-')
              );
              for (const s of sc) {
                if (s['.id']) await r6Client.delete(`system/scheduler/${s['.id']}`).catch(() => {});
              }
            }
          }
        );
      } else {
        suite.skip(
          'Mutations Gate (Category C)',
          'All Category C guarded mutation scenarios',
          `No writable routers resolved (writeRouters=${JSON.stringify([...writeRouters])}; pass --write-routers or allow_writes=true in CSV)`
        );
      }
    } finally {
      await rwClient.close();
      await rwBundle.close();
    }

    // === CATEGORY D: LIVE REAL TRANSPORTS (stdio PROCESS, STATELESS HTTP & OTLP) ===
    const stdioTargetId = capsmanId ?? primaryRoId;
    await suite.test(
      'Transports',
      `Real spawned stdio process talks to ${stdioTargetId} with zero stdout junk & zero leaks`,
      async () => {
        const { responses, stderrBuf } = await runStdioProcessCheck(labEnv, stdioTargetId);
        suite.captureForLeakScan(responses);
        suite.captureForLeakScan(stderrBuf);
        const callResp = responses.find((r) => r.id === 2);
        suite.assert(callResp && !callResp.error, `stdio call failed: ${JSON.stringify(callResp)}`);
        const payload = callResp.result?.structuredContent;
        suite.assert(
          payload?.router_id === stdioTargetId &&
            String(payload?.routeros_version).startsWith('7.'),
          'stdio health payload invalid'
        );
        return { router_id: payload.router_id, version: payload.routeros_version };
      }
    );

    await suite.test(
      'Transports',
      `Real Stateless Streamable HTTP (401 RFC 9728 auth, 200 live health on ${primaryRoId}, OSHP headers)`,
      async () => {
        const token = crypto.randomBytes(24).toString('hex');
        const httpEnv = {
          ...labEnv,
          MCP_HTTP_HOST: '127.0.0.1',
          MCP_HTTP_PORT: '0',
          MCP_HTTP_BEARER_TOKEN: token,
          MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
        };
        const httpInv = loadFleetInventory(
          parseRuntimeEnv(httpEnv, { readOnly: true, httpPort: 0 }),
          httpEnv
        );
        const httpBundle = createMikrotikRuntimeBundle(httpInv);
        const started = await startStatelessHttpMcpServer(httpBundle, 0);
        try {
          const endpoint = `http://127.0.0.1:${started.port}/mcp`;
          const unauth = await fetch(endpoint, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: '{}',
          });
          suite.assert(unauth.status === 401, `Expected 401 without Bearer, got ${unauth.status}`);
          const wwwAuth = unauth.headers.get('www-authenticate') ?? '';
          suite.assert(
            wwwAuth.startsWith('Bearer'),
            `Unexpected WWW-Authenticate header: ${wwwAuth}`
          );
          const prmResp = await fetch(
            `http://127.0.0.1:${started.port}/.well-known/oauth-protected-resource`
          );
          suite.assert(prmResp.status === 200, `RFC 9728 PRM returned ${prmResp.status}`);
          const prmJson = await prmResp.json();
          suite.assert(
            typeof prmJson.resource === 'string' &&
              prmJson.resource.startsWith('http://127.0.0.1:'),
            `RFC 9728 PRM resource URL invalid: ${JSON.stringify(prmJson)}`
          );

          const resp = await fetch(endpoint, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
              accept: 'application/json, text/event-stream',
            },
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              method: 'tools/call',
              params: {
                name: 'mikrotik_get_router_health',
                arguments: { router_id: primaryRoId },
              },
            }),
          });
          suite.assert(resp.status === 200, `Expected 200 on HTTP MCP call, got ${resp.status}`);
          suite.assert(
            resp.headers.get('x-content-type-options') === 'nosniff',
            'Missing OSHP header'
          );
          suite.assert(
            resp.headers.get('referrer-policy') === 'no-referrer',
            'Missing Referrer-Policy header'
          );
          const bodyText = await resp.text();
          suite.captureForLeakScan(bodyText);
          suite.assert(
            firstRouterVersion.length > 0 && bodyText.includes(firstRouterVersion),
            `Expected dynamic ${primaryRoId} RouterOS ${firstRouterVersion} in HTTP body: ${bodyText.slice(0, 200)}`
          );
          return { port: started.port, http_status: 200, oshp_ok: true };
        } finally {
          await started.close();
          await httpBundle.close();
        }
      }
    );

    await suite.test(
      'OTLP Telemetry',
      'Scenario 34: Live ephemeral HTTP OTLP collector receives flushed trace spans with custom header & zero secret leaks',
      async () => {
        const otlp = await startEphemeralOtlpHttpCollector();
        const token = crypto.randomBytes(24).toString('hex');
        const otlpEnv = {
          ...labEnv,
          MCP_HTTP_HOST: '127.0.0.1',
          MCP_HTTP_PORT: '0',
          MCP_HTTP_BEARER_TOKEN: token,
          MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
          MCP_OTLP_ENDPOINT: otlp.url,
          MCP_OTLP_HEADERS: 'x-otlp-test=suite-ok',
        };
        const otlpInv = loadFleetInventory(
          parseRuntimeEnv(otlpEnv, { readOnly: true, httpPort: 0 }),
          otlpEnv
        );
        const otlpBundle = createMikrotikRuntimeBundle(otlpInv);
        const started = await startStatelessHttpMcpServer(otlpBundle, 0);
        try {
          const resp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
            method: 'POST',
            headers: {
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
              accept: 'application/json, text/event-stream',
            },
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 34,
              method: 'tools/call',
              params: {
                name: 'mikrotik_get_router_health',
                arguments: { router_id: primaryRoId },
              },
            }),
          });
          suite.assert(resp.status === 200, `OTLP HTTP call returned ${resp.status}`);
          await resp.text();
        } finally {
          await started.close();
          await otlpBundle.close();
        }
        try {
          suite.captureForLeakScan(otlp.batches);
          suite.assert(
            otlp.batches.length >= 1 && Array.isArray(otlp.batches[0]?.resourceSpans),
            `Expected >= 1 OTLP resourceSpans batch, got ${JSON.stringify(otlp.batches)}`
          );
          suite.assert(
            otlp.headersSeen.some((h) => h['x-otlp-test'] === 'suite-ok'),
            `Missing custom OTLP header x-otlp-test: ${JSON.stringify(otlp.headersSeen)}`
          );
          return { otlp_batches: otlp.batches.length, custom_header_verified: true };
        } finally {
          await otlp.close();
        }
      }
    );

    if (includeExternal) {
      await suite.test(
        'Published npmjs',
        `Real npx @sinfallas/mcp-mikrotik-rest@latest stdio queries ${stdioTargetId} with zero leaks`,
        async () => {
          const { responses, stderrBuf } = await runNpxStdioCheck(labEnv, tmpDir, stdioTargetId);
          suite.captureForLeakScan(responses);
          suite.captureForLeakScan(stderrBuf);
          const listResp = responses.find((r) => r.id === 2);
          const callResp = responses.find((r) => r.id === 3);
          suite.assert(
            listResp &&
              Array.isArray(listResp.result?.tools) &&
              listResp.result.tools.length === 25,
            `npx tools/list failed: ${JSON.stringify(listResp)}`
          );
          suite.assert(
            callResp && !callResp.error,
            `npx live health call failed: ${JSON.stringify(callResp)}`
          );
          const payload = callResp.result?.structuredContent;
          suite.assert(
            payload?.router_id === stdioTargetId &&
              String(payload?.routeros_version).startsWith('7.'),
            `npx live health payload invalid: ${JSON.stringify(payload)}`
          );
          return {
            package: '@sinfallas/mcp-mikrotik-rest@latest',
            tools_ro: 25,
            router_id: payload.router_id,
            version: payload.routeros_version,
          };
        }
      );
    }

    // === CATEGORY E: CORPORATE DIAGNOSTIC WORKFLOW REGRESSION CHECKS ON LIVE CHRs ===
    await suite.test(
      'Corporate Workflow Live',
      `Verifies triage total_inspected, L2 no self-loop, conntrack broadcast filter, WG peers & CAPsMAN on ${primaryRoId}/${capsmanRoId}`,
      async () => {
        const corpInv = loadFleetInventory(parseRuntimeEnv(labEnv, { readOnly: true }), labEnv);
        const { bundle: corpBundle, client: corpClient } = await connectInMemory(corpInv);
        try {
          const r1Triage = await callTool(corpClient, 'mikrotik_router_triage_snapshot', {
            router_id: primaryRoId,
          });
          suite.assert(
            r1Triage.ok &&
              Number(r1Triage.data?.l1_anomalies?.total_inspected) >= 4 &&
              Array.isArray(r1Triage.data?.alerts),
            `${primaryRoId} triage missing total_inspected >= 4 or alerts[]: ${JSON.stringify(r1Triage.data?.l1_anomalies)}`
          );

          const r1Ipam = await callTool(corpClient, 'mikrotik_inspect_isp_services', {
            router_id: primaryRoId,
            scope: 'ipam_pools',
          });
          suite.assert(
            r1Ipam.ok &&
              Array.isArray(r1Ipam.data.dhcp_servers) &&
              Array.isArray(r1Ipam.data.dhcp_networks),
            `${primaryRoId} ipam_pools missing dhcp_servers/dhcp_networks: ${JSON.stringify(r1Ipam.data)}`
          );

          const r1Switch = await callTool(corpClient, 'mikrotik_inspect_isp_services', {
            router_id: primaryRoId,
            scope: 'switching_rogue_dhcp',
          });
          suite.assert(
            r1Switch.ok && Array.isArray(r1Switch.data.bridge_vlans),
            `${primaryRoId} switching_rogue_dhcp missing bridge_vlans: ${JSON.stringify(r1Switch.data)}`
          );

          const r1Topo = await callTool(corpClient, 'mikrotik_get_l2_topology', {
            router_id: primaryRoId,
            include_poe: true,
          });
          suite.assert(r1Topo.ok, `${primaryRoId} L2 topology failed`);
          const r1Node = r1Topo.data.nodes[0];
          const r1Host = corpInv.getRouter(primaryRoId).host;
          const selfLoops = r1Node.edges.filter(
            (e) => e.neighbor_identity === r1Node.identity && e.neighbor_address === r1Host
          );
          suite.assert(
            selfLoops.length === 0,
            `Self-loop MNDP edge not filtered on ${primaryRoId}: ${JSON.stringify(selfLoops)}`
          );

          const r1Anom = await callTool(corpClient, 'mikrotik_detect_traffic_anomalies', {
            router_id: primaryRoId,
          });
          suite.assert(r1Anom.ok, `${primaryRoId} conntrack anomalies failed`);
          const hasZeroSpike = [
            ...r1Anom.data.source_spikes,
            ...r1Anom.data.destination_spikes,
          ].some((s) => s.ip === '0.0.0.0' || s.ip === '255.255.255.255');
          suite.assert(
            !hasZeroSpike,
            `False-positive broadcast/0.0.0.0 spike reported: ${JSON.stringify(r1Anom.data)}`
          );

          const r1Vpn = await callTool(corpClient, 'mikrotik_inspect_isp_services', {
            router_id: primaryRoId,
            scope: 'sdwan_tunnels',
          });
          suite.assert(
            r1Vpn.ok &&
              Array.isArray(r1Vpn.data.wireguard_interfaces) &&
              Array.isArray(r1Vpn.data.wireguard_peers),
            `sdwan_tunnels missing wireguard_peers on ${primaryRoId}: ${JSON.stringify(r1Vpn.data)}`
          );

          const capsWifi = await callTool(corpClient, 'mikrotik_inspect_isp_services', {
            router_id: capsmanRoId,
            scope: 'wifi_rf',
          });
          suite.assert(
            capsWifi.ok &&
              capsWifi.data.supported === true &&
              capsWifi.data.capsman?.enabled === 'yes' &&
              Array.isArray(capsWifi.data.remote_caps) &&
              Array.isArray(capsWifi.data.registration_table),
            `${capsmanRoId} wifi_rf missing CAPsMAN telemetry: ${JSON.stringify(capsWifi.data)}`
          );

          const targetPeerIp = corpInv.getRouter(r5Id).host;
          const d360 = await callTool(corpClient, 'mikrotik_run_360_diagnostics', {
            router_id: primaryRoId,
            target_ip: targetPeerIp,
          });
          suite.assert(
            d360.ok && d360.data.mtu_blackhole_detected === false,
            `Unexpected MTU blackhole on ${primaryRoId}->${r5Id}: ${JSON.stringify(d360.data?.mtu_probes)}`
          );

          return {
            r1_inspected_ifaces: r1Triage.data.l1_anomalies.total_inspected,
            r1_dhcp_servers: r1Ipam.data.dhcp_servers.length,
            r1_bridge_vlans: r1Switch.data.bridge_vlans.length,
            r1_self_loops: 0,
            r1_ignored_broadcasts: r1Anom.data.ignored_broadcast_entries,
            caps1_capsman_enabled: capsWifi.data.capsman.enabled,
            mtu_blackhole_detected: d360.data.mtu_blackhole_detected,
          };
        } finally {
          await corpClient.close();
          await corpBundle.close();
        }
      }
    );

    await suite.test(
      'RBAC, Compact & Signed Baseline',
      'Scenario 38: HTTP RBAC scoped tokens (viewer/noc-l1 vs admin), compact query & Ed25519 signed baseline tamper block',
      async () => {
        // 1) Compact query mode on primaryRoId
        const { bundle: qBundle, client: qClient } = await connectInMemory(
          loadFleetInventory(parseRuntimeEnv(labEnv, { readOnly: true }), labEnv)
        );
        try {
          const compactRes = await callTool(qClient, 'mikrotik_query_readonly', {
            router_id: primaryRoId,
            ros_path: 'interface',
            compact: true,
            limit: 5,
          });
          suite.assert(
            compactRes.ok && compactRes.data.compact === true && compactRes.data.items.length > 0,
            `Compact query failed: ${JSON.stringify(compactRes.data)}`
          );
        } finally {
          await qClient.close();
          await qBundle.close();
        }

        // 2) Ed25519 detached baseline signature: valid passes, tampered fails closed
        const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
        const pubkeyPath = path.join(tmpDir, 'baseline-ed25519.pub.pem');
        fs.writeFileSync(pubkeyPath, publicKey.export({ type: 'spki', format: 'pem' }), {
          mode: 0o600,
        });
        const signedEnv = { ...labEnv, MIKROTIK_BASELINE_PUBKEY_PATH: pubkeyPath };
        const signedInv = loadFleetInventory(
          parseRuntimeEnv(signedEnv, { readOnly: true }),
          signedEnv
        );
        const { bundle: sBundle, client: sClient } = await connectInMemory(signedInv);
        try {
          const snap = await callTool(sClient, 'mikrotik_diff_config', {
            router_id: primaryRoId,
            source: 'rest_snapshot',
          });
          suite.assert(snap.ok, 'snapshot capture for signed baseline failed');
          const signedBaseFile = path.join(baselinesDir, 'signed-r1.rsc');
          const snapBuf = Buffer.from(snap.data.snapshot, 'utf8');
          fs.writeFileSync(signedBaseFile, snapBuf, { mode: 0o600 });
          const sigB64 = crypto.sign(null, snapBuf, privateKey).toString('base64');
          fs.writeFileSync(`${signedBaseFile}.sig`, `${sigB64}\n`, { mode: 0o600 });

          const diffOk = await callTool(sClient, 'mikrotik_diff_config', {
            router_id: primaryRoId,
            baseline_file_path: 'signed-r1.rsc',
            source: 'rest_snapshot',
          });
          suite.assert(
            diffOk.ok && diffOk.data.has_drift === false,
            `Valid Ed25519 signed baseline failed: ${JSON.stringify(diffOk.data)}`
          );

          // Tamper with baseline file -> MUST fail closed with BASELINE_SIGNATURE_INVALID
          fs.writeFileSync(signedBaseFile, `${snap.data.snapshot}\n# tampered\n`, { mode: 0o600 });
          const diffTampered = await callTool(sClient, 'mikrotik_diff_config', {
            router_id: primaryRoId,
            baseline_file_path: 'signed-r1.rsc',
            source: 'rest_snapshot',
          });
          suite.assert(
            !diffTampered.ok && diffTampered.data?.code === 'BASELINE_SIGNATURE_INVALID',
            `Expected BASELINE_SIGNATURE_INVALID on tampered baseline, got: ${JSON.stringify(diffTampered.data)}`
          );
        } finally {
          await sClient.close();
          await sBundle.close();
        }

        // 3) Scoped RBAC HTTP tokens: viewer (noc-l1) restricted vs admin (full)
        const viewerTok = crypto.randomBytes(24).toString('hex');
        const adminTok = crypto.randomBytes(24).toString('hex');
        const tokensFile = path.join(tmpDir, 'rbac-tokens.yaml');
        fs.writeFileSync(
          tokensFile,
          stringifyYaml({
            tokens: [
              {
                principal_id: 'noc.viewer',
                token_env: 'SUITE_RBAC_VIEWER_TOK',
                role: 'viewer',
                toolset_profile: 'noc-l1',
              },
              {
                principal_id: 'sec.admin',
                token_env: 'SUITE_RBAC_ADMIN_TOK',
                role: 'admin',
                toolset_profile: 'full',
              },
            ],
          }),
          { mode: 0o600 }
        );
        const rbacEnv = {
          ...labEnv,
          MIKROTIK_ENABLE_MUTATIONS: 'true',
          MCP_HTTP_HOST: '127.0.0.1',
          MCP_HTTP_PORT: '0',
          MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
          MCP_HTTP_SCOPED_TOKENS_FILE: tokensFile,
          SUITE_RBAC_VIEWER_TOK: viewerTok,
          SUITE_RBAC_ADMIN_TOK: adminTok,
        };
        process.env.SUITE_RBAC_VIEWER_TOK = viewerTok;
        process.env.SUITE_RBAC_ADMIN_TOK = adminTok;
        const rbacInv = loadFleetInventory(parseRuntimeEnv(rbacEnv, { httpPort: 0 }), rbacEnv);
        const rbacBundle = createMikrotikRuntimeBundle(rbacInv);
        const rbacSrv = await startStatelessHttpMcpServer(rbacBundle, 0);
        try {
          const postMcp = async (tok, payload) => {
            const resp = await fetch(`http://127.0.0.1:${rbacSrv.port}/mcp`, {
              method: 'POST',
              headers: {
                authorization: `Bearer ${tok}`,
                'content-type': 'application/json',
                accept: 'application/json, text/event-stream',
              },
              body: JSON.stringify(payload),
            });
            return { status: resp.status, text: await resp.text() };
          };
          const viewerList = await postMcp(viewerTok, {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/list',
            params: {},
          });
          suite.assert(
            viewerList.status === 200 &&
              viewerList.text.includes('mikrotik_get_router_health') &&
              !viewerList.text.includes('mikrotik_plan_network_change') &&
              !viewerList.text.includes('mikrotik_run_cis_audit'),
            `viewer/noc-l1 tool list leaked restricted tools: ${viewerList.text.slice(0, 300)}`
          );

          const viewerCisDenied = await postMcp(viewerTok, {
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'mikrotik_run_cis_audit', arguments: { router_id: primaryRoId } },
          });
          suite.assert(
            viewerCisDenied.text.includes('error') || viewerCisDenied.status === 403,
            `viewer must be denied mikrotik_run_cis_audit: ${viewerCisDenied.text}`
          );

          const adminList = await postMcp(adminTok, {
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/list',
            params: {},
          });
          suite.assert(
            adminList.status === 200 &&
              adminList.text.includes('mikrotik_plan_network_change') &&
              adminList.text.includes('mikrotik_run_cis_audit'),
            'admin/full tool list missing expected tools'
          );
          return {
            compact_query_ok: true,
            ed25519_signed_baseline_ok: true,
            tamper_rejected: true,
            rbac_viewer_scoped_ok: true,
          };
        } finally {
          await rbacSrv.close();
          await rbacBundle.close();
          delete process.env.SUITE_RBAC_VIEWER_TOK;
          delete process.env.SUITE_RBAC_ADMIN_TOK;
        }
      }
    );

    // === FINAL ZERO-SECRET-LEAK INVARIANT ===
    await suite.test(
      'Zero-Leak',
      'Zero plaintext router passwords appeared in any output, error, or stderr',
      async () => {
        const leakCount = suite.scanSecretLeaks();
        suite.assert(
          leakCount === 0,
          `CRITICAL: ${leakCount} secret(s) leaked in captured output!`
        );
        return { leaked_secrets: 0 };
      }
    );

    const passed = suite.results.filter((r) => r.status === 'PASS').length;
    const failed = suite.results.filter((r) => r.status === 'FAIL').length;
    const skipped = suite.results.filter((r) => r.status === 'SKIP').length;
    console.log('\n=== LIVE CHR SUITE SUMMARY ===');
    console.log(
      JSON.stringify(
        redactSecrets({ total: suite.results.length, passed, failed, skipped }),
        null,
        2
      )
    );
    if (failed > 0) {
      process.exitCode = 1;
    }
  } finally {
    if (mockById) {
      for (const mock of mockById.values()) {
        await mock.close().catch(() => {});
      }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('SUITE FATAL:', err?.message ?? String(err));
  process.exit(1);
});
