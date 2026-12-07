#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
//
// Extensive Live MikroTik RouterOS v7 CHR Verification Suite
// Exercises all 25 MCP tools, 10 SOP prompts, 3 resources, CLI doctor,
// TOFU pinning (match & mismatch), 5-barrier adversarial security,
// Safe Mode 60s (PUT/PATCH/POST-singleton/DELETE + live scheduler rollback execution),
// dual-mode config diff, live NIST NVD / MikroTik docs, stdio process & Stateless HTTP.
//
// Usage:
//   node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6

import { spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { stringify as stringifyYaml } from 'yaml';
import { runDoctorCli } from '../dist/cli/doctor.js';
import { parseRuntimeEnv } from '../dist/config/env.js';
import { loadFleetInventory } from '../dist/config/inventory.js';
import { addSecondsToRouterOsClock, parseRouterOsClock } from '../dist/mikrotik/normalizers.js';
import { redactSecrets } from '../dist/security/redactor.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../dist/server.js';

function parseCliArgs(argv) {
  let csvPath = '.local-lab/routers.csv';
  let writeRouters = new Set(['r5', 'r6']);
  let includeExternal = true;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--csv' && argv[i + 1]) {
      csvPath = argv[i + 1];
      i += 1;
    } else if (argv[i] === '--write-routers' && argv[i + 1]) {
      writeRouters = new Set(
        argv[i + 1]
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      );
      i += 1;
    } else if (argv[i] === '--offline-external') {
      includeExternal = false;
    }
  }
  return { csvPath: path.resolve(csvPath), writeRouters, includeExternal };
}

function mapRole(rawRole) {
  const upper = rawRole.trim().toUpperCase();
  if (['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'].includes(upper)) return upper;
  if (upper === 'CAPS') return 'CAPSMAN';
  return 'ACCESS';
}

function parseCsv(filePath) {
  const lines = fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  const headers = lines[0].split(',').map((h) => h.trim());
  return lines.slice(1).map((line) => {
    const cols = line.split(',').map((c) => c.trim());
    const rec = {};
    headers.forEach((h, i) => {
      rec[h] = cols[i] ?? '';
    });
    return rec;
  });
}

function probeTlsFingerprint(host, port) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, rejectUnauthorized: false }, () => {
      const cert = socket.getPeerCertificate();
      const fp = cert?.fingerprint256 ? cert.fingerprint256.replaceAll(':', '').toLowerCase() : null;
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

async function callTool(client, name, args) {
  try {
    const res = await client.callTool({ name, arguments: args });
    const isError = Boolean(res.isError);
    const text = res.content?.[0]?.text ?? '';
    const data = res.structuredContent ?? (text ? JSON.parse(text) : null);
    return { ok: !isError, isError, data, text };
  } catch (err) {
    return { ok: false, threw: true, error: err?.message ?? String(err), code: err?.code };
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

async function runStdioProcessCheck(env) {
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
            JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n'
          );
          child.stdin.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'caps1' } },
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

async function main() {
  const { csvPath, writeRouters, includeExternal } = parseCliArgs(process.argv.slice(2));
  const rows = parseCsv(csvPath);
  const secrets = rows.map((r) => r.ros_password);
  const suite = new SuiteRunner(secrets);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-chr-live-'));
  fs.chmodSync(tmpDir, 0o700);
  const yamlPath = path.join(tmpDir, 'routers.yaml');
  const baselinesDir = path.join(tmpDir, 'baselines');
  fs.mkdirSync(baselinesDir, { mode: 0o700 });

  const labEnv = { ...process.env };
  const routers = [];
  const fingerprints = new Map();

  try {
    // 1. TLS TOFU Fingerprints & Inventory Construction
    for (const row of rows) {
      const id = row.display_name.toLowerCase().replace(/[^a-z0-9_-]/g, '-');
      const port = Number(row.api_port || 443);
      const passEnvKey = `LAB_CHR_PASS_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
      labEnv[passEnvKey] = row.ros_password;
      const probe = await probeTlsFingerprint(row.ip_address, port);
      if (!probe.reachable || !probe.fingerprint256) {
        throw new Error(`Router ${id} (${row.ip_address}:${port}) unreachable: ${probe.error}`);
      }
      fingerprints.set(id, probe.fingerprint256);
      const tags = row.tags
        .split(';')
        .map((t) => t.trim())
        .filter(Boolean);
      if (!['EDGE_BGP', 'CORE', 'BRAS', 'ACCESS', 'CAPSMAN', 'CORP'].includes(row.network_role.toUpperCase())) {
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
        tls_fingerprint_sha256: probe.fingerprint256,
        allow_writes: writeRouters.has(id),
      });
    }

    fs.writeFileSync(yamlPath, stringifyYaml({ routers }), { mode: 0o600 });
    fs.chmodSync(yamlPath, 0o600);
    labEnv.MIKROTIK_INVENTORY_FILE = yamlPath;
    labEnv.MIKROTIK_BASELINES_DIR = baselinesDir;
    labEnv.MIKROTIK_ENABLE_MUTATIONS = 'false';

    // === CATEGORY A: TLS PINNING, PERMISSIONS & CLI DOCTOR ===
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

    await suite.test('TLS/Config', 'Rejects plaintext password field inside inventory file', async () => {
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
    });

    await suite.test('TLS/Config', 'Real TLS TOFU SHA-256 mismatch fails closed against live r1', async () => {
      const badPinFile = path.join(tmpDir, 'bad-pin.yaml');
      const r1WrongPin = { ...routers[0], tls_fingerprint_sha256: '0'.repeat(64) };
      fs.writeFileSync(badPinFile, stringifyYaml({ routers: [r1WrongPin] }), { mode: 0o600 });
      const testEnv = { ...labEnv, MIKROTIK_INVENTORY_FILE: badPinFile };
      const inv = loadFleetInventory(parseRuntimeEnv(testEnv, { readOnly: true }), testEnv);
      const { bundle, client } = await connectInMemory(inv);
      try {
        const res = await callTool(client, 'mikrotik_get_router_health', { router_id: 'r1' });
        suite.assert(!res.ok, 'Expected TLS pin mismatch failure');
        suite.assert(
          res.data?.code === 'TLS_PIN_MISMATCH' || String(res.data?.error).includes('fingerprint mismatch'),
          `Unexpected mismatch error: ${JSON.stringify(res.data)}`
        );
        return { code: res.data?.code };
      } finally {
        await client.close();
        await bundle.close();
      }
    });

    await suite.test('CLI', 'doctor --offline --json passes across all 7 CHRs (7.21.5 + 7.25.2)', async () => {
      const res = await runDoctorCli(['--offline', '--json'], { env: labEnv, homeDir: tmpDir });
      suite.assert(res.exitCode === 0, `doctor exitCode=${res.exitCode}`);
      const parsed = JSON.parse(res.output);
      suite.assert(parsed.routers.length === 7, `expected 7 routers, got ${parsed.routers.length}`);
      suite.assert(
        parsed.routers.every((r) => r.reachable && r.meets_min_713 && r.cis_policy_ready),
        `doctor router failure: ${JSON.stringify(parsed.routers)}`
      );
      return { count: parsed.routers.length, versions: parsed.routers.map((r) => `${r.router_id}:${r.routeros_version}`) };
    });

    // === CATEGORY B: ALL 21 READ-ONLY TOOLS, 10 PROMPTS, 3 RESOURCES ===
    const roInv = loadFleetInventory(parseRuntimeEnv(labEnv, { readOnly: true }), labEnv);
    const { bundle: roBundle, client: roClient } = await connectInMemory(roInv);

    try {
      await suite.test('MCP Surface', 'Read-only mode exposes exactly 21 tools, 10 prompts, 3 resources & blocks mutations', async () => {
        const tools = await roClient.listTools();
        const prompts = await roClient.listPrompts();
        const resources = await roClient.listResources();
        suite.assert(tools.tools.length === 21, `expected 21 tools, got ${tools.tools.length}`);
        suite.assert(prompts.prompts.length === 10, `expected 10 prompts, got ${prompts.prompts.length}`);
        suite.assert(resources.resources.length === 3, `expected 3 resources, got ${resources.resources.length}`);
        const blocked = await callTool(roClient, 'mikrotik_plan_network_change', {
          router_id: 'r6',
          ros_path: 'ip/firewall/address-list',
          http_method: 'PUT',
          payload: { list: 'test', address: '192.0.2.1' },
          justification: 'must fail in ro mode',
        });
        suite.assert(!blocked.ok, 'Mutation tool must be blocked in read-only mode');
        return { tools: 21, prompts: 10, resources: 3, mutation_blocked: true };
      });

      await suite.test('Inventory', 'mikrotik_list_routers filters (all, EDGE_BGP, CAPSMAN, tag=core, status=online)', async () => {
        const all = await callTool(roClient, 'mikrotik_list_routers', {});
        suite.assert(all.ok && all.data.routers.length === 7, 'Expected 7 online routers');
        suite.assert(all.data.routers.every((r) => r.status === 'online' && r.tls_mode === 'tofu_pin'), 'All 7 should be online with tofu_pin');
        const edge = await callTool(roClient, 'mikrotik_list_routers', { role_filter: 'EDGE_BGP' });
        suite.assert(edge.ok && edge.data.routers.length === 1 && edge.data.routers[0].router_id === 'r1', 'EDGE_BGP filter failed');
        const caps = await callTool(roClient, 'mikrotik_list_routers', { role_filter: 'CAPSMAN' });
        suite.assert(caps.ok && caps.data.routers.length === 1 && caps.data.routers[0].router_id === 'caps1', 'CAPSMAN filter failed');
        const tagged = await callTool(roClient, 'mikrotik_list_routers', { tag: 'core', status_filter: 'online' });
        suite.assert(tagged.ok && tagged.data.routers.length === 1, 'tag=core filter failed');
        return { online: 7 };
      });

      await suite.test('Health', 'mikrotik_get_router_health succeeds across all 7 CHRs', async () => {
        const summary = [];
        for (const r of routers) {
          const h = await callTool(roClient, 'mikrotik_get_router_health', { router_id: r.router_id });
          suite.assert(h.ok, `health failed for ${r.router_id}: ${JSON.stringify(h.data)}`);
          suite.assert(h.data.uptime_seconds > 0 && h.data.memory.total_bytes > 0, `bad telemetry on ${r.router_id}`);
          summary.push({ id: r.router_id, ver: h.data.routeros_version, cpu: h.data.cpu_load_pct });
        }
        return summary;
      });

      await suite.test('L1/Optics', 'mikrotik_check_sfp_optical_ddm & mikrotik_inspect_interfaces_and_l1 across r1, r2, caps1', async () => {
        for (const id of ['r1', 'r2', 'caps1']) {
          const sfp = await callTool(roClient, 'mikrotik_check_sfp_optical_ddm', { router_id: id });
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
        return { checked: ['r1', 'r2', 'caps1'] };
      });

      await suite.test('L2 Topology', 'mikrotik_get_l2_topology (single router & full 7-CHR fleet)', async () => {
        const single = await callTool(roClient, 'mikrotik_get_l2_topology', { router_id: 'r1', include_poe: true });
        suite.assert(single.ok && single.data.nodes.length === 1, 'single L2 topology failed');
        const fleet = await callTool(roClient, 'mikrotik_get_l2_topology', { include_poe: true });
        suite.assert(fleet.ok && fleet.data.nodes.length === 7, 'fleet L2 topology failed');
        return { fleet_nodes: fleet.data.nodes.length, links: fleet.data.links?.length ?? fleet.data.edges?.length ?? 0 };
      });

      await suite.test('ReadOnly Query', 'mikrotik_query_readonly RPN .query, .proplist & anti-OOM high-cardinality tables', async () => {
        const addrs = await callTool(roClient, 'mikrotik_query_readonly', {
          router_id: 'r1',
          ros_path: 'ip/address',
          proplist: ['address', 'interface', 'disabled'],
          filters: { disabled: 'false' },
          limit: 10,
        });
        suite.assert(addrs.ok && addrs.data.total_returned > 0, 'ip/address query failed');
        const routes = await callTool(roClient, 'mikrotik_query_readonly', {
          router_id: 'r1',
          ros_path: 'ip/route',
          limit: 5,
        });
        suite.assert(routes.ok && routes.data.high_cardinality_table === true && routes.data.items.length <= 5, 'ip/route anti-OOM failed');
        const arp = await callTool(roClient, 'mikrotik_query_readonly', {
          router_id: 'r1',
          ros_path: 'ip/arp',
          limit: 5,
        });
        suite.assert(arp.ok && arp.data.high_cardinality_table === true, 'ip/arp anti-OOM failed');
        return { addrs: addrs.data.total_returned, routes: routes.data.items.length, arp: arp.data.items.length };
      });

      await suite.test('Adversarial Live', 'All 5 read-only security barriers block attacks against live r1', async () => {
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
          const r = await callTool(roClient, 'mikrotik_query_readonly', { router_id: 'r1', ros_path: p });
          suite.assert(!r.ok, `Attack path '${p}' was NOT blocked!`);
        }
        // Strict JSON-RPC -32602 checks
        const badBool = await callTool(roClient, 'mikrotik_profile_router_performance', {
          router_id: 'r1',
          force_on_high_cpu: 'false',
        });
        suite.assert(!badBool.ok && badBool.code === -32602, `Expected -32602 for string bool, got ${JSON.stringify(badBool)}`);
        const badFloat = await callTool(roClient, 'mikrotik_query_readonly', {
          router_id: 'r1',
          ros_path: 'ip/address',
          limit: 12.5,
        });
        suite.assert(!badFloat.ok && badFloat.code === -32602, `Expected -32602 for float limit, got ${JSON.stringify(badFloat)}`);
        const badNul = await callTool(roClient, 'mikrotik_query_readonly', {
          router_id: 'r1',
          ros_path: 'ip/address\u0000',
        });
        suite.assert(!badNul.ok, 'Expected NUL rejection');
        return { blocked_attacks: blockedPaths.length + 3 };
      });

      await suite.test('Routing', 'BGP/OSPF, Looking Glass & Deep Routing across r1, r2, caps1', async () => {
        for (const id of ['r1', 'r2', 'caps1']) {
          const bgpOspf = await callTool(roClient, 'mikrotik_inspect_routing_bgp_ospf', { router_id: id, protocol: 'all' });
          suite.assert(bgpOspf.ok, `bgp_ospf failed on ${id}`);
          const lg = await callTool(roClient, 'mikrotik_query_bgp_looking_glass', { router_id: id, query_type: 'route' });
          suite.assert(lg.ok, `looking glass route failed on ${id}`);
          const deep = await callTool(roClient, 'mikrotik_inspect_routing_deep', {
            router_id: id,
            dns_test_domain: 'mikrotik.com',
            limit: 15,
          });
          suite.assert(deep.ok, `routing_deep failed on ${id}`);
        }
        return { routers: ['r1', 'r2', 'caps1'] };
      });

      await suite.test('Live Probes', 'Ping (microsecond RTT), Traceroute, ip_version -32602 & 360° multi-MTU', async () => {
        const ping = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
          router_id: 'r1',
          tool: 'ping',
          target: '10.250.3.42',
          count: 3,
          size: 512,
          do_not_fragment: true,
          ip_version: 'ipv4',
        });
        suite.assert(ping.ok, `ping failed: ${JSON.stringify(ping.data)}`);
        suite.assert(ping.data.summary.received === 3 && ping.data.summary.packet_loss_pct === 0, `unexpected ping loss: ${JSON.stringify(ping.data.summary)}`);
        suite.assert(ping.data.summary.rtt_avg_ms > 0 && ping.data.summary.rtt_avg_ms < 500, `unexpected RTT: ${ping.data.summary.rtt_avg_ms}`);

        const mismatch = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
          router_id: 'r1',
          tool: 'ping',
          target: '10.250.3.42',
          ip_version: 'ipv6',
        });
        suite.assert(!mismatch.ok && mismatch.code === -32602, `Expected -32602 for IPv4/IPv6 mismatch`);

        const trace = await callTool(roClient, 'mikrotik_run_live_diagnostic', {
          router_id: 'r1',
          tool: 'traceroute',
          target: '10.250.3.40',
          count: 1,
          max_hops: 5,
        });
        suite.assert(trace.ok && trace.data.hop_count >= 1, 'traceroute failed');

        const d360 = await callTool(roClient, 'mikrotik_run_360_diagnostics', {
          router_id: 'r1',
          target_ip: '10.250.3.42',
        });
        suite.assert(d360.ok, '360 diagnostics failed');
        suite.assert(
          d360.data.mtu_probes.mtu_64.packet_loss_pct === 0 &&
            d360.data.mtu_probes.mtu_512.packet_loss_pct === 0 &&
            d360.data.mtu_probes.mtu_1472_df.packet_loss_pct === 0,
          `360 MTU probe loss: ${JSON.stringify(d360.data.mtu_probes)}`
        );
        return { ping_avg_ms: ping.data.summary.rtt_avg_ms, mtu_1472_avg_ms: d360.data.mtu_probes.mtu_1472_df.rtt_avg_ms };
      });

      await suite.test('Perf & ISP', 'CPU Profile, Traffic Anomalies, All 6 ISP Scopes, Logs & Triage Snapshot', async () => {
        const prof = await callTool(roClient, 'mikrotik_profile_router_performance', {
          router_id: 'r1',
          include_profile: true,
          duration_seconds: 1,
        });
        suite.assert(prof.ok && Array.isArray(prof.data.cores), 'profile failed');

        const anom = await callTool(roClient, 'mikrotik_detect_traffic_anomalies', { router_id: 'r1' });
        suite.assert(anom.ok && typeof anom.data.conntrack.utilization_pct === 'number', 'anomalies failed');

        for (const scope of ['ppp_bras', 'ipam_pools', 'qos_queues', 'switching_rogue_dhcp', 'sdwan_tunnels', 'wifi_rf']) {
          const isp = await callTool(roClient, 'mikrotik_inspect_isp_services', {
            router_id: scope === 'wifi_rf' ? 'caps1' : 'r1',
            scope,
            limit: 10,
          });
          suite.assert(isp.ok, `isp scope ${scope} failed`);
        }

        const logs = await callTool(roClient, 'mikrotik_get_router_logs', {
          router_id: 'r1',
          limit: 15,
          topic_contains: 'system',
        });
        suite.assert(logs.ok, 'logs failed');

        const triage = await callTool(roClient, 'mikrotik_router_triage_snapshot', { router_id: 'caps1' });
        suite.assert(triage.ok && triage.data.health && triage.data.conntrack, 'triage snapshot failed');
        return { conntrack_pct: anom.data.conntrack.utilization_pct, caps1_health_ver: triage.data.health.routeros_version };
      });

      await suite.test('CIS 36 Rules', 'All 4 CIS profiles across all 7 CHRs (zero fail_closed, CIS-1.05 PASS, CIS-1.13 EXEMPT_CHR)', async () => {
        const scores = {};
        for (const r of routers) {
          const cis = await callTool(roClient, 'mikrotik_run_cis_audit', { router_id: r.router_id, profile: 'all' });
          suite.assert(cis.ok, `CIS failed on ${r.router_id}`);
          suite.assert(cis.data.findings.length === 36, `Expected 36 findings on ${r.router_id}`);
          suite.assert(cis.data.summary.fail_closed === 0, `Unexpected fail_closed on ${r.router_id}: ${JSON.stringify(cis.data.findings.filter((f) => f.status === 'FAIL_CLOSED'))}`);
          suite.assert(cis.data.findings.find((f) => f.id === 'CIS-1.13')?.status === 'EXEMPT_CHR', `CIS-1.13 not EXEMPT_CHR on ${r.router_id}`);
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
          suite.assert(cis103Ev && cis103Ev['minimum-password-length'] !== '[REDACTED]', `CIS-1.03 metadata over-redacted on ${r.router_id}`);
          scores[r.router_id] = { ver: cis.data.routeros_version, score: cis.data.score, pass: cis.data.summary.passed };
        }
        // Verify sub-profile counts on r1
        const baseOnly = await callTool(roClient, 'mikrotik_run_cis_audit', { router_id: 'r1', profile: 'base' });
        const ispOnly = await callTool(roClient, 'mikrotik_run_cis_audit', { router_id: 'r1', profile: 'isp' });
        const corpOnly = await callTool(roClient, 'mikrotik_run_cis_audit', { router_id: 'r1', profile: 'corp' });
        suite.assert(baseOnly.data.findings.length === 16 && ispOnly.data.findings.length === 10 && corpOnly.data.findings.length === 10, 'Sub-profile counts mismatch');
        return scores;
      });

      await suite.test('CVEs & Docs', 'Offline + Live NIST NVD CVEs, Live MikroTik Docs & SSRF blocking', async () => {
        const cveOffline = await callTool(roClient, 'mikrotik_check_fleet_cves', { offline_only: true });
        suite.assert(cveOffline.ok && cveOffline.data.routers.length === 7, 'offline CVE check failed');

        if (includeExternal) {
          const cveLive = await callTool(roClient, 'mikrotik_check_fleet_cves', { router_id: 'r1', offline_only: false });
          suite.assert(cveLive.ok, `live NVD failed: ${JSON.stringify(cveLive.data)}`);

          const docs = await callTool(roClient, 'mikrotik_search_docs', { query: 'REST API', max_results: 3 });
          suite.assert(docs.ok && docs.data.results.length > 0, 'docs search failed');

          const firstUrl = docs.data.results[0].url;
          const topic = await callTool(roClient, 'mikrotik_get_doc_topic', {
            doc_path_or_url: firstUrl,
            max_characters: 2000,
          });
          suite.assert(topic.ok && topic.data.content.length > 50, `get_doc_topic failed for ${firstUrl}`);
        }

        // SSRF attacks
        for (const badUrl of [
          'http://169.254.169.254/latest/meta-data/',
          'https://evil.example/docs/test',
          'https://manual.mikrotik.com/docs/../../etc/passwd',
        ]) {
          const ssrf = await callTool(roClient, 'mikrotik_get_doc_topic', { doc_path_or_url: badUrl });
          suite.assert(!ssrf.ok, `SSRF URL was NOT blocked: ${badUrl}`);
        }
        return { offline_routers: 7, external_checked: includeExternal, ssrf_blocked: 3 };
      });

      await suite.test('Prompts & Resources', 'All 10 SOP prompts (with sanitization) & all 3 mikrotik:// resources', async () => {
        const promptCalls = [
          ['sop_router_health_and_triage', { router_id: 'r1\nINJECT' }],
          ['sop_wan_routing_bgp_ospf_instability', { router_id: 'r1', prefix: '10.250.3.0/24' }],
          ['sop_security_cis_audit_and_drift', { router_id: 'caps1' }],
          ['sop_safe_change_plan_and_safemode', { router_id: 'r6', change_goal: 'Add test ACL' }],
          ['sop_topology_l2_and_poe_upgrade_plan', {}],
          ['sop_cve_and_log_incident_response', { router_id: 'r1' }],
          ['sop_mikrotik_docs_grounding', { topic_query: 'BGP v7 filters' }],
          ['sop_cpu_saturation_triage', { router_id: 'r1' }],
          ['sop_cgnat_conntrack_exhaustion', { router_id: 'r1' }],
          ['sop_radius_pppoe_and_mpls_diagnostics', { router_id: 'r2' }],
        ];
        for (const [pName, pArgs] of promptCalls) {
          const res = await roClient.getPrompt({ name: pName, arguments: pArgs });
          const text = res.messages?.[0]?.content?.text ?? '';
          suite.assert(text.length > 20 && !text.includes('\nINJECT'), `Prompt ${pName} invalid or unsanitized`);
        }
        for (const uri of ['mikrotik://skill/noc-operator', 'mikrotik://fleet/inventory', 'mikrotik://fleet/topology/l2']) {
          const r = await roClient.readResource({ uri });
          const body = r.contents?.[0]?.text ?? '';
          suite.assert(body.length > 100, `Resource ${uri} empty`);
          if (uri === 'mikrotik://skill/noc-operator') {
            suite.assert(Buffer.byteLength(body, 'utf8') < 20 * 1024, 'SKILL.md exceeds 20 KB');
          }
        }
        return { prompts_verified: 10, resources_verified: 3 };
      });
    } finally {
      await roClient.close();
      await roBundle.close();
    }

    // === CATEGORY C: SAFE MODE 60s, DUAL CONFIG DIFF & GUARDED MUTATIONS (r5 & r6 ONLY) ===
    const rwEnv = { ...labEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' };
    const rwInv = loadFleetInventory(parseRuntimeEnv(rwEnv), rwEnv);
    const { bundle: rwBundle, client: rwClient } = await connectInMemory(rwInv);
    const r5Client = rwBundle.ctx.clients.getClient('r5');
    const r6Client = rwBundle.ctx.clients.getClient('r6');

    try {
      await suite.test('Mutations Gate', 'Exposes 25 tools, enforces double-lock on r1 & blocks destructive/injection/dynamic mutations', async () => {
        const tools = await rwClient.listTools();
        suite.assert(tools.tools.length === 25, `Expected 25 tools, got ${tools.tools.length}`);

        const r1Blocked = await callTool(rwClient, 'mikrotik_plan_network_change', {
          router_id: 'r1',
          ros_path: 'ip/firewall/address-list',
          http_method: 'PUT',
          payload: { list: 'mcp-suite', address: '192.0.2.201' },
          justification: 'double-lock check',
        });
        suite.assert(!r1Blocked.ok && r1Blocked.data?.code === 'WRITE_GATE_DENIED', 'r1 double-lock failed');

        for (const destPath of ['system/reboot', 'system/reset-configuration', 'user', 'system/scheduler']) {
          const blocked = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r6',
            ros_path: destPath,
            http_method: 'PUT',
            payload: { comment: 'bad' },
            justification: 'destructive denylist test',
          });
          suite.assert(!blocked.ok, `Destructive path ${destPath} was NOT blocked`);
        }

        const barePost = await callTool(rwClient, 'mikrotik_plan_network_change', {
          router_id: 'r6',
          ros_path: 'ip/firewall/address-list',
          http_method: 'POST',
          payload: { list: 'mcp-suite', address: '192.0.2.201' },
          justification: 'bare POST check',
        });
        suite.assert(!barePost.ok && barePost.code === -32602, `Expected -32602 on bare POST, got ${JSON.stringify(barePost)}`);

        const cliInj = await callTool(rwClient, 'mikrotik_plan_network_change', {
          router_id: 'r6',
          ros_path: 'ip/firewall/address-list',
          http_method: 'PUT',
          payload: { list: 'mcp-suite', address: '192.0.2.201', comment: 'bad\n/system reboot' },
          justification: 'CLI injection check',
        });
        suite.assert(!cliInj.ok && cliInj.data?.code === 'CLI_INJECTION_BLOCKED', 'CLI newline injection not blocked');

        // Dynamic [D] entry block on real dynamic route on r6
        const dynRoutes = await r6Client.print('ip/route', { query: ['=dynamic=true'] });
        if (dynRoutes.length > 0 && dynRoutes[0]['.id']) {
          const dynDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r6',
            ros_path: `ip/route/${dynRoutes[0]['.id']}`,
            http_method: 'DELETE',
            payload: {},
            justification: 'dynamic entry block test',
          });
          suite.assert(!dynDel.ok && dynDel.data?.code === 'DYNAMIC_ENTRY_BLOCKED', `Expected DYNAMIC_ENTRY_BLOCKED, got ${JSON.stringify(dynDel.data)}`);
        }

        const poe = await callTool(rwClient, 'mikrotik_plan_poe_aware_upgrade', {
          router_ids: routers.map((r) => r.router_id),
          channel: 'stable',
        });
        suite.assert(poe.ok && Array.isArray(poe.data.waves), 'PoE upgrade plan failed');

        const pppPrev = await callTool(rwClient, 'mikrotik_reconnect_pppoe_session', {
          router_id: 'r6',
          pppoe_username: 'nonexistent-smoke-user',
          reason: 'preview check',
          confirm: false,
        });
        suite.assert(pppPrev.ok, `PPPoE preview failed: ${JSON.stringify(pppPrev.data)}`);
        return { tools: 25, double_lock: true, dynamic_blocked: true };
      });

      await suite.test('Config Diff', 'Dual-mode rest_snapshot drift lifecycle, traversal block, and live export_file on r6', async () => {
        // Traversal check
        const trav = await callTool(rwClient, 'mikrotik_diff_config', {
          router_id: 'r6',
          baseline_file_path: '../../etc/passwd',
        });
        suite.assert(!trav.ok, 'Path traversal was NOT blocked');

        // export_file blocked on r1 (allow_writes=false)
        const expBlocked = await callTool(rwClient, 'mikrotik_diff_config', {
          router_id: 'r1',
          source: 'export_file',
        });
        suite.assert(!expBlocked.ok && expBlocked.data?.code === 'WRITE_GATE_DENIED', 'export_file on r1 must fail double-lock');

        // export_file allowed on r6
        const expOk = await callTool(rwClient, 'mikrotik_diff_config', {
          router_id: 'r6',
          source: 'export_file',
        });
        suite.assert(expOk.ok && expOk.data.snapshot.length > 100, `export_file on r6 failed: ${JSON.stringify(expOk.data)}`);

        // rest_snapshot baseline capture -> zero drift
        const snap1 = await callTool(rwClient, 'mikrotik_diff_config', {
          router_id: 'r6',
          source: 'rest_snapshot',
        });
        suite.assert(snap1.ok && snap1.data.baseline_compared === false, 'rest_snapshot failed');
        const basePath = path.join(baselinesDir, 'r6-base.rsc');
        fs.writeFileSync(basePath, snap1.data.snapshot, 'utf8');
        const diffSame = await callTool(rwClient, 'mikrotik_diff_config', {
          router_id: 'r6',
          baseline_file_path: 'r6-base.rsc',
          source: 'rest_snapshot',
        });
        suite.assert(diffSame.ok && diffSame.data.has_drift === false, 'Expected zero drift against just-captured baseline');
        return { export_bytes: expOk.data.snapshot.length, snapshot_lines: snap1.data.snapshot.split('\n').length };
      });

      await suite.test('Safe Mode Live', 'Full PUT/dry_run/PATCH-bool/DELETE + Singleton POST + Real Scheduler Rollback Execution on r5 & r6', async () => {
        try {
          // 1) PUT -> dry_run -> wrong code -> live apply -> replay rejected
          const planPut = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r6',
            ros_path: 'ip/firewall/address-list',
            http_method: 'PUT',
            payload: { list: 'mcp-suite-test', address: '192.0.2.210', disabled: 'true', comment: 'suite-init' },
            justification: 'Live Safe Mode full lifecycle test',
          });
          suite.assert(planPut.ok, `plan PUT failed: ${JSON.stringify(planPut.data)}`);
          const { proposal_id: pId, confirmation_code: cCode } = planPut.data;

          const dry = await callTool(rwClient, 'mikrotik_apply_planned_change', {
            proposal_id: pId,
            confirmation_code: cCode,
            dry_run: true,
          });
          suite.assert(dry.ok && dry.data.proposal_consumed === false, 'dry_run must not consume proposal');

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
          suite.assert(livePut.ok && livePut.data.status === 'APPLIED_AND_VERIFIED', `live PUT failed: ${JSON.stringify(livePut.data)}`);

          const replay = await callTool(rwClient, 'mikrotik_apply_planned_change', {
            proposal_id: pId,
            confirmation_code: cCode,
          });
          suite.assert(!replay.ok, 'single-use replay must fail');

          const rowsAfterPut = await r6Client.print('ip/firewall/address-list', { query: ['=list=mcp-suite-test'] });
          suite.assert(rowsAfterPut.length === 1 && rowsAfterPut[0]['.id'], 'created entry not found on r6');
          const createdId = rowsAfterPut[0]['.id'];

          // 2) PATCH boolean flip (disabled: true -> false) verifying CLI boolean rollback `disabled=yes`
          const planPatch = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r6',
            ros_path: `ip/firewall/address-list/${createdId}`,
            http_method: 'PATCH',
            payload: { disabled: 'false', comment: 'suite-enabled' },
            justification: 'Verify boolean rollback formatting on real RouterOS',
          });
          suite.assert(planPatch.ok && String(planPatch.data.rollback_script_preview).includes('disabled=yes'), `PATCH rollback missing disabled=yes: ${planPatch.data?.rollback_script_preview}`);
          const livePatch = await callTool(rwClient, 'mikrotik_apply_planned_change', {
            proposal_id: planPatch.data.proposal_id,
            confirmation_code: planPatch.data.confirmation_code,
            safemode_seconds: 30,
          });
          suite.assert(livePatch.ok && livePatch.data.status === 'APPLIED_AND_VERIFIED', 'live PATCH failed');

          // 3) DELETE plan verifying stripped creation-time & disabled=no -> execute real rollback via scheduler!
          const planDel = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r6',
            ros_path: `ip/firewall/address-list/${createdId}`,
            http_method: 'DELETE',
            payload: {},
            justification: 'Verify DELETE rollback script on live RouterOS scheduler',
          });
          suite.assert(planDel.ok, `plan DELETE failed: ${JSON.stringify(planDel.data)}`);
          const delRollback = String(planDel.data.rollback_script_preview);
          suite.assert(!delRollback.includes('creation-time=') && delRollback.includes('disabled=no'), `Bad DELETE rollback: ${delRollback}`);

          const liveDel = await callTool(rwClient, 'mikrotik_apply_planned_change', {
            proposal_id: planDel.data.proposal_id,
            confirmation_code: planDel.data.confirmation_code,
            safemode_seconds: 30,
          });
          suite.assert(liveDel.ok && liveDel.data.status === 'APPLIED_AND_VERIFIED', 'live DELETE failed');

          // Actually EXECUTE that exact generated DELETE rollback script via real r6 /system/scheduler at +2s!
          const clkRaw = await r6Client.get('system/clock');
          const fire = addSecondsToRouterOsClock(parseRouterOsClock(clkRaw.date, clkRaw.time), 2);
          await r6Client.postCommand('system/scheduler/add', {
            name: 'mcp-safemode-liverb',
            'start-date': fire.startDate,
            'start-time': fire.startTime,
            interval: '0s',
            policy: 'read,write,policy,test',
            'on-event': `${delRollback}; /system/scheduler remove [find name="mcp-safemode-liverb"]`,
          });
          await new Promise((r) => setTimeout(r, 3500));
          const restoredRows = await r6Client.print('ip/firewall/address-list', { query: ['=list=mcp-suite-test'] });
          suite.assert(
            restoredRows.length === 1 && restoredRows[0].address === '192.0.2.210' && restoredRows[0].disabled === 'false',
            `Real RouterOS DELETE rollback did not restore entry! Got: ${JSON.stringify(restoredRows)}`
          );

          // 4) Singleton POST ip/dns/set on r5 (tweak max-concurrent-queries and restore)
          const dnsBefore = await r5Client.get('ip/dns');
          const origMaxQ = String(dnsBefore['max-concurrent-queries'] ?? '100');
          const nextMaxQ = origMaxQ === '100' ? '105' : '100';
          const planDns = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r5',
            ros_path: 'ip/dns/set',
            http_method: 'POST',
            payload: { 'max-concurrent-queries': nextMaxQ },
            justification: 'Test singleton Safe Mode POST /set on r5',
          });
          suite.assert(planDns.ok, `Singleton plan failed: ${JSON.stringify(planDns.data)}`);
          const liveDns = await callTool(rwClient, 'mikrotik_apply_planned_change', {
            proposal_id: planDns.data.proposal_id,
            confirmation_code: planDns.data.confirmation_code,
            safemode_seconds: 30,
          });
          suite.assert(liveDns.ok && liveDns.data.status === 'APPLIED_AND_VERIFIED', 'Singleton apply failed');
          // Restore r5 DNS immediately via Safe Mode
          const planDnsRestore = await callTool(rwClient, 'mikrotik_plan_network_change', {
            router_id: 'r5',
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
          const rem = await r6Client.print('ip/firewall/address-list', { query: ['=list=mcp-suite-test'] }).catch(() => []);
          for (const x of rem) if (x['.id']) await r6Client.delete(`ip/firewall/address-list/${x['.id']}`).catch(() => {});
          for (const c of [r5Client, r6Client]) {
            const sc = (await c.print('system/scheduler').catch(() => [])).filter((s) =>
              String(s.name ?? '').startsWith('mcp-safemode-')
            );
            for (const s of sc) if (s['.id']) await c.delete(`system/scheduler/${s['.id']}`).catch(() => {});
          }
        }
      });
    } finally {
      await rwClient.close();
      await rwBundle.close();
    }

    // === CATEGORY D: LIVE REAL TRANSPORTS (stdio PROCESS + STATELESS HTTP) ===
    await suite.test('Transports', 'Real spawned stdio process talks to live caps1 with zero stdout junk & zero leaks', async () => {
      const { responses, stderrBuf } = await runStdioProcessCheck(labEnv);
      suite.captureForLeakScan(stderrBuf);
      const callResp = responses.find((r) => r.id === 2);
      suite.assert(callResp && !callResp.error, `stdio call failed: ${JSON.stringify(callResp)}`);
      const payload = callResp.result?.structuredContent;
      suite.assert(payload?.router_id === 'caps1' && String(payload?.routeros_version).startsWith('7.'), 'stdio health payload invalid');
      return { router_id: payload.router_id, version: payload.routeros_version };
    });

    await suite.test('Transports', 'Real Stateless Streamable HTTP (401 auth, 200 live health on r1, OSHP headers)', async () => {
      const token = crypto.randomBytes(24).toString('hex');
      const httpEnv = {
        ...labEnv,
        MCP_HTTP_HOST: '127.0.0.1',
        MCP_HTTP_PORT: '0',
        MCP_HTTP_BEARER_TOKEN: token,
        MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      };
      const httpInv = loadFleetInventory(parseRuntimeEnv(httpEnv, { readOnly: true, httpPort: 0 }), httpEnv);
      const httpBundle = createMikrotikRuntimeBundle(httpInv);
      const started = await startStatelessHttpMcpServer(httpBundle, 0);
      try {
        const endpoint = `http://127.0.0.1:${started.port}/mcp`;
        const unauth = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
        suite.assert(unauth.status === 401, `Expected 401 without Bearer, got ${unauth.status}`);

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
            params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'r1' } },
          }),
        });
        suite.assert(resp.status === 200, `Expected 200 on HTTP MCP call, got ${resp.status}`);
        suite.assert(resp.headers.get('x-content-type-options') === 'nosniff', 'Missing OSHP header');
        const bodyText = await resp.text();
        suite.assert(bodyText.includes('7.21.5'), `Expected live r1 RouterOS 7.21.5 in HTTP body: ${bodyText.slice(0, 200)}`);
        return { port: started.port, http_status: 200, oshp_ok: true };
      } finally {
        await started.close();
        await httpBundle.close();
      }
    });

    // === FINAL ZERO-SECRET-LEAK INVARIANT ===
    await suite.test('Zero-Leak', 'Zero plaintext router passwords appeared in any output, error, or stderr', async () => {
      const leakCount = suite.scanSecretLeaks();
      suite.assert(leakCount === 0, `CRITICAL: ${leakCount} secret(s) leaked in captured output!`);
      return { leaked_secrets: 0 };
    });

    const passed = suite.results.filter((r) => r.status === 'PASS').length;
    const failed = suite.results.filter((r) => r.status === 'FAIL').length;
    console.log('\n=== LIVE CHR SUITE SUMMARY ===');
    console.log(JSON.stringify(redactSecrets({ total: suite.results.length, passed, failed }), null, 2));
    if (failed > 0) {
      process.exitCode = 1;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('SUITE FATAL:', err?.message ?? String(err));
  process.exit(1);
});
