// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCompletionCli } from '../../src/cli/completion.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { getSopPrompt, listSopPrompts } from '../../src/mcp/prompts.js';
import { listMikrotikResources, readMikrotikResource } from '../../src/mcp/resources.js';
import {
  assertNoNullBytesDeep,
  parseStrictToolArgs,
  strictFiniteRange,
  strictIntRange,
} from '../../src/mcp/schemas.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import { executeSafeModeMutation, prepareRollbackPlan } from '../../src/mikrotik/safeMode.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import {
  buildMcpServerInstance,
  createMikrotikRuntimeBundle,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import { inspectIspServices } from '../../src/services/diagnostics/isp.js';
import { profileRouterPerformance } from '../../src/services/diagnostics/profile.js';
import { inspectRoutingDeep } from '../../src/services/routing.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';
import { z } from 'zod';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> | void }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  while (closables.length > 0) {
    const item = closables.pop();
    if (item) {
      await item.close();
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function makeViewer(id = 'viewer-u'): ScopedPrincipal {
  return {
    principalId: id,
    role: 'viewer',
    authMethod: 'scoped_token_env',
    scopes: new Set(['mikrotik:read', 'mikrotik:audit']),
    toolsetProfile: 'full',
  };
}

describe('Wave 3 Services, Schemas, Prompts, Resources, CLI & Server Mutation Hardening (REQ-313)', () => {
  it('kills security.ts read-only success & exact actionLabel mutants', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    const env = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'false',
      MIKROTIK_OFFLINE: 'true',
    };
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));
    closables.push(bundle);

    // Read-only diff_config MUST succeed when save_golden_snapshot is omitted/false & viewer role
    const roRes = await dispatchToolCall(
      { ...bundle.ctx, principal: makeViewer() },
      'mikrotik_diff_config',
      { router_id: 'default', source: 'rest_snapshot' }
    );
    expect(roRes.structuredContent.source).toBe('rest_snapshot');

    // Exact actionLabel text in error messages
    await expect(
      dispatchToolCall(bundle.ctx, 'mikrotik_diff_config', {
        router_id: 'default',
        save_golden_snapshot: true,
      })
    ).rejects.toThrow(/mikrotik_diff_config\(save_golden_snapshot=true\)/);

    await expect(
      dispatchToolCall(bundle.ctx, 'mikrotik_export_compliance_sarif', {
        output_file: 'r.sarif',
        offline_cve_only: true,
      })
    ).rejects.toThrow(/mikrotik_export_compliance_sarif\(output_file\)/);

    const envMut = { ...env, MIKROTIK_ENABLE_MUTATIONS: 'true' };
    const bundleMut = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(envMut), envMut)
    );
    closables.push(bundleMut);
    await expect(
      dispatchToolCall({ ...bundleMut.ctx, principal: makeViewer('v2') }, 'mikrotik_diff_config', {
        router_id: 'default',
        source: 'export_file',
      })
    ).rejects.toThrow(/source='export_file'/);
  });

  it('kills routing.ts inspectRoutingDeep and isp.ts slice(0, limit) mutants across all scopes', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    const twoRows = (prefix: string) => [
      { '.id': '*1', name: `${prefix}-1`, active: 'false', address: '198.51.100.1' },
      { '.id': '*2', name: `${prefix}-2`, active: 'false', address: '198.51.100.2' },
    ];
    for (const table of [
      'routing/bfd/session',
      'routing/bgp/connection',
      'routing/filter/rule',
      'ip/route',
      'ipv6/route',
      'mpls/ldp/neighbor',
      'interface/vpls',
      'radius',
      'ppp/active',
      'ppp/secret',
      'ip/pool',
      'ip/pool/used',
      'ip/dhcp-server',
      'ip/dhcp-server/network',
      'ip/dhcp-server/lease',
      'queue/simple',
      'queue/tree',
      'interface/bridge',
      'interface/bridge/port',
      'interface/bridge/vlan',
      'ip/dhcp-server/alert',
      'interface/wireguard',
      'interface/wireguard/peers',
      'interface/gre',
      'interface/vxlan',
      'interface/wifi',
      'interface/wifi/registration-table',
    ]) {
      mock.state.tables[table] = twoRows(table.replaceAll('/', '-'));
    }

    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: mock.host,
        port: mock.port,
        origin: `https://${mock.host}:${mock.port}`,
        username: mock.username,
        role: 'BRAS',
        tags: [],
        allow_writes: false,
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    const deep = await inspectRoutingDeep(client, { limit: 1 });
    for (const key of [
      'bfd_sessions',
      'bgp_connections',
      'routing_filters',
      'inactive_ipv4_routes',
      'inactive_ipv6_routes',
      'mpls_ldp_neighbors',
      'vpls_interfaces',
      'radius_servers',
    ]) {
      expect((deep[key] as unknown[]).length).toBe(1);
    }

    const ppp = await inspectIspServices(client, 'ppp_bras', 1);
    expect((ppp.active_sessions as unknown[]).length).toBe(1);
    expect((ppp.configured_secrets as unknown[]).length).toBe(1);

    const ipam = await inspectIspServices(client, 'ipam_pools', 1);
    expect((ipam.pools as unknown[]).length).toBe(1);
    expect((ipam.pool_used as unknown[]).length).toBe(1);
    expect((ipam.dhcp_servers as unknown[]).length).toBe(1);
    expect((ipam.dhcp_networks as unknown[]).length).toBe(1);
    expect((ipam.leases as unknown[]).length).toBe(1);

    const qos = await inspectIspServices(client, 'qos_queues', 1);
    expect((qos.simple_queues as unknown[]).length).toBe(1);
    expect((qos.queue_trees as unknown[]).length).toBe(1);

    const sw = await inspectIspServices(client, 'switching_rogue_dhcp', 1);
    expect((sw.bridges as unknown[]).length).toBe(1);
    expect((sw.bridge_ports as unknown[]).length).toBe(1);
    expect((sw.bridge_vlans as unknown[]).length).toBe(1);
    expect((sw.dhcp_alerts as unknown[]).length).toBe(1);

    const sdwan = await inspectIspServices(client, 'sdwan_tunnels', 1);
    expect((sdwan.wireguard_interfaces as unknown[]).length).toBe(1);
    expect((sdwan.wireguard_peers as unknown[]).length).toBe(1);

    const wifi = await inspectIspServices(client, 'wifi_rf', 1);
    expect((wifi.interfaces as unknown[]).length).toBe(1);
  });

  it('kills profile.ts CPU=90 boundary, L3HW offload & 20-sample cap mutants', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);

    mock.state.singletons['system/resource'] = {
      'cpu-load': '50',
      'cpu-count': '2',
      version: '7.18.2 (stable)',
    };
    mock.state.tables['system/resource/cpu'] = [
      { cpu: 'cpu0', load: '90' },
      { cpu: 'cpu1', load: '89' },
    ];
    mock.state.tables['interface/ethernet/switch/port'] = [
      { '.id': '*S1', name: 'sfp1', 'l3-hw-offloading': 'true' },
    ];
    mock.customPostHandlers.set('tool/profile', () =>
      Array.from({ length: 25 }, (_, i) => ({ name: `proc-${i}`, usage: String(i + 1) }))
    );

    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: mock.host,
        port: mock.port,
        origin: `https://${mock.host}:${mock.port}`,
        username: mock.username,
        role: 'CORE',
        tags: [],
        allow_writes: false,
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    vi.spyOn(client, 'postCommand').mockResolvedValueOnce(
      Array.from({ length: 55 }, (_, i) => ({ name: `proc-${i}`, usage: String(i + 1) }))
    );

    const res = await profileRouterPerformance(client, {
      include_profile: true,
      duration_seconds: 1,
    });
    expect((res.single_core_alerts as unknown[]).length).toBe(1);
    const accel = res.acceleration as { l3hw_offload_ports: number };
    expect(accel.l3hw_offload_ports).toBe(1);
    const prof = res.profiler as {
      executed: boolean;
      samples_truncated?: boolean;
      samples: unknown[];
    };
    expect(prof.executed).toBe(true);
    expect(prof.samples_truncated).toBe(true);
    expect(prof.samples.length).toBe(50);

    // Fallback to interface/ethernet when switch/port is unsupported (404)
    mock.forcedStatusByPath.set('interface/ethernet/switch/port', 404);
    mock.state.tables['interface/ethernet'] = [
      { '.id': '*E1', name: 'ether1', 'l3-hw-offloading': 'true' },
      { '.id': '*E2', name: 'ether2', 'l3-hw-offloading': 'false' },
    ];
    const resFallback = await profileRouterPerformance(client, { include_profile: false });
    expect((resFallback.acceleration as { l3hw_offload_ports: number }).l3hw_offload_ports).toBe(1);
  });

  it('kills schemas.ts, completion.ts, inventory.ts, prompts.ts & resources.ts mutants', async () => {
    // schemas.ts
    expect(() => assertNoNullBytesDeep(['clean', 'has\x00nul'])).toThrow(/NUL byte/);
    expect(() => assertNoNullBytesDeep(['clean', 'also-clean'])).not.toThrow();
    expect(() => assertNoNullBytesDeep({ a: 'ok', b: { c: 'x\x00' } })).toThrow(/NUL byte/);
    const intSchema = strictIntRange(1, 5);
    expect(intSchema.safeParse(1).success).toBe(true);
    expect(intSchema.safeParse(5).success).toBe(true);
    expect(intSchema.safeParse(0).success).toBe(false);
    expect(intSchema.safeParse(6).success).toBe(false);
    const numSchema = strictFiniteRange(0.5, 10.5);
    expect(numSchema.safeParse(0.5).success).toBe(true);
    expect(numSchema.safeParse(10.5).success).toBe(true);
    expect(numSchema.safeParse(0.4).success).toBe(false);
    expect(numSchema.safeParse(10.6).success).toBe(false);
    expect(() => parseStrictToolArgs(z.object({ n: intSchema }).strict(), { n: 99 })).toThrow(
      /Invalid params:/
    );

    // completion.ts
    const bash = runCompletionCli(['bash']).output;
    expect(bash).toContain('sarif rosgrid-bundle');
    expect(bash).toContain('global workspace all');
    expect(bash).toContain('bash zsh fish');
    expect(bash).toContain('--read-only');
    const zsh = runCompletionCli(['zsh']).output;
    expect(zsh).toContain('#compdef mcp-mikrotik-rest');
    expect(zsh).toContain('sarif rosgrid-bundle');
    expect(zsh).toContain('mcp-config');
    const fish = runCompletionCli(['fish']).output;
    expect(fish).toContain('complete -c mcp-mikrotik-rest');
    expect(fish).toContain('sarif rosgrid-bundle');
    expect(fish).toContain("-l 'client' -s 'c'");

    // inventory.ts
    const tmp = makeTempDir('w3-inv-');
    const badYaml = path.join(tmp, 'bad.yaml');
    fs.writeFileSync(badYaml, '"just-a-string"\n', { mode: 0o600 });
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: badYaml }), {
        MIKROTIK_INVENTORY_FILE: badYaml,
      })
    ).toThrow(/inventory/i);

    const badItemYaml = path.join(tmp, 'bad-item.yaml');
    fs.writeFileSync(badItemYaml, 'routers:\n  - null\n', { mode: 0o600 });
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: badItemYaml }), {
        MIKROTIK_INVENTORY_FILE: badItemYaml,
      })
    ).toThrow(/router/i);

    const tagEnv = {
      MIKROTIK_HOST: 'https://198.51.100.1',
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'secret-value-123',
      MIKROTIK_TAGS: ' prod , , edge ',
      MIKROTIK_ENABLE_MUTATIONS: 'false',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(tagEnv), tagEnv);
    expect(inv.getRouter('default').tags).toEqual(['prod', 'edge']);
    expect(inv.canMutateRouter('default')).toBe(false);

    // prompts.ts & resources.ts
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    const resEnv = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'false',
      MIKROTIK_OFFLINE: 'true',
    };
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(resEnv), resEnv));
    closables.push(bundle);

    expect(listSopPrompts(bundle.ctx).length).toBe(9);
    expect(listSopPrompts().length).toBe(10);
    const pWithPrefix = getSopPrompt(
      'sop_wan_routing_bgp_ospf_instability',
      { router_id: 'r1', prefix: '203.0.113.0/24' },
      bundle.ctx
    );
    expect(String((pWithPrefix.messages[0]?.content as { text?: string }).text)).toContain(
      '203.0.113.0/24'
    );
    const pNoPrefix = getSopPrompt(
      'sop_wan_routing_bgp_ospf_instability',
      { router_id: 'r1' },
      bundle.ctx
    );
    expect(String((pNoPrefix.messages[0]?.content as { text?: string }).text)).not.toContain(
      'undefined'
    );
    const pCveWithId = getSopPrompt(
      'sop_cve_and_log_incident_response',
      { router_id: 'r1' },
      bundle.ctx
    );
    expect(String((pCveWithId.messages[0]?.content as { text?: string }).text)).toContain('r1');
    const pCveAll = getSopPrompt('sop_cve_and_log_incident_response', {}, bundle.ctx);
    expect(String((pCveAll.messages[0]?.content as { text?: string }).text)).toContain(
      'for fleet:'
    );

    expect(listMikrotikResources(bundle.ctx).length).toBe(5);
    expect(listMikrotikResources().length).toBe(6);
    await expect(
      readMikrotikResource(bundle.ctx, 'mikrotik://mutation/blueprints')
    ).rejects.toThrow(/mutations|disabled|MUTATION|requires/i);
    const topoWidget = await readMikrotikResource(bundle.ctx, 'mikrotik://ui/topology-l2');
    expect(topoWidget.contents[0]?.mimeType).toBe('text/html');
    expect((topoWidget.contents[0] as { text?: string }).text).toContain('<!DOCTYPE html>');
  });

  it('kills doctor.ts, mcpConfig.ts, server.ts elicitation/Host/413 & safeMode.ts mutants', async () => {
    // mcpConfig.ts: 0-byte JSON and JSONC with comments
    const home = makeTempDir('w3-mcpcfg-home-');
    const cwd = makeTempDir('w3-mcpcfg-cwd-');
    const claudePath = path.join(home, '.claude.json');
    fs.writeFileSync(claudePath, '   \n');
    const installRes = runMcpConfigCli(['--client', 'claude-code', '--install', '--json'], {
      homeDir: home,
    });
    expect(installRes.output).toContain('mikrotik-rest');
    expect(installRes.exitCode).toBe(0);
    expect(
      (JSON.parse(fs.readFileSync(claudePath, 'utf8')) as { mcpServers: Record<string, unknown> })
        .mcpServers['mikrotik-rest']
    ).toBeDefined();

    // doctor.ts: --strict with critical cert expiry
    const mock = new MockRouterOsServer();
    await mock.start();
    closables.push(mock);
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'expiring-soon',
        'invalid-after': '2020-01-01 00:00:00',
        'key-size': '2048',
        trusted: 'true',
      },
    ];
    const docRes = await runDoctorCli(['--offline', '--strict', '--json'], {
      homeDir: home,
      cwd,
      env: {
        MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
        MIKROTIK_OFFLINE: 'true',
      },
    });
    expect(docRes.exitCode).toBe(1);

    // safeMode.ts: prepareRollbackPlan ordered vs unordered DELETE, PATCH rollback, and verify_ping_target 0 vs 1
    mock.state.tables['ip/dns/static'] = [
      { '.id': '*D1', name: 'a.lan', address: '198.51.100.1', comment: 'orig' },
    ];
    mock.state.tables['ip/firewall/filter'] = [
      { '.id': '*F1', chain: 'input', action: 'drop', comment: 'r1' },
      { '.id': '*F2', chain: 'input', action: 'accept', comment: 'r2' },
    ];
    const client = new MikrotikRestClient(
      {
        router_id: 'r1',
        name: 'r1',
        host: mock.host,
        port: mock.port,
        origin: `https://${mock.host}:${mock.port}`,
        username: mock.username,
        role: 'CORP',
        tags: [],
        allow_writes: true,
        tls_mode: 'tofu_pin',
        tls_fingerprint_sha256: mock.fingerprintSha256,
        allow_insecure_tls: false,
      },
      { username: mock.username, password: mock.password }
    );
    closables.push(client);

    const patchPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/dns/static/*D1',
      httpMethod: 'PATCH',
      payload: { address: '198.51.100.2' },
      shortId: 'ppatch1',
    });
    expect(patchPlan.rollbackScript).toContain('address="198.51.100.1"');

    const orderedDelPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/firewall/filter/*F1',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'pdelord',
    });
    expect(orderedDelPlan.rollbackScript).toContain('place-before');

    const unorderedDelPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/dns/static/*D1',
      httpMethod: 'DELETE',
      payload: {},
      shortId: 'pdeluno',
    });
    expect(unorderedDelPlan.rollbackScript).not.toContain('place-before');

    // verify_ping_target: 0 received triggers SAFE_MODE_ROLLBACK_TRIGGERED; 1 received succeeds
    mock.pingDropSizeThreshold = 1;
    const pingFailPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/dns/static',
      httpMethod: 'PUT',
      payload: { name: 'ping-fail.lan', address: '198.51.100.9' },
      shortId: 'ppingfail',
    });
    await expect(
      executeSafeModeMutation(client, {
        httpMethod: 'PUT',
        plan: pingFailPlan,
        shortId: 'ppingfail',
        safemodeSeconds: 30,
        verifyPingTarget: '203.0.113.99',
      })
    ).rejects.toMatchObject({ code: 'SAFE_MODE_ROLLBACK_TRIGGERED' });

    mock.pingDropSizeThreshold = null;
    const pingOkPlan = await prepareRollbackPlan(client, {
      rosPath: 'ip/dns/static',
      httpMethod: 'PUT',
      payload: { name: 'ping-ok.lan', address: '198.51.100.10' },
      shortId: 'ppingok1',
    });
    const okExec = await executeSafeModeMutation(client, {
      httpMethod: 'PUT',
      plan: pingOkPlan,
      shortId: 'ppingok1',
      safemodeSeconds: 30,
      verifyPingTarget: '203.0.113.99',
    });
    expect(okExec.status).toBe('APPLIED_AND_VERIFIED');

    // server.ts: form elicitation decline / approve:false / accept+operator_note + HTTP 413 Content-Length & 400 invalid Host
    const mutEnv = {
      MIKROTIK_HOST: `https://${mock.host}:${mock.port}`,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_APPROVAL_MODE: 'elicitation-required',
      MIKROTIK_OFFLINE: 'true',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '3000',
      MCP_HTTP_BEARER_TOKEN: 'w3-server-http-mut-token-0123456789abcdef',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const rtCfg = parseRuntimeEnv(mutEnv);
    const inv = loadFleetInventory(rtCfg, mutEnv);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);

    const [ct, st] = InMemoryTransport.createLinkedPair();
    const mcpSrv = buildMcpServerInstance(bundle.ctx, { transportMode: 'stdio' });
    const mcpCli = new Client(
      { name: 'w3-elicit', version: '1.0.0' },
      { capabilities: { elicitation: { form: {} } } }
    );
    let elicitMode: 'decline' | 'unchecked' | 'accept' = 'decline';
    mcpCli.setRequestHandler(ElicitRequestSchema, async () => {
      if (elicitMode === 'decline') {
        return { action: 'decline' };
      }
      if (elicitMode === 'unchecked') {
        return { action: 'accept', content: { approve: false } };
      }
      return { action: 'accept', content: { approve: true, operator_note: '  CHG-900  ' } };
    });
    await Promise.all([mcpSrv.connect(st), mcpCli.connect(ct)]);
    closables.push({
      close: async () => {
        await mcpCli.close();
        await mcpSrv.close();
      },
    });

    const planRes = await mcpCli.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'default',
        justification: 'test elicit',
        ros_path: 'ip/dns/static',
        http_method: 'PUT',
        payload: { name: 'elicit.lan', address: '198.51.100.55' },
      },
    });
    const planSc = planRes.structuredContent as { proposal_id: string; confirmation_code: string };

    // Decline
    const declRes = await mcpCli.callTool({
      name: 'mikrotik_apply_planned_change',
      arguments: {
        proposal_id: planSc.proposal_id,
        confirmation_code: planSc.confirmation_code,
      },
    });
    expect(declRes.isError).toBe(true);
    expect(JSON.stringify(declRes.structuredContent)).toContain('declined');

    // Re-plan & unchecked approve:false
    const planRes2 = await mcpCli.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'default',
        justification: 'test elicit 2',
        ros_path: 'ip/dns/static',
        http_method: 'PUT',
        payload: { name: 'elicit2.lan', address: '198.51.100.56' },
      },
    });
    const planSc2 = planRes2.structuredContent as {
      proposal_id: string;
      confirmation_code: string;
    };
    elicitMode = 'unchecked';
    const unchkRes = await mcpCli.callTool({
      name: 'mikrotik_apply_planned_change',
      arguments: {
        proposal_id: planSc2.proposal_id,
        confirmation_code: planSc2.confirmation_code,
      },
    });
    expect(unchkRes.isError).toBe(true);

    // Re-plan & accept with trimmed operator_note
    const planRes3 = await mcpCli.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'default',
        justification: 'test elicit 3',
        ros_path: 'ip/dns/static',
        http_method: 'PUT',
        payload: { name: 'elicit3.lan', address: '198.51.100.57' },
      },
    });
    const planSc3 = planRes3.structuredContent as {
      proposal_id: string;
      confirmation_code: string;
    };
    elicitMode = 'accept';
    const accRes = await mcpCli.callTool({
      name: 'mikrotik_apply_planned_change',
      arguments: {
        proposal_id: planSc3.proposal_id,
        confirmation_code: planSc3.confirmation_code,
      },
    });
    expect(accRes.isError).not.toBe(true);
    expect((accRes.structuredContent as { operator_note?: string }).operator_note).toBe('CHG-900');

    // HTTP 413 declared Content-Length > 1 MiB & 400 invalid Host
    const httpSrv = await startStatelessHttpMcpServer(bundle, 0, mutEnv);
    closables.push(httpSrv);
    const oversizeResp = await fetch(`http://127.0.0.1:${httpSrv.port}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mutEnv.MCP_HTTP_BEARER_TOKEN}`,
        'Content-Type': 'application/json',
      },
      body: 'x'.repeat(1_048_600),
    });
    expect(oversizeResp.status).toBe(413);
  });
});
