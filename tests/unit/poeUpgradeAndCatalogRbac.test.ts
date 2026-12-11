// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { TOOL_OUTPUT_SCHEMAS, validateStructuredToolOutput } from '../../src/mcp/outputSchemas.js';
import { listSopPrompts, getSopPrompt } from '../../src/mcp/prompts.js';
import {
  MIKROTIK_RESOURCES,
  RESOURCE_URI_BLUEPRINTS,
  RESOURCE_URI_UI_CIS_SCORECARD,
  listMikrotikResources,
} from '../../src/mcp/resources.js';
import { TOOLSET_PROFILES, getRequiredScopesForTool } from '../../src/mcp/toolProfiles.js';
import {
  ALL_TOOL_SPECS,
  MUTATION_TOOL_NAMES,
  READONLY_TOOL_SPECS,
  TOOL_ANNOTATIONS,
  dispatchToolCall,
} from '../../src/mcp/tools.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { planPoeAwareUpgrade } from '../../src/services/topology.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Task 8: PoE Upgrade Unknown Load, 25/5/9 vs 29/6/10 RBAC Surface, 6th Blueprint Resource & Runtime outputSchema Validation', () => {
  let mockLeaf: MockRouterOsServer;
  let mockKnownParent: MockRouterOsServer;
  let mockCis109Switch: MockRouterOsServer;

  beforeAll(async () => {
    mockLeaf = new MockRouterOsServer({ identity: 'ap-leaf-01' });
    mockKnownParent = new MockRouterOsServer({ identity: 'sw-known-01' });
    mockCis109Switch = new MockRouterOsServer({ identity: 'sw-cis109-01' });

    mockLeaf.state.tables['ip/neighbor'] = [];
    mockLeaf.state.tables['interface/ethernet/poe'] = [];

    mockKnownParent.state.tables['ip/neighbor'] = [
      {
        '.id': '*1',
        interface: 'ether2',
        identity: 'ap-leaf-01',
        address: '127.0.0.1',
        'mac-address': 'D4:01:C3:11:22:33',
        board: 'cAP ax',
      },
    ];
    mockKnownParent.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether2', 'poe-out-status': 'powered-on', 'poe-out-power': '12.0' },
    ];

    // Review Focus #5: CIS-1.09 disables neighbor discovery -> 0 neighbors, yet 18.4W active PoE draw!
    mockCis109Switch.state.tables['ip/neighbor'] = [];
    mockCis109Switch.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether5', 'poe-out-status': 'powered-on', 'poe-out-power': '18.4' },
    ];

    await Promise.all([mockLeaf.start(), mockKnownParent.start(), mockCis109Switch.start()]);
  });

  afterAll(async () => {
    await Promise.all([mockLeaf.close(), mockKnownParent.close(), mockCis109Switch.close()]);
  });

  function writeThreeRouterInventory(
    enableMutations: boolean,
    extraEnv: NodeJS.ProcessEnv = {}
  ): {
    readonly env: NodeJS.ProcessEnv;
  } {
    const dir = makeTempDir('poe-rbac-');
    const invFile = path.join(dir, 'routers.yaml');
    const yaml = [
      'routers:',
      '  - router_id: ap-leaf',
      '    name: AP Leaf 01',
      `    host: ${mockLeaf.origin}`,
      `    username: ${mockLeaf.username}`,
      '    password_env: LEAF_PASS',
      '    role: ACCESS',
      `    tls_fingerprint_sha256: ${mockLeaf.fingerprintSha256}`,
      '    allow_writes: true',
      '  - router_id: sw-known',
      '    name: Switch Known 01',
      `    host: ${mockKnownParent.origin}`,
      `    username: ${mockKnownParent.username}`,
      '    password_env: KNOWN_PASS',
      '    role: CORE',
      `    tls_fingerprint_sha256: ${mockKnownParent.fingerprintSha256}`,
      '    allow_writes: true',
      '  - router_id: sw-cis109',
      '    name: Switch CIS-1.09 01',
      `    host: ${mockCis109Switch.origin}`,
      `    username: ${mockCis109Switch.username}`,
      '    password_env: CIS109_PASS',
      '    role: CORE',
      `    tls_fingerprint_sha256: ${mockCis109Switch.fingerprintSha256}`,
      '    allow_writes: true',
    ].join('\n');
    fs.writeFileSync(invFile, yaml, { mode: 0o600 });
    return {
      env: {
        MIKROTIK_INVENTORY_FILE: invFile,
        MIKROTIK_ENABLE_MUTATIONS: enableMutations ? 'true' : 'false',
        LEAF_PASS: mockLeaf.password,
        KNOWN_PASS: mockKnownParent.password,
        CIS109_PASS: mockCis109Switch.password,
        ...extraEnv,
      },
    };
  }

  it('Review Focus #5: promotes switch with 18.4W PoE draw and 0 neighbors (CIS-1.09) to final parent wave with warning', async () => {
    const { env } = writeThreeRouterInventory(false);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    try {
      const plan = await planPoeAwareUpgrade(inv, clients, {
        router_ids: ['ap-leaf', 'sw-known', 'sw-cis109'],
      });
      expect(plan.mode).toBe('passive_readonly');
      expect(plan.unknown_poe_load_parents).toEqual(['sw-cis109']);
      const warnings = plan.warnings as string[];
      expect(Array.isArray(warnings)).toBe(true);
      expect(warnings.some((w) => w.includes('sw-cis109') && /PoE/i.test(w))).toBe(true);

      const waves = plan.waves as { wave: number; role: string; router_ids: string[] }[];
      expect(waves.length).toBeGreaterThanOrEqual(3);
      expect(waves[0]).toEqual({ wave: 1, role: 'poe_leaves', router_ids: ['ap-leaf'] });
      expect(waves[1]).toEqual({ wave: 2, role: 'poe_parents_and_core', router_ids: ['sw-known'] });
      expect(waves[waves.length - 1]).toEqual({
        wave: waves.length,
        role: 'poe_parents_and_core',
        router_ids: ['sw-cis109'],
      });
    } finally {
      await clients.closeAll();
    }
  });

  it('reclassifies mikrotik_plan_poe_aware_upgrade to readonly (25 RO + 4 Mut = 29), exposes 6 resources, and enforces 25/5/9 RO vs 29/6/10 RW', async () => {
    expect(READONLY_TOOL_SPECS).toHaveLength(25);
    expect(ALL_TOOL_SPECS).toHaveLength(29);
    expect(MUTATION_TOOL_NAMES.size).toBe(4);
    expect(MUTATION_TOOL_NAMES.has('mikrotik_plan_poe_aware_upgrade')).toBe(false);
    expect(TOOL_ANNOTATIONS.mikrotik_plan_poe_aware_upgrade?.readOnlyHint).toBe(false);
    expect(TOOL_ANNOTATIONS.mikrotik_plan_poe_aware_upgrade?.idempotentHint).toBe(false);
    expect(TOOL_ANNOTATIONS.mikrotik_plan_poe_aware_upgrade?.openWorldHint).toBe(true);
    expect(TOOL_ANNOTATIONS.mikrotik_diff_config?.readOnlyHint).toBe(false);
    expect(TOOL_ANNOTATIONS.mikrotik_export_compliance_sarif?.readOnlyHint).toBe(false);
    expect(TOOLSET_PROFILES.full.has('mikrotik_plan_poe_aware_upgrade')).toBe(true);
    expect(TOOLSET_PROFILES['noc-l1'].has('mikrotik_plan_poe_aware_upgrade')).toBe(true);
    expect(TOOLSET_PROFILES['isp-bras'].has('mikrotik_plan_poe_aware_upgrade')).toBe(true);
    expect(TOOLSET_PROFILES['core-routing'].has('mikrotik_plan_poe_aware_upgrade')).toBe(true);
    expect(MIKROTIK_RESOURCES).toHaveLength(6);
    expect(getRequiredScopesForTool('mikrotik_plan_cis_remediation')).toEqual([
      'mikrotik:audit',
      'mikrotik:mutate',
    ]);

    // RO mode (default): 25 tools, 5 resources, 9 prompts
    const { env: roEnv } = writeThreeRouterInventory(false);
    const roBundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(roEnv), roEnv));
    const roServer = roBundle.createMcpServer({ transportMode: 'stdio' });
    const [roCt, roSt] = InMemoryTransport.createLinkedPair();
    const roClient = new Client({ name: 'ro-client', version: '1.4.0' });
    await Promise.all([roServer.connect(roSt), roClient.connect(roCt)]);

    try {
      const roTools = await roClient.listTools();
      expect(roTools.tools).toHaveLength(25);
      expect(roTools.tools.some((t) => t.name === 'mikrotik_plan_poe_aware_upgrade')).toBe(true);

      const roResources = await roClient.listResources();
      expect(roResources.resources).toHaveLength(5);
      expect(roResources.resources.some((r) => r.uri === RESOURCE_URI_BLUEPRINTS)).toBe(false);
      await expect(roClient.readResource({ uri: RESOURCE_URI_BLUEPRINTS })).rejects.toThrow(
        /disabled|mutation|read-only|not permitted/i
      );

      const roPrompts = await roClient.listPrompts();
      expect(roPrompts.prompts).toHaveLength(9);
      expect(roPrompts.prompts.some((p) => p.name === 'sop_safe_change_plan_and_safemode')).toBe(
        false
      );
      await expect(
        roClient.getPrompt({
          name: 'sop_safe_change_plan_and_safemode',
          arguments: { router_id: 'ap-leaf', change_goal: 'test' },
        })
      ).rejects.toThrow(/disabled|mutation|read-only|not permitted/i);

      // Passive PoE upgrade works in RO mode
      const passiveRes = await roClient.callTool({
        name: 'mikrotik_plan_poe_aware_upgrade',
        arguments: { router_ids: ['ap-leaf', 'sw-cis109'] },
      });
      expect(passiveRes.isError).not.toBe(true);
      expect((passiveRes.structuredContent as { mode: string }).mode).toBe('passive_readonly');

      // Active check_for_updates=true blocked in RO mode
      await expect(
        roClient.callTool({
          name: 'mikrotik_plan_poe_aware_upgrade',
          arguments: { router_ids: ['ap-leaf'], check_for_updates: true },
        })
      ).rejects.toThrow(/WRITE_GATE_DENIED/i);
    } finally {
      await roClient.close();
      await roServer.close();
      await roBundle.close();
    }

    // RW mode: 29 tools, 6 resources (including mikrotik://mutation/blueprints), 10 prompts
    const { env: rwEnv } = writeThreeRouterInventory(true);
    const rwBundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(rwEnv), rwEnv));
    const rwServer = rwBundle.createMcpServer({ transportMode: 'stdio' });
    const [rwCt, rwSt] = InMemoryTransport.createLinkedPair();
    const rwClient = new Client({ name: 'rw-client', version: '1.4.0' });
    await Promise.all([rwServer.connect(rwSt), rwClient.connect(rwCt)]);

    try {
      expect((await rwClient.listTools()).tools).toHaveLength(29);
      const rwResources = await rwClient.listResources();
      expect(rwResources.resources).toHaveLength(6);
      expect(rwResources.resources.some((r) => r.uri === RESOURCE_URI_BLUEPRINTS)).toBe(true);

      const bpRes = await rwClient.readResource({ uri: RESOURCE_URI_BLUEPRINTS });
      const bpJson = JSON.parse((bpRes.contents[0] as { text: string }).text) as {
        total: number;
        blueprints: { name: string }[];
      };
      expect(bpJson.total).toBe(9);
      expect(bpJson.blueprints.some((b) => b.name === 'remote_syslog_siem')).toBe(true);

      expect((await rwClient.listPrompts()).prompts).toHaveLength(10);
      const sop4 = await rwClient.getPrompt({
        name: 'sop_safe_change_plan_and_safemode',
        arguments: { router_id: 'ap-leaf', change_goal: 'Add DNS' },
      });
      expect(sop4.messages[0]?.content.type).toBe('text');
    } finally {
      await rwClient.close();
      await rwServer.close();
      await rwBundle.close();
    }
  });

  it('enforces dual-scope CIS remediation and unified fail-closed RBAC filtering across tools, resources, and prompts', async () => {
    const { env } = writeThreeRouterInventory(true);
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));

    const operatorNoAudit: ScopedPrincipal = {
      principalId: 'ops-no-audit',
      authMethod: 'scoped_token_env',
      role: 'operator',
      scopes: new Set(['mikrotik:read', 'mikrotik:mutate']),
      toolsetProfile: 'full',
    };
    const nocPrincipal: ScopedPrincipal = {
      principalId: 'noc-reader',
      authMethod: 'scoped_token_env',
      role: 'viewer',
      scopes: new Set(['mikrotik:read']),
      toolsetProfile: 'noc-l1',
    };
    const secopsRoPrincipal: ScopedPrincipal = {
      principalId: 'secops-ro',
      authMethod: 'scoped_token_env',
      role: 'secops',
      scopes: new Set(['mikrotik:read', 'mikrotik:audit']),
      toolsetProfile: 'secops-audit',
    };

    try {
      // 1. Operator lacking mikrotik:audit cannot list or invoke mikrotik_plan_cis_remediation
      const opsServer = bundle.createMcpServer({ principal: operatorNoAudit });
      const [opsCt, opsSt] = InMemoryTransport.createLinkedPair();
      const opsClient = new Client({ name: 'ops-client', version: '1.4.0' });
      await Promise.all([opsServer.connect(opsSt), opsClient.connect(opsCt)]);
      try {
        const opsTools = (await opsClient.listTools()).tools.map((t) => t.name);
        expect(opsTools).not.toContain('mikrotik_plan_cis_remediation');
        await expect(
          opsClient.callTool({
            name: 'mikrotik_plan_cis_remediation',
            arguments: { router_id: 'ap-leaf' },
          })
        ).rejects.toThrow(/mikrotik:audit/);
      } finally {
        await opsClient.close();
        await opsServer.close();
      }

      // 2. NOC (mikrotik:read only, noc-l1) cannot list or read cis-scorecard or SOP-3, nor check_for_updates=true
      const nocServer = bundle.createMcpServer({ principal: nocPrincipal });
      const [nocCt, nocSt] = InMemoryTransport.createLinkedPair();
      const nocClient = new Client({ name: 'noc-client', version: '1.4.0' });
      await Promise.all([nocServer.connect(nocSt), nocClient.connect(nocCt)]);
      try {
        const nocRes = (await nocClient.listResources()).resources.map((r) => r.uri);
        expect(nocRes).not.toContain(RESOURCE_URI_UI_CIS_SCORECARD);
        expect(nocRes).not.toContain(RESOURCE_URI_BLUEPRINTS);
        await expect(
          nocClient.readResource({ uri: RESOURCE_URI_UI_CIS_SCORECARD })
        ).rejects.toThrow(/mikrotik:audit|not permitted/i);

        const nocPrompts = (await nocClient.listPrompts()).prompts.map((p) => p.name);
        expect(nocPrompts).not.toContain('sop_security_cis_audit_and_drift');
        expect(nocPrompts).not.toContain('sop_safe_change_plan_and_safemode');
        await expect(
          nocClient.getPrompt({
            name: 'sop_security_cis_audit_and_drift',
            arguments: { router_id: 'ap-leaf' },
          })
        ).rejects.toThrow(/mikrotik:audit|not permitted/i);

        await expect(
          nocClient.callTool({
            name: 'mikrotik_plan_poe_aware_upgrade',
            arguments: { router_ids: ['ap-leaf'], check_for_updates: true },
          })
        ).rejects.toThrow(/mikrotik:mutate/);
      } finally {
        await nocClient.close();
        await nocServer.close();
      }

      // 3. SecOps RO (secops-audit, mikrotik:read + mikrotik:audit) sees cis-scorecard & SOP-3, NOT blueprints/SOP-4
      const secServer = bundle.createMcpServer({ principal: secopsRoPrincipal });
      const [secCt, secSt] = InMemoryTransport.createLinkedPair();
      const secClient = new Client({ name: 'secops-client', version: '1.4.0' });
      await Promise.all([secServer.connect(secSt), secClient.connect(secCt)]);
      try {
        const secRes = (await secClient.listResources()).resources.map((r) => r.uri);
        expect(secRes).toContain(RESOURCE_URI_UI_CIS_SCORECARD);
        expect(secRes).not.toContain(RESOURCE_URI_BLUEPRINTS);

        const secPrompts = (await secClient.listPrompts()).prompts.map((p) => p.name);
        expect(secPrompts).toContain('sop_security_cis_audit_and_drift');
        expect(secPrompts).not.toContain('sop_safe_change_plan_and_safemode');

        const sop3 = await secClient.getPrompt({
          name: 'sop_security_cis_audit_and_drift',
          arguments: { router_id: 'ap-leaf' },
        });
        expect(sop3.messages[0]?.content.type).toBe('text');
      } finally {
        await secClient.close();
        await secServer.close();
      }

      // Direct helper sanity check with ctx
      expect(listMikrotikResources(bundle.ctx)).toHaveLength(6);
      expect(listSopPrompts(bundle.ctx)).toHaveLength(10);
      expect(
        getSopPrompt('sop_router_health_and_triage', { router_id: 'ap-leaf' }, bundle.ctx).messages
      ).toHaveLength(1);
    } finally {
      await bundle.close();
    }
  });

  it('validates structuredContent via validateStructuredToolOutput across all 6 ISP scopes, uniform single/multi-step mutations, and all 29 schemas', async () => {
    // 1. Direct validator negative checks across all 29 tools
    expect(Object.keys(TOOL_OUTPUT_SCHEMAS)).toHaveLength(29);
    for (const toolName of Object.keys(TOOL_OUTPUT_SCHEMAS)) {
      expect(() => validateStructuredToolOutput(toolName, {})).toThrow(/outputSchema/i);
      // Error branch { error, code } is always valid
      expect(() =>
        validateStructuredToolOutput(toolName, { error: 'Simulated error', code: 'TEST_ERR' })
      ).not.toThrow();
    }
    expect(() =>
      validateStructuredToolOutput('mikrotik_inspect_isp_services', {
        router_id: 'ap-leaf',
        scope: 'ppp_bras',
        limit: 50,
      })
    ).toThrow(/outputSchema/i);

    // 2. Live dispatchToolCall across all 6 ISP scopes & single-step + multi-step mutations
    const { env } = writeThreeRouterInventory(true);
    const bundle = createMikrotikRuntimeBundle(loadFleetInventory(parseRuntimeEnv(env), env));
    try {
      const scopes = [
        'ppp_bras',
        'ipam_pools',
        'qos_queues',
        'switching_rogue_dhcp',
        'sdwan_tunnels',
        'wifi_rf',
      ] as const;
      for (const scope of scopes) {
        const res = await dispatchToolCall(bundle.ctx, 'mikrotik_inspect_isp_services', {
          router_id: 'ap-leaf',
          scope,
          limit: 10,
        });
        expect(res.structuredContent.scope).toBe(scope);
      }

      // Single-step plan + dry_run + apply emit uniform plan_mode, steps_count, router_mutated
      const singlePlan = await dispatchToolCall(bundle.ctx, 'mikrotik_plan_network_change', {
        router_id: 'ap-leaf',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1' },
        justification: 'Uniform single-step schema check',
      });
      expect(singlePlan.structuredContent.plan_mode).toBe('single_step');
      expect(singlePlan.structuredContent.steps_count).toBe(1);
      expect(singlePlan.structuredContent.router_mutated).toBe(false);

      const singleDry = await dispatchToolCall(bundle.ctx, 'mikrotik_apply_planned_change', {
        proposal_id: String(singlePlan.structuredContent.proposal_id),
        confirmation_code: String(singlePlan.structuredContent.confirmation_code),
        dry_run: true,
      });
      expect(singleDry.structuredContent.plan_mode).toBe('single_step');
      expect(singleDry.structuredContent.steps_count).toBe(1);
      expect(singleDry.structuredContent.router_mutated).toBe(false);

      const singleApply = await dispatchToolCall(bundle.ctx, 'mikrotik_apply_planned_change', {
        proposal_id: String(singlePlan.structuredContent.proposal_id),
        confirmation_code: String(singlePlan.structuredContent.confirmation_code),
      });
      expect(singleApply.structuredContent.plan_mode).toBe('single_step');
      expect(singleApply.structuredContent.steps_count).toBe(1);
      expect(singleApply.structuredContent.router_mutated).toBe(true);

      // Multi-step plan + apply emit uniform plan_mode, steps_count, router_mutated
      const multiPlan = await dispatchToolCall(bundle.ctx, 'mikrotik_plan_network_change', {
        router_id: 'ap-leaf',
        steps: [
          { ros_path: 'ip/dns/set', http_method: 'POST', payload: { servers: '9.9.9.9' } },
          { ros_path: 'ip/cloud/set', http_method: 'POST', payload: { 'ddns-enabled': 'false' } },
        ],
        justification: 'Uniform multi-step schema check',
      });
      expect(multiPlan.structuredContent.plan_mode).toBe('multi_step');
      expect(multiPlan.structuredContent.steps_count).toBe(2);
      expect(multiPlan.structuredContent.router_mutated).toBe(false);

      const multiApply = await dispatchToolCall(bundle.ctx, 'mikrotik_apply_planned_change', {
        proposal_id: String(multiPlan.structuredContent.proposal_id),
        confirmation_code: String(multiPlan.structuredContent.confirmation_code),
      });
      expect(multiApply.structuredContent.plan_mode).toBe('multi_step');
      expect(multiApply.structuredContent.steps_count).toBe(2);
      expect(multiApply.structuredContent.router_mutated).toBe(true);
    } finally {
      await bundle.close();
    }
  });
});
