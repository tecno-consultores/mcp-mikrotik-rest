// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { runCompletionCli } from '../../src/cli/completion.js';
import { runDoctorCli, type DoctorReport } from '../../src/cli/doctor.js';
import { runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  CANONICAL_SINGLETON_MENUS,
  MikrotikClientRegistry,
  MikrotikRestClient,
} from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import {
  SAFE_NON_SCRIPT_MENU_ATTRS,
  SafeModeError,
  executeMultiStepSafeMode,
  executeSafeModeMutation,
  prepareMultiStepRollbackPlan,
  prepareRollbackPlan,
  validateMutationTarget,
} from '../../src/mikrotik/safeMode.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const CURATED_V311_SINGLETONS = [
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
] as const;

function makeWriteClient(mock: MockRouterOsServer): MikrotikRestClient {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'rb4011',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    MIKROTIK_ENABLE_MUTATIONS: 'true',
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  return new MikrotikRestClient(inv.getRouter('rb4011'), inv.getCredentials('rb4011'));
}

describe('v3.1.1 REQ-321: Curated RouterOS v7 singletons, offline schemas & PATCH/DELETE guards', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'rb4011-v311.lab.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  beforeEach(() => {
    mock.forcedStatusByPath.clear();
    mock.forcedDelayByPath.clear();
    mock.customPostHandlers.clear();
    mock.simulateBlackoutOnPath = null;
    mock.state.tables['system/scheduler'] = [];
    mock.state.singletons['ipv6/nd/prefix/default'] = {
      autonomous: 'true',
      'on-link': 'true',
      'preferred-lifetime': '1w',
      'valid-lifetime': '4w2d',
    };
    mock.state.singletons['interface/bridge/settings'] = {
      'use-ip-firewall': 'false',
      'allow-fast-path': 'true',
    };
    mock.state.tables['ipv6/nd/prefix'] = [
      {
        '.id': '*1',
        prefix: '2001:db8:10::/64',
        interface: 'bridge',
        autonomous: 'true',
        'on-link': 'true',
        'preferred-lifetime': '1d',
        'valid-lifetime': '7d',
        disabled: 'false',
        comment: 'lan-slaac',
      },
    ];
  });

  it('registers all 15 curated v3.1.1 singletons in CANONICAL_SINGLETON_MENUS and excludes system/watchdog (REQ-321)', () => {
    for (const menu of CURATED_V311_SINGLETONS) {
      expect(CANONICAL_SINGLETON_MENUS.has(menu)).toBe(true);
    }
    expect(CANONICAL_SINGLETON_MENUS.has('system/watchdog')).toBe(false);
  });

  it('provides offline ConsoleSchemaInspector definitions for ipv6/nd/prefix, ipv6/nd/prefix/default and all 15 new singletons (REQ-321)', async () => {
    mock.forcedStatusByPath.set('console/inspect', 403);
    const client = makeWriteClient(mock);
    const inspector = new ConsoleSchemaInspector();
    try {
      const prefixSchema = await inspector.inspectMenu(client, 'ipv6/nd/prefix', '7.25.3');
      expect(prefixSchema.source).toBe('static_compatibility_dictionary');
      expect(prefixSchema.attributes).toContain('on-link');
      expect(prefixSchema.attributes).toContain('prefix');

      for (const menu of CURATED_V311_SINGLETONS) {
        const schema = await inspector.inspectMenu(client, menu, '7.25.3');
        expect(schema.source).toBe('static_compatibility_dictionary');
        expect(schema.attributes.length).toBeGreaterThan(0);
        expect(schema.child_commands).toContain('set');
      }
    } finally {
      await client.close();
    }
  });

  it('plans, executes, and rolls back POST ipv6/nd/prefix/default/set and POST interface/bridge/settings/set (REQ-321)', async () => {
    const client = makeWriteClient(mock);
    try {
      const plan = await prepareRollbackPlan(client, {
        rosPath: 'ipv6/nd/prefix/default/set',
        httpMethod: 'POST',
        payload: {
          'preferred-lifetime': '4h',
          'valid-lifetime': '1d',
          'on-link': 'no',
        },
        shortId: 'sm321a',
      });
      expect(plan.target.isSingleton).toBe(true);
      expect(plan.target.restPath).toBe('ipv6/nd/prefix/default/set');
      expect(plan.beforeState?.['on-link']).toBe('true');
      expect(plan.rollbackScript).toBe(
        '/ipv6/nd/prefix/default set preferred-lifetime="1w" valid-lifetime="4w2d" on-link=yes'
      );

      const res = await executeSafeModeMutation(client, {
        httpMethod: 'POST',
        plan,
        shortId: 'sm321a',
        safemodeSeconds: 60,
      });
      expect(res.status).toBe('APPLIED_AND_VERIFIED');
      expect(mock.state.singletons['ipv6/nd/prefix/default']?.['preferred-lifetime']).toBe('4h');
      expect(mock.state.singletons['ipv6/nd/prefix/default']?.['on-link']).toBe('no');

      const bridgePlan = await prepareRollbackPlan(client, {
        rosPath: 'interface/bridge/settings/set',
        httpMethod: 'POST',
        payload: { 'use-ip-firewall': 'yes' },
        shortId: 'sm321b',
      });
      expect(bridgePlan.target.isSingleton).toBe(true);
      expect(bridgePlan.rollbackScript).toBe('/interface/bridge/settings set use-ip-firewall=no');
    } finally {
      await client.close();
    }
  });

  it('compensates POST ipv6/nd/prefix/default/set via active LIFO REST rollback without [REDACTED] corruption when step 2 fails (REQ-321, REQ-322)', async () => {
    const client = makeWriteClient(mock);
    try {
      const multi = await prepareMultiStepRollbackPlan(client, {
        steps: [
          {
            rosPath: 'ipv6/nd/prefix/default/set',
            httpMethod: 'POST',
            payload: { 'preferred-lifetime': '2h', 'on-link': 'no' },
          },
          {
            rosPath: 'ip/address',
            httpMethod: 'PUT',
            payload: { address: '198.51.100.1/24', interface: 'ether1' },
          },
        ],
        shortId: 'sm321lifo',
      });
      mock.forcedStatusByPath.set('ip/address', 400);

      await expect(
        executeMultiStepSafeMode(client, {
          steps: [
            { httpMethod: 'POST', plan: multi.steps[0]! },
            { httpMethod: 'PUT', plan: multi.steps[1]! },
          ],
          combinedRollbackScript: multi.combinedRollbackScript,
          shortId: 'sm321lifo',
          safemodeSeconds: 60,
        })
      ).rejects.toThrow();

      // Active REST LIFO compensation restored original singleton values (never "[REDACTED]")
      expect(mock.state.singletons['ipv6/nd/prefix/default']?.['preferred-lifetime']).toBe('1w');
      expect(mock.state.singletons['ipv6/nd/prefix/default']?.['on-link']).toBe('true');
    } finally {
      await client.close();
    }
  });

  it('rejects PATCH and DELETE on singletons with dedicated actionable errors while preserving denylist precedence (REQ-321)', () => {
    expect(() =>
      validateMutationTarget('ipv6/nd/prefix/default', 'PATCH', { 'valid-lifetime': '1d' })
    ).toThrow(SafeModeError);
    try {
      validateMutationTarget('ipv6/nd/prefix/default', 'PATCH', { 'valid-lifetime': '1d' });
    } catch (err) {
      expect(err).toBeInstanceOf(SafeModeError);
      expect((err as SafeModeError).code).toBe('SINGLETON_REQUIRES_POST_SET');
      expect((err as SafeModeError).message).toContain('ipv6/nd/prefix/default/set');
    }

    try {
      validateMutationTarget('ipv6/nd/prefix/default', 'DELETE', {});
    } catch (err) {
      expect(err).toBeInstanceOf(SafeModeError);
      expect((err as SafeModeError).code).toBe('SINGLETON_DELETE_UNSUPPORTED');
      expect((err as SafeModeError).message).toContain('ipv6/nd/prefix/default/set');
    }

    // Denylisted singleton still fails closed with DESTRUCTIVE_PATH_BLOCKED
    try {
      validateMutationTarget('system/clock', 'PATCH', { 'time-zone-name': 'UTC' });
    } catch (err) {
      expect(err).toBeInstanceOf(SafeModeError);
      expect((err as SafeModeError).code).toBe('DESTRUCTIVE_PATH_BLOCKED');
    }

    // Non-singleton missing .id preserves MISSING_ITEM_ID
    try {
      validateMutationTarget('ipv6/nd/prefix', 'PATCH', { 'on-link': 'yes' });
    } catch (err) {
      expect(err).toBeInstanceOf(SafeModeError);
      expect((err as SafeModeError).code).toBe('MISSING_ITEM_ID');
    }
  });
});

describe('v3.1.1 REQ-322: Scoped strict-boolean on-link allowlist across all 4 safeMode call sites', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'rb4011-onlink.lab.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  beforeEach(() => {
    mock.forcedStatusByPath.clear();
    mock.state.tables['system/scheduler'] = [];
    mock.state.tables['ipv6/nd/prefix'] = [
      {
        '.id': '*1',
        prefix: '2001:db8:20::/64',
        interface: 'bridge',
        autonomous: 'true',
        'on-link': 'true',
        'preferred-lifetime': '1d',
        'valid-lifetime': '7d',
        comment: 'slaac-main',
      },
      {
        '.id': '*2',
        prefix: '2001:db8:21::/64',
        interface: 'bridge',
        autonomous: 'true',
        'on-link': ':log info rogue',
        comment: 'corrupt-on-link',
      },
    ];
  });

  it('allows strict boolean values for on-link on ipv6/nd/prefix and ipv6/nd/prefix/default (REQ-322)', () => {
    expect(SAFE_NON_SCRIPT_MENU_ATTRS['ipv6/nd/prefix']?.has('on-link')).toBe(true);
    expect(SAFE_NON_SCRIPT_MENU_ATTRS['ipv6/nd/prefix/default']?.has('on-link')).toBe(true);

    for (const boolVal of [true, false, 'true', 'false', 'yes', 'no']) {
      expect(() =>
        validateMutationTarget('ipv6/nd/prefix', 'PUT', {
          prefix: '2001:db8:30::/64',
          interface: 'bridge',
          'on-link': boolVal,
        })
      ).not.toThrow();

      expect(() =>
        validateMutationTarget('ipv6/nd/prefix/default/set', 'POST', {
          'on-link': boolVal,
        })
      ).not.toThrow();
    }
  });

  it('rejects non-boolean on-link payloads, on-link on other menus, and all real script attributes with SCRIPT_ATTRIBUTE_BLOCKED (REQ-322)', () => {
    for (const badVal of [':log info pwn', 'maybe', '', 1, null, 'YES']) {
      expect(() =>
        validateMutationTarget('ipv6/nd/prefix', 'PUT', {
          prefix: '2001:db8:30::/64',
          'on-link': badVal,
        })
      ).toThrow(/SCRIPT_ATTRIBUTE_BLOCKED/);
    }

    // Wrong menu must remain blocked
    expect(() =>
      validateMutationTarget('ip/address', 'PUT', {
        address: '192.0.2.1/24',
        interface: 'bridge',
        'on-link': 'yes',
      })
    ).toThrow(/SCRIPT_ATTRIBUTE_BLOCKED/);

    // Real script attributes stay blocked even on ipv6/nd/prefix
    for (const scriptAttr of [
      'on-event',
      'on-up',
      'on-down',
      'on-master',
      'on-backup',
      'on-fail',
      'on-login',
      'on-logout',
      'on-acquire',
      'lease-script',
      'up-script',
      'down-script',
      'script',
    ]) {
      expect(() =>
        validateMutationTarget('ipv6/nd/prefix', 'PUT', {
          prefix: '2001:db8:30::/64',
          [scriptAttr]: ':log info x',
        })
      ).toThrow(/SCRIPT_ATTRIBUTE_BLOCKED/);
    }
  });

  it('preserves boolean on-link across PATCH beforeState, DELETE rollback reconstruction, and fails closed on anomalous non-boolean beforeState (REQ-322)', async () => {
    const client = makeWriteClient(mock);
    try {
      // PATCH preserves boolean beforeState['on-link'] and builds clean rollback
      const patchPlan = await prepareRollbackPlan(client, {
        rosPath: 'ipv6/nd/prefix/*1',
        httpMethod: 'PATCH',
        payload: { 'on-link': false },
        shortId: 'sm322p',
      });
      expect(patchPlan.beforeState?.['on-link']).toBe('true');
      expect(patchPlan.rollbackScript).toBe('/ipv6/nd/prefix set [find .id="*1"] on-link=yes');

      // DELETE on ipv6/nd/prefix/*1 succeeds (no NON_RECONSTRUCTIBLE_DELETE) and restores on-link=yes
      const deletePlan = await prepareRollbackPlan(client, {
        rosPath: 'ipv6/nd/prefix/*1',
        httpMethod: 'DELETE',
        payload: {},
        shortId: 'sm322d',
      });
      expect(deletePlan.beforeState?.['on-link']).toBe('true');
      expect(deletePlan.rollbackScript).toContain('on-link=yes');

      // Anomalous non-boolean beforeState['on-link'] is redacted on PATCH and fails closed on DELETE
      const corruptPatch = await prepareRollbackPlan(client, {
        rosPath: 'ipv6/nd/prefix/*2',
        httpMethod: 'PATCH',
        payload: { comment: 'repaired' },
        shortId: 'sm322c',
      });
      expect(corruptPatch.beforeState?.['on-link']).toBe('[REDACTED]');

      await expect(
        prepareRollbackPlan(client, {
          rosPath: 'ipv6/nd/prefix/*2',
          httpMethod: 'DELETE',
          payload: {},
          shortId: 'sm322x',
        })
      ).rejects.toMatchObject({ code: 'NON_RECONSTRUCTIBLE_DELETE' });
    } finally {
      await client.close();
    }
  });
});

describe('v3.1.1 REQ-323 & REQ-324: Elicitation diagnostics, mcp-config --approval-mode & doctor reporting', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'rb4011-cli.lab.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  beforeEach(() => {
    mock.forcedStatusByPath.clear();
    mock.state.tables['system/scheduler'] = [];
    mock.state.singletons['ipv6/nd/prefix/default'] = {
      autonomous: 'true',
      'on-link': 'true',
      'preferred-lifetime': '1w',
      'valid-lifetime': '4w2d',
    };
    mock.state.tables['ppp/active'] = [
      {
        '.id': '*A1',
        name: 'sub-01',
        address: '100.64.0.10',
        service: 'pppoe',
      },
    ];
  });

  it('distinguishes ELICITATION_DECLINED, ELICITATION_CANCELED, ELICITATION_UNAVAILABLE_ON_TRANSPORT and ELICITATION_TRANSPORT_ERROR without consuming proposal (REQ-323)', async () => {
    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_APPROVAL_MODE: 'auto',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const registry = new MikrotikClientRegistry(inv);
    const planner = new MutationPlanner(inv, registry);
    try {
      const planned = await planner.planNetworkChange({
        router_id: 'default',
        ros_path: 'ipv6/nd/prefix/default/set',
        http_method: 'POST',
        payload: { 'valid-lifetime': '2d' },
        justification: 'test elicitation outcomes',
      });
      const proposalId = planned.proposal_id as string;
      const confirmationCode = planned.confirmation_code as string;

      // 1. ELICITATION_CANCELED -> includes code-only hint, proposal stays unconsumed
      await expect(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          requestHumanApproval: async () => ({
            approved: false,
            code: 'ELICITATION_CANCELED',
            reason: 'Client canceled prompt.',
          }),
        })
      ).rejects.toMatchObject({
        code: 'ELICITATION_CANCELED',
        message: expect.stringContaining('MIKROTIK_APPROVAL_MODE=code-only'),
      });

      // 2. ELICITATION_UNAVAILABLE_ON_TRANSPORT -> includes code-only hint, proposal still unconsumed
      await expect(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          requestHumanApproval: async () => ({
            approved: false,
            code: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
            reason: 'Method not found (-32601).',
          }),
        })
      ).rejects.toMatchObject({
        code: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
        message: expect.stringContaining('MIKROTIK_APPROVAL_MODE=code-only'),
      });

      // 3. ELICITATION_TRANSPORT_ERROR -> includes code-only hint, proposal still unconsumed
      await expect(
        planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          requestHumanApproval: async () => ({
            approved: false,
            code: 'ELICITATION_TRANSPORT_ERROR',
            reason: 'Request timed out.',
          }),
        })
      ).rejects.toMatchObject({
        code: 'ELICITATION_TRANSPORT_ERROR',
        message: expect.stringContaining('MIKROTIK_APPROVAL_MODE=code-only'),
      });

      // 4. ELICITATION_DECLINED -> explicit human decline (no headless hint)
      try {
        await planner.applyPlannedChange({
          proposal_id: proposalId,
          confirmation_code: confirmationCode,
          requestHumanApproval: async () => ({
            approved: false,
            code: 'ELICITATION_DECLINED',
            reason: 'Operator declined.',
          }),
        });
        expect.unreachable('Expected ELICITATION_DECLINED');
      } catch (err) {
        expect(err).toBeInstanceOf(SafeModeError);
        expect((err as SafeModeError).code).toBe('ELICITATION_DECLINED');
        expect((err as SafeModeError).message).not.toContain('MIKROTIK_APPROVAL_MODE=code-only');
      }

      // 5. Same proposal still succeeds on accept
      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        requestHumanApproval: async () => ({ approved: true }),
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');

      // 6. Parity on reconnectPppoeSession: decline, cancel, -32601, and transport error leave PPPoE session intact
      const pppCases = [
        {
          code: 'ELICITATION_DECLINED' as const,
          reason: 'Operator declined.',
          expectHint: false,
        },
        {
          code: 'ELICITATION_CANCELED' as const,
          reason: 'Canceled by headless daemon.',
          expectHint: true,
        },
        {
          code: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT' as const,
          reason: 'Method not found (-32601).',
          expectHint: true,
        },
        {
          code: 'ELICITATION_TRANSPORT_ERROR' as const,
          reason: 'Request timed out.',
          expectHint: true,
        },
      ];
      for (const tc of pppCases) {
        try {
          await planner.reconnectPppoeSession({
            router_id: 'default',
            pppoe_username: 'sub-01',
            reason: `test ${tc.code} parity`,
            confirm: true,
            requestHumanApproval: async () => ({
              approved: false,
              code: tc.code,
              reason: tc.reason,
            }),
          });
          expect.unreachable(`Expected ${tc.code}`);
        } catch (err) {
          expect(err).toBeInstanceOf(SafeModeError);
          expect((err as SafeModeError).code).toBe(tc.code);
          if (tc.expectHint) {
            expect((err as SafeModeError).message).toContain('MIKROTIK_APPROVAL_MODE=code-only');
          } else {
            expect((err as SafeModeError).message).not.toContain(
              'MIKROTIK_APPROVAL_MODE=code-only'
            );
          }
        }
        expect(mock.state.tables['ppp/active']).toHaveLength(1);
      }

      // 7. elicitation-required without transport callback -> ELICITATION_UNAVAILABLE_ON_TRANSPORT with operational hint
      await expect(
        planner.reconnectPppoeSession({
          router_id: 'default',
          pppoe_username: 'sub-01',
          reason: 'test elicitation-required missing callback hint',
          confirm: true,
          approvalMode: 'elicitation-required',
        })
      ).rejects.toMatchObject({
        code: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
        message: expect.stringContaining('MIKROTIK_APPROVAL_MODE=code-only'),
      });
    } finally {
      await registry.closeAll();
    }
  });

  it('supports --approval-mode across mcp-config --print, --install, all client formats, help and shell completions (REQ-323)', () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-v311-cfg-'));
    try {
      // Default omits MIKROTIK_APPROVAL_MODE
      const defaultOut = runMcpConfigCli(['--client', 'antigravity'], { homeDir: tmpHome });
      expect(defaultOut.exitCode).toBe(0);
      expect(defaultOut.output).not.toContain('MIKROTIK_APPROVAL_MODE');

      // --print across JSON, OpenCode, Zed, Codex TOML, Continue YAML, Goose YAML, Hermes YAML, and CLI add commands
      const clientsToVerify = [
        { client: 'antigravity', expected: '"MIKROTIK_APPROVAL_MODE": "code-only"' },
        { client: 'opencode', expected: '"MIKROTIK_APPROVAL_MODE": "code-only"' },
        { client: 'zed', expected: '"MIKROTIK_APPROVAL_MODE": "code-only"' },
        { client: 'codex', expected: 'MIKROTIK_APPROVAL_MODE = "code-only"' },
        { client: 'continue', expected: 'MIKROTIK_APPROVAL_MODE: "code-only"' },
        { client: 'goose', expected: 'MIKROTIK_APPROVAL_MODE: "code-only"' },
        { client: 'claude-code', expected: 'claude mcp add -e MIKROTIK_APPROVAL_MODE=code-only' },
        { client: 'gemini-cli', expected: 'gemini mcp add -e MIKROTIK_APPROVAL_MODE=code-only' },
        { client: 'vscode', expected: '"MIKROTIK_APPROVAL_MODE":"code-only"' },
      ] as const;

      for (const tc of clientsToVerify) {
        const res = runMcpConfigCli(['--client', tc.client, '--approval-mode', 'code-only'], {
          homeDir: tmpHome,
        });
        expect(res.exitCode).toBe(0);
        expect(res.output).toContain(tc.expected);
      }

      // --install persists MIKROTIK_APPROVAL_MODE across JSON, Codex TOML, Goose YAML, Continue YAML, OpenCode & Hermes YAML
      fs.mkdirSync(path.join(tmpHome, '.hermes'), { recursive: true });
      fs.writeFileSync(path.join(tmpHome, '.hermes', 'config.yaml'), 'mcp_servers: {}\n', 'utf8');
      for (const installClient of [
        'antigravity',
        'opencode',
        'codex',
        'goose',
        'continue',
        'hermes',
      ]) {
        const inst = runMcpConfigCli(
          ['--client', installClient, '--install', '--approval-mode', 'code-only', '--json'],
          { homeDir: tmpHome, platform: 'linux' }
        );
        expect(inst.exitCode).toBe(0);
        const parsed = JSON.parse(inst.output) as {
          results: Array<{ target_path: string; status: string }>;
        };
        expect(parsed.results[0]?.status).toBe('installed');
        const written = fs.readFileSync(parsed.results[0]!.target_path, 'utf8');
        expect(written).toContain('MIKROTIK_APPROVAL_MODE');
        expect(written).toContain('code-only');
      }

      // Invalid --approval-mode fails fast
      const invalid = runMcpConfigCli(['--client', 'antigravity', '--approval-mode', 'bogus'], {
        homeDir: tmpHome,
      });
      expect(invalid.exitCode).toBe(1);
      expect(invalid.output).toContain("Invalid --approval-mode 'bogus'");

      // Help and shell completions expose --approval-mode and enum values
      const helpOut = runMcpConfigCli(['--help'], { homeDir: tmpHome });
      expect(helpOut.output).toContain('--approval-mode');
      expect(helpOut.output).toContain('code-only');

      for (const shell of ['bash', 'zsh', 'fish'] as const) {
        const comp = runCompletionCli([shell]);
        expect(comp.exitCode).toBe(0);
        expect(comp.output).toContain(shell === 'fish' ? "-l 'approval-mode'" : '--approval-mode');
        expect(comp.output).toContain('code-only');
        expect(comp.output).toContain('elicitation-required');
      }
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it('exposes informational approval_mode and approval_hint in doctor (--json and text) without failing --strict (REQ-323, REQ-324)', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-v311-doc-'));
    try {
      const baseEnv = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      };

      // 1. Mutations enabled + auto -> approval_hint shown, --strict STILL passes (exit 0)
      const autoMutJson = await runDoctorCli(['--offline', '--strict', '--json'], {
        env: { ...baseEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(autoMutJson.exitCode).toBe(0);
      const report1 = JSON.parse(autoMutJson.output) as DoctorReport;
      expect(report1.approval_mode).toBe('auto');
      expect(report1.approval_hint).toContain('MIKROTIK_APPROVAL_MODE=code-only');

      const autoMutText = await runDoctorCli(['--offline'], {
        env: { ...baseEnv, MIKROTIK_ENABLE_MUTATIONS: 'true' },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(autoMutText.exitCode).toBe(0);
      expect(autoMutText.output).toContain('Approval Mode:   auto');
      expect(autoMutText.output).toContain('Approval Hint:');

      // 2. Mutations enabled + code-only -> no approval_hint
      const codeOnlyJson = await runDoctorCli(['--offline', '--json'], {
        env: {
          ...baseEnv,
          MIKROTIK_ENABLE_MUTATIONS: 'true',
          MIKROTIK_APPROVAL_MODE: 'code-only',
        },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(codeOnlyJson.exitCode).toBe(0);
      const report2 = JSON.parse(codeOnlyJson.output) as DoctorReport;
      expect(report2.approval_mode).toBe('code-only');
      expect(report2.approval_hint).toBeUndefined();

      // 3. Mutations disabled + auto -> no approval_hint
      const roJson = await runDoctorCli(['--offline', '--json'], {
        env: baseEnv,
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(roJson.exitCode).toBe(0);
      const report3 = JSON.parse(roJson.output) as DoctorReport;
      expect(report3.approval_mode).toBe('auto');
      expect(report3.approval_hint).toBeUndefined();

      // 4. Invalid MIKROTIK_APPROVAL_MODE -> inventory_valid=false, approval_mode='invalid'
      const invalidJson = await runDoctorCli(['--offline', '--json'], {
        env: { ...baseEnv, MIKROTIK_APPROVAL_MODE: 'bogus' },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(invalidJson.exitCode).toBe(1);
      const report4 = JSON.parse(invalidJson.output) as DoctorReport;
      expect(report4.approval_mode).toBe('invalid');
      expect(report4.approval_hint).toBeUndefined();

      // 5. Inventory error with unset or valid MIKROTIK_APPROVAL_MODE -> preserves parsed mode
      const brokenInvDefault = await runDoctorCli(['--offline', '--json'], {
        env: { MIKROTIK_HOST: 'http://insecure.invalid' },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(brokenInvDefault.exitCode).toBe(1);
      expect((JSON.parse(brokenInvDefault.output) as DoctorReport).approval_mode).toBe('auto');

      const brokenInvCodeOnly = await runDoctorCli(['--offline', '--json'], {
        env: {
          MIKROTIK_HOST: 'http://insecure.invalid',
          MIKROTIK_APPROVAL_MODE: 'code-only',
        },
        homeDir: tmpHome,
        cwd: tmpHome,
      });
      expect(brokenInvCodeOnly.exitCode).toBe(1);
      expect((JSON.parse(brokenInvCodeOnly.output) as DoctorReport).approval_mode).toBe(
        'code-only'
      );
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
