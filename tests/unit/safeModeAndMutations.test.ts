// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikClientRegistry } from '../../src/mikrotik/client.js';
import { SafeModeError } from '../../src/mikrotik/safeMode.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { WriteGateDeniedError } from '../../src/services/topology.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Safe Mode 60s & Two-Phase Mutation Planner', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-01.isp.local' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function createPlanner(enableMutations = true) {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: enableMutations ? 'true' : 'false',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const clients = new MikrotikClientRegistry(inv);
    return { planner: new MutationPlanner(inv, clients), clients };
  }

  it('denies planning when mutations are disabled (fail-closed)', async () => {
    const { planner, clients } = createPlanner(false);
    try {
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/firewall/address-list',
          http_method: 'PUT',
          payload: { list: 'ALLOW', address: '198.51.100.99' },
          justification: 'Test blocked',
        })
      ).rejects.toThrow(WriteGateDeniedError);
    } finally {
      await clients.closeAll();
    }
  });

  it('executes PUT create with [mcp-sm:<id>] comment marker, dry_run without consuming, single-use replay block, and least-privilege scheduler policy', async () => {
    const { planner, clients } = createPlanner(true);
    try {
      const plan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        http_method: 'PUT',
        payload: { list: 'ALLOW', address: '198.51.100.99', comment: 'Partner' },
        justification: 'Allow partner IP',
      });
      expect(plan.status).toBe('PLANNED');
      expect(plan.router_mutated).toBe(false);
      expect(String(plan.rollback_script_preview)).toContain(
        '/ip/firewall/address-list remove [find comment~'
      );
      const proposalId = String(plan.proposal_id);
      const confirmationCode = String(plan.confirmation_code);

      // Wrong confirmation code rejected
      await expect(
        planner.applyPlannedChange({ proposal_id: proposalId, confirmation_code: 'wrong-code' })
      ).rejects.toThrow(SafeModeError);

      // dry_run=true does NOT consume proposal and does NOT mutate router
      const dryRun = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        dry_run: true,
      });
      expect(dryRun.status).toBe('DRY_RUN_PREVIEW');
      expect(dryRun.proposal_consumed).toBe(false);

      // Real apply arms least-privilege scheduler at router clock + 60s (midnight rollover!), applies, verifies, disarms
      const reqCountBefore = mock.requests.length;
      const applied = await planner.applyPlannedChange({
        proposal_id: proposalId,
        confirmation_code: confirmationCode,
        safemode_seconds: 60,
      });
      expect(applied.status).toBe('APPLIED_AND_VERIFIED');
      expect(applied.proposal_consumed).toBe(true);
      expect(mock.state.tables['system/scheduler']).toHaveLength(0);

      const schedulerAddReq = mock.requests
        .slice(reqCountBefore)
        .find((r) => r.path === 'system/scheduler/add');
      expect(schedulerAddReq).toBeDefined();
      const schedBody = schedulerAddReq!.body as Record<string, unknown>;
      expect(schedBody.policy).toBe('read,write,policy,test');
      expect(schedBody['start-date']).toBe('2026-12-07');
      expect(schedBody['start-time']).toBe('00:00:30');

      // Replay rejected because proposal was single-use
      await expect(
        planner.applyPlannedChange({ proposal_id: proposalId, confirmation_code: confirmationCode })
      ).rejects.toThrow(SafeModeError);
    } finally {
      await clients.closeAll();
    }
  });

  it('supports PATCH update (.id in path & payload), singleton POST /set, DELETE non-dynamic, and blocks dynamic [D] entries', async () => {
    const { planner, clients } = createPlanner(true);
    try {
      // PATCH with .id at end of ros_path
      const patchPlan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/firewall/filter/*2',
        http_method: 'PATCH',
        payload: { comment: 'Updated MGMT comment' },
        justification: 'Clarify comment',
      });
      expect(String(patchPlan.rollback_script_preview)).toContain(
        '/ip/firewall/filter set [find .id="*2"] comment="Allow MGMT rate-limited"'
      );
      const patched = await planner.applyPlannedChange({
        proposal_id: String(patchPlan.proposal_id),
        confirmation_code: String(patchPlan.confirmation_code),
      });
      expect(patched.status).toBe('APPLIED_AND_VERIFIED');

      // Singleton POST ip/dns/set
      const dnsPlan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1,8.8.8.8' },
        justification: 'Update upstream DNS',
      });
      expect(String(dnsPlan.rollback_script_preview)).toContain(
        '/ip/dns set servers="1.1.1.1,9.9.9.9"'
      );
      const dnsApplied = await planner.applyPlannedChange({
        proposal_id: String(dnsPlan.proposal_id),
        confirmation_code: String(dnsPlan.confirmation_code),
      });
      expect(dnsApplied.status).toBe('APPLIED_AND_VERIFIED');

      // DELETE non-dynamic entry strips runtime attrs (incl. creation-time) and formats CLI booleans as yes/no
      mock.state.tables['ip/firewall/address-list']!.push({
        '.id': '*99',
        list: 'TEMP',
        address: '203.0.113.77',
        disabled: 'false',
        comment: 'true',
        'creation-time': '2026-12-06 23:24:12',
        dynamic: 'false',
        running: 'true',
      });
      const delPlan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        http_method: 'DELETE',
        payload: { '.id': '*99' },
        justification: 'Remove temp entry',
      });
      const delRollback = String(delPlan.rollback_script_preview);
      expect(delRollback).toContain('[:len [/ip/firewall/address-list find .id="*99"]] = 0');
      expect(delRollback).toContain('/ip/firewall/address-list add');
      const addClause = delRollback.split('/ip/firewall/address-list add')[1] ?? '';
      expect(addClause).not.toContain('.id=');
      expect(addClause).not.toContain('creation-time=');
      expect(addClause).toContain('disabled=no');
      expect(addClause).not.toContain('disabled="false"');
      expect(addClause).toContain('comment="true"');
      const deleted = await planner.applyPlannedChange({
        proposal_id: String(delPlan.proposal_id),
        confirmation_code: String(delPlan.confirmation_code),
      });
      expect(deleted.status).toBe('APPLIED_AND_VERIFIED');

      // PATCH boolean rollback converts REST "true" -> CLI yes
      mock.state.tables['ip/firewall/address-list']!.push({
        '.id': '*98',
        list: 'TEMP',
        address: '203.0.113.78',
        disabled: 'true',
        dynamic: 'false',
      });
      const boolPatchPlan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list/*98',
        http_method: 'PATCH',
        payload: { disabled: 'false' },
        justification: 'Enable temporary entry',
      });
      expect(String(boolPatchPlan.rollback_script_preview)).toContain('disabled=yes');
      expect(String(boolPatchPlan.rollback_script_preview)).not.toContain('disabled="true"');

      // Reject dynamic [D] entry mutation/delete
      mock.state.tables['ip/firewall/address-list']!.push({
        '.id': '*D1',
        list: 'DYN',
        address: '203.0.113.88',
        dynamic: 'true',
      });
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/firewall/address-list/*D1',
          http_method: 'DELETE',
          payload: {},
          justification: 'Attempt dynamic delete',
        })
      ).rejects.toThrow(/dynamic/i);

      // Reject PUT on singleton menu (comment marker unsupported)
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'ip/dns',
          http_method: 'PUT',
          payload: { servers: '1.1.1.1' },
          justification: 'Invalid PUT singleton',
        })
      ).rejects.toThrow(SafeModeError);
    } finally {
      await clients.closeAll();
    }
  });

  it('preserves rollback scheduler intact on simulated network blackout (SAFE_MODE_ROLLBACK_TRIGGERED)', async () => {
    const { planner, clients } = createPlanner(true);
    try {
      const plan = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/firewall/filter/*2',
        http_method: 'PATCH',
        payload: { comment: 'Risky firewall edit' },
        justification: 'Simulate lockout',
      });
      mock.simulateBlackoutOnPath = 'system/identity';
      await expect(
        planner.applyPlannedChange({
          proposal_id: String(plan.proposal_id),
          confirmation_code: String(plan.confirmation_code),
          safemode_seconds: 45,
        })
      ).rejects.toThrow(/Rollback scheduler 'mcp-safemode-/);
      // Rollback scheduler MUST remain intact on the router!
      expect(mock.state.tables['system/scheduler']!.length).toBeGreaterThanOrEqual(1);
      const surviving = mock.state.tables['system/scheduler']![0]!;
      expect(String(surviving.name)).toMatch(/^mcp-safemode-/);
      expect(String(surviving['on-event'])).toContain('/ip/firewall/filter set');
    } finally {
      mock.simulateBlackoutOnPath = null;
      mock.state.tables['system/scheduler'] = [];
      await clients.closeAll();
    }
  });

  it('supports PPPoE session preview and confirmed disconnect plus proposal TTL expiration', async () => {
    const { planner, clients } = createPlanner(true);
    try {
      // TTL expiration test
      const t0 = 1_000_000;
      const expiring = await planner.planNetworkChange(
        {
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '9.9.9.9' },
          justification: 'TTL check',
        },
        t0
      );
      await expect(
        planner.applyPlannedChange(
          {
            proposal_id: String(expiring.proposal_id),
            confirmation_code: String(expiring.confirmation_code),
          },
          t0 + 6 * 60 * 1000
        )
      ).rejects.toThrow(SafeModeError);

      // PPPoE preview & confirmed disconnect
      const preview = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-pppoe-01',
        reason: 'Customer IP refresh',
        confirm: false,
      });
      expect(preview.status).toBe('PREVIEW_ONLY');
      expect(preview.disconnected).toBe(false);

      const disconnected = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-pppoe-01',
        reason: 'Customer IP refresh',
        confirm: true,
      });
      expect(disconnected.status).toBe('DISCONNECTED');
      expect(disconnected.disconnected).toBe(true);

      const missing = await planner.reconnectPppoeSession({
        router_id: 'edge-01',
        pppoe_username: 'cust-pppoe-01',
        reason: 'Already disconnected',
        confirm: true,
      });
      expect(missing.status).toBe('SESSION_NOT_FOUND');
    } finally {
      await clients.closeAll();
    }
  });

  it('strips RouterOS v7 route & WireGuard read-only attrs while preserving peer public-key on DELETE rollback', async () => {
    const { planner, clients } = createPlanner(true);
    try {
      // 1) Static /ip/route DELETE rollback strips immediate-gw, local-address, static, ecmp, hw-offloaded
      //    and emits bare `blackhole` when RouterOS REST returns `"blackhole": ""`
      mock.state.tables['ip/route'] = [
        ...(mock.state.tables['ip/route'] ?? []),
        {
          '.id': '*A77',
          'dst-address': '198.51.100.0/24',
          blackhole: '',
          distance: '250',
          disabled: 'false',
          dynamic: 'false',
          active: 'true',
          static: 'true',
          ecmp: 'false',
          'hw-offloaded': 'false',
          'immediate-gw': 'blackhole',
          'local-address': '10.0.0.1',
          comment: 'rfc5737-test [mcp-sm:a1b2c3d4]',
        },
      ];
      const routeDel = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'ip/route/*A77',
        http_method: 'DELETE',
        payload: {},
        justification: 'Remove test blackhole route',
      });
      const routeRb = String(routeDel.rollback_script_preview);
      expect(routeRb).toContain('/ip/route add');
      expect(routeRb).toContain('dst-address="198.51.100.0/24"');
      expect(routeRb).toContain(' blackhole ');
      expect(routeRb).not.toContain('blackhole=');
      expect(routeRb).toContain('comment="rfc5737-test [mcp-sm:a1b2c3d4]"');
      expect(routeRb).not.toContain('immediate-gw=');
      expect(routeRb).not.toContain('local-address=');
      expect(routeRb).not.toContain('static=');
      expect(routeRb).not.toContain('ecmp=');
      expect(routeRb).not.toContain('hw-offloaded=');

      // 2a) /interface/wireguard DELETE refuses to serialize plaintext private-key into scheduler on-event
      mock.state.tables['interface/wireguard'] = [
        {
          '.id': '*B01',
          name: 'wg-lab',
          mtu: '1420',
          'listen-port': '51820',
          'private-key': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          'public-key': 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          running: 'true',
          disabled: 'false',
          comment: 'wg-unit-test',
        },
      ];
      await expect(
        planner.planNetworkChange({
          router_id: 'edge-01',
          ros_path: 'interface/wireguard/*B01',
          http_method: 'DELETE',
          payload: {},
          justification: 'Remove test WireGuard interface with exposed private-key',
        })
      ).rejects.toThrow(/Refusing to serialize sensitive attribute/);

      // 2b) Least-privilege /interface/wireguard DELETE (private-key omitted by RouterOS) strips read-only public-key
      mock.state.tables['interface/wireguard'] = [
        {
          '.id': '*B02',
          name: 'wg-lab',
          mtu: '1420',
          'listen-port': '51820',
          'public-key': 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          running: 'true',
          disabled: 'false',
          comment: 'wg-unit-test',
        },
      ];
      const wgDel = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'interface/wireguard/*B02',
        http_method: 'DELETE',
        payload: {},
        justification: 'Remove test WireGuard interface',
      });
      const wgRb = String(wgDel.rollback_script_preview);
      expect(wgRb).toContain('/interface/wireguard add');
      expect(wgRb).toContain('name="wg-lab"');
      expect(wgRb).not.toContain('public-key=');
      expect(wgRb).not.toContain('running=');
      expect(wgRb).not.toContain('private-key=');

      // 3) /interface/wireguard/peers DELETE rollback PRESERVES writable public-key and strips runtime telemetry
      mock.state.tables['interface/wireguard/peers'] = [
        {
          '.id': '*C01',
          interface: 'wg-lab',
          'public-key': 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
          'allowed-address': '198.51.100.2/32',
          'persistent-keepalive': '25s',
          'current-endpoint-address': '203.0.113.5',
          'current-endpoint-port': '51820',
          'last-handshake': '12s',
          rx: '1024',
          tx: '2048',
          disabled: 'false',
          dynamic: 'false',
        },
      ];
      const peerDel = await planner.planNetworkChange({
        router_id: 'edge-01',
        ros_path: 'interface/wireguard/peers/*C01',
        http_method: 'DELETE',
        payload: {},
        justification: 'Remove test WireGuard peer',
      });
      const peerRb = String(peerDel.rollback_script_preview);
      expect(peerRb).toContain('/interface/wireguard/peers add');
      expect(peerRb).toContain('public-key="CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="');
      expect(peerRb).not.toContain('current-endpoint-address=');
      expect(peerRb).not.toContain('current-endpoint-port=');
      expect(peerRb).not.toContain('last-handshake=');
      expect(peerRb).not.toContain(' rx=');
      expect(peerRb).not.toContain(' tx=');
    } finally {
      delete mock.state.tables['interface/wireguard'];
      delete mock.state.tables['interface/wireguard/peers'];
      await clients.closeAll();
    }
  });
});
