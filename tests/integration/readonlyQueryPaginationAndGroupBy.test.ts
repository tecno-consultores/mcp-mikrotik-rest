// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const closables: { close(): Promise<void> }[] = [];

afterEach(async () => {
  while (closables.length > 0) {
    await closables.pop()!.close();
  }
});

describe('Integration: mikrotik_query_readonly pagination, group_by & dynamic over MCP SDK transport (REQ-325..REQ-329)', () => {
  it('REQ-325..REQ-329: chains offset->next_offset pagination, aggregates >100 rows with group_by, returns dynamic, and enforces fail-closed guards over InMemoryTransport', async () => {
    const mock = new MockRouterOsServer({ identity: 'int-ro-edge' });
    await mock.start();
    closables.push(mock);

    // Seed 125 address-list entries across 3 lists (mix of static & dynamic)
    const seeded: Record<string, unknown>[] = [];
    for (let i = 0; i < 70; i += 1) {
      seeded.push({
        '.id': `*s${i}`,
        list: 'spamhaus-drop',
        address: `198.51.100.${(i % 250) + 1}`,
        dynamic: i % 2 === 0 ? 'true' : 'false',
        disabled: 'false',
      });
    }
    for (let i = 0; i < 40; i += 1) {
      seeded.push({
        '.id': `*a${i}`,
        list: 'admin-allow',
        address: `10.10.0.${i + 1}`,
        dynamic: 'false',
        disabled: 'false',
      });
    }
    for (let i = 0; i < 15; i += 1) {
      seeded.push({
        '.id': `*t${i}`,
        list: 'temp-block',
        address: `203.0.113.${i + 1}`,
        dynamic: 'true',
        disabled: 'false',
      });
    }
    mock.state.tables['ip/firewall/address-list'] = seeded;

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);

    const server = bundle.createMcpServer({ transportMode: 'stdio' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'int-query-client', version: '1.0.0' }, { capabilities: {} });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    closables.push({
      close: async () => {
        await client.close();
        await server.close();
      },
    });

    // 1. listTools exposes updated inputSchema descriptions & group_by
    const listed = await client.listTools();
    const queryTool = listed.tools.find((t) => t.name === 'mikrotik_query_readonly');
    expect(queryTool).toBeDefined();
    const schemaProps = (
      queryTool!.inputSchema as { properties: Record<string, Record<string, unknown>> }
    ).properties;
    expect(String(schemaProps.limit?.description)).toContain('next_offset');
    expect(String(schemaProps.group_by?.description)).toContain('.proplist');

    // 2. Single-call group_by over 125 rows + drill-down with returned value
    const groupRes = await client.callTool({
      name: 'mikrotik_query_readonly',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        group_by: 'list',
        limit: 2,
      },
    });
    expect(groupRes.isError).not.toBe(true);
    const groupSc = groupRes.structuredContent as {
      group_by: string;
      total_available: number;
      total_groups: number;
      returned_count: number;
      total_returned: number;
      has_more: boolean;
      truncated: boolean;
      next_offset: number;
      pagination_hint: string;
      groups: Array<{ value: string; count: number }>;
      items: unknown[];
    };
    expect(groupSc.group_by).toBe('list');
    expect(groupSc.total_available).toBe(125);
    expect(groupSc.total_groups).toBe(3);
    expect(groupSc.returned_count).toBe(2);
    expect(groupSc.total_returned).toBe(2);
    expect(groupSc.has_more).toBe(true);
    expect(groupSc.truncated).toBe(true);
    expect(groupSc.next_offset).toBe(2);
    expect(groupSc.pagination_hint).toContain('offset=2');
    expect(groupSc.items).toEqual([]);
    expect(groupSc.groups).toEqual([
      { value: 'spamhaus-drop', count: 70 },
      { value: 'admin-allow', count: 40 },
    ]);

    // 3. Paginate groups using next_offset
    const groupPage2 = await client.callTool({
      name: 'mikrotik_query_readonly',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        group_by: 'list',
        limit: 2,
        offset: groupSc.next_offset,
      },
    });
    const groupSc2 = groupPage2.structuredContent as {
      has_more: boolean;
      truncated: boolean;
      next_offset?: number;
      pagination_hint?: string;
      groups: Array<{ value: string; count: number }>;
    };
    expect(groupSc2.has_more).toBe(false);
    expect(groupSc2.truncated).toBe(false);
    expect(groupSc2.next_offset).toBeUndefined();
    expect(groupSc2.pagination_hint).toBeUndefined();
    expect(groupSc2.groups).toEqual([{ value: 'temp-block', count: 15 }]);

    // 4. Chained row pagination (limit 100 -> next_offset 100 -> remaining 25) + dynamic attribute present by default
    const rowPage1 = await client.callTool({
      name: 'mikrotik_query_readonly',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        limit: 100,
      },
    });
    const rowSc1 = rowPage1.structuredContent as {
      total_available: number;
      returned_count: number;
      has_more: boolean;
      next_offset: number;
      pagination_hint: string;
      items: Array<Record<string, unknown>>;
    };
    expect(rowSc1.total_available).toBe(125);
    expect(rowSc1.returned_count).toBe(100);
    expect(rowSc1.has_more).toBe(true);
    expect(rowSc1.next_offset).toBe(100);
    expect(rowSc1.pagination_hint).toContain('offset=100');
    expect(rowSc1.items[0]?.dynamic).toBe('true');
    expect(rowSc1.items[1]?.dynamic).toBe('false');

    const rowPage2 = await client.callTool({
      name: 'mikrotik_query_readonly',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ip/firewall/address-list',
        limit: 100,
        offset: rowSc1.next_offset,
      },
    });
    const rowSc2 = rowPage2.structuredContent as {
      returned_count: number;
      has_more: boolean;
      next_offset?: number;
      pagination_hint?: string;
    };
    expect(rowSc2.returned_count).toBe(25);
    expect(rowSc2.has_more).toBe(false);
    expect(rowSc2.next_offset).toBeUndefined();
    expect(rowSc2.pagination_hint).toBeUndefined();

    // 5. Fail-closed errors over MCP transport: invalid group_by (-32602), unfiltered ip/route (-32602), denylisted ppp/secret (isError)
    await expect(
      client.callTool({
        name: 'mikrotik_query_readonly',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'ip/firewall/address-list',
          group_by: 'INVALID_UPPER',
        },
      })
    ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });

    await expect(
      client.callTool({
        name: 'mikrotik_query_readonly',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'ip/route',
          group_by: 'routing-table',
        },
      })
    ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });

    const blockedRes = await client.callTool({
      name: 'mikrotik_query_readonly',
      arguments: {
        router_id: 'edge-01',
        ros_path: 'ppp/secret',
        group_by: 'name',
      },
    });
    expect(blockedRes.isError).toBe(true);
    expect((blockedRes.structuredContent as { code: string }).code).toBe('DENYLISTED_PATH');
  });
});
