// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../src/mcp/outputSchemas.js';
import {
  validateStructuredPayloadAgainstSchema,
  type JsonSchemaNode,
} from '../../src/mcp/outputValidator.js';
import { dispatchToolCall } from '../../src/mcp/tools.js';
import { DIAGNOSTIC_TOOLS } from '../../src/mcp/tools/diagnostics.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import {
  DEFAULT_HIGH_CARDINALITY_PROPLISTS,
  MAX_READONLY_GROUP_BY_LEN,
  MAX_READONLY_OFFSET,
  ReadonlyGuardError,
  validateReadonlyGroupBy,
} from '../../src/mikrotik/readonlyGuard.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { executeReadonlyQuery } from '../../src/services/diagnostics/logs.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const READONLY_OUTPUT_SCHEMA = TOOL_OUTPUT_SCHEMAS.mikrotik_query_readonly as JsonSchemaNode;

function makeClient(mock: MockRouterOsServer): {
  inv: ReturnType<typeof loadFleetInventory>;
  client: MikrotikRestClient;
} {
  const env: NodeJS.ProcessEnv = {
    MIKROTIK_HOST: mock.origin,
    MIKROTIK_USERNAME: mock.username,
    MIKROTIK_PASSWORD: mock.password,
    MIKROTIK_ROUTER_ID: 'edge-01',
    MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
  };
  const inv = loadFleetInventory(parseRuntimeEnv(env), env);
  return {
    inv,
    client: new MikrotikRestClient(inv.getRouter('edge-01'), inv.getCredentials('edge-01')),
  };
}

describe('mikrotik_query_readonly pagination signaling, group_by & address-list dynamic (REQ-325..REQ-329)', () => {
  let mock: MockRouterOsServer;
  let savedAddressList: Record<string, unknown>[];
  let savedIpAddress: Record<string, unknown>[];
  let savedWireguard: Record<string, unknown>[];
  let savedIpRoute: Record<string, unknown>[];

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-ro-query' });
    await mock.start();
    savedAddressList = [...(mock.state.tables['ip/firewall/address-list'] ?? [])];
    savedIpAddress = [...(mock.state.tables['ip/address'] ?? [])];
    savedWireguard = [...(mock.state.tables['interface/wireguard'] ?? [])];
    savedIpRoute = [...(mock.state.tables['ip/route'] ?? [])];
  });

  afterAll(async () => {
    await mock.close();
  });

  beforeEach(() => {
    mock.requests.length = 0;
    mock.forcedStatusByPath.clear();
    mock.customPostHandlers.clear();
    mock.state.tables['ip/firewall/address-list'] = [...savedAddressList];
    mock.state.tables['ipv6/firewall/address-list'] = [];
    mock.state.tables['ip/address'] = [...savedIpAddress];
    mock.state.tables['interface/wireguard'] = [...savedWireguard];
    mock.state.tables['ip/route'] = [...savedIpRoute];
  });

  it('REQ-325: emits next_offset and pagination_hint across intermediate, final, past-end, and 10000 boundary pages', async () => {
    const { client } = makeClient(mock);
    mock.state.tables['ip/address'] = Array.from({ length: 5 }, (_, idx) => ({
      '.id': `*${idx + 1}`,
      address: `192.0.2.${idx + 1}/24`,
      interface: 'ether1',
    }));

    const page1 = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 2,
      offset: 0,
    });
    expect(page1.has_more).toBe(true);
    expect(page1.truncated).toBe(true);
    expect(page1.next_offset).toBe(2);
    expect(page1.pagination_hint).toBe(
      'Showing 2 of 5 rows (offset 0). Call again with offset=2 for the next page, or narrow results with filters, proplist, or group_by.'
    );
    expect(() =>
      validateStructuredPayloadAgainstSchema(
        'mikrotik_query_readonly',
        READONLY_OUTPUT_SCHEMA,
        page1
      )
    ).not.toThrow();

    const page2 = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 2,
      offset: 2,
    });
    expect(page2.has_more).toBe(true);
    expect(page2.next_offset).toBe(4);
    expect(page2.pagination_hint).toContain('offset 2');
    expect(page2.pagination_hint).toContain('offset=4');

    const lastPage = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 2,
      offset: 4,
    });
    expect(lastPage.has_more).toBe(false);
    expect(lastPage.truncated).toBe(false);
    expect(Object.hasOwn(lastPage, 'next_offset')).toBe(false);
    expect(Object.hasOwn(lastPage, 'pagination_hint')).toBe(false);
    expect(() =>
      validateStructuredPayloadAgainstSchema(
        'mikrotik_query_readonly',
        READONLY_OUTPUT_SCHEMA,
        lastPage
      )
    ).not.toThrow();

    const pastEnd = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 2,
      offset: 50,
    });
    expect(pastEnd.has_more).toBe(false);
    expect(Object.hasOwn(pastEnd, 'next_offset')).toBe(false);
    expect(Object.hasOwn(pastEnd, 'pagination_hint')).toBe(false);

    // Exact MAX_READONLY_OFFSET boundary (9950 + 50 === 10000 -> next_offset included)
    const manyRows = Array.from({ length: MAX_READONLY_OFFSET + 60 }, (_, idx) => ({
      a: String(idx),
    }));
    mock.customPostHandlers.set('ip/address/print', () => manyRows);

    const exactBoundary = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 50,
      offset: 9950,
    });
    expect(exactBoundary.has_more).toBe(true);
    expect(exactBoundary.next_offset).toBe(MAX_READONLY_OFFSET);
    expect(exactBoundary.pagination_hint).toContain(`offset=${MAX_READONLY_OFFSET}`);

    // Exceeds MAX_READONLY_OFFSET (10000 + 50 > 10000 -> next_offset omitted, hint explains cap)
    const overBoundary = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 50,
      offset: MAX_READONLY_OFFSET,
    });
    expect(overBoundary.has_more).toBe(true);
    expect(Object.hasOwn(overBoundary, 'next_offset')).toBe(false);
    expect(overBoundary.pagination_hint).toBe(
      `Showing 50 of ${MAX_READONLY_OFFSET + 60} rows (offset ${MAX_READONLY_OFFSET}). Next offset exceeds max offset (${MAX_READONLY_OFFSET}); narrow results with filters, proplist, or group_by.`
    );
    expect(() =>
      validateStructuredPayloadAgainstSchema(
        'mikrotik_query_readonly',
        READONLY_OUTPUT_SCHEMA,
        overBoundary
      )
    ).not.toThrow();

    await client.close();
  });

  it('REQ-325: exposes explicit LLM-friendly descriptions on every mikrotik_query_readonly inputSchema property', () => {
    const tool = DIAGNOSTIC_TOOLS.find((t) => t.name === 'mikrotik_query_readonly');
    expect(tool).toBeDefined();
    const props = (
      tool!.definition.inputSchema as { properties: Record<string, Record<string, unknown>> }
    ).properties;

    for (const key of [
      'router_id',
      'ros_path',
      'filters',
      'proplist',
      'limit',
      'offset',
      'compact',
      'group_by',
    ]) {
      expect(typeof props[key]?.description).toBe('string');
      expect((props[key]?.description as string).length).toBeGreaterThan(15);
    }

    expect(String(props.limit?.description)).toContain('1..100');
    expect(String(props.limit?.description)).toContain('next_offset');
    expect(String(props.offset?.description)).toContain('10000');
    expect(String(props.offset?.description)).toContain('next_offset');
    expect(String(props.filters?.description)).toContain('.query');
    expect(props.group_by?.minLength).toBe(1);
    expect(props.group_by?.maxLength).toBe(MAX_READONLY_GROUP_BY_LEN);
    expect(typeof props.group_by?.pattern).toBe('string');
  });

  it('REQ-326: validates group_by strictly and rejects control chars, >64 chars, and malformed names fail-closed', () => {
    expect(validateReadonlyGroupBy('a')).toBe('a');
    expect(validateReadonlyGroupBy('.a')).toBe('.a');
    expect(validateReadonlyGroupBy('list')).toBe('list');
    expect(validateReadonlyGroupBy('.id')).toBe('.id');
    expect(validateReadonlyGroupBy('dst-address')).toBe('dst-address');
    expect(validateReadonlyGroupBy('bgp.ext-communities')).toBe('bgp.ext-communities');
    const maxLenAttr = 'a'.repeat(MAX_READONLY_GROUP_BY_LEN);
    expect(validateReadonlyGroupBy(maxLenAttr)).toBe(maxLenAttr);

    // Control characters throw distinct message
    for (const badCtrl of ['list\n', 'list\r', 'list\t', 'list\x00', 'list\x7f']) {
      expect(() => validateReadonlyGroupBy(badCtrl)).toThrow(ReadonlyGuardError);
      try {
        validateReadonlyGroupBy(badCtrl);
      } catch (err) {
        expect(err).toBeInstanceOf(ReadonlyGuardError);
        expect((err as ReadonlyGuardError).code).toBe('INVALID_GROUP_BY');
        expect((err as ReadonlyGuardError).message).toContain('control characters');
      }
    }

    // Over max length (> 64 chars)
    const tooLong = 'a'.repeat(MAX_READONLY_GROUP_BY_LEN + 1);
    expect(() => validateReadonlyGroupBy(tooLong)).toThrow(ReadonlyGuardError);
    try {
      validateReadonlyGroupBy(tooLong);
    } catch (err) {
      expect((err as ReadonlyGuardError).code).toBe('INVALID_GROUP_BY');
      expect((err as ReadonlyGuardError).message).toContain('1..64 chars');
    }

    // Malformed syntax (including consecutive separators a..b, a--b, a.-b)
    for (const bad of [
      '',
      '.',
      '..',
      '-list',
      'list-',
      'list.',
      'a..b',
      'a--b',
      'a.-b',
      'List',
      'bad_key',
      'a/b',
    ]) {
      expect(() => validateReadonlyGroupBy(bad)).toThrow(ReadonlyGuardError);
    }
  });

  it('REQ-326: aggregates >100 address-list rows in one minimal .proplist call with deterministic sorting and group pagination', async () => {
    const { client } = makeClient(mock);
    const rows: Record<string, unknown>[] = [];
    for (let i = 0; i < 80; i += 1) {
      rows.push({ '.id': `*b${i}`, list: 'blacklist', address: `198.51.100.${i % 250}` });
    }
    for (let i = 0; i < 30; i += 1) {
      rows.push({ '.id': `*m${i}`, list: 'allow-mgmt', address: `10.0.0.${i + 1}` });
    }
    for (let i = 0; i < 20; i += 1) {
      rows.push({ '.id': `*z${i}`, list: 'zeta', address: `203.0.113.${i + 1}` });
    }
    for (let i = 0; i < 20; i += 1) {
      rows.push({ '.id': `*a${i}`, list: 'alpha', address: `192.0.2.${i + 1}` });
    }
    mock.state.tables['ip/firewall/address-list'] = rows;

    const grouped = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
    });

    // Single REST call with minimal .proplist: ['list'] (overriding defaultProplist)
    const printReqs = mock.requests.filter((r) => r.path === 'ip/firewall/address-list/print');
    expect(printReqs).toHaveLength(1);
    expect((printReqs[0]?.body as Record<string, unknown>)['.proplist']).toEqual(['list']);

    expect(grouped.group_by).toBe('list');
    expect(grouped.total_available).toBe(150);
    expect(grouped.total_groups).toBe(4);
    expect(grouped.returned_count).toBe(4);
    expect(grouped.total_returned).toBe(4);
    expect(grouped.has_more).toBe(false);
    expect(grouped.truncated).toBe(false);
    expect(grouped.items).toEqual([]);
    expect(Object.hasOwn(grouped, 'next_offset')).toBe(false);
    expect(Object.hasOwn(grouped, 'pagination_hint')).toBe(false);
    expect(Object.hasOwn(grouped, 'proplist_hint')).toBe(false);
    // Deterministic order: count DESC, tie-break value ASC ('alpha' before 'zeta')
    expect(grouped.groups).toEqual([
      { value: 'blacklist', count: 80 },
      { value: 'allow-mgmt', count: 30 },
      { value: 'alpha', count: 20 },
      { value: 'zeta', count: 20 },
    ]);
    expect(() =>
      validateStructuredPayloadAgainstSchema(
        'mikrotik_query_readonly',
        READONLY_OUTPUT_SCHEMA,
        grouped
      )
    ).not.toThrow();

    // Explicit proplist interactions: empty [], missing group_by, and already containing group_by
    mock.requests.length = 0;
    await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      proplist: [],
      group_by: 'list',
    });
    expect((mock.requests[0]?.body as Record<string, unknown>)['.proplist']).toEqual(['list']);

    mock.requests.length = 0;
    await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      proplist: ['address'],
      group_by: 'list',
    });
    expect((mock.requests[0]?.body as Record<string, unknown>)['.proplist']).toEqual([
      'address',
      'list',
    ]);

    mock.requests.length = 0;
    await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      proplist: ['list', 'dynamic'],
      group_by: 'list',
    });
    expect((mock.requests[0]?.body as Record<string, unknown>)['.proplist']).toEqual([
      'list',
      'dynamic',
    ]);

    // Group pagination (page 1 -> page 2 -> past-end)
    const gp1 = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
      limit: 2,
      offset: 0,
      compact: true,
    });
    expect(gp1.compact).toBe(true);
    expect(gp1.total_groups).toBe(4);
    expect(gp1.returned_count).toBe(2);
    expect(gp1.total_returned).toBe(2);
    expect(gp1.has_more).toBe(true);
    expect(gp1.truncated).toBe(true);
    expect(gp1.next_offset).toBe(2);
    expect(gp1.pagination_hint).toBe(
      'Showing 2 of 4 groups from 150 rows (offset 0). Call again with offset=2 for the next page, or narrow results with filters.'
    );
    expect(gp1.groups).toEqual([
      { value: 'blacklist', count: 80 },
      { value: 'allow-mgmt', count: 30 },
    ]);

    const gp2 = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
      limit: 2,
      offset: 2,
    });
    expect(gp2.has_more).toBe(false);
    expect(gp2.truncated).toBe(false);
    expect(Object.hasOwn(gp2, 'next_offset')).toBe(false);
    expect(Object.hasOwn(gp2, 'pagination_hint')).toBe(false);
    expect(gp2.groups).toEqual([
      { value: 'alpha', count: 20 },
      { value: 'zeta', count: 20 },
    ]);

    const gpPastEnd = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
      limit: 2,
      offset: 20,
    });
    expect(gpPastEnd.groups).toEqual([]);
    expect(gpPastEnd.returned_count).toBe(0);
    expect(gpPastEnd.has_more).toBe(false);
    expect(gpPastEnd.truncated).toBe(false);

    // Group pagination exceeding MAX_READONLY_OFFSET (10000)
    const manyDistinct = Array.from({ length: MAX_READONLY_OFFSET + 5 }, (_, idx) => ({
      list: `g-${String(idx).padStart(5, '0')}`,
    }));
    mock.customPostHandlers.set('ip/firewall/address-list/print', () => manyDistinct);
    const overGroupBoundary = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
      limit: 3,
      offset: MAX_READONLY_OFFSET,
    });
    expect(overGroupBoundary.has_more).toBe(true);
    expect(overGroupBoundary.truncated).toBe(true);
    expect(overGroupBoundary.total_groups).toBe(MAX_READONLY_OFFSET + 5);
    expect(overGroupBoundary.returned_count).toBe(3);
    expect(Object.hasOwn(overGroupBoundary, 'next_offset')).toBe(false);
    expect(overGroupBoundary.pagination_hint).toBe(
      `Showing 3 of ${MAX_READONLY_OFFSET + 5} groups from ${MAX_READONLY_OFFSET + 5} rows (offset ${MAX_READONLY_OFFSET}). Next offset exceeds max offset (${MAX_READONLY_OFFSET}); narrow results with filters.`
    );

    await client.close();
  });

  it('REQ-326: handles empty/null/primitive/object values, prototype keys/values, secret redaction & BGP community allowlist', async () => {
    const { client } = makeClient(mock);

    // 1. Empty, missing, null, boolean, number, object, and prototype-named values
    mock.customPostHandlers.set('ip/firewall/address-list/print', () => [
      { list: '__proto__' },
      { list: '__proto__' },
      { list: 'constructor' },
      { list: 'prototype' },
      { list: 'toString' },
      { list: '' },
      { list: null },
      {},
      { list: true },
      { list: 42 },
      { list: { nested: 'v' } },
      { list: '  keep-spaces  ' },
    ]);

    const res = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
    });
    const groups = res.groups as Array<{ value: string; count: number }>;
    expect(groups).toEqual([
      { value: '(empty)', count: 3 },
      { value: '__proto__', count: 2 },
      { value: '  keep-spaces  ', count: 1 },
      { value: '42', count: 1 },
      { value: 'constructor', count: 1 },
      { value: 'prototype', count: 1 },
      { value: 'toString', count: 1 },
      { value: 'true', count: 1 },
      { value: '{"nested":"v"}', count: 1 },
    ]);
    // Verify Object.prototype was not polluted
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    // 2. Prototype property name as group_by ('constructor' not owned by rows -> '(empty)')
    mock.customPostHandlers.set('ip/firewall/address-list/print', () => [
      { list: 'a' },
      { list: 'b' },
    ]);
    const protoAttr = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'constructor',
    });
    expect(protoAttr.groups).toEqual([{ value: '(empty)', count: 2 }]);

    // 3. Empty table returns zero groups
    mock.customPostHandlers.set('ip/firewall/address-list/print', () => []);
    const emptyRes = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'list',
    });
    expect(emptyRes.total_available).toBe(0);
    expect(emptyRes.total_groups).toBe(0);
    expect(emptyRes.groups).toEqual([]);
    expect(emptyRes.has_more).toBe(false);
    expect(emptyRes.truncated).toBe(false);

    // 4. Secret key group_by ('private-key' and 'community') collapses all rows to '[REDACTED]' before counting
    mock.customPostHandlers.set('interface/wireguard/print', () => [
      { 'private-key': 'FAKE_TEST_ONLY_WG_KEY_ALPHA_1111' },
      { 'private-key': 'FAKE_TEST_ONLY_WG_KEY_BETA_2222' },
      {},
    ]);
    const wgSecret = await executeReadonlyQuery(client, {
      ros_path: 'interface/wireguard',
      group_by: 'private-key',
    });
    expect(wgSecret.total_available).toBe(3);
    expect(wgSecret.total_groups).toBe(1);
    expect(wgSecret.groups).toEqual([{ value: '[REDACTED]', count: 3 }]);
    expect(JSON.stringify(wgSecret)).not.toContain('FAKE_TEST_ONLY_WG_KEY');

    mock.customPostHandlers.set('ip/address/print', () => [
      { community: 'private-snmp-secret-1' },
      { community: 'private-snmp-secret-2' },
    ]);
    const commSecret = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      group_by: 'community',
    });
    expect(commSecret.groups).toEqual([{ value: '[REDACTED]', count: 2 }]);

    // 5. BGP_COMMUNITY_ALLOWLIST preserved when grouping by bgp-communities or bgp.ext-communities
    mock.customPostHandlers.set('routing/route/print', () => [
      { 'bgp.ext-communities': 'rt:65001:100' },
      { 'bgp.ext-communities': 'rt:65001:100' },
      { 'bgp.ext-communities': 'rt:65001:200' },
    ]);
    const bgpComm = await executeReadonlyQuery(client, {
      ros_path: 'routing/route',
      filters: { afi: 'ip' },
      group_by: 'bgp.ext-communities',
    });
    expect(bgpComm.groups).toEqual([
      { value: 'rt:65001:100', count: 2 },
      { value: 'rt:65001:200', count: 1 },
    ]);

    // 6. Inline secret inside non-secret field ('comment') is scrubbed before grouping
    mock.customPostHandlers.set('ip/firewall/address-list/print', () => [
      { comment: 'sync https://admin:FAKE_TEST_ONLY_PASS@198.51.100.1/api' },
      { comment: 'sync https://admin:FAKE_TEST_ONLY_OTHER@198.51.100.1/api' },
    ]);
    const scrubbedComment = await executeReadonlyQuery(client, {
      ros_path: 'ip/firewall/address-list',
      group_by: 'comment',
    });
    expect(scrubbedComment.total_groups).toBe(1);
    expect(scrubbedComment.groups).toEqual([
      { value: 'sync https://admin:[REDACTED]@198.51.100.1/api', count: 2 },
    ]);

    await client.close();
  });

  it('REQ-326: keeps all 5 read-only barriers intact when group_by is provided', async () => {
    const { inv, client } = makeClient(mock);

    // Denylisted paths remain blocked
    await expect(
      executeReadonlyQuery(client, { ros_path: 'ppp/secret', group_by: 'name' })
    ).rejects.toMatchObject({ code: 'DENYLISTED_PATH' });
    await expect(
      executeReadonlyQuery(client, { ros_path: 'console/inspect', group_by: 'name' })
    ).rejects.toMatchObject({ code: 'DENYLISTED_PATH' });

    // Mutating verbs remain blocked
    await expect(
      executeReadonlyQuery(client, {
        ros_path: 'ip/firewall/address-list/remove',
        group_by: 'list',
      })
    ).rejects.toMatchObject({ code: 'MUTATING_VERB_BLOCKED' });

    // Mandatory-filter high-cardinality tables still require filters with group_by
    for (const mandatoryTable of [
      'ip/route',
      'ipv6/route',
      'routing/route',
      'ip/firewall/connection',
      'ipv6/firewall/connection',
    ]) {
      await expect(
        executeReadonlyQuery(client, { ros_path: mandatoryTable, group_by: 'comment' })
      ).rejects.toMatchObject({ code: 'HIGH_CARDINALITY_FILTERS_REQUIRED' });
    }

    // Filtered ip/route with group_by succeeds and sends both .query and minimal .proplist
    mock.state.tables['ip/route'] = [
      { '.id': '*1', active: 'true', 'routing-table': 'main' },
      { '.id': '*2', active: 'true', 'routing-table': 'main' },
      { '.id': '*3', active: 'true', 'routing-table': 'vrf-mgmt' },
    ];
    const filteredRouteGroups = await executeReadonlyQuery(client, {
      ros_path: 'ip/route',
      filters: { active: 'true' },
      group_by: 'routing-table',
    });
    expect(filteredRouteGroups.groups).toEqual([
      { value: 'main', count: 2 },
      { value: 'vrf-mgmt', count: 1 },
    ]);
    const routeReq = mock.requests.find((r) => r.path === 'ip/route/print');
    expect(routeReq?.body).toEqual({
      '.proplist': ['routing-table'],
      '.query': ['=active=true'],
    });

    // MCP boundary maps invalid group_by & unfiltered mandatory table to InvalidParams (-32602)
    const bundle = createMikrotikRuntimeBundle(inv);
    try {
      await expect(
        dispatchToolCall(bundle.ctx, 'mikrotik_query_readonly', {
          router_id: 'edge-01',
          ros_path: 'ip/firewall/address-list',
          group_by: '../bad',
        })
      ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });

      await expect(
        dispatchToolCall(bundle.ctx, 'mikrotik_query_readonly', {
          router_id: 'edge-01',
          ros_path: 'ip/route',
          group_by: 'routing-table',
        })
      ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });
    } finally {
      await bundle.close();
      await client.close();
    }
  });

  it('REQ-327: includes dynamic in DEFAULT_HIGH_CARDINALITY_PROPLISTS for IPv4 and IPv6 address-list', async () => {
    expect(DEFAULT_HIGH_CARDINALITY_PROPLISTS['ip/firewall/address-list']).toContain('dynamic');
    expect(DEFAULT_HIGH_CARDINALITY_PROPLISTS['ipv6/firewall/address-list']).toContain('dynamic');

    const { client } = makeClient(mock);
    mock.state.tables['ip/firewall/address-list'] = [
      { '.id': '*1', list: 'bogons', address: '198.51.100.1', dynamic: 'false', disabled: 'false' },
      { '.id': '*2', list: 'bogons', address: '198.51.100.2', dynamic: 'true', disabled: 'false' },
    ];
    mock.state.tables['ipv6/firewall/address-list'] = [
      { '.id': '*1', list: 'v6-drop', address: '2001:db8::1', dynamic: 'true', disabled: 'false' },
    ];

    const v4 = await executeReadonlyQuery(client, { ros_path: 'ip/firewall/address-list' });
    const v6 = await executeReadonlyQuery(client, { ros_path: 'ipv6/firewall/address-list' });

    const v4Req = mock.requests.find((r) => r.path === 'ip/firewall/address-list/print');
    const v6Req = mock.requests.find((r) => r.path === 'ipv6/firewall/address-list/print');
    expect((v4Req?.body as Record<string, unknown>)['.proplist']).toContain('dynamic');
    expect((v6Req?.body as Record<string, unknown>)['.proplist']).toContain('dynamic');

    const v4Items = v4.items as Array<Record<string, unknown>>;
    expect(v4Items.map((row) => row.dynamic)).toEqual(['false', 'true']);
    const v6Items = v6.items as Array<Record<string, unknown>>;
    expect(v6Items.map((row) => row.dynamic)).toEqual(['true']);

    await client.close();
  });

  it('REQ-328: keeps limit uniformly bounded to 1..100 on both high-cardinality and non-high-cardinality tables', async () => {
    const { inv, client } = makeClient(mock);
    mock.state.tables['ip/address'] = Array.from({ length: 120 }, (_, idx) => ({
      '.id': `*${idx + 1}`,
      address: `10.0.0.${(idx % 250) + 1}/32`,
      interface: 'ether1',
    }));

    // Direct call with limit > 100 on non-high-cardinality table still caps at 100
    const directRes = await executeReadonlyQuery(client, {
      ros_path: 'ip/address',
      limit: 250,
    });
    expect(directRes.high_cardinality_table).toBe(false);
    expect(directRes.returned_count).toBe(100);
    expect(directRes.has_more).toBe(true);
    expect(directRes.next_offset).toBe(100);

    // MCP boundary rejects limit > 100 uniformly with InvalidParams (-32602)
    const bundle = createMikrotikRuntimeBundle(inv);
    try {
      await expect(
        dispatchToolCall(bundle.ctx, 'mikrotik_query_readonly', {
          router_id: 'edge-01',
          ros_path: 'ip/address',
          limit: 101,
        })
      ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });
    } finally {
      await bundle.close();
      await client.close();
    }
  });
});
