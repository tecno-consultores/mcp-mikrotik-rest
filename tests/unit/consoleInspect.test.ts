// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient, MikrotikRestError } from '../../src/mikrotik/client.js';
import {
  ConsoleInspectError,
  ConsoleSchemaInspector,
  DEFAULT_SCHEMA_CACHE_MAX_ENTRIES,
  STATIC_ROUTEROS_SCHEMA_MENUS,
  normalizeInspectMenuPath,
} from '../../src/mikrotik/consoleInspect.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('ConsoleSchemaInspector (/rest/console/inspect + LRU cache + static 7.13..7.25+ dictionary)', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'inspect-edge-01', version: '7.24.1 (stable)' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeClient(): MikrotikRestClient {
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'inspect-edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    return new MikrotikRestClient(
      inv.getRouter('inspect-edge-01'),
      inv.getCredentials('inspect-edge-01')
    );
  }

  it('validates menu paths, cache bounds, and exposes static schema catalog', () => {
    expect(DEFAULT_SCHEMA_CACHE_MAX_ENTRIES).toBe(128);
    expect(STATIC_ROUTEROS_SCHEMA_MENUS).toContain('ip/service');
    expect(STATIC_ROUTEROS_SCHEMA_MENUS).toContain('interface/wifi');
    expect(STATIC_ROUTEROS_SCHEMA_MENUS).toContain('routing/bgp/connection');

    expect(normalizeInspectMenuPath('  ///ip/service///  ')).toBe('ip/service');
    expect(normalizeInspectMenuPath('container')).toBe('container');

    for (const badPath of [
      '',
      '   ',
      'ip/\nservice',
      'ip/service?x=1',
      'ip/service#frag',
      'ip\\service',
      'ip/../user',
      'ip/Service',
      'rest/ip/service',
      'ip/rest',
    ]) {
      expect(() => normalizeInspectMenuPath(badPath)).toThrow(ConsoleInspectError);
    }

    expect(() => new ConsoleSchemaInspector({ maxEntries: 0 })).toThrow(RangeError);
    expect(() => new ConsoleSchemaInspector({ maxEntries: -2 })).toThrow(RangeError);
    expect(() => new ConsoleSchemaInspector({ maxEntries: 1.5 })).toThrow(RangeError);
  });

  it('queries live /rest/console/inspect (syntax + child), resolves version, and handles subcommand syntax fallback', async () => {
    const client = makeClient();
    const inspector = new ConsoleSchemaInspector();

    try {
      // 1. Direct syntax + child response with mixed entries (explanation, arg, cmd, invalid tokens)
      mock.customPostHandlers.set('console/inspect', (body): unknown => {
        if (body.request === 'syntax' && body.path === 'ip,service') {
          return [
            { symbol: 'available-from', 'symbol-type': 'definition', type: 'syntax' },
            { name: 'port', type: 'syntax' },
            { symbol: 'ignored-note', 'symbol-type': 'explanation', type: 'syntax' },
            { symbol: '<value>', 'symbol-type': 'definition', type: 'syntax' },
            'non-record-entry',
          ];
        }
        if (body.request === 'child' && body.path === 'ip,service') {
          return [
            { name: 'set', 'node-type': 'cmd' },
            { name: 'print', 'node-type': 'cmd' },
            { name: 'disabled', 'node-type': 'arg' },
            { name: 'INVALID_CMD', 'node-type': 'cmd' },
            { 'node-type': 'cmd' },
            null,
          ];
        }
        if (body.request === 'syntax' && body.path === 'ip,firewall,filter') {
          return [];
        }
        if (body.request === 'child' && body.path === 'ip,firewall,filter') {
          return [
            { name: 'set', 'node-type': 'cmd' },
            { name: 'add', 'node-type': 'cmd' },
            { name: 'print', 'node-type': 'cmd' },
          ];
        }
        if (body.request === 'syntax' && body.path === 'ip,firewall,filter,set') {
          return [
            { symbol: 'chain', 'symbol-type': 'definition' },
            { symbol: 'action', 'symbol-type': 'definition' },
            { symbol: 'comment', 'symbol-type': 'definition' },
          ];
        }
        if (body.request === 'syntax' && body.path === 'ip,address') {
          return 'not-an-array';
        }
        if (body.request === 'child' && body.path === 'ip,address') {
          return [{ name: 'add', 'node-type': 'cmd' }];
        }
        if (body.request === 'syntax' && body.path === 'ip,address,add') {
          return [{ symbol: 'address' }, { symbol: 'interface' }];
        }
        if (body.request === 'child' && body.path === 'ip,neighbor') {
          return [{ name: 'print', 'node-type': 'cmd' }];
        }
        if (body.request === 'syntax' && body.path === 'ip,neighbor') {
          return [];
        }
        return 'non-array';
      });

      const svc = await inspector.inspectMenu(client, 'ip/service');
      expect(svc.source).toBe('live_console_inspect');
      expect(svc.routeros_version).toBe('7.24.1 (stable)');
      expect(svc.attributes).toEqual(['available-from', 'disabled', 'port']);
      expect(svc.child_commands).toEqual(['print', 'set']);
      expect(svc.version_notes.some((n) => n.includes('available-from'))).toBe(true);
      expect(svc.warning).toBeUndefined();

      // 2. Fallback to ",set" subcommand syntax when top-level syntax is empty
      const fw = await inspector.inspectMenu(client, 'ip/firewall/filter', '7.24.1');
      expect(fw.source).toBe('live_console_inspect');
      expect(fw.attributes).toEqual(['action', 'chain', 'comment']);

      // 3. Fallback to ",add" subcommand syntax when only "add" is in child commands
      const addr = await inspector.inspectMenu(client, 'ip/address', '7.24.1');
      expect(addr.attributes).toEqual(['address', 'interface']);

      // 4. Read-only menu with neither set nor add in child commands
      const nb = await inspector.inspectMenu(client, 'ip/neighbor', '7.24.1');
      expect(nb.attributes).toEqual([]);
      expect(nb.child_commands).toEqual(['print']);

      // 5. Subcommand syntax rejects -> degrades safely to empty attributes
      const postSpy = vi.spyOn(client, 'postCommand').mockImplementation(async (_path, body) => {
        if (body?.request === 'child') {
          return [{ name: 'set', 'node-type': 'cmd' }];
        }
        const pathVal = typeof body?.path === 'string' ? body.path : '';
        if (pathVal.endsWith(',set')) {
          throw new MikrotikRestError({
            code: 'ROUTEROS_HTTP_ERROR',
            status: 400,
            message: 'subcommand syntax failed',
            routerId: 'inspect-edge-01',
          });
        }
        return [];
      });
      const subFail = await inspector.inspectMenu(client, 'ip/pool', '7.24.1');
      postSpy.mockRestore();
      expect(subFail.source).toBe('live_console_inspect');
      expect(subFail.attributes).toEqual([]);

      // 6. Version resolution fallback when system/resource fails or lacks version
      inspector.clearCache();
      mock.forcedStatusByPath.set('system/resource', 500);
      mock.customPostHandlers.set('console/inspect', () => []);
      const unknownVer = await inspector.inspectMenu(client, 'ip/arp');
      expect(unknownVer.routeros_version).toBe('unknown');
      mock.forcedStatusByPath.clear();

      const savedVer = mock.state.singletons['system/resource']!.version;
      mock.state.singletons['system/resource']!.version = '';
      const emptyVer = await inspector.inspectMenu(client, 'ip/dhcp-client');
      expect(emptyVer.routeros_version).toBe('unknown');
      mock.state.singletons['system/resource']!.version = savedVer;
    } finally {
      mock.customPostHandlers.clear();
      mock.forcedStatusByPath.clear();
      await client.close();
    }
  });

  it('caches schemas in bounded LRU keyed by (routeros_version, menu_path) and evicts oldest entry', async () => {
    const client = makeClient();
    const inspector = new ConsoleSchemaInspector({ maxEntries: 2 });
    let inspectCalls = 0;

    try {
      mock.customPostHandlers.set('console/inspect', (body): unknown => {
        inspectCalls += 1;
        if (body.request === 'syntax') {
          return [{ symbol: 'comment' }];
        }
        return [{ name: 'set', 'node-type': 'cmd' }];
      });

      // Entry 1: (7.24.1, ip/service) -> 2 calls (syntax + child)
      await inspector.inspectMenu(client, 'ip/service', '7.24.1');
      expect(inspectCalls).toBe(2);
      expect(inspector.getCacheSize()).toBe(1);

      // Cache HIT for (7.24.1, ip/service) -> 0 new calls
      await inspector.inspectMenu(client, '/ip/service/', '7.24.1');
      expect(inspectCalls).toBe(2);

      // Entry 2: (7.20.0, ip/service) -> different version misses cache
      await inspector.inspectMenu(client, 'ip/service', '7.20.0');
      expect(inspectCalls).toBe(4);
      expect(inspector.getCacheSize()).toBe(2);

      // Touch Entry 1 so Entry 2 becomes LRU
      await inspector.inspectMenu(client, 'ip/service', '7.24.1');
      expect(inspectCalls).toBe(4);

      // Entry 3: (7.24.1, ip/dns) -> evicts Entry 2 (LRU), preserves Entry 1
      await inspector.inspectMenu(client, 'ip/dns', '7.24.1');
      expect(inspectCalls).toBe(6);
      expect(inspector.getCacheSize()).toBe(2);

      // Entry 1 is STILL cached (0 new calls)
      await inspector.inspectMenu(client, 'ip/service', '7.24.1');
      expect(inspectCalls).toBe(6);

      // Entry 2 was evicted -> requires fresh fetch (+2 calls)
      await inspector.inspectMenu(client, 'ip/service', '7.20.0');
      expect(inspectCalls).toBe(8);

      inspector.clearCache();
      expect(inspector.getCacheSize()).toBe(0);
    } finally {
      mock.customPostHandlers.clear();
      await client.close();
    }
  });

  it('degrades gracefully on HTTP 403/400/404 to version-aware static dictionary and rethrows HTTP 500', async () => {
    const client = makeClient();
    const inspector = new ConsoleSchemaInspector();

    try {
      // HTTP 403 -> static compatibility dictionary for 7.24+
      mock.forcedStatusByPath.set('console/inspect', 403);
      const v24 = await inspector.inspectMenu(client, 'ip/service', '7.24.1 (stable)');
      expect(v24.source).toBe('static_compatibility_dictionary');
      expect(v24.warning).toContain('HTTP 403');
      expect(v24.attributes).toContain('available-from');
      expect(v24.attributes).not.toContain('address');

      // Validate payload on 7.24+: rejects legacy "address", suggests "available-from"
      const badV24 = await inspector.validateMutationPayload(
        client,
        'ip/service',
        { '.id': '*5', address: '10.0.0.0/24', port: '443' },
        '7.24.1 (stable)'
      );
      expect(badV24.valid).toBe(false);
      expect(badV24.unknownKeys).toEqual(['address']);
      expect(badV24.suggestions[0]).toContain('available-from');
      expect(badV24.warning).toContain('HTTP 403');

      const okV24 = await inspector.validateMutationPayload(
        client,
        'ip/service',
        { '.id': '*5', 'available-from': '10.0.0.0/24', port: '443' },
        '7.24.1 (stable)'
      );
      expect(okV24.valid).toBe(true);
      expect(okV24.unknownKeys).toEqual([]);

      // RouterOS < 7.24 uses "address" and rejects "available-from" with suggestion
      mock.forcedStatusByPath.set('console/inspect', 400);
      const badV20 = await inspector.validateMutationPayload(
        client,
        'ip/service',
        { 'available-from': '10.0.0.0/24' },
        '7.20.2 (stable)'
      );
      expect(badV20.valid).toBe(false);
      expect(badV20.unknownKeys).toEqual(['available-from']);
      expect(badV20.suggestions[0]).toContain('address');
      expect(badV20.warning).toContain('HTTP 400');

      // Unknown version accepts both rename variants; major 8 uses modern key
      const unkSvc = await inspector.inspectMenu(client, 'ip/service', 'unknown');
      expect(unkSvc.attributes).toContain('address');
      expect(unkSvc.attributes).toContain('available-from');
      const v8Svc = await inspector.inspectMenu(client, 'ip/service', '8.0.0');
      expect(v8Svc.attributes).toContain('available-from');
      expect(v8Svc.attributes).not.toContain('address');

      // HTTP 404 on ip/route -> routing-mark -> routing-table suggestion + fuzzy underscore/prefix suggestions
      mock.forcedStatusByPath.set('console/inspect', 404);
      const routeVal = await inspector.validateMutationPayload(
        client,
        'ip/route',
        { 'routing-mark': 'isp1', dst_address: '10.0.0.0/8', comm: 'test', zz: 'x' },
        '7.18.0'
      );
      expect(routeVal.valid).toBe(false);
      expect(routeVal.unknownKeys).toEqual(['routing-mark', 'dst_address', 'comm', 'zz']);
      expect(routeVal.suggestions.some((s) => s.includes('routing-table'))).toBe(true);
      expect(routeVal.suggestions.some((s) => s.includes('dst-address'))).toBe(true);
      expect(routeVal.suggestions.some((s) => s.includes('comment'))).toBe(true);
      expect(routeVal.warning).toContain('HTTP 404');

      // Unrecognized menu on 403 degrades safely (valid: true with warning)
      mock.forcedStatusByPath.set('console/inspect', 403);
      const unknownMenuVal = await inspector.validateMutationPayload(
        client,
        'system/custom-future-menu',
        { any_key: '1' },
        '7.25.0'
      );
      expect(unknownMenuVal.valid).toBe(true);
      expect(unknownMenuVal.unknownKeys).toEqual([]);
      expect(unknownMenuVal.warning).toContain('HTTP 403');

      // HTTP 500 is NOT degraded; rethrows MikrotikRestError
      mock.forcedStatusByPath.set('console/inspect', 500);
      try {
        await inspector.inspectMenu(client, 'ip/dns', '7.25.0');
        expect.unreachable('Expected HTTP 500 to rethrow');
      } catch (err) {
        expect(err).toBeInstanceOf(MikrotikRestError);
        expect(err).toMatchObject({ status: 500 });
      }
    } finally {
      mock.forcedStatusByPath.clear();
      await client.close();
    }
  });
});
