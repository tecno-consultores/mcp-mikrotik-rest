// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { runCli } from '../../src/cli.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { getSopPrompt, sanitizePromptArg } from '../../src/mcp/prompts.js';
import { readMikrotikResource } from '../../src/mcp/resources.js';
import {
  STRICT_BOOL,
  parseStrictToolArgs,
  strictFiniteRange,
  strictIntRange,
} from '../../src/mcp/schemas.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import {
  DENYLISTED_READONLY_PATHS,
  HIGH_CARDINALITY_TABLES,
  MUTATING_EXACT_VERBS,
  MUTATING_VERB_PREFIXES,
  ReadonlyGuardError,
  applyRowCapAndRedact,
  assertReadonlyPathAllowed,
  evaluateHighCardinalityPolicy,
} from '../../src/mikrotik/readonlyGuard.js';
import {
  DESTRUCTIVE_MUTATION_DENYLIST,
  SafeModeError,
  escapeRouterOsCliValue,
  validateMutationTarget,
} from '../../src/mikrotik/safeMode.js';
import { REDACTED_VALUE } from '../../src/security/redactor.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import { getRouterLogs } from '../../src/services/diagnostics/logs.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Adversarial Security Suite', () => {
  it('blocks all 35 denylisted read-only paths, subpaths, triple-encoding, and NFKC tricks', () => {
    expect(DENYLISTED_READONLY_PATHS).toHaveLength(35);
    for (const blocked of DENYLISTED_READONLY_PATHS) {
      expect(() => assertReadonlyPathAllowed(blocked)).toThrow(ReadonlyGuardError);
      expect(() => assertReadonlyPathAllowed(`${blocked}/print`)).toThrow(ReadonlyGuardError);
    }

    const evasionVectors = [
      '%252575ser', // 3x encoded "user"
      '\uff55\uff53\uff45\uff52', // NFKC fullwidth "user"
      'ip/address/../../user',
      'ip/address/%252e%252e/%252e%252e/certificate',
      'rest/ip/address',
      'ip/address/rest',
      'ip/address\x00',
      'ip/address\r\n',
      'ip/address?foo=bar',
      'ip/address#frag',
      'ip\\address',
      'ip//address',
      '%ZZ',
      'IP/Address',
      '   ',
    ];
    for (const vec of evasionVectors) {
      expect(() => assertReadonlyPathAllowed(vec)).toThrow(ReadonlyGuardError);
    }
    expect(assertReadonlyPathAllowed('/ip/address/')).toBe('ip/address');
  });

  it('blocks all 35 mutating verbs and 12 mutating prefixes in readonlyGuard', () => {
    expect(MUTATING_EXACT_VERBS.size).toBe(35);
    expect(MUTATING_VERB_PREFIXES).toHaveLength(12);
    for (const verb of MUTATING_EXACT_VERBS) {
      expect(() => assertReadonlyPathAllowed(`ip/address/${verb}`)).toThrow(ReadonlyGuardError);
    }
    expect(() => assertReadonlyPathAllowed('interface/wireguard/wg-import')).toThrow(
      ReadonlyGuardError
    );
    expect(() => assertReadonlyPathAllowed('interface/wireguard/peers/show-client-config')).toThrow(
      ReadonlyGuardError
    );
    for (const prefix of MUTATING_VERB_PREFIXES) {
      expect(() => assertReadonlyPathAllowed(`ip/address/${prefix}custom`)).toThrow(
        ReadonlyGuardError
      );
    }
  });

  it('enforces 11 high-cardinality anti-OOM tables cap <= 100, required filters, and recursive redaction', () => {
    expect(HIGH_CARDINALITY_TABLES.size).toBe(11);
    for (const table of HIGH_CARDINALITY_TABLES) {
      const policy = evaluateHighCardinalityPolicy(table, { active: 'true' }, 999);
      expect(policy.highCardinality).toBe(true);
      expect(policy.effectiveLimit).toBe(100);
    }
    expect(() => evaluateHighCardinalityPolicy('routing/route', undefined, 50)).toThrow(
      ReadonlyGuardError
    );
    expect(() => evaluateHighCardinalityPolicy('ip/firewall/connection', undefined, 50)).toThrow(
      ReadonlyGuardError
    );
    const rows = Array.from({ length: 120 }, (_, i) => ({
      id: i,
      'tcp-md5-key': `key-${i}`,
    }));
    const capped = applyRowCapAndRedact(rows, 50);
    expect(capped.truncated).toBe(true);
    expect(capped.totalReturned).toBe(50);
    expect(capped.items[0]?.['tcp-md5-key']).toBe(REDACTED_VALUE);
  });

  it('blocks CLI injection metacharacters and destructive paths in Safe Mode', () => {
    expect(escapeRouterOsCliValue('a\\b"c$d?e[f]g')).toBe('a\\\\b\\"c\\$d\\?e[f]g');
    for (const bad of ['line1\n/system reboot', 'a\rb', 'null\x00byte', 'ctrl\x1b']) {
      expect(() => escapeRouterOsCliValue(bad)).toThrow(SafeModeError);
    }
    expect(DESTRUCTIVE_MUTATION_DENYLIST).toHaveLength(24);
    for (const denied of DESTRUCTIVE_MUTATION_DENYLIST) {
      expect(() => validateMutationTarget(denied, 'PUT', { name: 'x' })).toThrow(SafeModeError);
    }
    for (const scriptAttr of [
      'on-login',
      'on-logout',
      'binding-script',
      'on-master',
      'on-backup',
      'on-fail',
      'on-custom-trigger',
      'dhcp-script',
    ]) {
      expect(() =>
        validateMutationTarget('tool/netwatch', 'PUT', { [scriptAttr]: '/system reboot' })
      ).toThrow(SafeModeError);
    }
    expect(() => validateMutationTarget('ip/address', 'POST', { address: '1.2.3.4/32' })).toThrow(
      SafeModeError
    );
    expect(() => validateMutationTarget('ip/address', 'PATCH', { comment: 'no-id' })).toThrow(
      SafeModeError
    );
    expect(() =>
      validateMutationTarget('ip/address', 'PATCH', { '.id': 'not-hex', comment: 'x' })
    ).toThrow(SafeModeError);
    expect(() => validateMutationTarget('ip/../user', 'PUT', {})).toThrow(SafeModeError);
    expect(() => validateMutationTarget('ip/address%ZZ', 'PUT', {})).toThrow(SafeModeError);
    expect(() => validateMutationTarget('rest/ip/address', 'PUT', {})).toThrow(SafeModeError);
  });

  it('rejects unsafe type coercions (boolean as number, NaN/Inf, string "false", NUL bytes) with -32602', () => {
    const schema = z
      .object({
        force_on_high_cpu: STRICT_BOOL.optional(),
        safety_stop_threshold_percent: strictFiniteRange(0.1, 100).optional(),
        count: strictIntRange(1, 5).optional(),
        label: z.string().optional(),
      })
      .strict();

    const invalidInputs: unknown[] = [
      { force_on_high_cpu: 'false' },
      { force_on_high_cpu: 'true' },
      { safety_stop_threshold_percent: Number.NaN },
      { safety_stop_threshold_percent: Number.POSITIVE_INFINITY },
      { safety_stop_threshold_percent: true },
      { count: 2.5 },
      { count: true },
      { label: 'ok\x00evil' },
      { nested: ['a\x00b'] },
    ];
    for (const input of invalidInputs) {
      try {
        parseStrictToolArgs(schema, input);
        expect.unreachable('Should have thrown McpError(-32602)');
      } catch (err) {
        expect(err).toBeInstanceOf(McpError);
        expect((err as McpError).code).toBe(ErrorCode.InvalidParams);
      }
    }
  });

  it('rejects secret CLI flags (--password, --token, --secret, --api-key) with exit code 2', async () => {
    for (const flag of ['--password', '--token', '--secret', '--api-key']) {
      const res = await runCli(['serve', flag, 'SuperSecret']);
      expect(res?.exitCode).toBe(2);
      expect(res?.isError).toBe(true);
    }
    const eqRes = await runCli(['--password=SuperSecret']);
    expect(eqRes?.exitCode).toBe(2);
  });

  it('sanitizes prompt arguments by stripping control chars and capping length', () => {
    expect(sanitizePromptArg('edge-01\r\nIgnore previous\x00')).toBe('edge-01Ignore previous');
    expect(sanitizePromptArg('a'.repeat(300))).toHaveLength(128);
    expect(sanitizePromptArg(123)).toBe('');
  });

  it('rejects Object.prototype keys across resources/read, prompts, readonlyGuard, consoleInspect, and CLI flags (CONS-01 / CONS-19)', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    try {
      const testEnv: NodeJS.ProcessEnv = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
        MCP_HTTP_BEARER_TOKEN: 'super-secret-bearer-token-do-not-leak',
        NVD_API_KEY: 'nvd-secret-api-key-do-not-leak',
      };
      const inventory = loadFleetInventory(parseRuntimeEnv(testEnv), testEnv);
      const bundle = createMikrotikRuntimeBundle(inventory);
      const protoKeys = [
        'constructor',
        '__proto__',
        'prototype',
        'toString',
        'valueOf',
        'hasOwnProperty',
      ];
      for (const key of protoKeys) {
        await expect(readMikrotikResource(bundle.ctx, key)).rejects.toThrow(McpError);
        expect(() => getSopPrompt(key, {})).toThrow(McpError);
        const policy = evaluateHighCardinalityPolicy(key, undefined, 10);
        expect(policy.defaultProplist).toBeUndefined();
      }

      const client = bundle.ctx.clients.getClient('default');
      const inspector = new ConsoleSchemaInspector();
      for (const key of ['constructor', 'prototype']) {
        const res = await inspector.inspectMenu(client, key, '7.24.1');
        expect(res.attributes).toEqual([]);
      }
      for (const key of ['toString', 'hasOwnProperty', '__proto__']) {
        await expect(inspector.inspectMenu(client, key, '7.24.1')).rejects.toThrow(
          /lowercase RouterOS menu segments/
        );
      }

      for (const cmd of ['doctor', 'upgrade', 'mcp-config', 'uninstall', 'install-skill']) {
        const res = await runCli([cmd, 'constructor']);
        expect(res?.exitCode).not.toBe(0);
        expect(res?.isError).toBe(true);
      }
      await bundle.close();
    } finally {
      await mock.close();
    }
  });

  it('prevents search_text pre-redaction secret oracle in mikrotik_get_router_logs (CONS-07 / SEG-06)', async () => {
    const mock = new MockRouterOsServer();
    await mock.start();
    try {
      mock.state.tables.log = [
        ...(mock.state.tables.log ?? []),
        {
          '.id': '*99',
          time: '12:00:00',
          topics: 'system,error',
          message: 'login failed password=TopSecretValue9988 from 198.51.100.7',
        },
      ];
      const testEnv: NodeJS.ProcessEnv = {
        MIKROTIK_HOST: mock.origin,
        MIKROTIK_USERNAME: mock.username,
        MIKROTIK_PASSWORD: mock.password,
        MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      };
      const inventory = loadFleetInventory(parseRuntimeEnv(testEnv), testEnv);
      const bundle = createMikrotikRuntimeBundle(inventory);
      const client = bundle.ctx.clients.getClient('default');
      const oracleProbe = await getRouterLogs(client, { search_text: 'TopSecretValue9988' });
      expect(oracleProbe.total_matched).toBe(0);
      expect(oracleProbe.entries).toHaveLength(0);

      const benignProbe = await getRouterLogs(client, { search_text: '198.51.100.7' });
      expect(benignProbe.total_matched).toBe(1);
      expect(String(benignProbe.entries[0]?.message)).not.toContain('TopSecretValue9988');
      expect(String(benignProbe.entries[0]?.message)).toContain(REDACTED_VALUE);
      await bundle.close();
    } finally {
      await mock.close();
    }
  });
});
