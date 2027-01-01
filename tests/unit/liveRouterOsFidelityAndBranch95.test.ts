// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatUnknownOptionError, matchFlagValue } from '../../src/cli/argHelpers.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import {
  hasCriticalComplianceFinding,
  runExportComplianceCli,
} from '../../src/cli/exportCompliance.js';
import { runInitInventoryCli } from '../../src/cli/initInventory.js';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { TOOL_OUTPUT_SCHEMAS } from '../../src/mcp/outputSchemas.js';
import { getSopPrompt, listSopPrompts } from '../../src/mcp/prompts.js';
import {
  assertCapabilityAuthorizedForContext,
  createScopedInventoryView,
} from '../../src/mcp/toolProfiles.js';
import { dispatchToolCall, listExposedTools } from '../../src/mcp/tools.js';
import { TOOL_ANNOTATIONS } from '../../src/mcp/tools/annotations.js';
import {
  MikrotikClientRegistry,
  MikrotikRestClient,
  MikrotikRestError,
} from '../../src/mikrotik/client.js';
import { ConsoleSchemaInspector } from '../../src/mikrotik/consoleInspect.js';
import {
  parseMultiLaneNumbers,
  parseRouterOsUptimeSeconds,
} from '../../src/mikrotik/normalizers.js';
import { SafeModeError } from '../../src/mikrotik/safeMode.js';
import {
  SlidingWindowRateLimiter,
  parseCidrList,
  parseIpv6ToBigIntSafe,
} from '../../src/security/httpAuth.js';
import { HttpRequestAuthenticator, type ScopedPrincipal } from '../../src/security/rbac.js';
import {
  buildMcpServerInstance,
  createMikrotikRuntimeBundle,
  startStatelessHttpMcpServer,
} from '../../src/server.js';
import { compileChangeBlueprint } from '../../src/services/changeBlueprints.js';
import { FULL_CIS_CATALOG } from '../../src/services/cis/catalog.js';
import type { CisAuditReport } from '../../src/services/cis/evaluator.js';
import { buildCisRemediationSteps } from '../../src/services/cis/remediation.js';
import {
  parseMsValue,
  run360Diagnostics,
  runLiveDiagnostic,
} from '../../src/services/diagnostics/probes.js';
import { profileRouterPerformance } from '../../src/services/diagnostics/profile.js';
import { MutationPlanner } from '../../src/services/mutationPlanner.js';
import { planPoeAwareUpgrade } from '../../src/services/topology.js';
import { OtlpConfigError, validateOtlpEndpoint } from '../../src/utils/otlpExporter.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/utils/version.js';
import { startSlowTlsServer } from '../helpers/realNetworkHarnesses.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Real RouterOS v7.21.5/7.25.2 Fidelity & QA-11X >=95% Per-File Branch/Function Closure', () => {
  const closables: Array<{ close(): Promise<void> }> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeTmpDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeEnv(
    mock: MockRouterOsServer,
    routerId: string,
    enableMutations = false,
    extra: NodeJS.ProcessEnv = {}
  ): NodeJS.ProcessEnv {
    return {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: routerId,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: enableMutations ? 'true' : 'false',
      ...extra,
    };
  }

  it('parses real RouterOS v7.21.5/7.25.2 /rest/console/inspect responses (filtering type=self and querying subcommand child args)', async () => {
    const mock = new MockRouterOsServer({
      identity: 'r1.eve.chr',
      version: '7.21.5 (long-term)',
    });
    await mock.start();
    closables.push(mock);

    mock.customPostHandlers.set('console/inspect', (body): unknown => {
      if (body.request === 'syntax' && body.path === 'ip,firewall,filter') {
        return [
          {
            nested: '0',
            nonorm: 'true',
            symbol: '',
            'symbol-type': 'collection',
            text: '',
            type: 'syntax',
          },
          {
            nested: '1',
            nonorm: 'false',
            symbol: '..',
            'symbol-type': 'explanation',
            text: 'go up',
            type: 'syntax',
          },
          {
            nested: '1',
            nonorm: 'false',
            symbol: 'add',
            'symbol-type': 'explanation',
            text: 'Create item',
            type: 'syntax',
          },
          {
            nested: '1',
            nonorm: 'false',
            symbol: 'remove',
            'symbol-type': 'explanation',
            text: 'Remove item',
            type: 'syntax',
          },
        ];
      }
      if (body.request === 'child' && body.path === 'ip,firewall,filter') {
        return [
          { name: 'filter', 'node-type': 'dir', type: 'self' },
          { name: 'add', 'node-type': 'cmd', type: 'child' },
          { name: 'print', 'node-type': 'cmd', type: 'child' },
          { name: 'remove', 'node-type': 'cmd', type: 'child' },
          { name: 'set', 'node-type': 'cmd', type: 'child' },
        ];
      }
      if (body.request === 'child' && body.path === 'ip,firewall,filter,set') {
        return [
          { name: 'set', 'node-type': 'cmd', type: 'self' },
          { name: 'action', 'node-type': 'arg', type: 'child' },
          { name: 'chain', 'node-type': 'arg', type: 'child' },
          { name: 'comment', 'node-type': 'arg', type: 'child' },
        ];
      }
      if (body.request === 'child' && body.path === 'ip,firewall,filter,add') {
        return [
          { name: 'add', 'node-type': 'cmd', type: 'self' },
          { name: 'action', 'node-type': 'arg', type: 'child' },
          { name: 'chain', 'node-type': 'arg', type: 'child' },
          { name: 'place-before', 'node-type': 'arg', type: 'child' },
        ];
      }
      return [];
    });

    const env = makeEnv(mock, 'r1');
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(inv.getRouter('r1'), inv.getCredentials('r1'));
    closables.push(client);
    const inspector = new ConsoleSchemaInspector();

    const inspected = await inspector.inspectMenu(client, 'ip/firewall/filter');
    expect(inspected.source).toBe('live_console_inspect');
    expect(inspected.child_commands).toEqual(['add', 'print', 'remove', 'set']);
    expect(inspected.child_commands).not.toContain('filter');
    expect(inspected.attributes).toEqual(['action', 'chain', 'comment', 'place-before']);

    const typoCheck = await inspector.validateMutationPayload(client, 'ip/firewall/filter', {
      chain: 'forward',
      act: 'accept',
    });
    expect(typoCheck.valid).toBe(false);
    expect(typoCheck.unknownKeys).toEqual(['act']);
    expect(typoCheck.suggestions.some((s) => s.includes('action'))).toBe(true);
  });

  it('falls back to subcommand syntax explanation rows when subcommand child inspect fails', async () => {
    const fallbackMock = new MockRouterOsServer({
      identity: 'r2.eve.chr',
      version: '7.21.5 (long-term)',
    });
    await fallbackMock.start();
    closables.push(fallbackMock);
    const env2 = makeEnv(fallbackMock, 'r2');
    const inv2 = loadFleetInventory(parseRuntimeEnv(env2), env2);
    const client2 = new MikrotikRestClient(inv2.getRouter('r2'), inv2.getCredentials('r2'));
    closables.push(client2);
    const inspector = new ConsoleSchemaInspector();
    const spy2 = vi.spyOn(client2, 'postCommand').mockImplementation(async (_p, body) => {
      if (body?.request === 'child' && body.path === 'ip,dns') {
        return [{ name: 'set', 'node-type': 'cmd', type: 'child' }];
      }
      if (body?.request === 'child' && body.path === 'ip,dns,set') {
        throw new Error('child inspect blocked');
      }
      if (body?.request === 'syntax' && body.path === 'ip,dns,set') {
        return [
          { symbol: '', 'symbol-type': 'collection', type: 'syntax' },
          { symbol: 'servers', 'symbol-type': 'explanation', type: 'syntax' },
        ];
      }
      return [];
    });
    const dnsInspected = await inspector.inspectMenu(client2, 'ip/dns', '7.21.5');
    spy2.mockRestore();
    expect(dnsInspected.attributes).toEqual(['servers']);
  });

  it('compiles remote_syslog_siem for RouterOS >= 7.18 vs < 7.18 and validates alphanumeric action_name', () => {
    expect(() =>
      compileChangeBlueprint('remote_syslog_siem', {
        action_name: 'mcp-bad-name',
        remote_address: '198.51.100.50',
      })
    ).toThrow(/ASCII letters and numbers/);

    const modernBsd = compileChangeBlueprint(
      'remote_syslog_siem',
      {
        action_name: 'siemv721',
        remote_address: '198.51.100.50',
        remote_port: 5514,
        bsd_syslog: true,
      },
      { routerosVersion: '7.21.5 (long-term)' }
    );
    expect(modernBsd.steps[0]?.payload).toMatchObject({
      name: 'siemv721',
      target: 'remote',
      remote: '198.51.100.50',
      'remote-port': '5514',
      'remote-log-format': 'syslog',
      'syslog-time-format': 'bsd-syslog',
    });
    expect(modernBsd.steps[0]?.payload).not.toHaveProperty('bsd-syslog');

    const modernDefault = compileChangeBlueprint(
      'remote_syslog_siem',
      {
        action_name: 'siemdefault',
        remote_address: '198.51.100.50',
        bsd_syslog: false,
      },
      { routerosVersion: '7.25.2' }
    );
    expect(modernDefault.steps[0]?.payload).toMatchObject({ 'remote-log-format': 'default' });
    expect(modernDefault.steps[0]?.payload).not.toHaveProperty('bsd-syslog');
    expect(modernDefault.steps[0]?.payload).not.toHaveProperty('syslog-time-format');

    const unparseableVer = compileChangeBlueprint(
      'remote_syslog_siem',
      { action_name: 'siemunk', remote_address: '198.51.100.50' },
      { routerosVersion: 'unknown' }
    );
    expect(unparseableVer.steps[0]?.payload).toHaveProperty('remote-log-format', 'syslog');

    const legacy716 = compileChangeBlueprint(
      'remote_syslog_siem',
      {
        action_name: 'siemlegacy',
        remote_address: '198.51.100.50',
        bsd_syslog: true,
      },
      { routerosVersion: '7.16.2 (stable)' }
    );
    expect(legacy716.steps[0]?.payload).toMatchObject({ 'bsd-syslog': 'true' });
    expect(legacy716.steps[0]?.payload).not.toHaveProperty('remote-log-format');
  });

  it('builds CIS-1.15 syslog remediation with RouterOS >= 7.18 fields and validates syslogServer/port', () => {
    const report: CisAuditReport = {
      router_id: 'r5',
      profile: 'base',
      routeros_version: '7.21.5 (long-term)',
      is_chr: true,
      score: 90,
      summary: {
        total: 1,
        applicable: 1,
        passed: 0,
        warned: 0,
        failed: 1,
        fail_closed: 0,
        exempt_or_na: 0,
      },
      findings: [
        {
          id: 'CIS-1.15',
          category: 'base',
          title: 'Remote syslog enabled',
          status: 'FAIL',
          reason: 'No remote syslog action configured',
          remediation: 'Configure remote syslog action',
          evidence: [],
        },
      ],
    };
    const rem = buildCisRemediationSteps(report, {
      syslogServer: '198.51.100.50',
      syslogPort: 5514,
    });
    expect(rem.proposals[0]?.step.payload).toMatchObject({
      'remote-log-format': 'syslog',
      'syslog-time-format': 'bsd-syslog',
    });
    expect(rem.proposals[0]?.step.payload).not.toHaveProperty('bsd-syslog');

    const remManual = buildCisRemediationSteps(report, {});
    expect(remManual.proposals).toHaveLength(0);
    expect(remManual.manual_only_directives[0]?.control_id).toBe('CIS-1.15');

    expect(() => buildCisRemediationSteps(report, { syslogServer: '127.0.0.1' })).toThrow(
      SafeModeError
    );
    expect(() =>
      buildCisRemediationSteps(report, { syslogServer: '198.51.100.50', syslogPort: 0 })
    ).toThrow(SafeModeError);
  });

  it('resolves RouterOS version in MutationPlanner for remote_syslog_siem and enforces v7.18+ mock rejections', async () => {
    const mock = new MockRouterOsServer({
      identity: 'r5.eve.chr',
      version: '7.21.5 (long-term)',
    });
    await mock.start();
    closables.push(mock);

    const env = makeEnv(mock, 'r5', true);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const reg = new MikrotikClientRegistry(inv);
    closables.push({ close: () => reg.closeAll() });
    const planner = new MutationPlanner(inv, reg);

    const planned = (await planner.planNetworkChange({
      router_id: 'r5',
      blueprint: {
        name: 'remote_syslog_siem',
        params: {
          action_name: 'mcpv721siem',
          remote_address: '198.51.100.50',
          remote_port: 5514,
          bsd_syslog: true,
        },
      },
      justification: 'Verify v7.21.5 remote_syslog_siem blueprint apply',
    })) as { proposal_id: string; confirmation_code: string };

    const applied = await planner.applyPlannedChange({
      proposal_id: planned.proposal_id,
      confirmation_code: planned.confirmation_code,
      safemode_seconds: 30,
    });
    expect(applied.status).toBe('APPLIED_AND_VERIFIED');

    await expect(
      reg.getClient('r5').put('system/logging/action', {
        name: 'legacybad',
        target: 'remote',
        remote: '198.51.100.50',
        'bsd-syslog': 'true',
      })
    ).rejects.toThrow(/unknown parameter bsd-syslog/);

    await expect(
      reg.getClient('r5').put('system/logging/action', {
        name: 'bad-hyphen-name',
        target: 'remote',
        remote: '198.51.100.50',
      })
    ).rejects.toThrow(/only letters and numbers/);

    mock.forcedStatusByPath.set('system/resource', 403);
    const fallbackPlan = (await planner.planNetworkChange({
      router_id: 'r5',
      blueprint: {
        name: 'remote_syslog_siem',
        params: { action_name: 'mcpfallbacksiem', remote_address: '198.51.100.51' },
      },
      justification: 'Fallback version lookup test',
    })) as { steps: Array<{ planned_payload: Record<string, unknown> }> };
    expect(fallbackPlan.steps[0]?.planned_payload['remote-log-format']).toBe('syslog');
  });

  it('aborts in-flight HTTP MCP tool call promptly on client disconnect (res.once close) and handles EADDRINUSE', async () => {
    const slowTls = await startSlowTlsServer({ hangPhase: 'headers', delayMs: 800 });
    closables.push(slowTls);

    const token = crypto.randomBytes(24).toString('hex');
    const slowEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: `https://${slowTls.host}:${slowTls.port}`,
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-slow-password-123456',
      MIKROTIK_ROUTER_ID: 'slow-edge',
      MIKROTIK_TLS_FINGERPRINT_SHA256: slowTls.fingerprintSha256,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_REQUEST_TIMEOUT_MS: '1500',
    };
    const slowInv = loadFleetInventory(parseRuntimeEnv(slowEnv, { httpPort: 0 }), slowEnv);
    const slowBundle = createMikrotikRuntimeBundle(slowInv);
    closables.push(slowBundle);
    const slowHttp = await startStatelessHttpMcpServer(slowBundle, 0);
    closables.push(slowHttp);

    const abortT0 = Date.now();
    await new Promise<void>((resolve) => {
      const bodyStr = JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'slow-edge' } },
      });
      const sock = net.createConnection({ host: '127.0.0.1', port: slowHttp.port }, () => {
        sock.write(
          [
            'POST /mcp HTTP/1.1',
            `Host: 127.0.0.1:${slowHttp.port}`,
            `Authorization: Bearer ${token}`,
            'Content-Type: application/json',
            'Accept: application/json, text/event-stream',
            `Content-Length: ${Buffer.byteLength(bodyStr)}`,
            '',
            bodyStr,
          ].join('\r\n')
        );
        setTimeout(() => {
          sock.destroy();
          resolve();
        }, 40);
      });
      sock.on('error', () => resolve());
    });
    await new Promise((r) => setTimeout(r, 60));
    expect(Date.now() - abortT0).toBeLessThan(600);

    await expect(startStatelessHttpMcpServer(slowBundle, slowHttp.port)).rejects.toThrow();
  });

  it('covers server.ts HTTP edge branches (non-loopback Host, >253 Host, bad IPv6 Host, 415, batch, non-object args, OAuth 404)', async () => {
    const mock = new MockRouterOsServer({ identity: 'abort-edge', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);

    const token = crypto.randomBytes(24).toString('hex');
    const env = makeEnv(mock, 'abort-edge', true, {
      MCP_HTTP_HOST: '0.0.0.0',
      MCP_HTTP_PORT: '0',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_ALLOWED_HOSTS: 'noc-gw.internal,127.0.0.1',
      MCP_HTTP_REQUEST_TIMEOUT_MS: '5000',
      MCP_OTLP_HEADERS: 'x-qa-trace=enabled',
    });
    const inv = loadFleetInventory(parseRuntimeEnv(env, { httpPort: 0 }), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);
    const started = await startStatelessHttpMcpServer(bundle, 0);
    closables.push(started);

    const nonLoopbackResp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        host: 'noc-gw.internal:3000',
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(nonLoopbackResp.status).toBe(200);

    const longHost = `${'a'.repeat(50)}.${'b'.repeat(50)}.${'c'.repeat(50)}.${'d'.repeat(50)}.${'e'.repeat(60)}`;
    const sendRawHost = (hostHeader: string) =>
      new Promise<string>((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: started.port }, () => {
          sock.write(
            `POST /mcp HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: close\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}`
          );
        });
        let data = '';
        sock.on('data', (c) => {
          data += c.toString('utf8');
        });
        sock.once('end', () => resolve(data));
        sock.once('close', () => resolve(data));
        sock.once('error', reject);
      });
    expect(await sendRawHost(longHost)).toContain('400');
    expect(await sendRawHost('[::1]garbage')).toContain('400');

    const nonObjArgsResp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'mikrotik_diff_config', arguments: 'not-an-object' },
      }),
    });
    expect(nonObjArgsResp.status).toBe(200);
    expect(await nonObjArgsResp.text()).toContain('expected record');

    const noCtResp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` },
      body: '{}',
    });
    expect(noCtResp.status).toBe(415);

    const emptyBatchResp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: '[]',
    });
    expect(emptyBatchResp.status).toBe(202);

    const nonStringNameResp = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 21,
        method: 'tools/call',
        params: { name: 123, arguments: {} },
      }),
    });
    expect(nonStringNameResp.status).toBe(200);

    const conditionalCases: ReadonlyArray<{
      readonly params: { readonly name: string; readonly arguments: Record<string, unknown> };
      readonly verify: (payload: {
        readonly jsonrpc: string;
        readonly id: number;
        readonly result?: {
          readonly isError?: boolean;
          readonly structuredContent?: Record<string, unknown>;
        };
      }) => void;
    }> = [
      {
        params: {
          name: 'mikrotik_diff_config',
          arguments: { router_id: 'abort-edge', save_golden_snapshot: true },
        },
        verify: (payload) => {
          expect(payload.result?.isError).toBe(true);
          expect(payload.result?.structuredContent?.code).toBe('TOOL_EXECUTION_ERROR');
          expect(payload.result?.structuredContent?.error).toEqual(
            expect.stringContaining('MIKROTIK_BASELINES_DIR')
          );
        },
      },
      {
        params: {
          name: 'mikrotik_export_compliance_sarif',
          arguments: { router_id: 'abort-edge', output_file: 'out.sarif' },
        },
        verify: (payload) => {
          expect(payload.result?.isError).toBe(true);
          expect(payload.result?.structuredContent?.code).toBe('EXPORT_DIR_NOT_CONFIGURED');
        },
      },
      {
        params: {
          name: 'mikrotik_plan_poe_aware_upgrade',
          arguments: { router_ids: ['abort-edge'], check_for_updates: true },
        },
        verify: (payload) => {
          expect(payload.result?.isError).not.toBe(true);
          expect(payload.result?.structuredContent?.mode).toBe('active_check_for_updates');
          expect(payload.result?.structuredContent?.waves).toHaveLength(1);
        },
      },
    ];
    for (const tc of conditionalCases) {
      const r = await fetch(`http://127.0.0.1:${started.port}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 22, method: 'tools/call', params: tc.params }),
      });
      expect(r.status).toBe(200);
      const rpcPayload = (await r.json()) as {
        readonly jsonrpc: string;
        readonly id: number;
        readonly result?: {
          readonly isError?: boolean;
          readonly structuredContent?: Record<string, unknown>;
        };
      };
      expect(rpcPayload.jsonrpc).toBe('2.0');
      expect(rpcPayload.id).toBe(22);
      tc.verify(rpcPayload);
    }

    const oauthNullSpy = vi
      .spyOn(HttpRequestAuthenticator.prototype, 'getOAuthProtectedResourceMetadata')
      .mockReturnValueOnce(null);
    const oauth404Resp = await fetch(
      `http://127.0.0.1:${started.port}/.well-known/oauth-protected-resource`
    );
    oauthNullSpy.mockRestore();
    expect(oauth404Resp.status).toBe(404);
  });

  it('covers server.ts in-memory MCP elicitation fallback, default transportMode, and error formatting', async () => {
    const mock = new MockRouterOsServer({ identity: 'elicit-edge', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);

    const env = makeEnv(mock, 'elicit-edge', true);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    closables.push(bundle);

    const urlElicitSrv = bundle.createMcpServer();
    const [uCTx, uSTx] = InMemoryTransport.createLinkedPair();
    const urlClient = new Client(
      { name: 'url-only-elicit', version: '1.0.0' },
      { capabilities: { elicitation: { url: {} } } }
    );
    await Promise.all([urlElicitSrv.connect(uSTx), urlClient.connect(uCTx)]);
    closables.push({
      close: async () => {
        await urlClient.close();
        await urlElicitSrv.close();
      },
    });
    expect((await urlClient.callTool({ name: 'mikrotik_list_routers' })).isError).not.toBe(true);
    expect(
      (await urlClient.readResource({ uri: 'mikrotik://fleet/inventory' })).contents
    ).toHaveLength(1);

    const bareCtx = { ...bundle.ctx };
    delete (bareCtx as { transportMode?: string }).transportMode;
    const bareSrv = buildMcpServerInstance(bareCtx);
    const [bCTx, bSTx] = InMemoryTransport.createLinkedPair();
    const bareClient = new Client({ name: 'bare-ctx', version: '1.0.0' });
    await Promise.all([bareSrv.connect(bSTx), bareClient.connect(bCTx)]);
    closables.push({
      close: async () => {
        await bareClient.close();
        await bareSrv.close();
      },
    });
    const bareToolRes = await bareClient.callTool({ name: 'mikrotik_list_routers' });
    expect(bareToolRes.isError).not.toBe(true);
    expect((bareToolRes.structuredContent as { routers: unknown[] }).routers).toHaveLength(1);
    const bareRes = await bareClient.readResource({ uri: 'mikrotik://fleet/inventory' });
    expect(bareRes.contents).toHaveLength(1);

    vi.spyOn(bundle.ctx.inventory, 'listRouters').mockImplementationOnce(() => {
      throw new Error('plain uncoded tool error');
    });
    const uncodedErr = await urlClient.callTool({ name: 'mikrotik_list_routers', arguments: {} });
    expect(uncodedErr.isError).toBe(true);
    expect((uncodedErr.structuredContent as { code: string }).code).toBe('TOOL_EXECUTION_ERROR');

    const server = bundle.createMcpServer();
    const [cTx, sTx] = InMemoryTransport.createLinkedPair();
    const client = new Client(
      { name: 'legacy-elicit', version: '1.0.0' },
      { capabilities: { elicitation: {} } }
    );
    client.setRequestHandler(ElicitRequestSchema, async () => ({
      action: 'accept',
      content: { approve: true, operator_note: '   ' },
    }));
    await Promise.all([server.connect(sTx), client.connect(cTx)]);
    closables.push({
      close: async () => {
        await client.close();
        await server.close();
      },
    });
    const planRes = await client.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: 'elicit-edge',
        ros_path: 'ip/firewall/address-list',
        http_method: 'PUT',
        payload: { list: 'elicit-test', address: '192.0.2.44' },
        justification: 'Verify legacy elicitation request fallback',
      },
    });
    const plannedData = planRes.structuredContent as {
      proposal_id: string;
      confirmation_code: string;
    };
    const applyRes = await client.callTool({
      name: 'mikrotik_apply_planned_change',
      arguments: {
        proposal_id: plannedData.proposal_id,
        confirmation_code: plannedData.confirmation_code,
      },
    });
    expect(applyRes.isError).not.toBe(true);

    vi.spyOn(bundle.ctx.inventory, 'listRouters').mockImplementationOnce(() => {
      throw new Error('unexpected internal crash');
    });
    await expect(client.readResource({ uri: 'mikrotik://fleet/inventory' })).rejects.toThrow(
      /unexpected internal crash/
    );
  });

  it('covers client.ts checkServerIdentity (CA+pin match & mismatch) and non-JSON/sparse HTTP 400 bodies', async () => {
    const mock = new MockRouterOsServer({ identity: 'ca-pin-edge', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);

    const matchEnv = makeEnv(mock, 'ca-pin-edge', false, {
      MIKROTIK_CA_CERT_PATH: mock.caCertPath,
    });
    const matchInv = loadFleetInventory(parseRuntimeEnv(matchEnv), matchEnv);
    const matchClient = new MikrotikRestClient(
      matchInv.getRouter('ca-pin-edge'),
      matchInv.getCredentials('ca-pin-edge')
    );
    closables.push(matchClient);
    expect((await matchClient.get<Record<string, unknown>>('system/identity')).name).toBe(
      'ca-pin-edge'
    );

    const mismatchEnv = makeEnv(mock, 'ca-pin-edge', false, {
      MIKROTIK_CA_CERT_PATH: mock.caCertPath,
      MIKROTIK_TLS_FINGERPRINT_SHA256: '0'.repeat(64),
    });
    const mismatchInv = loadFleetInventory(parseRuntimeEnv(mismatchEnv), mismatchEnv);
    const mismatchClient = new MikrotikRestClient(
      mismatchInv.getRouter('ca-pin-edge'),
      mismatchInv.getCredentials('ca-pin-edge')
    );
    closables.push(mismatchClient);
    await expect(mismatchClient.get('system/identity')).rejects.toMatchObject({
      code: 'TLS_PIN_MISMATCH',
    });

    const certDir = makeTmpDir('mcp-raw-tls-');
    const keyPath = path.join(certDir, 'k.pem');
    const certPath = path.join(certDir, 'c.pem');
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ]);
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const fp = new crypto.X509Certificate(certPem).fingerprint256.replaceAll(':', '').toLowerCase();
    const rawSrv = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      if (req.url === '/rest/raw-text') {
        res.writeHead(400, { 'content-type': 'text/plain' });
        res.end('Plaintext RouterOS Error');
        return;
      }
      if (req.url === '/rest/err-field') {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'fallback-error-field' }));
        return;
      }
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{}');
    });
    await new Promise<void>((resolve) => rawSrv.listen(0, '127.0.0.1', resolve));
    closables.push({ close: () => new Promise<void>((resolve) => rawSrv.close(() => resolve())) });
    const rawAddr = rawSrv.address() as net.AddressInfo;
    const rawEnv: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: `https://127.0.0.1:${rawAddr.port}`,
      MIKROTIK_USERNAME: 'mcp-ro',
      MIKROTIK_PASSWORD: 'fake-raw-password-123456',
      MIKROTIK_ROUTER_ID: 'raw-edge',
      MIKROTIK_TLS_FINGERPRINT_SHA256: fp,
    };
    const rawInv = loadFleetInventory(parseRuntimeEnv(rawEnv), rawEnv);
    const rawClient = new MikrotikRestClient(
      rawInv.getRouter('raw-edge'),
      rawInv.getCredentials('raw-edge')
    );
    closables.push(rawClient);

    await expect(rawClient.get('raw-text')).rejects.toMatchObject({
      message: expect.stringContaining('RouterOS REST HTTP 400'),
    });
    await expect(rawClient.get('err-field')).rejects.toThrow(MikrotikRestError);
    await expect(rawClient.get('empty-obj')).rejects.toMatchObject({
      message: expect.stringContaining('RouterOS REST HTTP 400'),
    });
  });

  it('covers otlpExporter isInByteRange private IPv4/IPv6 CIDR guards', () => {
    for (const blocked of [
      'https://172.16.0.1/v1/traces',
      'https://172.31.255.254/v1/traces',
      'https://100.64.0.1/v1/traces',
      'https://100.127.255.1/v1/traces',
      'https://[::]/v1/traces',
    ]) {
      expect(() => validateOtlpEndpoint(blocked)).toThrow(OtlpConfigError);
    }
    expect(validateOtlpEndpoint('https://172.32.0.1/v1/traces')).toBe(
      'https://172.32.0.1/v1/traces'
    );
    expect(validateOtlpEndpoint('https://100.128.0.1/v1/traces')).toBe(
      'https://100.128.0.1/v1/traces'
    );
  });

  it('covers argHelpers, initInventory, prompts, normalizers, httpAuth IPv6 edge branches, and static catalogs', () => {
    expect(formatUnknownOptionError('doctor', '--zzzzzzzzz', ['--json'])).toBe(
      "Unknown option '--zzzzzzzzz' for 'doctor'."
    );
    expect(matchFlagValue([], 0, new Set(['--out']))).toBeNull();

    const homeDir = makeTmpDir('mcp-home-');
    const cwdDir = makeTmpDir('mcp-cwd-');
    const extDir = makeTmpDir('mcp-ext-');
    expect(
      runInitInventoryCli(['--output', path.join(extDir, 'fleet.yaml')], {
        homeDir,
        cwd: cwdDir,
      }).exitCode
    ).toBe(0);

    expect(listSopPrompts().length).toBe(10);
    expect(getSopPrompt('sop_topology_l2_and_poe_upgrade_plan').messages).toHaveLength(1);

    expect(parseRouterOsUptimeSeconds(null)).toBe(0);
    expect(parseRouterOsUptimeSeconds('   ')).toBe(0);
    expect(parseRouterOsUptimeSeconds('not:valid')).toBe(0);
    expect(parseRouterOsUptimeSeconds('1d 01:02:03.45')).toBe(86400 + 3600 + 120 + 3);
    expect(parseMultiLaneNumbers(Number.NaN)).toEqual([]);

    for (const badCidr of [
      '::ffff:999.1.1.1/128',
      '2001::db8::1/64',
      '2001:db8:1/64',
      '2001:zzzz::1/64',
      '2001:db8:1:2:3:4:5:6:7::1/64',
    ]) {
      expect(() => parseCidrList(badCidr)).toThrow();
    }
    expect(parseIpv6ToBigIntSafe('::ffff:999.1.1.1')).toBeNull();
    expect(parseIpv6ToBigIntSafe('2001::db8::1')).toBeNull();
    expect(parseIpv6ToBigIntSafe('2001:db8:1')).toBeNull();
    expect(parseIpv6ToBigIntSafe('2001:db8:1:2:3:4:5:6:7::1')).toBeNull();
    expect(parseIpv6ToBigIntSafe('2001:zzzz::1')).toBeNull();
    expect(parseIpv6ToBigIntSafe('::')).toBe(0n);
    expect(new SlidingWindowRateLimiter().check('127.0.0.1', false).allowed).toBe(true);

    const exposedRw = listExposedTools({ enableMutations: true });
    expect(exposedRw).toHaveLength(30);
    for (const tool of exposedRw) {
      expect(TOOL_ANNOTATIONS[tool.name]).toBeDefined();
      expect(TOOL_OUTPUT_SCHEMAS[tool.name]).toBeDefined();
    }
    expect(FULL_CIS_CATALOG).toHaveLength(36);
    expect(new Set(FULL_CIS_CATALOG.map((d) => d.id)).size).toBe(36);
  });

  it('covers toolProfiles, inventory/mutations tools RBAC, profile, probes, and topology fallback branches', async () => {
    const mock = new MockRouterOsServer({ identity: 'branch-rtr', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);
    const rwEnv = makeEnv(mock, 'branch-rtr', true);
    const rwInv = loadFleetInventory(parseRuntimeEnv(rwEnv), rwEnv);
    const bundle = createMikrotikRuntimeBundle(rwInv);
    closables.push(bundle);

    const scopedPrincipal: ScopedPrincipal = {
      principalId: 'noc-tag-user',
      role: 'viewer',
      authMethod: 'jwt_pem',
      scopes: new Set(['mikrotik:read']),
      toolsetProfile: 'noc-l1',
      allowedRoles: new Set(['ACCESS']),
      allowedTags: new Set(['edge']),
    };
    expect(createScopedInventoryView(rwInv, scopedPrincipal).listRouters()).toHaveLength(0);
    const tagOnlyPrincipal: ScopedPrincipal = {
      principalId: 'noc-tags-only',
      role: 'viewer',
      authMethod: 'jwt_pem',
      scopes: new Set(['mikrotik:read']),
      toolsetProfile: 'noc-l1',
      allowedTags: new Set(['edge']),
    };
    expect(createScopedInventoryView(rwInv, tagOnlyPrincipal).listRouters()).toHaveLength(0);
    expect(() =>
      assertCapabilityAuthorizedForContext(
        'test-cap',
        { requiredScope: 'mikrotik:mutate' },
        { ...bundle.ctx, principal: scopedPrincipal }
      )
    ).toThrow(/lacks required scope/);

    const viewerFullProfile: ScopedPrincipal = {
      principalId: 'viewer-full',
      role: 'viewer',
      authMethod: 'jwt_pem',
      scopes: new Set(['mikrotik:read']),
      toolsetProfile: 'full',
    };
    await expect(
      dispatchToolCall(
        { ...bundle.ctx, principal: viewerFullProfile },
        'mikrotik_plan_poe_aware_upgrade',
        { router_ids: ['branch-rtr'], check_for_updates: true }
      )
    ).rejects.toThrow(/lacks required scope/);

    const adminPrincipal: ScopedPrincipal = {
      principalId: 'admin-1',
      role: 'admin',
      authMethod: 'legacy_bearer',
      scopes: new Set(['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate']),
      toolsetProfile: 'full',
    };
    expect(
      (
        await dispatchToolCall(
          { ...bundle.ctx, principal: adminPrincipal },
          'mikrotik_plan_poe_aware_upgrade',
          { router_ids: ['branch-rtr'], check_for_updates: true }
        )
      ).structuredContent
    ).toBeDefined();
    expect(
      (
        await dispatchToolCall(
          { ...bundle.ctx, principal: adminPrincipal },
          'mikrotik_reconnect_pppoe_session',
          { router_id: 'branch-rtr', pppoe_username: 'ghost', reason: 'test', confirm: false }
        )
      ).structuredContent
    ).toBeDefined();
    expect(
      (
        await dispatchToolCall(
          { ...bundle.ctx, principal: adminPrincipal },
          'mikrotik_plan_cis_remediation',
          { router_id: 'branch-rtr', profile: 'base', syslog_server: '198.51.100.50' }
        )
      ).structuredContent
    ).toBeDefined();

    const client = bundle.ctx.clients.getClient('branch-rtr');
    mock.customPostHandlers.set('tool/profile', () => ({ unexpected: true }));
    const savedCpu = mock.state.singletons['system/resource']!['cpu-load'];
    delete mock.state.singletons['system/resource']!['cpu-load'];
    expect(
      (await profileRouterPerformance(client, { include_profile: true })).total_cpu_load_pct
    ).toBe(0);
    mock.state.singletons['system/resource']!['cpu-load'] = savedCpu ?? '12';
    mock.customPostHandlers.clear();

    expect(parseMsValue('2s500us')).toBe(2000.5);
    expect(parseMsValue('1000ns')).toBe(0.001);
    await expect(
      runLiveDiagnostic(client, { tool: 'ping', target: '[2001:db8::1' })
    ).rejects.toThrow(/Invalid bracketed/);
    expect(
      (
        await runLiveDiagnostic(client, {
          tool: 'ping',
          target: 'fe80::1%ether1',
          ip_version: 'ipv6',
        })
      ).tool
    ).toBe('ping');

    mock.customPostHandlers.set('tool/traceroute', () => [
      { hop: 1, address: '192.0.2.1' },
      { hop: Number.NaN, address: '192.0.2.2' },
    ]);
    expect(
      (await runLiveDiagnostic(client, { tool: 'traceroute', target: '192.0.2.2' })).hop_count
    ).toBe(2);
    mock.customPostHandlers.set('ping', () => ({ nonArray: true }));
    expect(
      (
        (await runLiveDiagnostic(client, { tool: 'ping', target: '192.0.2.2' })).summary as {
          received: number;
        }
      ).received
    ).toBe(0);
    mock.customPostHandlers.set('tool/traceroute', () => ({ nonArray: true }));
    expect(
      (await runLiveDiagnostic(client, { tool: 'traceroute', target: '192.0.2.2' })).hop_count
    ).toBe(0);

    mock.state.tables['ip/route'] = [
      { '.id': '*1', 'dst-address': '192.0.2.5', 'immediate-gw': 'ether1', active: 'true' },
      { '.id': '*2', 'dst-address': '0.0.0.0/0', gateway: 'ether2', active: 'true' },
    ];
    mock.state.tables.log = [
      { '.id': '*L1' },
      { '.id': '*L2', topics: 'info', message: '192.0.2.5' },
    ];
    expect((await run360Diagnostics(client, '192.0.2.5')).target_ip).toBe('192.0.2.5');
    expect((await run360Diagnostics(client, '198.51.100.99')).target_ip).toBe('198.51.100.99');

    mock.state.tables['ipv6/route'] = [
      { '.id': '*1', 'dst-address': '', 'immediate-gw': 'fe80::1%ether1', active: 'true' },
      { '.id': '*2', 'dst-address': 'invalid-cidr', 'immediate-gw': 'ether2', active: 'true' },
      {
        '.id': '*3',
        'dst-address': '::/0',
        'immediate-gw': '2001:db8::1',
        gateway: 'ether1',
        active: 'true',
      },
    ];
    mock.customPostHandlers.set('tool/torch', () => ({ nonArray: true }));
    expect((await run360Diagnostics(client, '2001:db8::99')).target_ip).toBe('2001:db8::99');
    mock.customPostHandlers.clear();

    mock.state.singletons['system/package/update'] = {};
    mock.state.tables['ip/neighbor'] = [
      { '.id': '*1', interface: 'ether2', identity: '', address: '127.0.0.1' },
    ];
    mock.state.tables['interface/ethernet/poe'] = [
      { '.id': '*1', name: 'ether2', 'poe-out': 'forced-on' },
    ];
    mock.customPostHandlers.set('interface/ethernet/poe/monitor', () => [
      { name: 'ether2', 'poe-out-status': 'powered-on', 'poe-out-power': '9.5' },
    ]);
    const poePlan = (await planPoeAwareUpgrade(rwInv, bundle.ctx.clients, {
      router_ids: ['branch-rtr'],
    })) as { waves: unknown[]; routers: Array<{ installed_version: string }> };
    expect(poePlan.waves.length).toBeGreaterThanOrEqual(1);
    expect(poePlan.routers[0]?.installed_version).toBe('unknown');
  });

  it('covers doctor.ts expired cert strict failure and unreadable IDE/stamp edge branches', async () => {
    const mock = new MockRouterOsServer({ identity: 'doc-rtr', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);
    const rwEnv = makeEnv(mock, 'doc-rtr', true);

    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'exp-cert',
        'common-name': 'r.lab',
        expired: 'true',
        revoked: 'false',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    const docHome = makeTmpDir('mcp-doc-home-');
    const idePath = path.join(docHome, '.gemini', 'antigravity', 'mcp_config.json');
    fs.mkdirSync(path.dirname(idePath), { recursive: true });
    fs.writeFileSync(
      idePath,
      JSON.stringify({
        mcpServers: {
          'mikrotik-rest': {
            args: [`${PACKAGE_NAME}@${PACKAGE_VERSION}-rc1`, `${PACKAGE_NAME}@${PACKAGE_VERSION}`],
          },
        },
      })
    );
    fs.mkdirSync(path.join(docHome, '.cursor', 'mcp.json'), { recursive: true });
    fs.mkdirSync(path.join(docHome, '.agents', 'skills', 'mikrotik-noc-operator', '.version'), {
      recursive: true,
    });

    const docRes = await runDoctorCli(['--offline', '--strict'], {
      env: rwEnv,
      homeDir: docHome,
      cwd: docHome,
      platform: 'linux',
    });
    expect(docRes.exitCode).toBe(1);
    expect(docRes.output).toContain('tls_certs=CRITICAL');
  });

  it('covers exportCompliance.ts --fail-on-critical, tilde fallback, and hasCriticalComplianceFinding branches', async () => {
    const baseZeroSummary = {
      routers_total: 1,
      routers_online: 1,
      routers_offline: 0,
      average_cis_score: 100,
      cis_failed_total: 0,
      cis_warned_total: 0,
      cve_matches_total: 0,
      cert_critical_total: 0,
      cert_warn_total: 0,
    };
    const makeFakeExport = (
      format: 'sarif' | 'rosgrid-bundle',
      document: Record<string, unknown>
    ) => ({
      format,
      schema_version: format === 'sarif' ? '2.1.0' : 'rosgrid-federation-bundle/v1',
      generated_at: '2026-12-08T00:00:00Z',
      routers_evaluated: 1,
      findings_count: 0,
      sha256_digest: '0'.repeat(64),
      summary: baseZeroSummary,
      document,
      serialized_json: '{}',
    });
    expect(hasCriticalComplianceFinding(makeFakeExport('sarif', {}))).toBe(false);
    expect(hasCriticalComplianceFinding(makeFakeExport('sarif', { runs: [{}] }))).toBe(false);
    expect(
      hasCriticalComplianceFinding(
        makeFakeExport('sarif', {
          runs: [{ results: [{ properties: { domain: 'cve', severity: 'CRITICAL' } }] }],
        })
      )
    ).toBe(true);
    expect(hasCriticalComplianceFinding(makeFakeExport('rosgrid-bundle', {}))).toBe(false);
    expect(hasCriticalComplianceFinding(makeFakeExport('rosgrid-bundle', { routers: [{}] }))).toBe(
      false
    );
    expect(
      hasCriticalComplianceFinding(
        makeFakeExport('rosgrid-bundle', {
          routers: [{ cves: { matched_cves: [{ severity: 'CRITICAL' }] } }],
        })
      )
    ).toBe(true);
    expect((await runExportComplianceCli(['--help'])).exitCode).toBe(0);

    const mock = new MockRouterOsServer({ identity: 'exp-rtr', version: '7.24.1 (stable)' });
    await mock.start();
    closables.push(mock);
    mock.state.tables.certificate = [
      {
        '.id': '*C1',
        name: 'good-cert',
        'common-name': 'r.lab',
        expired: 'false',
        revoked: 'false',
        'invalid-after': '2035-01-01 00:00:00',
        'key-type': 'rsa',
        'key-size': '2048',
      },
    ];
    const rwEnv = makeEnv(mock, 'exp-rtr', true);
    const docHome = makeTmpDir('mcp-exp-home-');
    const cleanProfileEnv: NodeJS.ProcessEnv = { ...rwEnv, USERPROFILE: docHome };
    delete cleanProfileEnv.HOME;
    const expSarifClean = await runExportComplianceCli(
      ['--format', 'sarif', '--profile', 'isp', '--fail-on-critical', '--output', '~/clean.sarif'],
      { env: cleanProfileEnv }
    );
    expect(expSarifClean.exitCode).toBe(0);
    expect(fs.existsSync(path.join(docHome, 'clean.sarif'))).toBe(true);
    const expBundleClean = await runExportComplianceCli(
      ['--format', 'rosgrid-bundle', '--profile', 'isp', '--fail-on-critical'],
      { env: rwEnv }
    );
    expect(expBundleClean.exitCode).toBe(0);
    const noHomeEnv: NodeJS.ProcessEnv = { ...rwEnv };
    delete noHomeEnv.HOME;
    delete noHomeEnv.USERPROFILE;
    expect((await runExportComplianceCli(['--output', '~'], { env: noHomeEnv })).exitCode).toBe(1);
  });
});
