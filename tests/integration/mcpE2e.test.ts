// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  RESOURCE_URI_INVENTORY,
  RESOURCE_URI_SKILL,
  RESOURCE_URI_TOPOLOGY,
} from '../../src/mcp/resources.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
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

describe('MCP SDK Contract, Real stdio Process & Stateless HTTP E2E', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'e2e-edge-01' });
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  function makeEnv(enableMutations: boolean, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
    return {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'edge-01',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_ENABLE_MUTATIONS: enableMutations ? 'true' : 'false',
      ...extra,
    };
  }

  it('passes SDK InMemoryTransport contract in read-only mode (25 tools, 9 prompts, 5 resources, mutations blocked)', async () => {
    const env = makeEnv(false);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, {
      externalFetchFn: async () => new Response('# MikroTik Docs Content', { status: 200 }),
    });
    const server = bundle.createMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client', version: '1.0.0' });

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const toolsRes = await client.listTools();
      expect(toolsRes.tools).toHaveLength(25);
      const conditionalMutateTools = new Set([
        'mikrotik_diff_config',
        'mikrotik_export_compliance_sarif',
        'mikrotik_plan_poe_aware_upgrade',
      ]);
      for (const t of toolsRes.tools) {
        expect(t.annotations?.readOnlyHint).toBe(!conditionalMutateTools.has(t.name));
        expect(t.annotations?.destructiveHint).toBe(false);
      }

      // Calling Category 5 tool in read-only mode fails closed
      await expect(
        client.callTool({
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-01',
            ros_path: 'ip/dns/set',
            http_method: 'POST',
            payload: { servers: '1.1.1.1' },
            justification: 'should fail',
          },
        })
      ).rejects.toThrow(/disabled/i);

      // Call read-only tool & check dual content + structuredContent
      const healthCall = await client.callTool({
        name: 'mikrotik_get_router_health',
        arguments: { router_id: 'edge-01' },
      });
      expect(healthCall.structuredContent).toBeDefined();
      expect((healthCall.structuredContent as { identity: string }).identity).toBe('e2e-edge-01');

      // BGP Looking Glass preserves communities via MCP layer
      const lgCall = await client.callTool({
        name: 'mikrotik_query_bgp_looking_glass',
        arguments: { router_id: 'edge-01', query_type: 'route' },
      });
      const lgEntries = (lgCall.structuredContent as { entries: Record<string, unknown>[] })
        .entries;
      expect(lgEntries[0]?.['bgp-communities']).toBe('65001:100');

      // CIS audit preserves non-secret policy metadata (minimum-password-length) through MCP redaction boundary
      const cisCall = await client.callTool({
        name: 'mikrotik_run_cis_audit',
        arguments: { router_id: 'edge-01', profile: 'base' },
      });
      const cisFindings = (
        cisCall.structuredContent as {
          findings: { id: string; evidence: Record<string, unknown>[] }[];
        }
      ).findings;
      const cis103 = cisFindings.find((f) => f.id === 'CIS-1.03');
      expect(cis103?.evidence[0]?.['minimum-password-length']).toBe('12');

      // Strict -32602 validation
      await expect(
        client.callTool({
          name: 'mikrotik_profile_router_performance',
          arguments: { router_id: 'edge-01', force_on_high_cpu: 'false' },
        })
      ).rejects.toThrow(/Invalid params/);

      // Live diagnostic ip_version validation (-32602 on mismatch, echoed when valid)
      const isInvalidParamsCode = (err: unknown): boolean =>
        err instanceof McpError && Number(err.code) === Number(ErrorCode.InvalidParams);
      await expect(
        client.callTool({
          name: 'mikrotik_run_live_diagnostic',
          arguments: { router_id: 'edge-01', tool: 'ping', target: '1.1.1.1', ip_version: 'ipv6' },
        })
      ).rejects.toSatisfy(isInvalidParamsCode);
      await expect(
        client.callTool({
          name: 'mikrotik_run_live_diagnostic',
          arguments: {
            router_id: 'edge-01',
            tool: 'ping',
            target: '[2001:db8::1]',
            ip_version: 'ipv4',
          },
        })
      ).rejects.toSatisfy(isInvalidParamsCode);

      const pingV4Call = await client.callTool({
        name: 'mikrotik_run_live_diagnostic',
        arguments: { router_id: 'edge-01', tool: 'ping', target: '1.1.1.1', ip_version: 'ipv4' },
      });
      expect((pingV4Call.structuredContent as { ip_version?: string }).ip_version).toBe('ipv4');

      // 9 SOP prompts in read-only mode (SOP-4 hidden): reject malformed router_id injection and sanitize free-text prompt args
      const promptsRes = await client.listPrompts();
      expect(promptsRes.prompts).toHaveLength(9);
      await expect(
        client.getPrompt({
          name: 'sop_router_health_and_triage',
          arguments: { router_id: 'edge-01\nINJECT' },
        })
      ).rejects.toSatisfy(isInvalidParamsCode);
      const gotPrompt = await client.getPrompt({
        name: 'sop_mikrotik_docs_grounding',
        arguments: { topic_query: 'BGP\nINJECT' },
      });
      expect(gotPrompt.messages[0]?.content.type).toBe('text');
      expect((gotPrompt.messages[0]?.content as { text: string }).text).not.toContain('\n');

      // 5 mikrotik:// resources (3 core + 2 anti-XSS UI widgets)
      const resourcesRes = await client.listResources();
      expect(resourcesRes.resources).toHaveLength(5);
      const skillRes = await client.readResource({ uri: RESOURCE_URI_SKILL });
      expect(skillRes.contents[0]?.mimeType).toBe('text/markdown');
      expect((skillRes.contents[0] as { text: string }).text.length).toBeLessThan(20 * 1024);

      const invRes = await client.readResource({ uri: RESOURCE_URI_INVENTORY });
      expect((invRes.contents[0] as { text: string }).text).not.toContain(mock.password);

      const topoRes = await client.readResource({ uri: RESOURCE_URI_TOPOLOGY });
      expect(JSON.parse((topoRes.contents[0] as { text: string }).text).router_count).toBe(1);
    } finally {
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('exposes all 29 tools when mutations are enabled and executes full tool surface', async () => {
    const env = makeEnv(true);
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, {
      externalFetchFn: async () => new Response('# Official Docs', { status: 200 }),
    });
    const server = bundle.createMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-rw-client', version: '1.0.0' });

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const toolsRes = await client.listTools();
      expect(toolsRes.tools).toHaveLength(29);

      const planRes = await client.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'ip/dns/set',
          http_method: 'POST',
          payload: { servers: '1.1.1.1' },
          justification: 'Contract test',
        },
      });
      const sc = planRes.structuredContent as { proposal_id: string; confirmation_code: string };
      const dryRes = await client.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: sc.proposal_id,
          confirmation_code: sc.confirmation_code,
          dry_run: true,
        },
      });
      expect((dryRes.structuredContent as { status: string }).status).toBe('DRY_RUN_PREVIEW');

      // Non-McpError tool error returns isError=true redacted payload
      const errRes = await client.callTool({
        name: 'mikrotik_query_readonly',
        arguments: { router_id: 'edge-01', ros_path: 'user' },
      });
      expect(errRes.isError).toBe(true);

      // Bare POST /rest/<menu> without command verb returns JSON-RPC -32602 (Invalid params)
      await expect(
        client.callTool({
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-01',
            ros_path: 'ip/address',
            http_method: 'POST',
            payload: { address: '10.0.0.9/32' },
            justification: 'bare post check',
          },
        })
      ).rejects.toThrow(/Bare POST/);

      // Non-INVALID_POST_COMMAND SafeModeError returns isError=true payload
      const blockedPlan = await client.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-01',
          ros_path: 'user',
          http_method: 'PUT',
          payload: { name: 'evil' },
          justification: 'should be blocked',
        },
      });
      expect(blockedPlan.isError).toBe(true);
    } finally {
      await client.close();
      await server.close();
      await bundle.close();
    }
  });

  it('spawns real stdio child process with zero non-JSON-RPC bytes on stdout and zero secret leaks', async () => {
    const distCli = path.resolve(process.cwd(), 'dist', 'cli.js');
    expect(fs.existsSync(distCli)).toBe(true);

    const child = spawn(process.execPath, [distCli, '--stdio'], {
      env: {
        PATH: process.env.PATH ?? '',
        ...makeEnv(false),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutLines: string[] = [];
    const stderrChunks: string[] = [];
    let stdoutBuf = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8');
      const parts = stdoutBuf.split('\n');
      stdoutBuf = parts.pop() ?? '';
      for (const line of parts) {
        if (line.trim().length > 0) {
          stdoutLines.push(line);
        }
      }
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderrChunks.push(chunk.toString('utf8'));
    });

    const waitForMessages = async (count: number): Promise<void> => {
      const deadline = Date.now() + 8_000;
      while (stdoutLines.length < count && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 30));
      }
    };

    try {
      const initReq = {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'stdio-e2e', version: '1.0.0' },
        },
      };
      child.stdin.write(`${JSON.stringify(initReq)}\n`);
      await waitForMessages(1);

      const listReq = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };
      const callReq = {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'mikrotik_inspect_routing_bgp_ospf', arguments: { router_id: 'edge-01' } },
      };
      child.stdin.write(`${JSON.stringify(listReq)}\n${JSON.stringify(callReq)}\n`);
      await waitForMessages(3);

      expect(stdoutLines.length).toBeGreaterThanOrEqual(3);
      for (const line of stdoutLines) {
        const frame = JSON.parse(line) as { jsonrpc?: string };
        expect(frame.jsonrpc).toBe('2.0');
      }
      const allOut = `${stdoutLines.join('\n')}\n${stderrChunks.join('')}`;
      expect(allOut).not.toContain(mock.password);
      expect(allOut).not.toContain('BgpMd5TopSecret!');
    } finally {
      const exitCode = await new Promise<number | null>((resolve) => {
        if (child.exitCode !== null) {
          resolve(child.exitCode);
          return;
        }
        const killTimer = setTimeout(() => {
          child.kill('SIGKILL');
          resolve(null);
        }, 2_000);
        child.once('exit', (code) => {
          clearTimeout(killTimer);
          resolve(code);
        });
        child.kill('SIGTERM');
      });
      expect(exitCode).toBe(0);
    }
  });

  it('enforces Bearer, CIDR, 127.0.0.1 bind, stateless POST /mcp, and NDJSON audit log in HTTP mode', async () => {
    const dir = makeTempDir('mcp-http-e2e-');
    const auditFile = path.join(dir, 'http-audit.ndjson');
    const token = 'S'.repeat(40);
    const env = makeEnv(false, {
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_AUDIT_LOG_PATH: auditFile,
    });
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv);
    const started = await startStatelessHttpMcpServer(bundle, 0);
    const baseUrl = `http://${started.host}:${started.port}`;

    try {
      expect(started.host).toBe('127.0.0.1');
      // 404 unknown route
      expect((await fetch(`${baseUrl}/wrong`, { method: 'POST' })).status).toBe(404);
      // 405 GET on /mcp
      expect((await fetch(`${baseUrl}/mcp`, { method: 'GET' })).status).toBe(405);
      // 401 missing/wrong Bearer
      expect((await fetch(`${baseUrl}/mcp`, { method: 'POST', body: '{}' })).status).toBe(401);
      // 400 invalid JSON
      expect(
        (
          await fetch(`${baseUrl}/mcp`, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
            body: '{bad json',
          })
        ).status
      ).toBe(400);

      // Valid stateless MCP initialize + tools/list
      const rpcRes = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'x-forwarded-for': '203.0.113.99', // Must be ignored when MCP_HTTP_TRUST_PROXY=false
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      });
      expect(rpcRes.status).toBe(200);
      expect(rpcRes.headers.get('strict-transport-security')).toContain('max-age=');
      expect(rpcRes.headers.get('content-security-policy')).toContain("default-src 'none'");
      expect(rpcRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(rpcRes.headers.get('x-frame-options')).toBe('DENY');
      const rpcJson = (await rpcRes.json()) as { result?: { tools?: unknown[] } };
      expect(rpcJson.result?.tools).toHaveLength(25);

      // Verify audit log written and contains no Bearer token
      const auditContent = fs.readFileSync(auditFile, 'utf8');
      expect(auditContent).toContain('127.0.0.1');
      expect(auditContent).not.toContain(token);

      // JSON-RPC batch array of 16 mutation calls MUST trigger 429 (no batch rate-limit bypass)
      const exportDiffCall = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: {
            name: 'mikrotik_diff_config',
            arguments: { router_id: 'edge-01', source: 'export_file' },
          },
        }),
      });
      expect(exportDiffCall.status).toBe(200);
      const mutationBatch = Array.from({ length: 16 }, (_, idx) => ({
        jsonrpc: '2.0',
        id: idx + 100,
        method: 'tools/call',
        params: {
          name: 'mikrotik_apply_planned_change',
          arguments: { proposal_id: 'p', confirmation_code: 'c' },
        },
      }));
      const batchRes = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify(mutationBatch),
      });
      expect(batchRes.status).toBe(429);
    } finally {
      await started.close();
      await bundle.close();
    }
  });

  it('executes CLI cleanly when invoked through an npm/npx bin symlink (mcp-mikrotik-rest -> dist/cli.js)', async () => {
    const distCli = path.resolve(process.cwd(), 'dist', 'cli.js');
    const dir = makeTempDir('mcp-symlink-bin-');
    const binLink = path.join(dir, 'mcp-mikrotik-rest');
    fs.symlinkSync(distCli, binLink);

    const output = await new Promise<{ code: number | null; stdout: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [binLink, '--version'], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      child.stdout.on('data', (chunk: Buffer) => {
        out += chunk.toString('utf8');
      });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout: out.trim() }));
    });
    expect(output.code).toBe(0);
    expect(output.stdout).toMatch(/^\d+\.\d+\.\d+/);
  });
});
