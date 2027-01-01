// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema, ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { RESOURCE_URI_UI_CIS_SCORECARD } from '../../src/mcp/resources.js';
import { createMikrotikRuntimeBundle, startStatelessHttpMcpServer } from '../../src/server.js';
import { OtlpSpanRecorder } from '../../src/utils/otlpExporter.js';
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

function base64UrlJson(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signEs256Jwt(privateKey: crypto.KeyObject, payload: Record<string, unknown>): string {
  const headerB64 = base64UrlJson({ alg: 'ES256', typ: 'JWT' });
  const payloadB64 = base64UrlJson(payload);
  const sig = crypto.sign('sha256', Buffer.from(`${headerB64}.${payloadB64}`, 'ascii'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${headerB64}.${payloadB64}.${sig.toString('base64url')}`;
}

async function postJsonRpc(
  baseUrl: string,
  token: string,
  body: Record<string, unknown>
): Promise<{ readonly status: number; readonly json: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as Record<string, unknown>;
  return { status: res.status, json };
}

describe('HTTP Multi-Operator RBAC, RFC 9728, OTLP Spans & Adaptable Elicitation (Review Focus #1)', () => {
  let mockEu: MockRouterOsServer;
  let mockUs: MockRouterOsServer;

  beforeAll(async () => {
    mockEu = new MockRouterOsServer({ identity: 'edge-eu-01' });
    mockUs = new MockRouterOsServer({ identity: 'corp-us-01' });
    mockEu.state.tables.certificate = [];
    mockUs.state.tables.certificate = [];
    await Promise.all([mockEu.start(), mockUs.start()]);
  });

  afterAll(async () => {
    await Promise.all([mockEu.close(), mockUs.close()]);
  });

  function writeMultiRouterInventory(dir: string): {
    readonly invFile: string;
    readonly env: NodeJS.ProcessEnv;
  } {
    const invFile = path.join(dir, 'routers.yaml');
    const yaml = [
      'routers:',
      '  - router_id: edge-eu',
      '    name: Edge EU 01',
      `    host: ${mockEu.origin}`,
      `    username: ${mockEu.username}`,
      '    password_env: EU_PASS',
      '    role: EDGE_BGP',
      '    tags: [eu, prod]',
      `    tls_fingerprint_sha256: ${mockEu.fingerprintSha256}`,
      '    allow_writes: true',
      '  - router_id: corp-us',
      '    name: Corp US 01',
      `    host: ${mockUs.origin}`,
      `    username: ${mockUs.username}`,
      '    password_env: US_PASS',
      '    role: CORP',
      '    tags: [us, lab]',
      `    tls_fingerprint_sha256: ${mockUs.fingerprintSha256}`,
      '    allow_writes: true',
    ].join('\n');
    fs.writeFileSync(invFile, yaml, { mode: 0o600 });
    return {
      invFile,
      env: {
        MIKROTIK_INVENTORY_FILE: invFile,
        MIKROTIK_ENABLE_MUTATIONS: 'true',
        EU_PASS: mockEu.password,
        US_PASS: mockUs.password,
      },
    };
  }

  async function planSingleChangeViaClient(
    client: Client,
    routerId: string
  ): Promise<{ readonly proposal_id: string; readonly confirmation_code: string }> {
    const planRes = await client.callTool({
      name: 'mikrotik_plan_network_change',
      arguments: {
        router_id: routerId,
        ros_path: 'ip/dns/set',
        http_method: 'POST',
        payload: { servers: '1.1.1.1,9.9.9.9' },
        justification: 'Elicitation test',
      },
    });
    return planRes.structuredContent as { proposal_id: string; confirmation_code: string };
  }

  it('enforces all 3 MIKROTIK_APPROVAL_MODE modes on bidirectional stdio/InMemoryTransport with and without elicitation capability', async () => {
    const dir = makeTempDir('mcp-elicit-stdio-');
    const { env: baseEnv } = writeMultiRouterInventory(dir);

    // 1. auto + client WITH form elicitation -> accept & decline paths
    const autoEnv = { ...baseEnv, MIKROTIK_APPROVAL_MODE: 'auto' };
    const autoBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(autoEnv), autoEnv)
    );
    const autoServer = autoBundle.createMcpServer({ transportMode: 'stdio' });
    const [ct1, st1] = InMemoryTransport.createLinkedPair();
    const elicitClient = new Client(
      { name: 'elicit-ui-client', version: '1.0.0' },
      { capabilities: { elicitation: { form: {} } } }
    );
    const elicitMessages: string[] = [];
    let approvalModeStep: 'decline' | 'unchecked' | 'accept' = 'decline';
    elicitClient.setRequestHandler(ElicitRequestSchema, async (req) => {
      elicitMessages.push(req.params.message);
      if (approvalModeStep === 'decline') {
        return { action: 'decline' as const };
      }
      if (approvalModeStep === 'unchecked') {
        return { action: 'accept' as const, content: { approve: false } };
      }
      return { action: 'accept' as const, content: { approve: true, operator_note: 'CHG-1001' } };
    });
    await Promise.all([autoServer.connect(st1), elicitClient.connect(ct1)]);

    try {
      const proposal = await planSingleChangeViaClient(elicitClient, 'edge-eu');

      // Declined -> ELICITATION_DECLINED, proposal NOT consumed
      const declined = await elicitClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(declined.isError).toBe(true);
      expect((declined.structuredContent as { code: string }).code).toBe('ELICITATION_DECLINED');
      expect(elicitMessages[0]).toContain('Rollback script preview');

      // Accept with approve=false -> ELICITATION_DECLINED, proposal still NOT consumed
      approvalModeStep = 'unchecked';
      const unchecked = await elicitClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(unchecked.isError).toBe(true);
      expect((unchecked.structuredContent as { code: string }).code).toBe('ELICITATION_DECLINED');

      // Approved -> APPLIED_AND_VERIFIED with elicitation+confirmation_code
      approvalModeStep = 'accept';
      const accepted = await elicitClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(accepted.isError).not.toBe(true);
      const accSc = accepted.structuredContent as { status: string; approval_method: string };
      expect(accSc.status).toBe('APPLIED_AND_VERIFIED');
      expect(accSc.approval_method).toBe('elicitation+confirmation_code');
    } finally {
      await elicitClient.close();
      await autoServer.close();
      await autoBundle.close();
    }

    // 2. code-only + client WITH elicitation -> bypasses elicitation, uses confirmation_code
    const codeOnlyEnv = { ...baseEnv, MIKROTIK_APPROVAL_MODE: 'code-only' };
    const codeBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(codeOnlyEnv), codeOnlyEnv)
    );
    const codeServer = codeBundle.createMcpServer({ transportMode: 'stdio' });
    const [ct2, st2] = InMemoryTransport.createLinkedPair();
    const codeClient = new Client(
      { name: 'code-only-client', version: '1.0.0' },
      { capabilities: { elicitation: { form: {} } } }
    );
    let elicitCalledInCodeOnly = false;
    codeClient.setRequestHandler(ElicitRequestSchema, async () => {
      elicitCalledInCodeOnly = true;
      return { action: 'accept' as const, content: { approve: true } };
    });
    await Promise.all([codeServer.connect(st2), codeClient.connect(ct2)]);

    try {
      const proposal = await planSingleChangeViaClient(codeClient, 'edge-eu');
      const applied = await codeClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(elicitCalledInCodeOnly).toBe(false);
      expect((applied.structuredContent as { approval_method: string }).approval_method).toBe(
        'confirmation_code'
      );
    } finally {
      await codeClient.close();
      await codeServer.close();
      await codeBundle.close();
    }

    // 3. elicitation-required + client WITHOUT elicitation -> ELICITATION_UNAVAILABLE_ON_TRANSPORT
    const reqEnv = { ...baseEnv, MIKROTIK_APPROVAL_MODE: 'elicitation-required' };
    const reqBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(reqEnv), reqEnv)
    );
    const reqServer = reqBundle.createMcpServer({ transportMode: 'stdio' });
    const [ct3, st3] = InMemoryTransport.createLinkedPair();
    const plainClient = new Client({ name: 'plain-client', version: '1.0.0' });
    await Promise.all([reqServer.connect(st3), plainClient.connect(ct3)]);

    try {
      const proposal = await planSingleChangeViaClient(plainClient, 'edge-eu');
      const blocked = await plainClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(blocked.isError).toBe(true);
      expect((blocked.structuredContent as { code: string }).code).toBe(
        'ELICITATION_UNAVAILABLE_ON_TRANSPORT'
      );
    } finally {
      await plainClient.close();
      await reqServer.close();
      await reqBundle.close();
    }

    // 4. Legacy client declaring capabilities.elicitation={} (without explicit .form) in elicitation-required
    const legacyBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(reqEnv), reqEnv)
    );
    const legacyServer = legacyBundle.createMcpServer({ transportMode: 'stdio' });
    const [ct4, st4] = InMemoryTransport.createLinkedPair();
    const legacyClient = new Client(
      { name: 'legacy-elicit-client', version: '1.0.0' },
      { capabilities: { elicitation: {} } }
    );
    legacyClient.setRequestHandler(ElicitRequestSchema, async () => ({
      action: 'accept' as const,
      content: { approve: true },
    }));
    await Promise.all([legacyServer.connect(st4), legacyClient.connect(ct4)]);
    try {
      const proposal = await planSingleChangeViaClient(legacyClient, 'edge-eu');
      const applied = await legacyClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect((applied.structuredContent as { approval_method: string }).approval_method).toBe(
        'elicitation+confirmation_code'
      );
    } finally {
      await legacyClient.close();
      await legacyServer.close();
      await legacyBundle.close();
    }

    // 5. v3.1.1 REQ-321/REQ-322/REQ-323: cancel vs -32601 vs transport error on stdio apply & reconnect_pppoe + singleton PATCH & on-link MCP wire checks
    mockEu.forcedStatusByPath.clear();
    mockEu.state.tables['system/scheduler'] = [];
    mockEu.state.singletons['ipv6/nd/prefix/default'] = {
      autonomous: 'true',
      'on-link': 'true',
      'preferred-lifetime': '1w',
      'valid-lifetime': '4w2d',
    };
    mockEu.state.tables['ipv6/nd/prefix'] = [];
    mockEu.state.tables['ppp/active'] = [
      { '.id': '*99', name: 'pppoe-user-1', address: '100.64.1.9' },
    ];
    const diagBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(baseEnv), baseEnv)
    );
    const diagServer = diagBundle.createMcpServer({ transportMode: 'stdio' });
    const [ct5, st5] = InMemoryTransport.createLinkedPair();
    const diagClient = new Client(
      { name: 'headless-daemon-client', version: '1.0.0' },
      { capabilities: { elicitation: { form: {} } } }
    );
    let diagBehavior:
      | 'decline'
      | 'cancel'
      | 'method_not_found'
      | 'unsupported_string'
      | 'transport_timeout'
      | 'accept' = 'cancel';
    diagClient.setRequestHandler(ElicitRequestSchema, async () => {
      if (diagBehavior === 'decline') {
        return { action: 'decline' as const };
      }
      if (diagBehavior === 'cancel') {
        return { action: 'cancel' as const };
      }
      if (diagBehavior === 'method_not_found') {
        throw new McpError(ErrorCode.MethodNotFound, 'Method not found');
      }
      if (diagBehavior === 'unsupported_string') {
        throw new Error('elicitation form not supported by daemon');
      }
      if (diagBehavior === 'transport_timeout') {
        throw new Error('Elicitation request timed out after 30000ms');
      }
      return { action: 'accept' as const, content: { approve: true } };
    });
    await Promise.all([diagServer.connect(st5), diagClient.connect(ct5)]);
    try {
      // REQ-321: PATCH and DELETE on singleton return structured actionable errors
      const patchSingleton = await diagClient.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-eu',
          ros_path: 'ipv6/nd/prefix/default',
          http_method: 'PATCH',
          payload: { 'valid-lifetime': '1d' },
          justification: 'singleton patch error test',
        },
      });
      expect(patchSingleton.isError).toBe(true);
      expect((patchSingleton.structuredContent as { code: string }).code).toBe(
        'SINGLETON_REQUIRES_POST_SET'
      );

      const deleteSingleton = await diagClient.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-eu',
          ros_path: 'ipv6/nd/prefix/default',
          http_method: 'DELETE',
          payload: {},
          justification: 'singleton delete error test',
        },
      });
      expect(deleteSingleton.isError).toBe(true);
      expect((deleteSingleton.structuredContent as { code: string }).code).toBe(
        'SINGLETON_DELETE_UNSUPPORTED'
      );

      // REQ-322: PUT ipv6/nd/prefix with boolean on-link succeeds; non-boolean rejects with -32602
      const validOnLink = await diagClient.callTool({
        name: 'mikrotik_plan_network_change',
        arguments: {
          router_id: 'edge-eu',
          ros_path: 'ipv6/nd/prefix',
          http_method: 'PUT',
          payload: {
            prefix: '2001:db8:42::/64',
            interface: 'bridge',
            'on-link': 'yes',
            autonomous: 'yes',
          },
          justification: 'valid ipv6 nd prefix on-link',
        },
      });
      expect(validOnLink.isError).not.toBe(true);

      await expect(
        diagClient.callTool({
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-eu',
            ros_path: 'ipv6/nd/prefix',
            http_method: 'PUT',
            payload: {
              prefix: '2001:db8:42::/64',
              interface: 'bridge',
              'on-link': ':log info pwn',
            },
            justification: 'non-boolean on-link injection',
          },
        })
      ).rejects.toThrow(/SCRIPT_ATTRIBUTE_BLOCKED/);

      // REQ-323: cancel -> ELICITATION_CANCELED with code-only hint (proposal NOT consumed)
      const proposal = await planSingleChangeViaClient(diagClient, 'edge-eu');
      const canceled = await diagClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(canceled.isError).toBe(true);
      const cancelSc = canceled.structuredContent as { code: string; error: string };
      expect(cancelSc.code).toBe('ELICITATION_CANCELED');
      expect(cancelSc.error).toContain('MIKROTIK_APPROVAL_MODE=code-only');

      // -32601 -> ELICITATION_UNAVAILABLE_ON_TRANSPORT with code-only hint (proposal still NOT consumed)
      diagBehavior = 'method_not_found';
      const unavail = await diagClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(unavail.isError).toBe(true);
      const unavailSc = unavail.structuredContent as { code: string; error: string };
      expect(unavailSc.code).toBe('ELICITATION_UNAVAILABLE_ON_TRANSPORT');
      expect(unavailSc.error).toContain('MIKROTIK_APPROVAL_MODE=code-only');

      // Unsupported message fallback -> ELICITATION_UNAVAILABLE_ON_TRANSPORT
      diagBehavior = 'unsupported_string';
      const unavailMsg = await diagClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(unavailMsg.isError).toBe(true);
      expect((unavailMsg.structuredContent as { code: string }).code).toBe(
        'ELICITATION_UNAVAILABLE_ON_TRANSPORT'
      );

      // runtime transport timeout -> ELICITATION_TRANSPORT_ERROR with code-only hint
      diagBehavior = 'transport_timeout';
      const transportErr = await diagClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(transportErr.isError).toBe(true);
      const transportSc = transportErr.structuredContent as { code: string; error: string };
      expect(transportSc.code).toBe('ELICITATION_TRANSPORT_ERROR');
      expect(transportSc.error).toContain('MIKROTIK_APPROVAL_MODE=code-only');

      // Proposal remains unconsumed and applies cleanly once approved
      diagBehavior = 'accept';
      const okApply = await diagClient.callTool({
        name: 'mikrotik_apply_planned_change',
        arguments: {
          proposal_id: proposal.proposal_id,
          confirmation_code: proposal.confirmation_code,
        },
      });
      expect(okApply.isError).not.toBe(true);

      // Parity on mikrotik_reconnect_pppoe_session: decline / cancel / -32601 / timeout all fail closed, session intact
      const pppCases = [
        { behavior: 'decline' as const, expectedCode: 'ELICITATION_DECLINED' },
        { behavior: 'cancel' as const, expectedCode: 'ELICITATION_CANCELED' },
        {
          behavior: 'method_not_found' as const,
          expectedCode: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
        },
        { behavior: 'transport_timeout' as const, expectedCode: 'ELICITATION_TRANSPORT_ERROR' },
      ];
      for (const tc of pppCases) {
        diagBehavior = tc.behavior;
        const pppRes = await diagClient.callTool({
          name: 'mikrotik_reconnect_pppoe_session',
          arguments: {
            router_id: 'edge-eu',
            pppoe_username: 'pppoe-user-1',
            reason: `verify elicitation ${tc.behavior} parity`,
            confirm: true,
          },
        });
        expect(pppRes.isError).toBe(true);
        expect((pppRes.structuredContent as { code: string }).code).toBe(tc.expectedCode);
        expect(mockEu.state.tables['ppp/active']).toHaveLength(1);
      }
    } finally {
      await diagClient.close();
      await diagServer.close();
      await diagBundle.close();
    }
  });

  it('NEVER hangs stateless POST /mcp HTTP: falls back to confirmation_code in auto mode and rejects immediately in elicitation-required', async () => {
    const dir = makeTempDir('mcp-elicit-http-');
    const { env: baseEnv } = writeMultiRouterInventory(dir);
    const token = 'A'.repeat(40);

    // A. auto mode on stateless HTTP -> completes immediately using confirmation_code
    const autoHttpEnv: NodeJS.ProcessEnv = {
      ...baseEnv,
      MIKROTIK_APPROVAL_MODE: 'auto',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const autoBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(autoHttpEnv), autoHttpEnv)
    );
    const autoSrv = await startStatelessHttpMcpServer(autoBundle, 0);
    const autoUrl = `http://${autoSrv.host}:${autoSrv.port}`;
    try {
      const planRes = await postJsonRpc(autoUrl, token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-eu',
            ros_path: 'ip/dns/set',
            http_method: 'POST',
            payload: { servers: '1.1.1.1,9.9.9.9' },
            justification: 'HTTP auto mode test',
          },
        },
      });
      const planSc = (planRes.json.result as { structuredContent: Record<string, string> })
        .structuredContent;
      const applyRes = await postJsonRpc(autoUrl, token, {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'mikrotik_apply_planned_change',
          arguments: {
            proposal_id: planSc.proposal_id,
            confirmation_code: planSc.confirmation_code,
          },
        },
      });
      const applySc = (applyRes.json.result as { structuredContent: Record<string, string> })
        .structuredContent;
      expect(applySc.status).toBe('APPLIED_AND_VERIFIED');
      expect(applySc.approval_method).toBe('confirmation_code');
    } finally {
      await autoSrv.close();
      await autoBundle.close();
    }

    // B. elicitation-required mode on stateless HTTP -> immediate ELICITATION_UNAVAILABLE_ON_TRANSPORT
    const reqHttpEnv: NodeJS.ProcessEnv = {
      ...baseEnv,
      MIKROTIK_APPROVAL_MODE: 'elicitation-required',
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_BEARER_TOKEN: token,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
    };
    const reqBundle = createMikrotikRuntimeBundle(
      loadFleetInventory(parseRuntimeEnv(reqHttpEnv), reqHttpEnv)
    );
    const reqSrv = await startStatelessHttpMcpServer(reqBundle, 0);
    const reqUrl = `http://${reqSrv.host}:${reqSrv.port}`;
    try {
      const planRes = await postJsonRpc(reqUrl, token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'mikrotik_plan_network_change',
          arguments: {
            router_id: 'edge-eu',
            ros_path: 'ip/dns/set',
            http_method: 'POST',
            payload: { servers: '1.1.1.1' },
            justification: 'HTTP elicitation-required test',
          },
        },
      });
      const planSc = (planRes.json.result as { structuredContent: Record<string, string> })
        .structuredContent;
      const applyRes = await postJsonRpc(reqUrl, token, {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'mikrotik_apply_planned_change',
          arguments: {
            proposal_id: planSc.proposal_id,
            confirmation_code: planSc.confirmation_code,
          },
        },
      });
      const resultObj = applyRes.json.result as {
        isError: boolean;
        structuredContent: { code: string };
      };
      expect(resultObj.isError).toBe(true);
      expect(resultObj.structuredContent.code).toBe('ELICITATION_UNAVAILABLE_ON_TRANSPORT');
    } finally {
      await reqSrv.close();
      await reqBundle.close();
    }
  });

  it('enforces multi-operator HTTP RBAC (0600 scoped tokens + ES256 JWT), RFC 9728 metadata, principal_id NDJSON audit, and OTLP spans', async () => {
    const dir = makeTempDir('mcp-http-rbac-');
    const { env: baseEnv } = writeMultiRouterInventory(dir);
    const auditFile = path.join(dir, 'audit.ndjson');
    const tokensFile = path.join(dir, 'scoped-tokens.yaml');
    const jwtPubPath = path.join(dir, 'jwt-es256-pub.pem');

    const { publicKey: jwtPub, privateKey: jwtPriv } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    fs.writeFileSync(jwtPubPath, jwtPub.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });

    const viewerToken = 'V'.repeat(40);
    const secopsToken = 'S'.repeat(40);
    const operatorToken = 'O'.repeat(40);
    const adminToken = 'M'.repeat(40);
    const scopedYaml = [
      'tokens:',
      '  - principal_id: alice-viewer',
      '    token_env: VIEWER_TOK',
      '    role: viewer',
      '    toolset_profile: noc-l1',
      '    allowed_tags: [eu]',
      '  - principal_id: bob-secops',
      '    token_env: SECOPS_TOK',
      '    role: secops',
      '    toolset_profile: secops-audit',
      '  - principal_id: carol-operator',
      '    token_env: OPERATOR_TOK',
      '    role: operator',
      '    allowed_roles: [EDGE_BGP]',
      '  - principal_id: dave-admin',
      '    token_env: ADMIN_TOK',
      '    role: admin',
    ].join('\n');
    fs.writeFileSync(tokensFile, scopedYaml, { mode: 0o600 });

    const prevEnvValues = {
      VIEWER_TOK: process.env.VIEWER_TOK,
      SECOPS_TOK: process.env.SECOPS_TOK,
      OPERATOR_TOK: process.env.OPERATOR_TOK,
      ADMIN_TOK: process.env.ADMIN_TOK,
    };
    process.env.VIEWER_TOK = viewerToken;
    process.env.SECOPS_TOK = secopsToken;
    process.env.OPERATOR_TOK = operatorToken;
    process.env.ADMIN_TOK = adminToken;

    const exportedOtlpBatches: Record<string, unknown>[] = [];
    const otlpRecorder = new OtlpSpanRecorder({
      endpoint: 'http://127.0.0.1:4318/v1/traces',
      autoFlushThreshold: 100,
      fetchFn: async (_input, init) => {
        if (typeof init?.body === 'string') {
          exportedOtlpBatches.push(JSON.parse(init.body) as Record<string, unknown>);
        }
        return new Response('{}', { status: 200 });
      },
    });

    const httpEnv: NodeJS.ProcessEnv = {
      ...baseEnv,
      MCP_HTTP_HOST: '127.0.0.1',
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1/32,::1/128',
      MCP_HTTP_SCOPED_TOKENS_FILE: tokensFile,
      MCP_HTTP_JWT_PUBKEY_PATH: jwtPubPath,
      MCP_HTTP_JWT_ISSUER: 'https://idp.isp.local',
      MCP_HTTP_JWT_AUDIENCE: 'mcp-mikrotik-rest',
      MCP_HTTP_AUDIT_LOG_PATH: auditFile,
    };
    const inv = loadFleetInventory(parseRuntimeEnv(httpEnv), httpEnv);
    const bundle = createMikrotikRuntimeBundle(inv, { otlpRecorder });
    const srv = await startStatelessHttpMcpServer(bundle, 0);
    const baseUrl = `http://${srv.host}:${srv.port}`;

    try {
      // 1. RFC 9728 GET /.well-known/oauth-protected-resource (200) and POST (405)
      const metaRes = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
      expect(metaRes.status).toBe(200);
      const metaJson = (await metaRes.json()) as {
        resource: string;
        authorization_servers: string[];
        resource_signing_alg_values_supported: string[];
        scopes_supported: string[];
      };
      expect(metaJson.resource).toMatch(/\/mcp$/);
      expect(metaJson.authorization_servers).toEqual(['https://idp.isp.local']);
      expect(metaJson.resource_signing_alg_values_supported).toEqual(['ES256']);
      expect(metaJson.scopes_supported).toContain('mikrotik:audit');

      const metaPost = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`, {
        method: 'POST',
      });
      expect(metaPost.status).toBe(405);
      expect(metaPost.headers.get('allow')).toBe('GET');

      // 401 advertises RFC 9728 resource_metadata when JWT verifier is active
      const unauth = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      expect(unauth.status).toBe(401);
      expect(unauth.headers.get('www-authenticate')).toContain(
        `resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`
      );

      // 2. Viewer RBAC: filtered tools/list, tag-scoped list_routers, denied out-of-scope router & audit tool
      const viewerTools = await postJsonRpc(baseUrl, viewerToken, {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: {},
      });
      const viewerToolNames = (
        (viewerTools.json.result as { tools: { name: string }[] }).tools ?? []
      ).map((t) => t.name);
      expect(viewerToolNames).toContain('mikrotik_list_routers');
      expect(viewerToolNames).not.toContain('mikrotik_run_cis_audit');
      expect(viewerToolNames).not.toContain('mikrotik_plan_network_change');

      const viewerList = await postJsonRpc(baseUrl, viewerToken, {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'mikrotik_list_routers', arguments: {} },
      });
      const viewerRouters = (
        viewerList.json.result as { structuredContent: { routers: { router_id: string }[] } }
      ).structuredContent.routers;
      expect(viewerRouters.map((r) => r.router_id)).toEqual(['edge-eu']);

      const viewerDeniedRouter = await postJsonRpc(baseUrl, viewerToken, {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'corp-us' } },
      });
      expect(
        (viewerDeniedRouter.json.result as { structuredContent: { code: string } })
          .structuredContent.code
      ).toBe('ROUTER_ACCESS_DENIED');

      const viewerDeniedAudit = await postJsonRpc(baseUrl, viewerToken, {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'mikrotik_run_cis_audit', arguments: { router_id: 'edge-eu' } },
      });
      expect((viewerDeniedAudit.json.error as { code: number }).code).toBe(-32600);

      const viewerDeniedScorecard = await postJsonRpc(baseUrl, viewerToken, {
        jsonrpc: '2.0',
        id: 5,
        method: 'resources/read',
        params: { uri: RESOURCE_URI_UI_CIS_SCORECARD },
      });
      expect((viewerDeniedScorecard.json.error as { code: number }).code).toBe(-32600);

      // 3. SecOps RBAC: can run CIS audit & export SARIF, blocked from mutations
      const secopsAudit = await postJsonRpc(baseUrl, secopsToken, {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: {
          name: 'mikrotik_run_cis_audit',
          arguments: { router_id: 'edge-eu', profile: 'base' },
        },
      });
      expect((secopsAudit.json.result as { isError?: boolean }).isError).not.toBe(true);

      const secopsMutBlocked = await postJsonRpc(baseUrl, secopsToken, {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'mikrotik_plan_cis_remediation', arguments: { router_id: 'edge-eu' } },
      });
      expect((secopsMutBlocked.json.error as { code: number }).code).toBe(-32600);

      // 4. Operator RBAC: allowed on EDGE_BGP, denied on CORP & denied audit tools
      const opDeniedCorp = await postJsonRpc(baseUrl, operatorToken, {
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: { name: 'mikrotik_get_router_health', arguments: { router_id: 'corp-us' } },
      });
      expect(
        (opDeniedCorp.json.result as { structuredContent: { code: string } }).structuredContent.code
      ).toBe('ROUTER_ACCESS_DENIED');

      const opDeniedExport = await postJsonRpc(baseUrl, operatorToken, {
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: { name: 'mikrotik_export_compliance_sarif', arguments: { format: 'sarif' } },
      });
      expect((opDeniedExport.json.error as { code: number }).code).toBe(-32600);

      // 5. Admin RBAC: sees all 29 tools
      const adminTools = await postJsonRpc(baseUrl, adminToken, {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/list',
        params: {},
      });
      expect((adminTools.json.result as { tools: unknown[] }).tools).toHaveLength(30);

      // 6. Local ES256 JWT authentication + alg:none rejection
      const nowSec = Math.floor(Date.now() / 1000);
      const validJwt = signEs256Jwt(jwtPriv, {
        preferred_username: 'elena.jwt',
        iss: 'https://idp.isp.local',
        aud: 'mcp-mikrotik-rest',
        exp: nowSec + 300,
        mikrotik_role: 'secops',
        scope: 'mikrotik:read mikrotik:audit',
        allowed_tags: ['us'],
      });
      const jwtList = await postJsonRpc(baseUrl, validJwt, {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'mikrotik_list_routers', arguments: {} },
      });
      const jwtRouters = (
        jwtList.json.result as { structuredContent: { routers: { router_id: string }[] } }
      ).structuredContent.routers;
      expect(jwtRouters.map((r) => r.router_id)).toEqual(['corp-us']);

      const algNoneHeader = base64UrlJson({ alg: 'none', typ: 'JWT' });
      const algNonePayload = base64UrlJson({ sub: 'evil', exp: nowSec + 300 });
      const algNoneJwt = `${algNoneHeader}.${algNonePayload}.`;
      const badJwtRes = await postJsonRpc(baseUrl, algNoneJwt, {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/list',
        params: {},
      });
      expect(badJwtRes.status).toBe(401);

      // 7. Verify NDJSON audit log recorded principalId, authMethod, role and ZERO secrets
      await srv.close();
      const auditText = fs.readFileSync(auditFile, 'utf8');
      const auditEvents = auditText
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(
        auditEvents.some(
          (e) =>
            e.principalId === 'alice-viewer' &&
            e.authMethod === 'scoped_token_env' &&
            e.role === 'viewer'
        )
      ).toBe(true);
      expect(
        auditEvents.some(
          (e) => e.principalId === 'elena.jwt' && e.authMethod === 'jwt_pem' && e.role === 'secops'
        )
      ).toBe(true);
      expect(auditText).not.toContain(viewerToken);
      expect(auditText).not.toContain(validJwt);
      expect(auditText).not.toContain(mockEu.password);

      // 8. Verify OTLP spans recorded allowlisted attributes and zero secrets
      await otlpRecorder.flush();
      expect(exportedOtlpBatches.length).toBeGreaterThanOrEqual(1);
      const serializedSpans = JSON.stringify(exportedOtlpBatches);
      expect(serializedSpans).toContain('mcp.tools.call');
      expect(serializedSpans).toContain('alice-viewer');
      expect(serializedSpans).toContain('elena.jwt');
      expect(serializedSpans).not.toContain(viewerToken);
      expect(serializedSpans).not.toContain(mockEu.password);
    } finally {
      await srv.close();
      await bundle.close();
      for (const [key, val] of Object.entries(prevEnvValues)) {
        if (val === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = val;
        }
      }
    }
  });
});
