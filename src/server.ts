// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CallToolRequestSchema,
  ErrorCode,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import type { FleetInventory } from './config/inventory.js';
import { getSopPrompt, listSopPrompts } from './mcp/prompts.js';
import { listMikrotikResources, readMikrotikResource } from './mcp/resources.js';
import {
  MUTATION_TOOL_NAMES,
  dispatchToolCall,
  listExposedTools,
  type ToolRuntimeContext,
} from './mcp/tools.js';
import { MikrotikClientRegistry } from './mikrotik/client.js';
import {
  HttpAuditLogger,
  SlidingWindowRateLimiter,
  isIpAllowed,
  parseCidrList,
  resolveClientIp,
  validateBearerToken,
  type CidrRule,
} from './security/httpAuth.js';
import { redactErrorMessage, redactSecrets } from './security/redactor.js';
import { CveFeedCache } from './services/cveMatcher.js';
import { FleetStatusCache } from './services/diagnostics.js';
import { DocsIndexCache } from './services/docsGrounding.js';
import { MutationPlanner } from './services/mutationPlanner.js';
import { createStderrLogger, type Logger } from './utils/logger.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './utils/version.js';

const MAX_HTTP_JSON_BYTES = 1024 * 1024;

export interface MikrotikServerBundle {
  readonly ctx: ToolRuntimeContext;
  readonly logger: Logger;
  createMcpServer(): McpServer;
  close(): Promise<void>;
}

export function createMikrotikRuntimeBundle(
  inventory: FleetInventory,
  options: { readonly logger?: Logger; readonly externalFetchFn?: typeof fetch } = {}
): MikrotikServerBundle {
  const logger = options.logger ?? createStderrLogger(inventory.runtimeConfig.logLevel);
  const clients = new MikrotikClientRegistry(inventory, logger);
  const statusCache = new FleetStatusCache();
  const cveCache = new CveFeedCache();
  const docsCache = new DocsIndexCache();
  const mutationPlanner = new MutationPlanner(inventory, clients);
  const ctx: ToolRuntimeContext = {
    inventory,
    clients,
    statusCache,
    cveCache,
    docsCache,
    mutationPlanner,
    ...(options.externalFetchFn ? { externalFetchFn: options.externalFetchFn } : {}),
  };
  return {
    ctx,
    logger,
    createMcpServer: () => buildMcpServerInstance(ctx),
    close: () => clients.closeAll(),
  };
}

function extractErrorDetailsProp(err: unknown): Record<string, unknown> {
  const details = (err as { details?: unknown })?.details;
  return typeof details === 'object' && details !== null ? { details } : {};
}

function formatToolErrorResult(err: unknown): {
  readonly isError: true;
  readonly content: { readonly type: 'text'; readonly text: string }[];
  readonly structuredContent: Record<string, unknown>;
} {
  const rawCode = (err as { code?: unknown })?.code;
  const code = typeof rawCode === 'string' ? rawCode : 'TOOL_EXECUTION_ERROR';
  const payload = redactSecrets({
    error: redactErrorMessage(err),
    code,
    ...extractErrorDetailsProp(err),
  });
  return {
    isError: true,
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

async function handleToolExecution(
  ctx: ToolRuntimeContext,
  name: string,
  args: unknown
): Promise<Record<string, unknown>> {
  try {
    return (await dispatchToolCall(ctx, name, args)) as unknown as Record<string, unknown>;
  } catch (err) {
    if (err instanceof McpError) {
      throw err;
    }
    return formatToolErrorResult(err);
  }
}

export function buildMcpServerInstance(ctx: ToolRuntimeContext): McpServer {
  const mcpServer = new McpServer(
    { name: PACKAGE_NAME, version: PACKAGE_VERSION },
    { capabilities: { tools: {}, prompts: {}, resources: {} } }
  );
  const raw = mcpServer.server;

  raw.setRequestHandler(ListToolsRequestSchema, () => ({
    tools: listExposedTools(ctx.inventory.runtimeConfig.enableMutations),
  }));

  raw.setRequestHandler(CallToolRequestSchema, async (request) =>
    handleToolExecution(ctx, request.params.name, request.params.arguments)
  );

  raw.setRequestHandler(ListPromptsRequestSchema, () => ({
    prompts: listSopPrompts(),
  }));

  raw.setRequestHandler(GetPromptRequestSchema, (request) =>
    getSopPrompt(request.params.name, request.params.arguments)
  );

  raw.setRequestHandler(ListResourcesRequestSchema, () => ({
    resources: listMikrotikResources(),
  }));

  raw.setRequestHandler(ReadResourceRequestSchema, async (request) =>
    readMikrotikResource(ctx, request.params.uri)
  );

  return mcpServer;
}

export async function startStdioMcpServer(bundle: MikrotikServerBundle): Promise<McpServer> {
  const server = bundle.createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  bundle.logger.info('MCP MikroTik REST server started in stdio mode', {
    version: PACKAGE_VERSION,
    mutations_enabled: bundle.ctx.inventory.runtimeConfig.enableMutations,
    routers_count: bundle.ctx.inventory.listRouters().length,
  });
  return server;
}

interface HttpSecurityState {
  readonly bearerToken: string;
  readonly cidrRules: readonly CidrRule[];
  readonly trustProxy: boolean;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly auditLogger: HttpAuditLogger;
}

function buildHttpSecurityState(bundle: MikrotikServerBundle): HttpSecurityState {
  const httpCfg = bundle.ctx.inventory.runtimeConfig.http;
  if (!httpCfg.bearerToken || httpCfg.bearerToken.length < 32) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'HTTP mode requires MCP_HTTP_BEARER_TOKEN with at least 32 characters.'
    );
  }
  if (!httpCfg.allowedCidrs) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'HTTP mode requires non-empty MCP_HTTP_ALLOWED_CIDRS.'
    );
  }
  return {
    bearerToken: httpCfg.bearerToken,
    cidrRules: parseCidrList(httpCfg.allowedCidrs),
    trustProxy: httpCfg.trustProxy,
    rateLimiter: new SlidingWindowRateLimiter({ readLimit: 60, mutationLimit: 15 }),
    auditLogger: new HttpAuditLogger({
      ...(httpCfg.auditLogPath ? { filePath: httpCfg.auditLogPath } : {}),
      maxBytes: httpCfg.auditMaxBytes,
    }),
  };
}

function applyOshpSecurityHeaders(res: ServerResponse): void {
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
}

function writeJsonHttpResponse(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(payload));
}

async function readBoundedHttpJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buf.byteLength;
    if (total > MAX_HTTP_JSON_BYTES) {
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  return JSON.parse(text);
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function extractNameFromParams(rawParams: unknown): string | undefined {
  if (!isObjectRecord(rawParams)) {
    return undefined;
  }
  return typeof rawParams.name === 'string' ? rawParams.name : undefined;
}

interface RpcCallDescriptor {
  readonly toolName?: string;
  readonly isMutation: boolean;
}

function isExportFileDiffCall(toolName: string | undefined, rawParams: unknown): boolean {
  if (toolName !== 'mikrotik_diff_config' || !isObjectRecord(rawParams)) {
    return false;
  }
  const args = rawParams.arguments;
  return isObjectRecord(args) && args.source === 'export_file';
}

function isMutatingRpcCall(toolName: string | undefined, rawParams: unknown): boolean {
  if (toolName !== undefined && MUTATION_TOOL_NAMES.has(toolName)) {
    return true;
  }
  return isExportFileDiffCall(toolName, rawParams);
}

function describeSingleRpcItem(item: unknown): RpcCallDescriptor {
  if (!isObjectRecord(item) || item.method !== 'tools/call') {
    return { isMutation: false };
  }
  const toolName = extractNameFromParams(item.params);
  const isMutation = isMutatingRpcCall(toolName, item.params);
  return toolName ? { toolName, isMutation } : { isMutation };
}

function extractRpcDescriptors(body: unknown): RpcCallDescriptor[] {
  if (Array.isArray(body)) {
    return body.length > 0 ? body.map(describeSingleRpcItem) : [{ isMutation: false }];
  }
  return [describeSingleRpcItem(body)];
}

function checkHttpRouteAndMethod(
  req: IncomingMessage
): { readonly status: number; readonly error: string } | null {
  if ((req.url ?? '').split('?')[0] !== '/mcp') {
    return { status: 404, error: 'Not Found' };
  }
  if (req.method !== 'POST') {
    return { status: 405, error: 'Method Not Allowed: stateless HTTP accepts POST /mcp only.' };
  }
  return null;
}

function checkHttpAccessControl(
  req: IncomingMessage,
  sec: HttpSecurityState,
  clientIp: string
): { readonly status: number; readonly error: string } | null {
  const routeErr = checkHttpRouteAndMethod(req);
  if (routeErr) {
    return routeErr;
  }
  if (!isIpAllowed(clientIp, sec.cidrRules)) {
    return { status: 403, error: 'Forbidden: client IP outside MCP_HTTP_ALLOWED_CIDRS.' };
  }
  if (!validateBearerToken(req.headers.authorization, sec.bearerToken)) {
    return { status: 401, error: 'Unauthorized: missing or invalid Bearer token.' };
  }
  return null;
}

async function dispatchStatelessMcpPost(
  bundle: MikrotikServerBundle,
  req: IncomingMessage,
  res: ServerResponse,
  parsedBody: unknown
): Promise<void> {
  const server = bundle.createMcpServer();
  const transport = new StreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, parsedBody);
  } finally {
    await transport.close();
    await server.close();
  }
}

type ParsedHttpBodyOutcome =
  | { readonly ok: true; readonly body: unknown; readonly toolName?: string }
  | {
      readonly ok: false;
      readonly status: number;
      readonly error: string;
      readonly toolName?: string;
    };

function mapJsonBodyError(err: unknown): ParsedHttpBodyOutcome {
  const tooBig = err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE';
  return {
    ok: false,
    status: tooBig ? 413 : 400,
    error: tooBig ? 'Payload Too Large' : 'Invalid JSON body',
  };
}

function findDeniedDescriptor(
  descriptors: readonly RpcCallDescriptor[],
  sec: HttpSecurityState,
  clientIp: string
): RpcCallDescriptor | undefined {
  for (const desc of descriptors) {
    if (!sec.rateLimiter.check(clientIp, desc.isMutation).allowed) {
      return desc;
    }
  }
  return undefined;
}

function enforceHttpRateLimit(
  body: unknown,
  sec: HttpSecurityState,
  clientIp: string
): ParsedHttpBodyOutcome {
  const descriptors = extractRpcDescriptors(body);
  const denied = findDeniedDescriptor(descriptors, sec, clientIp);
  if (denied) {
    return {
      ok: false,
      status: 429,
      error: 'Too Many Requests: rate limit exceeded.',
      ...(denied.toolName ? { toolName: denied.toolName } : {}),
    };
  }
  const firstTool = descriptors.find((d) => d.toolName !== undefined)?.toolName;
  return firstTool ? { ok: true, body, toolName: firstTool } : { ok: true, body };
}

async function parseAndRateLimitHttpBody(
  req: IncomingMessage,
  sec: HttpSecurityState,
  clientIp: string
): Promise<ParsedHttpBodyOutcome> {
  try {
    const body = await readBoundedHttpJson(req);
    return enforceHttpRateLimit(body, sec, clientIp);
  } catch (err) {
    return mapJsonBodyError(err);
  }
}

async function handleStatelessHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  req: IncomingMessage,
  res: ServerResponse
): Promise<void> {
  const startedAt = Date.now();
  const xff =
    typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : undefined;
  const clientIp = resolveClientIp(req.socket.remoteAddress, xff, sec.trustProxy);
  const denied = checkHttpAccessControl(req, sec, clientIp);
  if (denied) {
    writeJsonHttpResponse(res, denied.status, { error: denied.error });
    sec.auditLogger.log({
      timestamp: new Date().toISOString(),
      clientIp,
      method: req.method ?? 'UNKNOWN',
      status: denied.status,
      outcome: 'denied',
      durationMs: Date.now() - startedAt,
    });
    return;
  }
  await processAuthorizedHttpRequest(bundle, sec, { req, res, clientIp, startedAt });
}

async function processAuthorizedHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  ctx: { req: IncomingMessage; res: ServerResponse; clientIp: string; startedAt: number }
): Promise<void> {
  const parsed = await parseAndRateLimitHttpBody(ctx.req, sec, ctx.clientIp);
  if (!parsed.ok) {
    writeJsonHttpResponse(ctx.res, parsed.status, { error: parsed.error });
    sec.auditLogger.log({
      timestamp: new Date().toISOString(),
      clientIp: ctx.clientIp,
      method: 'POST',
      ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
      status: parsed.status,
      outcome: 'rejected',
      durationMs: Date.now() - ctx.startedAt,
    });
    return;
  }
  await dispatchStatelessMcpPost(bundle, ctx.req, ctx.res, parsed.body);
  sec.auditLogger.log({
    timestamp: new Date().toISOString(),
    clientIp: ctx.clientIp,
    method: 'POST',
    ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
    status: ctx.res.statusCode,
    outcome: 'ok',
    durationMs: Date.now() - ctx.startedAt,
  });
}

export interface StartedHttpServer {
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

function handleUnexpectedHttpError(
  bundle: MikrotikServerBundle,
  res: ServerResponse,
  err: unknown
): void {
  bundle.logger.error('Unhandled error in stateless HTTP request handler', {
    error: redactErrorMessage(err),
  });
  if (!res.headersSent) {
    writeJsonHttpResponse(res, 500, { error: 'Internal Server Error' });
  }
}

export async function startStatelessHttpMcpServer(
  bundle: MikrotikServerBundle,
  overridePort?: number
): Promise<StartedHttpServer> {
  const sec = buildHttpSecurityState(bundle);
  const host = bundle.ctx.inventory.runtimeConfig.http.host;
  const targetPort = overridePort ?? bundle.ctx.inventory.runtimeConfig.http.port;
  const httpServer = http.createServer((req, res) => {
    applyOshpSecurityHeaders(res);
    handleStatelessHttpRequest(bundle, sec, req, res).catch((err: unknown) => {
      handleUnexpectedHttpError(bundle, res, err);
    });
  });
  await new Promise<void>((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(targetPort, host, () => resolve());
  });
  const addr = httpServer.address();
  const actualPort = addr && typeof addr === 'object' ? addr.port : targetPort;
  bundle.logger.info('MCP MikroTik REST server started in stateless HTTP mode', {
    host,
    port: actualPort,
    endpoint: '/mcp',
    mutations_enabled: bundle.ctx.inventory.runtimeConfig.enableMutations,
  });
  return {
    host,
    port: actualPort,
    close: async () => {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    },
  };
}
