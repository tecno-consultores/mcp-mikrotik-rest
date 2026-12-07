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
const HTTP_HEADERS_TIMEOUT_MS = 15_000;
const HTTP_REQUEST_TIMEOUT_MS = 40_000;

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

function rethrowRedactedMcpError(err: unknown): never {
  if (err instanceof McpError) {
    throw err;
  }
  throw new McpError(ErrorCode.InternalError, redactErrorMessage(err));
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

  raw.setRequestHandler(GetPromptRequestSchema, (request) => {
    try {
      return getSopPrompt(request.params.name, request.params.arguments);
    } catch (err) {
      return rethrowRedactedMcpError(err);
    }
  });

  raw.setRequestHandler(ListResourcesRequestSchema, () => ({
    resources: listMikrotikResources(),
  }));

  raw.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    try {
      return await readMikrotikResource(ctx, request.params.uri);
    } catch (err) {
      return rethrowRedactedMcpError(err);
    }
  });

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
  readonly trustedProxyHops: number;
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
    trustedProxyHops: httpCfg.trustedProxyHops,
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
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function writeJsonHttpResponse(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders: Readonly<Record<string, string>> = {}
): void {
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function assertContentLengthWithinLimit(req: IncomingMessage): void {
  const rawLen = req.headers['content-length'];
  if (typeof rawLen !== 'string') {
    return;
  }
  const declared = Number(rawLen);
  if (Number.isFinite(declared) && declared > MAX_HTTP_JSON_BYTES) {
    throw new Error('PAYLOAD_TOO_LARGE');
  }
}

async function readBoundedHttpJson(req: IncomingMessage): Promise<unknown> {
  assertContentLengthWithinLimit(req);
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

interface AccessDenial {
  readonly status: number;
  readonly error: string;
  readonly headers?: Readonly<Record<string, string>>;
}

function checkHttpRouteAndMethod(req: IncomingMessage): AccessDenial | null {
  if ((req.url ?? '').split('?')[0] !== '/mcp') {
    return { status: 404, error: 'Not Found' };
  }
  if (req.method !== 'POST') {
    return {
      status: 405,
      error: 'Method Not Allowed: stateless HTTP accepts POST /mcp only.',
      headers: { Allow: 'POST' },
    };
  }
  return null;
}

function isJsonContentType(raw: string | undefined): boolean {
  const mediaType = typeof raw === 'string' ? raw.split(';', 1)[0]?.trim().toLowerCase() : '';
  return mediaType === 'application/json';
}

function checkHttpAccessControl(
  req: IncomingMessage,
  sec: HttpSecurityState,
  clientIp: string
): AccessDenial | null {
  if (!isIpAllowed(clientIp, sec.cidrRules)) {
    return { status: 403, error: 'Forbidden: client IP outside MCP_HTTP_ALLOWED_CIDRS.' };
  }
  const routeErr = checkHttpRouteAndMethod(req);
  if (routeErr) {
    return routeErr;
  }
  if (!validateBearerToken(req.headers.authorization, sec.bearerToken)) {
    return {
      status: 401,
      error: 'Unauthorized: missing or invalid Bearer token.',
      headers: { 'WWW-Authenticate': 'Bearer' },
    };
  }
  if (!isJsonContentType(req.headers['content-type'])) {
    return {
      status: 415,
      error: 'Unsupported Media Type: Content-Type must be application/json.',
    };
  }
  return null;
}

async function closeSilently(closer: { close(): Promise<void> }): Promise<void> {
  await closer.close().catch(() => undefined);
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
    await closeSilently(transport);
    await closeSilently(server);
  }
}

type ParsedHttpBodyOutcome =
  | { readonly ok: true; readonly body: unknown; readonly toolName?: string }
  | {
      readonly ok: false;
      readonly status: number;
      readonly error: string;
      readonly toolName?: string;
      readonly headers?: Readonly<Record<string, string>>;
    };

function mapJsonBodyError(err: unknown): ParsedHttpBodyOutcome {
  const tooBig = err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE';
  return {
    ok: false,
    status: tooBig ? 413 : 400,
    error: tooBig ? 'Payload Too Large' : 'Invalid JSON body',
    ...(tooBig ? { headers: { Connection: 'close' } } : {}),
  };
}

function summarizeBatchToolNames(descriptors: readonly RpcCallDescriptor[]): string | undefined {
  const names = descriptors
    .map((d) => d.toolName)
    .filter((name): name is string => name !== undefined);
  return names.length > 0 ? Array.from(new Set(names)).join(',') : undefined;
}

function buildRateLimitRejection(
  descriptors: readonly RpcCallDescriptor[],
  deniedIndex: number | undefined,
  resetAtMs: number
): ParsedHttpBodyOutcome {
  const retryAfterSec = Math.max(1, Math.ceil((resetAtMs - Date.now()) / 1000));
  const deniedTool = deniedIndex !== undefined ? descriptors[deniedIndex]?.toolName : undefined;
  return {
    ok: false,
    status: 429,
    error: 'Too Many Requests: rate limit exceeded.',
    headers: { 'Retry-After': String(retryAfterSec) },
    ...(deniedTool ? { toolName: deniedTool } : {}),
  };
}

function enforceHttpRateLimit(
  body: unknown,
  sec: HttpSecurityState,
  clientIp: string
): ParsedHttpBodyOutcome {
  const descriptors = extractRpcDescriptors(body);
  const decision = sec.rateLimiter.checkBatch(
    clientIp,
    descriptors.map((d) => d.isMutation)
  );
  if (!decision.allowed) {
    return buildRateLimitRejection(descriptors, decision.deniedIndex, decision.resetAtMs);
  }
  const toolSummary = summarizeBatchToolNames(descriptors);
  return toolSummary ? { ok: true, body, toolName: toolSummary } : { ok: true, body };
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

function resolveRequestClientIp(req: IncomingMessage, sec: HttpSecurityState): string {
  const xff =
    typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : undefined;
  return resolveClientIp(req.socket.remoteAddress, xff, sec.trustProxy, sec.trustedProxyHops);
}

async function handleStatelessHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  req: IncomingMessage,
  res: ServerResponse
): Promise<void> {
  const startedAt = Date.now();
  const clientIp = resolveRequestClientIp(req, sec);
  const denied = checkHttpAccessControl(req, sec, clientIp);
  if (denied) {
    writeJsonHttpResponse(res, denied.status, { error: denied.error }, denied.headers);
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

function writeRejectedHttpOutcome(
  sec: HttpSecurityState,
  ctx: { req: IncomingMessage; res: ServerResponse; clientIp: string; startedAt: number },
  parsed: Extract<ParsedHttpBodyOutcome, { readonly ok: false }>
): void {
  writeJsonHttpResponse(ctx.res, parsed.status, { error: parsed.error }, parsed.headers);
  if (parsed.status === 413) {
    ctx.req.destroy();
  }
  sec.auditLogger.log({
    timestamp: new Date().toISOString(),
    clientIp: ctx.clientIp,
    method: 'POST',
    ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
    status: parsed.status,
    outcome: 'rejected',
    durationMs: Date.now() - ctx.startedAt,
  });
}

async function processAuthorizedHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  ctx: { req: IncomingMessage; res: ServerResponse; clientIp: string; startedAt: number }
): Promise<void> {
  const parsed = await parseAndRateLimitHttpBody(ctx.req, sec, ctx.clientIp);
  if (!parsed.ok) {
    writeRejectedHttpOutcome(sec, ctx, parsed);
    return;
  }
  await dispatchStatelessMcpPost(bundle, ctx.req, ctx.res, parsed.body);
  sec.auditLogger.log({
    timestamp: new Date().toISOString(),
    clientIp: ctx.clientIp,
    method: 'POST',
    ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
    status: ctx.res.statusCode,
    outcome: ctx.res.statusCode >= 400 ? 'error' : 'ok',
    durationMs: Date.now() - ctx.startedAt,
  });
}

export interface StartedHttpServer {
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

function handleUnexpectedHttpError(
  ctx: {
    readonly bundle: MikrotikServerBundle;
    readonly sec: HttpSecurityState;
    readonly req: IncomingMessage;
    readonly res: ServerResponse;
  },
  err: unknown
): void {
  ctx.bundle.logger.error('Unhandled error in stateless HTTP request handler', {
    error: redactErrorMessage(err),
  });
  if (!ctx.res.headersSent) {
    writeJsonHttpResponse(ctx.res, 500, { error: 'Internal Server Error' });
  }
  ctx.sec.auditLogger.log({
    timestamp: new Date().toISOString(),
    clientIp: resolveRequestClientIp(ctx.req, ctx.sec),
    method: ctx.req.method ?? 'UNKNOWN',
    status: 500,
    outcome: 'error',
    durationMs: 0,
  });
}

function listenHttpServer(httpServer: http.Server, port: number, host: string): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => reject(err);
    httpServer.once('error', onError);
    httpServer.listen(port, host, () => {
      httpServer.off('error', onError);
      resolve();
    });
  });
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
      handleUnexpectedHttpError({ bundle, sec, req, res }, err);
    });
  });
  httpServer.headersTimeout = HTTP_HEADERS_TIMEOUT_MS;
  httpServer.requestTimeout = HTTP_REQUEST_TIMEOUT_MS;
  await listenHttpServer(httpServer, targetPort, host);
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
      httpServer.closeIdleConnections();
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    },
  };
}
