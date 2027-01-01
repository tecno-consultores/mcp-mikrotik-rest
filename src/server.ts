// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import * as net from 'node:net';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CallToolRequestSchema,
  ElicitResultSchema,
  ErrorCode,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
  type ClientCapabilities,
  type ElicitRequestFormParams,
  type ElicitResult,
} from '@modelcontextprotocol/sdk/types.js';
import type { FleetInventory } from './config/inventory.js';
import { validateReadResourceResult } from './mcp/outputValidator.js';
import { getSopPrompt, listSopPrompts } from './mcp/prompts.js';
import {
  RESOURCE_URI_SKILL,
  listMikrotikResources,
  readMikrotikResource,
} from './mcp/resources.js';
import {
  MUTATION_TOOL_NAMES,
  dispatchToolCall,
  listExposedTools,
  type ToolRuntimeContext,
} from './mcp/tools.js';
import { MikrotikClientRegistry, runWithRequestAbortSignal } from './mikrotik/client.js';
import { ConsoleSchemaInspector } from './mikrotik/consoleInspect.js';
import {
  HttpAuditLogger,
  HttpRequestAuthenticator,
  SlidingWindowRateLimiter,
  canonicalizeRateLimitIp,
  isIpAllowed,
  isTrustedProxyPeer,
  parseCidrList,
  resolveClientIp,
  type CidrRule,
  type HttpAuditEvent,
  type ScopedPrincipal,
} from './security/httpAuth.js';
import { hasControlCharacters, redactErrorMessage, redactSecrets } from './security/redactor.js';
import { CveFeedCache } from './services/cveMatcher.js';
import { FleetStatusCache } from './services/diagnostics.js';
import { DocsIndexCache } from './services/docsGrounding.js';
import {
  MutationPlanner,
  type ApprovalProposalSummary,
  type HumanApprovalCallback,
  type HumanApprovalDecision,
} from './services/mutationPlanner.js';
import { createStderrLogger, type Logger } from './utils/logger.js';
import {
  OtlpSpanRecorder,
  parseW3cTraceparent,
  type ActiveOtlpSpan,
} from './utils/otlpExporter.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './utils/version.js';

const MAX_HTTP_JSON_BYTES = 1024 * 1024;
const MAX_JSONRPC_BATCH_SIZE = 20;
const PRE_AUTH_RATE_LIMIT_PER_MIN = 120;
const HTTP_HEADERS_TIMEOUT_MS = 15_000;
const OAUTH_METADATA_PATH = '/.well-known/oauth-protected-resource';
const OAUTH_METADATA_PATHS: ReadonlySet<string> = new Set([
  OAUTH_METADATA_PATH,
  `${OAUTH_METADATA_PATH}/mcp`,
]);
const HEALTHZ_PATH = '/healthz';
const HEALTHZ_LOOPBACK_CIDRS = parseCidrList('127.0.0.1/32,::1/128', 'HEALTHZ_LOOPBACK_CIDRS');
const HEALTHZ_RATE_LIMIT_PER_MIN = 300;
const LOOPBACK_BIND_HOSTS: ReadonlySet<string> = new Set(['127.0.0.1', '::1', 'localhost']);
const HOSTNAME_LABEL_RE = /^[a-zA-Z0-9-]+$/;
const ALNUM_EDGE_RE = /^[a-zA-Z0-9]$/;
const PORT_DIGITS_RE = /^\d{1,5}$/;

type RawMcpServer = McpServer['server'];

export interface McpServerInstanceOptions {
  readonly transportMode?: 'stdio' | 'http';
  readonly principal?: ScopedPrincipal;
}

export interface MikrotikServerBundle {
  readonly ctx: ToolRuntimeContext;
  readonly logger: Logger;
  readonly otlpRecorder: OtlpSpanRecorder;
  createMcpServer(options?: McpServerInstanceOptions): McpServer;
  close(): Promise<void>;
}

export interface RuntimeBundleOptions {
  readonly logger?: Logger;
  readonly externalFetchFn?: typeof fetch;
  readonly otlpRecorder?: OtlpSpanRecorder;
}

function createOtlpRecorder(
  inventory: FleetInventory,
  options: RuntimeBundleOptions
): OtlpSpanRecorder {
  if (options.otlpRecorder) {
    return options.otlpRecorder;
  }
  const endpoint = inventory.runtimeConfig.otlpEndpoint;
  const headers = inventory.runtimeConfig.otlpHeaders;
  return new OtlpSpanRecorder({
    ...(endpoint !== undefined ? { endpoint } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(options.externalFetchFn ? { fetchFn: options.externalFetchFn } : {}),
  });
}

export function createMikrotikRuntimeBundle(
  inventory: FleetInventory,
  options: RuntimeBundleOptions = {}
): MikrotikServerBundle {
  const logger = options.logger ?? createStderrLogger(inventory.runtimeConfig.logLevel);
  const otlpRecorder = createOtlpRecorder(inventory, options);
  const clients = new MikrotikClientRegistry(inventory, logger, otlpRecorder);
  const statusCache = new FleetStatusCache();
  const cveCache = new CveFeedCache();
  const docsCache = new DocsIndexCache();
  const schemaInspector = new ConsoleSchemaInspector();
  const mutationPlanner = new MutationPlanner(inventory, clients, { schemaInspector });
  const ctx: ToolRuntimeContext = {
    inventory,
    clients,
    statusCache,
    cveCache,
    docsCache,
    mutationPlanner,
    schemaInspector,
    otlpRecorder,
    ...(options.externalFetchFn ? { externalFetchFn: options.externalFetchFn } : {}),
  };
  return {
    ctx,
    logger,
    otlpRecorder,
    createMcpServer: (serverOptions?: McpServerInstanceOptions) =>
      buildMcpServerInstance(ctx, serverOptions),
    close: async () => {
      mutationPlanner.close();
      await Promise.all([clients.closeAll(), otlpRecorder.shutdown()]);
    },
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

function readNonEmptyStringProp(obj: Record<string, unknown>, key: string): string | undefined {
  const raw = obj[key];
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

function extractOptionalRouterIdFromArgs(args: unknown): string | undefined {
  if (typeof args !== 'object' || args === null) {
    return undefined;
  }
  return readNonEmptyStringProp(args as Record<string, unknown>, 'router_id');
}

function buildPrincipalSpanAttributes(
  principal: ScopedPrincipal | undefined
): Record<string, unknown> {
  if (!principal) {
    return {};
  }
  return {
    'mcp.principal.id': principal.principalId,
    'mcp.principal.role': principal.role,
    'mcp.principal.auth_method': principal.authMethod,
  };
}

function buildToolSpanAttributes(
  ctx: ToolRuntimeContext,
  toolName: string,
  args: unknown
): Record<string, unknown> {
  const routerId = extractOptionalRouterIdFromArgs(args);
  const profile = ctx.principal?.toolsetProfile ?? ctx.inventory.runtimeConfig.toolsetProfile;
  return {
    'mcp.tool.name': toolName,
    'mcp.method': 'tools/call',
    'mcp.transport': ctx.transportMode ?? 'stdio',
    'mcp.toolset.profile': profile,
    ...buildPrincipalSpanAttributes(ctx.principal),
    ...(routerId !== undefined ? { 'mikrotik.router_id': routerId } : {}),
  };
}

function readStructuredErrorCode(payload: Record<string, unknown>): string {
  return typeof payload.code === 'string' ? payload.code : 'TOOL_EXECUTION_ERROR';
}

function recordToolErrorSpan(
  span: ActiveOtlpSpan | undefined,
  code: string,
  message: string
): void {
  span?.end({
    status: 'error',
    statusMessage: message,
    attributes: { 'mcp.outcome': 'error', 'mcp.error.code': code },
  });
}

function handleToolExecutionError(
  err: unknown,
  span: ActiveOtlpSpan | undefined
): Record<string, unknown> {
  if (err instanceof McpError) {
    recordToolErrorSpan(span, String(err.code), err.message);
    throw err;
  }
  const formatted = formatToolErrorResult(err);
  const code = readStructuredErrorCode(formatted.structuredContent);
  recordToolErrorSpan(span, code, redactErrorMessage(err));
  return formatted;
}

function extractOperatorNoteFromResult(result: Record<string, unknown>): string | undefined {
  const sc = result.structuredContent;
  if (typeof sc !== 'object' || sc === null) {
    return undefined;
  }
  return readNonEmptyStringProp(sc as Record<string, unknown>, 'operator_note');
}

async function handleToolExecution(
  ctx: ToolRuntimeContext,
  name: string,
  args: unknown
): Promise<Record<string, unknown>> {
  const span = ctx.otlpRecorder?.startSpan(
    'mcp.tools.call',
    buildToolSpanAttributes(ctx, name, args),
    'server'
  );
  const runBody = async (): Promise<Record<string, unknown>> => {
    const result = (await dispatchToolCall(ctx, name, args)) as unknown as Record<string, unknown>;
    const operatorNote = extractOperatorNoteFromResult(result);
    span?.end({
      status: 'ok',
      attributes: {
        'mcp.outcome': 'ok',
        ...(operatorNote !== undefined ? { 'mcp.operator_note': operatorNote } : {}),
      },
    });
    return result;
  };
  try {
    return await runWithOptionalSpan(span, runBody);
  } catch (err) {
    return handleToolExecutionError(err, span);
  }
}

function rethrowRedactedMcpError(err: unknown): never {
  if (err instanceof McpError) {
    throw err;
  }
  throw new McpError(ErrorCode.InternalError, redactErrorMessage(err));
}

function clientSupportsFormElicitation(caps: ClientCapabilities | undefined): boolean {
  const elicit = caps?.elicitation;
  if (!elicit) {
    return false;
  }
  return elicit.form !== undefined || elicit.url === undefined;
}

function buildElicitationFormParams(proposal: ApprovalProposalSummary): ElicitRequestFormParams {
  const paths = proposal.rest_paths.join(', ');
  const message = [
    `Approve MikroTik Safe Mode change (${proposal.safemode_seconds}s rollback timer)`,
    `Router: ${proposal.router_id} | Proposal: ${proposal.proposal_id} | Mode: ${proposal.plan_mode} (${proposal.steps_count} step(s))`,
    `Paths: ${paths}`,
    `Justification: ${proposal.justification}`,
    `Rollback script preview:\n${proposal.rollback_script_preview}`,
  ].join('\n');
  return {
    mode: 'form',
    message,
    requestedSchema: {
      type: 'object',
      properties: {
        approve: {
          type: 'boolean',
          title: 'Approve network change',
          description: 'Confirm execution of this Safe Mode change and its rollback script.',
          default: false,
        },
        operator_note: {
          type: 'string',
          title: 'Operator note (optional)',
          description: 'Optional change ticket or approval comment.',
        },
      },
      required: ['approve'],
    },
  };
}

function extractTrimmedOperatorNote(content: ElicitResult['content']): string | undefined {
  const raw = content?.operator_note;
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

const UNSUPPORTED_ELICITATION_RE =
  /method not found|elicitation.*not supported|unsupported method/i;

function buildNonAcceptElicitationDecision(action: string): HumanApprovalDecision {
  if (action === 'cancel') {
    return {
      approved: false,
      code: 'ELICITATION_CANCELED',
      reason: 'Elicitation prompt was canceled by the client or operator.',
    };
  }
  return {
    approved: false,
    code: 'ELICITATION_DECLINED',
    reason: `Operator ${action}ed elicitation prompt.`,
  };
}

function interpretElicitationResult(result: ElicitResult): HumanApprovalDecision {
  if (result.action !== 'accept') {
    return buildNonAcceptElicitationDecision(result.action);
  }
  if (result.content?.approve !== true) {
    return {
      approved: false,
      code: 'ELICITATION_DECLINED',
      reason: 'Operator did not check the approval confirmation box.',
    };
  }
  const operatorNote = extractTrimmedOperatorNote(result.content);
  return operatorNote !== undefined ? { approved: true, operatorNote } : { approved: true };
}

function hasMethodNotFoundCode(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  return (err as { readonly code?: unknown }).code === ErrorCode.MethodNotFound;
}

function isUnsupportedElicitationError(err: unknown): boolean {
  if (hasMethodNotFoundCode(err)) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return UNSUPPORTED_ELICITATION_RE.test(msg);
}

function classifyElicitationTransportError(err: unknown): HumanApprovalDecision {
  const reason = redactErrorMessage(err);
  if (isUnsupportedElicitationError(err)) {
    return {
      approved: false,
      code: 'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
      reason: `Client does not support elicitation/create (${reason}).`,
    };
  }
  return {
    approved: false,
    code: 'ELICITATION_TRANSPORT_ERROR',
    reason: `elicitation/create failed (${reason}).`,
  };
}

async function sendFormElicitationRequest(
  rawServer: RawMcpServer,
  params: ElicitRequestFormParams
): Promise<ElicitResult> {
  if (rawServer.getClientCapabilities()?.elicitation?.form !== undefined) {
    return await rawServer.elicitInput(params);
  }
  return await rawServer.request({ method: 'elicitation/create', params }, ElicitResultSchema);
}

function createElicitationApprovalCallback(rawServer: RawMcpServer): HumanApprovalCallback {
  return async (proposal) => {
    try {
      const result = await sendFormElicitationRequest(
        rawServer,
        buildElicitationFormParams(proposal)
      );
      return interpretElicitationResult(result);
    } catch (err) {
      return classifyElicitationTransportError(err);
    }
  };
}

function resolveCallContext(
  baseCtx: ToolRuntimeContext,
  rawServer: RawMcpServer,
  transportMode: 'stdio' | 'http'
): ToolRuntimeContext {
  // REVIEW FOCUS #1: Never attach interactive elicitation on stateless HTTP transport
  if (transportMode !== 'stdio') {
    return baseCtx;
  }
  if (!clientSupportsFormElicitation(rawServer.getClientCapabilities())) {
    return baseCtx;
  }
  return { ...baseCtx, requestHumanApproval: createElicitationApprovalCallback(rawServer) };
}

function redactResourceResult(
  uri: string,
  result: Awaited<ReturnType<typeof readMikrotikResource>>
): Awaited<ReturnType<typeof readMikrotikResource>> {
  if (uri === RESOURCE_URI_SKILL) {
    return result;
  }
  return {
    contents: result.contents.map((entry) =>
      'text' in entry && typeof entry.text === 'string'
        ? { ...entry, text: redactSecrets(entry.text) }
        : entry
    ),
  };
}

function runWithOptionalSpan<T>(
  span: ActiveOtlpSpan | undefined,
  fn: () => Promise<T>
): Promise<T> {
  return span ? span.runInContext(fn) : fn();
}

async function handleResourceRead(
  ctx: ToolRuntimeContext,
  uri: string
): Promise<Awaited<ReturnType<typeof readMikrotikResource>>> {
  const span = ctx.otlpRecorder?.startSpan(
    'mcp.resources.read',
    {
      'mcp.method': 'resources/read',
      'mcp.transport': ctx.transportMode ?? 'stdio',
      ...buildPrincipalSpanAttributes(ctx.principal),
    },
    'server'
  );
  try {
    const rawResult = await runWithOptionalSpan(span, () => readMikrotikResource(ctx, uri));
    validateReadResourceResult(uri, rawResult);
    const result = redactResourceResult(uri, rawResult);
    span?.end({ status: 'ok', attributes: { 'mcp.outcome': 'ok' } });
    return result;
  } catch (err) {
    recordToolErrorSpan(span, 'RESOURCE_READ_ERROR', redactErrorMessage(err));
    return rethrowRedactedMcpError(err);
  }
}

export function buildMcpServerInstance(
  ctx: ToolRuntimeContext,
  options: McpServerInstanceOptions = {}
): McpServer {
  const transportMode = options.transportMode ?? 'stdio';
  const effectiveCtx: ToolRuntimeContext = {
    ...ctx,
    transportMode,
    ...(options.principal ? { principal: options.principal } : {}),
  };
  const mcpServer = new McpServer(
    { name: PACKAGE_NAME, version: PACKAGE_VERSION },
    { capabilities: { tools: {}, prompts: {}, resources: {} } }
  );
  const raw = mcpServer.server;

  raw.setRequestHandler(ListToolsRequestSchema, () => ({
    tools: listExposedTools({
      enableMutations: effectiveCtx.inventory.runtimeConfig.enableMutations,
      toolsetProfile: effectiveCtx.inventory.runtimeConfig.toolsetProfile,
      ...(effectiveCtx.principal ? { principal: effectiveCtx.principal } : {}),
    }),
  }));

  raw.setRequestHandler(CallToolRequestSchema, async (request) => {
    const callCtx = resolveCallContext(effectiveCtx, raw, transportMode);
    return await handleToolExecution(callCtx, request.params.name, request.params.arguments);
  });

  raw.setRequestHandler(ListPromptsRequestSchema, () => ({
    prompts: listSopPrompts(effectiveCtx),
  }));

  raw.setRequestHandler(GetPromptRequestSchema, (request) => {
    try {
      return getSopPrompt(request.params.name, request.params.arguments, effectiveCtx);
    } catch (err) {
      return rethrowRedactedMcpError(err);
    }
  });

  raw.setRequestHandler(ListResourcesRequestSchema, () => ({
    resources: listMikrotikResources(effectiveCtx),
  }));

  raw.setRequestHandler(ReadResourceRequestSchema, async (request) =>
    handleResourceRead(effectiveCtx, request.params.uri)
  );

  return mcpServer;
}

export async function startStdioMcpServer(bundle: MikrotikServerBundle): Promise<McpServer> {
  const server = bundle.createMcpServer({ transportMode: 'stdio' });
  const transport = new StdioServerTransport();
  await server.connect(transport);
  bundle.logger.info('MCP MikroTik REST server started in stdio mode', {
    version: PACKAGE_VERSION,
    mutations_enabled: bundle.ctx.inventory.runtimeConfig.enableMutations,
    toolset_profile: bundle.ctx.inventory.runtimeConfig.toolsetProfile,
    approval_mode: bundle.ctx.inventory.runtimeConfig.approvalMode,
    routers_count: bundle.ctx.inventory.listRouters().length,
  });
  return server;
}

interface HttpSecurityState {
  readonly authenticator: HttpRequestAuthenticator;
  readonly logger: Logger;
  readonly cidrRules: readonly CidrRule[];
  readonly host: string;
  port: number;
  readonly publicUrl?: string;
  readonly allowedHosts: ReadonlySet<string>;
  readonly requestTimeoutMs: number;
  readonly trustProxy: boolean;
  readonly trustedProxyCidrs: readonly CidrRule[];
  readonly trustedProxyHops: number;
  readonly preAuthRateLimiter: SlidingWindowRateLimiter;
  readonly healthzRateLimiter: SlidingWindowRateLimiter;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly auditLogger: HttpAuditLogger;
}

function stripOptionalHostBrackets(lowerHost: string): string {
  return lowerHost.startsWith('[') && lowerHost.endsWith(']') ? lowerHost.slice(1, -1) : lowerHost;
}

function assertValidAllowedHostBare(bare: string, raw: string): void {
  if (!net.isIPv6(bare) && !isValidDnsOrIpv4Hostname(bare)) {
    throw new McpError(
      ErrorCode.InvalidParams,
      `MCP_HTTP_ALLOWED_HOSTS entry '${raw.trim()}' must be a bare hostname or IP without port.`
    );
  }
}

function normalizeAllowedHostToken(raw: string): string {
  const bare = stripOptionalHostBrackets(raw.trim().toLowerCase());
  if (bare.length === 0 || hasControlCharacters(bare)) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'MCP_HTTP_ALLOWED_HOSTS contains an invalid or control-character host entry.'
    );
  }
  assertValidAllowedHostBare(bare, raw);
  return bare;
}

function parseAllowedHostsSet(raw: string | undefined): ReadonlySet<string> {
  if (!raw) {
    return new Set<string>();
  }
  const tokens = raw
    .split(',')
    .map((h) => h.trim())
    .filter((h) => h.length > 0);
  if (tokens.length === 0) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'MCP_HTTP_ALLOWED_HOSTS must contain at least one valid hostname.'
    );
  }
  return new Set(tokens.map(normalizeAllowedHostToken));
}

function resolveTrustedProxyCidrs(
  trustProxy: boolean,
  rawCidrs: string | undefined
): readonly CidrRule[] {
  if (!trustProxy) {
    return [];
  }
  if (!rawCidrs) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'MCP_HTTP_TRUST_PROXY=true requires non-empty MCP_HTTP_TRUSTED_PROXY_CIDRS.'
    );
  }
  return parseCidrList(rawCidrs, 'MCP_HTTP_TRUSTED_PROXY_CIDRS');
}

function assertExplicitOriginPolicy(
  host: string,
  trustProxy: boolean,
  publicUrl: string | undefined,
  allowedHosts: ReadonlySet<string>
): void {
  const isLoopbackBind = LOOPBACK_BIND_HOSTS.has(host.toLowerCase());
  if ((trustProxy || !isLoopbackBind) && publicUrl === undefined && allowedHosts.size === 0) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'Non-loopback MCP_HTTP_HOST or MCP_HTTP_TRUST_PROXY=true requires MCP_HTTP_PUBLIC_URL or MCP_HTTP_ALLOWED_HOSTS.'
    );
  }
}

function pickDefinedStrings<T extends Record<string, string | undefined>>(
  entries: T
): Partial<Record<keyof T, string>> {
  const out: Partial<Record<keyof T, string>> = {};
  for (const [k, v] of Object.entries(entries)) {
    if (v !== undefined) {
      out[k as keyof T] = v;
    }
  }
  return out;
}

function buildHttpAuthOptions(
  bundle: MikrotikServerBundle,
  env?: NodeJS.ProcessEnv
): ConstructorParameters<typeof HttpRequestAuthenticator>[0] {
  const cfg = bundle.ctx.inventory.runtimeConfig;
  const httpCfg = cfg.http;
  const opts: Record<string, unknown> = {
    ...pickDefinedStrings({
      bearerToken: httpCfg.bearerToken,
      scopedTokensFile: httpCfg.scopedTokensFile,
      jwtPubkeyPath: httpCfg.jwtPubkeyPath,
      jwtJwksUrl: httpCfg.jwtJwksUrl,
      jwtIssuer: httpCfg.jwtIssuer,
      jwtAudience: httpCfg.jwtAudience,
    }),
    offlineMode: cfg.offline,
    defaultToolsetProfile: cfg.toolsetProfile,
    skipPermsCheck: cfg.skipPermsCheck,
    allowSymlinks: cfg.allowSymlinks,
  };
  for (const [k, v] of [
    ['jwtJwksAllowedHosts', httpCfg.jwtJwksAllowedHosts],
    ['jwtJwksTtlSeconds', httpCfg.jwtJwksTtlSeconds],
    ['jwtJwksAlg', httpCfg.jwtJwksAlg],
    ['env', env],
  ] as const) {
    if (v !== undefined) {
      opts[k] = v;
    }
  }
  return opts;
}

function buildHttpAuthenticator(
  bundle: MikrotikServerBundle,
  env?: NodeJS.ProcessEnv
): HttpRequestAuthenticator {
  const httpCfg = bundle.ctx.inventory.runtimeConfig.http;
  if (httpCfg.bearerToken !== undefined && httpCfg.bearerToken.length < 32) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'HTTP mode requires MCP_HTTP_BEARER_TOKEN with at least 32 characters.'
    );
  }
  const authenticator = new HttpRequestAuthenticator(buildHttpAuthOptions(bundle, env));
  if (!authenticator.isConfigured) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'HTTP mode requires MCP_HTTP_BEARER_TOKEN with at least 32 characters, MCP_HTTP_SCOPED_TOKENS_FILE, MCP_HTTP_JWT_PUBKEY_PATH, or MCP_HTTP_JWT_JWKS_URL.'
    );
  }
  return authenticator;
}

function buildHttpSecurityState(
  bundle: MikrotikServerBundle,
  targetPort: number,
  env?: NodeJS.ProcessEnv
): HttpSecurityState {
  const httpCfg = bundle.ctx.inventory.runtimeConfig.http;
  const authenticator = buildHttpAuthenticator(bundle, env);
  if (!httpCfg.allowedCidrs) {
    throw new McpError(
      ErrorCode.InvalidParams,
      'HTTP mode requires non-empty MCP_HTTP_ALLOWED_CIDRS.'
    );
  }
  const trustedProxyCidrs = resolveTrustedProxyCidrs(httpCfg.trustProxy, httpCfg.trustedProxyCidrs);
  const allowedHosts = parseAllowedHostsSet(httpCfg.allowedHosts);
  assertExplicitOriginPolicy(httpCfg.host, httpCfg.trustProxy, httpCfg.publicUrl, allowedHosts);
  return {
    authenticator,
    logger: bundle.logger,
    cidrRules: parseCidrList(httpCfg.allowedCidrs),
    host: httpCfg.host,
    port: targetPort,
    ...(httpCfg.publicUrl !== undefined ? { publicUrl: httpCfg.publicUrl } : {}),
    allowedHosts,
    requestTimeoutMs: httpCfg.requestTimeoutMs,
    trustProxy: httpCfg.trustProxy,
    trustedProxyCidrs,
    trustedProxyHops: httpCfg.trustedProxyHops,
    preAuthRateLimiter: new SlidingWindowRateLimiter({
      readLimit: PRE_AUTH_RATE_LIMIT_PER_MIN,
      mutationLimit: PRE_AUTH_RATE_LIMIT_PER_MIN,
    }),
    healthzRateLimiter: new SlidingWindowRateLimiter({
      readLimit: HEALTHZ_RATE_LIMIT_PER_MIN,
      mutationLimit: HEALTHZ_RATE_LIMIT_PER_MIN,
    }),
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

function isMutatingToolArgs(toolName: string, args: Record<string, unknown>): boolean {
  if (toolName === 'mikrotik_diff_config') {
    return args.source === 'export_file' || args.save_golden_snapshot === true;
  }
  if (toolName === 'mikrotik_export_compliance_sarif') {
    return args.output_file !== undefined;
  }
  return toolName === 'mikrotik_plan_poe_aware_upgrade' && args.check_for_updates === true;
}

function isMutatingRpcCall(toolName: string | undefined, rawParams: unknown): boolean {
  if (toolName === undefined) {
    return false;
  }
  if (MUTATION_TOOL_NAMES.has(toolName)) {
    return true;
  }
  if (!isObjectRecord(rawParams) || !isObjectRecord(rawParams.arguments)) {
    return false;
  }
  return isMutatingToolArgs(toolName, rawParams.arguments);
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
  readonly principal?: ScopedPrincipal;
}

function extractRequestPathname(req: IncomingMessage): string {
  return (req.url ?? '').split('?')[0] ?? '';
}

function checkMcpRouteAndMethod(pathname: string, method: string | undefined): AccessDenial | null {
  if (pathname !== '/mcp') {
    return { status: 404, error: 'Not Found' };
  }
  if (method !== 'POST') {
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

type HttpAuthOutcome =
  | { readonly ok: true; readonly principal: ScopedPrincipal }
  | { readonly ok: false; readonly denial: AccessDenial };

function resolveBearerChallengeHeader(sec: HttpSecurityState, origin: string): string {
  return sec.authenticator.hasJwtVerifier
    ? `Bearer resource_metadata="${origin}${OAUTH_METADATA_PATH}"`
    : 'Bearer';
}

async function authenticateMcpPostRequest(
  req: IncomingMessage,
  sec: HttpSecurityState,
  origin: string
): Promise<HttpAuthOutcome> {
  const routeErr = checkMcpRouteAndMethod(extractRequestPathname(req), req.method);
  if (routeErr) {
    return { ok: false, denial: routeErr };
  }
  const principal = await sec.authenticator.authenticateAsync(req.headers.authorization);
  if (!principal) {
    return {
      ok: false,
      denial: {
        status: 401,
        error: 'Unauthorized: missing or invalid Bearer token.',
        headers: { 'WWW-Authenticate': resolveBearerChallengeHeader(sec, origin) },
      },
    };
  }
  if (!isJsonContentType(req.headers['content-type'])) {
    return {
      ok: false,
      denial: {
        status: 415,
        error: 'Unsupported Media Type: Content-Type must be application/json.',
        principal,
      },
    };
  }
  return { ok: true, principal };
}

function buildPrincipalAuditFields(
  principal: ScopedPrincipal | undefined
): Pick<HttpAuditEvent, 'principalId' | 'authMethod' | 'role'> {
  if (!principal) {
    return {};
  }
  return {
    principalId: principal.principalId,
    authMethod: principal.authMethod,
    role: principal.role,
  };
}

interface ParsedHostAuthority {
  readonly hostname: string;
  readonly authority: string;
}

function isValidHostPort(port: string | undefined): boolean {
  if (port === undefined) {
    return true;
  }
  if (!PORT_DIGITS_RE.test(port)) {
    return false;
  }
  const num = Number.parseInt(port, 10);
  return num >= 1 && num <= 65535;
}

function isValidHostLabel(label: string): boolean {
  if (label.length === 0 || label.length > 63 || !HOSTNAME_LABEL_RE.test(label)) {
    return false;
  }
  return ALNUM_EDGE_RE.test(label[0]!) && ALNUM_EDGE_RE.test(label[label.length - 1]!);
}

function isValidDnsOrIpv4Hostname(hostname: string): boolean {
  if (net.isIPv4(hostname)) {
    return true;
  }
  if (hostname.length === 0 || hostname.length > 253) {
    return false;
  }
  return hostname.split('.').every(isValidHostLabel);
}

function parseOptionalColonPort(tail: string): string | undefined | null {
  if (tail === '') {
    return undefined;
  }
  if (!tail.startsWith(':')) {
    return null;
  }
  const port = tail.slice(1);
  return isValidHostPort(port) ? port : null;
}

function parseBracketedIpv6Host(raw: string): ParsedHostAuthority | null {
  const closeIdx = raw.indexOf(']');
  if (closeIdx <= 1) {
    return null;
  }
  const hostname = raw.slice(1, closeIdx);
  const port = parseOptionalColonPort(raw.slice(closeIdx + 1));
  if (port === null || !net.isIPv6(hostname)) {
    return null;
  }
  const authority = port !== undefined ? `[${hostname}]:${port}` : `[${hostname}]`;
  return { hostname, authority };
}

function isValidPlainHostParts(parts: readonly string[]): boolean {
  const hostname = parts[0] ?? '';
  return parts.length <= 2 && isValidHostPort(parts[1]) && isValidDnsOrIpv4Hostname(hostname);
}

function parsePlainHostAuthority(raw: string): ParsedHostAuthority | null {
  const parts = raw.split(':');
  if (!isValidPlainHostParts(parts)) {
    return null;
  }
  const hostname = parts[0]!;
  const authority = parts[1] !== undefined ? `${hostname}:${parts[1]}` : hostname;
  return { hostname, authority };
}

function parseStrictHostHeader(rawHost: string | undefined): ParsedHostAuthority | null {
  if (typeof rawHost !== 'string') {
    return null;
  }
  const trimmed = rawHost.trim();
  if (trimmed.length === 0 || hasControlCharacters(trimmed)) {
    return null;
  }
  return trimmed.startsWith('[')
    ? parseBracketedIpv6Host(trimmed)
    : parsePlainHostAuthority(trimmed);
}

function isLoopbackHostBind(lowerHost: string, sec: HttpSecurityState): boolean {
  return LOOPBACK_BIND_HOSTS.has(sec.host.toLowerCase()) && LOOPBACK_BIND_HOSTS.has(lowerHost);
}

function extractNormalizedUrlHostname(rawUrl: string): string {
  const h = new URL(rawUrl).hostname.toLowerCase();
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

function isHostPermittedForBind(hostname: string, sec: HttpSecurityState): boolean {
  const lower = hostname.toLowerCase();
  if (sec.allowedHosts.size > 0) {
    return sec.allowedHosts.has(lower);
  }
  if (sec.publicUrl !== undefined) {
    return lower === extractNormalizedUrlHostname(sec.publicUrl);
  }
  return isLoopbackHostBind(lower, sec);
}

function isHttpOriginUrlWithNoCreds(parsed: URL): boolean {
  const validScheme = parsed.protocol === 'http:' || parsed.protocol === 'https:';
  return validScheme && parsed.username === '' && parsed.password === '';
}

function parseOriginHeaderUrl(rawOrigin: string): URL | null {
  if (hasControlCharacters(rawOrigin)) {
    return null;
  }
  try {
    const parsed = new URL(rawOrigin);
    return isHttpOriginUrlWithNoCreds(parsed) && parsed.origin === rawOrigin ? parsed : null;
  } catch {
    return null;
  }
}

function matchesPublicUrlOrigin(
  parsed: URL,
  publicUrl: string,
  allowedHosts: ReadonlySet<string>
): boolean {
  if (parsed.origin.toLowerCase() === publicUrl.toLowerCase()) {
    return true;
  }
  const originHost = extractNormalizedUrlHostname(parsed.origin);
  return originHost !== extractNormalizedUrlHostname(publicUrl) && allowedHosts.has(originHost);
}

function matchesPermittedOrigin(parsed: URL, sec: HttpSecurityState): boolean {
  if (sec.publicUrl !== undefined) {
    return matchesPublicUrlOrigin(parsed, sec.publicUrl, sec.allowedHosts);
  }
  return isHostPermittedForBind(extractNormalizedUrlHostname(parsed.origin), sec);
}

function isAllowedBrowserOrigin(
  rawOriginHeader: string | string[] | undefined,
  sec: HttpSecurityState
): boolean {
  if (rawOriginHeader === undefined) {
    return true;
  }
  const parsed =
    typeof rawOriginHeader === 'string' ? parseOriginHeaderUrl(rawOriginHeader.trim()) : null;
  return parsed !== null && matchesPermittedOrigin(parsed, sec);
}

function extractFirstForwardedProto(raw: string | string[] | undefined): string {
  return typeof raw === 'string' ? (raw.split(',', 1)[0]?.trim().toLowerCase() ?? '') : '';
}

function resolveForwardedScheme(req: IncomingMessage, sec: HttpSecurityState): 'http' | 'https' {
  if (!sec.trustProxy || !isTrustedProxyPeer(req.socket.remoteAddress, sec.trustedProxyCidrs)) {
    return 'http';
  }
  return extractFirstForwardedProto(req.headers['x-forwarded-proto']) === 'https'
    ? 'https'
    : 'http';
}

function resolveValidatedOrigin(req: IncomingMessage, sec: HttpSecurityState): string | null {
  const parsed = parseStrictHostHeader(req.headers.host);
  if (!parsed || !isHostPermittedForBind(parsed.hostname, sec)) {
    return null;
  }
  if (sec.publicUrl !== undefined) {
    return sec.publicUrl;
  }
  return `${resolveForwardedScheme(req, sec)}://${parsed.authority}`;
}

function writeOAuthMethodNotAllowed(
  req: IncomingMessage,
  res: ServerResponse,
  sec: HttpSecurityState,
  meta: { readonly clientIp: string; readonly startedAt: number }
): void {
  writeJsonHttpResponse(res, 405, { error: 'Method Not Allowed' }, { Allow: 'GET' });
  safeAuditLog(sec, {
    timestamp: new Date().toISOString(),
    clientIp: meta.clientIp,
    method: req.method ?? 'UNKNOWN',
    status: 405,
    outcome: 'denied',
    durationMs: Date.now() - meta.startedAt,
  });
}

function writeOAuthMetadataResult(
  res: ServerResponse,
  sec: HttpSecurityState,
  meta: { readonly clientIp: string; readonly startedAt: number },
  doc: Record<string, unknown> | null
): void {
  const status = doc ? 200 : 404;
  writeJsonHttpResponse(res, status, doc ?? { error: 'Not Found' });
  safeAuditLog(sec, {
    timestamp: new Date().toISOString(),
    clientIp: meta.clientIp,
    method: 'GET',
    status,
    outcome: doc ? 'ok' : 'denied',
    durationMs: Date.now() - meta.startedAt,
  });
}

function handleOAuthMetadataRequest(
  req: IncomingMessage,
  res: ServerResponse,
  sec: HttpSecurityState,
  meta: { readonly clientIp: string; readonly startedAt: number; readonly origin: string }
): void {
  if (req.method !== 'GET') {
    writeOAuthMethodNotAllowed(req, res, sec, meta);
    return;
  }
  const doc = sec.authenticator.getOAuthProtectedResourceMetadata(`${meta.origin}/mcp`);
  writeOAuthMetadataResult(res, sec, meta, doc);
}

async function closeSilently(closer: { close(): Promise<void> }): Promise<void> {
  await closer.close().catch(() => undefined);
}

function writeGatewayTimeoutIfUnsent(res: ServerResponse): void {
  if (!res.headersSent) {
    writeJsonHttpResponse(res, 504, {
      error: 'Gateway Timeout: MCP request exceeded MCP_HTTP_REQUEST_TIMEOUT_MS.',
    });
  }
}

function abortWithReason(controller: AbortController, code: string, message: string): void {
  if (!controller.signal.aborted) {
    controller.abort(Object.assign(new Error(message), { code }));
  }
}

async function runTransportWithTimeout(
  transport: StreamableHTTPServerTransport,
  ctx: AuthorizedHttpContext,
  parsedBody: unknown,
  timeoutMs: number
): Promise<void> {
  const abortController = new AbortController();
  const onResClose = (): void => {
    if (!ctx.res.writableEnded) {
      abortWithReason(abortController, 'CLIENT_DISCONNECTED', 'HTTP client disconnected.');
    }
  };
  ctx.res.once('close', onResClose);
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      abortWithReason(
        abortController,
        'MCP_HTTP_REQUEST_TIMEOUT',
        'MCP request exceeded MCP_HTTP_REQUEST_TIMEOUT_MS.'
      );
      writeGatewayTimeoutIfUnsent(ctx.res);
      resolve();
    }, timeoutMs);
    timer.unref();
  });
  const handlePromise = runWithRequestAbortSignal(abortController.signal, () =>
    transport.handleRequest(ctx.req, ctx.res, parsedBody)
  ).catch((err: unknown) => {
    if (!ctx.res.headersSent) {
      throw err;
    }
  });
  try {
    await Promise.race([handlePromise, timeoutPromise]);
  } finally {
    ctx.res.off('close', onResClose);
    if (timer) {
      clearTimeout(timer);
    }
  }
}

async function dispatchStatelessMcpPost(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  ctx: AuthorizedHttpContext,
  parsedBody: unknown
): Promise<void> {
  const server = bundle.createMcpServer({ transportMode: 'http', principal: ctx.principal });
  const transport = new StreamableHTTPServerTransport({
    enableJsonResponse: true,
  });
  try {
    await server.connect(transport);
    await runTransportWithTimeout(transport, ctx, parsedBody, sec.requestTimeoutMs);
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
      readonly jsonRpcCode?: number;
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
  rateKey: string
): ParsedHttpBodyOutcome {
  if (Array.isArray(body) && body.length > MAX_JSONRPC_BATCH_SIZE) {
    return {
      ok: false,
      status: 400,
      jsonRpcCode: -32600,
      error: `Invalid Request: JSON-RPC batch exceeds maximum of ${MAX_JSONRPC_BATCH_SIZE} items.`,
    };
  }
  const descriptors = extractRpcDescriptors(body);
  const decision = sec.rateLimiter.checkBatch(
    rateKey,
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
  rateKey: string
): Promise<ParsedHttpBodyOutcome> {
  try {
    const body = await readBoundedHttpJson(req);
    return enforceHttpRateLimit(body, sec, rateKey);
  } catch (err) {
    return mapJsonBodyError(err);
  }
}

function safeAuditLog(sec: HttpSecurityState, event: HttpAuditEvent): void {
  try {
    sec.auditLogger.log(event);
  } catch (err) {
    sec.logger.error('Failed to write HTTP audit log event', {
      error: redactErrorMessage(err),
    });
  }
}

function resolveRequestClientIp(req: IncomingMessage, sec: HttpSecurityState): string {
  const xff =
    typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : undefined;
  return resolveClientIp(req.socket.remoteAddress, xff, sec.trustProxy, {
    trustedProxyHops: sec.trustedProxyHops,
    trustedProxyCidrs: sec.trustedProxyCidrs,
  });
}

function writeDeniedHttpResponse(
  res: ServerResponse,
  sec: HttpSecurityState,
  meta: { readonly req: IncomingMessage; readonly clientIp: string; readonly startedAt: number },
  denial: AccessDenial
): void {
  writeJsonHttpResponse(res, denial.status, { error: denial.error }, denial.headers);
  safeAuditLog(sec, {
    timestamp: new Date().toISOString(),
    clientIp: meta.clientIp,
    method: meta.req.method ?? 'UNKNOWN',
    ...buildPrincipalAuditFields(denial.principal),
    status: denial.status,
    outcome: 'denied',
    durationMs: Date.now() - meta.startedAt,
  });
}

type PreAuthGuardOutcome =
  | { readonly ok: true; readonly origin: string }
  | { readonly ok: false; readonly denial: AccessDenial };

function checkPreAuthGuards(
  req: IncomingMessage,
  sec: HttpSecurityState,
  clientIp: string
): PreAuthGuardOutcome {
  if (!isIpAllowed(clientIp, sec.cidrRules)) {
    return {
      ok: false,
      denial: { status: 403, error: 'Forbidden: client IP outside MCP_HTTP_ALLOWED_CIDRS.' },
    };
  }
  const preDecision = sec.preAuthRateLimiter.check(clientIp, false);
  if (!preDecision.allowed) {
    const retryAfterSec = Math.max(1, Math.ceil((preDecision.resetAtMs - Date.now()) / 1000));
    return {
      ok: false,
      denial: {
        status: 429,
        error: 'Too Many Requests: pre-auth rate limit exceeded.',
        headers: { 'Retry-After': String(retryAfterSec) },
      },
    };
  }
  const origin = resolveValidatedOrigin(req, sec);
  if (origin === null) {
    return {
      ok: false,
      denial: { status: 400, error: 'Bad Request: invalid or untrusted Host header.' },
    };
  }
  if (!isAllowedBrowserOrigin(req.headers.origin, sec)) {
    return {
      ok: false,
      denial: { status: 403, error: 'Forbidden: untrusted Origin header.' },
    };
  }
  return { ok: true, origin };
}

export interface HealthzDecision {
  readonly status: number;
  readonly body: Record<string, unknown>;
  readonly headers?: Readonly<Record<string, string>>;
}

function isHealthzIpPermitted(peerIp: string, allowedCidrs?: readonly CidrRule[]): boolean {
  if (isIpAllowed(peerIp, HEALTHZ_LOOPBACK_CIDRS)) {
    return true;
  }
  return allowedCidrs !== undefined && isIpAllowed(peerIp, allowedCidrs);
}

export function evaluateHealthzRequest(
  method: string | undefined,
  remoteAddress: string | undefined,
  allowedCidrs?: readonly CidrRule[]
): HealthzDecision {
  const peerIp = resolveClientIp(remoteAddress, undefined, false);
  if (!isHealthzIpPermitted(peerIp, allowedCidrs)) {
    return { status: 403, body: { error: 'Forbidden: /healthz restricted to allowed network.' } };
  }
  const upper = (method ?? '').toUpperCase();
  if (upper !== 'GET' && upper !== 'HEAD') {
    return {
      status: 405,
      body: { error: 'Method Not Allowed' },
      headers: { Allow: 'GET, HEAD' },
    };
  }
  return { status: 200, body: { status: 'ok' } };
}

function isHealthzHeadOk(method: string | undefined, status: number): boolean {
  return status === 200 && method?.toUpperCase() === 'HEAD';
}

function writeHealthzResponse(
  req: IncomingMessage,
  res: ServerResponse,
  sec: HttpSecurityState
): void {
  const peerIp = resolveClientIp(req.socket.remoteAddress, undefined, false);
  const rl = sec.healthzRateLimiter.check(peerIp, false);
  if (!rl.allowed) {
    const retryAfterSec = Math.max(1, Math.ceil((rl.resetAtMs - Date.now()) / 1000));
    writeJsonHttpResponse(
      res,
      429,
      { error: 'Too Many Requests: /healthz rate limit exceeded.' },
      { 'Retry-After': String(retryAfterSec) }
    );
    return;
  }
  const health = evaluateHealthzRequest(req.method, req.socket.remoteAddress, sec.cidrRules);
  if (isHealthzHeadOk(req.method, health.status)) {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end();
    return;
  }
  writeJsonHttpResponse(res, health.status, health.body, health.headers);
}

async function handleStatelessHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  req: IncomingMessage,
  res: ServerResponse
): Promise<void> {
  const pathname = extractRequestPathname(req);
  const startedAt = Date.now();
  const clientIp = resolveRequestClientIp(req, sec);
  const preAuth = checkPreAuthGuards(req, sec, clientIp);
  if (!preAuth.ok) {
    writeDeniedHttpResponse(res, sec, { req, clientIp, startedAt }, preAuth.denial);
    return;
  }
  if (OAUTH_METADATA_PATHS.has(pathname)) {
    handleOAuthMetadataRequest(req, res, sec, { clientIp, startedAt, origin: preAuth.origin });
    return;
  }
  const authOutcome = await authenticateMcpPostRequest(req, sec, preAuth.origin);
  if (!authOutcome.ok) {
    writeDeniedHttpResponse(res, sec, { req, clientIp, startedAt }, authOutcome.denial);
    return;
  }
  await processAuthorizedHttpRequest(bundle, sec, {
    req,
    res,
    clientIp,
    startedAt,
    principal: authOutcome.principal,
  });
}

function parseRequestTraceparent(req: IncomingMessage) {
  return typeof req.headers.traceparent === 'string'
    ? parseW3cTraceparent(req.headers.traceparent)
    : null;
}

function endHttpRequestSpan(
  span: ReturnType<MikrotikServerBundle['otlpRecorder']['startSpan']>,
  res: ServerResponse
): void {
  const statusCode = res.statusCode || 200;
  span.end({
    status: statusCode >= 500 ? 'error' : 'ok',
    attributes: { 'http.status_code': statusCode },
  });
}

async function runHttpRequestWithSpan(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  req: IncomingMessage,
  res: ServerResponse
): Promise<void> {
  if (extractRequestPathname(req) === HEALTHZ_PATH) {
    writeHealthzResponse(req, res, sec);
    return;
  }
  const span = bundle.otlpRecorder.startSpan(
    'mcp.http.request',
    { 'http.method': req.method ?? 'UNKNOWN', 'mcp.transport': 'http' },
    'server',
    parseRequestTraceparent(req)
  );
  try {
    await span.runInContext(() => handleStatelessHttpRequest(bundle, sec, req, res));
  } catch (err) {
    handleUnexpectedHttpError({ bundle, sec, req, res }, err);
  } finally {
    endHttpRequestSpan(span, res);
  }
}

interface AuthorizedHttpContext {
  readonly req: IncomingMessage;
  readonly res: ServerResponse;
  readonly clientIp: string;
  readonly startedAt: number;
  readonly principal: ScopedPrincipal;
}

function buildRejectionPayload(
  parsed: Extract<ParsedHttpBodyOutcome, { readonly ok: false }>
): Record<string, unknown> {
  if (parsed.jsonRpcCode !== undefined) {
    return { jsonrpc: '2.0', id: null, error: { code: parsed.jsonRpcCode, message: parsed.error } };
  }
  return { error: parsed.error };
}

function writeRejectedHttpOutcome(
  sec: HttpSecurityState,
  ctx: AuthorizedHttpContext,
  parsed: Extract<ParsedHttpBodyOutcome, { readonly ok: false }>
): void {
  if (parsed.status === 413) {
    ctx.res.once('finish', () => ctx.req.destroy());
    ctx.req.resume();
  }
  writeJsonHttpResponse(ctx.res, parsed.status, buildRejectionPayload(parsed), parsed.headers);
  safeAuditLog(sec, {
    timestamp: new Date().toISOString(),
    clientIp: ctx.clientIp,
    method: 'POST',
    ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
    ...buildPrincipalAuditFields(ctx.principal),
    status: parsed.status,
    outcome: 'rejected',
    durationMs: Date.now() - ctx.startedAt,
  });
}

async function processAuthorizedHttpRequest(
  bundle: MikrotikServerBundle,
  sec: HttpSecurityState,
  ctx: AuthorizedHttpContext
): Promise<void> {
  const rateKey = `${ctx.principal.principalId}@${canonicalizeRateLimitIp(ctx.clientIp)}`;
  const parsed = await parseAndRateLimitHttpBody(ctx.req, sec, rateKey);
  if (!parsed.ok) {
    writeRejectedHttpOutcome(sec, ctx, parsed);
    return;
  }
  await dispatchStatelessMcpPost(bundle, sec, ctx, parsed.body);
  safeAuditLog(sec, {
    timestamp: new Date().toISOString(),
    clientIp: ctx.clientIp,
    method: 'POST',
    ...(parsed.toolName ? { toolName: parsed.toolName } : {}),
    ...buildPrincipalAuditFields(ctx.principal),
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
  } else if (!ctx.res.writableEnded) {
    ctx.res.end();
  }
  safeAuditLog(ctx.sec, {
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
  overridePort?: number,
  env?: NodeJS.ProcessEnv
): Promise<StartedHttpServer> {
  const host = bundle.ctx.inventory.runtimeConfig.http.host;
  const targetPort = overridePort ?? bundle.ctx.inventory.runtimeConfig.http.port;
  const sec = buildHttpSecurityState(bundle, targetPort, env);
  const headersTimeout = Math.min(HTTP_HEADERS_TIMEOUT_MS, sec.requestTimeoutMs);
  const connectionsCheckingInterval = Math.max(50, Math.min(1000, Math.floor(headersTimeout / 2)));
  const httpServer = http.createServer(
    {
      headersTimeout,
      requestTimeout: sec.requestTimeoutMs,
      connectionsCheckingInterval,
    },
    (req, res) => {
      applyOshpSecurityHeaders(res);
      void runHttpRequestWithSpan(bundle, sec, req, res).catch((err) => {
        bundle.logger.error('Fatal HTTP request wrapper error', {
          error: redactErrorMessage(err),
        });
      });
    }
  );
  await listenHttpServer(httpServer, targetPort, host);
  const addr = httpServer.address();
  const actualPort = addr && typeof addr === 'object' ? addr.port : targetPort;
  sec.port = actualPort;
  bundle.logger.info('MCP MikroTik REST server started in stateless HTTP mode', {
    host,
    port: actualPort,
    endpoint: '/mcp',
    oauth_metadata_endpoint: OAUTH_METADATA_PATH,
    mutations_enabled: bundle.ctx.inventory.runtimeConfig.enableMutations,
    toolset_profile: bundle.ctx.inventory.runtimeConfig.toolsetProfile,
    approval_mode: bundle.ctx.inventory.runtimeConfig.approvalMode,
  });
  let closePromise: Promise<void> | null = null;
  const performClose = async (): Promise<void> => {
    httpServer.closeIdleConnections();
    await new Promise<void>((resolve) => {
      const drainTimer = setTimeout(() => {
        httpServer.closeAllConnections();
        resolve();
      }, 4_500);
      drainTimer.unref();
      httpServer.close(() => {
        clearTimeout(drainTimer);
        resolve();
      });
    });
    await sec.auditLogger.flush();
  };
  return {
    host,
    port: actualPort,
    close: (): Promise<void> => {
      if (closePromise === null) {
        closePromise = performClose();
      }
      return closePromise;
    },
  };
}
