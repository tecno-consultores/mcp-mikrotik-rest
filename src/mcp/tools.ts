// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError, type Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ScopedPrincipal, ToolsetProfileName } from '../security/rbac.js';
import { validateStructuredToolOutput } from './outputSchemas.js';
import type { DualToolResult } from './schemas.js';
import { assertToolAuthorizedForRequest, isToolAuthorizedForRequest } from './toolProfiles.js';
import { MUTATION_TOOL_NAMES, TOOL_ANNOTATIONS } from './tools/annotations.js';
import { DIAGNOSTIC_TOOLS } from './tools/diagnostics.js';
import { INVENTORY_TOOLS } from './tools/inventory.js';
import { MUTATION_TOOLS } from './tools/mutations.js';
import { ROUTING_TOOLS } from './tools/routing.js';
import { SECURITY_AND_DOCS_TOOLS } from './tools/security.js';
import type { RegisteredToolSpec, ToolRuntimeContext } from './tools/types.js';

export { MUTATION_TOOL_NAMES, TOOL_ANNOTATIONS };
export type { RegisteredToolSpec, ToolRuntimeContext };

export const READONLY_TOOL_SPECS: readonly RegisteredToolSpec[] = Object.freeze([
  ...INVENTORY_TOOLS,
  ...DIAGNOSTIC_TOOLS,
  ...ROUTING_TOOLS,
  ...SECURITY_AND_DOCS_TOOLS,
]);

export const ALL_TOOL_SPECS: readonly RegisteredToolSpec[] = Object.freeze([
  ...READONLY_TOOL_SPECS,
  ...MUTATION_TOOLS,
]);

const TOOL_MAP = new Map<string, RegisteredToolSpec>(ALL_TOOL_SPECS.map((t) => [t.name, t]));

export interface ToolExposureOptions {
  readonly enableMutations: boolean;
  readonly toolsetProfile?: ToolsetProfileName;
  readonly principal?: ScopedPrincipal;
}

function normalizeExposureOptions(input: boolean | ToolExposureOptions): ToolExposureOptions {
  return typeof input === 'boolean' ? { enableMutations: input } : input;
}

function isSpecExposed(spec: RegisteredToolSpec, opts: ToolExposureOptions): boolean {
  if (spec.category === 'mutation' && !opts.enableMutations) {
    return false;
  }
  return isToolAuthorizedForRequest(spec.name, opts.toolsetProfile ?? 'full', opts.principal);
}

export function listExposedTools(input: boolean | ToolExposureOptions): Tool[] {
  const opts = normalizeExposureOptions(input);
  return ALL_TOOL_SPECS.filter((spec) => isSpecExposed(spec, opts)).map((spec) => spec.definition);
}

export async function dispatchToolCall(
  ctx: ToolRuntimeContext,
  toolName: string,
  rawArgs: unknown
): Promise<DualToolResult> {
  const spec = TOOL_MAP.get(toolName);
  if (!spec) {
    throw new McpError(ErrorCode.MethodNotFound, `Unknown MCP tool '${toolName}'.`);
  }
  const cfg = ctx.inventory.runtimeConfig;
  if (spec.category === 'mutation' && (!cfg.enableMutations || cfg.readOnlyMode)) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Mutation tool '${toolName}' is disabled (MIKROTIK_ENABLE_MUTATIONS=false or --read-only).`
    );
  }
  assertToolAuthorizedForRequest(
    toolName,
    ctx.inventory.runtimeConfig.toolsetProfile,
    ctx.principal
  );
  const result = await spec.handler(ctx, rawArgs);
  validateStructuredToolOutput(toolName, result.structuredContent);
  return result;
}
