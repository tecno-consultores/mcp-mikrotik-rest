// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import type { FleetInventory } from '../../config/inventory.js';
import type { MikrotikClientRegistry } from '../../mikrotik/client.js';
import type { CveFeedCache } from '../../services/cveMatcher.js';
import type { FleetStatusCache } from '../../services/diagnostics.js';
import type { DocsIndexCache } from '../../services/docsGrounding.js';
import type { MutationPlanner } from '../../services/mutationPlanner.js';
import type { DualToolResult } from '../schemas.js';

export interface ToolRuntimeContext {
  readonly inventory: FleetInventory;
  readonly clients: MikrotikClientRegistry;
  readonly statusCache: FleetStatusCache;
  readonly cveCache: CveFeedCache;
  readonly docsCache: DocsIndexCache;
  readonly mutationPlanner: MutationPlanner;
  readonly externalFetchFn?: typeof fetch;
}

export interface RegisteredToolSpec {
  readonly name: string;
  readonly category: 'readonly' | 'mutation';
  readonly definition: Tool;
  readonly handler: (ctx: ToolRuntimeContext, rawArgs: unknown) => Promise<DualToolResult>;
}
