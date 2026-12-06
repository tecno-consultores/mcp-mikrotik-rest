// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  ErrorCode,
  McpError,
  type ReadResourceResult,
  type Resource,
} from '@modelcontextprotocol/sdk/types.js';
import { redactSecrets } from '../security/redactor.js';
import { getL2Topology } from '../services/topology.js';
import { getPackageRootDir } from '../utils/version.js';
import type { ToolRuntimeContext } from './tools/types.js';

export const RESOURCE_URI_SKILL = 'mikrotik://skill/noc-operator';
export const RESOURCE_URI_INVENTORY = 'mikrotik://fleet/inventory';
export const RESOURCE_URI_TOPOLOGY = 'mikrotik://fleet/topology/l2';

export const MIKROTIK_RESOURCES: readonly Resource[] = Object.freeze([
  {
    uri: RESOURCE_URI_SKILL,
    name: 'mikrotik-noc-operator-skill',
    description:
      'Embedded RouterOS v7 NOC operator runbook (SKILL.md) covering all 25 tools, 10 SOPs, and Safe Mode 60s.',
    mimeType: 'text/markdown',
  },
  {
    uri: RESOURCE_URI_INVENTORY,
    name: 'mikrotik-fleet-inventory',
    description:
      'Passive read-only summary of configured fleet metadata and last-known cached status (zero secrets).',
    mimeType: 'application/json',
  },
  {
    uri: RESOURCE_URI_TOPOLOGY,
    name: 'mikrotik-fleet-l2-topology',
    description: 'Consolidated MNDP/LLDP/PoE L2 topology graph across configured MikroTik fleet.',
    mimeType: 'application/json',
  },
]);

export function readEmbeddedSkillMarkdown(): string {
  const skillPath = path.join(getPackageRootDir(), 'assets', 'SKILL.md');
  return fs.readFileSync(skillPath, 'utf8');
}

export function listMikrotikResources(): Resource[] {
  return [...MIKROTIK_RESOURCES];
}

export async function readMikrotikResource(
  ctx: ToolRuntimeContext,
  uri: string
): Promise<ReadResourceResult> {
  if (uri === RESOURCE_URI_SKILL) {
    return {
      contents: [{ uri, mimeType: 'text/markdown', text: readEmbeddedSkillMarkdown() }],
    };
  }
  if (uri === RESOURCE_URI_INVENTORY) {
    const summary = redactSecrets({
      source_mode: ctx.inventory.sourceMode,
      mutations_enabled: ctx.inventory.runtimeConfig.enableMutations,
      routers: ctx.statusCache.getPassiveSummary(ctx.inventory),
    });
    return {
      contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(summary, null, 2) }],
    };
  }
  if (uri === RESOURCE_URI_TOPOLOGY) {
    const topo = redactSecrets(
      await getL2Topology(ctx.inventory, ctx.clients, { include_poe: true })
    );
    return {
      contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(topo, null, 2) }],
    };
  }
  throw new McpError(ErrorCode.InvalidParams, `Unknown resource URI '${uri}'.`);
}
