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
import type { RouterMetadata } from '../config/inventory.js';
import { principalHasScope } from '../security/rbac.js';
import { redactErrorMessage, redactSecrets } from '../security/redactor.js';
import { getBestEffortCertificatesSummary } from '../services/certLifecycle.js';
import { runCisAudit } from '../services/cisAudit.js';
import { getL2Topology } from '../services/topology.js';
import { getPackageRootDir } from '../utils/version.js';
import { createScopedInventoryView } from './toolProfiles.js';
import type { ToolRuntimeContext } from './tools/types.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
  type CisScorecardRouterEntry,
} from './uiWidgets.js';

export const RESOURCE_URI_SKILL = 'mikrotik://skill/noc-operator';
export const RESOURCE_URI_INVENTORY = 'mikrotik://fleet/inventory';
export const RESOURCE_URI_TOPOLOGY = 'mikrotik://fleet/topology/l2';
export const RESOURCE_URI_UI_TOPOLOGY = 'mikrotik://ui/topology-l2';
export const RESOURCE_URI_UI_CIS_SCORECARD = 'mikrotik://ui/cis-scorecard';

const SCORECARD_CONCURRENCY = 5;

export const MIKROTIK_RESOURCES: readonly Resource[] = Object.freeze([
  {
    uri: RESOURCE_URI_SKILL,
    name: 'mikrotik-noc-operator-skill',
    description:
      'Embedded RouterOS v7 NOC operator runbook (SKILL.md) covering all 29 tools, 10 SOPs, and Safe Mode 60s.',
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
  {
    uri: RESOURCE_URI_UI_TOPOLOGY,
    name: 'mikrotik-ui-l2-topology',
    description:
      'Sanitized anti-XSS HTML/SVG interactive L2 topology widget across visible MikroTik routers.',
    mimeType: 'text/html',
  },
  {
    uri: RESOURCE_URI_UI_CIS_SCORECARD,
    name: 'mikrotik-ui-cis-scorecard',
    description:
      'Sanitized anti-XSS HTML CIS compliance and TLS certificate scorecard widget across visible routers.',
    mimeType: 'text/html',
  },
]);

export function readEmbeddedSkillMarkdown(): string {
  const skillPath = path.join(getPackageRootDir(), 'assets', 'SKILL.md');
  return fs.readFileSync(skillPath, 'utf8');
}

export function listMikrotikResources(): Resource[] {
  return [...MIKROTIK_RESOURCES];
}

function readInventoryResource(ctx: ToolRuntimeContext): ReadResourceResult {
  const summary = redactSecrets({
    source_mode: ctx.inventory.sourceMode,
    mutations_enabled: ctx.inventory.runtimeConfig.enableMutations,
    routers: ctx.statusCache.getPassiveSummary(ctx.inventory, ctx.principal, ctx.clients),
  });
  return {
    contents: [
      {
        uri: RESOURCE_URI_INVENTORY,
        mimeType: 'application/json',
        text: JSON.stringify(summary, null, 2),
      },
    ],
  };
}

async function readTopologyJsonResource(ctx: ToolRuntimeContext): Promise<ReadResourceResult> {
  const scopedInv = createScopedInventoryView(ctx.inventory, ctx.principal);
  const topo = redactSecrets(await getL2Topology(scopedInv, ctx.clients, { include_poe: true }));
  return {
    contents: [
      {
        uri: RESOURCE_URI_TOPOLOGY,
        mimeType: 'application/json',
        text: JSON.stringify(topo, null, 2),
      },
    ],
  };
}

async function readTopologyUiResource(ctx: ToolRuntimeContext): Promise<ReadResourceResult> {
  const scopedInv = createScopedInventoryView(ctx.inventory, ctx.principal);
  const topo = await getL2Topology(scopedInv, ctx.clients, { include_poe: true });
  return {
    contents: [
      {
        uri: RESOURCE_URI_UI_TOPOLOGY,
        mimeType: 'text/html',
        text: renderL2TopologyWidgetHtml(topo),
      },
    ],
  };
}

async function auditRouterForScorecard(
  ctx: ToolRuntimeContext,
  router: RouterMetadata
): Promise<CisScorecardRouterEntry> {
  try {
    const client = ctx.clients.getClient(router.router_id);
    const [report, certificates] = await Promise.all([
      runCisAudit(client, 'all'),
      getBestEffortCertificatesSummary(client, router.router_id),
    ]);
    return {
      router_id: router.router_id,
      name: router.name,
      status: 'online',
      report,
      certificates,
    };
  } catch (err) {
    return {
      router_id: router.router_id,
      name: router.name,
      status: 'offline',
      error: redactErrorMessage(err),
    };
  }
}

async function collectScorecardEntries(
  ctx: ToolRuntimeContext
): Promise<readonly CisScorecardRouterEntry[]> {
  const routers = ctx.inventory.filterVisibleRouters(ctx.principal);
  const entries: CisScorecardRouterEntry[] = [];
  for (let i = 0; i < routers.length; i += SCORECARD_CONCURRENCY) {
    const batch = routers.slice(i, i + SCORECARD_CONCURRENCY);
    const settled = await Promise.all(batch.map((r) => auditRouterForScorecard(ctx, r)));
    entries.push(...settled);
  }
  return entries;
}

async function readCisScorecardUiResource(ctx: ToolRuntimeContext): Promise<ReadResourceResult> {
  if (!principalHasScope(ctx.principal, 'mikrotik:audit')) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Principal '${ctx.principal?.principalId ?? 'unknown'}' lacks required scope 'mikrotik:audit' for CIS scorecard resource.`
    );
  }
  const entries = await collectScorecardEntries(ctx);
  return {
    contents: [
      {
        uri: RESOURCE_URI_UI_CIS_SCORECARD,
        mimeType: 'text/html',
        text: renderCisScorecardWidgetHtml(entries),
      },
    ],
  };
}

const RESOURCE_HANDLERS: Readonly<
  Record<string, (ctx: ToolRuntimeContext) => ReadResourceResult | Promise<ReadResourceResult>>
> = Object.freeze({
  [RESOURCE_URI_SKILL]: () => ({
    contents: [
      { uri: RESOURCE_URI_SKILL, mimeType: 'text/markdown', text: readEmbeddedSkillMarkdown() },
    ],
  }),
  [RESOURCE_URI_INVENTORY]: readInventoryResource,
  [RESOURCE_URI_TOPOLOGY]: readTopologyJsonResource,
  [RESOURCE_URI_UI_TOPOLOGY]: readTopologyUiResource,
  [RESOURCE_URI_UI_CIS_SCORECARD]: readCisScorecardUiResource,
});

export async function readMikrotikResource(
  ctx: ToolRuntimeContext,
  uri: string
): Promise<ReadResourceResult> {
  const handler = RESOURCE_HANDLERS[uri];
  if (!handler) {
    throw new McpError(ErrorCode.InvalidParams, `Unknown resource URI '${uri}'.`);
  }
  return await handler(ctx);
}
