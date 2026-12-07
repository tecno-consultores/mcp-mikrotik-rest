// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { CIS_METADATA_ALLOWLIST, runCisAudit } from '../../services/cisAudit.js';
import { diffRouterConfig } from '../../services/configDiff.js';
import { checkFleetCves } from '../../services/cveMatcher.js';
import { getRouterTriageSnapshot } from '../../services/diagnostics.js';
import { getMikrotikDocTopic, searchMikrotikDocs } from '../../services/docsGrounding.js';
import {
  ROUTER_ID_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec } from './types.js';

const CIS_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    profile: z.enum(['all', 'base', 'isp', 'corp']).optional(),
  })
  .strict();

const CVE_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA.optional(),
    offline_only: STRICT_BOOL.optional(),
  })
  .strict();

const TRIAGE_SCHEMA = z.object({ router_id: ROUTER_ID_SCHEMA }).strict();

const DIFF_SCHEMA = z
  .object({
    router_id: ROUTER_ID_SCHEMA,
    baseline_file_path: strictNonEmptyString(512).optional(),
    compare_with_golden: STRICT_BOOL.optional(),
    source: z.enum(['rest_snapshot', 'export_file']).optional(),
  })
  .strict();

const SEARCH_DOCS_SCHEMA = z
  .object({
    query: strictNonEmptyString(256),
    category: strictNonEmptyString(64).optional(),
    max_results: strictIntRange(1, 10).optional(),
  })
  .strict();

const GET_DOC_SCHEMA = z
  .object({
    doc_path_or_url: strictNonEmptyString(512),
    max_characters: strictIntRange(256, 32_000).optional(),
  })
  .strict();

export const SECURITY_AND_DOCS_TOOLS: readonly RegisteredToolSpec[] = [
  {
    name: 'mikrotik_run_cis_audit',
    category: 'readonly',
    definition: {
      name: 'mikrotik_run_cis_audit',
      description:
        'Execute the canonical 36-directive RouterOS v7 CIS Benchmark audit (16 Base + 10 ISP + 10 CORP, fail-closed, CHR auto-exemption on CIS-1.13).',
      annotations: TOOL_ANNOTATIONS.mikrotik_run_cis_audit!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          profile: { type: 'string', enum: ['all', 'base', 'isp', 'corp'] },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(CIS_SCHEMA, rawArgs);
      const report = await runCisAudit(ctx.clients.getClient(args.router_id), args.profile);
      return toDualToolResult(report as unknown as Record<string, unknown>, {
        allowlistKeys: CIS_METADATA_ALLOWLIST,
      });
    },
  },
  {
    name: 'mikrotik_check_fleet_cves',
    category: 'readonly',
    definition: {
      name: 'mikrotik_check_fleet_cves',
      description:
        'Check RouterOS v7 fleet versions against NIST NVD v2.0 (CVSS v4.0->v2.0 priority, 24h cache) and bundled offline RouterOS v7 critical CVE seed catalog.',
      annotations: TOOL_ANNOTATIONS.mikrotik_check_fleet_cves!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          router_id: { type: 'string' },
          offline_only: { type: 'boolean' },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(CVE_SCHEMA, rawArgs);
      const opts = stripUndefinedKeys({ ...args, fetchFn: ctx.externalFetchFn });
      const data = await checkFleetCves(ctx.inventory, ctx.clients, ctx.cveCache, opts);
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_router_triage_snapshot',
    category: 'readonly',
    definition: {
      name: 'mikrotik_router_triage_snapshot',
      description:
        'Single-call composite NOC snapshot combining health/CPU, L1 anomalies, BGP/OSPF/BFD summary, Conntrack, QoS drops, and critical logs.',
      annotations: TOOL_ANNOTATIONS.mikrotik_router_triage_snapshot!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: { router_id: { type: 'string' } },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(TRIAGE_SCHEMA, rawArgs);
      const data = await getRouterTriageSnapshot(ctx.clients.getClient(args.router_id));
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_diff_config',
    category: 'readonly',
    definition: {
      name: 'mikrotik_diff_config',
      description:
        'Dual-mode configuration drift diff: pure read-only REST declarative snapshot by default, or double-lock gated export_file with 4 KiB truncation warning.',
      annotations: TOOL_ANNOTATIONS.mikrotik_diff_config!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['router_id'],
        properties: {
          router_id: { type: 'string' },
          baseline_file_path: { type: 'string' },
          compare_with_golden: { type: 'boolean' },
          source: { type: 'string', enum: ['rest_snapshot', 'export_file'] },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(DIFF_SCHEMA, rawArgs);
      const data = await diffRouterConfig(
        ctx.inventory,
        ctx.clients.getClient(router_id),
        stripUndefinedKeys(rest)
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_search_docs',
    category: 'readonly',
    definition: {
      name: 'mikrotik_search_docs',
      description:
        'Search official MikroTik RouterOS v7 documentation (manual.mikrotik.com/llms.txt with 24h cache and canonical offline index fallback).',
      annotations: TOOL_ANNOTATIONS.mikrotik_search_docs!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['query'],
        properties: {
          query: { type: 'string' },
          category: { type: 'string' },
          max_results: { type: 'integer', minimum: 1, maximum: 10 },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(SEARCH_DOCS_SCHEMA, rawArgs);
      const data = await searchMikrotikDocs(
        ctx.docsCache,
        stripUndefinedKeys(args) as unknown as Parameters<typeof searchMikrotikDocs>[1],
        ctx.externalFetchFn
      );
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_get_doc_topic',
    category: 'readonly',
    definition: {
      name: 'mikrotik_get_doc_topic',
      description:
        'Fetch an official MikroTik RouterOS v7 documentation topic strictly from https://manual.mikrotik.com/docs/... with anti-SSRF protection.',
      annotations: TOOL_ANNOTATIONS.mikrotik_get_doc_topic!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['doc_path_or_url'],
        properties: {
          doc_path_or_url: { type: 'string' },
          max_characters: { type: 'integer', minimum: 256, maximum: 32000 },
        },
      },
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(GET_DOC_SCHEMA, rawArgs);
      const data = await getMikrotikDocTopic(
        stripUndefinedKeys(args) as unknown as Parameters<typeof getMikrotikDocTopic>[0],
        ctx.externalFetchFn
      );
      return toDualToolResult(data);
    },
  },
];
