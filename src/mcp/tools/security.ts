// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import type { MikrotikRestClient } from '../../mikrotik/client.js';
import { principalHasScope } from '../../security/rbac.js';
import {
  auditRouterCertificates,
  type CertificateLifecycleFinding,
} from '../../services/certLifecycle.js';
import { CIS_METADATA_ALLOWLIST, runCisAudit } from '../../services/cisAudit.js';
import {
  ComplianceExportError,
  exportFleetCompliance,
  type ComplianceCertificateFinding,
  type ExportFleetComplianceOptions,
} from '../../services/complianceExport.js';
import { diffRouterConfig, type DiffConfigParams } from '../../services/configDiff.js';
import { checkFleetCves } from '../../services/cveMatcher.js';
import { getRouterTriageSnapshot } from '../../services/diagnostics.js';
import { getMikrotikDocTopic, searchMikrotikDocs } from '../../services/docsGrounding.js';
import { TOOL_OUTPUT_SCHEMAS } from '../outputSchemas.js';
import {
  ROUTER_ID_SCHEMA,
  STRICT_BOOL,
  parseStrictToolArgs,
  strictIntRange,
  strictNonEmptyString,
  stripUndefinedKeys,
  toDualToolResult,
} from '../schemas.js';
import { createScopedInventoryView, getAuthorizedRouterClient } from '../toolProfiles.js';
import { TOOL_ANNOTATIONS } from './annotations.js';
import type { RegisteredToolSpec, ToolRuntimeContext } from './types.js';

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
    expected_baseline_sha256: strictNonEmptyString(128).optional(),
    save_golden_snapshot: STRICT_BOOL.optional(),
    write_sha256_sidecar: STRICT_BOOL.optional(),
    allow_partial_snapshot: STRICT_BOOL.optional(),
    force_overwrite_signed: STRICT_BOOL.optional(),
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

const EXPORT_COMPLIANCE_SCHEMA = z
  .object({
    format: z.enum(['sarif', 'rosgrid-bundle']).optional(),
    router_id: ROUTER_ID_SCHEMA.optional(),
    cis_profile: z.enum(['all', 'base', 'isp', 'corp']).optional(),
    include_cve: STRICT_BOOL.optional(),
    offline_cve_only: STRICT_BOOL.optional(),
    output_file: strictNonEmptyString(512).optional(),
  })
  .strict();

function toComplianceCertFinding(
  routerId: string,
  finding: CertificateLifecycleFinding
): ComplianceCertificateFinding {
  return {
    router_id: routerId,
    name: finding.name,
    severity: finding.severity,
    reasons: finding.reasons,
    ...(finding.common_name !== null ? { common_name: finding.common_name } : {}),
    days_remaining: finding.days_until_expiry,
    usage: finding.usage,
    key_size: finding.key_size_bits,
    expired: finding.expired,
    revoked: finding.revoked,
  };
}

export async function auditCertificatesForCompliance(
  client: MikrotikRestClient,
  routerId: string
): Promise<readonly ComplianceCertificateFinding[]> {
  const report = await auditRouterCertificates(client, routerId);
  return report.findings.map((finding) => toComplianceCertFinding(routerId, finding));
}

function assertMutateScope(ctx: ToolRuntimeContext, actionLabel: string): void {
  if (!principalHasScope(ctx.principal, 'mikrotik:mutate')) {
    const id = ctx.principal?.principalId ?? 'unknown';
    throw new McpError(
      ErrorCode.InvalidRequest,
      `Principal '${id}' lacks required scope 'mikrotik:mutate' for ${actionLabel}.`
    );
  }
}

function assertDiskWriteAuthorized(ctx: ToolRuntimeContext, actionLabel: string): void {
  const cfg = ctx.inventory.runtimeConfig;
  if (!cfg.enableMutations || cfg.readOnlyMode) {
    throw new McpError(
      ErrorCode.InvalidRequest,
      `WRITE_GATE_DENIED: ${actionLabel} requires MIKROTIK_ENABLE_MUTATIONS=true and non-read-only mode.`
    );
  }
  assertMutateScope(ctx, actionLabel);
}

function assertDiffMutationGates(
  ctx: ToolRuntimeContext,
  args: {
    readonly source?: string | undefined;
    readonly save_golden_snapshot?: boolean | undefined;
  }
): void {
  if (args.save_golden_snapshot === true) {
    assertDiskWriteAuthorized(ctx, 'mikrotik_diff_config(save_golden_snapshot=true)');
  }
  if (args.source === 'export_file') {
    assertMutateScope(ctx, "source='export_file'");
  }
}

function resolveComplianceOutputBaseDir(
  ctx: ToolRuntimeContext,
  outputFile: string | undefined
): string | undefined {
  if (outputFile === undefined) {
    return undefined;
  }
  assertDiskWriteAuthorized(ctx, 'mikrotik_export_compliance_sarif(output_file)');
  const baselinesDir = ctx.inventory.runtimeConfig.baselinesDir;
  if (!baselinesDir) {
    throw new ComplianceExportError(
      'EXPORT_DIR_NOT_CONFIGURED',
      'MIKROTIK_BASELINES_DIR must be configured before writing output_file from MCP.'
    );
  }
  return baselinesDir;
}

function buildDiffParams(ctx: ToolRuntimeContext, rest: Record<string, unknown>): DiffConfigParams {
  const pubkey = ctx.inventory.runtimeConfig.baselinePubkeyPath;
  return {
    ...(stripUndefinedKeys(rest) as DiffConfigParams),
    ...(pubkey !== undefined ? { baselinePubkeyPath: pubkey } : {}),
  };
}

function buildComplianceRuntimeRefs(
  ctx: ToolRuntimeContext
): Partial<ExportFleetComplianceOptions> {
  return {
    ...(ctx.principal ? { principal: ctx.principal } : {}),
    ...(ctx.externalFetchFn ? { nvd_fetch_fn: ctx.externalFetchFn } : {}),
  };
}

function buildComplianceExportOptions(
  ctx: ToolRuntimeContext,
  args: z.infer<typeof EXPORT_COMPLIANCE_SCHEMA>
): ExportFleetComplianceOptions {
  const { format, output_file, ...rest } = args;
  const outputBaseDir = resolveComplianceOutputBaseDir(ctx, output_file);
  return {
    ...(stripUndefinedKeys(rest) as Partial<ExportFleetComplianceOptions>),
    format: format ?? 'sarif',
    cve_cache: ctx.cveCache,
    auditCertificates: auditCertificatesForCompliance,
    ...(output_file !== undefined ? { output_path: output_file } : {}),
    ...(outputBaseDir !== undefined ? { output_base_dir: outputBaseDir } : {}),
    ...buildComplianceRuntimeRefs(ctx),
  };
}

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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_run_cis_audit!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(CIS_SCHEMA, rawArgs);
      const report = await runCisAudit(
        getAuthorizedRouterClient(ctx, args.router_id),
        args.profile
      );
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_check_fleet_cves!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(CVE_SCHEMA, rawArgs);
      if (args.router_id !== undefined) {
        ctx.inventory.assertRouterVisible(args.router_id, ctx.principal);
      }
      const scopedInv = createScopedInventoryView(ctx.inventory, ctx.principal);
      const opts = stripUndefinedKeys({ ...args, fetchFn: ctx.externalFetchFn });
      const data = await checkFleetCves(scopedInv, ctx.clients, ctx.cveCache, opts);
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_router_triage_snapshot!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(TRIAGE_SCHEMA, rawArgs);
      const data = await getRouterTriageSnapshot(getAuthorizedRouterClient(ctx, args.router_id));
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_diff_config',
    category: 'readonly',
    definition: {
      name: 'mikrotik_diff_config',
      description:
        'Dual-mode configuration drift diff with SHA-256 and optional Ed25519 baseline verification, plus local 0600 golden snapshot capture.',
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
          expected_baseline_sha256: { type: 'string' },
          save_golden_snapshot: { type: 'boolean' },
          write_sha256_sidecar: { type: 'boolean' },
          allow_partial_snapshot: { type: 'boolean' },
          force_overwrite_signed: { type: 'boolean' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_diff_config!,
    },
    handler: async (ctx, rawArgs) => {
      const { router_id, ...rest } = parseStrictToolArgs(DIFF_SCHEMA, rawArgs);
      assertDiffMutationGates(ctx, rest);
      const client = getAuthorizedRouterClient(ctx, router_id);
      const data = await diffRouterConfig(ctx.inventory, client, buildDiffParams(ctx, rest));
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_search_docs!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(SEARCH_DOCS_SCHEMA, rawArgs);
      const searchParams = stripUndefinedKeys({
        ...args,
        ...(ctx.inventory.runtimeConfig.offline ? { offline: true } : {}),
      }) as unknown as Parameters<typeof searchMikrotikDocs>[1];
      const data = await searchMikrotikDocs(ctx.docsCache, searchParams, ctx.externalFetchFn);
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
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_get_doc_topic!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(GET_DOC_SCHEMA, rawArgs);
      const topicParams = stripUndefinedKeys({
        ...args,
        ...(ctx.inventory.runtimeConfig.offline ? { offline: true } : {}),
      }) as unknown as Parameters<typeof getMikrotikDocTopic>[0];
      const data = await getMikrotikDocTopic(topicParams, ctx.externalFetchFn);
      return toDualToolResult(data);
    },
  },
  {
    name: 'mikrotik_export_compliance_sarif',
    category: 'readonly',
    definition: {
      name: 'mikrotik_export_compliance_sarif',
      description:
        'Export consolidated fleet compliance (CIS 36 + NIST NVD CVE + TLS /certificate) as SARIF 2.1.0 or RoSGrid Federation Bundle with optional local 0600 output file and zero external push.',
      annotations: TOOL_ANNOTATIONS.mikrotik_export_compliance_sarif!,
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          format: { type: 'string', enum: ['sarif', 'rosgrid-bundle'] },
          router_id: { type: 'string' },
          cis_profile: { type: 'string', enum: ['all', 'base', 'isp', 'corp'] },
          include_cve: { type: 'boolean' },
          offline_cve_only: { type: 'boolean' },
          output_file: { type: 'string' },
        },
      },
      outputSchema: TOOL_OUTPUT_SCHEMAS.mikrotik_export_compliance_sarif!,
    },
    handler: async (ctx, rawArgs) => {
      const args = parseStrictToolArgs(EXPORT_COMPLIANCE_SCHEMA, rawArgs);
      const result = await exportFleetCompliance(
        ctx.inventory,
        ctx.clients,
        buildComplianceExportOptions(ctx, args)
      );
      return toDualToolResult(
        {
          format: result.format,
          schema_version: result.schema_version,
          generated_at: result.generated_at,
          sha256_digest: result.sha256_digest,
          routers_evaluated: result.routers_evaluated,
          findings_count: result.findings_count,
          summary: result.summary,
          document: result.document,
          ...(result.written_path !== undefined ? { written_path: result.written_path } : {}),
        },
        { allowlistKeys: CIS_METADATA_ALLOWLIST }
      );
    },
  },
];
