// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry, MikrotikRestClient } from '../mikrotik/client.js';
import { ConsoleSchemaInspector } from '../mikrotik/consoleInspect.js';
import {
  SafeModeError,
  assertValidSafemodeSeconds,
  assertValidVerifyPingTarget,
  executeMultiStepSafeMode,
  executeSafeModeMutation,
  prepareMultiStepRollbackPlan,
  prepareRollbackPlan,
  validateMutationTarget,
  type BuiltMultiStepRollbackPlan,
  type BuiltRollbackPlan,
  type MultiStepExecutionStep,
  type MutationHttpMethod,
  type SafeModeStepInput,
} from '../mikrotik/safeMode.js';
import type { ApprovalMode, AuthMethod, OperatorRole, ScopedPrincipal } from '../security/rbac.js';
import { redactErrorMessage, redactSecrets } from '../security/redactor.js';
import { compileChangeBlueprint, type BlueprintName } from './changeBlueprints.js';
import { runCisAudit, type CisAuditReport } from './cis/evaluator.js';
import {
  buildCisRemediationSteps,
  type CisRemediationOptions,
  type CisRemediationPlanResult,
} from './cis/remediation.js';
import type { CisProfile } from './cis/types.js';
import { WriteGateDeniedError } from './topology.js';

const PROPOSAL_TTL_MS = 5 * 60 * 1000;
const MAX_ACTIVE_PROPOSALS = 100;
const MAX_PROPOSALS_PER_PRINCIPAL = 25;
const ROUTEROS_ID_RE = /^\*[0-9A-Fa-f]+$/;

export type PlanMode = 'single_step' | 'multi_step' | 'blueprint';

export interface MutationActorMetadata {
  readonly principal_id: string;
  readonly role?: OperatorRole;
  readonly auth_method?: AuthMethod;
}

export interface PlanSnakeStepInput {
  readonly ros_path: string;
  readonly http_method: MutationHttpMethod;
  readonly payload: Record<string, unknown>;
}

export type PlanNetworkChangeStepInput = PlanSnakeStepInput | SafeModeStepInput;

export interface BlueprintPlanInput {
  readonly name: string;
  readonly params: Record<string, unknown>;
}

export interface PlanSchemaValidationSummary {
  readonly valid: boolean;
  readonly unknown_keys: readonly string[];
  readonly suggestions: readonly string[];
  readonly warnings: readonly string[];
}

export interface PlanNetworkChangeParams {
  readonly router_id: string;
  readonly ros_path?: string;
  readonly http_method?: MutationHttpMethod;
  readonly payload?: Record<string, unknown>;
  readonly steps?: readonly PlanNetworkChangeStepInput[];
  readonly blueprint?: BlueprintPlanInput;
  readonly justification: string;
  readonly verify_ping_target?: string;
  readonly routeros_version?: string;
  readonly strict_schema_validation?: boolean;
  readonly actor?: MutationActorMetadata;
  readonly principal?: ScopedPrincipal;
}

export interface ApprovalProposalSummary {
  readonly proposal_id: string;
  readonly router_id: string;
  readonly plan_mode: PlanMode;
  readonly justification: string;
  readonly safemode_seconds: number;
  readonly steps_count: number;
  readonly rest_paths: readonly string[];
  readonly rollback_script_preview: string;
  readonly blueprint?: BlueprintName;
  readonly verify_ping_target?: string;
  readonly actor?: MutationActorMetadata;
}

export type HumanApprovalRejectionCode =
  | 'ELICITATION_DECLINED'
  | 'ELICITATION_CANCELED'
  | 'ELICITATION_UNAVAILABLE_ON_TRANSPORT'
  | 'ELICITATION_TRANSPORT_ERROR';

export interface HumanApprovalDecision {
  readonly approved: boolean;
  readonly code?: HumanApprovalRejectionCode;
  readonly reason?: string;
  readonly operatorNote?: string;
}

export type HumanApprovalCallback = (
  proposal: ApprovalProposalSummary
) => Promise<HumanApprovalDecision>;

export interface ApplyPlannedChangeParams {
  readonly proposal_id: string;
  readonly confirmation_code: string;
  readonly safemode_seconds?: number;
  readonly dry_run?: boolean;
  readonly approvalMode?: ApprovalMode;
  readonly requestHumanApproval?: HumanApprovalCallback;
  readonly actor?: MutationActorMetadata;
  readonly principal?: ScopedPrincipal;
}

export interface ReconnectPppoeParams {
  readonly router_id: string;
  readonly pppoe_username: string;
  readonly reason: string;
  readonly confirm?: boolean;
  readonly approvalMode?: ApprovalMode;
  readonly requestHumanApproval?: HumanApprovalCallback;
  readonly actor?: MutationActorMetadata;
  readonly principal?: ScopedPrincipal;
}

export interface PlanCisRemediationOptions {
  readonly profile?: CisProfile;
  readonly audit_report?: CisAuditReport;
  readonly routeros_version?: string;
  readonly control_ids?: readonly string[];
  readonly max_steps?: number;
  readonly management_cidr?: string;
  readonly mgmt_interface_list?: string;
  readonly ntp_servers?: readonly string[];
  readonly syslog_server?: string;
  readonly syslog_port?: number;
  readonly justification?: string;
  readonly verify_ping_target?: string;
  readonly strict_schema_validation?: boolean;
  readonly actor?: MutationActorMetadata;
  readonly principal?: ScopedPrincipal;
}

export interface MutationPlannerOptions {
  readonly schemaInspector?: ConsoleSchemaInspector;
  readonly approvalMode?: ApprovalMode;
}

interface StoredBaseProposal {
  readonly proposalId: string;
  readonly confirmationCode: string;
  readonly shortId: string;
  readonly routerId: string;
  readonly justification: string;
  readonly expiresAtMs: number;
  readonly verifyPingTarget?: string;
  readonly plannedBy?: MutationActorMetadata;
}

interface StoredSingleProposal extends StoredBaseProposal {
  readonly planMode: 'single_step';
  readonly httpMethod: MutationHttpMethod;
  readonly plan: BuiltRollbackPlan;
}

interface StoredMultiProposal extends StoredBaseProposal {
  readonly planMode: 'multi_step' | 'blueprint';
  readonly blueprint?: BlueprintName;
  readonly steps: readonly MultiStepExecutionStep[];
  readonly combinedRollbackScript: string;
}

type StoredProposal = StoredSingleProposal | StoredMultiProposal;

interface ProposalMeta {
  readonly proposalId: string;
  readonly confirmationCode: string;
  readonly shortId: string;
  readonly expiresAtMs: number;
  readonly actor?: MutationActorMetadata;
}

interface ResolvedBatchSteps {
  readonly steps: readonly SafeModeStepInput[];
  readonly blueprint?: BlueprintName;
  readonly blueprintSummary?: string;
  readonly routerosVersion?: string;
}

type ApprovalMethodUsed = 'elicitation+confirmation_code' | 'confirmation_code';

function pickDefined(entries: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(entries)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function resolveActorMetadata(
  principal?: ScopedPrincipal,
  actor?: MutationActorMetadata
): MutationActorMetadata | undefined {
  if (principal !== undefined) {
    return {
      principal_id: principal.principalId,
      role: principal.role,
      auth_method: principal.authMethod,
    };
  }
  return actor;
}

function normalizeStepInput(step: PlanNetworkChangeStepInput): SafeModeStepInput {
  if ('ros_path' in step) {
    return {
      rosPath: step.ros_path,
      httpMethod: step.http_method,
      payload: step.payload,
    };
  }
  return step;
}

function countSpecifiedPlanModes(params: PlanNetworkChangeParams): number {
  let count = 0;
  if (params.ros_path !== undefined) {
    count += 1;
  }
  if (params.steps !== undefined) {
    count += 1;
  }
  if (params.blueprint !== undefined) {
    count += 1;
  }
  return count;
}

function detectPlanMode(params: PlanNetworkChangeParams): PlanMode {
  const count = countSpecifiedPlanModes(params);
  if (count !== 1) {
    throw new SafeModeError(
      'INVALID_PLAN_MODE',
      'Specify exactly one planning mode: classic (ros_path/http_method/payload), multi-step (steps), or blueprint.'
    );
  }
  if (params.blueprint !== undefined) {
    return 'blueprint';
  }
  return params.steps !== undefined ? 'multi_step' : 'single_step';
}

function assertSingleStepFields(params: PlanNetworkChangeParams): {
  readonly rosPath: string;
  readonly httpMethod: MutationHttpMethod;
  readonly payload: Record<string, unknown>;
} {
  if (
    params.ros_path === undefined ||
    params.http_method === undefined ||
    params.payload === undefined
  ) {
    throw new SafeModeError(
      'INVALID_PLAN_MODE',
      'Classic single-step planning requires ros_path, http_method, and payload.'
    );
  }
  return {
    rosPath: params.ros_path,
    httpMethod: params.http_method,
    payload: params.payload,
  };
}

interface SingleSchemaStepOutcome {
  readonly unknownKeys: readonly string[];
  readonly suggestions: readonly string[];
  readonly warning?: string;
}

async function validateSinglePlanSchema(
  inspector: ConsoleSchemaInspector,
  client: MikrotikRestClient,
  plan: BuiltRollbackPlan,
  routerosVersion?: string
): Promise<SingleSchemaStepOutcome> {
  if (plan.target.effectiveOp === 'delete') {
    return { unknownKeys: [], suggestions: [] };
  }
  try {
    const res = await inspector.validateMutationPayload(
      client,
      plan.target.menuPath,
      plan.effectivePayload,
      routerosVersion
    );
    return {
      unknownKeys: res.unknownKeys,
      suggestions: res.suggestions,
      ...(res.warning !== undefined ? { warning: res.warning } : {}),
    };
  } catch (err) {
    return {
      unknownKeys: [],
      suggestions: [],
      warning: `Pre-flight schema inspection degraded: ${redactErrorMessage(err)}`,
    };
  }
}

function mergeSchemaValidationSets(
  acc: {
    readonly unknownKeys: Set<string>;
    readonly suggestions: Set<string>;
    readonly warnings: Set<string>;
  },
  stepRes: SingleSchemaStepOutcome
): void {
  for (const key of stepRes.unknownKeys) {
    acc.unknownKeys.add(key);
  }
  for (const sug of stepRes.suggestions) {
    acc.suggestions.add(sug);
  }
  if (stepRes.warning !== undefined) {
    acc.warnings.add(stepRes.warning);
  }
}

async function validateStepsSchema(
  inspector: ConsoleSchemaInspector,
  client: MikrotikRestClient,
  plans: readonly BuiltRollbackPlan[],
  routerosVersion?: string
): Promise<PlanSchemaValidationSummary> {
  const acc = {
    unknownKeys: new Set<string>(),
    suggestions: new Set<string>(),
    warnings: new Set<string>(),
  };
  for (const plan of plans) {
    const res = await validateSinglePlanSchema(inspector, client, plan, routerosVersion);
    mergeSchemaValidationSets(acc, res);
  }
  const unknownKeys = Array.from(acc.unknownKeys);
  return {
    valid: unknownKeys.length === 0,
    unknown_keys: unknownKeys,
    suggestions: Array.from(acc.suggestions),
    warnings: Array.from(acc.warnings),
  };
}

function enforceStrictSchemaIfRequested(
  strict: boolean | undefined,
  summary: PlanSchemaValidationSummary
): void {
  if (strict === true && !summary.valid) {
    throw new SafeModeError(
      'SCHEMA_VALIDATION_FAILED',
      `Unknown RouterOS payload attribute(s): ${summary.unknown_keys.join(', ')}.`,
      { unknown_keys: summary.unknown_keys, suggestions: summary.suggestions }
    );
  }
}

function buildStepPreview(step: MultiStepExecutionStep, index: number): Record<string, unknown> {
  return {
    step_index: index + 1,
    http_method: step.httpMethod,
    rest_path: step.plan.target.restPath,
    before_state: redactSecrets(step.plan.beforeState),
    planned_payload: redactSecrets(step.plan.effectivePayload),
    rollback_script_preview: redactSecrets(step.plan.rollbackScript),
    ...pickDefined({ place_before_id: step.plan.placeBeforeId }),
  };
}

function extractApprovalShape(entry: StoredProposal): {
  readonly stepsCount: number;
  readonly restPaths: readonly string[];
  readonly rollbackRaw: string;
  readonly blueprint?: BlueprintName;
} {
  if (entry.planMode === 'single_step') {
    return {
      stepsCount: 1,
      restPaths: [entry.plan.target.restPath],
      rollbackRaw: entry.plan.rollbackScript,
    };
  }
  return {
    stepsCount: entry.steps.length,
    restPaths: entry.steps.map((s) => s.plan.target.restPath),
    rollbackRaw: entry.combinedRollbackScript,
    ...(entry.blueprint !== undefined ? { blueprint: entry.blueprint } : {}),
  };
}

function buildApprovalSummary(
  entry: StoredProposal,
  safemodeSeconds: number
): ApprovalProposalSummary {
  const shape = extractApprovalShape(entry);
  const ping = entry.verifyPingTarget;
  return {
    proposal_id: entry.proposalId,
    router_id: entry.routerId,
    plan_mode: entry.planMode,
    justification: entry.justification,
    safemode_seconds: safemodeSeconds,
    steps_count: shape.stepsCount,
    rest_paths: shape.restPaths,
    rollback_script_preview: redactSecrets(shape.rollbackRaw),
    ...(shape.blueprint !== undefined ? { blueprint: shape.blueprint } : {}),
    ...(ping !== undefined ? { verify_ping_target: ping } : {}),
    ...(entry.plannedBy !== undefined ? { actor: entry.plannedBy } : {}),
  };
}

interface ApprovalOutcome {
  readonly approvalMethod: ApprovalMethodUsed;
  readonly operatorNote?: string;
}

function normalizeOptionalOperatorNote(note: string | undefined): string | undefined {
  if (typeof note !== 'string') {
    return undefined;
  }
  const trimmed = note.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

const ELICITATION_HEADLESS_HINT =
  'If your stdio MCP client does not render interactive elicitation modals (e.g., headless/daemon CLI), configure MIKROTIK_APPROVAL_MODE=code-only (or run `mcp-mikrotik-rest mcp-config --approval-mode code-only` and check `mcp-mikrotik-rest doctor`).';

const APPROVAL_REJECTION_TEMPLATES: Readonly<
  Record<HumanApprovalRejectionCode, { readonly prefix: string; readonly includeHint: boolean }>
> = Object.freeze({
  ELICITATION_DECLINED: {
    prefix: 'Human operator declined planned change',
    includeHint: false,
  },
  ELICITATION_CANCELED: {
    prefix: 'Human approval elicitation canceled for planned change',
    includeHint: true,
  },
  ELICITATION_UNAVAILABLE_ON_TRANSPORT: {
    prefix: 'Interactive elicitation is unavailable for planned change',
    includeHint: true,
  },
  ELICITATION_TRANSPORT_ERROR: {
    prefix: 'Interactive elicitation failed on transport for planned change',
    includeHint: true,
  },
});

function buildApprovalRejectionMessage(
  code: HumanApprovalRejectionCode,
  proposalId: string,
  reason: string | undefined
): string {
  const tpl = APPROVAL_REJECTION_TEMPLATES[code];
  const suffix = reason ? `: ${redactErrorMessage(reason)}` : '.';
  const base = `${tpl.prefix} '${proposalId}'${suffix}`;
  return tpl.includeHint ? `${base} ${ELICITATION_HEADLESS_HINT}` : base;
}

async function runHumanApprovalCallback(
  callback: HumanApprovalCallback,
  summary: ApprovalProposalSummary
): Promise<string | undefined> {
  const decision = await callback(summary);
  if (!decision.approved) {
    const code = decision.code ?? 'ELICITATION_DECLINED';
    throw new SafeModeError(
      code,
      buildApprovalRejectionMessage(code, summary.proposal_id, decision.reason)
    );
  }
  return normalizeOptionalOperatorNote(decision.operatorNote);
}

async function enforceApprovalPolicy(
  mode: ApprovalMode,
  callback: HumanApprovalCallback | undefined,
  summary: ApprovalProposalSummary
): Promise<ApprovalOutcome> {
  if (mode === 'code-only') {
    return { approvalMethod: 'confirmation_code' };
  }
  if (callback === undefined) {
    if (mode === 'elicitation-required') {
      throw new SafeModeError(
        'ELICITATION_UNAVAILABLE_ON_TRANSPORT',
        `Human-in-the-loop elicitation is required by MIKROTIK_APPROVAL_MODE=elicitation-required, but this transport does not support interactive approval. ${ELICITATION_HEADLESS_HINT}`
      );
    }
    return { approvalMethod: 'confirmation_code' };
  }
  const operatorNote = await runHumanApprovalCallback(callback, summary);
  return {
    approvalMethod: 'elicitation+confirmation_code',
    ...(operatorNote !== undefined ? { operatorNote } : {}),
  };
}

function buildOptionalProposalMeta(entry: StoredProposal): Record<string, unknown> {
  return pickDefined({
    verify_ping_target: entry.verifyPingTarget,
    planned_by: entry.plannedBy,
  });
}

function buildDryRunResponse(
  entry: StoredProposal,
  safemodeSeconds: number
): Record<string, unknown> {
  const meta = buildOptionalProposalMeta(entry);
  if (entry.planMode === 'single_step') {
    return {
      status: 'DRY_RUN_PREVIEW',
      proposal_consumed: false,
      router_mutated: false,
      plan_mode: 'single_step',
      steps_count: 1,
      proposal_id: entry.proposalId,
      router_id: entry.routerId,
      http_method: entry.httpMethod,
      rest_path: entry.plan.target.restPath,
      safemode_seconds: safemodeSeconds,
      rollback_script_preview: redactSecrets(entry.plan.rollbackScript),
      ...meta,
    };
  }
  return {
    status: 'DRY_RUN_PREVIEW',
    proposal_consumed: false,
    router_mutated: false,
    proposal_id: entry.proposalId,
    router_id: entry.routerId,
    plan_mode: entry.planMode,
    ...pickDefined({ blueprint: entry.blueprint }),
    steps_count: entry.steps.length,
    safemode_seconds: safemodeSeconds,
    rollback_script_preview: redactSecrets(entry.combinedRollbackScript),
    ...meta,
  };
}

function buildCisVersionAndFilterOpts(
  options: PlanCisRemediationOptions
): Pick<CisRemediationOptions, 'routerosVersion' | 'controlIds' | 'maxSteps'> {
  const { routeros_version: ver, control_ids: ids, max_steps: max } = options;
  return {
    ...(ver !== undefined ? { routerosVersion: ver } : {}),
    ...(ids !== undefined ? { controlIds: ids } : {}),
    ...(max !== undefined ? { maxSteps: max } : {}),
  };
}

function buildCisSyslogOpts(
  options: PlanCisRemediationOptions
): Pick<CisRemediationOptions, 'syslogServer' | 'syslogPort'> {
  return {
    ...(options.syslog_server !== undefined ? { syslogServer: options.syslog_server } : {}),
    ...(options.syslog_port !== undefined ? { syslogPort: options.syslog_port } : {}),
  };
}

function buildCisNetworkOpts(
  options: PlanCisRemediationOptions
): Pick<
  CisRemediationOptions,
  'managementCidr' | 'mgmtInterfaceList' | 'ntpServers' | 'syslogServer' | 'syslogPort'
> {
  const { management_cidr: cidr, mgmt_interface_list: list, ntp_servers: ntp } = options;
  return {
    ...(cidr !== undefined ? { managementCidr: cidr } : {}),
    ...(list !== undefined ? { mgmtInterfaceList: list } : {}),
    ...(ntp !== undefined ? { ntpServers: ntp } : {}),
    ...buildCisSyslogOpts(options),
  };
}

function buildCisRemediationOptions(options: PlanCisRemediationOptions): CisRemediationOptions {
  return {
    ...buildCisVersionAndFilterOpts(options),
    ...buildCisNetworkOpts(options),
  };
}

function buildDefaultCisJustification(controlIds: readonly string[]): string {
  const unique = Array.from(new Set(controlIds));
  return `CIS auto-remediation batch (${unique.join(', ')})`;
}

function buildNoActionableCisResponse(
  routerId: string,
  auditReport: CisAuditReport,
  remediation: CisRemediationPlanResult,
  actor?: MutationActorMetadata
): Record<string, unknown> {
  return {
    status: 'NO_ACTIONABLE_STEPS',
    router_mutated: false,
    router_id: routerId,
    cis_profile: auditReport.profile,
    cis_score: auditReport.score,
    routeros_version: remediation.routeros_version,
    is_at_least_7_24: remediation.is_at_least_7_24,
    actionable_steps_count: 0,
    remediation_proposals: [],
    manual_only_directives: remediation.manual_only_directives,
    deferred_controls: remediation.deferred_controls,
    ...pickDefined({ actor }),
  };
}

function buildCisPlanSecurityFields(
  options: PlanCisRemediationOptions
): Pick<PlanNetworkChangeParams, 'verify_ping_target' | 'strict_schema_validation'> {
  const { verify_ping_target: ping, strict_schema_validation: strict } = options;
  return {
    ...(ping !== undefined ? { verify_ping_target: ping } : {}),
    ...(strict !== undefined ? { strict_schema_validation: strict } : {}),
  };
}

function buildCisPlanActorFields(
  options: PlanCisRemediationOptions
): Pick<PlanNetworkChangeParams, 'principal' | 'actor'> {
  return {
    ...(options.principal !== undefined ? { principal: options.principal } : {}),
    ...(options.actor !== undefined ? { actor: options.actor } : {}),
  };
}

function buildCisPlanParams(
  routerId: string,
  remediation: CisRemediationPlanResult,
  options: PlanCisRemediationOptions
): PlanNetworkChangeParams {
  const justification =
    options.justification ??
    buildDefaultCisJustification(remediation.proposals.map((p) => p.control_id));
  return {
    router_id: routerId,
    steps: remediation.steps,
    justification,
    routeros_version: remediation.routeros_version,
    ...buildCisPlanSecurityFields(options),
    ...buildCisPlanActorFields(options),
  };
}

function buildDisconnectResponse(
  params: ReconnectPppoeParams,
  sessionId: string,
  sessionsCount: number,
  extra: { readonly actor?: MutationActorMetadata; readonly approval?: ApprovalOutcome }
): Record<string, unknown> {
  return {
    status: 'DISCONNECTED',
    router_id: params.router_id,
    pppoe_username: params.pppoe_username,
    session_id: sessionId,
    reason: params.reason,
    disconnected: true,
    matching_sessions_count: sessionsCount,
    ...pickDefined({
      additional_sessions_present: sessionsCount > 1 ? true : undefined,
      actor: extra.actor,
      approval_method: extra.approval?.approvalMethod,
      operator_note: extra.approval?.operatorNote,
    }),
  };
}

function buildReconnectApprovalSummary(
  params: ReconnectPppoeParams,
  sessionId: string,
  actor?: MutationActorMetadata
): ApprovalProposalSummary {
  return {
    proposal_id: `pppoe-${sessionId}`,
    router_id: params.router_id,
    plan_mode: 'single_step',
    justification: params.reason,
    safemode_seconds: 0,
    steps_count: 1,
    rest_paths: [`ppp/active/${sessionId}`],
    rollback_script_preview: `# Disconnect active PPPoE session '${params.pppoe_username}' (${sessionId})`,
    ...(actor !== undefined ? { actor } : {}),
  };
}

function assertValidSessionRouterOsId(rawId: unknown): string {
  if (typeof rawId !== 'string' || !ROUTEROS_ID_RE.test(rawId)) {
    throw new SafeModeError(
      'INVALID_ITEM_ID',
      'Active PPPoE session returned invalid RouterOS .id.'
    );
  }
  return rawId;
}

function buildStoredBase(
  routerId: string,
  justification: string,
  meta: ProposalMeta,
  verifyPingTarget?: string
): StoredBaseProposal {
  return {
    proposalId: meta.proposalId,
    confirmationCode: meta.confirmationCode,
    shortId: meta.shortId,
    routerId,
    justification,
    expiresAtMs: meta.expiresAtMs,
    ...(verifyPingTarget !== undefined ? { verifyPingTarget } : {}),
    ...(meta.actor !== undefined ? { plannedBy: meta.actor } : {}),
  };
}

async function executeSingleStepSafeMode(
  client: MikrotikRestClient,
  entry: StoredSingleProposal,
  safemodeSeconds: number,
  actorMeta: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const result = await executeSafeModeMutation(client, {
    httpMethod: entry.httpMethod,
    plan: entry.plan,
    shortId: entry.shortId,
    safemodeSeconds,
    ...(entry.verifyPingTarget !== undefined ? { verifyPingTarget: entry.verifyPingTarget } : {}),
  });
  return {
    ...result,
    proposal_id: entry.proposalId,
    router_id: entry.routerId,
    plan_mode: 'single_step',
    steps_count: 1,
    router_mutated: true,
    proposal_consumed: true,
    mutation_result: redactSecrets(result.mutation_result),
    ...actorMeta,
  };
}

async function executeMultiStepProposal(
  client: MikrotikRestClient,
  entry: StoredMultiProposal,
  safemodeSeconds: number,
  actorMeta: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const result = await executeMultiStepSafeMode(client, {
    steps: entry.steps,
    combinedRollbackScript: entry.combinedRollbackScript,
    shortId: entry.shortId,
    safemodeSeconds,
    ...(entry.verifyPingTarget !== undefined ? { verifyPingTarget: entry.verifyPingTarget } : {}),
  });
  return {
    ...result,
    proposal_id: entry.proposalId,
    router_id: entry.routerId,
    plan_mode: entry.planMode,
    steps_count: entry.steps.length,
    router_mutated: true,
    ...pickDefined({ blueprint: entry.blueprint }),
    proposal_consumed: true,
    step_results: redactSecrets(result.step_results),
    ...actorMeta,
  };
}

async function loadLiveDeleteWritableAttrs(
  inspector: ConsoleSchemaInspector,
  client: MikrotikRestClient,
  steps: readonly SafeModeStepInput[],
  routerosVersion?: string
): Promise<Map<string, ReadonlySet<string>>> {
  const result = new Map<string, ReadonlySet<string>>();
  for (const step of steps) {
    if (step.httpMethod !== 'DELETE') {
      continue;
    }
    await populateMenuWritableAttrs(inspector, client, step, { result, routerosVersion });
  }
  return result;
}

async function populateMenuWritableAttrs(
  inspector: ConsoleSchemaInspector,
  client: MikrotikRestClient,
  step: SafeModeStepInput,
  ctx: {
    readonly result: Map<string, ReadonlySet<string>>;
    readonly routerosVersion: string | undefined;
  }
): Promise<void> {
  const menuPath = validateMutationTarget(step.rosPath, step.httpMethod, step.payload).menuPath;
  if (ctx.result.has(menuPath)) {
    return;
  }
  try {
    const schema = await inspector.inspectMenu(client, menuPath, ctx.routerosVersion);
    if (schema.source === 'live_console_inspect' && schema.attributes.length > 0) {
      ctx.result.set(menuPath, new Set(schema.attributes));
    }
  } catch {
    // Fallback to static READONLY_MENU_ATTRS
  }
}

function assertPrincipalMatchesPlanner(
  entry: StoredProposal,
  params: ApplyPlannedChangeParams
): void {
  if (entry.plannedBy === undefined) {
    return;
  }
  const callerPrincipalId = resolveActorMetadata(params.principal, params.actor)?.principal_id;
  if (callerPrincipalId !== entry.plannedBy.principal_id) {
    throw new SafeModeError(
      'PROPOSAL_PRINCIPAL_MISMATCH',
      `Proposal '${entry.proposalId}' was planned by principal '${entry.plannedBy.principal_id}' and cannot be applied by '${callerPrincipalId ?? 'anonymous'}'.`
    );
  }
}

function advanceSyntheticClock(baseNowMs: number, startedWallMs: number): number {
  return baseNowMs + Math.max(0, Date.now() - startedWallMs);
}

export class MutationPlanner {
  private readonly proposals = new Map<string, StoredProposal>();
  private readonly pendingApproval = new Set<string>();
  private readonly routerLocks = new Map<string, Promise<void>>();
  private readonly inventory: FleetInventory;
  private readonly clients: MikrotikClientRegistry;
  private readonly schemaInspector: ConsoleSchemaInspector;
  private readonly defaultApprovalMode: ApprovalMode;

  constructor(
    inventory: FleetInventory,
    clients: MikrotikClientRegistry,
    options: MutationPlannerOptions = {}
  ) {
    this.inventory = inventory;
    this.clients = clients;
    this.schemaInspector = options.schemaInspector ?? new ConsoleSchemaInspector();
    this.defaultApprovalMode = options.approvalMode ?? inventory.runtimeConfig.approvalMode;
  }

  private async withRouterLock<T>(routerId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.routerLocks.get(routerId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const queued = prev.then(() => current);
    this.routerLocks.set(routerId, queued);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.routerLocks.get(routerId) === queued) {
        this.routerLocks.delete(routerId);
      }
    }
  }

  private assertWriteAuthorized(routerId: string, principal?: ScopedPrincipal): void {
    this.inventory.assertRouterVisible(routerId, principal);
    if (!this.inventory.canMutateRouter(routerId)) {
      throw new WriteGateDeniedError(
        `Mutations are disabled for router '${routerId}' (requires MIKROTIK_ENABLE_MUTATIONS=true, no --read-only, and allow_writes=true).`
      );
    }
  }

  private purgeExpired(nowMs: number): void {
    for (const [id, entry] of this.proposals.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.proposals.delete(id);
      }
    }
  }

  private countPrincipalProposals(principalId: string): number {
    let count = 0;
    for (const entry of this.proposals.values()) {
      if (entry.plannedBy?.principal_id === principalId) {
        count += 1;
      }
    }
    return count;
  }

  private assertCapacity(principalId?: string): void {
    if (this.proposals.size >= MAX_ACTIVE_PROPOSALS) {
      throw new SafeModeError(
        'PROPOSAL_CAPACITY_EXCEEDED',
        `Maximum of ${MAX_ACTIVE_PROPOSALS} concurrent active proposals reached.`
      );
    }
    if (
      principalId !== undefined &&
      this.countPrincipalProposals(principalId) >= MAX_PROPOSALS_PER_PRINCIPAL
    ) {
      throw new SafeModeError(
        'PROPOSAL_CAPACITY_EXCEEDED',
        `Principal '${principalId}' reached maximum of ${MAX_PROPOSALS_PER_PRINCIPAL} concurrent active proposals.`
      );
    }
  }

  private storeProposalWithQuota(entry: StoredProposal, nowMs: number): void {
    this.purgeExpired(nowMs);
    this.assertCapacity(entry.plannedBy?.principal_id);
    this.proposals.set(entry.proposalId, entry);
  }

  private validateOptionalPingTarget(target: string | undefined): void {
    if (target !== undefined) {
      assertValidVerifyPingTarget(target);
    }
  }

  private async planSingleStepInternal(
    params: PlanNetworkChangeParams,
    meta: ProposalMeta,
    startedWallMs: number
  ): Promise<Record<string, unknown>> {
    const single = assertSingleStepFields(params);
    const client = this.clients.getClient(params.router_id);
    const writableAttrsByMenu = await loadLiveDeleteWritableAttrs(
      this.schemaInspector,
      client,
      [single],
      params.routeros_version
    );
    const plan = await prepareRollbackPlan(client, {
      rosPath: single.rosPath,
      httpMethod: single.httpMethod,
      payload: single.payload,
      shortId: meta.shortId,
      ...(writableAttrsByMenu.size > 0 ? { writableAttrsByMenu } : {}),
    });
    const schemaValidation = await validateStepsSchema(
      this.schemaInspector,
      client,
      [plan],
      params.routeros_version
    );
    enforceStrictSchemaIfRequested(params.strict_schema_validation, schemaValidation);
    this.storeProposalWithQuota(
      {
        ...buildStoredBase(params.router_id, params.justification, meta, params.verify_ping_target),
        planMode: 'single_step',
        httpMethod: single.httpMethod,
        plan,
      },
      advanceSyntheticClock(meta.expiresAtMs - PROPOSAL_TTL_MS, startedWallMs)
    );
    return {
      status: 'PLANNED',
      router_mutated: false,
      plan_mode: 'single_step',
      steps_count: 1,
      proposal_id: meta.proposalId,
      confirmation_code: meta.confirmationCode,
      expires_at: new Date(meta.expiresAtMs).toISOString(),
      router_id: params.router_id,
      http_method: single.httpMethod,
      rest_path: plan.target.restPath,
      justification: params.justification,
      before_state: redactSecrets(plan.beforeState),
      planned_payload: redactSecrets(plan.effectivePayload),
      rollback_script_preview: redactSecrets(plan.rollbackScript),
      schema_validation: schemaValidation,
      ...pickDefined({ verify_ping_target: params.verify_ping_target, actor: meta.actor }),
    };
  }

  private async fetchRouterOsVersionSafe(client: MikrotikRestClient): Promise<string | undefined> {
    try {
      const res = await client.get<Record<string, unknown>>('system/resource');
      const raw = typeof res.version === 'string' ? res.version.trim() : '';
      return raw.length > 0 ? raw : undefined;
    } catch {
      return undefined;
    }
  }

  private async resolveBlueprintRouterOsVersion(
    client: MikrotikRestClient,
    blueprintName: string,
    explicitVersion: string | undefined
  ): Promise<string | undefined> {
    if (explicitVersion !== undefined || blueprintName !== 'remote_syslog_siem') {
      return explicitVersion;
    }
    return this.fetchRouterOsVersionSafe(client);
  }

  private async resolveBlueprintBatchSteps(
    params: PlanNetworkChangeParams,
    client: MikrotikRestClient
  ): Promise<ResolvedBatchSteps> {
    const routerosVersion = await this.resolveBlueprintRouterOsVersion(
      client,
      params.blueprint!.name,
      params.routeros_version
    );
    const compiled = compileChangeBlueprint(
      params.blueprint!.name,
      params.blueprint!.params,
      routerosVersion !== undefined ? { routerosVersion } : undefined
    );
    return {
      steps: compiled.steps,
      blueprint: compiled.blueprint,
      blueprintSummary: compiled.summary,
      ...(routerosVersion !== undefined ? { routerosVersion } : {}),
    };
  }

  private async resolveBatchSteps(
    mode: 'multi_step' | 'blueprint',
    params: PlanNetworkChangeParams,
    client: MikrotikRestClient
  ): Promise<ResolvedBatchSteps> {
    if (mode === 'blueprint') {
      return this.resolveBlueprintBatchSteps(params, client);
    }
    return {
      steps: (params.steps ?? []).map(normalizeStepInput),
      ...(params.routeros_version !== undefined
        ? { routerosVersion: params.routeros_version }
        : {}),
    };
  }

  private storeMultiStepProposal(
    params: PlanNetworkChangeParams,
    meta: ProposalMeta,
    built: {
      readonly planMode: 'multi_step' | 'blueprint';
      readonly blueprint?: BlueprintName;
      readonly execSteps: readonly MultiStepExecutionStep[];
      readonly rollbackPlan: BuiltMultiStepRollbackPlan;
      readonly startedWallMs: number;
    }
  ): void {
    this.storeProposalWithQuota(
      {
        ...buildStoredBase(params.router_id, params.justification, meta, params.verify_ping_target),
        planMode: built.planMode,
        ...(built.blueprint !== undefined ? { blueprint: built.blueprint } : {}),
        steps: built.execSteps,
        combinedRollbackScript: built.rollbackPlan.combinedRollbackScript,
      },
      advanceSyntheticClock(meta.expiresAtMs - PROPOSAL_TTL_MS, built.startedWallMs)
    );
  }

  private async planBatchInternal(
    mode: 'multi_step' | 'blueprint',
    params: PlanNetworkChangeParams,
    meta: ProposalMeta,
    startedWallMs: number
  ): Promise<Record<string, unknown>> {
    const client = this.clients.getClient(params.router_id);
    const resolved = await this.resolveBatchSteps(mode, params, client);
    const effectiveVersion = resolved.routerosVersion ?? params.routeros_version;
    const writableAttrsByMenu = await loadLiveDeleteWritableAttrs(
      this.schemaInspector,
      client,
      resolved.steps,
      effectiveVersion
    );
    const rollbackPlan = await prepareMultiStepRollbackPlan(client, {
      steps: resolved.steps,
      shortId: meta.shortId,
      ...(writableAttrsByMenu.size > 0 ? { writableAttrsByMenu } : {}),
    });
    const schemaValidation = await validateStepsSchema(
      this.schemaInspector,
      client,
      rollbackPlan.steps,
      effectiveVersion
    );
    enforceStrictSchemaIfRequested(params.strict_schema_validation, schemaValidation);
    const execSteps: MultiStepExecutionStep[] = rollbackPlan.steps.map((plan, idx) => ({
      httpMethod: resolved.steps[idx]!.httpMethod,
      plan,
    }));
    this.storeMultiStepProposal(params, meta, {
      planMode: mode,
      ...(resolved.blueprint !== undefined ? { blueprint: resolved.blueprint } : {}),
      execSteps,
      rollbackPlan,
      startedWallMs,
    });
    return {
      status: 'PLANNED',
      router_mutated: false,
      plan_mode: mode,
      ...pickDefined({
        blueprint: resolved.blueprint,
        blueprint_summary: resolved.blueprintSummary,
        verify_ping_target: params.verify_ping_target,
        actor: meta.actor,
      }),
      proposal_id: meta.proposalId,
      confirmation_code: meta.confirmationCode,
      expires_at: new Date(meta.expiresAtMs).toISOString(),
      router_id: params.router_id,
      justification: params.justification,
      steps_count: execSteps.length,
      steps: execSteps.map(buildStepPreview),
      rollback_script_preview: redactSecrets(rollbackPlan.combinedRollbackScript),
      schema_validation: schemaValidation,
    };
  }

  private allocateProposalMeta(params: PlanNetworkChangeParams, nowMs: number): ProposalMeta {
    const proposalId = crypto.randomBytes(16).toString('hex');
    const confirmationCode = crypto.randomBytes(16).toString('hex');
    const actor = resolveActorMetadata(params.principal, params.actor);
    return {
      proposalId,
      confirmationCode,
      shortId: proposalId.slice(0, 8),
      expiresAtMs: nowMs + PROPOSAL_TTL_MS,
      ...(actor !== undefined ? { actor } : {}),
    };
  }

  async planNetworkChange(
    params: PlanNetworkChangeParams,
    nowMs: number = Date.now()
  ): Promise<Record<string, unknown>> {
    const startedWallMs = Date.now();
    this.assertWriteAuthorized(params.router_id, params.principal);
    this.validateOptionalPingTarget(params.verify_ping_target);
    const mode = detectPlanMode(params);
    const meta = this.allocateProposalMeta(params, nowMs);
    this.purgeExpired(nowMs);
    this.assertCapacity(meta.actor?.principal_id);
    if (mode === 'single_step') {
      return await this.planSingleStepInternal(params, meta, startedWallMs);
    }
    return await this.planBatchInternal(mode, params, meta, startedWallMs);
  }

  close(): void {
    this.proposals.clear();
    this.pendingApproval.clear();
  }

  private resolveValidatedProposal(
    params: ApplyPlannedChangeParams,
    nowMs: number
  ): StoredProposal {
    this.purgeExpired(nowMs);
    const entry = this.proposals.get(params.proposal_id);
    if (!entry) {
      throw new SafeModeError(
        'PROPOSAL_NOT_FOUND',
        'Proposal not found, expired, or already consumed.'
      );
    }
    if (!timingSafeHexEqual(params.confirmation_code, entry.confirmationCode)) {
      throw new SafeModeError(
        'INVALID_CONFIRMATION_CODE',
        'Confirmation code does not match proposal.'
      );
    }
    assertPrincipalMatchesPlanner(entry, params);
    this.assertWriteAuthorized(entry.routerId, params.principal);
    return entry;
  }

  private reserveProposalForApproval(proposalId: string): void {
    if (this.pendingApproval.has(proposalId)) {
      throw new SafeModeError(
        'PROPOSAL_APPROVAL_IN_PROGRESS',
        'Proposal is already awaiting approval or execution.'
      );
    }
    this.pendingApproval.add(proposalId);
  }

  private consumeProposalAtomically(proposalId: string, effectiveNowMs: number): void {
    const entry = this.proposals.get(proposalId);
    if (!entry || !this.proposals.delete(proposalId)) {
      throw new SafeModeError('PROPOSAL_NOT_FOUND', 'Proposal was already consumed concurrently.');
    }
    if (entry.expiresAtMs <= effectiveNowMs) {
      throw new SafeModeError('PROPOSAL_EXPIRED', 'Proposal expired while awaiting approval.');
    }
  }

  private executeProposalMutation(
    entry: StoredProposal,
    safemodeSeconds: number,
    approval: ApprovalOutcome,
    appliedBy?: MutationActorMetadata
  ): Promise<Record<string, unknown>> {
    const client = this.clients.getClient(entry.routerId);
    const actorMeta = {
      ...buildOptionalProposalMeta(entry),
      ...pickDefined({ applied_by: appliedBy, operator_note: approval.operatorNote }),
      approval_method: approval.approvalMethod,
    };
    if (entry.planMode === 'single_step') {
      return executeSingleStepSafeMode(client, entry, safemodeSeconds, actorMeta);
    }
    return executeMultiStepProposal(client, entry, safemodeSeconds, actorMeta);
  }

  private resolveApplyApprovalMode(explicitMode: ApprovalMode | undefined): ApprovalMode {
    return explicitMode ?? this.defaultApprovalMode;
  }

  async applyPlannedChange(
    params: ApplyPlannedChangeParams,
    nowMs: number = Date.now()
  ): Promise<Record<string, unknown>> {
    const safemodeSeconds = params.safemode_seconds ?? 60;
    assertValidSafemodeSeconds(safemodeSeconds);
    const entry = this.resolveValidatedProposal(params, nowMs);
    if (params.dry_run === true) {
      return buildDryRunResponse(entry, safemodeSeconds);
    }
    this.reserveProposalForApproval(entry.proposalId);
    const approvalStartWallMs = Date.now();
    try {
      const approvalMode = this.resolveApplyApprovalMode(params.approvalMode);
      const approval = await enforceApprovalPolicy(
        approvalMode,
        params.requestHumanApproval,
        buildApprovalSummary(entry, safemodeSeconds)
      );
      const appliedBy = resolveActorMetadata(params.principal, params.actor);
      return await this.withRouterLock(entry.routerId, () => {
        const effectiveConsumeNowMs = advanceSyntheticClock(nowMs, approvalStartWallMs);
        this.consumeProposalAtomically(entry.proposalId, effectiveConsumeNowMs);
        return this.executeProposalMutation(entry, safemodeSeconds, approval, appliedBy);
      });
    } finally {
      this.pendingApproval.delete(entry.proposalId);
    }
  }

  private async loadAuditReportForCis(
    routerId: string,
    options: PlanCisRemediationOptions
  ): Promise<CisAuditReport> {
    if (options.audit_report !== undefined) {
      if (options.audit_report.router_id !== routerId) {
        throw new SafeModeError(
          'AUDIT_REPORT_ROUTER_MISMATCH',
          `Provided audit_report belongs to router '${options.audit_report.router_id}', not target router '${routerId}'.`
        );
      }
      return options.audit_report;
    }
    return await runCisAudit(this.clients.getClient(routerId), options.profile ?? 'all');
  }

  async planCisRemediation(
    routerId: string,
    options: PlanCisRemediationOptions = {},
    nowMs: number = Date.now()
  ): Promise<Record<string, unknown>> {
    this.assertWriteAuthorized(routerId, options.principal);
    const auditReport = await this.loadAuditReportForCis(routerId, options);
    const remediation = buildCisRemediationSteps(auditReport, buildCisRemediationOptions(options));
    const actor = resolveActorMetadata(options.principal, options.actor);
    if (remediation.steps.length === 0) {
      return buildNoActionableCisResponse(routerId, auditReport, remediation, actor);
    }
    const planned = await this.planNetworkChange(
      buildCisPlanParams(routerId, remediation, options),
      nowMs
    );
    return {
      ...planned,
      cis_profile: auditReport.profile,
      cis_score: auditReport.score,
      routeros_version: remediation.routeros_version,
      is_at_least_7_24: remediation.is_at_least_7_24,
      actionable_steps_count: remediation.steps.length,
      remediation_proposals: remediation.proposals,
      manual_only_directives: remediation.manual_only_directives,
      deferred_controls: remediation.deferred_controls,
    };
  }

  private buildReconnectPreview(
    params: ReconnectPppoeParams,
    sessions: readonly Record<string, unknown>[],
    actor?: MutationActorMetadata
  ): Record<string, unknown> {
    const multiFields =
      sessions.length > 1
        ? { additional_sessions_present: true, matching_sessions: redactSecrets(sessions) }
        : {};
    return {
      status: 'PREVIEW_ONLY',
      router_id: params.router_id,
      pppoe_username: params.pppoe_username,
      reason: params.reason,
      disconnected: false,
      matching_sessions_count: sessions.length,
      active_session: redactSecrets(sessions[0]!),
      ...multiFields,
      ...pickDefined({ actor }),
    };
  }

  private async executePppoeDisconnect(
    params: ReconnectPppoeParams,
    sessionId: string,
    sessionsCount: number,
    actor?: MutationActorMetadata
  ): Promise<Record<string, unknown>> {
    const approvalMode = this.resolveApplyApprovalMode(params.approvalMode);
    const approval = await enforceApprovalPolicy(
      approvalMode,
      params.requestHumanApproval,
      buildReconnectApprovalSummary(params, sessionId, actor)
    );
    return this.withRouterLock(params.router_id, async () => {
      const client = this.clients.getClient(params.router_id);
      const currentSessions = await client.print<Record<string, unknown>>('ppp/active', {
        query: [`=name=${params.pppoe_username}`],
      });
      const stillMatches = currentSessions.some((row) => row['.id'] === sessionId);
      if (!stillMatches) {
        throw new SafeModeError(
          'SESSION_CHANGED_OR_GONE',
          `PPPoE session '${sessionId}' for '${params.pppoe_username}' changed or disconnected before approval completed.`
        );
      }
      await client.delete(`ppp/active/${sessionId}`);
      return buildDisconnectResponse(params, sessionId, sessionsCount, {
        ...(actor !== undefined ? { actor } : {}),
        approval,
      });
    });
  }

  async reconnectPppoeSession(params: ReconnectPppoeParams): Promise<Record<string, unknown>> {
    this.assertWriteAuthorized(params.router_id, params.principal);
    const actor = resolveActorMetadata(params.principal, params.actor);
    const client = this.clients.getClient(params.router_id);
    const sessions = await client.print<Record<string, unknown>>('ppp/active', {
      query: [`=name=${params.pppoe_username}`],
    });
    const session = sessions[0];
    if (!session || session['.id'] === undefined) {
      return {
        status: 'SESSION_NOT_FOUND',
        router_id: params.router_id,
        pppoe_username: params.pppoe_username,
        disconnected: false,
        ...pickDefined({ actor }),
      };
    }
    const sessionId = assertValidSessionRouterOsId(session['.id']);
    if (params.confirm !== true) {
      return this.buildReconnectPreview(params, sessions, actor);
    }
    return this.executePppoeDisconnect(params, sessionId, sessions.length, actor);
  }
}
