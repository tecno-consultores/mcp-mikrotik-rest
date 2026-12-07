// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { FleetInventory } from '../config/inventory.js';
import type { MikrotikClientRegistry } from '../mikrotik/client.js';
import {
  SafeModeError,
  executeSafeModeMutation,
  prepareRollbackPlan,
  type BuiltRollbackPlan,
  type MutationHttpMethod,
} from '../mikrotik/safeMode.js';
import { redactSecrets } from '../security/redactor.js';
import { WriteGateDeniedError } from './topology.js';

const PROPOSAL_TTL_MS = 5 * 60 * 1000;
const MAX_ACTIVE_PROPOSALS = 100;

interface StoredProposal {
  readonly proposalId: string;
  readonly confirmationCode: string;
  readonly shortId: string;
  readonly routerId: string;
  readonly httpMethod: MutationHttpMethod;
  readonly justification: string;
  readonly plan: BuiltRollbackPlan;
  readonly expiresAtMs: number;
}

export interface PlanNetworkChangeParams {
  readonly router_id: string;
  readonly ros_path: string;
  readonly http_method: MutationHttpMethod;
  readonly payload: Record<string, unknown>;
  readonly justification: string;
}

export interface ApplyPlannedChangeParams {
  readonly proposal_id: string;
  readonly confirmation_code: string;
  readonly safemode_seconds?: number;
  readonly dry_run?: boolean;
}

export interface ReconnectPppoeParams {
  readonly router_id: string;
  readonly pppoe_username: string;
  readonly reason: string;
  readonly confirm?: boolean;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export class MutationPlanner {
  private readonly proposals = new Map<string, StoredProposal>();
  private readonly inventory: FleetInventory;
  private readonly clients: MikrotikClientRegistry;

  constructor(inventory: FleetInventory, clients: MikrotikClientRegistry) {
    this.inventory = inventory;
    this.clients = clients;
  }

  private assertWriteAuthorized(routerId: string): void {
    this.inventory.getRouter(routerId);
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

  private assertCapacity(): void {
    if (this.proposals.size >= MAX_ACTIVE_PROPOSALS) {
      throw new SafeModeError(
        'PROPOSAL_CAPACITY_EXCEEDED',
        `Maximum of ${MAX_ACTIVE_PROPOSALS} concurrent active proposals reached.`
      );
    }
  }

  async planNetworkChange(
    params: PlanNetworkChangeParams,
    nowMs: number = Date.now()
  ): Promise<Record<string, unknown>> {
    this.assertWriteAuthorized(params.router_id);
    this.purgeExpired(nowMs);
    this.assertCapacity();
    const proposalId = crypto.randomBytes(16).toString('hex');
    const confirmationCode = crypto.randomBytes(16).toString('hex');
    const shortId = proposalId.slice(0, 8);
    const client = this.clients.getClient(params.router_id);
    const plan = await prepareRollbackPlan(client, {
      rosPath: params.ros_path,
      httpMethod: params.http_method,
      payload: params.payload,
      shortId,
    });
    const expiresAtMs = nowMs + PROPOSAL_TTL_MS;
    this.proposals.set(proposalId, {
      proposalId,
      confirmationCode,
      shortId,
      routerId: params.router_id,
      httpMethod: params.http_method,
      justification: params.justification,
      plan,
      expiresAtMs,
    });
    return {
      status: 'PLANNED',
      router_mutated: false,
      proposal_id: proposalId,
      confirmation_code: confirmationCode,
      expires_at: new Date(expiresAtMs).toISOString(),
      router_id: params.router_id,
      http_method: params.http_method,
      rest_path: plan.target.restPath,
      justification: params.justification,
      before_state: redactSecrets(plan.beforeState),
      planned_payload: redactSecrets(plan.effectivePayload),
      rollback_script_preview: redactSecrets(plan.rollbackScript),
    };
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
    this.assertWriteAuthorized(entry.routerId);
    return entry;
  }

  async applyPlannedChange(
    params: ApplyPlannedChangeParams,
    nowMs: number = Date.now()
  ): Promise<Record<string, unknown>> {
    const entry = this.resolveValidatedProposal(params, nowMs);
    const safemodeSeconds = params.safemode_seconds ?? 60;
    if (params.dry_run === true) {
      return {
        status: 'DRY_RUN_PREVIEW',
        proposal_consumed: false,
        router_mutated: false,
        proposal_id: entry.proposalId,
        router_id: entry.routerId,
        http_method: entry.httpMethod,
        rest_path: entry.plan.target.restPath,
        safemode_seconds: safemodeSeconds,
        rollback_script_preview: redactSecrets(entry.plan.rollbackScript),
      };
    }
    // Atomically consume single-use proposal before touching the router
    this.proposals.delete(entry.proposalId);
    const client = this.clients.getClient(entry.routerId);
    const result = await executeSafeModeMutation(client, {
      httpMethod: entry.httpMethod,
      plan: entry.plan,
      shortId: entry.shortId,
      safemodeSeconds,
    });
    return {
      ...result,
      proposal_id: entry.proposalId,
      router_id: entry.routerId,
      proposal_consumed: true,
      mutation_result: redactSecrets(result.mutation_result),
    };
  }

  private buildReconnectPreview(
    params: ReconnectPppoeParams,
    sessions: readonly Record<string, unknown>[]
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
    };
  }

  async reconnectPppoeSession(params: ReconnectPppoeParams): Promise<Record<string, unknown>> {
    this.assertWriteAuthorized(params.router_id);
    const client = this.clients.getClient(params.router_id);
    const sessions = await client.print<Record<string, unknown>>('ppp/active', {
      query: [`=name=${params.pppoe_username}`],
    });
    const session = sessions[0];
    if (!session || typeof session['.id'] !== 'string') {
      return {
        status: 'SESSION_NOT_FOUND',
        router_id: params.router_id,
        pppoe_username: params.pppoe_username,
        disconnected: false,
      };
    }
    if (params.confirm !== true) {
      return this.buildReconnectPreview(params, sessions);
    }
    await client.delete(`ppp/active/${session['.id']}`);
    return {
      status: 'DISCONNECTED',
      router_id: params.router_id,
      pppoe_username: params.pppoe_username,
      session_id: session['.id'],
      reason: params.reason,
      disconnected: true,
      matching_sessions_count: sessions.length,
      ...(sessions.length > 1 ? { additional_sessions_present: true } : {}),
    };
  }
}
