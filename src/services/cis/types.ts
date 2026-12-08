// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { MikrotikRestClient } from '../../mikrotik/client.js';
import type { ParsedRouterOsVersion } from '../../mikrotik/normalizers.js';

export type CisProfile = 'all' | 'base' | 'isp' | 'corp';
export type CisDirectiveCategory = 'base' | 'isp' | 'corp';
export type CisDirectiveStatus =
  'PASS' | 'FAIL' | 'WARN' | 'FAIL_CLOSED' | 'EXEMPT_CHR' | 'NOT_APPLICABLE';

export interface CisDirectiveMeta {
  readonly id: string;
  readonly category: CisDirectiveCategory;
  readonly title: string;
  readonly remediation: string;
}

export interface CisDirectiveFinding {
  readonly id: string;
  readonly category: CisDirectiveCategory;
  readonly title: string;
  readonly status: CisDirectiveStatus;
  readonly reason: string;
  readonly remediation: string;
  readonly evidence: readonly Record<string, unknown>[];
  readonly rawEvidence?: readonly Record<string, unknown>[];
}

export interface CisAuditContext {
  readonly client: MikrotikRestClient;
  readonly isChr: boolean;
  readonly isAtLeast724: boolean;
  readonly version: ParsedRouterOsVersion | null;
  readonly resource: Record<string, unknown>;
}

export type CisRuleEvaluator = (
  ctx: CisAuditContext,
  meta: CisDirectiveMeta
) => Promise<CisDirectiveFinding>;
