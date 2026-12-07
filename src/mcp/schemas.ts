// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { ROUTER_ID_REGEX, ROUTER_ROLES } from '../config/env.js';
import { redactErrorMessage, redactSecrets, type RedactOptions } from '../security/redactor.js';

function objectHasNullByte(value: object, seen: WeakSet<object>): boolean {
  if (seen.has(value)) {
    return false;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => containsNullByteInner(item, seen));
  }
  return Object.entries(value as Record<string, unknown>).some(
    ([k, v]) => k.includes('\0') || containsNullByteInner(v, seen)
  );
}

function containsNullByteInner(value: unknown, seen: WeakSet<object>): boolean {
  if (typeof value === 'string') {
    return value.includes('\0');
  }
  if (value === null || typeof value !== 'object') {
    return false;
  }
  return objectHasNullByte(value, seen);
}

export function assertNoNullBytesDeep(value: unknown): void {
  if (containsNullByteInner(value, new WeakSet<object>())) {
    throw new McpError(ErrorCode.InvalidParams, 'Invalid params: NUL byte (\\x00) is forbidden.');
  }
}

export function strictNonEmptyString(maxLen = 256): z.ZodString {
  return z.string().trim().min(1).max(maxLen);
}

export const ROUTER_ID_SCHEMA = z
  .string()
  .regex(ROUTER_ID_REGEX, 'router_id must match ^[a-z0-9][a-z0-9_-]{0,63}$');

export const ROUTER_ROLE_SCHEMA = z.enum(ROUTER_ROLES);

export function strictIntRange(min: number, max: number): z.ZodNumber {
  return z.int().min(min).max(max);
}

export function strictFiniteRange(min: number, max: number): z.ZodNumber {
  return z.number().min(min).max(max);
}

export const STRICT_BOOL = z.boolean();

export function parseStrictToolArgs<T extends z.ZodType>(schema: T, rawArgs: unknown): z.infer<T> {
  assertNoNullBytesDeep(rawArgs);
  const candidate = rawArgs === undefined ? {} : rawArgs;
  const parsed = schema.safeParse(candidate);
  if (!parsed.success) {
    const summary = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || 'params'}: ${issue.message}`)
      .join('; ');
    throw new McpError(ErrorCode.InvalidParams, `Invalid params: ${redactErrorMessage(summary)}`);
  }
  return parsed.data;
}

export interface DualToolResult {
  readonly content: { readonly type: 'text'; readonly text: string }[];
  readonly structuredContent: Record<string, unknown>;
}

export function stripUndefinedKeys<T extends Record<string, unknown>>(
  input: T
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

export function toDualToolResult(
  payload: Record<string, unknown>,
  redactOptions?: RedactOptions
): DualToolResult {
  const redacted = redactSecrets(payload, redactOptions);
  return {
    content: [{ type: 'text', text: JSON.stringify(redacted, null, 2) }],
    structuredContent: redacted,
  };
}
