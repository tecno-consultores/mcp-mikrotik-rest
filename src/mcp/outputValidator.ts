// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';

export interface JsonSchemaNode {
  readonly type?: string | readonly string[];
  readonly const?: unknown;
  readonly enum?: readonly unknown[];
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, JsonSchemaNode>>;
  readonly items?: JsonSchemaNode;
  readonly anyOf?: readonly JsonSchemaNode[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const TYPE_CHECKERS: Readonly<Record<string, (v: unknown) => boolean>> = Object.freeze({
  string: (v) => typeof v === 'string',
  number: (v) => typeof v === 'number' && Number.isFinite(v),
  integer: (v) => typeof v === 'number' && Number.isInteger(v),
  boolean: (v) => typeof v === 'boolean',
  null: (v) => v === null,
  array: (v) => Array.isArray(v),
  object: isPlainObject,
});

function toTypeList(expected: string | readonly string[]): readonly string[] {
  return typeof expected === 'string' ? [expected] : expected;
}

function matchesSchemaType(value: unknown, expected: string | readonly string[]): boolean {
  return toTypeList(expected).some((typeName) => TYPE_CHECKERS[typeName]?.(value) ?? true);
}

function checkTypeConstraint(
  value: unknown,
  expected: string | readonly string[] | undefined,
  pathLabel: string
): string | null {
  if (expected === undefined || matchesSchemaType(value, expected)) {
    return null;
  }
  return `${pathLabel}: expected ${toTypeList(expected).join('|')}`;
}

function checkConstOrEnumConstraint(
  value: unknown,
  node: JsonSchemaNode,
  pathLabel: string
): string | null {
  if (Object.hasOwn(node, 'const') && value !== node.const) {
    return `${pathLabel}: expected const ${JSON.stringify(node.const)}`;
  }
  if (node.enum !== undefined && !node.enum.includes(value)) {
    return `${pathLabel}: value not in allowed enum`;
  }
  return null;
}

function checkPrimitiveConstraints(
  value: unknown,
  node: JsonSchemaNode,
  pathLabel: string
): string[] {
  const err =
    checkTypeConstraint(value, node.type, pathLabel) ??
    checkConstOrEnumConstraint(value, node, pathLabel);
  return err ? [err] : [];
}

function isPropertyDefined(obj: Record<string, unknown>, key: string): boolean {
  return Object.hasOwn(obj, key) && obj[key] !== undefined;
}

function checkObjectRequired(
  obj: Record<string, unknown>,
  required: readonly string[] | undefined,
  pathLabel: string
): string[] {
  if (!required || required.length === 0) {
    return [];
  }
  return required
    .filter((key) => !isPropertyDefined(obj, key))
    .map((key) => `${pathLabel}.${key}: missing required property`);
}

function checkObjectProperties(
  obj: Record<string, unknown>,
  properties: Readonly<Record<string, JsonSchemaNode>> | undefined,
  pathLabel: string
): string[] {
  if (!properties) {
    return [];
  }
  const errors: string[] = [];
  for (const [key, propSchema] of Object.entries(properties)) {
    const propVal = obj[key];
    if (propVal !== undefined) {
      errors.push(...collectNodeErrors(propVal, propSchema, `${pathLabel}.${key}`));
    }
  }
  return errors;
}

function checkArrayItems(
  value: unknown,
  itemsSchema: JsonSchemaNode | undefined,
  pathLabel: string
): string[] {
  if (!Array.isArray(value) || !itemsSchema) {
    return [];
  }
  const errors: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    errors.push(...collectNodeErrors(value[i], itemsSchema, `${pathLabel}[${i}]`));
  }
  return errors;
}

function checkAnyOfBranches(
  value: unknown,
  branches: readonly JsonSchemaNode[] | undefined,
  pathLabel: string
): string[] {
  if (!branches || branches.length === 0) {
    return [];
  }
  const matched = branches.some(
    (branch) => collectNodeErrors(value, branch, pathLabel).length === 0
  );
  return matched ? [] : [`${pathLabel}: did not satisfy any anyOf schema branch`];
}

function collectNodeErrors(value: unknown, node: JsonSchemaNode, pathLabel: string): string[] {
  const primitiveErrors = checkPrimitiveConstraints(value, node, pathLabel);
  if (primitiveErrors.length > 0) {
    return primitiveErrors;
  }
  const errors: string[] = [];
  if (isPlainObject(value)) {
    errors.push(...checkObjectRequired(value, node.required, pathLabel));
    errors.push(...checkObjectProperties(value, node.properties, pathLabel));
  }
  errors.push(...checkArrayItems(value, node.items, pathLabel));
  errors.push(...checkAnyOfBranches(value, node.anyOf, pathLabel));
  return errors;
}

export function validateStructuredPayloadAgainstSchema(
  toolName: string,
  schema: JsonSchemaNode,
  structuredContent: Record<string, unknown>
): void {
  const errors = collectNodeErrors(structuredContent, schema, '$');
  if (errors.length > 0) {
    const summary = errors.slice(0, 5).join('; ');
    throw new McpError(
      ErrorCode.InternalError,
      `Structured output for tool '${toolName}' violated outputSchema: ${summary}`
    );
  }
}
