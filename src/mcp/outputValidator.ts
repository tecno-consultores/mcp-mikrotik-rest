// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';

export interface JsonSchemaNode {
  readonly type?: string | readonly string[];
  readonly const?: unknown;
  readonly enum?: readonly unknown[];
  readonly required?: readonly string[];
  readonly properties?: Readonly<Record<string, JsonSchemaNode>>;
  readonly additionalProperties?: boolean;
  readonly items?: JsonSchemaNode;
  readonly anyOf?: readonly JsonSchemaNode[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const TYPE_CHECKERS: ReadonlyMap<string, (v: unknown) => boolean> = new Map<
  string,
  (v: unknown) => boolean
>([
  ['string', (v) => typeof v === 'string'],
  ['number', (v) => typeof v === 'number' && Number.isFinite(v)],
  ['integer', (v) => typeof v === 'number' && Number.isInteger(v)],
  ['boolean', (v) => typeof v === 'boolean'],
  ['null', (v) => v === null],
  ['array', (v) => Array.isArray(v)],
  ['object', isPlainObject],
]);

function toTypeList(expected: string | readonly string[]): readonly string[] {
  return typeof expected === 'string' ? [expected] : expected;
}

function matchesSchemaType(value: unknown, expected: string | readonly string[]): boolean {
  return toTypeList(expected).some((typeName) => {
    const checker = TYPE_CHECKERS.get(typeName);
    return checker !== undefined && checker(value);
  });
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

function collectDefinedPropertyErrors(
  obj: Record<string, unknown>,
  key: string,
  propSchema: JsonSchemaNode,
  pathLabel: string
): string[] {
  if (!isPropertyDefined(obj, key)) {
    return [];
  }
  return collectNodeErrors(obj[key], propSchema, `${pathLabel}.${key}`);
}

function checkObjectProperties(
  obj: Record<string, unknown>,
  properties: Readonly<Record<string, JsonSchemaNode>> | undefined,
  pathLabel: string
): string[] {
  if (!properties) {
    return [];
  }
  return Object.entries(properties).flatMap(([key, propSchema]) =>
    collectDefinedPropertyErrors(obj, key, propSchema, pathLabel)
  );
}

function checkAdditionalProperties(
  obj: Record<string, unknown>,
  node: JsonSchemaNode,
  pathLabel: string
): string[] {
  if (node.additionalProperties !== false) {
    return [];
  }
  const allowed = node.properties;
  return Object.keys(obj)
    .filter((key) => !allowed || !Object.hasOwn(allowed, key))
    .map((key) => `${pathLabel}.${key}: unexpected additional property`);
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
    errors.push(...checkAdditionalProperties(value, node, pathLabel));
  }
  errors.push(...checkArrayItems(value, node.items, pathLabel));
  errors.push(...checkAnyOfBranches(value, node.anyOf, pathLabel));
  return errors;
}

const READ_RESOURCE_RESULT_SCHEMA: JsonSchemaNode = {
  type: 'object',
  required: ['contents'],
  additionalProperties: false,
  properties: {
    contents: {
      type: 'array',
      items: {
        type: 'object',
        required: ['uri'],
        additionalProperties: false,
        properties: {
          uri: { type: 'string' },
          mimeType: { type: 'string' },
          text: { type: 'string' },
          blob: { type: 'string' },
        },
        anyOf: [{ required: ['text'] }, { required: ['blob'] }],
      },
    },
  },
};

export function validateReadResourceResult(uri: string, result: unknown): void {
  if (!isPlainObject(result)) {
    throw new McpError(
      ErrorCode.InternalError,
      `Resource '${uri}' returned a non-object ReadResourceResult.`
    );
  }
  const errors = collectNodeErrors(result, READ_RESOURCE_RESULT_SCHEMA, '$');
  if (errors.length > 0) {
    const summary = errors.slice(0, 5).join('; ');
    throw new McpError(
      ErrorCode.InternalError,
      `Resource '${uri}' violated ReadResourceResult schema: ${summary}`
    );
  }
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
