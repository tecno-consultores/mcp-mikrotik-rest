// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { describe, expect, it } from 'vitest';
import { getToolOutputSchema, validateStructuredToolOutput } from '../../src/mcp/outputSchemas.js';
import {
  validateReadResourceResult,
  validateStructuredPayloadAgainstSchema,
  type JsonSchemaNode,
} from '../../src/mcp/outputValidator.js';

describe('mcp/outputValidator & strict outputSchemas (CONS-20 / ARQ-19 / SEG-20)', () => {
  it('fails closed on unknown schema type names and Object.prototype keys', () => {
    const unknownTypeSchema: JsonSchemaNode = {
      type: 'object',
      properties: { field: { type: 'nonexistent_type' } },
    };
    expect(() =>
      validateStructuredPayloadAgainstSchema('test_tool', unknownTypeSchema, { field: 'anything' })
    ).toThrow(McpError);

    const protoTypeSchema: JsonSchemaNode = {
      type: 'object',
      properties: { field: { type: 'constructor' } },
    };
    expect(() =>
      validateStructuredPayloadAgainstSchema('test_tool', protoTypeSchema, { field: 'anything' })
    ).toThrow(/expected constructor/);
  });

  it('rejects type mismatches, non-finite numbers, floats for integer, const, enum, required, items, and anyOf', () => {
    const schema: JsonSchemaNode = {
      type: 'object',
      required: ['id', 'count', 'mode', 'tag', 'items'],
      additionalProperties: false,
      properties: {
        id: { type: 'string' },
        count: { type: 'integer' },
        ratio: { type: 'number' },
        active: { type: 'boolean' },
        nullable: { type: ['string', 'null'] },
        mode: { type: 'string', enum: ['fast', 'safe'] },
        tag: { const: 'v2' },
        items: { type: 'array', items: { type: 'integer' } },
        branch: { anyOf: [{ type: 'string' }, { type: 'boolean' }] },
      },
    };

    expect(() =>
      validateStructuredPayloadAgainstSchema('strict_tool', schema, {
        id: 'r1',
        count: 3,
        ratio: 1.5,
        active: true,
        nullable: null,
        mode: 'fast',
        tag: 'v2',
        items: [1, 2],
        branch: 'ok',
      })
    ).not.toThrow();

    expect(() =>
      validateStructuredPayloadAgainstSchema('strict_tool', schema, {
        id: 'r1',
        count: 2.5,
        ratio: Number.NaN,
        mode: 'invalid',
        tag: 'v1',
        items: ['bad'],
        branch: 42,
      })
    ).toThrow(/expected integer/);

    expect(() =>
      validateStructuredPayloadAgainstSchema('strict_tool', schema, {
        id: 'r1',
        count: 1,
        mode: 'fast',
        tag: 'v2',
        items: [],
        leaked_secret: 'should-fail',
      })
    ).toThrow(/unexpected additional property/);

    expect(() =>
      validateStructuredPayloadAgainstSchema('strict_tool', schema, {
        count: 1,
        mode: 'fast',
        tag: 'v2',
        items: [],
      })
    ).toThrow(/missing required property/);
  });

  it('ignores inherited Object.prototype properties when validating required/properties and rejects unknown tool names', () => {
    const schema: JsonSchemaNode = {
      type: 'object',
      required: ['toString'],
      properties: { toString: { type: 'string' } },
      additionalProperties: false,
    };
    expect(() => validateStructuredPayloadAgainstSchema('proto_tool', schema, {})).toThrow(
      /missing required property/
    );

    for (const protoKey of ['constructor', '__proto__', 'toString', 'valueOf', 'hasOwnProperty']) {
      expect(() => getToolOutputSchema(protoKey)).toThrow(/Missing outputSchema definition/);
    }

    expect(() =>
      validateStructuredToolOutput('mikrotik_get_doc_topic', {
        url: 'https://manual.mikrotik.com/docs/x',
        truncated: false,
        character_count: 4,
        content: 'test',
        extra_unmodeled_field: 'secret',
      })
    ).toThrow(/unexpected additional property/);
  });

  it('validates strict ReadResourceResult shape and rejects arbitrary leaked context objects', () => {
    expect(() =>
      validateReadResourceResult('mikrotik://fleet/inventory', {
        contents: [{ uri: 'mikrotik://fleet/inventory', mimeType: 'application/json', text: '{}' }],
      })
    ).not.toThrow();

    expect(() =>
      validateReadResourceResult('mikrotik://blob', {
        contents: [{ uri: 'mikrotik://blob', blob: 'AQID' }],
      })
    ).not.toThrow();

    try {
      validateReadResourceResult('constructor', {
        inventory: { runtimeConfig: { http: { bearerToken: 'leak' } } },
      });
      expect.unreachable('Expected McpError');
    } catch (err) {
      expect(err).toBeInstanceOf(McpError);
      expect((err as McpError).code).toBe(ErrorCode.InternalError);
    }

    expect(() => validateReadResourceResult('mikrotik://bad', 'not-an-object')).toThrow(
      /non-object ReadResourceResult/
    );
    expect(() =>
      validateReadResourceResult('mikrotik://bad', {
        contents: [{ uri: 'mikrotik://bad', text: 'ok', leaked: 'nope' }],
      })
    ).toThrow(/unexpected additional property/);
  });
});
