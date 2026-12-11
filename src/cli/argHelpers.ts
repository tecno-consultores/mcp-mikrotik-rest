// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { redactErrorMessage } from '../security/redactor.js';
import { suggestClosestToken } from './commandCatalog.js';

export interface CliCommandOutput {
  readonly exitCode: number;
  readonly output: string;
  readonly isError?: boolean;
}

export const FORBIDDEN_SECRET_FLAGS: readonly string[] = Object.freeze([
  '--password',
  '--passwd',
  '--pass',
  '--pwd',
  '--token',
  '--bearer',
  '--bearer-token',
  '--http-bearer-token',
  '--auth',
  '--secret',
  '--api-key',
  '--apikey',
  '--nvd-api-key',
]);

export function detectForbiddenSecretFlag(args: readonly string[]): string | undefined {
  for (const arg of args) {
    const key = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;
    if (FORBIDDEN_SECRET_FLAGS.includes(key.toLowerCase())) {
      return key;
    }
  }
  return undefined;
}

export function hasHelpFlag(args: readonly string[]): boolean {
  return args.includes('--help') || args.includes('-h');
}

export interface FlagValueMatch {
  readonly value: string;
  readonly consumed: number;
}

function matchEqualsSyntax(token: string, flagNames: ReadonlySet<string>): FlagValueMatch | null {
  const eqIdx = token.indexOf('=');
  if (eqIdx === -1) {
    return null;
  }
  const flag = token.slice(0, eqIdx);
  if (!flagNames.has(flag)) {
    return null;
  }
  const value = token.slice(eqIdx + 1);
  if (value.length === 0) {
    throw new Error(`Flag '${flag}' requires a non-empty value.`);
  }
  return { value, consumed: 0 };
}

function readNextFlagValue(args: readonly string[], index: number, flag: string): FlagValueMatch {
  const next = args[index + 1];
  if (next === undefined || next.startsWith('-')) {
    throw new Error(`Flag '${flag}' requires a value.`);
  }
  return { value: next, consumed: 1 };
}

export function matchFlagValue(
  args: readonly string[],
  index: number,
  flagNames: ReadonlySet<string>
): FlagValueMatch | null {
  const arg = args[index] ?? '';
  const eqMatch = matchEqualsSyntax(arg, flagNames);
  if (eqMatch) {
    return eqMatch;
  }
  return flagNames.has(arg) ? readNextFlagValue(args, index, arg) : null;
}

export function formatUnknownOptionError(
  subcommand: string,
  unknownToken: string,
  knownFlags: readonly string[]
): string {
  const suggestion = suggestClosestToken(unknownToken, knownFlags);
  const hint = suggestion ? ` Did you mean '${suggestion}'?` : '';
  return `Unknown option '${unknownToken}' for '${subcommand}'.${hint}`;
}

export function formatCliErrorOutput(subcommand: string, err: unknown): CliCommandOutput {
  const msg = redactErrorMessage(err);
  return { exitCode: 1, output: `Error [${subcommand}]: ${msg}\n`, isError: true };
}
