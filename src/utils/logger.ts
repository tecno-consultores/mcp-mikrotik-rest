// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { redactSecrets } from '../security/redactor.js';

export type LogLevel = 'error' | 'warn' | 'info' | 'debug';

const LEVEL_PRIORITY: Readonly<Record<LogLevel, number>> = {
  error: 0,
  warn: 1,
  info: 2,
  debug: 3,
};

export interface Logger {
  error(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  info(message: string, meta?: Record<string, unknown>): void;
  debug(message: string, meta?: Record<string, unknown>): void;
}

function safeJsonReplacer(_key: string, value: unknown): unknown {
  return typeof value === 'bigint' ? value.toString() : value;
}

export function createStderrLogger(
  level: LogLevel = 'info',
  writer: (chunk: string) => void = (chunk) => {
    process.stderr.write(chunk);
  }
): Logger {
  const maxPriority = LEVEL_PRIORITY[level];

  function emit(entryLevel: LogLevel, message: string, meta?: Record<string, unknown>): void {
    if (LEVEL_PRIORITY[entryLevel] > maxPriority) {
      return;
    }
    const payload: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level: entryLevel,
      msg: message,
      ...(meta ? { meta } : {}),
    };
    writer(`${JSON.stringify(redactSecrets(payload), safeJsonReplacer)}\n`);
  }

  return {
    error: (message, meta) => emit('error', message, meta),
    warn: (message, meta) => emit('warn', message, meta),
    info: (message, meta) => emit('info', message, meta),
    debug: (message, meta) => emit('debug', message, meta),
  };
}
