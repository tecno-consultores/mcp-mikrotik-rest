// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFile } from 'node:child_process';
import * as path from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);

describe('Task 11: Self-tested scripts/live-chr-suite.mjs --self-test-mock', () => {
  it('executes full v1.4.0 live-chr-suite against in-process MockRouterOsServer fleet (dual CSV, 25/5/9 RO, 29/6/10 RW, Scenarios 31-35, UDP syslog, OTLP & widgets)', async () => {
    const scriptPath = path.resolve(process.cwd(), 'scripts', 'live-chr-suite.mjs');
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [scriptPath, '--self-test-mock'],
      {
        cwd: process.cwd(),
        timeout: 45_000,
        maxBuffer: 10 * 1024 * 1024,
      }
    );

    expect(stderr).not.toContain('FATAL');
    expect(stdout).toContain('=== LIVE CHR SUITE SUMMARY ===');
    expect(stdout).toContain('"failed": 0');
    expect(stdout).toContain('Scenario 31');
    expect(stdout).toContain('Scenario 32');
    expect(stdout).toContain('Scenario 33');
    expect(stdout).toContain('Scenario 34');
    expect(stdout).toContain('Scenario 35');
    expect(stdout).toContain('Scenario 36');
    expect(stdout).toContain('Scenario 37');
    expect(stdout).toContain('Scenario 38');
    expect(stdout).toContain('PASS [Zero-Leak]');
  }, 60_000);
});
