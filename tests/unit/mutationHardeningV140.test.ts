// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { MikrotikRestClient } from '../../src/mikrotik/client.js';
import { diffRouterConfig, saveGoldenSnapshot } from '../../src/services/configDiff.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

describe('Task 13: Mutation hardening for configDiff LCS, normalization & warnings', () => {
  const closables: Array<{ close(): Promise<void> }> = [];
  const tmpDirs: string[] = [];

  afterEach(async () => {
    while (closables.length > 0) {
      await closables.pop()!.close();
    }
    while (tmpDirs.length > 0) {
      fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeTmp(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tmpDirs.push(dir);
    return dir;
  }

  it('produces exact LCS unified diff across interleaved insertions, deletions, shared prefix/suffix, and non-string/boolean dynamic rows', async () => {
    const mock = new MockRouterOsServer({ identity: 'lcs-edge-01' });
    mock.state.tables['ip/address'] = [
      { '.id': '*2', address: '10.0.0.2/24', interface: 'ether2', disabled: false, mtu: 1500 },
      { '.id': '*1', address: '10.0.0.1/24', interface: 'ether1', disabled: false },
      { '.id': '*3', address: '10.0.0.99/24', interface: 'ether3', dynamic: true },
    ];
    await mock.start();
    closables.push(mock);

    const baseDir = makeTmp('mcp-lcs-');
    const env = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'lcs-edge',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_BASELINES_DIR: baseDir,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
      MIKROTIK_ALLOW_WRITES: 'true',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const client = new MikrotikRestClient(
      inv.getRouter('lcs-edge'),
      inv.getCredentials('lcs-edge')
    );
    closables.push(client);

    // 1. Capture without baseline -> has_drift MUST be false, warnings MUST be empty, sorted rows, dynamic boolean excluded, non-string serialized
    const snap = await diffRouterConfig(inv, client, { source: 'rest_snapshot' });
    const snapshotText = (snap.snapshot as string) ?? '';
    expect(snap.baseline_compared).toBe(false);
    expect(snap.has_drift).toBe(false);
    expect(snap.warnings).toEqual([]);
    expect(snapshotText).toContain('mtu=1500');
    expect(snapshotText).not.toContain('10.0.0.99/24');
    const idx1 = snapshotText.indexOf('10.0.0.1/24');
    const idx2 = snapshotText.indexOf('10.0.0.2/24');
    expect(idx1).toBeGreaterThan(-1);
    expect(idx2).toBeGreaterThan(idx1);

    // 2. Build baseline with shared prefix, interleaved middle edits, and shared suffix to exercise full LCS DP + backtracking
    const snapLines = snapshotText.split('\n');
    const mutatedBaseline = [
      ...snapLines.slice(0, 2),
      'removed-line-alpha',
      ...snapLines.slice(2, 4),
      'removed-line-beta',
      ...snapLines.slice(5),
    ].join('\n');
    const baseFile = path.join(baseDir, 'lcs-base.rsc');
    fs.writeFileSync(baseFile, mutatedBaseline, 'utf8');

    const diffRes = await diffRouterConfig(inv, client, {
      source: 'rest_snapshot',
      baseline_file_path: 'lcs-base.rsc',
    });
    const diffText = (diffRes.diff as string) ?? '';
    expect(diffRes.baseline_compared).toBe(true);
    expect(diffRes.has_drift).toBe(true);
    expect(diffText).toContain('-removed-line-alpha');
    expect(diffText).toContain('-removed-line-beta');
    expect(diffText).toContain(`+${snapLines[4]}`);
    expect(diffText).toContain('+++ lcs-edge:rest_snapshot');
    // Minimal LCS edit: shared unchanged lines MUST NOT be emitted as +/-
    const changedDiffLines = diffText
      .split('\n')
      .filter(
        (l) =>
          (l.startsWith('+') && !l.startsWith('+++')) || (l.startsWith('-') && !l.startsWith('---'))
      );
    expect(changedDiffLines).toEqual([
      '-removed-line-alpha',
      '-removed-line-beta',
      `+${snapLines[4]}`,
    ]);
    // Also verify non-string attribute formatting (no double-quoted string vs JSON value) & sorted keys
    expect(snapshotText).toContain('address=10.0.0.1/24 disabled=false interface=ether1');
    expect(snapshotText).toContain('mtu=1500');

    // 3. Large baseline exceeding MAX_LCS_CELLS triggers bounded fallback diff cleanly
    const hugeBaseline = Array.from({ length: 1100 }, (_, i) => `old-rule-${i}`).join('\n');
    fs.writeFileSync(path.join(baseDir, 'huge.rsc'), hugeBaseline, 'utf8');
    const hugeDiff = await diffRouterConfig(inv, client, {
      source: 'rest_snapshot',
      baseline_file_path: 'huge.rsc',
    });
    expect(hugeDiff.has_drift).toBe(true);
    expect((hugeDiff.diff as string) ?? '').toContain('-old-rule-0');

    // 4. export_file strips volatile RouterOS headers, preserves non-RouterOS comments, redacts SNMP community names, keeps non-SNMP names, and cleans up file
    mock.customPostHandlers.set('export', (body) => {
      const fileName = `${String(body.file)}.rsc`;
      mock.state.tables.file = [
        {
          '.id': '*F99',
          name: fileName,
          size: '512',
          contents: [
            '# 2026-12-08 10:00:00 by RouterOS 7.24.1',
            '# software id = ABCD-9999',
            '# serial number = SN123456',
            '# keep-this-operator-comment',
            'set name="outside-snmp-keep"',
            '/system identity',
            'set name="lcs-edge-01"',
            '/snmp community',
            'set [ find default=yes ] name="TopSecretComm99"',
            '/ip dns',
            'set servers=1.1.1.1',
            '',
          ].join('\n'),
        },
      ];
      return [];
    });
    const expRes = await diffRouterConfig(inv, client, { source: 'export_file' });
    const expSnap = (expRes.snapshot as string) ?? '';
    expect(expRes.has_drift).toBe(false);
    expect(expRes.warnings).toEqual([]);
    expect(expSnap).not.toContain('by RouterOS');
    expect(expSnap).not.toContain('software id');
    expect(expSnap).not.toContain('serial number');
    expect(expSnap).toContain('# keep-this-operator-comment');
    expect(expSnap).toContain('set name="outside-snmp-keep"');
    expect(expSnap).not.toContain('TopSecretComm99');
    expect(expSnap).toContain('name="[REDACTED]"');
    expect(expSnap).toContain('set name="lcs-edge-01"');
    expect(expSnap.endsWith('\n')).toBe(false);
    expect(mock.state.tables.file).toHaveLength(0);

    // 5. saveGoldenSnapshot returns clean sha256 and empty warnings on valid path
    const saved = saveGoldenSnapshot({
      baselinesDir: baseDir,
      targetPath: 'golden.rsc',
      content: expSnap,
      writeSha256Sidecar: true,
    });
    expect(saved.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.sha256_sidecar_path).toContain('golden.rsc.sha256');
    expect(saved.warnings).toBeUndefined();

    // 6. save_golden_snapshot via diffRouterConfig preserves baseline_compared=false & warnings
    const savedViaDiff = await diffRouterConfig(inv, client, {
      source: 'rest_snapshot',
      baseline_file_path: 'golden-via-diff.rsc',
      save_golden_snapshot: true,
      write_sha256_sidecar: true,
    });
    expect(savedViaDiff.golden_snapshot_saved).toBe(true);
    expect(savedViaDiff.baseline_compared).toBe(false);
    expect(savedViaDiff.has_drift).toBe(false);
    expect(savedViaDiff.warnings).toEqual([]);
  });
});
