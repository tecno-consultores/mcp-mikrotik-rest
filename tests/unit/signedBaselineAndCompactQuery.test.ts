// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseRuntimeEnv } from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import {
  MikrotikClientRegistry,
  MikrotikRestClient,
  type CircuitBreakerSnapshot,
} from '../../src/mikrotik/client.js';
import type { ScopedPrincipal } from '../../src/security/rbac.js';
import {
  BaselineIntegrityError,
  diffRouterConfig,
  saveGoldenSnapshot,
} from '../../src/services/configDiff.js';
import { FleetStatusCache, listFleetRouters } from '../../src/services/diagnostics/inventory.js';
import { executeReadonlyQuery } from '../../src/services/diagnostics/logs.js';
import { PathGuardError } from '../../src/utils/pathGuard.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

interface Ed25519TestKeyPair {
  readonly privateKey: crypto.KeyObject;
  readonly publicPem: string;
}

function makeEd25519KeyPair(): Ed25519TestKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return { privateKey, publicPem };
}

const isDigestMismatch = (err: unknown): boolean =>
  err instanceof BaselineIntegrityError && err.code === 'BASELINE_DIGEST_MISMATCH';

const isSignatureInvalid = (err: unknown): boolean =>
  err instanceof BaselineIntegrityError && err.code === 'BASELINE_SIGNATURE_INVALID';

describe('Signed Baselines, Golden Snapshots, Compact Queries & Fleet RBAC', () => {
  let mock: MockRouterOsServer;
  let labMock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer({ identity: 'edge-01.isp.local', version: '7.24.1 (stable)' });
    labMock = new MockRouterOsServer({
      identity: 'lab-01.internal',
      version: '7.22.0 (stable)',
      chrMode: true,
    });
    await Promise.all([mock.start(), labMock.start()]);
  });

  afterAll(async () => {
    await Promise.all([mock.close(), labMock.close()]);
  });

  function buildFleet(
    options: {
      readonly baselinesDir?: string;
      readonly baselinePubkeyPath?: string;
      readonly goldenPath?: string;
      readonly enableMutations?: boolean;
      readonly includeOfflineRouter?: boolean;
    } = {}
  ) {
    const dir = makeTempDir('mcp-fleet-');
    const invFile = path.join(dir, 'fleet.yaml');
    const lines = [
      'routers:',
      '  - router_id: edge-01',
      '    name: Edge 01',
      `    host: ${mock.origin}`,
      `    username: ${mock.username}`,
      '    password_env: EDGE_PW',
      '    role: EDGE_BGP',
      '    tags: [edge, prod]',
      `    tls_fingerprint_sha256: ${mock.fingerprintSha256}`,
      `    allow_writes: ${options.enableMutations ? 'true' : 'false'}`,
      ...(options.goldenPath ? [`    golden_rsc_path: ${options.goldenPath}`] : []),
      '  - router_id: lab-01',
      '    name: Lab 01',
      `    host: ${labMock.origin}`,
      `    username: ${labMock.username}`,
      '    password_env: LAB_PW',
      '    role: ACCESS',
      '    tags: [lab]',
      `    tls_fingerprint_sha256: ${labMock.fingerprintSha256}`,
      '    allow_writes: false',
    ];
    if (options.includeOfflineRouter) {
      lines.push(
        '  - router_id: dead-01',
        '    name: Dead Router',
        '    host: https://127.0.0.1:1',
        '    username: admin',
        '    password_env: LAB_PW',
        '    role: CORP',
        '    tags: [offline]',
        '    allow_insecure_tls: true',
        '    allow_writes: false'
      );
    }
    fs.writeFileSync(invFile, lines.join('\n'), { mode: 0o600 });
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invFile,
      MIKROTIK_ENABLE_MUTATIONS: options.enableMutations ? 'true' : 'false',
      ...(options.baselinesDir ? { MIKROTIK_BASELINES_DIR: options.baselinesDir } : {}),
      ...(options.baselinePubkeyPath
        ? { MIKROTIK_BASELINE_PUBKEY_PATH: options.baselinePubkeyPath }
        : {}),
      EDGE_PW: mock.password,
      LAB_PW: labMock.password,
    };
    const cfg = parseRuntimeEnv(env);
    const inventory = loadFleetInventory(cfg, env);
    const clients = new MikrotikClientRegistry(inventory);
    return { inventory, clients };
  }

  describe('diffRouterConfig SHA-256 and Ed25519 integrity verification', () => {
    it('verifies SHA-256 via options and .sha256 sidecar and fails closed on mismatch', async () => {
      const baseDir = makeTempDir('mcp-sha-');
      const baselinePath = path.join(baseDir, 'golden.rsc');
      const baselineText = '/system/identity\nset name=old-edge\n';
      fs.writeFileSync(baselinePath, baselineText, 'utf8');
      const digest = sha256Hex(baselineText);

      const { inventory, clients } = buildFleet({
        baselinesDir: baseDir,
        goldenPath: 'golden.rsc',
      });
      try {
        const edge = clients.getClient('edge-01');

        // Backward compatible without any integrity options or sidecar
        const plain = await diffRouterConfig(inventory, edge, { compare_with_golden: true });
        expect(plain.baseline_compared).toBe(true);
        expect(plain.baseline_sha256).toBe(digest);
        expect(plain.baseline_integrity).toEqual({
          sha256_verified: false,
          signature_verified: false,
        });

        // Match via camelCase expectedBaselineSha256 (uppercase input normalized)
        const camelOk = await diffRouterConfig(inventory, edge, {
          compare_with_golden: true,
          expectedBaselineSha256: `  ${digest.toUpperCase()}  `,
        });
        expect(camelOk.baseline_integrity).toEqual({
          sha256_verified: true,
          signature_verified: false,
        });

        // Match via snake_case expected_baseline_sha256
        const snakeOk = await diffRouterConfig(inventory, edge, {
          compare_with_golden: true,
          expected_baseline_sha256: digest,
        });
        expect(snakeOk.baseline_integrity).toEqual({
          sha256_verified: true,
          signature_verified: false,
        });

        // Mismatched expected SHA-256 -> BASELINE_DIGEST_MISMATCH
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            expectedBaselineSha256: '0'.repeat(64),
          })
        ).rejects.toSatisfy(isDigestMismatch);

        // Malformed expected SHA-256 -> BASELINE_DIGEST_MISMATCH
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            expectedBaselineSha256: 'not-a-sha256',
          })
        ).rejects.toSatisfy(isDigestMismatch);

        // Companion .sha256 sidecar (sha256sum format)
        const sidecarPath = `${baselinePath}.sha256`;
        fs.writeFileSync(sidecarPath, `${digest}  golden.rsc\n`, 'utf8');
        const sidecarOk = await diffRouterConfig(inventory, edge, { compare_with_golden: true });
        expect(sidecarOk.baseline_integrity).toEqual({
          sha256_verified: true,
          signature_verified: false,
        });

        // Tamper baseline -> .sha256 mismatch fails closed
        fs.writeFileSync(baselinePath, `${baselineText}# tampered\n`, 'utf8');
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isDigestMismatch);
        fs.writeFileSync(baselinePath, baselineText, 'utf8');

        // Malformed .sha256 sidecar fails closed
        fs.writeFileSync(sidecarPath, '\n   \n', 'utf8');
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isDigestMismatch);

        // Symlink .sha256 sidecar fails closed
        fs.unlinkSync(sidecarPath);
        const decoyPath = path.join(baseDir, 'decoy.txt');
        fs.writeFileSync(decoyPath, `${digest}\n`, 'utf8');
        fs.symlinkSync(decoyPath, sidecarPath);
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isDigestMismatch);
      } finally {
        await clients.closeAll();
      }
    });

    it('verifies detached Ed25519 signatures (base64 & raw) and fails closed on errors', async () => {
      const baseDir = makeTempDir('mcp-ed25519-');
      const keyDir = makeTempDir('mcp-keys-');
      const baselinePath = path.join(baseDir, 'signed.rsc');
      const sigPath = `${baselinePath}.sig`;
      const baselineBytes = Buffer.from('/system/identity\nset name=signed-edge\n', 'utf8');
      fs.writeFileSync(baselinePath, baselineBytes);

      const { privateKey, publicPem } = makeEd25519KeyPair();
      const pubkeyPath = path.join(keyDir, 'baseline.pub.pem');
      fs.writeFileSync(pubkeyPath, publicPem, { mode: 0o600 });

      const sigRaw = crypto.sign(null, baselineBytes, privateKey);
      expect(sigRaw.length).toBe(64);

      const { inventory, clients } = buildFleet({
        baselinesDir: baseDir,
        baselinePubkeyPath: pubkeyPath,
        goldenPath: 'signed.rsc',
      });
      try {
        const edge = clients.getClient('edge-01');

        // Missing .sig fails closed with BASELINE_SIGNATURE_INVALID
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Valid base64 .sig with trailing newline succeeds
        fs.writeFileSync(sigPath, `${sigRaw.toString('base64')}\n`, 'utf8');
        const b64Ok = await diffRouterConfig(inventory, edge, {
          compare_with_golden: true,
          expectedBaselineSha256: sha256Hex(baselineBytes),
        });
        expect(b64Ok.baseline_integrity).toEqual({
          sha256_verified: true,
          signature_verified: true,
        });

        // Valid unpadded 86-char base64 .sig succeeds
        fs.writeFileSync(sigPath, sigRaw.toString('base64').slice(0, 86), 'utf8');
        const unpaddedOk = await diffRouterConfig(inventory, edge, { compare_with_golden: true });
        expect(unpaddedOk.baseline_integrity).toEqual({
          sha256_verified: false,
          signature_verified: true,
        });

        // Valid raw 64-byte binary .sig succeeds
        fs.writeFileSync(sigPath, sigRaw);
        const rawOk = await diffRouterConfig(inventory, edge, { compare_with_golden: true });
        expect(rawOk.baseline_integrity).toEqual({
          sha256_verified: false,
          signature_verified: true,
        });

        // Tampered baseline bytes fail closed
        fs.writeFileSync(baselinePath, Buffer.from('/system/identity\nset name=evil\n', 'utf8'));
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);
        fs.writeFileSync(baselinePath, baselineBytes);

        // Signature from different Ed25519 keypair fails closed
        const otherKey = makeEd25519KeyPair();
        const otherSig = crypto.sign(null, baselineBytes, otherKey.privateKey);
        fs.writeFileSync(sigPath, otherSig.toString('base64'), 'utf8');
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Malformed .sig (bad length / bad chars) fails closed
        fs.writeFileSync(sigPath, 'not-a-valid-signature', 'utf8');
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Non-canonical trailing base64 bits (86th char 'B' has non-zero low 4 bits) fails closed
        const nonCanonicalB64 = `${sigRaw.toString('base64').slice(0, 85)}B==`;
        fs.writeFileSync(sigPath, nonCanonicalB64, 'utf8');
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Restore valid sig, then test invalid pubkey overrides
        fs.writeFileSync(sigPath, sigRaw.toString('base64'), 'utf8');

        // Missing pubkey file -> BASELINE_SIGNATURE_INVALID
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            baselinePubkeyPath: path.join(keyDir, 'missing.pub.pem'),
          })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Non-ENOENT lstat error (file as parent dir -> ENOTDIR) -> BASELINE_SIGNATURE_INVALID
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            baseline_pubkey_path: path.join(pubkeyPath, 'child.pem'),
          })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Private key PEM rejected
        const privPath = path.join(keyDir, 'priv.pem');
        const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
        fs.writeFileSync(privPath, privPem, { mode: 0o600 });
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            baselinePubkeyPath: privPath,
          })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Corrupted PEM rejected
        const badPemPath = path.join(keyDir, 'corrupt.pem');
        const badPem = '-----BEGIN PUBLIC KEY-----\nBROKEN\n-----END PUBLIC KEY-----';
        fs.writeFileSync(badPemPath, badPem);
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            baselinePubkeyPath: badPemPath,
          })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Non-Ed25519 (RSA-2048) public key rejected
        const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
        const rsaPubPath = path.join(keyDir, 'rsa.pub.pem');
        const rsaPubPem = rsaPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
        fs.writeFileSync(rsaPubPath, rsaPubPem, { mode: 0o600 });
        await expect(
          diffRouterConfig(inventory, edge, {
            compare_with_golden: true,
            baselinePubkeyPath: rsaPubPath,
          })
        ).rejects.toSatisfy(isSignatureInvalid);

        // Symlink .sig rejected
        fs.unlinkSync(sigPath);
        const realSigCopy = path.join(keyDir, 'real.sig');
        fs.writeFileSync(realSigCopy, sigRaw);
        fs.symlinkSync(realSigCopy, sigPath);
        await expect(
          diffRouterConfig(inventory, edge, { compare_with_golden: true })
        ).rejects.toSatisfy(isSignatureInvalid);
      } finally {
        await clients.closeAll();
      }
    });
  });

  describe('saveGoldenSnapshot and diffRouterConfig save_golden_snapshot', () => {
    it('writes 0600 golden snapshots with optional .sha256 and blocks traversal/symlinks', async () => {
      const baseDir = makeTempDir('mcp-golden-');
      const outsideDir = makeTempDir('mcp-outside-');

      // Direct saveGoldenSnapshot with nested dir and .sha256 sidecar
      const saved = saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'prod/edge-01.rsc',
        content: '/system/identity\nset name=edge-01\n',
        writeSha256Sidecar: true,
      });
      expect(saved.mode).toBe('0600');
      expect(saved.sha256).toBe(sha256Hex('/system/identity\nset name=edge-01\n'));
      expect(saved.sha256_sidecar_path).toBe(`${saved.path}.sha256`);
      expect(fs.statSync(saved.path).mode & 0o777).toBe(0o600);
      expect(fs.statSync(saved.sha256_sidecar_path!).mode & 0o777).toBe(0o600);

      // Overwriting a looser-permission existing file tightens it back to 0600 and refreshes existing .sha256
      fs.chmodSync(saved.path, 0o644);
      const overwritten = saveGoldenSnapshot({
        baselinesDir: baseDir,
        targetPath: 'prod/edge-01.rsc',
        content: '/system/identity\nset name=edge-01-v2\n',
      });
      expect(overwritten.sha256_sidecar_path).toBe(`${overwritten.path}.sha256`);
      expect(fs.statSync(overwritten.path).mode & 0o777).toBe(0o600);

      // Path traversal, root, missing root dir, directory target, and symlinks blocked
      const escapeOpts = { baselinesDir: baseDir, targetPath: '../escape.rsc', content: 'x' };
      expect(() => saveGoldenSnapshot(escapeOpts)).toThrow(PathGuardError);

      const rootOpts = { baselinesDir: baseDir, targetPath: '.', content: 'x' };
      expect(() => saveGoldenSnapshot(rootOpts)).toThrow(PathGuardError);

      const missingRoot = path.join(baseDir, 'missing-root');
      const missingOpts = { baselinesDir: missingRoot, targetPath: 'a.rsc', content: 'x' };
      expect(() => saveGoldenSnapshot(missingOpts)).toThrow(PathGuardError);

      const dirTargetOpts = { baselinesDir: baseDir, targetPath: 'prod', content: 'x' };
      expect(() => saveGoldenSnapshot(dirTargetOpts)).toThrow(PathGuardError);

      // Symlink target rejected
      const outsideFile = path.join(outsideDir, 'target.rsc');
      fs.writeFileSync(outsideFile, 'outside', 'utf8');
      fs.symlinkSync(outsideFile, path.join(baseDir, 'link.rsc'));
      const symTargetOpts = { baselinesDir: baseDir, targetPath: 'link.rsc', content: 'evil' };
      expect(() => saveGoldenSnapshot(symTargetOpts)).toThrow(PathGuardError);

      // Symlink parent directory rejected
      fs.symlinkSync(outsideDir, path.join(baseDir, 'linkdir'));
      const symDirOpts = { baselinesDir: baseDir, targetPath: 'linkdir/child.rsc', content: 'x' };
      expect(() => saveGoldenSnapshot(symDirOpts)).toThrow(PathGuardError);

      // Symlink .sha256 sidecar target rejected
      fs.symlinkSync(outsideFile, path.join(baseDir, 'sidecar-link.rsc.sha256'));
      const symSidecarOpts = {
        baselinesDir: baseDir,
        targetPath: 'sidecar-link.rsc',
        content: 'safe',
        writeSha256Sidecar: true,
      };
      expect(() => saveGoldenSnapshot(symSidecarOpts)).toThrow(PathGuardError);

      // Read-only fleet rejects save_golden_snapshot=true fail-closed
      const { inventory: roInv, clients: roClients } = buildFleet({
        baselinesDir: baseDir,
        goldenPath: 'captured/edge-01.rsc',
        enableMutations: false,
      });
      try {
        await expect(
          diffRouterConfig(roInv, roClients.getClient('edge-01'), {
            save_golden_snapshot: true,
          })
        ).rejects.toThrow(/save_golden_snapshot=true requires/);
      } finally {
        await roClients.closeAll();
      }

      // Integration via diffRouterConfig save_golden_snapshot + subsequent verified compare
      const { inventory, clients } = buildFleet({
        baselinesDir: baseDir,
        goldenPath: 'captured/edge-01.rsc',
        enableMutations: true,
      });
      try {
        const edge = clients.getClient('edge-01');
        const saveRes = await diffRouterConfig(inventory, edge, {
          save_golden_snapshot: true,
          write_sha256_sidecar: true,
        });
        expect(saveRes.golden_snapshot_saved).toBe(true);
        expect(saveRes.saved_sha256_sidecar_path).toBeDefined();
        const savedPath = saveRes.saved_golden_path as string;
        expect(fs.statSync(savedPath).mode & 0o777).toBe(0o600);

        // Save via explicit baseline_file_path without sidecar
        const customSave = await diffRouterConfig(inventory, edge, {
          save_golden_snapshot: true,
          baseline_file_path: 'custom-snapshot.rsc',
        });
        expect(customSave.golden_snapshot_saved).toBe(true);
        expect(customSave.saved_sha256_sidecar_path).toBeUndefined();

        const verifyRes = await diffRouterConfig(inventory, edge, { compare_with_golden: true });
        expect(verifyRes.has_drift).toBe(false);
        expect(verifyRes.baseline_integrity).toEqual({
          sha256_verified: true,
          signature_verified: false,
        });
      } finally {
        await clients.closeAll();
      }

      // Missing baselinesDir or missing target path throws cleanly
      const { inventory: noDirInv, clients: noDirClients } = buildFleet({
        goldenPath: 'edge.rsc',
        enableMutations: true,
      });
      const { inventory: noTargetInv, clients: noTargetClients } = buildFleet({
        baselinesDir: baseDir,
        enableMutations: true,
      });
      try {
        await expect(
          diffRouterConfig(noDirInv, noDirClients.getClient('edge-01'), {
            save_golden_snapshot: true,
          })
        ).rejects.toThrow(/MIKROTIK_BASELINES_DIR/);
        await expect(
          diffRouterConfig(noTargetInv, noTargetClients.getClient('edge-01'), {
            save_golden_snapshot: true,
          })
        ).rejects.toThrow(/golden_rsc_path/);
      } finally {
        await Promise.all([noDirClients.closeAll(), noTargetClients.closeAll()]);
      }
    });
  });

  describe('executeReadonlyQuery pagination, compact mode, and proplist_hint', () => {
    it('paginates with offset/has_more, compacts volatile counters, and emits proplist_hint', async () => {
      const { clients } = buildFleet();
      const savedIfaces = [...(mock.state.tables.interface ?? [])];
      mock.state.tables.interface = Array.from({ length: 5 }, (_, idx) => ({
        '.id': `*${idx + 1}`,
        name: `ether${idx + 1}`,
        type: 'ether',
        running: 'true',
        disabled: 'false',
        mtu: '1500',
        l2mtu: '1580',
        'rx-byte': String(1000 * (idx + 1)),
        'tx-byte': String(2000 * (idx + 1)),
        'rx-drop': '0',
        'tx-drop': '0',
        'link-downs': '1',
      }));

      try {
        const edge = clients.getClient('edge-01');

        // Page 1 (default offset=0, compact=false) -> wide rows trigger proplist_hint
        const page1 = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 2,
        });
        expect(page1.total_available).toBe(5);
        expect(page1.offset).toBe(0);
        expect(page1.returned_count).toBe(2);
        expect(page1.total_returned).toBe(2);
        expect(page1.has_more).toBe(true);
        expect(page1.truncated).toBe(true);
        expect(page1.compact).toBe(false);
        expect(typeof page1.proplist_hint).toBe('string');
        const p1Items = page1.items as Record<string, unknown>[];
        expect(p1Items[0]?.name).toBe('ether1');
        expect(p1Items[0]?.['rx-byte']).toBe('1000');

        // Page 2 with offset=2, compact=true -> strips volatile counters without mutating source
        const page2 = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 2,
          offset: 2,
          compact: true,
        });
        expect(page2.total_available).toBe(5);
        expect(page2.offset).toBe(2);
        expect(page2.returned_count).toBe(2);
        expect(page2.has_more).toBe(true);
        expect(page2.compact).toBe(true);
        const p2Items = page2.items as Record<string, unknown>[];
        expect(p2Items[0]?.name).toBe('ether3');
        expect(p2Items[0]?.['rx-byte']).toBeUndefined();
        expect(p2Items[0]?.['tx-byte']).toBeUndefined();
        expect(p2Items[0]?.['link-downs']).toBeUndefined();
        expect(p2Items[0]?.mtu).toBe('1500');
        // Reduced below wide threshold -> no proplist_hint
        expect(page2.proplist_hint).toBeUndefined();

        // Final page (offset=4, limit=2) -> 1 item, has_more=false
        const page3 = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 2,
          offset: 4,
        });
        expect(page3.returned_count).toBe(1);
        expect(page3.has_more).toBe(false);
        expect(page3.truncated).toBe(false);

        // Past-the-end offset + negative/NaN offset normalization
        const pastEnd = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 2,
          offset: 50,
        });
        expect(pastEnd.returned_count).toBe(0);
        expect(pastEnd.has_more).toBe(false);

        const negOffset = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 1,
          offset: -5,
        });
        expect(negOffset.offset).toBe(0);
        const nanOffset = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          limit: 1,
          offset: Number.NaN,
        });
        expect(nanOffset.offset).toBe(0);

        // Explicit proplist suppresses proplist_hint
        const withProplist = await executeReadonlyQuery(edge, {
          ros_path: 'interface',
          proplist: ['name', 'type'],
        });
        expect(withProplist.proplist_hint).toBeUndefined();
      } finally {
        mock.state.tables.interface = savedIfaces;
        await clients.closeAll();
      }
    });
  });

  describe('listFleetRouters RBAC principal filtering & circuit_breaker snapshots', () => {
    it('filters visible routers by ScopedPrincipal and reports circuit_breaker state', async () => {
      const { inventory, clients } = buildFleet({ includeOfflineRouter: true });
      const cache = new FleetStatusCache();

      const edgeOnlyPrincipal: ScopedPrincipal = {
        principalId: 'noc-edge-operator',
        authMethod: 'scoped_token_env',
        role: 'viewer',
        scopes: new Set(['mikrotik:read']),
        toolsetProfile: 'noc-l1',
        allowedRoles: new Set(['EDGE_BGP']),
      };

      const labTagPrincipal: ScopedPrincipal = {
        principalId: 'lab-engineer',
        authMethod: 'jwt_pem',
        role: 'viewer',
        scopes: new Set(['mikrotik:read']),
        toolsetProfile: 'noc-l1',
        allowedTags: new Set(['lab']),
      };

      try {
        // Passive summary respects principal and defaults circuit_breaker to CLOSED
        const passiveEdge = cache.getPassiveSummary(inventory, edgeOnlyPrincipal);
        expect(passiveEdge.map((r) => r.router_id)).toEqual(['edge-01']);
        expect(passiveEdge[0]?.circuit_breaker).toEqual({
          state: 'CLOSED',
          consecutiveFailures: 0,
          openUntilMs: null,
        });

        // listFleetRouters with principal filters strictly to visible routers
        labMock.requests.length = 0;
        const edgeList = await listFleetRouters(inventory, clients, cache, {
          principal: edgeOnlyPrincipal,
        });
        expect(edgeList.total).toBe(1);
        expect(edgeList.routers[0]?.router_id).toBe('edge-01');
        expect(edgeList.routers[0]?.status).toBe('online');
        expect(edgeList.routers[0]?.circuit_breaker.state).toBe('CLOSED');
        // Hidden router lab-01 was never probed!
        expect(labMock.requests).toHaveLength(0);

        const labList = await listFleetRouters(inventory, clients, cache, {
          principal: labTagPrincipal,
        });
        expect(labList.total).toBe(1);
        expect(labList.routers[0]?.router_id).toBe('lab-01');

        // Repeated probes against dead-01 trip its real RouterCircuitBreaker to OPEN
        await listFleetRouters(inventory, clients, cache, { role_filter: 'CORP' });
        const secondDead = await listFleetRouters(inventory, clients, cache, {
          role_filter: 'CORP',
        });
        const deadCircuit = secondDead.routers[0]?.circuit_breaker;
        expect(secondDead.routers[0]?.status).toBe('offline');
        expect(deadCircuit?.state).toBe('OPEN');
        expect(deadCircuit?.consecutiveFailures).toBeGreaterThanOrEqual(3);
        expect(deadCircuit?.openUntilMs).not.toBeNull();

        // Passive summary refreshes cached entry circuit_breaker when lookup is supplied
        const customSnapshot: CircuitBreakerSnapshot = {
          state: 'HALF_OPEN',
          consecutiveFailures: 3,
          openUntilMs: null,
        };
        const customLookup = (id: string): CircuitBreakerSnapshot | undefined =>
          id === 'edge-01' ? customSnapshot : undefined;
        const passiveRefreshed = cache.getPassiveSummary(
          inventory,
          edgeOnlyPrincipal,
          customLookup
        );
        expect(passiveRefreshed[0]?.circuit_breaker).toEqual(customSnapshot);

        // Undefined lookup and failing registry lookup both fall back to CLOSED
        const passiveDefault = cache.getPassiveSummary(inventory, labTagPrincipal, () => undefined);
        expect(passiveDefault[0]?.circuit_breaker.state).toBe('CLOSED');

        const failingRegistry = {
          getClient: (): MikrotikRestClient => {
            throw new Error('registry error');
          },
        };
        const passiveErr = cache.getPassiveSummary(inventory, labTagPrincipal, failingRegistry);
        expect(passiveErr[0]?.circuit_breaker.state).toBe('CLOSED');

        // Custom circuit_breaker_lookup override and minimal client without getCircuitSnapshot
        const customOverride = await listFleetRouters(inventory, clients, cache, {
          principal: edgeOnlyPrincipal,
          circuit_breaker_lookup: () => customSnapshot,
        });
        expect(customOverride.routers[0]?.circuit_breaker).toEqual(customSnapshot);

        const minimalClient = {
          router: inventory.getRouter('edge-01'),
          get: async (): Promise<Record<string, unknown>> => ({ name: 'minimal' }),
        } as unknown as MikrotikRestClient;
        const minimalRegistry = {
          getClient: (): MikrotikRestClient => minimalClient,
        } as unknown as MikrotikClientRegistry;
        const minimalList = await listFleetRouters(inventory, minimalRegistry, cache, {
          principal: edgeOnlyPrincipal,
        });
        expect(minimalList.routers[0]?.circuit_breaker.state).toBe('CLOSED');
      } finally {
        await clients.closeAll();
      }
    });
  });
});
