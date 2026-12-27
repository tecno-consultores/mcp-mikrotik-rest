// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  PathGuardError,
  assertNoNullByte,
  assertNoSymlinkSegments,
  copyFileAtomic0600Sync,
  isPathInsideRoot,
  readFileSecureBufferSync,
  writeFileAtomic0600Sync,
} from '../security/symlinkGuard.js';

export {
  PathGuardError,
  assertNoNullByte,
  assertNoSymlinkSegments,
  copyFileAtomic0600Sync,
  isPathInsideRoot,
  readFileSecureBufferSync,
  writeFileAtomic0600Sync,
};

export function resolveSafeRootDir(rootDir: string): string {
  assertNoNullByte(rootDir);
  const resolved = path.resolve(rootDir);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export function assertParentSegmentsNoSymlink(rootDir: string, targetPath: string): void {
  assertNoNullByte(rootDir);
  assertNoNullByte(targetPath);
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);
  if (!isPathInsideRoot(resolvedRoot, resolvedTarget)) {
    throw new PathGuardError(`Path '${targetPath}' escapes root '${rootDir}'.`);
  }
  if (resolvedTarget === resolvedRoot) {
    assertNoSymlinkSegments(resolvedRoot, resolvedRoot);
    return;
  }
  const parentDir = path.dirname(resolvedTarget);
  if (isPathInsideRoot(resolvedRoot, parentDir)) {
    assertNoSymlinkSegments(resolvedRoot, parentDir);
  }
}

function safeRealpath(target: string, label: string): string {
  try {
    return fs.realpathSync(target);
  } catch {
    throw new PathGuardError(`Cannot resolve ${label} inside baselines directory.`);
  }
}

export function resolveContainedRealPath(rootDir: string, candidatePath: string): string {
  assertNoNullByte(rootDir);
  assertNoNullByte(candidatePath);
  const realRoot = safeRealpath(path.resolve(rootDir), 'baselines root');
  const resolvedCandidate = path.resolve(realRoot, candidatePath);
  if (!isPathInsideRoot(realRoot, resolvedCandidate) || resolvedCandidate === realRoot) {
    throw new PathGuardError(`Path '${candidatePath}' escapes baselines directory.`);
  }
  const realTarget = safeRealpath(resolvedCandidate, `'${candidatePath}'`);
  if (!isPathInsideRoot(realRoot, realTarget) || realTarget === realRoot) {
    throw new PathGuardError(`Resolved symlink '${candidatePath}' escapes baselines directory.`);
  }
  return realTarget;
}
