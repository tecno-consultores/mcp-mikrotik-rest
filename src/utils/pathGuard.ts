// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  PathGuardError,
  type SymlinkBoundaryRoots,
  assertNoNullByte,
  assertNoSymlinkSegments,
  assertSafeTargetPath,
  copyFileAtomic0600Sync,
  hasRawTraversalSegment,
  isPathInsideRoot,
  readFileSecureBufferSync,
  resolveCanonicalSymlinkTarget,
  resolveSafeRootDir,
  resolveSymlinkBoundary,
  writeFileAtomic0600Sync,
} from '../security/symlinkGuard.js';

export {
  PathGuardError,
  type SymlinkBoundaryRoots,
  assertNoNullByte,
  assertNoSymlinkSegments,
  assertSafeTargetPath,
  copyFileAtomic0600Sync,
  hasRawTraversalSegment,
  isPathInsideRoot,
  readFileSecureBufferSync,
  resolveCanonicalSymlinkTarget,
  resolveSafeRootDir,
  resolveSymlinkBoundary,
  writeFileAtomic0600Sync,
};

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
  assertNoSymlinkSegments(resolvedRoot, parentDir);
}

function safeRealpath(target: string, label: string): string {
  try {
    return fs.realpathSync(target);
  } catch {
    throw new PathGuardError(`Cannot resolve ${label} inside baselines directory.`);
  }
}

function isStrictChildPath(root: string, candidate: string): boolean {
  return isPathInsideRoot(root, candidate) && candidate !== root;
}

export function resolveLexicalChildPath(
  rootDir: string,
  realRoot: string,
  candidatePath: string,
  label = 'baselines directory'
): string {
  const resolvedRoot = path.resolve(rootDir);
  const fromReal = path.resolve(realRoot, candidatePath);
  if (isStrictChildPath(realRoot, fromReal)) {
    return fromReal;
  }
  const fromLexical = path.resolve(resolvedRoot, candidatePath);
  if (isStrictChildPath(resolvedRoot, fromLexical)) {
    return path.join(realRoot, path.relative(resolvedRoot, fromLexical));
  }
  throw new PathGuardError(`Path '${candidatePath}' escapes ${label}.`);
}

export function resolveContainedRealPath(rootDir: string, candidatePath: string): string {
  assertNoNullByte(rootDir);
  assertNoNullByte(candidatePath);
  const realRoot = safeRealpath(path.resolve(rootDir), 'baselines root');
  const resolvedCandidate = resolveLexicalChildPath(rootDir, realRoot, candidatePath);
  const realTarget = safeRealpath(resolvedCandidate, `'${candidatePath}'`);
  if (!isStrictChildPath(realRoot, realTarget)) {
    throw new PathGuardError(`Resolved symlink '${candidatePath}' escapes baselines directory.`);
  }
  return realTarget;
}
