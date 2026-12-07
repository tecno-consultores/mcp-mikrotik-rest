// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';

export class PathGuardError extends Error {
  readonly code = 'PATH_GUARD_VIOLATION';
  constructor(message: string) {
    super(message);
    this.name = 'PathGuardError';
  }
}

export function assertNoNullByte(raw: string): void {
  if (raw.includes('\0')) {
    throw new PathGuardError('Path contains NUL byte.');
  }
}

export function isPathInsideRoot(rootDir: string, candidatePath: string): boolean {
  const rel = path.relative(rootDir, candidatePath);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function tryLstatSync(segmentPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(segmentPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function assertSegmentNotSymlink(segmentPath: string): boolean {
  const stat = tryLstatSync(segmentPath);
  if (!stat) {
    return false;
  }
  if (stat.isSymbolicLink()) {
    throw new PathGuardError(`Symlink segment detected at '${segmentPath}'.`);
  }
  return true;
}

function walkNonSymlinkSegments(resolvedRoot: string, rel: string): void {
  let current = resolvedRoot;
  for (const segment of rel.split(path.sep)) {
    current = path.join(current, segment);
    if (!assertSegmentNotSymlink(current)) {
      return;
    }
  }
}

export function assertNoSymlinkSegments(rootDir: string, targetPath: string): void {
  assertNoNullByte(rootDir);
  assertNoNullByte(targetPath);
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);
  if (!isPathInsideRoot(resolvedRoot, resolvedTarget)) {
    throw new PathGuardError(`Path '${targetPath}' escapes root '${rootDir}'.`);
  }
  if (!assertSegmentNotSymlink(resolvedRoot)) {
    return;
  }
  const rel = path.relative(resolvedRoot, resolvedTarget);
  if (rel !== '') {
    walkNonSymlinkSegments(resolvedRoot, rel);
  }
}
