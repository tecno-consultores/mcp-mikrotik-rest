// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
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

export function hasRawTraversalSegment(raw: string): boolean {
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(raw);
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

export interface SecureReadOptions {
  readonly label: string;
  readonly allowSymlinks?: boolean;
  readonly forbiddenModeMask?: number;
  readonly skipPermsCheck?: boolean;
  readonly platform?: NodeJS.Platform;
  readonly makeError: (message: string) => Error;
}

function resolveSecureOpenFlags(allowSymlinks: boolean): number {
  const noFollow = !allowSymlinks && fs.constants.O_NOFOLLOW ? fs.constants.O_NOFOLLOW : 0;
  const nonBlock = fs.constants.O_NONBLOCK ?? 0;
  return fs.constants.O_RDONLY | noFollow | nonBlock;
}

function openFileNoFollow(
  filePath: string,
  allowSymlinks: boolean,
  label: string,
  makeError: (message: string) => Error
): number {
  try {
    return fs.openSync(filePath, resolveSecureOpenFlags(allowSymlinks));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw makeError(`${label} path '${filePath}' must be a regular non-symlink file.`);
    }
    throw makeError(`Cannot read ${label} file at '${filePath}'.`);
  }
}

function assertFdIsRegularFile(stat: fs.Stats, filePath: string, opts: SecureReadOptions): void {
  if (!stat.isFile()) {
    const suffix = opts.allowSymlinks ? 'regular file' : 'regular non-symlink file';
    throw opts.makeError(`${opts.label} path '${filePath}' must be a ${suffix}.`);
  }
}

function shouldEnforcePermissions(mask: number, opts: SecureReadOptions): boolean {
  const platform = opts.platform ?? process.platform;
  return mask !== 0 && !opts.skipPermsCheck && platform !== 'win32';
}

function assertFdRegularAndPerms(fd: number, filePath: string, opts: SecureReadOptions): void {
  const stat = fs.fstatSync(fd);
  assertFdIsRegularFile(stat, filePath, opts);
  const mask = opts.forbiddenModeMask ?? 0;
  if (!shouldEnforcePermissions(mask, opts) || (stat.mode & mask) === 0) {
    return;
  }
  const octal = (stat.mode & 0o777).toString(8).padStart(4, '0');
  const suggested = mask === 0o077 ? '0600' : '0644';
  throw opts.makeError(
    `Insecure ${opts.label} permissions (${octal}) on '${filePath}'. Run: chmod ${suggested} "${filePath}".`
  );
}

export function readFileSecureBufferSync(filePath: string, opts: SecureReadOptions): Buffer {
  assertNoNullByte(filePath);
  const allowSymlinks = opts.allowSymlinks === true;
  const fd = openFileNoFollow(filePath, allowSymlinks, opts.label, opts.makeError);
  try {
    assertFdRegularAndPerms(fd, filePath, opts);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function writeFdAtomic0600(tmpPath: string, data: string | Buffer): void {
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    if (typeof data === 'string') {
      fs.writeFileSync(fd, data, 'utf8');
    } else {
      fs.writeFileSync(fd, data);
    }
    fs.fchmodSync(fd, 0o600);
  } finally {
    fs.closeSync(fd);
  }
}

export function writeFileAtomic0600Sync(targetPath: string, data: string | Buffer): void {
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`
  );
  try {
    writeFdAtomic0600(tmpPath, data);
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }
}

export function copyFileAtomic0600Sync(srcPath: string, destPath: string): void {
  const bytes = readFileSecureBufferSync(srcPath, {
    label: 'backup source file',
    allowSymlinks: false,
    skipPermsCheck: true,
    makeError: (message) => new PathGuardError(message),
  });
  writeFileAtomic0600Sync(destPath, bytes);
}

export function resolveSafeRootDir(rootDir: string): string {
  assertNoNullByte(rootDir);
  const resolved = path.resolve(rootDir);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

export interface SymlinkBoundaryRoots {
  readonly homeDir?: string;
  readonly cwd?: string;
  readonly tmpDir?: string;
}

interface BoundaryCandidate {
  readonly lexical: string;
  readonly canonical: string;
}

function buildBoundaryCandidate(root: string | undefined): readonly BoundaryCandidate[] {
  if (!root) {
    return [];
  }
  const lexical = path.resolve(root);
  const canonical = resolveSafeRootDir(lexical);
  return lexical === canonical
    ? [{ lexical, canonical }]
    : [
        { lexical, canonical },
        { lexical: canonical, canonical },
      ];
}

function pickClosestCandidate(
  resolvedTarget: string,
  candidates: readonly BoundaryCandidate[]
): BoundaryCandidate | undefined {
  return candidates
    .filter((candidate) => isPathInsideRoot(candidate.lexical, resolvedTarget))
    .toSorted((a, b) => b.lexical.length - a.lexical.length)[0];
}

function resolveTargetCandidate(
  match: BoundaryCandidate | undefined,
  resolvedTarget: string
): { readonly boundary: string; readonly targetPath: string } {
  if (!match) {
    return { boundary: path.parse(resolvedTarget).root, targetPath: resolvedTarget };
  }
  const rel = path.relative(match.lexical, resolvedTarget);
  return {
    boundary: match.canonical,
    targetPath: rel === '' ? match.canonical : path.join(match.canonical, rel),
  };
}

function resolveTrustedEnvPwd(cwd: string | undefined): string | undefined {
  const envPwd = process.env.PWD;
  if (!cwd || !envPwd) {
    return undefined;
  }
  return resolveSafeRootDir(envPwd) === resolveSafeRootDir(cwd) ? envPwd : undefined;
}

export function resolveCanonicalSymlinkTarget(
  targetPath: string,
  roots: SymlinkBoundaryRoots = {}
): { readonly boundary: string; readonly targetPath: string } {
  assertNoNullByte(targetPath);
  const resolvedTarget = path.resolve(targetPath);
  const candidates = [
    ...buildBoundaryCandidate(roots.homeDir),
    ...buildBoundaryCandidate(roots.cwd),
    ...buildBoundaryCandidate(resolveTrustedEnvPwd(roots.cwd)),
    ...buildBoundaryCandidate(roots.tmpDir ?? os.tmpdir()),
  ];
  return resolveTargetCandidate(pickClosestCandidate(resolvedTarget, candidates), resolvedTarget);
}

export function resolveSymlinkBoundary(
  targetPath: string,
  roots: SymlinkBoundaryRoots = {}
): string {
  return resolveCanonicalSymlinkTarget(targetPath, roots).boundary;
}

export function assertSafeTargetPath(targetPath: string, roots: SymlinkBoundaryRoots = {}): string {
  const resolved = resolveCanonicalSymlinkTarget(targetPath, roots);
  assertNoSymlinkSegments(resolved.boundary, resolved.targetPath);
  return resolved.targetPath;
}
