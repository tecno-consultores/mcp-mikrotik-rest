// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PACKAGE_NAME = '@sinfallas/mcp-mikrotik-rest';
export const CLI_BIN_NAME = 'mcp-mikrotik-rest';
export const MCP_REGISTRY_NAME = 'io.github.tecno-consultores/mcp-mikrotik-rest';

export function resolvePackageRoot(moduleUrl: string = import.meta.url): string {
  const currentFile = fileURLToPath(moduleUrl);
  const candidate = path.resolve(path.dirname(currentFile), '..', '..');
  if (fs.existsSync(path.join(candidate, 'package.json'))) {
    return candidate;
  }
  return path.resolve(candidate, '..');
}

export function getPackageRootDir(): string {
  return resolvePackageRoot();
}

export function readPackageVersion(rootDir: string = resolvePackageRoot()): string {
  const pkgPath = path.join(rootDir, 'package.json');
  const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: unknown };
  return typeof raw.version === 'string' && raw.version.length > 0 ? raw.version : '2.0.0';
}

export const PACKAGE_VERSION = readPackageVersion();
