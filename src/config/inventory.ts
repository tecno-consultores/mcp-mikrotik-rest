// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as os from 'node:os';
import * as path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { isRouterVisibleToPrincipal, type ScopedPrincipal } from '../security/rbac.js';
import { readFileSecureBufferSync } from '../security/symlinkGuard.js';
import type { Logger } from '../utils/logger.js';
import {
  ConfigValidationError,
  ENV_VAR_NAME_REGEX,
  ROUTER_ID_REGEX,
  ROUTER_ROLES,
  assertNoControlChars,
  expandLeadingTilde,
  normalizeSha256Fingerprint,
  parseRouterHostPort,
  parseStrictEnvBoolean,
  type RouterRole,
  type RuntimeEnvConfig,
} from './env.js';

export interface RouterMetadata {
  readonly router_id: string;
  readonly name: string;
  readonly host: string;
  readonly port: number;
  readonly origin: string;
  readonly username: string;
  readonly role: RouterRole;
  readonly tags: readonly string[];
  readonly tls_mode: 'ca_bundle' | 'tofu_pin' | 'system_ca' | 'insecure_lab';
  readonly tls_fingerprint_sha256?: string;
  readonly ca_cert_path?: string;
  readonly tls_client_cert_path?: string;
  readonly tls_client_key_path?: string;
  readonly allow_insecure_tls: boolean;
  readonly golden_rsc_path?: string;
  readonly allow_writes: boolean;
}

export interface RouterCredentials {
  readonly username: string;
  readonly password: string;
}

export class RouterAccessDeniedError extends Error {
  readonly code = 'ROUTER_ACCESS_DENIED';
  constructor(message: string) {
    super(message);
    this.name = 'RouterAccessDeniedError';
  }
}

const INVENTORY_ENTRY_SCHEMA = z
  .object({
    router_id: z.string().regex(ROUTER_ID_REGEX, 'Invalid router_id slug'),
    name: z.string().min(1).max(128),
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535).optional(),
    username: z
      .string()
      .min(1)
      .max(128)
      .refine((v) => !v.includes(':'), 'Username must not contain ":" (RFC 7617 Basic Auth)'),
    password_env: z.string().regex(ENV_VAR_NAME_REGEX, 'Invalid password_env variable name'),
    role: z.enum(ROUTER_ROLES).default('CORP'),
    tags: z.array(z.string().min(1).max(64)).default([]),
    tls_fingerprint_sha256: z.string().optional(),
    ca_cert_path: z.string().optional(),
    tls_client_cert_path: z.string().optional(),
    tls_client_key_path: z.string().optional(),
    allow_insecure_tls: z.boolean().default(false),
    golden_rsc_path: z.string().optional(),
    allow_writes: z.boolean().default(false),
  })
  .strict();

const INVENTORY_FILE_SCHEMA = z
  .object({
    routers: z.array(INVENTORY_ENTRY_SCHEMA).min(1),
  })
  .strict();

type ParsedInventoryEntry = z.infer<typeof INVENTORY_ENTRY_SCHEMA>;

function readSecureInventoryText(
  filePath: string,
  skipPermsCheck: boolean,
  allowSymlinks: boolean
): string {
  return readFileSecureBufferSync(filePath, {
    label: 'inventory',
    allowSymlinks,
    forbiddenModeMask: 0o077,
    skipPermsCheck,
    makeError: (message) => new ConfigValidationError(message),
  }).toString('utf8');
}

function parseInventoryContent(filePath: string, rawText: string): unknown {
  const ext = path.extname(filePath).toLowerCase();
  try {
    return ext === '.json' ? (JSON.parse(rawText) as unknown) : (parseYaml(rawText) as unknown);
  } catch {
    throw new ConfigValidationError(`Failed to parse inventory file '${filePath}'.`);
  }
}

function hasPlaintextPasswordKey(item: unknown): boolean {
  return typeof item === 'object' && item !== null && Object.hasOwn(item, 'password');
}

function checkForPlaintextPasswordField(rawData: unknown): void {
  if (typeof rawData !== 'object' || rawData === null) {
    return;
  }
  const routers = (rawData as { routers?: unknown }).routers;
  if (!Array.isArray(routers)) {
    return;
  }
  if (routers.some(hasPlaintextPasswordKey)) {
    throw new ConfigValidationError(
      'Plaintext "password" field is strictly forbidden in inventory files. Use "password_env" instead.'
    );
  }
}

function resolveTlsMode(
  fingerprint: string | undefined,
  caCertPath: string | undefined,
  allowInsecure: boolean
): RouterMetadata['tls_mode'] {
  if (fingerprint !== undefined) {
    return 'tofu_pin';
  }
  if (caCertPath !== undefined) {
    return 'ca_bundle';
  }
  return allowInsecure ? 'insecure_lab' : 'system_ca';
}

function optionalField<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value !== undefined ? ({ [key]: value } as Partial<Record<K, V>>) : {};
}

function resolveInventoryHomeDir(env: NodeJS.ProcessEnv): string {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function normalizeOptionalInventoryPath(
  raw: string | undefined,
  label: string,
  env: NodeJS.ProcessEnv
): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  assertNoControlChars(raw, label);
  const trimmed = raw.trim();
  return trimmed ? expandLeadingTilde(trimmed, resolveInventoryHomeDir(env)) : undefined;
}

function assertPairedMtlsPaths(
  clientCertPath: string | undefined,
  clientKeyPath: string | undefined,
  label: string
): void {
  if ((clientCertPath !== undefined) !== (clientKeyPath !== undefined)) {
    throw new ConfigValidationError(
      `Mutual TLS for ${label} requires both tls_client_cert_path and tls_client_key_path.`
    );
  }
}

function extractOptionalTlsAndGolden(
  entry: ParsedInventoryEntry,
  env: NodeJS.ProcessEnv
): {
  readonly fingerprint?: string;
  readonly caCertPath?: string;
  readonly clientCertPath?: string;
  readonly clientKeyPath?: string;
  readonly goldenPath?: string;
} {
  const rawFp = entry.tls_fingerprint_sha256?.trim();
  const fingerprint = rawFp
    ? normalizeSha256Fingerprint(rawFp, `${entry.router_id}.tls_fingerprint_sha256`)
    : undefined;
  const caCertPath = normalizeOptionalInventoryPath(
    entry.ca_cert_path,
    `${entry.router_id}.ca_cert_path`,
    env
  );
  const clientCertPath = normalizeOptionalInventoryPath(
    entry.tls_client_cert_path,
    `${entry.router_id}.tls_client_cert_path`,
    env
  );
  const clientKeyPath = normalizeOptionalInventoryPath(
    entry.tls_client_key_path,
    `${entry.router_id}.tls_client_key_path`,
    env
  );
  assertPairedMtlsPaths(clientCertPath, clientKeyPath, `router '${entry.router_id}'`);
  const goldenPath = normalizeOptionalInventoryPath(
    entry.golden_rsc_path,
    `${entry.router_id}.golden_rsc_path`,
    env
  );
  return {
    ...optionalField('fingerprint', fingerprint),
    ...optionalField('caCertPath', caCertPath),
    ...optionalField('clientCertPath', clientCertPath),
    ...optionalField('clientKeyPath', clientKeyPath),
    ...optionalField('goldenPath', goldenPath),
  };
}

function buildMetadataFromEntry(
  entry: ParsedInventoryEntry,
  env: NodeJS.ProcessEnv
): RouterMetadata {
  const endpoint = parseRouterHostPort(entry.host, entry.port);
  assertNoControlChars(entry.username, `router ${entry.router_id} username`);
  const extra = extractOptionalTlsAndGolden(entry, env);
  return {
    router_id: entry.router_id,
    name: assertNoControlChars(entry.name, `${entry.router_id}.name`),
    host: endpoint.host,
    port: endpoint.port,
    origin: endpoint.origin,
    username: entry.username,
    role: entry.role,
    tags: entry.tags.map((tag) => assertNoControlChars(tag, `${entry.router_id}.tags`)),
    tls_mode: resolveTlsMode(extra.fingerprint, extra.caCertPath, entry.allow_insecure_tls),
    ...optionalField('tls_fingerprint_sha256', extra.fingerprint),
    ...optionalField('ca_cert_path', extra.caCertPath),
    ...optionalField('tls_client_cert_path', extra.clientCertPath),
    ...optionalField('tls_client_key_path', extra.clientKeyPath),
    allow_insecure_tls: entry.allow_insecure_tls,
    ...optionalField('golden_rsc_path', extra.goldenPath),
    allow_writes: entry.allow_writes,
  };
}

function resolvePasswordFromEnv(
  envVarName: string,
  routerId: string,
  env: NodeJS.ProcessEnv
): string {
  const value = env[envVarName];
  if (!value || value.includes('\0')) {
    throw new ConfigValidationError(
      `Missing or invalid secret environment variable '${envVarName}' for router '${routerId}'.`
    );
  }
  return value;
}

function assembleFleetRouters(
  entries: readonly ParsedInventoryEntry[],
  env: NodeJS.ProcessEnv
): { readonly routers: RouterMetadata[]; readonly credentials: Map<string, RouterCredentials> } {
  const seen = new Set<string>();
  const routers: RouterMetadata[] = [];
  const credentials = new Map<string, RouterCredentials>();
  for (const entry of entries) {
    if (seen.has(entry.router_id)) {
      throw new ConfigValidationError(`Duplicate router_id '${entry.router_id}' in inventory.`);
    }
    seen.add(entry.router_id);
    routers.push(buildMetadataFromEntry(entry, env));
    const password = resolvePasswordFromEnv(entry.password_env, entry.router_id, env);
    credentials.set(entry.router_id, { username: entry.username, password });
  }
  return { routers, credentials };
}

function loadFleetEntries(
  filePath: string,
  opts: { readonly skipPermsCheck: boolean; readonly allowSymlinks: boolean },
  env: NodeJS.ProcessEnv
): { readonly routers: RouterMetadata[]; readonly credentials: Map<string, RouterCredentials> } {
  const rawText = readSecureInventoryText(filePath, opts.skipPermsCheck, opts.allowSymlinks);
  const rawData = parseInventoryContent(filePath, rawText);
  checkForPlaintextPasswordField(rawData);
  const parsed = INVENTORY_FILE_SCHEMA.safeParse(rawData);
  if (!parsed.success) {
    throw new ConfigValidationError(
      `Invalid inventory file '${filePath}': ${parsed.error.message}`
    );
  }
  return assembleFleetRouters(parsed.data.routers, env);
}

function parseSingleRouterRole(raw: string | undefined): RouterRole {
  if (!raw) {
    return 'CORP';
  }
  const parsed = z.enum(ROUTER_ROLES).safeParse(raw);
  if (!parsed.success) {
    throw new ConfigValidationError(`Invalid MIKROTIK_ROLE '${raw}'.`);
  }
  return parsed.data;
}

function assertSingleCredentialsPresent(username: string, password: string): void {
  if (!username || !password || password.includes('\0')) {
    throw new ConfigValidationError(
      'Single-router mode requires MIKROTIK_HOST, MIKROTIK_USERNAME, and MIKROTIK_PASSWORD.'
    );
  }
  if (username.includes(':')) {
    throw new ConfigValidationError(
      'MIKROTIK_USERNAME must not contain ":" (forbidden by RFC 7617 Basic Auth).'
    );
  }
}

function resolveSingleRouterId(env: NodeJS.ProcessEnv): string {
  const routerId = env.MIKROTIK_ROUTER_ID?.trim() || 'default';
  if (!ROUTER_ID_REGEX.test(routerId)) {
    throw new ConfigValidationError(`Invalid MIKROTIK_ROUTER_ID '${routerId}'.`);
  }
  return routerId;
}

function resolveSingleTlsOptions(env: NodeJS.ProcessEnv): {
  readonly fingerprint?: string;
  readonly caCertPath?: string;
  readonly clientCertPath?: string;
  readonly clientKeyPath?: string;
  readonly allowInsecure: boolean;
} {
  const rawFp = env.MIKROTIK_TLS_FINGERPRINT_SHA256?.trim();
  const fingerprint = rawFp
    ? normalizeSha256Fingerprint(rawFp, 'MIKROTIK_TLS_FINGERPRINT_SHA256')
    : undefined;
  const caCertPath = normalizeOptionalInventoryPath(
    env.MIKROTIK_CA_CERT_PATH,
    'MIKROTIK_CA_CERT_PATH',
    env
  );
  const clientCertPath = normalizeOptionalInventoryPath(
    env.MIKROTIK_TLS_CLIENT_CERT_FILE,
    'MIKROTIK_TLS_CLIENT_CERT_FILE',
    env
  );
  const clientKeyPath = normalizeOptionalInventoryPath(
    env.MIKROTIK_TLS_CLIENT_KEY_FILE,
    'MIKROTIK_TLS_CLIENT_KEY_FILE',
    env
  );
  assertPairedMtlsPaths(clientCertPath, clientKeyPath, 'MIKROTIK_TLS_CLIENT_*');
  const allowInsecure = parseStrictEnvBoolean(
    env.MIKROTIK_ALLOW_INSECURE_TLS,
    false,
    'MIKROTIK_ALLOW_INSECURE_TLS'
  );
  return {
    ...optionalField('fingerprint', fingerprint),
    ...optionalField('caCertPath', caCertPath),
    ...optionalField('clientCertPath', clientCertPath),
    ...optionalField('clientKeyPath', clientKeyPath),
    allowInsecure,
  };
}

function parseSingleRouterTags(raw: string | undefined): readonly string[] {
  if (!raw || raw.trim() === '') {
    return [];
  }
  assertNoControlChars(raw, 'MIKROTIK_TAGS');
  return raw
    .split(',')
    .map((tag) => tag.trim())
    .filter((tag) => tag.length > 0);
}

function buildSingleRouterResult(
  env: NodeJS.ProcessEnv,
  input: { hostRaw: string; username: string; password: string; enableMutations: boolean }
): { readonly routers: RouterMetadata[]; readonly credentials: Map<string, RouterCredentials> } {
  const routerId = resolveSingleRouterId(env);
  const endpoint = parseRouterHostPort(input.hostRaw, env.MIKROTIK_PORT);
  const tlsOpts = resolveSingleTlsOptions(env);
  const meta: RouterMetadata = {
    router_id: routerId,
    name: routerId,
    host: endpoint.host,
    port: endpoint.port,
    origin: endpoint.origin,
    username: input.username,
    role: parseSingleRouterRole(env.MIKROTIK_ROLE),
    tags: parseSingleRouterTags(env.MIKROTIK_TAGS),
    tls_mode: resolveTlsMode(tlsOpts.fingerprint, tlsOpts.caCertPath, tlsOpts.allowInsecure),
    ...optionalField('tls_fingerprint_sha256', tlsOpts.fingerprint),
    ...optionalField('ca_cert_path', tlsOpts.caCertPath),
    ...optionalField('tls_client_cert_path', tlsOpts.clientCertPath),
    ...optionalField('tls_client_key_path', tlsOpts.clientKeyPath),
    allow_insecure_tls: tlsOpts.allowInsecure,
    allow_writes: input.enableMutations,
  };
  return {
    routers: [meta],
    credentials: new Map([[routerId, { username: input.username, password: input.password }]]),
  };
}

function loadSingleRouterFromEnv(
  env: NodeJS.ProcessEnv,
  enableMutations: boolean
): { readonly routers: RouterMetadata[]; readonly credentials: Map<string, RouterCredentials> } {
  const hostRaw = (env.MIKROTIK_HOST ?? '').trim();
  if (!hostRaw) {
    return { routers: [], credentials: new Map() };
  }
  const username = assertNoControlChars((env.MIKROTIK_USERNAME ?? '').trim(), 'MIKROTIK_USERNAME');
  const password = env.MIKROTIK_PASSWORD ?? '';
  assertSingleCredentialsPresent(username, password);
  return buildSingleRouterResult(env, { hostRaw, username, password, enableMutations });
}

export class FleetInventory {
  private readonly routersById = new Map<string, RouterMetadata>();
  private readonly credentialsById: Map<string, RouterCredentials>;
  readonly runtimeConfig: RuntimeEnvConfig;
  readonly sourceMode: 'fleet_file' | 'single_env' | 'empty';

  constructor(
    runtimeConfig: RuntimeEnvConfig,
    routers: readonly RouterMetadata[],
    credentials: Map<string, RouterCredentials>,
    sourceMode: 'fleet_file' | 'single_env' | 'empty'
  ) {
    this.runtimeConfig = runtimeConfig;
    this.credentialsById = credentials;
    this.sourceMode = sourceMode;
    for (const router of routers) {
      this.routersById.set(router.router_id, router);
    }
  }

  listRouters(): RouterMetadata[] {
    return Array.from(this.routersById.values());
  }

  hasRouter(routerId: string): boolean {
    return this.routersById.has(routerId);
  }

  getRouter(routerId: string): RouterMetadata {
    const router = this.routersById.get(routerId);
    if (!router) {
      throw new ConfigValidationError(`Unknown router_id '${routerId}'.`);
    }
    return router;
  }

  getCredentials(routerId: string): RouterCredentials {
    const creds = this.credentialsById.get(routerId);
    if (!creds) {
      throw new ConfigValidationError(`No credentials found for router_id '${routerId}'.`);
    }
    return creds;
  }

  canMutateRouter(routerId: string): boolean {
    if (!this.runtimeConfig.enableMutations || this.runtimeConfig.readOnlyMode) {
      return false;
    }
    const router = this.routersById.get(routerId);
    return router?.allow_writes === true;
  }

  filterVisibleRouters(principal?: ScopedPrincipal): readonly RouterMetadata[] {
    const all = this.listRouters();
    if (!principal) {
      return all;
    }
    return all.filter((router) => isRouterVisibleToPrincipal(router, principal));
  }

  assertRouterVisible(routerId: string, principal?: ScopedPrincipal): RouterMetadata {
    const router = this.getRouter(routerId);
    if (!principal || isRouterVisibleToPrincipal(router, principal)) {
      return router;
    }
    throw new RouterAccessDeniedError(
      `Principal '${principal.principalId}' is not authorized to access router '${routerId}'.`
    );
  }
}

function notifyInventoryPrecedence(env: NodeJS.ProcessEnv, logger?: Logger): void {
  if (env.MIKROTIK_HOST) {
    logger?.info('MIKROTIK_INVENTORY_FILE is set; ignoring single-router MIKROTIK_HOST env vars.');
  }
}

export function loadFleetInventory(
  runtimeConfig: RuntimeEnvConfig,
  env: NodeJS.ProcessEnv = process.env,
  logger?: Logger
): FleetInventory {
  if (runtimeConfig.inventoryFile !== undefined) {
    notifyInventoryPrecedence(env, logger);
    const loaded = loadFleetEntries(
      runtimeConfig.inventoryFile,
      {
        skipPermsCheck: runtimeConfig.skipPermsCheck,
        allowSymlinks: runtimeConfig.allowSymlinks,
      },
      env
    );
    return new FleetInventory(runtimeConfig, loaded.routers, loaded.credentials, 'fleet_file');
  }
  const single = loadSingleRouterFromEnv(env, runtimeConfig.enableMutations);
  const mode = single.routers.length > 0 ? 'single_env' : 'empty';
  return new FleetInventory(runtimeConfig, single.routers, single.credentials, mode);
}
