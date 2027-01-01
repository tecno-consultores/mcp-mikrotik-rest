// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import {
  OidcJwksKeyStore,
  type JwksDnsLookupFn,
  type JwksFetchFn,
  type JwksSupportedAlg,
} from './oidcJwks.js';
import { hasControlCharacters } from './redactor.js';
import { SsrfGuardError } from './ssrfGuard.js';
import { readFileSecureBufferSync } from './symlinkGuard.js';

export const TOOLSET_PROFILE_NAMES = [
  'full',
  'noc-l1',
  'isp-bras',
  'core-routing',
  'secops-audit',
] as const;
export type ToolsetProfileName = (typeof TOOLSET_PROFILE_NAMES)[number];

export const APPROVAL_MODES = ['auto', 'elicitation-required', 'code-only'] as const;
export type ApprovalMode = (typeof APPROVAL_MODES)[number];

export const OPERATOR_ROLES = ['viewer', 'operator', 'secops', 'admin'] as const;
export type OperatorRole = (typeof OPERATOR_ROLES)[number];

export const MCP_SCOPES = ['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate'] as const;
export type McpScope = (typeof MCP_SCOPES)[number];

export type AuthMethod = 'legacy_bearer' | 'scoped_token_env' | 'jwt_pem' | 'jwt_jwks';

export interface ScopedPrincipal {
  readonly principalId: string;
  readonly authMethod: AuthMethod;
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<McpScope>;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowedRoles?: ReadonlySet<string>;
  readonly allowedTags?: ReadonlySet<string>;
}

export interface HttpAuthenticatorOptions {
  readonly bearerToken?: string;
  readonly scopedTokensFile?: string;
  readonly jwtPubkeyPath?: string;
  readonly jwtJwksUrl?: string;
  readonly jwtJwksAllowedHosts?: readonly string[];
  readonly jwtJwksTtlSeconds?: number;
  readonly jwtJwksAlg?: JwksSupportedAlg;
  readonly offlineMode?: boolean;
  readonly allowJwksNonStandardPort?: boolean;
  readonly allowJwksLoopbackForTest?: boolean;
  readonly jwksFetchFn?: JwksFetchFn;
  readonly jwksDnsLookupFn?: JwksDnsLookupFn;
  readonly nowMs?: () => number;
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
  readonly defaultToolsetProfile?: ToolsetProfileName;
  readonly skipPermsCheck?: boolean;
  readonly allowSymlinks?: boolean;
  readonly env?: NodeJS.ProcessEnv;
  readonly platform?: NodeJS.Platform;
}

export const ROLE_DEFAULT_SCOPES: Readonly<Record<OperatorRole, readonly McpScope[]>> = {
  viewer: ['mikrotik:read'],
  secops: ['mikrotik:read', 'mikrotik:audit'],
  operator: ['mikrotik:read', 'mikrotik:mutate'],
  admin: ['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate'],
};

const MIN_BEARER_LENGTH = 32;
const JWT_CLOCK_SKEW_SECONDS = 30;
const MIN_RSA_MODULUS_BITS = 2048;
const ES256_SIG_BYTES = 64;
const BEARER_SCHEME_RE = /^bearer\s+/i;
const ENV_NAME_RE = /^[A-Z_][A-Z0-9_]*$/;
const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+$/;
const PRINCIPAL_ID_CLAIMS = ['preferred_username', 'username', 'email', 'sub'] as const;
const ALLOWED_EC_P256_CURVES: ReadonlySet<string> = new Set(['prime256v1', 'P-256', 'secp256r1']);
const MCP_SCOPE_SET: ReadonlySet<string> = new Set(MCP_SCOPES);
const OPERATOR_ROLE_SET: ReadonlySet<string> = new Set(OPERATOR_ROLES);
const TOOLSET_PROFILE_SET: ReadonlySet<string> = new Set(TOOLSET_PROFILE_NAMES);

type JwtSupportedAlg = 'ES256' | 'RS256';

interface LoadedScopedEntry {
  readonly principalId: string;
  readonly digestSha256: Buffer;
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<McpScope>;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowedRoles?: ReadonlySet<string>;
  readonly allowedTags?: ReadonlySet<string>;
}

interface LoadedJwtVerifier {
  readonly publicKey: crypto.KeyObject;
  readonly expectedAlg: JwtSupportedAlg;
  readonly issuer: string;
  readonly audience: string;
}

export class RbacConfigError extends Error {
  readonly code = 'RBAC_CONFIG_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'RbacConfigError';
  }
}

const SCOPED_TOKEN_ENTRY_SCHEMA = z
  .object({
    principal_id: z.string().min(1).max(128),
    token_env: z.string().regex(ENV_NAME_RE, 'Invalid token_env variable name'),
    role: z.enum(OPERATOR_ROLES).optional(),
    scopes: z.array(z.enum(MCP_SCOPES)).min(1).optional(),
    toolset_profile: z.enum(TOOLSET_PROFILE_NAMES).optional(),
    allowed_roles: z.array(z.string().min(1).max(64)).min(1).optional(),
    allowed_tags: z.array(z.string().min(1).max(64)).min(1).optional(),
  })
  .strict();

const SCOPED_TOKENS_FILE_SCHEMA = z
  .object({
    tokens: z.array(SCOPED_TOKEN_ENTRY_SCHEMA).min(1),
  })
  .strict();

type ParsedScopedTokenEntry = z.infer<typeof SCOPED_TOKEN_ENTRY_SCHEMA>;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function optionalProp<K extends string, V>(key: K, value: V | undefined): Partial<Record<K, V>> {
  return value !== undefined ? ({ [key]: value } as Partial<Record<K, V>>) : {};
}

function pickClaim(payload: Record<string, unknown>, primary: string, fallback: string): unknown {
  return payload[primary] !== undefined ? payload[primary] : payload[fallback];
}

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function assertCleanValue(raw: string, label: string): string {
  const trimmed = raw.trim();
  if (hasControlCharacters(raw) || trimmed.length === 0) {
    throw new RbacConfigError(`${label} must be a non-empty string without control characters.`);
  }
  return trimmed;
}

function readRbacFileText(
  filePath: string,
  options: {
    readonly label: string;
    readonly forbiddenModeMask: number;
    readonly skipPermsCheck: boolean;
    readonly allowSymlinks?: boolean;
    readonly platform?: NodeJS.Platform;
  }
): string {
  return readFileSecureBufferSync(filePath, {
    label: options.label,
    allowSymlinks: options.allowSymlinks ?? false,
    forbiddenModeMask: options.forbiddenModeMask,
    skipPermsCheck: options.skipPermsCheck,
    ...(options.platform !== undefined ? { platform: options.platform } : {}),
    makeError: (msg) => new RbacConfigError(msg),
  }).toString('utf8');
}

function parseTokensFileContent(filePath: string, rawText: string): unknown {
  try {
    const ext = path.extname(filePath).toLowerCase();
    return ext === '.json' ? (JSON.parse(rawText) as unknown) : (parseYaml(rawText) as unknown);
  } catch {
    throw new RbacConfigError(`Failed to parse scoped tokens file '${filePath}'.`);
  }
}

function hasPlaintextTokenProp(item: unknown): boolean {
  return isPlainObject(item) && Object.hasOwn(item, 'token');
}

function assertNoPlaintextTokens(rawData: unknown): void {
  if (!isPlainObject(rawData)) {
    return;
  }
  const entries = rawData.tokens;
  if (Array.isArray(entries) && entries.some(hasPlaintextTokenProp)) {
    throw new RbacConfigError(
      'Plaintext "token" field is strictly forbidden in scoped tokens files. Use "token_env" instead.'
    );
  }
}

function resolveEnvCredential(
  envVarName: string,
  principalId: string,
  env: NodeJS.ProcessEnv
): string {
  const rawValue = env[envVarName];
  if (!rawValue || hasControlCharacters(rawValue)) {
    throw new RbacConfigError(
      `Missing or invalid credential environment variable '${envVarName}' for principal '${principalId}'.`
    );
  }
  if (rawValue.length < MIN_BEARER_LENGTH) {
    throw new RbacConfigError(
      `Credential in '${envVarName}' for principal '${principalId}' must be at least ${MIN_BEARER_LENGTH} characters.`
    );
  }
  return rawValue;
}

function toCleanOptionalSet(
  values: readonly string[] | undefined,
  label: string
): ReadonlySet<string> | undefined {
  if (!values) {
    return undefined;
  }
  return new Set(values.map((item) => assertCleanValue(item, label)));
}

function resolveExplicitScopedRoleAndScopes(
  declaredRole: OperatorRole | undefined,
  declaredScopes: readonly McpScope[],
  principalId: string
): {
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<McpScope>;
} {
  const scopes = new Set<McpScope>(declaredScopes);
  const role = declaredRole ?? inferRoleFromScopes(scopes);
  if (declaredRole !== undefined && !isRoleConsistentWithScopes(declaredRole, scopes)) {
    throw new RbacConfigError(
      `Principal '${principalId}' role '${declaredRole}' is inconsistent with declared scopes.`
    );
  }
  return { role, scopes };
}

function resolveScopedEntryRoleAndScopes(
  entry: ParsedScopedTokenEntry,
  principalId: string
): {
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<McpScope>;
} {
  if (entry.scopes !== undefined) {
    return resolveExplicitScopedRoleAndScopes(entry.role, entry.scopes, principalId);
  }
  const role: OperatorRole = entry.role ?? 'viewer';
  return { role, scopes: new Set<McpScope>(ROLE_DEFAULT_SCOPES[role]) };
}

function buildLoadedScopedEntry(
  entry: ParsedScopedTokenEntry,
  env: NodeJS.ProcessEnv,
  defaultToolsetProfile: ToolsetProfileName
): LoadedScopedEntry {
  const principalId = assertCleanValue(entry.principal_id, 'principal_id');
  const rawCredential = resolveEnvCredential(entry.token_env, principalId, env);
  const { role, scopes } = resolveScopedEntryRoleAndScopes(entry, principalId);
  const allowedRoles = toCleanOptionalSet(entry.allowed_roles, `${principalId}.allowed_roles`);
  const allowedTags = toCleanOptionalSet(entry.allowed_tags, `${principalId}.allowed_tags`);
  return {
    principalId,
    digestSha256: sha256Digest(rawCredential),
    role,
    scopes,
    toolsetProfile: entry.toolset_profile ?? defaultToolsetProfile,
    ...optionalProp('allowedRoles', allowedRoles),
    ...optionalProp('allowedTags', allowedTags),
  };
}

function loadScopedEntries(
  filePath: string,
  options: {
    readonly skipPermsCheck: boolean;
    readonly allowSymlinks: boolean;
    readonly env: NodeJS.ProcessEnv;
    readonly platform: NodeJS.Platform;
    readonly defaultToolsetProfile: ToolsetProfileName;
  }
): readonly LoadedScopedEntry[] {
  const rawText = readRbacFileText(filePath, {
    label: 'Scoped tokens',
    forbiddenModeMask: 0o077,
    skipPermsCheck: options.skipPermsCheck,
    allowSymlinks: options.allowSymlinks,
    platform: options.platform,
  });
  const rawData = parseTokensFileContent(filePath, rawText);
  assertNoPlaintextTokens(rawData);
  const parsed = SCOPED_TOKENS_FILE_SCHEMA.safeParse(rawData);
  if (!parsed.success) {
    throw new RbacConfigError(
      `Invalid scoped tokens configuration '${filePath}': ${parsed.error.message}`
    );
  }
  return parsed.data.tokens.map((entry) =>
    buildLoadedScopedEntry(entry, options.env, options.defaultToolsetProfile)
  );
}

function resolveScopedFileFlags(options: HttpAuthenticatorOptions): {
  readonly skipPermsCheck: boolean;
  readonly allowSymlinks: boolean;
} {
  return {
    skipPermsCheck: options.skipPermsCheck ?? false,
    allowSymlinks: options.allowSymlinks ?? false,
  };
}

function loadOptionalScopedEntries(
  options: HttpAuthenticatorOptions,
  defaultToolsetProfile: ToolsetProfileName
): readonly LoadedScopedEntry[] {
  if (!options.scopedTokensFile) {
    return [];
  }
  return loadScopedEntries(options.scopedTokensFile, {
    ...resolveScopedFileFlags(options),
    env: options.env ?? process.env,
    platform: options.platform ?? process.platform,
    defaultToolsetProfile,
  });
}

function parsePublicKeyPem(pemText: string, filePath: string): crypto.KeyObject {
  if (pemText.includes('PRIVATE KEY')) {
    throw new RbacConfigError(`JWT public key at '${filePath}' must not contain a private key.`);
  }
  try {
    return crypto.createPublicKey(pemText);
  } catch {
    throw new RbacConfigError(`Invalid JWT public key PEM at '${filePath}'.`);
  }
}

function resolveEcAlg(key: crypto.KeyObject, filePath: string): JwtSupportedAlg {
  const curve = key.asymmetricKeyDetails?.namedCurve;
  if (!curve || !ALLOWED_EC_P256_CURVES.has(curve)) {
    throw new RbacConfigError(
      `Unsupported EC curve in '${filePath}'; only P-256 (ES256) is allowed.`
    );
  }
  return 'ES256';
}

function resolveRsaAlg(key: crypto.KeyObject, filePath: string): JwtSupportedAlg {
  const modulusLength = key.asymmetricKeyDetails?.modulusLength;
  if (modulusLength === undefined || modulusLength < MIN_RSA_MODULUS_BITS) {
    throw new RbacConfigError(
      `RSA public key in '${filePath}' must be at least ${MIN_RSA_MODULUS_BITS} bits.`
    );
  }
  return 'RS256';
}

function resolveSupportedJwtAlg(key: crypto.KeyObject, filePath: string): JwtSupportedAlg {
  if (key.asymmetricKeyType === 'ec') {
    return resolveEcAlg(key, filePath);
  }
  if (key.asymmetricKeyType === 'rsa') {
    return resolveRsaAlg(key, filePath);
  }
  throw new RbacConfigError(
    `Unsupported JWT key type in '${filePath}'; use EC P-256 (ES256) or RSA (RS256).`
  );
}

function isInvalidRequiredClaim(raw: string | undefined): boolean {
  return typeof raw !== 'string' || raw.trim().length === 0 || hasControlCharacters(raw);
}

function assertRequiredJwtClaimConfig(raw: string | undefined, envName: string): string {
  if (isInvalidRequiredClaim(raw)) {
    throw new RbacConfigError(
      `JWT authentication requires non-empty ${envName} when MCP_HTTP_JWT_PUBKEY_PATH is configured.`
    );
  }
  return raw!.trim();
}

function loadJwtVerifier(
  pubkeyPath: string,
  options: {
    readonly issuer?: string;
    readonly audience?: string;
    readonly skipPermsCheck: boolean;
    readonly allowSymlinks: boolean;
    readonly platform?: NodeJS.Platform;
  }
): LoadedJwtVerifier {
  const issuer = assertRequiredJwtClaimConfig(options.issuer, 'MCP_HTTP_JWT_ISSUER');
  const audience = assertRequiredJwtClaimConfig(options.audience, 'MCP_HTTP_JWT_AUDIENCE');
  const pemText = readRbacFileText(pubkeyPath, {
    label: 'JWT public key',
    forbiddenModeMask: 0o022,
    skipPermsCheck: options.skipPermsCheck,
    allowSymlinks: options.allowSymlinks,
    ...(options.platform !== undefined ? { platform: options.platform } : {}),
  });
  const publicKey = parsePublicKeyPem(pemText, pubkeyPath);
  const expectedAlg = resolveSupportedJwtAlg(publicKey, pubkeyPath);
  return { publicKey, expectedAlg, issuer, audience };
}

function loadOptionalJwtVerifier(options: HttpAuthenticatorOptions): LoadedJwtVerifier | null {
  if (!options.jwtPubkeyPath) {
    return null;
  }
  return loadJwtVerifier(options.jwtPubkeyPath, {
    ...optionalProp('issuer', options.jwtIssuer),
    ...optionalProp('audience', options.jwtAudience),
    skipPermsCheck: options.skipPermsCheck ?? false,
    allowSymlinks: options.allowSymlinks ?? false,
    ...(options.platform !== undefined ? { platform: options.platform } : {}),
  });
}

function assertNonEmptyJwksHosts(hosts: readonly string[] | undefined): readonly string[] {
  if (!hosts || hosts.length === 0) {
    throw new RbacConfigError(
      'OIDC JWKS authentication requires non-empty MCP_HTTP_JWT_JWKS_ALLOWED_HOSTS.'
    );
  }
  return hosts;
}

function loadOptionalJwksStore(options: HttpAuthenticatorOptions): OidcJwksKeyStore | null {
  if (!options.jwtJwksUrl) {
    return null;
  }
  const issuer = assertRequiredJwtClaimConfig(options.jwtIssuer, 'MCP_HTTP_JWT_ISSUER');
  const audience = assertRequiredJwtClaimConfig(options.jwtAudience, 'MCP_HTTP_JWT_AUDIENCE');
  const allowedHosts = assertNonEmptyJwksHosts(options.jwtJwksAllowedHosts);
  try {
    return new OidcJwksKeyStore({
      jwksUrl: options.jwtJwksUrl,
      allowedHosts,
      issuer,
      audience,
      ...optionalProp('expectedAlg', options.jwtJwksAlg),
      ...optionalProp('cacheTtlSeconds', options.jwtJwksTtlSeconds),
      offlineMode: options.offlineMode === true,
      allowNonStandardPort: options.allowJwksNonStandardPort === true,
      allowLoopbackForTest: options.allowJwksLoopbackForTest === true,
      ...optionalProp('fetchFn', options.jwksFetchFn),
      ...optionalProp('dnsLookupFn', options.jwksDnsLookupFn),
      ...optionalProp('nowMs', options.nowMs),
    });
  } catch (err) {
    if (err instanceof SsrfGuardError) {
      throw new RbacConfigError(err.message);
    }
    throw err;
  }
}

interface CompactJwtParts {
  readonly headerB64: string;
  readonly payloadB64: string;
  readonly sigB64: string;
}

function splitCompactJwt(raw: string): CompactJwtParts | null {
  const parts = raw.split('.');
  if (parts.length !== 3 || !parts.every((part) => BASE64URL_SEGMENT_RE.test(part))) {
    return null;
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  return { headerB64, payloadB64, sigB64 };
}

function decodeBase64UrlJsonObject(segment: string): Record<string, unknown> | null {
  try {
    const text = Buffer.from(segment, 'base64url').toString('utf8');
    const parsed: unknown = JSON.parse(text);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function isValidJwtHeader(header: Record<string, unknown>, expectedAlg: JwtSupportedAlg): boolean {
  if (header.alg !== expectedAlg) {
    return false;
  }
  return header.crit === undefined;
}

function verifyEs256Signature(
  publicKey: crypto.KeyObject,
  signingInput: Buffer,
  sigBytes: Buffer
): boolean {
  if (sigBytes.length !== ES256_SIG_BYTES) {
    return false;
  }
  return crypto.verify(
    'sha256',
    signingInput,
    { key: publicKey, dsaEncoding: 'ieee-p1363' },
    sigBytes
  );
}

function verifyRs256Signature(
  publicKey: crypto.KeyObject,
  signingInput: Buffer,
  sigBytes: Buffer
): boolean {
  return crypto.verify(
    'sha256',
    signingInput,
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    sigBytes
  );
}

function verifyJwtSignature(verifier: LoadedJwtVerifier, parts: CompactJwtParts): boolean {
  const signingInput = Buffer.from(`${parts.headerB64}.${parts.payloadB64}`, 'ascii');
  const sigBytes = Buffer.from(parts.sigB64, 'base64url');
  return verifier.expectedAlg === 'ES256'
    ? verifyEs256Signature(verifier.publicKey, signingInput, sigBytes)
    : verifyRs256Signature(verifier.publicKey, signingInput, sigBytes);
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isWithinExp(exp: unknown, nowSec: number): boolean {
  return isFiniteNumber(exp) && nowSec <= exp + JWT_CLOCK_SKEW_SECONDS;
}

function isWithinNbf(nbf: unknown, nowSec: number): boolean {
  if (nbf === undefined) {
    return true;
  }
  return isFiniteNumber(nbf) && nowSec + JWT_CLOCK_SKEW_SECONDS >= nbf;
}

function isValidOptionalIat(iat: unknown): boolean {
  return iat === undefined || isFiniteNumber(iat);
}

function validateJwtTimeClaims(payload: Record<string, unknown>, nowMs: number): boolean {
  const nowSec = nowMs / 1000;
  return (
    isWithinExp(payload.exp, nowSec) &&
    isWithinNbf(payload.nbf, nowSec) &&
    isValidOptionalIat(payload.iat)
  );
}

function matchesIssuer(issClaim: unknown, expectedIssuer: string): boolean {
  return typeof issClaim === 'string' && issClaim === expectedIssuer;
}

function matchesAudience(audClaim: unknown, expectedAudience: string): boolean {
  if (typeof audClaim === 'string') {
    return audClaim === expectedAudience;
  }
  return Array.isArray(audClaim) && audClaim.includes(expectedAudience);
}

function validateJwtClaimsEnvelope(
  payload: Record<string, unknown>,
  verifier: LoadedJwtVerifier,
  nowMs: number
): boolean {
  return (
    validateJwtTimeClaims(payload, nowMs) &&
    matchesIssuer(payload.iss, verifier.issuer) &&
    matchesAudience(payload.aud, verifier.audience)
  );
}

function readCleanString(value: unknown): string | null {
  if (typeof value !== 'string' || hasControlCharacters(value)) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function extractPrincipalId(payload: Record<string, unknown>): string | null {
  for (const claim of PRINCIPAL_ID_CLAIMS) {
    const value = readCleanString(payload[claim]);
    if (value !== null) {
      return value;
    }
  }
  return null;
}

function findRawScopeClaim(payload: Record<string, unknown>): unknown {
  const first = pickClaim(payload, 'scope', 'scp');
  return first !== undefined ? first : payload.scopes;
}

function normalizeScopeList(raw: unknown): readonly string[] | null {
  if (typeof raw === 'string') {
    return raw.split(/\s+/).filter((item) => item.length > 0);
  }
  if (Array.isArray(raw) && raw.every((item): item is string => typeof item === 'string')) {
    return raw;
  }
  return null;
}

function extractJwtScopes(payload: Record<string, unknown>): readonly McpScope[] | null {
  const raw = findRawScopeClaim(payload);
  if (raw === undefined) {
    return null;
  }
  const list = normalizeScopeList(raw);
  if (!list || list.length === 0) {
    return null;
  }
  const matched = list.filter((item): item is McpScope => MCP_SCOPE_SET.has(item));
  return matched.length > 0 ? matched : null;
}

function extractExplicitRole(payload: Record<string, unknown>): OperatorRole | null | undefined {
  const raw = pickClaim(payload, 'mcp_role', 'mikrotik_role');
  if (raw === undefined) {
    return undefined;
  }
  return typeof raw === 'string' && OPERATOR_ROLE_SET.has(raw) ? (raw as OperatorRole) : null;
}

function inferRoleFromScopes(scopes: ReadonlySet<McpScope>): OperatorRole {
  if (scopes.has('mikrotik:mutate')) {
    return scopes.has('mikrotik:audit') ? 'admin' : 'operator';
  }
  return scopes.has('mikrotik:audit') ? 'secops' : 'viewer';
}

function isRoleConsistentWithScopes(role: OperatorRole, scopes: ReadonlySet<McpScope>): boolean {
  const required = ROLE_DEFAULT_SCOPES[role];
  return scopes.size === required.length && required.every((scope) => scopes.has(scope));
}

function resolveValidatedJwtRole(
  explicitRole: OperatorRole | undefined,
  scopes: ReadonlySet<McpScope>
): OperatorRole | null {
  if (explicitRole === undefined) {
    return inferRoleFromScopes(scopes);
  }
  return isRoleConsistentWithScopes(explicitRole, scopes) ? explicitRole : null;
}

function resolveJwtRoleAndScopes(
  payload: Record<string, unknown>
): { readonly role: OperatorRole; readonly scopes: ReadonlySet<McpScope> } | null {
  const explicitRole = extractExplicitRole(payload);
  const rawScopes = extractJwtScopes(payload);
  if (explicitRole === null || rawScopes === null) {
    return null;
  }
  const scopes = new Set<McpScope>(rawScopes);
  const role = resolveValidatedJwtRole(explicitRole, scopes);
  return role === null ? null : { role, scopes };
}

function resolveJwtToolsetProfile(
  payload: Record<string, unknown>,
  defaultProfile: ToolsetProfileName
): ToolsetProfileName | null {
  const raw = pickClaim(payload, 'toolset_profile', 'mikrotik_toolset_profile');
  if (raw === undefined) {
    return defaultProfile;
  }
  return typeof raw === 'string' && TOOLSET_PROFILE_SET.has(raw)
    ? (raw as ToolsetProfileName)
    : null;
}

function collectCleanStrings(items: readonly unknown[]): ReadonlySet<string> | null {
  const result = new Set<string>();
  for (const item of items) {
    const clean = readCleanString(item);
    if (clean === null) {
      return null;
    }
    result.add(clean);
  }
  return result;
}

function parseOptionalClaimStringSet(raw: unknown): ReadonlySet<string> | null | undefined {
  if (raw === undefined) {
    return undefined;
  }
  return Array.isArray(raw) ? collectCleanStrings(raw) : null;
}

function extractJwtPrincipalFilters(payload: Record<string, unknown>): {
  readonly allowedRoles?: ReadonlySet<string>;
  readonly allowedTags?: ReadonlySet<string>;
} | null {
  const allowedRoles = parseOptionalClaimStringSet(
    pickClaim(payload, 'allowed_roles', 'mikrotik_allowed_roles')
  );
  const allowedTags = parseOptionalClaimStringSet(
    pickClaim(payload, 'allowed_tags', 'mikrotik_allowed_tags')
  );
  if (allowedRoles === null || allowedTags === null) {
    return null;
  }
  return {
    ...optionalProp('allowedRoles', allowedRoles),
    ...optionalProp('allowedTags', allowedTags),
  };
}

interface JwtVerifyContext {
  readonly nowMs: number;
  readonly defaultToolsetProfile: ToolsetProfileName;
  readonly authMethod: 'jwt_pem' | 'jwt_jwks';
}

function buildJwtPrincipal(
  payload: Record<string, unknown>,
  defaultToolsetProfile: ToolsetProfileName,
  authMethod: 'jwt_pem' | 'jwt_jwks'
): ScopedPrincipal | null {
  const principalId = extractPrincipalId(payload);
  const roleAndScopes = resolveJwtRoleAndScopes(payload);
  if (!principalId || !roleAndScopes) {
    return null;
  }
  const toolsetProfile = resolveJwtToolsetProfile(payload, defaultToolsetProfile);
  const filters = extractJwtPrincipalFilters(payload);
  if (!toolsetProfile || !filters) {
    return null;
  }
  return {
    principalId,
    authMethod,
    role: roleAndScopes.role,
    scopes: roleAndScopes.scopes,
    toolsetProfile,
    ...optionalProp('allowedRoles', filters.allowedRoles),
    ...optionalProp('allowedTags', filters.allowedTags),
  };
}

function verifyJwtEnvelope(
  rawCredential: string,
  verifier: LoadedJwtVerifier
): Record<string, unknown> | null {
  const parts = splitCompactJwt(rawCredential);
  if (!parts) {
    return null;
  }
  const header = decodeBase64UrlJsonObject(parts.headerB64);
  if (!header || !isValidJwtHeader(header, verifier.expectedAlg)) {
    return null;
  }
  return verifyJwtSignature(verifier, parts) ? decodeBase64UrlJsonObject(parts.payloadB64) : null;
}

function verifyAndDecodeJwt(
  rawCredential: string,
  verifier: LoadedJwtVerifier,
  ctx: JwtVerifyContext
): ScopedPrincipal | null {
  const payload = verifyJwtEnvelope(rawCredential, verifier);
  if (!payload || !validateJwtClaimsEnvelope(payload, verifier, ctx.nowMs)) {
    return null;
  }
  return buildJwtPrincipal(payload, ctx.defaultToolsetProfile, ctx.authMethod);
}

function readOptionalNonEmptyKid(header: Record<string, unknown>): string | undefined {
  return typeof header.kid === 'string' && header.kid.length > 0 ? header.kid : undefined;
}

function extractKidForJwks(
  rawCredential: string,
  expectedAlg: JwtSupportedAlg
): { readonly valid: boolean; readonly kid?: string } {
  const parts = splitCompactJwt(rawCredential);
  const header = parts ? decodeBase64UrlJsonObject(parts.headerB64) : null;
  if (!header || !isValidJwtHeader(header, expectedAlg)) {
    return { valid: false };
  }
  const kid = readOptionalNonEmptyKid(header);
  return { valid: true, ...optionalProp('kid', kid) };
}

function extractBearerCredential(authorizationHeader: string | undefined): string | null {
  if (!authorizationHeader) {
    return null;
  }
  const match = BEARER_SCHEME_RE.exec(authorizationHeader);
  if (!match) {
    return null;
  }
  const credential = authorizationHeader.slice(match[0].length);
  return credential.length > 0 && !hasControlCharacters(credential) ? credential : null;
}

function matchScopedEntry(
  suppliedDigest: Buffer,
  entries: readonly LoadedScopedEntry[]
): LoadedScopedEntry | null {
  let matched: LoadedScopedEntry | null = null;
  for (const entry of entries) {
    if (crypto.timingSafeEqual(suppliedDigest, entry.digestSha256)) {
      matched ??= entry;
    }
  }
  return matched;
}

function toScopedPrincipal(entry: LoadedScopedEntry): ScopedPrincipal {
  return {
    principalId: entry.principalId,
    authMethod: 'scoped_token_env',
    role: entry.role,
    scopes: new Set<McpScope>(entry.scopes),
    toolsetProfile: entry.toolsetProfile,
    ...optionalProp('allowedRoles', entry.allowedRoles),
    ...optionalProp('allowedTags', entry.allowedTags),
  };
}

function parseHttpUrlOrNull(trimmed: string): string | null {
  try {
    const parsed = new URL(trimmed);
    const validScheme = parsed.protocol === 'https:' || parsed.protocol === 'http:';
    return validScheme ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function parseValidHttpResourceUrl(resourceUrl: string): string | null {
  if (hasControlCharacters(resourceUrl)) {
    return null;
  }
  const trimmed = resourceUrl.trim();
  if (trimmed.length === 0) {
    return null;
  }
  return parseHttpUrlOrNull(trimmed);
}

function resolveJwtMetadataSource(
  verifier: LoadedJwtVerifier | null,
  jwksStore: OidcJwksKeyStore | null
): { readonly issuer: string; readonly alg: JwtSupportedAlg } | null {
  if (verifier) {
    return { issuer: verifier.issuer, alg: verifier.expectedAlg };
  }
  if (jwksStore) {
    return { issuer: jwksStore.issuer, alg: jwksStore.algorithm };
  }
  return null;
}

function buildOAuthJwtMetadataFields(
  verifier: LoadedJwtVerifier | null,
  jwksStore: OidcJwksKeyStore | null
): Record<string, unknown> {
  const source = resolveJwtMetadataSource(verifier, jwksStore);
  if (!source) {
    return {};
  }
  return {
    authorization_servers: [source.issuer],
    resource_signing_alg_values_supported: [source.alg],
  };
}

function matchesAllowedRoles(
  routerRole: string,
  allowedRoles: ReadonlySet<string> | undefined
): boolean {
  return allowedRoles === undefined || allowedRoles.has(routerRole);
}

function matchesAllowedTags(
  routerTags: readonly string[],
  allowedTags: ReadonlySet<string> | undefined
): boolean {
  return allowedTags === undefined || routerTags.some((tag) => allowedTags.has(tag));
}

export function principalHasScope(
  principal: ScopedPrincipal | undefined,
  scope: McpScope
): boolean {
  return principal === undefined || principal.scopes.has(scope);
}

export function isRouterVisibleToPrincipal(
  router: { readonly role: string; readonly tags: readonly string[] },
  principal?: ScopedPrincipal
): boolean {
  if (!principal) {
    return true;
  }
  return (
    matchesAllowedRoles(router.role, principal.allowedRoles) &&
    matchesAllowedTags(router.tags, principal.allowedTags)
  );
}

function resolveLegacyBearerDigest(rawCred: string | undefined): Buffer | null {
  if (rawCred === undefined || rawCred === '') {
    return null;
  }
  if (hasControlCharacters(rawCred) || rawCred.length < MIN_BEARER_LENGTH) {
    throw new RbacConfigError(
      `Legacy HTTP bearer token must be at least ${MIN_BEARER_LENGTH} characters without control characters.`
    );
  }
  return sha256Digest(rawCred);
}

export class HttpRequestAuthenticator {
  private readonly legacyBearerSha256: Buffer | null;
  private readonly scopedEntries: readonly LoadedScopedEntry[];
  private readonly jwtVerifier: LoadedJwtVerifier | null;
  private readonly jwksStore: OidcJwksKeyStore | null;
  private readonly defaultToolsetProfile: ToolsetProfileName;

  constructor(options: HttpAuthenticatorOptions = {}) {
    this.defaultToolsetProfile = options.defaultToolsetProfile ?? 'full';
    this.legacyBearerSha256 = resolveLegacyBearerDigest(options.bearerToken);
    this.scopedEntries = loadOptionalScopedEntries(options, this.defaultToolsetProfile);
    this.jwtVerifier = loadOptionalJwtVerifier(options);
    this.jwksStore = loadOptionalJwksStore(options);
  }

  get isConfigured(): boolean {
    return this.hasJwtVerifier || this.hasScopedTokens || this.hasLegacyBearer;
  }

  get hasJwtVerifier(): boolean {
    return this.jwtVerifier !== null || this.jwksStore !== null;
  }

  get hasJwksVerifier(): boolean {
    return this.jwksStore !== null;
  }

  get hasScopedTokens(): boolean {
    return this.scopedEntries.length > 0;
  }

  get hasLegacyBearer(): boolean {
    return this.legacyBearerSha256 !== null;
  }

  private tryVerifyJwt(rawCredential: string, nowMs: number): ScopedPrincipal | null {
    if (!this.jwtVerifier) {
      return null;
    }
    return verifyAndDecodeJwt(rawCredential, this.jwtVerifier, {
      nowMs,
      defaultToolsetProfile: this.defaultToolsetProfile,
      authMethod: 'jwt_pem',
    });
  }

  private async tryVerifyJwks(
    rawCredential: string,
    nowMs: number
  ): Promise<ScopedPrincipal | null> {
    if (!this.jwksStore) {
      return null;
    }
    const header = extractKidForJwks(rawCredential, this.jwksStore.algorithm);
    if (!header.valid) {
      return null;
    }
    try {
      const publicKey = await this.jwksStore.resolveKeyObject(header.kid);
      if (!publicKey) {
        return null;
      }
      const dynamicVerifier: LoadedJwtVerifier = {
        publicKey,
        expectedAlg: this.jwksStore.algorithm,
        issuer: this.jwksStore.issuer,
        audience: this.jwksStore.audience,
      };
      return verifyAndDecodeJwt(rawCredential, dynamicVerifier, {
        nowMs,
        defaultToolsetProfile: this.defaultToolsetProfile,
        authMethod: 'jwt_jwks',
      });
    } catch {
      return null;
    }
  }

  private authenticateScopedOrLegacy(rawCredential: string): ScopedPrincipal | null {
    const suppliedDigest = sha256Digest(rawCredential);
    const scopedMatch = matchScopedEntry(suppliedDigest, this.scopedEntries);
    if (scopedMatch) {
      return toScopedPrincipal(scopedMatch);
    }
    if (
      this.legacyBearerSha256 &&
      crypto.timingSafeEqual(suppliedDigest, this.legacyBearerSha256)
    ) {
      return {
        principalId: 'legacy-bearer-admin',
        authMethod: 'legacy_bearer',
        role: 'admin',
        scopes: new Set<McpScope>(MCP_SCOPES),
        toolsetProfile: this.defaultToolsetProfile,
      };
    }
    return null;
  }

  authenticate(
    authorizationHeader: string | undefined,
    nowMs: number = Date.now()
  ): ScopedPrincipal | null {
    const rawCredential = extractBearerCredential(authorizationHeader);
    if (!rawCredential) {
      return null;
    }
    const jwtPrincipal = this.tryVerifyJwt(rawCredential, nowMs);
    return jwtPrincipal ?? this.authenticateScopedOrLegacy(rawCredential);
  }

  async authenticateAsync(
    authorizationHeader: string | undefined,
    nowMs: number = Date.now()
  ): Promise<ScopedPrincipal | null> {
    const rawCredential = extractBearerCredential(authorizationHeader);
    if (!rawCredential) {
      return null;
    }
    const pemPrincipal = this.tryVerifyJwt(rawCredential, nowMs);
    if (pemPrincipal) {
      return pemPrincipal;
    }
    const jwksPrincipal = await this.tryVerifyJwks(rawCredential, nowMs);
    return jwksPrincipal ?? this.authenticateScopedOrLegacy(rawCredential);
  }

  getOAuthProtectedResourceMetadata(resourceUrl: string): Record<string, unknown> | null {
    if (!this.isConfigured) {
      return null;
    }
    const normalizedResource = parseValidHttpResourceUrl(resourceUrl);
    if (!normalizedResource) {
      return null;
    }
    return {
      resource: normalizedResource,
      bearer_methods_supported: ['header'],
      scopes_supported: [...MCP_SCOPES],
      ...buildOAuthJwtMetadataFields(this.jwtVerifier, this.jwksStore),
    };
  }
}
