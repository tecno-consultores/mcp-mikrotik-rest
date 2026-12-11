// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ConfigValidationError, parseRuntimeEnv } from '../../src/config/env.js';
import { RouterAccessDeniedError, loadFleetInventory } from '../../src/config/inventory.js';
import {
  HttpAuditLogger,
  HttpRequestAuthenticator,
  MCP_SCOPES,
  ROLE_DEFAULT_SCOPES,
  RbacConfigError,
  isRouterVisibleToPrincipal,
  principalHasScope,
  type ScopedPrincipal,
} from '../../src/security/httpAuth.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFileWithMode(filePath: string, content: string, mode = 0o600): void {
  fs.writeFileSync(filePath, content, { mode });
  fs.chmodSync(filePath, mode);
}

function b64urlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signEs256Jwt(
  privateKey: crypto.KeyObject,
  payload: unknown,
  header: Record<string, unknown> = { alg: 'ES256', typ: 'JWT' }
): string {
  const input = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'ascii'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${sig.toString('base64url')}`;
}

function signRs256Jwt(
  privateKey: crypto.KeyObject,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT' }
): string {
  const input = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'ascii'), {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  });
  return `${input}.${sig.toString('base64url')}`;
}

function signHs256Jwt(secretBytes: string | Buffer, payload: Record<string, unknown>): string {
  const input = `${b64urlJson({ alg: 'HS256', typ: 'JWT' })}.${b64urlJson(payload)}`;
  const sig = crypto.createHmac('sha256', secretBytes).update(input, 'ascii').digest();
  return `${input}.${sig.toString('base64url')}`;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('security/rbac scoped tokens file', () => {
  it('loads 0600 YAML and JSON scoped token files with token_env and constant-time match', () => {
    const dir = makeTempDir('mcp-rbac-tokens-');
    const yamlPath = path.join(dir, 'tokens.yaml');
    writeFileWithMode(
      yamlPath,
      [
        'tokens:',
        '  - principal_id: alice.noc',
        '    token_env: ALICE_TOKEN',
        '    role: viewer',
        '    toolset_profile: noc-l1',
        '    allowed_roles: [ACCESS, CORP]',
        '    allowed_tags: [branch]',
        '  - principal_id: bob.secops',
        '    token_env: BOB_TOKEN',
        '    role: secops',
        '  - principal_id: carol.ops',
        '    token_env: CAROL_TOKEN',
        '    role: operator',
        '    scopes: [mikrotik:read, mikrotik:audit, mikrotik:mutate]',
      ].join('\n'),
      0o600
    );

    const aliceToken = 'A'.repeat(40);
    const bobToken = 'B'.repeat(40);
    const carolToken = 'C'.repeat(40);
    const legacyToken = 'L'.repeat(40);
    const env: NodeJS.ProcessEnv = {
      ALICE_TOKEN: aliceToken,
      BOB_TOKEN: bobToken,
      CAROL_TOKEN: carolToken,
    };

    const auth = new HttpRequestAuthenticator({
      scopedTokensFile: yamlPath,
      bearerToken: legacyToken,
      defaultToolsetProfile: 'core-routing',
      env,
    });
    expect(auth.isConfigured).toBe(true);
    expect(auth.hasScopedTokens).toBe(true);
    expect(auth.hasLegacyBearer).toBe(true);
    expect(auth.hasJwtVerifier).toBe(false);

    const alice = auth.authenticate(`Bearer ${aliceToken}`);
    expect(alice).not.toBeNull();
    expect(alice?.principalId).toBe('alice.noc');
    expect(alice?.authMethod).toBe('scoped_token_env');
    expect(alice?.role).toBe('viewer');
    expect(Array.from(alice!.scopes)).toEqual(ROLE_DEFAULT_SCOPES.viewer);
    expect(alice?.toolsetProfile).toBe('noc-l1');
    expect(Array.from(alice!.allowedRoles!)).toEqual(['ACCESS', 'CORP']);
    expect(Array.from(alice!.allowedTags!)).toEqual(['branch']);

    const bob = auth.authenticate(`bearer ${bobToken}`);
    expect(bob?.principalId).toBe('bob.secops');
    expect(bob?.role).toBe('secops');
    expect(bob?.toolsetProfile).toBe('core-routing');
    expect(Array.from(bob!.scopes)).toEqual(ROLE_DEFAULT_SCOPES.secops);
    expect(bob?.allowedRoles).toBeUndefined();
    expect(bob?.allowedTags).toBeUndefined();

    const carol = auth.authenticate(`Bearer ${carolToken}`);
    expect(carol?.principalId).toBe('carol.ops');
    expect(carol?.scopes.has('mikrotik:audit')).toBe(true);
    expect(carol?.scopes.has('mikrotik:mutate')).toBe(true);

    const legacy = auth.authenticate(`Bearer ${legacyToken}`);
    expect(legacy?.principalId).toBe('legacy-bearer-admin');
    expect(legacy?.authMethod).toBe('legacy_bearer');
    expect(legacy?.role).toBe('admin');
    expect(Array.from(legacy!.scopes)).toEqual([...MCP_SCOPES]);

    // RFC 9728 metadata without JWT omits authorization_servers and signing alg
    expect(auth.getOAuthProtectedResourceMetadata('https://mcp.isp.example/mcp')).toEqual({
      resource: 'https://mcp.isp.example/mcp',
      bearer_methods_supported: ['header'],
      scopes_supported: [...MCP_SCOPES],
    });

    expect(auth.authenticate(`Bearer ${'X'.repeat(40)}`)).toBeNull();
    expect(auth.authenticate(`Basic ${aliceToken}`)).toBeNull();
    expect(auth.authenticate('Bearer ')).toBeNull();
    expect(auth.authenticate(`Bearer ${aliceToken}\n`)).toBeNull();
    expect(auth.authenticate(undefined)).toBeNull();

    // JSON file support & win32 / skipPermsCheck handling
    const jsonPath = path.join(dir, 'tokens.json');
    const daveTok = 'D'.repeat(32);
    const daveJson = JSON.stringify({
      tokens: [{ principal_id: 'dave.admin', token_env: 'DAVE_TOKEN', role: 'admin' }],
    });
    writeFileWithMode(jsonPath, daveJson, 0o644);
    const insecureOpts = { scopedTokensFile: jsonPath, env: { DAVE_TOKEN: daveTok } };
    expect(() => new HttpRequestAuthenticator(insecureOpts)).toThrow(/0644/);

    const winAuth = new HttpRequestAuthenticator({
      scopedTokensFile: jsonPath,
      platform: 'win32',
      env: { DAVE_TOKEN: daveTok },
    });
    expect(winAuth.authenticate(`Bearer ${daveTok}`)?.principalId).toBe('dave.admin');

    const skipAuth = new HttpRequestAuthenticator({
      scopedTokensFile: jsonPath,
      skipPermsCheck: true,
      env: { DAVE_TOKEN: daveTok },
    });
    expect(skipAuth.authenticate(`Bearer ${daveTok}`)?.role).toBe('admin');
  });

  it('fails closed on plaintext token, bad perms, symlinks, schema errors, and weak env', () => {
    const dir = makeTempDir('mcp-rbac-fail-');

    // Plaintext token property MUST fail closed
    const plaintextPath = path.join(dir, 'plaintext.yaml');
    writeFileWithMode(
      plaintextPath,
      [
        'tokens:',
        '  - principal_id: bad.user',
        '    token: plaintext-secret-forbidden-value-123456',
        '    token_env: BAD_TOK',
        '    role: viewer',
      ].join('\n'),
      0o600
    );
    const plainOpts = { scopedTokensFile: plaintextPath, env: { BAD_TOK: 'Z'.repeat(40) } };
    expect(() => new HttpRequestAuthenticator(plainOpts)).toThrow(/Plaintext "token"/);

    // Group-readable permissions (0640) rejected
    const groupReadable = path.join(dir, 'group.yaml');
    const minimalYaml = 'tokens:\n  - principal_id: g\n    token_env: G_TOK\n';
    writeFileWithMode(groupReadable, minimalYaml, 0o640);
    const groupOpts = { scopedTokensFile: groupReadable, env: { G_TOK: 'G'.repeat(32) } };
    expect(() => new HttpRequestAuthenticator(groupOpts)).toThrow(RbacConfigError);

    // Symlink, directory, and missing file rejected
    const validTarget = path.join(dir, 'valid.yaml');
    const validYaml = 'tokens:\n  - principal_id: s\n    token_env: S_TOK\n';
    writeFileWithMode(validTarget, validYaml, 0o600);
    const symPath = path.join(dir, 'sym.yaml');
    fs.symlinkSync(validTarget, symPath);
    const symOpts = { scopedTokensFile: symPath, env: { S_TOK: 'S'.repeat(32) } };
    expect(() => new HttpRequestAuthenticator(symOpts)).toThrow(/regular non-symlink/);
    const dirOpts = { scopedTokensFile: dir };
    expect(() => new HttpRequestAuthenticator(dirOpts)).toThrow(/regular non-symlink/);
    const missingOpts = { scopedTokensFile: path.join(dir, 'missing.yaml') };
    expect(() => new HttpRequestAuthenticator(missingOpts)).toThrow(RbacConfigError);

    // Malformed JSON & schema errors
    const badJson = path.join(dir, 'broken.json');
    writeFileWithMode(badJson, '{not-json', 0o600);
    const badJsonOpts = { scopedTokensFile: badJson };
    expect(() => new HttpRequestAuthenticator(badJsonOpts)).toThrow(/Failed to parse/);

    const nonObjectYaml = path.join(dir, 'scalar.yaml');
    writeFileWithMode(nonObjectYaml, '- item1\n- item2\n', 0o600);
    const scalarOpts = { scopedTokensFile: nonObjectYaml };
    expect(() => new HttpRequestAuthenticator(scalarOpts)).toThrow(RbacConfigError);

    const nonArrayTokens = path.join(dir, 'non-array.json');
    writeFileWithMode(nonArrayTokens, JSON.stringify({ tokens: 'invalid' }), 0o600);
    const nonArrOpts = { scopedTokensFile: nonArrayTokens };
    expect(() => new HttpRequestAuthenticator(nonArrOpts)).toThrow(RbacConfigError);

    const emptyTokens = path.join(dir, 'empty.json');
    writeFileWithMode(emptyTokens, JSON.stringify({ tokens: [] }), 0o600);
    const emptyOpts = { scopedTokensFile: emptyTokens };
    expect(() => new HttpRequestAuthenticator(emptyOpts)).toThrow(RbacConfigError);

    // Missing env var, control char, short env var, whitespace principal_id
    const missingEnvOpts = { scopedTokensFile: validTarget, env: {} };
    expect(() => new HttpRequestAuthenticator(missingEnvOpts)).toThrow(/Missing or invalid/);
    const ctrlEnvOpts = { scopedTokensFile: validTarget, env: { S_TOK: `${'A'.repeat(32)}\x00` } };
    expect(() => new HttpRequestAuthenticator(ctrlEnvOpts)).toThrow(/Missing or invalid/);
    const shortEnvOpts = { scopedTokensFile: validTarget, env: { S_TOK: 'too-short' } };
    expect(() => new HttpRequestAuthenticator(shortEnvOpts)).toThrow(/at least 32 characters/);

    const badPrincipal = path.join(dir, 'bad-principal.json');
    const badPrinJson = JSON.stringify({ tokens: [{ principal_id: '   ', token_env: 'S_TOK' }] });
    writeFileWithMode(badPrincipal, badPrinJson, 0o600);
    const badPrinOpts = { scopedTokensFile: badPrincipal, env: { S_TOK: 'S'.repeat(32) } };
    expect(() => new HttpRequestAuthenticator(badPrinOpts)).toThrow(/non-empty string/);

    // Default process.env path when options.env is omitted
    const envVarKey = 'MCP_TEST_SCOPED_PROC_ENV_TOK';
    const procTok = 'P'.repeat(36);
    process.env[envVarKey] = procTok;
    try {
      const procPath = path.join(dir, 'proc.yaml');
      const procYaml = `tokens:\n  - principal_id: proc.user\n    token_env: ${envVarKey}\n`;
      writeFileWithMode(procPath, procYaml, 0o600);
      const procAuth = new HttpRequestAuthenticator({ scopedTokensFile: procPath });
      expect(procAuth.authenticate(`Bearer ${procTok}`)?.principalId).toBe('proc.user');
    } finally {
      delete process.env[envVarKey];
    }
  });
});

describe('security/rbac local ES256/RS256 JWT verification & RFC 9728', () => {
  it('verifies ES256 and RS256 JWTs via node:crypto and extracts readable principals', () => {
    const dir = makeTempDir('mcp-rbac-jwt-');
    const ecKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubPath = path.join(dir, 'ec-pub.pem');
    const ecPubPem = ecKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(ecPubPath, ecPubPem, 0o600);

    const rsaKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubPath = path.join(dir, 'rsa-pub.pem');
    const rsaPubPem = rsaKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(rsaPubPath, rsaPubPem, 0o600);

    const nowMs = 1_800_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);

    const ecAuth = new HttpRequestAuthenticator({
      jwtPubkeyPath: ecPubPath,
      jwtIssuer: 'https://idp.isp.example',
      jwtAudience: 'mcp-mikrotik',
      defaultToolsetProfile: 'full',
    });
    expect(ecAuth.isConfigured).toBe(true);
    expect(ecAuth.hasJwtVerifier).toBe(true);

    // ES256 with preferred_username overriding UUID sub, OAuth scope string, and filters
    const esJwt = signEs256Jwt(ecKeys.privateKey, {
      sub: '550e8400-e29b-41d4-a716-446655440000',
      preferred_username: 'elena.noc',
      iss: 'https://idp.isp.example',
      aud: ['other-service', 'mcp-mikrotik'],
      iat: nowSec - 10,
      nbf: nowSec - 5,
      exp: nowSec + 300,
      scope: 'openid profile mikrotik:read mikrotik:audit',
      toolset_profile: 'secops-audit',
      allowed_roles: ['CORE', 'EDGE_BGP'],
      allowed_tags: ['pop-east'],
    });
    const elena = ecAuth.authenticate(`Bearer ${esJwt}`, nowMs);
    expect(elena).not.toBeNull();
    expect(elena?.principalId).toBe('elena.noc');
    expect(elena?.authMethod).toBe('jwt_pem');
    expect(elena?.role).toBe('secops');
    expect(Array.from(elena!.scopes)).toEqual(['mikrotik:read', 'mikrotik:audit']);
    expect(elena?.toolsetProfile).toBe('secops-audit');
    expect(Array.from(elena!.allowedRoles!)).toEqual(['CORE', 'EDGE_BGP']);
    expect(Array.from(elena!.allowedTags!)).toEqual(['pop-east']);

    // Infer operator, admin, viewer roles from scp/scopes and fallback principal claims
    const opJwt = signEs256Jwt(ecKeys.privateKey, {
      username: 'frank.op',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
      scp: ['mikrotik:read', 'mikrotik:mutate'],
    });
    expect(ecAuth.authenticate(`Bearer ${opJwt}`, nowMs)?.role).toBe('operator');

    const adminJwt = signEs256Jwt(ecKeys.privateKey, {
      email: 'grace@isp.example',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
      scopes: ['mikrotik:read', 'mikrotik:audit', 'mikrotik:mutate'],
    });
    const grace = ecAuth.authenticate(`Bearer ${adminJwt}`, nowMs);
    expect(grace?.principalId).toBe('grace@isp.example');
    expect(grace?.role).toBe('admin');

    // Fail-closed: JWT without explicit mikrotik:* scope is rejected (no silent viewer fallback)
    const missingScopeJwt = signEs256Jwt(ecKeys.privateKey, {
      sub: 'henry.sub',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
    });
    expect(ecAuth.authenticate(`Bearer ${missingScopeJwt}`, nowMs)).toBeNull();

    // Fail-closed: explicit mikrotik_role without mikrotik:* scope is also rejected
    const roleWithoutScopeJwt = signEs256Jwt(ecKeys.privateKey, {
      sub: 'ivan.noscope',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
      mikrotik_role: 'operator',
    });
    expect(ecAuth.authenticate(`Bearer ${roleWithoutScopeJwt}`, nowMs)).toBeNull();

    const explicitRoleJwt = signEs256Jwt(ecKeys.privateKey, {
      sub: 'ivan.role',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
      scope: 'mikrotik:read mikrotik:mutate',
      mikrotik_role: 'operator',
      mikrotik_toolset_profile: 'isp-bras',
      mikrotik_allowed_roles: ['BRAS'],
      mikrotik_allowed_tags: ['bras-north'],
    });
    const ivan = ecAuth.authenticate(`Bearer ${explicitRoleJwt}`, nowMs);
    expect(ivan?.role).toBe('operator');
    expect(ivan?.toolsetProfile).toBe('isp-bras');
    expect(Array.from(ivan!.allowedRoles!)).toEqual(['BRAS']);
    expect(Array.from(ivan!.allowedTags!)).toEqual(['bras-north']);

    // Generic `role` claim is ignored (only mcp_role / mikrotik_role are honored)
    const genericRoleJwt = signEs256Jwt(ecKeys.privateKey, {
      sub: 'julia.ro',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 100,
      role: 'admin',
      scope: 'mikrotik:read',
    });
    expect(ecAuth.authenticate(`Bearer ${genericRoleJwt}`, nowMs)?.role).toBe('viewer');

    // RS256 verification (including default Date.now() and namespaced mcp_role)
    const rsaAuth = new HttpRequestAuthenticator({
      jwtPubkeyPath: rsaPubPath,
      jwtIssuer: 'https://rsa-idp.example',
      jwtAudience: 'mcp-mikrotik',
    });
    const rsJwt = signRs256Jwt(rsaKeys.privateKey, {
      sub: 'karl.rsa',
      iss: 'https://rsa-idp.example',
      aud: 'mcp-mikrotik',
      exp: Math.floor(Date.now() / 1000) + 300,
      mcp_role: 'admin',
      scope: 'mikrotik:read mikrotik:audit mikrotik:mutate',
    });
    const karl = rsaAuth.authenticate(`Bearer ${rsJwt}`);
    expect(karl?.principalId).toBe('karl.rsa');
    expect(karl?.authMethod).toBe('jwt_pem');
    expect(karl?.role).toBe('admin');

    // RFC 9728 Protected Resource Metadata
    expect(ecAuth.getOAuthProtectedResourceMetadata('https://mcp.isp.example/mcp')).toEqual({
      resource: 'https://mcp.isp.example/mcp',
      bearer_methods_supported: ['header'],
      scopes_supported: [...MCP_SCOPES],
      authorization_servers: ['https://idp.isp.example'],
      resource_signing_alg_values_supported: ['ES256'],
    });
    expect(rsaAuth.getOAuthProtectedResourceMetadata('http://127.0.0.1:3000/mcp')).toEqual({
      resource: 'http://127.0.0.1:3000/mcp',
      bearer_methods_supported: ['header'],
      scopes_supported: [...MCP_SCOPES],
      authorization_servers: ['https://rsa-idp.example'],
      resource_signing_alg_values_supported: ['RS256'],
    });
    expect(ecAuth.getOAuthProtectedResourceMetadata('')).toBeNull();
    expect(ecAuth.getOAuthProtectedResourceMetadata('ftp://mcp.isp.example/mcp')).toBeNull();
    expect(ecAuth.getOAuthProtectedResourceMetadata('not-a-url')).toBeNull();
    expect(ecAuth.getOAuthProtectedResourceMetadata('https://mcp.isp.example/\n')).toBeNull();

    const emptyAuth = new HttpRequestAuthenticator();
    expect(emptyAuth.isConfigured).toBe(false);
    expect(emptyAuth.getOAuthProtectedResourceMetadata('https://mcp.isp.example/mcp')).toBeNull();
    const shortLegacyAuth = new HttpRequestAuthenticator({ bearerToken: 'short' });
    expect(shortLegacyAuth.hasLegacyBearer).toBe(false);
    expect(shortLegacyAuth.isConfigured).toBe(false);
    const ctrlLegacyAuth = new HttpRequestAuthenticator({ bearerToken: `${'K'.repeat(32)}\n` });
    expect(ctrlLegacyAuth.hasLegacyBearer).toBe(false);
  });

  it('rejects alg:none, HS256, alg/key mismatch, skew violations, and malformed claims', () => {
    const dir = makeTempDir('mcp-rbac-jwt-neg-');
    const ecKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const otherEcKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const rsaKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ecPubPath = path.join(dir, 'ec-pub.pem');
    const rsaPubPath = path.join(dir, 'rsa-pub.pem');
    const ecPubPem = ecKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rsaPubPem = rsaKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(ecPubPath, ecPubPem, 0o600);
    writeFileWithMode(rsaPubPath, rsaPubPem, 0o600);

    const nowMs = 1_800_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const baseClaims = {
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 300,
    };
    const ecAuth = new HttpRequestAuthenticator({
      jwtPubkeyPath: ecPubPath,
      jwtIssuer: 'https://idp.isp.example',
      jwtAudience: 'mcp-mikrotik',
    });
    const rsaAuth = new HttpRequestAuthenticator({
      jwtPubkeyPath: rsaPubPath,
      jwtIssuer: 'https://idp.isp.example',
      jwtAudience: 'mcp-mikrotik',
    });

    // alg: none attack
    const algNoneHdr = b64urlJson({ alg: 'none', typ: 'JWT' });
    const algNonePay = b64urlJson({ sub: 'attacker', ...baseClaims });
    const algNone = `${algNoneHdr}.${algNonePay}.sig`;
    expect(ecAuth.authenticate(`Bearer ${algNone}`, nowMs)).toBeNull();

    // HS256 key-confusion attack signed with public key PEM
    const hsEc = signHs256Jwt(ecPubPem, { sub: 'attacker', ...baseClaims });
    const hsRsa = signHs256Jwt(rsaPubPem, { sub: 'attacker', exp: nowSec + 300 });
    expect(ecAuth.authenticate(`Bearer ${hsEc}`, nowMs)).toBeNull();
    expect(rsaAuth.authenticate(`Bearer ${hsRsa}`, nowMs)).toBeNull();

    // Algorithm mismatch (RS256 token against EC key, ES256 token against RSA key)
    const rsToken = signRs256Jwt(rsaKeys.privateKey, { sub: 'user', ...baseClaims });
    const esToken = signEs256Jwt(ecKeys.privateKey, { sub: 'user', exp: nowSec + 300 });
    expect(ecAuth.authenticate(`Bearer ${rsToken}`, nowMs)).toBeNull();
    expect(rsaAuth.authenticate(`Bearer ${esToken}`, nowMs)).toBeNull();

    // Wrong key signature, truncated ES256 sig, crit header, tampered RS256, non-object payload
    const wrongKeyEs = signEs256Jwt(otherEcKeys.privateKey, { sub: 'user', ...baseClaims });
    expect(ecAuth.authenticate(`Bearer ${wrongKeyEs}`, nowMs)).toBeNull();

    const shortSig = Buffer.alloc(32).toString('base64url');
    const shortSigEs = `${esToken.split('.').slice(0, 2).join('.')}.${shortSig}`;
    expect(ecAuth.authenticate(`Bearer ${shortSigEs}`, nowMs)).toBeNull();

    const critHeader = signEs256Jwt(
      ecKeys.privateKey,
      { sub: 'user', ...baseClaims },
      { alg: 'ES256', crit: ['exp'] }
    );
    expect(ecAuth.authenticate(`Bearer ${critHeader}`, nowMs)).toBeNull();

    const arrayPayloadJwt = signEs256Jwt(ecKeys.privateKey, ['not', 'an', 'object']);
    expect(ecAuth.authenticate(`Bearer ${arrayPayloadJwt}`, nowMs)).toBeNull();

    const tamperedRs = `${rsToken.slice(0, -4)}AAAA`;
    expect(rsaAuth.authenticate(`Bearer ${tamperedRs}`, nowMs)).toBeNull();

    // Malformed JWT structure & base64url & non-object JSON header
    expect(ecAuth.authenticate('Bearer only.two', nowMs)).toBeNull();
    expect(ecAuth.authenticate('Bearer bad+char.payload.sig', nowMs)).toBeNull();
    const arrHdr = `${b64urlJson([1, 2])}.${b64urlJson({})}.sig`;
    expect(ecAuth.authenticate(`Bearer ${arrHdr}`, nowMs)).toBeNull();
    const badHdr = `${Buffer.from('{bad').toString('base64url')}.e30.sig`;
    expect(ecAuth.authenticate(`Bearer ${badHdr}`, nowMs)).toBeNull();

    // Clock skew boundaries (30s tolerance)
    const expAtSkew = signEs256Jwt(ecKeys.privateKey, {
      sub: 'skew-ok',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      scope: 'mikrotik:read',
      exp: nowSec - 30,
      nbf: nowSec + 30,
    });
    expect(ecAuth.authenticate(`Bearer ${expAtSkew}`, nowMs)?.principalId).toBe('skew-ok');

    const expPastSkew = signEs256Jwt(ecKeys.privateKey, {
      sub: 'expired',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
      exp: nowSec - 31,
    });
    expect(ecAuth.authenticate(`Bearer ${expPastSkew}`, nowMs)).toBeNull();

    const nbfFutureSkew = signEs256Jwt(ecKeys.privateKey, {
      sub: 'future',
      ...baseClaims,
      nbf: nowSec + 31,
    });
    expect(ecAuth.authenticate(`Bearer ${nbfFutureSkew}`, nowMs)).toBeNull();

    const missingExp = signEs256Jwt(ecKeys.privateKey, {
      sub: 'no-exp',
      iss: 'https://idp.isp.example',
      aud: 'mcp-mikrotik',
    });
    expect(ecAuth.authenticate(`Bearer ${missingExp}`, nowMs)).toBeNull();

    const badNbfType = signEs256Jwt(ecKeys.privateKey, {
      sub: 'bad-nbf',
      ...baseClaims,
      nbf: 'soon',
    });
    expect(ecAuth.authenticate(`Bearer ${badNbfType}`, nowMs)).toBeNull();

    const badIatType = signEs256Jwt(ecKeys.privateKey, {
      sub: 'bad-iat',
      ...baseClaims,
      iat: 'yesterday',
    });
    expect(ecAuth.authenticate(`Bearer ${badIatType}`, nowMs)).toBeNull();

    // Issuer & Audience mismatches
    const badIss = signEs256Jwt(ecKeys.privateKey, {
      sub: 'user',
      iss: 'https://evil.example',
      aud: 'mcp-mikrotik',
      exp: nowSec + 300,
    });
    expect(ecAuth.authenticate(`Bearer ${badIss}`, nowMs)).toBeNull();

    const badAudStr = signEs256Jwt(ecKeys.privateKey, {
      sub: 'user',
      iss: 'https://idp.isp.example',
      aud: 'wrong-aud',
      exp: nowSec + 300,
    });
    const badAudArr = signEs256Jwt(ecKeys.privateKey, {
      sub: 'user',
      iss: 'https://idp.isp.example',
      aud: ['a', 'b'],
      exp: nowSec + 300,
    });
    const badAudNum = signEs256Jwt(ecKeys.privateKey, {
      sub: 'user',
      iss: 'https://idp.isp.example',
      aud: 42,
      exp: nowSec + 300,
    });
    expect(ecAuth.authenticate(`Bearer ${badAudStr}`, nowMs)).toBeNull();
    expect(ecAuth.authenticate(`Bearer ${badAudArr}`, nowMs)).toBeNull();
    expect(ecAuth.authenticate(`Bearer ${badAudNum}`, nowMs)).toBeNull();

    // Malformed identity, role, scopes, toolset_profile, and filter claims
    const invalidClaimPayloads: Record<string, unknown>[] = [
      { ...baseClaims, scope: 'mikrotik:read' },
      { sub: '   ', ...baseClaims, scope: 'mikrotik:read' },
      { sub: 'u', mikrotik_role: 'superroot', scope: 'mikrotik:read', ...baseClaims },
      { sub: 'u', scope: 'openid profile', ...baseClaims },
      { sub: 'u', scope: 123, ...baseClaims },
      { sub: 'u', scope: 'mikrotik:read', toolset_profile: 'invalid-profile', ...baseClaims },
      { sub: 'u', scope: 'mikrotik:read', allowed_roles: 'CORE', ...baseClaims },
      { sub: 'u', scope: 'mikrotik:read', allowed_tags: ['ok', ''], ...baseClaims },
    ];
    for (const badPayload of invalidClaimPayloads) {
      const jwt = signEs256Jwt(ecKeys.privateKey, badPayload);
      expect(ecAuth.authenticate(`Bearer ${jwt}`, nowMs)).toBeNull();
    }
  });

  it('rejects invalid, private, weak, and unsupported JWT key files at load time', () => {
    const dir = makeTempDir('mcp-rbac-keys-');

    const jwtMeta = {
      jwtIssuer: 'https://idp.isp.example',
      jwtAudience: 'mcp-mikrotik',
    };

    const badPem = path.join(dir, 'bad.pem');
    writeFileWithMode(badPem, 'not a pem key', 0o600);
    expect(() => new HttpRequestAuthenticator({ jwtPubkeyPath: badPem, ...jwtMeta })).toThrow(
      RbacConfigError
    );

    // Fail-closed: missing issuer or audience when jwtPubkeyPath is configured
    expect(() => new HttpRequestAuthenticator({ jwtPubkeyPath: badPem })).toThrow(
      /MCP_HTTP_JWT_ISSUER/
    );
    expect(
      () =>
        new HttpRequestAuthenticator({
          jwtPubkeyPath: badPem,
          jwtIssuer: 'https://idp.isp.example',
        })
    ).toThrow(/MCP_HTTP_JWT_AUDIENCE/);

    const ecKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const writablePub = path.join(dir, 'writable-pub.pem');
    writeFileWithMode(
      writablePub,
      ecKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      0o664
    );
    expect(() => new HttpRequestAuthenticator({ jwtPubkeyPath: writablePub, ...jwtMeta })).toThrow(
      /Insecure JWT public key permissions/
    );

    const privPath = path.join(dir, 'priv.pem');
    const privPem = ecKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    writeFileWithMode(privPath, privPem, 0o600);
    expect(() => new HttpRequestAuthenticator({ jwtPubkeyPath: privPath, ...jwtMeta })).toThrow(
      /private key/
    );

    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const p384Path = path.join(dir, 'p384.pem');
    const p384Pem = p384.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(p384Path, p384Pem, 0o600);
    expect(() => new HttpRequestAuthenticator({ jwtPubkeyPath: p384Path, ...jwtMeta })).toThrow(
      /only P-256/
    );

    const ed25519 = crypto.generateKeyPairSync('ed25519');
    const edPath = path.join(dir, 'ed.pem');
    const edPem = ed25519.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(edPath, edPem, 0o600);
    const edOpts = { jwtPubkeyPath: edPath, ...jwtMeta };
    expect(() => new HttpRequestAuthenticator(edOpts)).toThrow(/Unsupported JWT key type/);

    // eslint-disable-next-line sonarjs/no-weak-keys
    const weakRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
    const weakRsaPath = path.join(dir, 'rsa1024.pem');
    const weakRsaPem = weakRsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    writeFileWithMode(weakRsaPath, weakRsaPem, 0o600);
    const weakRsaOpts = { jwtPubkeyPath: weakRsaPath, ...jwtMeta };
    expect(() => new HttpRequestAuthenticator(weakRsaOpts)).toThrow(/at least 2048 bits/);
  });
});

describe('config/env v1.3.0, inventory RBAC filtering, and httpAuth audit integration', () => {
  it('parses v1.3.0 env fields with secure defaults and strict validation', () => {
    const defaults = parseRuntimeEnv({ MCP_OTLP_ENDPOINT: '   ' });
    expect(defaults.approvalMode).toBe('auto');
    expect(defaults.toolsetProfile).toBe('full');
    expect(defaults.baselinePubkeyPath).toBeUndefined();
    expect(defaults.http.scopedTokensFile).toBeUndefined();
    expect(defaults.http.jwtPubkeyPath).toBeUndefined();
    expect(defaults.http.jwtIssuer).toBeUndefined();
    expect(defaults.http.jwtAudience).toBeUndefined();
    expect(defaults.otlpEndpoint).toBeUndefined();

    const configured = parseRuntimeEnv({
      MIKROTIK_APPROVAL_MODE: 'elicitation-required',
      MIKROTIK_TOOLSET_PROFILE: 'isp-bras',
      MIKROTIK_BASELINE_PUBKEY_PATH: '~/keys/baseline.pub',
      MCP_HTTP_SCOPED_TOKENS_FILE: '~/rbac/tokens.yaml',
      MCP_HTTP_JWT_PUBKEY_PATH: '~/rbac/jwt.pub',
      MCP_HTTP_JWT_ISSUER: 'https://sso.isp.example',
      MCP_HTTP_JWT_AUDIENCE: 'mcp-mikrotik',
      MCP_OTLP_ENDPOINT: 'http://127.0.0.1:4318/v1/traces',
    });
    expect(configured.approvalMode).toBe('elicitation-required');
    expect(configured.toolsetProfile).toBe('isp-bras');
    expect(configured.baselinePubkeyPath).toBe(path.join(os.homedir(), 'keys/baseline.pub'));
    expect(configured.http.scopedTokensFile).toBe(path.join(os.homedir(), 'rbac/tokens.yaml'));
    expect(configured.http.jwtPubkeyPath).toBe(path.join(os.homedir(), 'rbac/jwt.pub'));
    expect(configured.http.jwtIssuer).toBe('https://sso.isp.example');
    expect(configured.http.jwtAudience).toBe('mcp-mikrotik');
    expect(configured.otlpEndpoint).toBe('http://127.0.0.1:4318/v1/traces');

    expect(parseRuntimeEnv({ MIKROTIK_APPROVAL_MODE: 'code-only' }).approvalMode).toBe('code-only');
    const httpsOtlpUrl = 'https://otel.isp.example/v1/traces';
    const localOtlpUrl = 'http://localhost:4318/v1/traces';
    const ipv6OtlpUrl = 'http://[::1]:4318/v1/traces';
    expect(parseRuntimeEnv({ MCP_OTLP_ENDPOINT: httpsOtlpUrl }).otlpEndpoint).toBe(httpsOtlpUrl);
    expect(parseRuntimeEnv({ MCP_OTLP_ENDPOINT: localOtlpUrl }).otlpEndpoint).toBe(localOtlpUrl);
    expect(parseRuntimeEnv({ MCP_OTLP_ENDPOINT: ipv6OtlpUrl }).otlpEndpoint).toBe(ipv6OtlpUrl);

    const badMode = { MIKROTIK_APPROVAL_MODE: 'yolo' };
    const badProfile = { MIKROTIK_TOOLSET_PROFILE: 'unknown' };
    const badOtlpHost = { MCP_OTLP_ENDPOINT: 'http://10.0.0.5:4318/v1/traces' };
    const badOtlpCreds = { MCP_OTLP_ENDPOINT: 'https://user:pass@otel.example/v1/traces' };
    expect(() => parseRuntimeEnv(badMode)).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv(badProfile)).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv(badOtlpHost)).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv(badOtlpCreds)).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv({ MCP_OTLP_ENDPOINT: '\n' })).toThrow(ConfigValidationError);
  });

  it('enforces FleetInventory filterVisibleRouters and assertRouterVisible for RBAC', async () => {
    const dir = makeTempDir('mcp-inv-rbac-');
    const invPath = path.join(dir, 'routers.yaml');
    writeFileWithMode(
      invPath,
      [
        'routers:',
        '  - router_id: r1-edge',
        '    name: Edge 01',
        '    host: https://192.0.2.1',
        '    username: mcp_ro',
        '    password_env: PW_R1',
        '    role: EDGE_BGP',
        '    tags: [edge, pop-east]',
        '  - router_id: r2-bras',
        '    name: BRAS 01',
        '    host: https://192.0.2.2',
        '    username: mcp_ro',
        '    password_env: PW_R2',
        '    role: BRAS',
        '    tags: [bras, pop-east]',
        '  - router_id: r3-corp',
        '    name: Corp 01',
        '    host: https://192.0.2.3',
        '    username: mcp_ro',
        '    password_env: PW_R3',
        '    role: CORP',
        '    tags: []',
      ].join('\n'),
      0o600
    );
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: invPath,
      PW_R1: 'Pass1!234',
      PW_R2: 'Pass2!234',
      PW_R3: 'Pass3!234',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);

    const allIds = inv.filterVisibleRouters().map((r) => r.router_id);
    expect(allIds).toEqual(['r1-edge', 'r2-bras', 'r3-corp']);
    expect(inv.assertRouterVisible('r1-edge').router_id).toBe('r1-edge');

    const brasEastPrincipal: ScopedPrincipal = {
      principalId: 'noc.east',
      authMethod: 'scoped_token_env',
      role: 'operator',
      scopes: new Set(['mikrotik:read', 'mikrotik:mutate']),
      toolsetProfile: 'isp-bras',
      allowedRoles: new Set(['BRAS', 'EDGE_BGP']),
      allowedTags: new Set(['bras']),
    };
    const brasIds = inv.filterVisibleRouters(brasEastPrincipal).map((r) => r.router_id);
    expect(brasIds).toEqual(['r2-bras']);
    expect(inv.assertRouterVisible('r2-bras', brasEastPrincipal).router_id).toBe('r2-bras');
    const checkBras = (id: string) => inv.assertRouterVisible(id, brasEastPrincipal);
    expect(() => checkBras('r1-edge')).toThrow(RouterAccessDeniedError);
    expect(() => checkBras('r3-corp')).toThrow(RouterAccessDeniedError);
    expect(() => checkBras('nonexistent')).toThrow(ConfigValidationError);

    const roleOnlyPrincipal: ScopedPrincipal = {
      principalId: 'corp.viewer',
      authMethod: 'jwt_pem',
      role: 'viewer',
      scopes: new Set(['mikrotik:read']),
      toolsetProfile: 'noc-l1',
      allowedRoles: new Set(['CORP']),
    };
    const corpIds = inv.filterVisibleRouters(roleOnlyPrincipal).map((r) => r.router_id);
    expect(corpIds).toEqual(['r3-corp']);

    const unrestrictedPrincipal: ScopedPrincipal = {
      principalId: 'global.admin',
      authMethod: 'legacy_bearer',
      role: 'admin',
      scopes: new Set(MCP_SCOPES),
      toolsetProfile: 'full',
    };
    expect(inv.filterVisibleRouters(unrestrictedPrincipal)).toHaveLength(3);

    expect(principalHasScope(undefined, 'mikrotik:mutate')).toBe(true);
    expect(principalHasScope(brasEastPrincipal, 'mikrotik:mutate')).toBe(true);
    expect(principalHasScope(brasEastPrincipal, 'mikrotik:audit')).toBe(false);
    expect(isRouterVisibleToPrincipal({ role: 'CORP', tags: [] })).toBe(true);

    const auditPath = path.join(dir, 'audit.ndjson');
    const audit = new HttpAuditLogger({ filePath: auditPath });
    audit.log({
      timestamp: '2026-12-07T00:00:00Z',
      clientIp: '127.0.0.1',
      method: 'POST',
      toolName: 'mikrotik_list_routers',
      principalId: 'noc.east',
      authMethod: 'scoped_token_env',
      role: 'operator',
      status: 200,
      outcome: 'ok',
      durationMs: 4,
    });
    await audit.flush();
    const entry = JSON.parse(fs.readFileSync(auditPath, 'utf8').trim());
    expect(entry.principalId).toBe('noc.east');
    expect(entry.authMethod).toBe('scoped_token_env');
    expect(entry.role).toBe('operator');
  });
});
