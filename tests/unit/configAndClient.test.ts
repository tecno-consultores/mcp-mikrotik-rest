// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  ConfigValidationError,
  expandLeadingTilde,
  normalizeSha256Fingerprint,
  parsePortNumber,
  parseRouterHostPort,
  parseRuntimeEnv,
  parseStrictEnvBoolean,
} from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { ALL_TOOL_SPECS } from '../../src/mcp/tools.js';
import {
  MikrotikClientRegistry,
  MikrotikRestClient,
  MikrotikRestError,
  verifyPinnedFingerprint,
} from '../../src/mikrotik/client.js';
import {
  addSecondsToRouterOsClock,
  compareRouterOsVersions,
  parseRouterOsBool,
  parseRouterOsClock,
  parseRouterOsNumber,
  parseRouterOsUptimeSeconds,
  parseRouterOsVersion,
} from '../../src/mikrotik/normalizers.js';
import { ResponseTooLargeError } from '../../src/security/ssrfGuard.js';
import { createStderrLogger } from '../../src/utils/logger.js';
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

describe('config/env & config/inventory', () => {
  it('enforces strict env booleans, ports, HTTPS hosts, and fingerprints', () => {
    expect(parseStrictEnvBoolean(undefined, false, 'FLAG')).toBe(false);
    expect(parseStrictEnvBoolean('true', false, 'FLAG')).toBe(true);
    expect(parseStrictEnvBoolean('false', true, 'FLAG')).toBe(false);
    expect(() => parseStrictEnvBoolean('1', false, 'FLAG')).toThrow(ConfigValidationError);
    expect(() => parseStrictEnvBoolean('yes', false, 'FLAG')).toThrow(ConfigValidationError);

    expect(parsePortNumber(undefined, 'PORT')).toBeUndefined();
    expect(parsePortNumber('8443', 'PORT')).toBe(8443);
    expect(() => parsePortNumber('0', 'PORT')).toThrow(ConfigValidationError);
    expect(() => parsePortNumber('70000', 'PORT')).toThrow(ConfigValidationError);

    expect(parseRouterHostPort('router.local')).toEqual({
      host: 'router.local',
      port: 443,
      origin: 'https://router.local:443',
    });
    expect(parseRouterHostPort('https://[2001:db8::1]:8443')).toEqual({
      host: '[2001:db8::1]',
      port: 8443,
      origin: 'https://[2001:db8::1]:8443',
    });
    expect(parseRouterHostPort('https://192.0.2.1:8443', 8443).port).toBe(8443);
    expect(() => parseRouterHostPort('http://192.0.2.1')).toThrow(ConfigValidationError);
    expect(() => parseRouterHostPort('https://user:pass@192.0.2.1')).toThrow(ConfigValidationError);
    expect(() => parseRouterHostPort('https://192.0.2.1/rest')).toThrow(ConfigValidationError);
    expect(() => parseRouterHostPort('https://192.0.2.1:8443', 443)).toThrow(ConfigValidationError);
    expect(() => parseRouterHostPort('https://bad\x00host')).toThrow(ConfigValidationError);

    const fp = 'AA:BB:' + 'cc'.repeat(30);
    expect(normalizeSha256Fingerprint(fp, 'FP')).toBe('aabb' + 'cc'.repeat(30));
    expect(() => normalizeSha256Fingerprint('short', 'FP')).toThrow(ConfigValidationError);

    const cfg = parseRuntimeEnv(
      {
        MIKROTIK_ENABLE_MUTATIONS: 'true',
        LOG_LEVEL: 'debug',
        MCP_HTTP_AUDIT_MAX_BYTES: '4096',
        MIKROTIK_INVENTORY_FILE: '~/.config/mcp-mikrotik-rest/routers.yaml',
        MIKROTIK_BASELINES_DIR: '~/.config/mcp-mikrotik-rest/baselines',
        MCP_HTTP_AUDIT_LOG_PATH: '~/audit.jsonl',
      },
      { readOnly: true }
    );
    expect(cfg.enableMutations).toBe(false);
    expect(cfg.readOnlyMode).toBe(true);
    expect(cfg.logLevel).toBe('debug');
    expect(expandLeadingTilde('~', '/home/tester')).toBe('/home/tester');
    expect(expandLeadingTilde('~/routers.yaml', '/home/tester')).toBe('/home/tester/routers.yaml');
    expect(expandLeadingTilde('/etc/routers.yaml', '/home/tester')).toBe('/etc/routers.yaml');
    expect(cfg.inventoryFile).toBe(
      path.join(os.homedir(), '.config/mcp-mikrotik-rest/routers.yaml')
    );
    expect(cfg.baselinesDir).toBe(path.join(os.homedir(), '.config/mcp-mikrotik-rest/baselines'));
    expect(cfg.http.auditLogPath).toBe(path.join(os.homedir(), 'audit.jsonl'));

    const singleTildeCa = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: 'https://192.0.2.10',
      MIKROTIK_USERNAME: 'mcp_cis',
      MIKROTIK_PASSWORD: 'secret',
      MIKROTIK_CA_CERT_PATH: '~/ca.pem',
    });
    expect(singleTildeCa.getRouter('default').ca_cert_path).toBe(path.join(os.homedir(), 'ca.pem'));
    expect(() => parseRuntimeEnv({ LOG_LEVEL: 'verbose' })).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv({ MCP_HTTP_AUDIT_MAX_BYTES: '100' })).toThrow(
      ConfigValidationError
    );
  });

  it('loads JSON and YAML fleet inventories with 0600 check, password_env, and allow_writes default false', () => {
    const dir = makeTempDir('mcp-inv-');
    const yamlPath = path.join(dir, 'routers.yaml');
    fs.writeFileSync(
      yamlPath,
      [
        'routers:',
        '  - router_id: edge-01',
        '    name: Edge 01',
        '    host: https://192.0.2.1',
        '    username: mcp-ro',
        '    password_env: EDGE01_PW',
        '    role: EDGE_BGP',
        '    tags: [edge]',
      ].join('\n'),
      { mode: 0o644 }
    );
    fs.chmodSync(yamlPath, 0o644);
    const cfgStrict = parseRuntimeEnv({
      MIKROTIK_INVENTORY_FILE: yamlPath,
      MIKROTIK_ENABLE_MUTATIONS: 'true',
    });
    expect(() => loadFleetInventory(cfgStrict, { EDGE01_PW: 'Secret!123' })).toThrow(/0644/);

    fs.chmodSync(yamlPath, 0o600);
    const logs: string[] = [];
    const logger = createStderrLogger('info', (s) => logs.push(s));
    const inv = loadFleetInventory(
      cfgStrict,
      { EDGE01_PW: 'Secret!123', MIKROTIK_HOST: 'https://ignored.local' },
      logger
    );
    expect(inv.sourceMode).toBe('fleet_file');
    expect(inv.hasRouter('edge-01')).toBe(true);
    expect(inv.canMutateRouter('edge-01')).toBe(false);
    expect(JSON.stringify(inv.listRouters())).not.toContain('Secret!123');
    expect(logs.some((l) => l.includes('ignoring single-router'))).toBe(true);

    // Reject plaintext password field in JSON inventory
    const badJsonPath = path.join(dir, 'bad.json');
    fs.writeFileSync(
      badJsonPath,
      JSON.stringify({
        routers: [
          {
            router_id: 'r1',
            name: 'R1',
            host: 'https://192.0.2.2',
            username: 'u',
            password: 'plaintext-forbidden',
            password_env: 'R1_PW',
          },
        ],
      }),
      { mode: 0o600 }
    );
    const cfgBad = parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: badJsonPath });
    expect(() => loadFleetInventory(cfgBad, { R1_PW: 'x' })).toThrow(/Plaintext "password"/);

    // Reject duplicate router_id & missing env var
    const dupPath = path.join(dir, 'dup.json');
    fs.writeFileSync(
      dupPath,
      JSON.stringify({
        routers: [
          {
            router_id: 'r1',
            name: 'A',
            host: 'https://192.0.2.2',
            username: 'u',
            password_env: 'R1_PW',
          },
          {
            router_id: 'r1',
            name: 'B',
            host: 'https://192.0.2.3',
            username: 'u',
            password_env: 'R1_PW',
          },
        ],
      }),
      { mode: 0o600 }
    );
    expect(() =>
      loadFleetInventory(parseRuntimeEnv({ MIKROTIK_INVENTORY_FILE: dupPath }), { R1_PW: 'x' })
    ).toThrow(/Duplicate router_id/);
    expect(() => loadFleetInventory(cfgStrict, {})).toThrow(/EDGE01_PW/);

    // Single-router mode
    const singleCfg = parseRuntimeEnv({ MIKROTIK_ENABLE_MUTATIONS: 'true' });
    const singleInv = loadFleetInventory(singleCfg, {
      MIKROTIK_HOST: 'https://192.0.2.10:8443',
      MIKROTIK_USERNAME: 'admin2',
      MIKROTIK_PASSWORD: 'SinglePass!1',
      MIKROTIK_ROUTER_ID: 'core-1',
      MIKROTIK_ROLE: 'CORE',
    });
    expect(singleInv.sourceMode).toBe('single_env');
    expect(singleInv.canMutateRouter('core-1')).toBe(true);
    expect(() => singleInv.getRouter('missing')).toThrow(ConfigValidationError);
    expect(() => singleInv.getCredentials('missing')).toThrow(ConfigValidationError);

    // Empty mode
    const emptyInv = loadFleetInventory(parseRuntimeEnv({}), {});
    expect(emptyInv.sourceMode).toBe('empty');
    expect(emptyInv.listRouters()).toEqual([]);
  });
});

describe('mikrotik/normalizers', () => {
  it('parses RouterOS booleans, numbers, uptimes, versions, and clocks with rollovers', () => {
    expect(parseRouterOsBool('yes')).toBe(true);
    expect(parseRouterOsBool('true')).toBe(true);
    expect(parseRouterOsBool(true)).toBe(true);
    expect(parseRouterOsBool('no')).toBe(false);
    expect(parseRouterOsBool(123)).toBe(false);

    expect(parseRouterOsNumber('1,234')).toBe(1234);
    expect(parseRouterOsNumber('85%')).toBe(85);
    expect(parseRouterOsNumber(42)).toBe(42);
    expect(parseRouterOsNumber(Number.NaN)).toBeNull();
    expect(parseRouterOsNumber('')).toBeNull();
    expect(parseRouterOsNumber(null)).toBeNull();

    expect(parseRouterOsUptimeSeconds('1w2d3h4m5s')).toBe(604800 + 172800 + 10800 + 240 + 5);

    const vLongTerm = parseRouterOsVersion('7.21.5 (long-term)')!;
    const vRc = parseRouterOsVersion('7.21rc2 (testing)')!;
    const vBeta = parseRouterOsVersion('7.21beta1')!;
    const vAlpha = parseRouterOsVersion('7.21alpha1')!;
    expect(vLongTerm.channel).toBe('long-term');
    expect(compareRouterOsVersions(vAlpha, vBeta)).toBe(-1);
    expect(compareRouterOsVersions(vBeta, vRc)).toBe(-1);
    expect(compareRouterOsVersions(vRc, vLongTerm)).toBe(-1);
    expect(compareRouterOsVersions(vLongTerm, vLongTerm)).toBe(0);
    expect(parseRouterOsVersion('not-a-version')).toBeNull();

    const isoClock = parseRouterOsClock('2026-12-31', '23:59:30');
    expect(addSecondsToRouterOsClock(isoClock, 60)).toEqual({
      startDate: '2027-01-01',
      startTime: '00:00:30',
    });
    const legacyClock = parseRouterOsClock('dec/31/2026', '23:59:45');
    expect(addSecondsToRouterOsClock(legacyClock, 30)).toEqual({
      startDate: 'jan/01/2027',
      startTime: '00:00:15',
    });
    expect(() => parseRouterOsClock('bad-date', '12:00:00')).toThrow();
    expect(() => parseRouterOsClock('2026-12-06', 'bad-time')).toThrow();
  });
});

describe('mikrotik/client against MockRouterOsServer', () => {
  let mock: MockRouterOsServer;

  beforeAll(async () => {
    mock = new MockRouterOsServer();
    await mock.start();
  });

  afterAll(async () => {
    await mock.close();
  });

  it('verifies TOFU SHA-256 pin match, mismatch, custom CA, insecure lab WARN, RPN queries, CHR degradation, and 5 MiB cap', async () => {
    expect(verifyPinnedFingerprint(undefined, 'a'.repeat(64))).toBe(false);
    expect(verifyPinnedFingerprint('short', 'a'.repeat(64))).toBe(false);

    // 1. Exact TOFU SHA-256 match
    const invPin = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
    });
    const regPin = new MikrotikClientRegistry(invPin);
    const client = regPin.getClient('default');
    const id = await client.get<Record<string, unknown>>('system/identity');
    expect(id.name).toBe('edge-01.isp.local');

    // RPN .query (#|, #&, #!) + .proplist
    const filtered = await client.print('ip/firewall/filter', {
      proplist: ['chain', 'action'],
      query: ['=chain=input', '=action=drop', '#&'],
    });
    expect(filtered).toHaveLength(1);
    expect(filtered[0]).toEqual({ chain: 'input', action: 'drop' });

    // 5 MiB anti-OOM body cap
    mock.oversizedResponsePath = 'system/resource';
    await expect(client.get('system/resource')).rejects.toThrow(ResponseTooLargeError);
    mock.oversizedResponsePath = null;

    // CHR graceful degradation on 400 vs rethrow on 403
    mock.chrMode = true;
    const poeOpt = await client.getHardwareOptional('interface/ethernet/poe');
    expect(poeOpt).toEqual({ supported: false, reason: 'UNSUPPORTED_ON_HARDWARE' });
    mock.chrMode = false;

    mock.forcedStatusByPath.set('system/health', 403);
    await expect(client.getHardwareOptional('system/health')).rejects.toThrow(MikrotikRestError);
    mock.forcedStatusByPath.clear();

    // Idempotent GET retries on transient 503; non-idempotent PUT does NOT retry; CRLF rejected
    mock.forcedStatusByPath.set('system/clock', 503);
    const reqsBeforeGet = mock.requests.length;
    await expect(client.get('system/clock')).rejects.toMatchObject({ status: 503 });
    expect(mock.requests.length - reqsBeforeGet).toBe(3); // 1 initial + 2 retries
    mock.forcedStatusByPath.clear();

    mock.forcedStatusByPath.set('ip/address', 503);
    const reqsBeforePut = mock.requests.length;
    await expect(client.put('ip/address', { address: '10.0.0.1/32' })).rejects.toMatchObject({
      status: 503,
    });
    expect(mock.requests.length - reqsBeforePut).toBe(1); // never retries mutations
    mock.forcedStatusByPath.clear();

    await expect(client.get('system/identity\r\nX-Injected: 1')).rejects.toMatchObject({
      code: 'INVALID_REST_PATH',
    });
    await regPin.closeAll();

    // 2. TOFU SHA-256 mismatch fails closed
    const badPin = 'f'.repeat(64);
    const invBadPin = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_TLS_FINGERPRINT_SHA256: badPin,
    });
    const badClient = new MikrotikRestClient(
      invBadPin.getRouter('default'),
      invBadPin.getCredentials('default')
    );
    await expect(badClient.get('system/identity')).rejects.toThrow(
      /TLS_PIN_MISMATCH|fingerprint mismatch/i
    );
    await badClient.close();

    // 3. Custom CA cert verification
    const invCa = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_CA_CERT_PATH: mock.caCertPath,
    });
    const caClient = new MikrotikRestClient(
      invCa.getRouter('default'),
      invCa.getCredentials('default')
    );
    expect((await caClient.get<Record<string, unknown>>('system/identity')).name).toBe(
      'edge-01.isp.local'
    );
    await caClient.close();

    // 4. Insecure lab opt-in emits WARN
    const warnLogs: string[] = [];
    const invLab = loadFleetInventory(parseRuntimeEnv({}), {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ALLOW_INSECURE_TLS: 'true',
    });
    const labClient = new MikrotikRestClient(
      invLab.getRouter('default'),
      invLab.getCredentials('default'),
      createStderrLogger('warn', (c) => warnLogs.push(c))
    );
    expect((await labClient.get<Record<string, unknown>>('system/identity')).name).toBe(
      'edge-01.isp.local'
    );
    expect(warnLogs.some((l) => l.includes('Insecure TLS'))).toBe(true);
    await labClient.close();
  });

  it('parses README.md Quick Start YAML cleanly via loadFleetInventory and prevents env-var doc drift', () => {
    const repoRoot = path.resolve(import.meta.dirname, '..', '..');
    const readme = fs.readFileSync(path.join(repoRoot, 'README.md'), 'utf8');
    const securityDoc = fs.readFileSync(path.join(repoRoot, 'SECURITY.md'), 'utf8');

    const yamlMatch = /```yaml\n([\s\S]*?)\n```/.exec(readme);
    expect(yamlMatch?.[1]).toBeTruthy();

    const dir = makeTempDir('mcp-readme-yaml-');
    const yamlPath = path.join(dir, 'routers.yaml');
    fs.writeFileSync(yamlPath, yamlMatch![1]!, { mode: 0o600 });
    fs.chmodSync(yamlPath, 0o600);

    const env: NodeJS.ProcessEnv = {
      MIKROTIK_INVENTORY_FILE: yamlPath,
      MIKROTIK_PASS_CORE_01: 'strong-secret-for-core-01',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    expect(inv.sourceMode).toBe('fleet_file');
    const router = inv.getRouter('core-bgp-01');
    expect(router.name).toBe('Core BGP Router 01');
    expect(router.host).toBe('10.255.0.1');
    expect(router.port).toBe(443);
    expect(router.username).toBe('mcp_ro');
    expect(router.role).toBe('CORE');
    expect(router.allow_writes).toBe(false);
    expect(router.tags).toEqual(['bgp', 'pop-central']);
    expect(router.tls_mode).toBe('system_ca');

    // Guard against doc-vs-code env var and tool-catalog drift across README.md and SECURITY.md
    expect(readme).toContain('MIKROTIK_USERNAME=');
    expect(readme).toContain('MIKROTIK_TLS_FINGERPRINT_SHA256=');
    expect(readme).toContain('MCP_HTTP_ALLOWED_CIDRS=');
    expect(readme).toContain('MCP_HTTP_HOST=');
    expect(readme).toContain('MCP_HTTP_TRUSTED_PROXY_HOPS=');
    expect(readme).toContain('MCP_HTTP_AUDIT_LOG_PATH=');
    // Ensure README.md & README.es.md have zero relative file links that 404 on npmjs.org
    const readmeEs = fs.readFileSync(path.join(repoRoot, 'README.es.md'), 'utf8');
    expect(readme).not.toMatch(
      /\]\((?:docs\/|README|SECURITY|TESTING|CHANGELOG|ROADMAP|LICENSE|package\.json)/
    );
    expect(readmeEs).not.toMatch(
      /\]\((?:docs\/|README|SECURITY|TESTING|CHANGELOG|ROADMAP|LICENSE|package\.json)/
    );
    expect(readme).not.toMatch(/MIKROTIK_USER=/);
    expect(readme).not.toMatch(/MIKROTIK_TLS_FINGERPRINT=/);
    expect(readme).not.toContain('MCP_HTTP_ALLOWLIST_CIDRS');
    expect(readme).not.toContain('MCP_HTTP_BIND_HOST');
    expect(readme).not.toMatch(/MCP_HTTP_AUDIT_LOG=/);
    expect(readme).not.toContain('bandwidth-test');
    expect(readme).not.toContain('CPU `>= 75%`');
    expect(readme).not.toContain('120s TTL');
    expect(readme).not.toContain('confirm_session_id');
    expect(readme).not.toContain('256 KiB');
    expect(readme).not.toContain('Hotspot');
    for (const spec of ALL_TOOL_SPECS) {
      expect(readme).toContain(`\`${spec.name}\``);
    }
    expect(securityDoc).toContain('MIKROTIK_TLS_FINGERPRINT_SHA256');
    expect(securityDoc).not.toMatch(/`MIKROTIK_TLS_FINGERPRINT`/);
    expect(securityDoc).not.toContain('256 KiB');
    expect(securityDoc).not.toContain('120-second TTL');
  });
});
