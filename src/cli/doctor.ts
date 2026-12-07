// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseRuntimeEnv } from '../config/env.js';
import { loadFleetInventory, type FleetInventory } from '../config/inventory.js';
import { MikrotikClientRegistry } from '../mikrotik/client.js';
import { compareRouterOsVersions, parseRouterOsVersion } from '../mikrotik/normalizers.js';
import { redactErrorMessage } from '../security/redactor.js';
import {
  MIKROTIK_LLMS_TXT_URL,
  assertAllowedLlmsUrl,
  safeExternalFetch,
} from '../security/ssrfGuard.js';
import { getDoctorIdeMcpTargets } from '../utils/ideConfigPaths.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import {
  formatCliErrorOutput,
  formatUnknownOptionError,
  hasHelpFlag,
  type CliCommandOutput,
} from './argHelpers.js';
import { renderSubcommandHelpText } from './commandCatalog.js';
import {
  GLOBAL_SKILL_TARGET_REL_DIRS,
  SKILL_FOLDER_NAME,
  SKILL_VERSION_STAMP_FILE,
} from './installSkill.js';
import { MCP_SERVER_KEY } from './mcpConfig.js';
import { findStaleNpxCacheTargets } from './upgrade.js';

const KNOWN_FLAGS = ['--offline', '--json', '--help', '-h'] as const;
const MIN_ROUTEROS_VERSION = {
  major: 7,
  minor: 13,
  patch: 0,
  prereleaseKind: 'stable' as const,
  prereleaseNum: 0,
  raw: '7.13.0',
};

export interface DoctorCheckResult {
  readonly router_id: string;
  readonly reachable: boolean;
  readonly routeros_version?: string;
  readonly meets_min_713: boolean;
  readonly cis_policy_ready: boolean;
  readonly error?: string;
}

export interface DoctorReport {
  readonly package: string;
  readonly version: string;
  readonly binary_origin: 'npx-cache' | 'global-bin' | 'local-workspace';
  readonly offline: boolean;
  readonly inventory_mode: string;
  readonly inventory_valid: boolean;
  readonly inventory_error?: string;
  readonly routers: readonly DoctorCheckResult[];
  readonly docs_reachable: boolean | 'skipped_offline';
  readonly npx_cache_entries: number;
  readonly ide_configs: readonly {
    readonly client: string;
    readonly path: string;
    readonly version_drift: boolean;
  }[];
  readonly skill_stamps: readonly {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[];
  readonly npmjs_latest: string;
}

function parseDoctorArgs(
  args: readonly string[],
  env: NodeJS.ProcessEnv
): {
  readonly offline: boolean;
  readonly json: boolean;
} {
  let offline = env.MIKROTIK_OFFLINE === '1';
  let json = false;
  for (const arg of args) {
    if (arg === '--offline') {
      offline = true;
    } else if (arg === '--json') {
      json = true;
    } else {
      throw new Error(formatUnknownOptionError('doctor', arg, KNOWN_FLAGS));
    }
  }
  return { offline, json };
}

export function detectBinaryOrigin(
  execPath: string = process.argv[1] ?? ''
): DoctorReport['binary_origin'] {
  if (execPath.includes('_npx')) {
    return 'npx-cache';
  }
  if (execPath.includes('node_modules')) {
    return 'global-bin';
  }
  return 'local-workspace';
}

function inspectIdeConfigs(
  homeDir: string,
  platform: NodeJS.Platform
): DoctorReport['ide_configs'] {
  return getDoctorIdeMcpTargets(platform)
    .flatMap((target) =>
      target.relPaths.map((rel) => inspectSingleIdeFile(target.client, path.join(homeDir, rel)))
    )
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null);
}

function hasCurrentOrLatestPin(text: string): boolean {
  return (
    text.includes(`${PACKAGE_NAME}@${PACKAGE_VERSION}`) || text.includes(`${PACKAGE_NAME}@latest`)
  );
}

function inspectSingleIdeFile(
  client: string,
  fullPath: string
): { readonly client: string; readonly path: string; readonly version_drift: boolean } | null {
  if (!fs.existsSync(fullPath)) {
    return null;
  }
  try {
    const text = fs.readFileSync(fullPath, 'utf8');
    if (!text.includes(MCP_SERVER_KEY) && !text.includes(PACKAGE_NAME)) {
      return null;
    }
    return { client, path: fullPath, version_drift: !hasCurrentOrLatestPin(text) };
  } catch {
    return null;
  }
}

function inspectSkillStamps(homeDir: string): DoctorReport['skill_stamps'] {
  const stamps: {
    readonly target: string;
    readonly installed_version: string;
    readonly drift: boolean;
  }[] = [];
  for (const [target, relDir] of Object.entries(GLOBAL_SKILL_TARGET_REL_DIRS)) {
    const stampPath = path.join(homeDir, relDir, SKILL_FOLDER_NAME, SKILL_VERSION_STAMP_FILE);
    if (!fs.existsSync(stampPath)) {
      continue;
    }
    const installed = fs.readFileSync(stampPath, 'utf8').trim();
    stamps.push({ target, installed_version: installed, drift: installed !== PACKAGE_VERSION });
  }
  return stamps;
}

async function checkSingleRouterDoctor(
  routerId: string,
  clients: MikrotikClientRegistry
): Promise<DoctorCheckResult> {
  try {
    const client = clients.getClient(routerId);
    const res = await client.get<Record<string, unknown>>('system/resource');
    const verStr = typeof res.version === 'string' ? res.version : 'unknown';
    const parsed = parseRouterOsVersion(verStr);
    const meetsMin = parsed !== null && compareRouterOsVersions(parsed, MIN_ROUTEROS_VERSION) >= 0;
    const cisReady = await checkCisPolicyReady(client);
    return {
      router_id: routerId,
      reachable: true,
      routeros_version: verStr,
      meets_min_713: meetsMin,
      cis_policy_ready: cisReady,
    };
  } catch (err) {
    return {
      router_id: routerId,
      reachable: false,
      meets_min_713: false,
      cis_policy_ready: false,
      error: redactErrorMessage(err),
    };
  }
}

async function checkCisPolicyReady(
  client: ReturnType<MikrotikClientRegistry['getClient']>
): Promise<boolean> {
  try {
    await client.print('ip/service');
    return true;
  } catch {
    return false;
  }
}

async function checkDocsReachability(
  offline: boolean,
  fetchFn?: typeof fetch
): Promise<boolean | 'skipped_offline'> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    const res = await safeExternalFetch(assertAllowedLlmsUrl(MIKROTIK_LLMS_TXT_URL), {
      timeoutMs: 5_000,
      maxBytes: 256 * 1024,
      ...(fetchFn ? { fetchFn } : {}),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function fetchNpmjsLatestVersion(fetchFn?: typeof fetch): Promise<string> {
  const impl = fetchFn ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const res = await impl(
      `https://registry.npmjs.org/${encodeURIComponent(PACKAGE_NAME)}/latest`,
      {
        redirect: 'error',
        signal: controller.signal,
      }
    );
    if (res.status !== 200) {
      return 'unavailable';
    }
    const json = (await res.json()) as { version?: unknown };
    return typeof json.version === 'string' ? json.version : 'unavailable';
  } finally {
    clearTimeout(timer);
  }
}

async function checkNpmjsLatest(offline: boolean, fetchFn?: typeof fetch): Promise<string> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    return await fetchNpmjsLatestVersion(fetchFn);
  } catch {
    return 'unavailable';
  }
}

function tryLoadInventory(env: NodeJS.ProcessEnv): {
  readonly inventory?: FleetInventory;
  readonly error?: string;
} {
  try {
    const cfg = parseRuntimeEnv(env);
    return { inventory: loadFleetInventory(cfg, env) };
  } catch (err) {
    return { error: redactErrorMessage(err) };
  }
}

async function probeDoctorRouters(
  inventory: FleetInventory | undefined
): Promise<DoctorCheckResult[]> {
  if (!inventory) {
    return [];
  }
  const clients = new MikrotikClientRegistry(inventory);
  try {
    return await Promise.all(
      inventory.listRouters().map((r) => checkSingleRouterDoctor(r.router_id, clients))
    );
  } finally {
    await clients.closeAll();
  }
}

function formatDoctorText(report: DoctorReport): string {
  const errSuffix = report.inventory_error ? ` (${report.inventory_error})` : '';
  const lines = [
    `${report.package} v${report.version} Doctor Report`,
    `  Binary Origin:   ${report.binary_origin}`,
    `  Inventory:       mode=${report.inventory_mode} valid=${report.inventory_valid}${errSuffix}`,
    `  Routers Probed:  ${report.routers.length}`,
    `  Docs Reachable:  ${String(report.docs_reachable)}`,
    `  NPX Caches:      ${report.npx_cache_entries}`,
    `  IDE Configs:     ${report.ide_configs.length}`,
    `  Skill Stamps:    ${report.skill_stamps.length}`,
    `  npmjs Latest:    ${report.npmjs_latest}`,
  ];
  for (const r of report.routers) {
    const routerErr = r.error ? ` error="${r.error}"` : '';
    lines.push(
      `  - router ${r.router_id}: reachable=${r.reachable} version=${r.routeros_version ?? 'n/a'} >=7.13=${r.meets_min_713} cis_policy=${r.cis_policy_ready}${routerErr}`
    );
  }
  return `${lines.join('\n')}\n`;
}

async function buildDoctorReport(
  offline: boolean,
  deps: {
    readonly env: NodeJS.ProcessEnv;
    readonly homeDir: string;
    readonly platform: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  }
): Promise<DoctorReport> {
  const loaded = tryLoadInventory(deps.env);
  const [routers, docsReachable, npmjsLatest] = await Promise.all([
    probeDoctorRouters(loaded.inventory),
    checkDocsReachability(offline, deps.fetchFn),
    checkNpmjsLatest(offline, deps.fetchFn),
  ]);
  return {
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    binary_origin: detectBinaryOrigin(),
    offline,
    inventory_mode: loaded.inventory?.sourceMode ?? 'error',
    inventory_valid: loaded.inventory !== undefined,
    ...(loaded.error ? { inventory_error: loaded.error } : {}),
    routers,
    docs_reachable: docsReachable,
    npx_cache_entries: findStaleNpxCacheTargets(deps.homeDir).length,
    ide_configs: inspectIdeConfigs(deps.homeDir, deps.platform),
    skill_stamps: inspectSkillStamps(deps.homeDir),
    npmjs_latest: npmjsLatest,
  };
}

function formatDoctorCommandOutput(report: DoctorReport, json: boolean): CliCommandOutput {
  const output = json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorText(report);
  return report.inventory_valid ? { exitCode: 0, output } : { exitCode: 1, output, isError: true };
}

async function executeDoctor(
  args: readonly string[],
  deps: {
    readonly env?: NodeJS.ProcessEnv;
    readonly homeDir?: string;
    readonly platform?: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  }
): Promise<CliCommandOutput> {
  const env = deps.env ?? process.env;
  const parsed = parseDoctorArgs(args, env);
  const report = await buildDoctorReport(parsed.offline, {
    env,
    homeDir: deps.homeDir ?? os.homedir(),
    platform: deps.platform ?? process.platform,
    ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
  });
  return formatDoctorCommandOutput(report, parsed.json);
}

export async function runDoctorCli(
  args: readonly string[],
  deps: {
    readonly env?: NodeJS.ProcessEnv;
    readonly homeDir?: string;
    readonly platform?: NodeJS.Platform;
    readonly fetchFn?: typeof fetch;
  } = {}
): Promise<CliCommandOutput> {
  if (hasHelpFlag(args)) {
    return { exitCode: 0, output: renderSubcommandHelpText('doctor') };
  }
  try {
    return await executeDoctor(args, deps);
  } catch (err) {
    return formatCliErrorOutput('doctor', err);
  }
}
