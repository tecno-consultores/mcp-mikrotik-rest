// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { runCli } from '../../src/cli.js';
import { FORBIDDEN_SECRET_FLAGS, detectForbiddenSecretFlag } from '../../src/cli/argHelpers.js';
import { runDoctorCli } from '../../src/cli/doctor.js';
import { runExportComplianceCli } from '../../src/cli/exportCompliance.js';
import {
  ANTIGRAVITY_CANONICAL_SKILL_REL_DIR,
  SKILL_FOLDER_NAME,
  runInstallSkillCli,
} from '../../src/cli/installSkill.js';
import { MCP_SERVER_KEY, runMcpConfigCli } from '../../src/cli/mcpConfig.js';
import { runUninstallCli } from '../../src/cli/uninstall.js';
import { runUpgradeCli } from '../../src/cli/upgrade.js';
import {
  ConfigValidationError,
  parseOfflineEnvFlag,
  parseRuntimeEnv,
} from '../../src/config/env.js';
import { loadFleetInventory } from '../../src/config/inventory.js';
import { ALL_TOOL_SPECS, dispatchToolCall } from '../../src/mcp/tools.js';
import {
  renderCisScorecardWidgetHtml,
  renderL2TopologyWidgetHtml,
  type CisScorecardRouterEntry,
} from '../../src/mcp/uiWidgets.js';
import { createMikrotikRuntimeBundle } from '../../src/server.js';
import type { CisDirectiveFinding } from '../../src/services/cis/types.js';
import { exportFleetCompliance } from '../../src/services/complianceExport.js';
import {
  DocsIndexCache,
  getMikrotikDocTopic,
  searchMikrotikDocs,
} from '../../src/services/docsGrounding.js';
import { MockRouterOsServer } from '../mocks/mockRouterOsServer.js';

const tempDirs: string[] = [];
const closables: { close(): Promise<void> }[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (closables.length > 0) {
    await closables.pop()!.close();
  }
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Wave 4 hardening — MIKROTIK_OFFLINE air-gap, manifests, CLI secret guards, IDE paths & UI widgets', () => {
  it('parses MIKROTIK_OFFLINE uniformly (true/1/false/0/empty/unset) and rejects invalid values', () => {
    expect(parseOfflineEnvFlag(undefined)).toBe(false);
    expect(parseOfflineEnvFlag('')).toBe(false);
    expect(parseOfflineEnvFlag('false')).toBe(false);
    expect(parseOfflineEnvFlag('0')).toBe(false);
    expect(parseOfflineEnvFlag('true')).toBe(true);
    expect(parseOfflineEnvFlag('1')).toBe(true);
    expect(() => parseOfflineEnvFlag('yes')).toThrow(ConfigValidationError);
    expect(() => parseRuntimeEnv({ MIKROTIK_OFFLINE: 'enabled' })).toThrow(ConfigValidationError);
    expect(parseRuntimeEnv({ MIKROTIK_OFFLINE: 'true' }).offline).toBe(true);
    expect(parseRuntimeEnv({ MIKROTIK_OFFLINE: '1' }).offline).toBe(true);
    expect(parseRuntimeEnv({}).offline).toBe(false);
  });

  it('enforces MIKROTIK_OFFLINE fail-closed cutoff across CVE, docs, compliance, doctor, and upgrade without external fetch', async () => {
    const mock = new MockRouterOsServer({ identity: 'airgap-r1', version: '7.18.2 (stable)' });
    await mock.start();
    closables.push(mock);

    const fetchSpy = vi.fn<typeof fetch>(
      async () => new Response('should-not-be-called', { status: 200 })
    );
    const env: NodeJS.ProcessEnv = {
      MIKROTIK_HOST: mock.origin,
      MIKROTIK_USERNAME: mock.username,
      MIKROTIK_PASSWORD: mock.password,
      MIKROTIK_ROUTER_ID: 'airgap-r1',
      MIKROTIK_TLS_FINGERPRINT_SHA256: mock.fingerprintSha256,
      MIKROTIK_OFFLINE: 'true',
    };
    const inv = loadFleetInventory(parseRuntimeEnv(env), env);
    const bundle = createMikrotikRuntimeBundle(inv, {
      externalFetchFn: fetchSpy,
    });
    closables.push(bundle);

    // 1. CVE tool ignores offline_only=false when MIKROTIK_OFFLINE=true
    const cveRes = await dispatchToolCall(bundle.ctx, 'mikrotik_check_fleet_cves', {
      router_id: 'airgap-r1',
      offline_only: false,
    });
    expect(cveRes.structuredContent.feed_source).toBe('offline_seed');
    expect(fetchSpy).not.toHaveBeenCalled();

    // 2. Docs search returns canonical offline index without hitting manual.mikrotik.com
    const docsSearch = await dispatchToolCall(bundle.ctx, 'mikrotik_search_docs', {
      query: 'BGP',
    });
    expect(docsSearch.structuredContent.source).toBe('offline_fallback');
    expect(fetchSpy).not.toHaveBeenCalled();

    // 3. Docs topic fails closed with OFFLINE_MODE_ACTIVE before any network attempt
    await expect(
      dispatchToolCall(bundle.ctx, 'mikrotik_get_doc_topic', {
        doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/328220/BGP',
      })
    ).rejects.toThrow(/OFFLINE_MODE_ACTIVE/);
    expect(fetchSpy).not.toHaveBeenCalled();

    // Direct service calls with offline=true
    const directSearch = await searchMikrotikDocs(
      new DocsIndexCache(),
      { query: 'REST API', offline: true },
      fetchSpy
    );
    expect(directSearch.source).toBe('offline_fallback');
    await expect(
      getMikrotikDocTopic(
        {
          doc_path_or_url: 'https://manual.mikrotik.com/docs/spaces/ROS/pages/47579162/REST+API',
          offline: true,
        },
        fetchSpy
      )
    ).rejects.toThrow(/OFFLINE_MODE_ACTIVE/);

    // 4. Compliance export (direct + CLI --online-cve) stays offline
    const compDirect = await exportFleetCompliance(inv, bundle.ctx.clients, {
      format: 'sarif',
      offline_cve_only: false,
      nvd_fetch_fn: fetchSpy,
    });
    expect(compDirect.routers_evaluated).toBe(1);
    expect(fetchSpy).not.toHaveBeenCalled();

    const compCli = await runExportComplianceCli(['--format', 'rosgrid-bundle', '--online-cve'], {
      env,
      fetchFn: fetchSpy,
    });
    expect(compCli.exitCode).toBe(0);
    expect(fetchSpy).not.toHaveBeenCalled();

    // 5. doctor accepts MIKROTIK_OFFLINE=true (not just '1')
    const home = makeTempDir('w4-airgap-home-');
    const docRes = await runDoctorCli(['--json'], {
      homeDir: home,
      env: { MIKROTIK_OFFLINE: 'true' },
      fetchFn: fetchSpy,
    });
    expect(docRes.exitCode).toBe(0);
    const docReport = JSON.parse(docRes.output) as {
      offline: boolean;
      docs_reachable: string;
      npmjs_latest: string;
    };
    expect(docReport.offline).toBe(true);
    expect(docReport.docs_reachable).toBe('skipped_offline');
    expect(docReport.npmjs_latest).toBe('skipped_offline');
    expect(fetchSpy).not.toHaveBeenCalled();

    // 6. upgrade honors MIKROTIK_OFFLINE=true and MIKROTIK_OFFLINE=1 without --offline flag
    for (const val of ['true', '1']) {
      const upRes = await runUpgradeCli(['--cache-only', '--dry-run', '--json'], {
        homeDir: home,
        env: { MIKROTIK_OFFLINE: val },
        fetchFn: fetchSpy,
      });
      expect(upRes.exitCode).toBe(0);
      const upReport = JSON.parse(upRes.output) as { offline: boolean; latest_version: string };
      expect(upReport.offline).toBe(true);
      expect(upReport.latest_version).toBe('skipped_offline');
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('blocks extended CLI secret flags (--passwd, --pwd, --bearer, --auth)', async () => {
    for (const flag of ['--passwd', '--pwd', '--bearer', '--auth']) {
      expect(FORBIDDEN_SECRET_FLAGS).toContain(flag);
      expect(detectForbiddenSecretFlag(['serve', flag, 'secret123'])).toBe(flag);
      expect(detectForbiddenSecretFlag(['doctor', `${flag}=secret123`])).toBe(flag);
      const cliRes = await runCli(['doctor', `${flag.toUpperCase()}=leak`]);
      expect(cliRes?.exitCode).toBe(2);
      expect(cliRes?.output).toMatch(/CLI flag .* is forbidden/i);
    }
  });

  it('resolves Antigravity skills to .gemini/antigravity/skills when ~/.gemini/antigravity exists, falling back to .gemini/config/skills', async () => {
    const homeWithAg = makeTempDir('w4-ag-home-');
    const cwd = makeTempDir('w4-ag-cwd-');
    fs.mkdirSync(path.join(homeWithAg, '.gemini', 'antigravity'), { recursive: true });

    const autoInstall = runInstallSkillCli(['--target', 'auto', '--json'], {
      homeDir: homeWithAg,
      cwd,
    });
    expect(autoInstall.exitCode).toBe(0);
    const autoParsed = JSON.parse(autoInstall.output) as {
      installed: { target: string; skill_path: string }[];
    };
    const agEntry = autoParsed.installed.find((i) => i.target === 'antigravity');
    expect(agEntry?.skill_path).toBe(
      path.join(homeWithAg, ANTIGRAVITY_CANONICAL_SKILL_REL_DIR, SKILL_FOLDER_NAME, 'SKILL.md')
    );
    expect(fs.existsSync(agEntry!.skill_path)).toBe(true);

    // Doctor finds the installed stamp in .gemini/antigravity/skills
    const doc = await runDoctorCli(['--offline', '--json'], {
      homeDir: homeWithAg,
      cwd,
      env: {},
    });
    const docParsed = JSON.parse(doc.output) as {
      skill_stamps: { target: string; drift: boolean }[];
    };
    expect(docParsed.skill_stamps.some((s) => s.target === 'antigravity' && !s.drift)).toBe(true);

    // Uninstall removes skill from .gemini/antigravity/skills
    const un = runUninstallCli(['--scope', 'global', '--client', 'antigravity'], {
      homeDir: homeWithAg,
      cwd,
    });
    expect(un.exitCode).toBe(0);
    expect(fs.existsSync(agEntry!.skill_path)).toBe(false);

    // Fallback to .gemini/config/skills when ~/.gemini/antigravity does not exist
    const homeFallback = makeTempDir('w4-ag-fallback-');
    const fbInstall = runInstallSkillCli(['--target', 'antigravity', '--json'], {
      homeDir: homeFallback,
      cwd,
    });
    expect(fbInstall.exitCode).toBe(0);
    const fbParsed = JSON.parse(fbInstall.output) as {
      installed: { target: string; skill_path: string }[];
    };
    expect(fbParsed.installed[0]?.skill_path).toBe(
      path.join(homeFallback, '.gemini', 'config', 'skills', SKILL_FOLDER_NAME, 'SKILL.md')
    );
  });

  it('installs and merges Hermes .hermes/config.yaml fallback while keeping canonical .hermes/mcp.json default', () => {
    const homeYaml = makeTempDir('w4-hermes-yaml-');
    const hermesYamlPath = path.join(homeYaml, '.hermes', 'config.yaml');
    fs.mkdirSync(path.dirname(hermesYamlPath), { recursive: true });
    fs.writeFileSync(
      hermesYamlPath,
      'theme: dark\nmcp_servers:\n  existing-tool:\n    command: node\n',
      'utf8'
    );

    const yamlInstall = runMcpConfigCli(['--client', 'hermes', '--install', '--json'], {
      homeDir: homeYaml,
      platform: 'linux',
    });
    expect(yamlInstall.exitCode).toBe(0);
    const yamlResult = JSON.parse(yamlInstall.output) as {
      results: { status: string; target_path: string; backup_path?: string }[];
    };
    expect(yamlResult.results[0]?.status).toBe('installed');
    expect(yamlResult.results[0]?.target_path).toBe(hermesYamlPath);
    expect(yamlResult.results[0]?.backup_path).toBe(`${hermesYamlPath}.bak`);

    const merged = parseYaml(fs.readFileSync(hermesYamlPath, 'utf8')) as {
      theme: string;
      mcp_servers: Record<string, { command: string; args: string[] }>;
    };
    expect(merged.theme).toBe('dark');
    expect(merged.mcp_servers['existing-tool']?.command).toBe('node');
    expect(merged.mcp_servers[MCP_SERVER_KEY]?.command).toBe('npx');

    // Empty .hermes/config.yaml also merges cleanly
    fs.writeFileSync(hermesYamlPath, '   \n', 'utf8');
    const emptyYamlInstall = runMcpConfigCli(['--client', 'hermes', '--install'], {
      homeDir: homeYaml,
      platform: 'linux',
    });
    expect(emptyYamlInstall.exitCode).toBe(0);
    const parsedEmpty = parseYaml(fs.readFileSync(hermesYamlPath, 'utf8')) as {
      mcp_servers: Record<string, { command: string }>;
    };
    expect(parsedEmpty.mcp_servers[MCP_SERVER_KEY]?.command).toBe('npx');

    // Canonical .hermes/mcp.json when no config.yaml exists
    const homeJson = makeTempDir('w4-hermes-json-');
    const jsonInstall = runMcpConfigCli(['--client', 'hermes', '--install', '--json'], {
      homeDir: homeJson,
      platform: 'linux',
    });
    expect(jsonInstall.exitCode).toBe(0);
    const jsonResult = JSON.parse(jsonInstall.output) as {
      results: { target_path: string }[];
    };
    expect(jsonResult.results[0]?.target_path).toBe(path.join(homeJson, '.hermes', 'mcp.json'));
  });

  it('aligns server.json, .env.example, diagnostics topics schema, and UI widget English Refresh + reactive pagination', () => {
    const serverJson = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'server.json'), 'utf8')
    ) as {
      packages: {
        environmentVariables: { name: string; default?: string; description: string }[];
      }[];
    };
    const envVars = serverJson.packages[0]!.environmentVariables;
    const byName = new Map(envVars.map((v) => [v.name, v]));
    expect(byName.has('MIKROTIK_ALLOW_WRITES')).toBe(false);
    expect(byName.get('MIKROTIK_ROLE')?.default).toBe('CORP');
    expect(byName.get('MIKROTIK_ROUTER_ID')?.default).toBe('default');
    expect(byName.get('MCP_HTTP_ALLOWED_CIDRS')?.default).toBeUndefined();
    expect(byName.has('MCP_HTTP_TRUSTED_PROXY_CIDRS')).toBe(true);
    expect(byName.has('MCP_HTTP_ALLOWED_HOSTS')).toBe(true);

    const envExample = fs.readFileSync(path.resolve(process.cwd(), '.env.example'), 'utf8');
    expect(envExample).not.toContain('Ed25519/ECDSA');
    expect(envExample).not.toContain('Tamper-evident');
    expect(envExample).toContain('Append-only 0600 NDJSON HTTP audit log');
    expect(envExample).toContain('MCP_HTTP_TRUSTED_PROXY_CIDRS');
    expect(envExample).toContain('MCP_HTTP_ALLOWED_HOSTS');

    // diagnostics.ts topics array bounds
    const logsSpec = ALL_TOOL_SPECS.find((t) => t.name === 'mikrotik_get_router_logs')!;
    const topicsProp = (
      logsSpec.definition.inputSchema.properties as Record<
        string,
        { oneOf: { type: string; minItems?: number; maxItems?: number }[] }
      >
    ).topics!;
    expect(topicsProp.oneOf[1]?.minItems).toBe(1);
    expect(topicsProp.oneOf[1]?.maxItems).toBe(16);

    // UI widgets: English Refresh label & reactive data-pagination-text
    const topoHtml = renderL2TopologyWidgetHtml({
      scope: 'fleet',
      router_count: 0,
      nodes: [],
      unreachable_routers: [],
    });
    expect(topoHtml).toContain('Refresh');
    expect(topoHtml).not.toContain('Refrescar');

    const findings: CisDirectiveFinding[] = Array.from({ length: 55 }, (_, i) => ({
      id: `CIS-1.${String(i + 1).padStart(2, '0')}`,
      category: 'base',
      title: `Directive ${i + 1}`,
      status: i % 2 === 0 ? 'FAIL' : 'WARN',
      reason: `Reason ${i + 1}`,
      remediation: `Remediate ${i + 1}`,
      evidence: [],
    }));
    const entries: CisScorecardRouterEntry[] = [
      {
        router_id: 'r1',
        name: 'R1',
        status: 'online',
        report: {
          router_id: 'r1',
          profile: 'all',
          routeros_version: '7.18.2',
          is_chr: false,
          score: 20,
          summary: {
            total: 55,
            applicable: 55,
            passed: 0,
            warned: 27,
            failed: 28,
            fail_closed: 0,
            exempt_or_na: 0,
          },
          findings,
        },
      },
    ];
    const cisHtml = renderCisScorecardWidgetHtml(entries);
    expect(cisHtml).toContain('Refresh');
    expect(cisHtml).not.toContain('Refrescar');
    expect(cisHtml).toContain('data-pagination-text');
    expect(cisHtml).toContain('filtered ');
    expect(cisHtml).toContain('tg.hidden=true');
  });
});
