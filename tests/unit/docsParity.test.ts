// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { FORBIDDEN_SECRET_FLAGS } from '../../src/cli/argHelpers.js';
import { TOOLSET_PROFILES } from '../../src/mcp/toolProfiles.js';
import { MUTATION_TOOLS } from '../../src/mcp/tools/mutations.js';
import {
  DENYLISTED_READONLY_PATHS,
  HIGH_CARDINALITY_TABLES,
} from '../../src/mikrotik/readonlyGuard.js';
import {
  DESTRUCTIVE_MUTATION_DENYLIST,
  FORBIDDEN_SCRIPT_PAYLOAD_ATTRS,
  READONLY_MENU_ATTRS,
  READONLY_RUNTIME_ATTRS,
} from '../../src/mikrotik/safeMode.js';
import { SECRET_KEY_SUBSTRINGS } from '../../src/security/redactor.js';
import { OTLP_ALLOWED_ATTRIBUTE_KEYS } from '../../src/utils/otlpExporter.js';

const ROOT = process.cwd();

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function readRepoJson(relPath: string): Record<string, unknown> {
  return JSON.parse(readRepoFile(relPath)) as Record<string, unknown>;
}

describe('Documentation, Governance & Constants Parity (CONS-32, CONS-35, CONS-40, REQ-314, REQ-320)', () => {
  it('aligns TOOLS_REFERENCE EN/ES strictly with MUTATION_TOOLS and TOOLSET_PROFILES', () => {
    const planCis = MUTATION_TOOLS.find((t) => t.name === 'mikrotik_plan_cis_remediation');
    const applyChange = MUTATION_TOOLS.find((t) => t.name === 'mikrotik_apply_planned_change');
    expect(planCis).toBeDefined();
    expect(applyChange).toBeDefined();

    const cisProps = (planCis?.definition.inputSchema.properties ?? {}) as Record<string, unknown>;
    const applyProps = (applyChange?.definition.inputSchema.properties ?? {}) as Record<
      string,
      { minimum?: number; maximum?: number }
    >;

    expect(cisProps).toHaveProperty('syslog_server');
    expect(cisProps).toHaveProperty('syslog_port');
    expect(cisProps).toHaveProperty('routeros_version');
    expect(cisProps).toHaveProperty('strict_schema_validation');
    expect(cisProps).not.toHaveProperty('syslog_remote');
    expect(applyProps.safemode_seconds?.minimum).toBe(10);
    expect(applyProps.safemode_seconds?.maximum).toBe(300);

    expect(TOOLSET_PROFILES.full.size).toBe(30);
    expect(TOOLSET_PROFILES['noc-l1'].size).toBe(18);
    expect(TOOLSET_PROFILES['isp-bras'].size).toBe(22);
    expect(TOOLSET_PROFILES['isp-bras'].has('mikrotik_inspect_routing_bgp_ospf')).toBe(false);
    expect(TOOLSET_PROFILES['isp-bras'].has('mikrotik_plan_network_change')).toBe(true);
    expect(TOOLSET_PROFILES['core-routing'].size).toBe(23);
    expect(TOOLSET_PROFILES['secops-audit'].size).toBe(15);

    for (const docPath of ['docs/TOOLS_REFERENCE.md', 'docs/TOOLS_REFERENCE.es.md']) {
      const content = readRepoFile(docPath);
      expect(content).not.toContain('syslog_remote');
      expect(content).toContain('syslog_server');
      expect(content).toContain('syslog_port');
      expect(content).toContain('routeros_version');
      expect(content).toContain('strict_schema_validation');
      expect(content).toContain('[10..300]');
      expect(content).not.toContain('[30..300]');
      expect(content).toContain('**18**');
      expect(content).toContain('**22**');
      expect(content).toContain('**23**');
      expect(content).toContain('**15**');
    }
  });

  it('aligns SECURITY, SAFE_MODE_AND_SECURITY and ADR-0002 with live security constants', () => {
    expect(FORBIDDEN_SECRET_FLAGS.length).toBe(13);
    expect(DENYLISTED_READONLY_PATHS.length).toBe(41);
    expect(HIGH_CARDINALITY_TABLES.size).toBe(13);
    expect(SECRET_KEY_SUBSTRINGS.length).toBe(27);
    expect(DESTRUCTIVE_MUTATION_DENYLIST.length).toBe(24);
    expect(FORBIDDEN_SCRIPT_PAYLOAD_ATTRS.size).toBe(14);
    expect(READONLY_RUNTIME_ATTRS.size).toBe(54);
    expect(Object.keys(READONLY_MENU_ATTRS).length).toBe(6);
    expect(OTLP_ALLOWED_ATTRIBUTE_KEYS.size).toBe(21);

    for (const secPath of ['SECURITY.md', 'SECURITY.es.md']) {
      const text = readRepoFile(secPath);
      expect(text).toContain('**13**');
      expect(text).toContain('**41**');
      expect(text).toContain('**27**');
      expect(text).toContain('**5**');
      expect(text).toContain('**24**');
      expect(text).toContain('**21');
      expect(text).toContain('10..300');
      expect(text).not.toContain('**28**');
      expect(text).not.toMatch(/11\s+(?:high-cardinality|tablas)/);
      for (const flag of FORBIDDEN_SECRET_FLAGS) {
        expect(text).toContain(flag);
      }
    }

    for (const smPath of ['docs/SAFE_MODE_AND_SECURITY.md', 'docs/SAFE_MODE_AND_SECURITY.es.md']) {
      const text = readRepoFile(smPath);
      expect(text).toContain('41');
      expect(text).toContain('13');
      expect(text).toContain('**27**');
      expect(text).toContain('**5**');
      expect(text).toContain('**54**');
      expect(text).toContain('**6**');
      expect(text).toContain('24');
      expect(text).toContain('**21**');
      expect(text).toContain('10..300');
      expect(text).not.toContain('30..300');
      expect(text).not.toContain('**28**');
      expect(text).not.toContain('11-Table');
      expect(text).not.toContain('11 Tablas');
    }

    for (const docPath of [
      'README.md',
      'README.es.md',
      'docs/TOOLS_REFERENCE.md',
      'docs/TOOLS_REFERENCE.es.md',
      'assets/SKILL.md',
      'architecture/mcp-mikrotik-rest.calm.json',
    ]) {
      const content = readRepoFile(docPath);
      expect(content).not.toMatch(/28[- ]substring|28 subcadenas/i);
      expect(content).not.toMatch(/11[- ](?:table|anti-OOM|high-cardinality)|11 tablas/i);
    }

    const adr2 = readRepoFile('docs/adr/0002-safemode-scheduler-rollback.md');
    expect(adr2).toContain('10..300');
    expect(adr2).toContain('**24**');
    expect(adr2).not.toContain('30..300');
  });

  it('aligns TESTING EN/ES, AGENTS.md, CHANGELOG EN/ES and embedded @version manifest pins', () => {
    for (const testDoc of ['TESTING.md', 'TESTING.es.md']) {
      const text = readRepoFile(testDoc);
      expect(text).toContain('tests/integration/realTimeoutsAndSockets.test.ts');
      expect(text).not.toContain('tests/unit/realTimeoutsAndSockets.test.ts');
      expect(text).toContain('<= 2000ms');
      expect(text).not.toContain('< 200ms');
      expect(text).toMatch(/`21` (?:IDE clients|clientes IDE)/);
      expect(text).toMatch(/`76\/76` (?:measured `src\/` files|archivos `src\/` medidos)/);
      expect(text).toMatch(/75 (?:source files|archivos fuente)/);
      expect(text).toMatch(/27 (?:substrings|subcadenas) \+ 5/);
      expect(text).toMatch(/5 (?:bounded tokens|tokens acotados)/);
      expect(text).toMatch(/13(?:-table `readonlyGuard`| tablas de alta cardinalidad)/);
      expect(text).toMatch(/99\.81%` (?:functions|funciones)/);
      expect(text).not.toContain('`75/75`');
      expect(text).not.toMatch(/`100%` (?:functions|funciones)/);
    }

    // 1:1 H4 section parity between docs/TOOLS_REFERENCE.md and docs/TOOLS_REFERENCE.es.md
    const countH4 = (rel: string): number =>
      readRepoFile(rel)
        .split('\n')
        .filter((l) => /^#### /.test(l)).length;
    expect(countH4('docs/TOOLS_REFERENCE.es.md')).toBe(countH4('docs/TOOLS_REFERENCE.md'));
    expect(countH4('docs/TOOLS_REFERENCE.es.md')).toBe(30);

    // MIKROTIK_ALLOW_SYMLINKS documented in server.json and .env.example
    expect(readRepoFile('server.json')).toContain('MIKROTIK_ALLOW_SYMLINKS');
    expect(readRepoFile('.env.example')).toContain('MIKROTIK_ALLOW_SYMLINKS');

    const agents = readRepoFile('AGENTS.md');
    expect(agents).toContain('Enterprise QA-11X');
    expect(agents).not.toContain('Standard QA-11X');

    const pkg = readRepoJson('package.json');
    const version = String(pkg.version);
    const expectedPin = `${String(pkg.name)}@${version}`;

    const gemini = readRepoJson('gemini-extension.json');
    const plugin = readRepoJson('.claude-plugin/plugin.json');
    const geminiArgs =
      (gemini.mcpServers as Record<string, { args?: string[] }>)['mikrotik-rest']?.args ?? [];
    const pluginArgs =
      (plugin.mcpServers as Record<string, { args?: string[] }>)['mikrotik-rest']?.args ?? [];
    expect(geminiArgs).toContain(expectedPin);
    expect(pluginArgs).toContain(expectedPin);

    for (const changelog of ['CHANGELOG.md', 'CHANGELOG.es.md']) {
      const text = readRepoFile(changelog);
      expect(text).toContain(`## [${version}]`);
      expect(text).toContain('BREAKING CHANGES');
    }
  });
});
