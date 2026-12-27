// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';

const SEMVER_CORE_RE = /^\d+\.\d+\.\d+$/;
const SEMVER_PRERELEASE_RE = /^[0-9A-Za-z.-]+$/;

const REQUIRED_GOVERNANCE_FILES = [
  '.qa-11x.json',
  'AGENTS.md',
  '.agents/boundaries.json',
  'architecture/mcp-mikrotik-rest.calm.json',
  'server.json',
  '.claude-plugin/plugin.json',
  '.claude-plugin/marketplace.json',
  'gemini-extension.json',
  'GEMINI_EXTENSION.md',
  'GEMINI_EXTENSION.es.md',
  '.github/CODEOWNERS',
  'scripts/certify-11x.sh',
  'scripts/generar-sbom-cyclonedx.sh',
  'README.md',
  'README.es.md',
  'CHANGELOG.md',
  'CHANGELOG.es.md',
  'TESTING.md',
  'TESTING.es.md',
  'SECURITY.md',
  'SECURITY.es.md',
  'ROADMAP.md',
  'ROADMAP.es.md',
];

const STALE_DOC_PATTERNS = [
  /ghcr\.io\/tecno-consultores\/mcp-mikrotik-rest/,
  /zero GitHub Actions/i,
  /sin GitHub Actions/i,
  /output_path\?/,
  /syslog_remote\?/,
  /tests\/unit\/realTimeoutsAndSockets\.test\.ts/,
  /22 MCP/,
  /44 runtime/,
];

const GOVERNANCE_DOC_SCAN_FILES = [
  'README.md',
  'README.es.md',
  'TESTING.md',
  'TESTING.es.md',
  'SECURITY.md',
  'SECURITY.es.md',
  'ROADMAP.md',
  'ROADMAP.es.md',
  'docs/TOOLS_REFERENCE.md',
  'docs/TOOLS_REFERENCE.es.md',
  'docs/SAFE_MODE_AND_SECURITY.md',
  'docs/SAFE_MODE_AND_SECURITY.es.md',
  'docs/ROUTEROS_SETUP.md',
  'docs/ROUTEROS_SETUP.es.md',
  'docs/LIVE_CHR_TESTING.md',
  'docs/LIVE_CHR_TESTING.es.md',
  'assets/SKILL.md',
];

function fail(message) {
  console.error(message);
  process.exit(1);
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function assertRequiredFiles() {
  for (const filePath of REQUIRED_GOVERNANCE_FILES) {
    if (!fs.existsSync(filePath)) {
      fail(`Missing required governance file: ${filePath}`);
    }
  }
  for (const forbiddenLegacy of [
    '.agents/scripts/certify_task_completion.sh',
    'AUDITORIA_DEBATE.md',
  ]) {
    if (fs.existsSync(forbiddenLegacy)) {
      fail(`Legacy file must not exist under Thin-Repo QA-11X v3.27: ${forbiddenLegacy}`);
    }
  }
}

function isValidSemVer(version) {
  if (typeof version !== 'string' || version.length > 64) {
    return false;
  }
  const dashIdx = version.indexOf('-');
  if (dashIdx === -1) {
    return SEMVER_CORE_RE.test(version);
  }
  return (
    SEMVER_CORE_RE.test(version.slice(0, dashIdx)) &&
    SEMVER_PRERELEASE_RE.test(version.slice(dashIdx + 1))
  );
}

function assertSemVer(version) {
  if (!isValidSemVer(version)) {
    fail(`Invalid SemVer in package.json: ${String(version)}`);
  }
}

function assertServerDescriptionLength(srv) {
  if (typeof srv.description !== 'string' || srv.description.length > 100) {
    fail(
      `server.json description must be <= 100 chars for Official MCP Registry (got ${String(srv.description?.length)})`
    );
  }
}

function assertNpmOnlyServerPackages(srv) {
  assertServerDescriptionLength(srv);
  if (!Array.isArray(srv.packages) || srv.packages.length !== 1) {
    fail('server.json must declare exactly 1 npm registry package (npmjs-only policy)');
  }
  const regTypes = new Set(srv.packages.map((p) => p?.registryType));
  if (!regTypes.has('npm') || regTypes.has('oci')) {
    fail('server.json packages must include only npm and never oci');
  }
}

function assertEmbeddedArgsVersion(manifestName, manifest, expectedSpec) {
  const args = manifest?.mcpServers?.['mikrotik-rest']?.args;
  if (!Array.isArray(args) || !args.includes(expectedSpec)) {
    fail(`${manifestName} mcpServers.mikrotik-rest.args must pin '${expectedSpec}'`);
  }
}

function assertManifestVersions(pkg, manifests) {
  const { srv, plugin, market, gemini, calm } = manifests;
  const calmVer = calm.metadata?.[0]?.['qa-11x']?.version;
  const checks = [
    ['server.json', srv.version],
    ['plugin.json', plugin.version],
    ['marketplace.json', market.plugins?.[0]?.version],
    ['gemini-extension.json', gemini.version],
    ['calm.json', calmVer],
  ];
  srv.packages.forEach((entry, idx) => {
    const label = `server.json#packages[${idx}](${entry?.registryType ?? 'unknown'})`;
    checks.push([label, entry?.version]);
  });
  for (const [label, version] of checks) {
    if (version !== pkg.version) {
      fail(`Version mismatch in ${label}: ${String(version)} != ${String(pkg.version)}`);
    }
  }
  const expectedSpec = `${pkg.name}@${pkg.version}`;
  assertEmbeddedArgsVersion('gemini-extension.json', gemini, expectedSpec);
  assertEmbeddedArgsVersion('.claude-plugin/plugin.json', plugin, expectedSpec);
}

function assertNormalizedPackageBin(pkg) {
  const bin = pkg.bin;
  if (!bin || typeof bin !== 'object' || bin['mcp-mikrotik-rest'] !== 'dist/cli.js') {
    fail(
      `package.json bin["mcp-mikrotik-rest"] must be normalized as "dist/cli.js" (no leading "./", got ${String(bin?.['mcp-mikrotik-rest'])})`
    );
  }
}

function assertCalmGraph(calm) {
  const validNodes = Array.isArray(calm.nodes) && calm.nodes.length >= 4;
  const validEdges = Array.isArray(calm.relationships) && calm.relationships.length >= 3;
  if (!validNodes || !validEdges) {
    fail('Invalid CALM architecture graph');
  }
}

function assertAgentsEnterpriseTier() {
  const agentsMd = fs.readFileSync('AGENTS.md', 'utf8');
  if (!agentsMd.includes('Enterprise QA-11X') || agentsMd.includes('Standard QA-11X')) {
    fail('AGENTS.md must declare Enterprise QA-11X tier aligned with .qa-11x.json');
  }
}

function assertChangelogEntries(version) {
  const heading = `## [${version}]`;
  for (const filePath of ['CHANGELOG.md', 'CHANGELOG.es.md']) {
    const text = fs.readFileSync(filePath, 'utf8');
    if (!text.includes(heading)) {
      fail(`${filePath} is missing release heading '${heading}'`);
    }
  }
}

function assertNoStaleClaimsInFile(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  for (const pattern of STALE_DOC_PATTERNS) {
    if (pattern.test(content)) {
      fail(`Stale governance claim matched ${String(pattern)} in ${filePath}`);
    }
  }
}

function assertGovernanceDocsClean() {
  for (const filePath of GOVERNANCE_DOC_SCAN_FILES) {
    assertNoStaleClaimsInFile(filePath);
  }
}

function main() {
  assertRequiredFiles();
  const pkg = readJson('package.json');
  const srv = readJson('server.json');
  const plugin = readJson('.claude-plugin/plugin.json');
  const market = readJson('.claude-plugin/marketplace.json');
  const gemini = readJson('gemini-extension.json');
  const calm = readJson('architecture/mcp-mikrotik-rest.calm.json');

  if (pkg.mcpName !== srv.name) {
    fail('mcpName mismatch');
  }
  assertSemVer(pkg.version);
  assertNormalizedPackageBin(pkg);
  assertNpmOnlyServerPackages(srv);
  assertManifestVersions(pkg, { srv, plugin, market, gemini, calm });
  assertCalmGraph(calm);
  assertAgentsEnterpriseTier();
  assertChangelogEntries(pkg.version);
  assertGovernanceDocsClean();

  console.log(
    'Governance & CALM parity verified OK for',
    pkg.name,
    pkg.version,
    '(npmjs-only, 1 registry package, @version args & EN/ES docs verified)'
  );
}

main();
