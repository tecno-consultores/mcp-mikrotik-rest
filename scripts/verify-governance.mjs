// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';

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
  '.agents/scripts/certify_task_completion.sh',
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
  if (pkg.version !== '1.4.0') {
    fail(`Expected package.json version 1.4.0, got ${String(pkg.version)}`);
  }
  assertNormalizedPackageBin(pkg);
  assertNpmOnlyServerPackages(srv);
  assertManifestVersions(pkg, { srv, plugin, market, gemini, calm });
  assertCalmGraph(calm);

  console.log(
    'Governance & CALM parity verified OK for',
    pkg.name,
    pkg.version,
    '(npmjs-only, 1 registry package)'
  );
}

main();
