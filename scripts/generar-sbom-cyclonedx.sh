#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Deterministic offline CycloneDX 1.5 JSON SBOM generator (Rule Zero Docker).
# Reads package.json + pnpm-lock.yaml with zero network calls and writes reports/sbom.cdx.json.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_FILE="${SBOM_OUT_FILE:-${ROOT_DIR}/reports/sbom.cdx.json}"

read -r -d '' GENERATOR_JS <<'EOF' || true
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const repoRoot = process.argv[1];
const outFile = process.argv[2];

const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const lockRaw = fs.readFileSync(path.join(repoRoot, 'pnpm-lock.yaml'), 'utf8');

const directDeps = new Set(Object.keys(pkg.dependencies || {}));
const devDeps = new Set(Object.keys(pkg.devDependencies || {}));

function encodePurl(name, version) {
  const encoded = name.startsWith('@')
    ? `%40${name.slice(1)}`
    : encodeURIComponent(name);
  return `pkg:npm/${encoded}@${encodeURIComponent(version)}`;
}

function parseIntegrityHash(integrity) {
  const match = /^(sha512|sha384|sha256)-([A-Za-z0-9+/=]+)$/.exec(integrity);
  if (!match) return [];
  const algMap = { sha512: 'SHA-512', sha384: 'SHA-384', sha256: 'SHA-256' };
  const hex = Buffer.from(match[2], 'base64').toString('hex');
  return [{ alg: algMap[match[1]], content: hex }];
}

function parsePackagesSection(raw) {
  const lines = raw.split(/\r?\n/);
  const components = new Map();
  let inPackages = false;
  let currentKey = null;

  for (const line of lines) {
    if (line === 'packages:') {
      inPackages = true;
      currentKey = null;
      continue;
    }
    if (inPackages && (/^[a-zA-Z0-9_-]+:/.test(line) || line === '---')) {
      inPackages = false;
      currentKey = null;
      continue;
    }
    if (!inPackages) continue;

    const entryMatch = /^  '?([^':]+@[^':]+)'?:$/.exec(line);
    if (entryMatch) {
      const spec = entryMatch[1];
      const atIdx = spec.lastIndexOf('@');
      if (atIdx <= 0) {
        currentKey = null;
        continue;
      }
      const name = spec.slice(0, atIdx);
      const version = spec.slice(atIdx + 1);
      const bomRef = `${name}@${version}`;
      currentKey = bomRef;
      if (!components.has(bomRef)) {
        const scope = directDeps.has(name)
          ? 'required'
          : devDeps.has(name)
            ? 'optional'
            : 'excluded';
        components.set(bomRef, {
          type: 'library',
          'bom-ref': bomRef,
          name,
          version,
          scope,
          purl: encodePurl(name, version),
          hashes: [],
        });
      }
      continue;
    }

    if (currentKey) {
      const integMatch = /integrity:\s*(sha(?:256|384|512)-[A-Za-z0-9+/=]+)/.exec(line);
      if (integMatch) {
        const item = components.get(currentKey);
        if (item) {
          item.hashes = parseIntegrityHash(integMatch[1]);
        }
      }
    }
  }

  return [...components.values()]
    .filter((c) => c.scope !== 'excluded' || c.name.length > 0)
    .sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']))
    .map((c) => {
      const out = {
        type: c.type,
        'bom-ref': c['bom-ref'],
        name: c.name,
        version: c.version,
        scope: c.scope === 'excluded' ? 'optional' : c.scope,
        purl: c.purl,
      };
      if (c.hashes.length > 0) {
        out.hashes = c.hashes;
      }
      return out;
    });
}

const components = parsePackagesSection(lockRaw);
const rootRef = `${pkg.name}@${pkg.version}`;
const seed = crypto
  .createHash('sha256')
  .update(`${rootRef}\n${components.map((c) => c['bom-ref']).join('\n')}`)
  .digest('hex');
const deterministicUuid = [
  seed.slice(0, 8),
  seed.slice(8, 12),
  `5${seed.slice(13, 16)}`,
  `8${seed.slice(17, 20)}`,
  seed.slice(20, 32),
].join('-');

const sbom = {
  $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json',
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  serialNumber: `urn:uuid:${deterministicUuid}`,
  version: 1,
  metadata: {
    component: {
      type: 'application',
      'bom-ref': rootRef,
      name: pkg.name,
      version: pkg.version,
      licenses: [{ license: { id: pkg.license || 'MIT' } }],
      purl: encodePurl(pkg.name, pkg.version),
    },
  },
  components,
  dependencies: [
    {
      ref: rootRef,
      dependsOn: components
        .filter((c) => directDeps.has(c.name))
        .map((c) => c['bom-ref']),
    },
  ],
};

fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, `${JSON.stringify(sbom, null, 2)}\n`, 'utf8');
console.log(`CycloneDX 1.5 SBOM generated (${components.length} components) -> ${outFile}`);
EOF

if [ "${SBOM_DIRECT_NODE:-0}" = "1" ]; then
  node -e "${GENERATOR_JS}" "${ROOT_DIR}" "${OUT_FILE}"
  exit 0
fi

mkdir -p "$(dirname "${OUT_FILE}")"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
export QA_UID QA_GID

REL_OUT="${OUT_FILE#"${ROOT_DIR}/"}"
if [ "${REL_OUT}" = "${OUT_FILE}" ]; then
  echo "Error: SBOM_OUT_FILE must reside inside repository root when running in Docker mode." >&2
  exit 1
fi

docker compose -f "${ROOT_DIR}/docker-compose.qa.yml" run --rm -T qa-runner \
  node -e "${GENERATOR_JS}" "/app" "/app/${REL_OUT}"
