#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Deterministic offline CycloneDX 1.5 JSON SBOM generator (Rule Zero Docker).
# Reads package.json + pnpm-lock.yaml with zero network calls and writes reports/sbom.cdx.json.

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      echo "Usage: ./scripts/generar-sbom-cyclonedx.sh [--help]"
      echo "Generates a deterministic offline CycloneDX 1.5 JSON SBOM in reports/sbom.cdx.json."
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

ROOT_DIR="${MCP_MIKROTIK_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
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

function unquote(raw) {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function stripPeerSuffix(versionWithPeers) {
  const parenIdx = versionWithPeers.indexOf('(');
  return parenIdx === -1 ? versionWithPeers : versionWithPeers.slice(0, parenIdx);
}

function selectProjectLockDocument(raw) {
  const docs = raw.split(/^---$/m).filter((part) => part.trim().length > 0);
  const projectDoc = docs.find((doc) =>
    /^  \.:\r?\n    (?:dependencies|devDependencies):/m.test(doc),
  );
  return projectDoc ?? docs[docs.length - 1] ?? '';
}

function parseRootDirectSnapshotKeys(lines) {
  const roots = [];
  let inDeps = false;
  let currentName = null;
  for (const line of lines) {
    if (line === '    dependencies:') {
      inDeps = true;
      currentName = null;
      continue;
    }
    if (inDeps && /^    \S/.test(line)) {
      break;
    }
    if (!inDeps) continue;
    const pkgMatch = /^      (?:'([^']+)'|(\S[^:]*)):$/.exec(line);
    if (pkgMatch) {
      currentName = pkgMatch[1] ?? pkgMatch[2];
      continue;
    }
    const verMatch = /^        version:\s*(.+)$/.exec(line);
    if (verMatch && currentName) {
      roots.push(`${currentName}@${unquote(verMatch[1])}`);
    }
  }
  return roots;
}

function parseSnapshotsGraph(lines) {
  const graph = new Map();
  let inSnapshots = false;
  let currentSnap = null;
  let inDeps = false;

  for (const line of lines) {
    if (line === 'snapshots:') {
      inSnapshots = true;
      currentSnap = null;
      inDeps = false;
      continue;
    }
    if (inSnapshots && /^[a-zA-Z0-9_-]+:/.test(line)) {
      break;
    }
    if (!inSnapshots) continue;

    const snapMatch = /^  (?:'([^']+)'|(\S[^:]*)):(?:\s*\{\})?$/.exec(line);
    if (snapMatch) {
      currentSnap = snapMatch[1] ?? snapMatch[2];
      inDeps = false;
      if (!graph.has(currentSnap)) {
        graph.set(currentSnap, []);
      }
      continue;
    }
    if (/^    (?:dependencies|optionalDependencies):$/.test(line)) {
      inDeps = true;
      continue;
    }
    if (/^    \S/.test(line)) {
      inDeps = false;
      continue;
    }
    if (inDeps && currentSnap) {
      const depMatch = /^      (?:'([^']+)'|(\S[^:]*)):\s*(.+)$/.exec(line);
      if (depMatch) {
        const depName = depMatch[1] ?? depMatch[2];
        const depVer = unquote(depMatch[3]);
        graph.get(currentSnap).push(`${depName}@${depVer}`);
      }
    }
  }
  return graph;
}

function collectRequiredProdBomRefs(rootSnapKeys, snapshotsGraph) {
  const visitedSnaps = new Set();
  const requiredBomRefs = new Set();
  const queue = [...rootSnapKeys];
  while (queue.length > 0) {
    const snapKey = queue.shift();
    if (!snapKey || visitedSnaps.has(snapKey)) continue;
    visitedSnaps.add(snapKey);
    const baseKey = stripPeerSuffix(snapKey);
    requiredBomRefs.add(baseKey);
    const children = snapshotsGraph.get(snapKey) ?? snapshotsGraph.get(baseKey) ?? [];
    for (const child of children) {
      if (!visitedSnaps.has(child)) {
        queue.push(child);
      }
    }
  }
  return requiredBomRefs;
}

function parsePackagesSection(lines, requiredProdRefs) {
  const components = new Map();
  let inPackages = false;
  let currentKey = null;

  for (const line of lines) {
    if (line === 'packages:') {
      inPackages = true;
      currentKey = null;
      continue;
    }
    if (inPackages && /^[a-zA-Z0-9_-]+:/.test(line)) {
      break;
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
        components.set(bomRef, {
          type: 'library',
          'bom-ref': bomRef,
          name,
          version,
          scope: requiredProdRefs.has(bomRef) || directDeps.has(name) ? 'required' : 'optional',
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
    .sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']))
    .map((c) => {
      const out = {
        type: c.type,
        'bom-ref': c['bom-ref'],
        name: c.name,
        version: c.version,
        scope: c.scope,
        purl: c.purl,
      };
      if (c.hashes.length > 0) {
        out.hashes = c.hashes;
      }
      return out;
    });
}

const projectLines = selectProjectLockDocument(lockRaw).split(/\r?\n/);
const rootSnapKeys = parseRootDirectSnapshotKeys(projectLines);
const snapshotsGraph = parseSnapshotsGraph(projectLines);
const requiredProdRefs = collectRequiredProdBomRefs(rootSnapKeys, snapshotsGraph);
const components = parsePackagesSection(projectLines, requiredProdRefs);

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
const prodCount = components.filter((c) => c.scope === 'required').length;
console.log(`CycloneDX 1.5 SBOM generated (${components.length} components, ${prodCount} required runtime) -> ${outFile}`);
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
