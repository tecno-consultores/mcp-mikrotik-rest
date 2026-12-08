#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# QA-11X Enterprise Task Completion Certifier (100% non-root ephemeral Docker)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

QA_UID="$(id -u)"
QA_GID="$(id -g)"
export QA_UID QA_GID

echo "=== QA-11X Task Completion Certification (Rule Zero Ephemeral Docker) ==="

echo "[1/7] Typecheck, ESLint, Prettier, and Unit/Integration Suite (perFile >=95%/90%)..."
docker compose -f docker-compose.qa.yml run --rm -T qa-runner sh -c \
  'pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit'

echo "[2/7] ShellCheck + BATS Bash/Governance/Parity Suite..."
docker compose -f docker-compose.qa.yml run --rm -T qa-bash

echo "[3/7] Playwright Chromium + axe-core Widget E2E Suite..."
docker compose -f docker-compose.qa.yml run --rm -T qa-e2e

echo "[4/7] Chaos, DAST, and Load Performance Suites..."
docker compose -f docker-compose.qa.yml run --rm -T qa-chaos
docker compose -f docker-compose.qa.yml run --rm -T qa-dast
docker compose -f docker-compose.qa.yml run --rm -T qa-perf

echo "[5/7] Karate API BDD Suite..."
docker compose -f docker-compose.qa.yml up -d --wait qa-bdd-sut
bdd_rc=0
docker compose -f docker-compose.qa.yml run --rm -T qa-bdd || bdd_rc=$?
docker compose -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true
if [ "${bdd_rc}" -ne 0 ]; then
  exit "${bdd_rc}"
fi

echo "[6/7] Secret Scan, Infrastructure Trivy Audit, and Offline CycloneDX SBOM..."
./scripts/verificar-secretos.sh
./scripts/auditar-infra.sh
./scripts/generar-sbom-cyclonedx.sh

echo "[7/7] Governance & CALM Parity Check..."
docker compose -f docker-compose.qa.yml run --rm -T qa-runner node -e '
  const fs = require("node:fs");
  const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
  const srv = JSON.parse(fs.readFileSync("server.json", "utf8"));
  if (pkg.version !== srv.version || srv.packages.length !== 1 || srv.packages[0].registryType !== "npm") {
    console.error("Governance manifest mismatch");
    process.exit(1);
  }
  console.log("Certified", pkg.name, pkg.version);
'

echo "=== QA-11X Task Completion Certification PASSED ==="
