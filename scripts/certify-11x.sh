#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Shared POSIX/Docker QA-11X Enterprise Certification Orchestrator (Rule Zero).
# Requires zero GNU make on the host; invoked by Makefile (`certify`) or directly.

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SKIP_MUTATION=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-mutation)
      SKIP_MUTATION=1
      shift
      ;;
    -h | --help)
      cat <<'EOF'
Usage: bash ./scripts/certify-11x.sh [OPTIONS]

Runs the full QA-11X Enterprise certification pipeline inside serialized
ephemeral non-root Docker containers (1 container at a time, zero host tools,
zero GNU make dependency).

Options:
  --skip-mutation  Skip Stryker full-repo mutation stage (PR fast mode)
  -h, --help       Show this help message and exit 0
EOF
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      echo "Use --help to see supported options." >&2
      exit 1
      ;;
  esac
done

ROOT_DIR="${MCP_MIKROTIK_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "${ROOT_DIR}"

NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
export QA_UID QA_GID

SMOKE_CID=""
COMPOSE_ACTIVE=0

cleanup() {
  if [ -n "${SMOKE_CID}" ]; then
    docker rm -f "${SMOKE_CID}" >/dev/null 2>&1 || true
    SMOKE_CID=""
  fi
  if [ "${COMPOSE_ACTIVE}" -eq 1 ]; then
    docker compose -f docker-compose.qa.yml --profile dast down --remove-orphans >/dev/null 2>&1 || true
    COMPOSE_ACTIVE=0
  fi
}

trap 'cleanup' EXIT

compose_qa() {
  docker compose -f docker-compose.qa.yml "$@"
}

compose_run() {
  compose_qa run --rm -T "$@"
}

run_docker_smoke() {
  bash ./scripts/qa-docker-smoke.sh
}

run_pack_smoke() {
  # shellcheck disable=SC2016
  compose_run qa-runner sh -c '
    set -eu
    test -f dist/cli.js || pnpm run build
    pnpm pack --dry-run
    TMP_DIR=$(mktemp -d /tmp/mcp-mikrotik-smoke.XXXXXX)
    trap "rm -rf $TMP_DIR" EXIT
    pnpm pack --pack-destination "$TMP_DIR" >/dev/null
    TGZ=$(find "$TMP_DIR" -maxdepth 1 -name "*.tgz" | head -n 1)
    test -n "$TGZ"
    mkdir -p "$TMP_DIR/extract"
    tar -xzf "$TGZ" -C "$TMP_DIR/extract"
    test -f "$TMP_DIR/extract/package/dist/cli.js"
    test -f "$TMP_DIR/extract/package/assets/SKILL.md"
    test -f "$TMP_DIR/extract/package/README.md"
    test ! -f "$TMP_DIR/extract/package/implementacion.md"
    ln -s /app/node_modules "$TMP_DIR/extract/package/node_modules"
    ln -s "$TMP_DIR/extract/package/dist/cli.js" "$TMP_DIR/mcp-mikrotik-rest"
    SYM_VER=$("$TMP_DIR/mcp-mikrotik-rest" --version)
    test -n "$SYM_VER"
    echo "$SYM_VER"
    "$TMP_DIR/mcp-mikrotik-rest" --help >/dev/null
  '
}

run_zap_gate() {
  mkdir -p reports
  export BDD_BEARER_TOKEN="fake-bdd-fixture-bearer-token-0123456789abcdef"
  COMPOSE_ACTIVE=1
  compose_qa up -d --wait qa-bdd-sut
  local rc=0
  compose_qa --profile dast run --rm -T zap || rc=$?
  compose_qa --profile dast down --remove-orphans >/dev/null 2>&1 || true
  COMPOSE_ACTIVE=0
  if [ "${rc}" -ne 0 ]; then
    exit "${rc}"
  fi
  compose_run qa-runner node -e 'const fs=require("node:fs");const r=JSON.parse(fs.readFileSync("reports/zap-dast-report.json","utf8"));const alerts=(r.site||[]).flatMap((s)=>s.alerts||[]);const blocking=alerts.filter((a)=>Number(a.riskcode)>=2);if(blocking.length>0){console.error("ZAP_BLOCKING_ALERTS:",JSON.stringify(blocking.map((a)=>({name:a.name,risk:a.riskdesc,count:a.count}))));process.exit(1);}console.log("ZAP DAST report verified OK (0 Medium/High alerts, total informational/low:",alerts.length,")");'
}

run_mutation_gate() {
  # shellcheck disable=SC2016
  compose_run qa-runner sh -c '
    if ! command -v ps >/dev/null 2>&1; then
      mkdir -p /tmp/bin
      printf "%s\n" \
        "#!/bin/sh" \
        "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" \
        "[ -z \"\$ppid\" ] && exit 1; found=0" \
        "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" \
        "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps
      chmod +x /tmp/bin/ps
      export PATH="/tmp/bin:$PATH"
    fi
    pnpm run test:mutation
  '
}

echo "=== QA-11X Enterprise Certification Pipeline (Rule Zero Ephemeral Docker) ==="

echo "[1/12] Build, Typecheck, ESLint, Prettier & Unit/Integration Suite (perFile >=95%)..."
compose_run qa-runner sh -c 'pnpm run build && pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit'

echo "[2/12] Offline Promptfoo/MCP Policy AI Evals (\$0 dist/ provider)..."
compose_run qa-runner node ai-evals/run-offline-evals.mjs

echo "[3/12] Compose Config + ShellCheck + BATS Suite..."
docker compose -f "${ROOT_DIR}/docker-compose.qa.yml" config --quiet
compose_qa build qa-bash
compose_run qa-bash

echo "[4/12] Playwright Chromium + axe-core Widget E2E Suite..."
compose_qa build qa-e2e
compose_run qa-e2e

echo "[5/12] Chaos, Active OWASP DAST & Load Performance Suites..."
compose_run qa-chaos
compose_run qa-dast
compose_run qa-perf

echo "[6/12] Karate 2.1.4 API BDD Suite..."
COMPOSE_ACTIVE=1
compose_qa up -d --wait qa-bdd-sut
bdd_rc=0
compose_run qa-bdd || bdd_rc=$?
compose_qa down --remove-orphans >/dev/null 2>&1 || true
COMPOSE_ACTIVE=0
if [ "${bdd_rc}" -ne 0 ]; then
  exit "${bdd_rc}"
fi

echo "[7/12] Authenticated OWASP ZAP DAST Gate..."
run_zap_gate

echo "[8/12] Production Dockerfile Smoke Test (UID 10001 stdio/HTTP/HEALTHCHECK/internal HTTPS)..."
run_docker_smoke

echo "[9/12] Packaging & Isolated Tarball Smoke Test..."
run_pack_smoke

echo "[10/12] Supply-Chain Security (pnpm audit, Secrets, Trivy IaC/CVE) & Offline CycloneDX 1.5 SBOM..."
docker run --rm --restart=no \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
  -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
  -e NODE_OPTIONS="--max-old-space-size=4096" \
  -v "${ROOT_DIR}:/app" -w /app \
  "${NODE_IMAGE}" pnpm audit --prod --audit-level=high
bash ./scripts/verificar-secretos.sh
bash ./scripts/auditar-infra.sh
bash ./scripts/generar-sbom-cyclonedx.sh

echo "[11/12] 6-Manifest, CALM & Bilingual Governance Parity..."
compose_run qa-runner node scripts/verify-governance.mjs

if [ "${SKIP_MUTATION}" -eq 0 ]; then
  echo "[12/12] Full-Repo Stryker Mutation Testing (MSI >= 85%)..."
  run_mutation_gate
else
  echo "[12/12] Full-Repo Stryker Mutation Testing SKIPPED (--skip-mutation)."
fi

echo "=== QA-11X Enterprise Certification Pipeline PASSED ==="
