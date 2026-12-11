#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise IaC + Vulnerability + Secret audit (Trivy non-root Docker).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unknown flag: $2" >&2
  exit 1
fi

OFFLINE=false
case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/auditar-infra.sh [--offline]"
    echo "Runs Trivy IaC misconfig, secret, and vulnerability scans in non-root Docker."
    exit 0
    ;;
  --offline)
    OFFLINE=true
    ;;
  *)
    echo "ERROR: Unknown flag: $1" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_MIKROTIK_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
TRIVY_IMAGE="aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
TRIVY_CACHE="${HOME}/.cache/trivy"
mkdir -p "${TRIVY_CACHE}" 2>/dev/null || true
if [ ! -w "${TRIVY_CACHE}" ]; then
  TRIVY_CACHE="${HOME}/.cache/trivy-qa-${QA_UID}"
  mkdir -p "${TRIVY_CACHE}"
fi

if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r env_candidate; do
    [ -z "${env_candidate}" ] && continue
    case "${env_candidate}" in
      .env.example | */.env.example) continue ;;
      *)
        echo "ERROR: Local secret file '${env_candidate}' is tracked in git!" >&2
        exit 1
        ;;
    esac
  done < <(git -C "${REPO_ROOT}" ls-files '.env*' '**/.env*')
fi

echo "▶ [QA-11X] Auditing Dockerfile & Compose misconfigurations + secrets (offline)..."
docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${TRIVY_IMAGE}" fs --scanners misconfig,secret --severity HIGH,CRITICAL --exit-code 1 \
  --skip-files .env,.env.local,.env.deploy \
  --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,.local-lab,reports,.agents/.cache \
  /app

if [ "${OFFLINE}" = false ]; then
  echo "▶ [QA-11X] Auditing lockfile vulnerabilities with Trivy DB..."
  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e TRIVY_CACHE_DIR=/cache \
    -v "${TRIVY_CACHE}:/cache" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${TRIVY_IMAGE}" fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
    --skip-files .env,.env.local,.env.deploy \
    --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,.local-lab,reports,.agents/.cache \
    /app
fi

echo "✅ [QA-11X] Trivy infrastructure & vulnerability audit PASSED (0 HIGH/CRITICAL)."
