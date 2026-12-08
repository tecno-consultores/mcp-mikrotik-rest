#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Level-1 workspace cache cleanup (preserves dist/, reports/, coverage/, and Docker images by default).

LC_ALL=C
set -euo pipefail

DEEP_CLEAN=false
INCLUDE_REPORTS=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deep)
      DEEP_CLEAN=true
      shift
      ;;
    --include-reports)
      INCLUDE_REPORTS=true
      shift
      ;;
    -h | --help)
      echo "Usage: ./scripts/limpieza.sh [--deep] [--include-reports]"
      echo "Default (L1): removes .stryker-tmp and *.tgz while preserving dist/ and reports/."
      echo "  --deep             Also remove dist/ compiled output."
      echo "  --include-reports  Also remove coverage/, reports/, and target/."
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Use --help to see supported options." >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_MIKROTIK_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

rm -rf "${REPO_ROOT}/.stryker-tmp" "${REPO_ROOT}"/*.tgz
if [ "${DEEP_CLEAN}" = true ]; then
  rm -rf "${REPO_ROOT}/dist"
fi
if [ "${INCLUDE_REPORTS}" = true ]; then
  rm -rf "${REPO_ROOT}/coverage" "${REPO_ROOT}/reports" "${REPO_ROOT}/target"
fi

echo "✅ [QA-11X] Workspace Level-1 caches cleaned."
