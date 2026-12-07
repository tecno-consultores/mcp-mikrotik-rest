#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Level-1 workspace cache cleanup (preserves reports/, coverage/, and Docker images).

LC_ALL=C
set -euo pipefail

case "${1:-}" in
  -h | --help)
    echo "Usage: ./scripts/limpieza.sh [--include-reports]"
    echo "Removes Level-1 ephemeral caches (.stryker-tmp, dist, *.tgz) while preserving reports/ by default."
    exit 0
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

rm -rf "${REPO_ROOT}/.stryker-tmp" "${REPO_ROOT}/dist" "${REPO_ROOT}"/*.tgz
if [ "${1:-}" = "--include-reports" ]; then
  rm -rf "${REPO_ROOT}/coverage" "${REPO_ROOT}/reports" "${REPO_ROOT}/target"
fi

echo "✅ [QA-11X] Workspace Level-1 caches cleaned."
