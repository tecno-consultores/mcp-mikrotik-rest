#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise secret hygiene gate (Rule Zero offline scanner).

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

case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/verificar-secretos.sh [--help]"
    echo "Scans tracked repository files for accidental plaintext credentials or private keys."
    exit 0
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

if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r env_candidate; do
    [ -z "${env_candidate}" ] && continue
    case "${env_candidate}" in
      .env.example | */.env.example | *.example | *.template) continue ;;
      *)
        echo "ERROR: Local secret file '${env_candidate}' is tracked in git!" >&2
        exit 1
        ;;
    esac
  done < <(git -C "${REPO_ROOT}" ls-files '.env*' '**/.env*')
fi

# Enforce POSIX mode <= 0600 on local untracked .env* secret files (SEG-01 / CWE-732)
while IFS= read -r -d '' local_env; do
  base_env="$(basename "${local_env}")"
  case "${base_env}" in
    *.example | *.template | *.sample) continue ;;
  esac
  mode_oct="$(stat -c '%a' "${local_env}" 2>/dev/null || stat -f '%Lp' "${local_env}" 2>/dev/null || echo "")"
  if [ -n "${mode_oct}" ] && [ $((8#${mode_oct} & 8#077)) -ne 0 ]; then
    echo "ERROR: Local secret file '${local_env}' has unsafe permissions ${mode_oct}; chmod 0600 required (SEG-01)." >&2
    exit 1
  fi
done < <(find "${REPO_ROOT}" -maxdepth 3 \( -name '.env' -o -name '.env.*' \) -type f \
  -not -path '*/.git/*' -not -path '*/node_modules/*' -not -path '*/.agents/*' -not -path '*/.local-lab/*' -not -path '*/tests/*' -print0 2>/dev/null)

# Reject symlinked local .env* secret files fail-closed (SEG-01 / CWE-59)
while IFS= read -r -d '' env_symlink; do
  base_env="$(basename "${env_symlink}")"
  case "${base_env}" in
    .env.example | *.example | *.template | *.sample) continue ;;
  esac
  echo "ERROR: Local secret file '${env_symlink}' must not be a symlink (SEG-01)." >&2
  exit 1
done < <(find "${REPO_ROOT}" -maxdepth 3 \( -name '.env' -o -name '.env.*' \) -type l \
  -not -path '*/.git/*' -not -path '*/node_modules/*' -not -path '*/.agents/*' -not -path '*/.local-lab/*' -not -path '*/tests/*' -print0 2>/dev/null)

echo "▶ [QA-11X] Running offline Trivy secret scan..."
docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${TRIVY_IMAGE}" fs --scanners secret --severity HIGH,CRITICAL --exit-code 1 \
  --skip-files .env,.env.local,.env.deploy \
  --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,.local-lab,reports,.agents/.cache \
  /app

echo "✅ [QA-11X] Secret scan clean (0 HIGH/CRITICAL findings)."
