#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Graphify AST knowledge graph refresher (Rule Zero non-root offline Docker).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

case "${1:-}" in
  -h | --help)
    echo "Usage: ./scripts/actualizar-grafos-graphify.sh"
    echo "Updates graphify-out/graph.json & GRAPH_REPORT.md inside offline non-root Docker."
    exit 0
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
GRAPHIFY_IMAGE="sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

mkdir -p "${REPO_ROOT}/graphify-out"

echo "▶ [QA-11X] Refreshing Graphify AST knowledge graph..."
docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app" -w /app \
  "${GRAPHIFY_IMAGE}" sh -c 'graphify update /app/src --force && if [ -d /app/src/graphify-out ]; then cp -a /app/src/graphify-out/. /app/graphify-out/ && rm -rf /app/src/graphify-out; fi'

echo "✅ [QA-11X] Graphify AST graph updated."
