#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# QA-11X Enterprise Task Completion Certifier (100% non-root ephemeral Docker).
# Thin wrapper delegating to the shared POSIX/Docker orchestrator `scripts/certify-11x.sh`
# so Makefile (`certify`) and agent hooks execute the exact same Enterprise pipeline
# with zero GNU make dependency.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec bash "${ROOT_DIR}/scripts/certify-11x.sh" "$@"
