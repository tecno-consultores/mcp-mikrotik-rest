#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  GRAPHIFY_SCRIPT="${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  CLEAN_SCRIPT="${REPO_ROOT}/scripts/limpieza.sh"
  TMP_DIR="$(mktemp -d)"
  FAKE_BIN="${TMP_DIR}/bin"
  FAKE_REPO="${TMP_DIR}/repo"
  mkdir -p "${FAKE_BIN}" "${FAKE_REPO}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "actualizar-grafos-graphify.sh invokes graphify update on /app root (never /app/src) and cleans stale src/graphify-out" {
  LOG_FILE="${TMP_DIR}/docker.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" > "${LOG_FILE}"
EOF
  chmod +x "${FAKE_BIN}/docker"
  mkdir -p "${FAKE_REPO}/src/graphify-out"
  touch "${FAKE_REPO}/src/graphify-out/stale.json"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${GRAPHIFY_SCRIPT}"
  [ "${status}" -eq 0 ]
  LOG_CONTENT="$(cat "${LOG_FILE}")"
  [[ "${LOG_CONTENT}" == *"graphify update /app --force"* ]]
  [[ "${LOG_CONTENT}" != *"graphify update /app/src"* ]]
  [[ "${LOG_CONTENT}" == *"--network"* ]]
  [[ "${LOG_CONTENT}" == *"none"* ]]
  [ ! -d "${FAKE_REPO}/src/graphify-out" ]
}

@test "actualizar-grafos-graphify.sh rejects unknown flags with exit 1" {
  run bash "${GRAPHIFY_SCRIPT}" --unknown-flag
  [ "${status}" -eq 1 ]
}

@test "limpieza.sh preserves dist/ and reports/ in Level-1 mode while removing .stryker-tmp and *.tgz" {
  mkdir -p "${FAKE_REPO}/dist" "${FAKE_REPO}/reports" "${FAKE_REPO}/.stryker-tmp"
  touch "${FAKE_REPO}/dist/cli.js" "${FAKE_REPO}/reports/sarif.json" "${FAKE_REPO}/.stryker-tmp/a" "${FAKE_REPO}/pkg-1.4.0.tgz"

  run env MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${CLEAN_SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -f "${FAKE_REPO}/dist/cli.js" ]
  [ -f "${FAKE_REPO}/reports/sarif.json" ]
  [ ! -d "${FAKE_REPO}/.stryker-tmp" ]
  [ ! -f "${FAKE_REPO}/pkg-1.4.0.tgz" ]
}

@test "limpieza.sh --deep removes dist/ while preserving reports/, and --include-reports removes reports/" {
  mkdir -p "${FAKE_REPO}/dist" "${FAKE_REPO}/reports" "${FAKE_REPO}/coverage"
  touch "${FAKE_REPO}/dist/cli.js" "${FAKE_REPO}/reports/sarif.json" "${FAKE_REPO}/coverage/lcov.info"

  run env MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${CLEAN_SCRIPT}" --deep
  [ "${status}" -eq 0 ]
  [ ! -d "${FAKE_REPO}/dist" ]
  [ -f "${FAKE_REPO}/reports/sarif.json" ]

  run env MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${CLEAN_SCRIPT}" --include-reports
  [ "${status}" -eq 0 ]
  [ ! -d "${FAKE_REPO}/reports" ]
  [ ! -d "${FAKE_REPO}/coverage" ]
}

@test "limpieza.sh rejects unknown flags with exit 1" {
  run bash "${CLEAN_SCRIPT}" --bogus
  [ "${status}" -eq 1 ]
}

@test "certify-11x.sh supports --help and rejects unknown flags without needing GNU make" {
  run bash "${REPO_ROOT}/scripts/certify-11x.sh" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--skip-mutation"* ]]
  [[ "${output}" == *"zero GNU make"* ]]

  run bash "${REPO_ROOT}/scripts/certify-11x.sh" --unknown-flag
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Unknown option"* ]]
}
