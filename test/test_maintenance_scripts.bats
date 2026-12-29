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

@test "certify-11x.sh executes all 12 stages and honors --skip-mutation with stubbed docker" {
  LOG_FILE="${TMP_DIR}/certify.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf 'docker %s\n' "\$*" >> "${LOG_FILE}"
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  # Create minimal stub scripts in FAKE_REPO so certify-11x.sh exercises orchestration end-to-end
  mkdir -p "${FAKE_REPO}/scripts" "${FAKE_REPO}/reports"
  for s in qa-docker-smoke.sh verificar-secretos.sh auditar-infra.sh generar-sbom-cyclonedx.sh; do
    cat >"${FAKE_REPO}/scripts/${s}" <<EOF
#!/usr/bin/env bash
printf 'script %s\n' "${s}" >> "${LOG_FILE}"
exit 0
EOF
    chmod +x "${FAKE_REPO}/scripts/${s}"
  done

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${REPO_ROOT}/scripts/certify-11x.sh" --skip-mutation
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"run-offline-evals.mjs"* || "$(cat "${LOG_FILE}")" == *"run-offline-evals.mjs"* ]]
  [[ "${output}" == *"SKIPPED (--skip-mutation)"* ]]
  grep -Fq 'script qa-docker-smoke.sh' "${LOG_FILE}"
  grep -Fq 'script generar-sbom-cyclonedx.sh' "${LOG_FILE}"
  run grep -Fq 'test:mutation' "${LOG_FILE}"
  [ "${status}" -ne 0 ]
}

@test "certify-11x.sh run_pack_smoke enforces set -eu and avoids host glob breakout on *.tgz" {
  PACK_SH_FILE="${TMP_DIR}/pack-smoke-sh.txt"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "-c" && \$# -ge 2 && "\$2" == *"pnpm pack --pack-destination"* ]]; then
    printf '%s\n' "\$2" > "${PACK_SH_FILE}"
  fi
  shift
done
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  mkdir -p "${FAKE_REPO}/scripts" "${FAKE_REPO}/reports"
  touch "${FAKE_REPO}/decoy-host.tgz"
  for s in qa-docker-smoke.sh verificar-secretos.sh auditar-infra.sh generar-sbom-cyclonedx.sh; do
    cat >"${FAKE_REPO}/scripts/${s}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod +x "${FAKE_REPO}/scripts/${s}"
  done

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${REPO_ROOT}/scripts/certify-11x.sh" --skip-mutation
  [ "${status}" -eq 0 ]
  [ -f "${PACK_SH_FILE}" ]
  grep -Fq 'set -eu' "${PACK_SH_FILE}"
  grep -Fq -- '-name "*.tgz"' "${PACK_SH_FILE}"
  grep -Eq '^[[:space:]]*test -n "\$SYM_VER"[[:space:]]*$' "${PACK_SH_FILE}"
  run grep -Fq 'decoy-host.tgz' "${PACK_SH_FILE}"
  [ "${status}" -ne 0 ]
}

@test "generar-sbom-cyclonedx.sh, qa-docker-smoke.sh, and live-chr-suite.mjs support --help and reject unknown flags" {
  run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" --bogus-flag
  [ "${status}" -eq 1 ]

  run bash "${REPO_ROOT}/scripts/qa-docker-smoke.sh" --help
  [ "${status}" -eq 0 ]
  run bash "${REPO_ROOT}/scripts/qa-docker-smoke.sh" --bogus-flag
  [ "${status}" -eq 1 ]

  run node "${REPO_ROOT}/scripts/live-chr-suite.mjs" --help
  [ "${status}" -eq 0 ]
  run node "${REPO_ROOT}/scripts/live-chr-suite.mjs" --bogus-flag
  [ "${status}" -eq 1 ]
}
