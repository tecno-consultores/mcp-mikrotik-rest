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

@test "certify-11x.sh executes all 12 stages, honors --skip-mutation, and runs test:mutation without flag" {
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
  [[ "${output}" == *'($0 dist/ provider)'* ]]
  [[ "${output}" == *"SKIPPED (--skip-mutation)"* ]]
  grep -Fq 'pnpm run build' "${LOG_FILE}"
  grep -Fq 'pnpm run test:unit' "${LOG_FILE}"
  grep -Fq 'run-offline-evals.mjs' "${LOG_FILE}"
  grep -Fq 'config --quiet' "${LOG_FILE}"
  grep -Fq 'qa-bash' "${LOG_FILE}"
  grep -Fq 'qa-e2e' "${LOG_FILE}"
  grep -Fq 'qa-chaos' "${LOG_FILE}"
  grep -Fq 'qa-dast' "${LOG_FILE}"
  grep -Fq 'qa-perf' "${LOG_FILE}"
  grep -Fq 'qa-bdd' "${LOG_FILE}"
  grep -Fq -- '--profile dast run --rm -T zap' "${LOG_FILE}"
  grep -Fq 'script qa-docker-smoke.sh' "${LOG_FILE}"
  grep -Fq 'pnpm pack --pack-destination' "${LOG_FILE}"
  grep -Fq 'pnpm audit --prod' "${LOG_FILE}"
  grep -Fq 'script verificar-secretos.sh' "${LOG_FILE}"
  grep -Fq 'script auditar-infra.sh' "${LOG_FILE}"
  grep -Fq 'script generar-sbom-cyclonedx.sh' "${LOG_FILE}"
  grep -Fq 'verify-governance.mjs' "${LOG_FILE}"
  run grep -Fq 'test:mutation' "${LOG_FILE}"
  [ "${status}" -ne 0 ]

  # Stage 12 WITHOUT --skip-mutation must invoke Stryker test:mutation
  : >"${LOG_FILE}"
  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${REPO_ROOT}/scripts/certify-11x.sh"
  [ "${status}" -eq 0 ]
  grep -Fq 'pnpm run test:mutation' "${LOG_FILE}"
}

@test "certify-11x.sh tears down compose stack and exits non-zero when zap fails" {
  LOG_FILE="${TMP_DIR}/certify-zap-fail.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf 'docker %s\n' "\$*" >> "${LOG_FILE}"
if [[ "\$*" == *"--profile dast run --rm -T zap"* ]]; then
  exit 1
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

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
  [ "${status}" -eq 1 ]
  grep -Fq -- '--profile dast run --rm -T zap' "${LOG_FILE}"
  grep -Fq -- '--profile dast down --remove-orphans' "${LOG_FILE}"
  run grep -Fq 'script qa-docker-smoke.sh' "${LOG_FILE}"
  [ "${status}" -ne 0 ]
}

@test "certify-11x.sh run_pack_smoke enforces set -eu, avoids host glob breakout, and executes fail-closed smoke checks" {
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

  # Execute the exact captured POSIX /bin/sh smoke script against fake pnpm/tar stubs
  PACK_WORK="${TMP_DIR}/pack-work"
  PACK_BIN="${TMP_DIR}/pack-bin"
  PACK_TMP_RECORD="${TMP_DIR}/pack-created-tmp.txt"
  CLI_RAN_FILE="${TMP_DIR}/pack-cli-ran.txt"
  mkdir -p "${PACK_WORK}/dist" "${PACK_BIN}"
  touch "${PACK_WORK}/dist/cli.js" "${PACK_WORK}/decoy-host.tgz"

  cat >"${PACK_BIN}/pnpm" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "pack" && "${2:-}" == "--dry-run" ]]; then
  exit 0
fi
if [[ "${1:-}" == "pack" && "${2:-}" == "--pack-destination" && -n "${3:-}" ]]; then
  printf '%s' "$3" > "${PACK_TMP_RECORD}"
  case "${PACK_MODE:-valid}" in
    fail-pack) exit 42 ;;
    empty-tgz) exit 0 ;;
    *) touch "$3/pkg-3.0.0.tgz"; exit 0 ;;
  esac
fi
exit 0
EOF
  chmod +x "${PACK_BIN}/pnpm"

  cat >"${PACK_BIN}/tar" <<'EOF'
#!/usr/bin/env bash
dest=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-C" && $# -ge 2 ]]; then
    dest="$2"
    shift 2
  else
    shift
  fi
done
mkdir -p "${dest}/package/dist" "${dest}/package/assets"
touch "${dest}/package/assets/SKILL.md" "${dest}/package/README.md"
if [[ "${PACK_MODE:-valid}" == "forbidden-file" ]]; then
  touch "${dest}/package/implementacion.md"
fi
cat >"${dest}/package/dist/cli.js" <<'CLI'
#!/bin/sh
printf 'ran:%s\n' "${1:-}" >> "${CLI_RAN_FILE}"
if [ "${1:-}" = "--version" ]; then
  if [ "${PACK_MODE:-valid}" = "empty-version" ]; then
    exit 0
  fi
  echo "3.0.0"
  exit 0
fi
echo "Usage: mcp-mikrotik-rest"
exit 0
CLI
chmod +x "${dest}/package/dist/cli.js"
EOF
  chmod +x "${PACK_BIN}/tar"

  # Positive control: valid tarball succeeds and trap cleans up TMP_DIR
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "valid" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "3.0.0" ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (a) Failing pnpm pack exits non-zero and cleans up TMP_DIR via EXIT trap
  : >"${PACK_TMP_RECORD}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "fail-pack" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "${status}" -ne 0 ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (b) Empty .tgz fails closed non-zero despite decoy-host.tgz in cwd and cleans up TMP_DIR
  : >"${PACK_TMP_RECORD}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "empty-tgz" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "${status}" -ne 0 ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (c) Tarball containing forbidden implementacion.md fails closed before invoking CLI
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "forbidden-file" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "${status}" -ne 0 ]
  [ ! -s "${CLI_RAN_FILE}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (d) Empty --version output (test -n "$SYM_VER") fails closed non-zero
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "empty-version" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "${status}" -ne 0 ]
  grep -Fq 'ran:--version' "${CLI_RAN_FILE}"
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]
}

@test "verificar-secretos.sh rejects symlinked .env* files fail-closed while allowing .env.example symlinks" {
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
echo "DOCKER_WAS_INVOKED $*" >&2
exit 99
EOF
  chmod +x "${FAKE_BIN}/docker"

  printf 'NPM_TOKEN=fake-symlink-secret-123456\n' >"${TMP_DIR}/outside.env"
  chmod 600 "${TMP_DIR}/outside.env"
  ln -s "${TMP_DIR}/outside.env" "${FAKE_REPO}/.env.local"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"must not be a symlink"* ]]
  [[ "${output}" != *"DOCKER_WAS_INVOKED"* ]]

  rm -f "${FAKE_REPO}/.env.local"
  ln -s "${TMP_DIR}/outside.env" "${FAKE_REPO}/.env.example"
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Secret scan clean"* ]]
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
