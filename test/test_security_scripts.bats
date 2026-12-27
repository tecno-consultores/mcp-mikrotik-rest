#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  VERIFICAR_SCRIPT="${REPO_ROOT}/scripts/verificar-secretos.sh"
  AUDITAR_SCRIPT="${REPO_ROOT}/scripts/auditar-infra.sh"
  TMP_DIR="$(mktemp -d)"
  FAKE_BIN="${TMP_DIR}/bin"
  FAKE_REPO="${TMP_DIR}/repo"
  mkdir -p "${FAKE_BIN}" "${FAKE_REPO}"

  # Stub docker that FAILS loudly if Trivy is ever reached before tracked-.env guard trips
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
echo "DOCKER_WAS_INVOKED $*" >&2
exit 99
EOF
  chmod +x "${FAKE_BIN}/docker"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

init_temp_git_repo() {
  git -C "${FAKE_REPO}" init -q
  git -C "${FAKE_REPO}" config user.email "qa@example.invalid"
  git -C "${FAKE_REPO}" config user.name "QA Bot"
  printf 'readme\n' >"${FAKE_REPO}/README.md"
  git -C "${FAKE_REPO}" add README.md
  git -C "${FAKE_REPO}" commit -q -m "init"
}

@test "verificar-secretos.sh fails with exit 1 BEFORE invoking docker when .env alone is tracked in git" {
  init_temp_git_repo
  printf 'MIKROTIK_PASSWORD=fake-tracked-env-secret-1234\n' >"${FAKE_REPO}/.env"
  git -C "${FAKE_REPO}" add -f .env

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${VERIFICAR_SCRIPT}"
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]
  [[ "$output" == *".env"* ]]
}

@test "auditar-infra.sh fails with exit 1 BEFORE invoking docker when .env alone is tracked in git" {
  init_temp_git_repo
  printf 'MIKROTIK_PASSWORD=fake-tracked-env-secret-1234\n' >"${FAKE_REPO}/.env"
  git -C "${FAKE_REPO}" add -f .env

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${AUDITAR_SCRIPT}" --offline
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]
  [[ "$output" == *".env"* ]]
}

@test "verificar-secretos.sh and auditar-infra.sh reject tracked .env.deploy even when .env is absent" {
  init_temp_git_repo
  printf 'NPM_TOKEN=fake-deploy-secret-12345678\n' >"${FAKE_REPO}/.env.deploy"
  git -C "${FAKE_REPO}" add -f .env.deploy

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${VERIFICAR_SCRIPT}"
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${AUDITAR_SCRIPT}" --offline
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]
}

@test "verificar-secretos.sh and auditar-infra.sh reject arbitrary tracked .env.* files (e.g. .env.production)" {
  init_temp_git_repo
  printf 'NPM_TOKEN=fake-prod-secret-12345678\n' >"${FAKE_REPO}/.env.production"
  git -C "${FAKE_REPO}" add -f .env.production

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${VERIFICAR_SCRIPT}"
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${AUDITAR_SCRIPT}" --offline
  [ "$status" -eq 1 ]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]
}

@test "verificar-secretos.sh and auditar-infra.sh reject unknown CLI flags with exit 1" {
  run env PATH="${FAKE_BIN}:${PATH}" bash "${VERIFICAR_SCRIPT}" --bogus-flag
  [ "$status" -eq 1 ]
  [[ "$output" == *"Unknown"* ]]

  run env PATH="${FAKE_BIN}:${PATH}" bash "${AUDITAR_SCRIPT}" --bogus-flag
  [ "$status" -eq 1 ]
  [[ "$output" == *"Unknown"* ]]
}

@test "verificar-secretos.sh enforces SEG-01 0600 permissions on untracked .env BEFORE invoking docker" {
  init_temp_git_repo
  printf 'NPM_TOKEN=fake-untracked-secret-01234567\n' >"${FAKE_REPO}/.env"
  chmod 644 "${FAKE_REPO}/.env"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${VERIFICAR_SCRIPT}"
  [ "$status" -eq 1 ]
  [[ "$output" == *"chmod 0600 required"* ]]
  [[ "$output" != *"DOCKER_WAS_INVOKED"* ]]
}

@test "verificar-secretos.sh and auditar-infra.sh --offline pass with 0600 .env and invoke offline non-root Trivy" {
  init_temp_git_repo
  printf 'NPM_TOKEN=fake-untracked-secret-01234567\n' >"${FAKE_REPO}/.env"
  chmod 600 "${FAKE_REPO}/.env"

  LOG_FILE="${TMP_DIR}/trivy-docker.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${LOG_FILE}"
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${VERIFICAR_SCRIPT}"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Secret scan clean"* ]]

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${AUDITAR_SCRIPT}" --offline
  [ "$status" -eq 0 ]
  [[ "$output" == *"PASSED"* ]]
  grep -Fq -- '--network none' "${LOG_FILE}"
  grep -Fq -- '--cap-drop=ALL' "${LOG_FILE}"
}
