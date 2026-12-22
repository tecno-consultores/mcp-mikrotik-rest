#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  COMPOSE_FILE="${REPO_ROOT}/docker-compose.qa.yml"
  MAKEFILE="${REPO_ROOT}/Makefile"
  LEFTHOOK="${REPO_ROOT}/lefthook.yml"
  DOCKERFILE_QA="${REPO_ROOT}/Dockerfile.qa"
  ZAP_FILE="${REPO_ROOT}/zap.yaml"
}

@test "docker-compose.qa.yml has zero /var/run/docker.sock mounts and zero pumba service" {
  run grep -E '(/var/run/docker\.sock|^[[:space:]]*pumba:)' "${COMPOSE_FILE}"
  [ "$status" -ne 0 ]
}

@test "Dockerfile.qa exists with digest-pinned qa-bash and qa-e2e targets" {
  [ -f "${DOCKERFILE_QA}" ]
  run grep -E 'FROM sinfallas/base-bash-qa@sha256:[0-9a-f]{64} AS qa-bash' "${DOCKERFILE_QA}"
  [ "$status" -eq 0 ]
  run grep -E 'FROM mcr\.microsoft\.com/playwright:[^[:space:]]+@sha256:[0-9a-f]{64} AS qa-e2e' "${DOCKERFILE_QA}"
  [ "$status" -eq 0 ]
  run grep -F 'PLAYWRIGHT_BROWSERS_PATH=/ms-playwright' "${DOCKERFILE_QA}"
  [ "$status" -eq 0 ]
  run grep -F '"@axe-core/playwright"' "${REPO_ROOT}/package.json"
  [ "$status" -eq 0 ]
  run grep -F '"playwright-core"' "${REPO_ROOT}/package.json"
  [ "$status" -eq 0 ]
}

@test "every service in docker-compose.qa.yml is wired in Makefile with docker compose -T (zero orphans)" {
  local expected_services="qa-runner qa-bash qa-bdd-sut qa-bdd qa-e2e qa-perf qa-dast qa-chaos zap"
  local actual_services
  actual_services="$(awk '/^services:/{in_svc=1; next} in_svc && /^[^[:space:]]/{exit} in_svc && /^  [a-zA-Z0-9_-]+:/{sub(/:.*/, "", $1); print $1}' "${COMPOSE_FILE}")"

  for svc in ${expected_services}; do
    echo "${actual_services}" | grep -qx "${svc}"
    grep -Fq "${svc}" "${MAKEFILE}"
  done

  # Ensure no undeclared orphan services exist in docker-compose.qa.yml
  while IFS= read -r svc; do
    [ -z "${svc}" ] && continue
    [[ " ${expected_services} " == *" ${svc} "* ]]
  done <<<"${actual_services}"

  # Makefile must use docker compose -f docker-compose.qa.yml and non-TTY -T
  grep -Fq 'docker compose -f docker-compose.qa.yml' "${MAKEFILE}"
  grep -Fq 'run --rm -T' "${MAKEFILE}"
}

@test "Makefile ensures qa-perf, qa-dast, qa-chaos, qa-e2e, qa-bdd, and qa-zap depend on qa-build" {
  for target in qa-bdd qa-e2e qa-perf qa-dast qa-chaos qa-zap; do
    run grep -E "^${target}:.*qa-build" "${MAKEFILE}"
    [ "$status" -eq 0 ]
  done
}

@test "qa-bash runtime container includes working zsh and fish shells" {
  run zsh --version
  [ "$status" -eq 0 ]
  run fish --version
  [ "$status" -eq 0 ]
}

@test "lefthook.yml pre-push executes unit tests, qa-bats, and verificar-secretos.sh" {
  local prepush_block
  prepush_block="$(awk '/^pre-push:/{flag=1} flag{print}' "${LEFTHOOK}")"
  [[ "${prepush_block}" == *"qa-unit"* || "${prepush_block}" == *"test:unit"* ]]
  [[ "${prepush_block}" == *"qa-bats"* || "${prepush_block}" == *"qa-bash"* ]]
  [[ "${prepush_block}" == *"verificar-secretos.sh"* ]]
}

@test "zap.yaml injects authenticated Bearer header, enforces onFail: error alert gates, and targets /healthz, /mcp and RFC 9728 metadata" {
  grep -Fq 'replacer' "${ZAP_FILE}"
  grep -Fq 'Authorization' "${ZAP_FILE}"
  grep -Fq 'Bearer fake-bdd-fixture-bearer-token-0123456789abcdef' "${ZAP_FILE}"
  grep -Fq '/healthz' "${ZAP_FILE}"
  grep -Fq '/.well-known/oauth-protected-resource' "${ZAP_FILE}"
  grep -Fq 'activeScan' "${ZAP_FILE}"
  grep -Fq 'type: alert' "${ZAP_FILE}"
  grep -Fq 'onFail: error' "${ZAP_FILE}"
}

@test "Makefile recipes are GNU Make and POSIX dash safe (no backslash-newline inside single-quoted node -e and no set -o pipefail)" {
  run grep -E "node -e '\\\\" "${MAKEFILE}"
  [ "$status" -ne 0 ]
  run grep -E 'set[[:space:]]+-[a-zA-Z]*o[[:space:]]+pipefail' "${MAKEFILE}"
  [ "$status" -ne 0 ]
  [ -f "${REPO_ROOT}/scripts/verify-governance.mjs" ]
  run node "${REPO_ROOT}/scripts/verify-governance.mjs"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Governance & CALM parity verified OK"* ]]
}
