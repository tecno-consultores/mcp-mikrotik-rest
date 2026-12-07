#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/publicar-mcp.sh"
  TMP_DIR="$(mktemp -d)"
  FAKE_BIN="${TMP_DIR}/bin"
  mkdir -p "${FAKE_BIN}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "publicar-mcp.sh --help exits 0 and documents options" {
  run bash "${SCRIPT}" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"--dry-run"* ]]
  [[ "$output" == *"--registry"* ]]
  [[ "$output" == *"--otp"* ]]
}

@test "publicar-mcp.sh rejects unknown flags with exit 1" {
  run bash "${SCRIPT}" --nonexistent-flag
  [ "$status" -eq 1 ]
  [[ "$output" == *"Unknown option"* ]]
}

@test "publicar-mcp.sh rejects --otp without value" {
  run bash "${SCRIPT}" --otp
  [ "$status" -eq 1 ]
  [[ "$output" == *"--otp requires"* ]]
}

@test "publicar-mcp.sh fails cleanly when package.json is missing" {
  run env MCP_MIKROTIK_REPO_ROOT="${TMP_DIR}" bash "${SCRIPT}" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"package.json not found"* ]]
}

@test "publicar-mcp.sh preserves # inside unquoted .env tokens and rejects placeholder NPM_TOKEN" {
  FAKE_REPO="${TMP_DIR}/repo"
  mkdir -p "${FAKE_REPO}"
  cat >"${FAKE_REPO}/package.json" <<'EOF'
{
  "name": "@sinfallas/mcp-mikrotik-rest",
  "version": "1.3.0",
  "mcpName": "io.github.tecno-consultores/mcp-mikrotik-rest"
}
EOF
  cat >"${FAKE_REPO}/.env" <<'EOF'
NPM_TOKEN=npm_YOUR_TOKEN_HERE # trailing comment
EOF
  chmod 644 "${FAKE_REPO}/.env"

  run env -u NPM_TOKEN MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}"
  [ "$status" -eq 1 ]
  [[ "$output" == *"NPM_TOKEN is missing or still set to a placeholder"* ]]
  # Verify .env was tightened to 600 automatically
  PERMS="$(stat -c "%a" "${FAKE_REPO}/.env")"
  [ "${PERMS}" = "600" ]
}

@test "publicar-mcp.sh preserves # characters in passwords/tokens without truncating before space" {
  # Extract read_dotenv_value and verify directly in isolated subshell
  ENV_TEST="${TMP_DIR}/dot.env"
  printf 'CUSTOM_TOK=abc#def#123 # inline comment\nQUOTED_TOK="x#y#z"\n' >"${ENV_TEST}"
  run bash -c "
    source <(sed -n '/^read_dotenv_value()/,/^}/p' '${SCRIPT}')
    val1=\$(read_dotenv_value CUSTOM_TOK '${ENV_TEST}')
    val2=\$(read_dotenv_value QUOTED_TOK '${ENV_TEST}')
    printf '%s|%s' \"\$val1\" \"\$val2\"
  "
  [ "$status" -eq 0 ]
  [ "$output" = "abc#def#123|x#y#z" ]
}

@test "publicar-mcp.sh read_json_string_field prefers top-level version over nested version" {
  JSON_TEST="${TMP_DIR}/nested.json"
  cat >"${JSON_TEST}" <<'EOF'
{
  "packages": [{ "version": "0.0.1-nested" }, { "registryType": "oci", "version": "0.0.2-oci" }],
  "version": "1.3.0"
}
EOF
  run bash -c "
    source <(sed -n '/^read_json_string_field()/,/^}/p' '${SCRIPT}')
    read_json_string_field version '${JSON_TEST}'
  "
  [ "$status" -eq 0 ]
  [ "$output" = "1.3.0" ]
}

@test "publicar-mcp.sh validates live repository package.json and server.json at 1.3.0" {
  run bash -c "
    source <(sed -n '/^read_json_string_field()/,/^}/p' '${SCRIPT}')
    pkg_ver=\$(read_json_string_field version '${REPO_ROOT}/package.json')
    srv_ver=\$(read_json_string_field version '${REPO_ROOT}/server.json')
    printf '%s|%s' \"\$pkg_ver\" \"\$srv_ver\"
  "
  [ "$status" -eq 0 ]
  [ "$output" = "1.3.0|1.3.0" ]
}
