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

@test "publicar-mcp.sh validates live repository package.json and server.json at current version" {
  run bash -c "
    source <(sed -n '/^read_json_string_field()/,/^}/p' '${SCRIPT}')
    pkg_ver=\$(read_json_string_field version '${REPO_ROOT}/package.json')
    srv_ver=\$(read_json_string_field version '${REPO_ROOT}/server.json')
    printf '%s|%s' \"\$pkg_ver\" \"\$srv_ver\"
  "
  [ "$status" -eq 0 ]
  EXPECTED_VER="$(node -e "console.log(JSON.parse(require('node:fs').readFileSync('${REPO_ROOT}/package.json','utf8')).version)")"
  [ "$output" = "${EXPECTED_VER}|${EXPECTED_VER}" ]
}

@test "publicar-mcp.sh fails with exit 1 on CALM 6th manifest version drift" {
  FAKE_REPO="${TMP_DIR}/calm-drift"
  mkdir -p "${FAKE_REPO}/.claude-plugin" "${FAKE_REPO}/architecture"
  cat >"${FAKE_REPO}/package.json" <<'EOF'
{"name":"@sinfallas/mcp-mikrotik-rest","version":"1.4.0","mcpName":"io.github.tecno-consultores/mcp-mikrotik-rest"}
EOF
  cat >"${FAKE_REPO}/server.json" <<'EOF'
{"name":"io.github.tecno-consultores/mcp-mikrotik-rest","version":"1.4.0","packages":[{"registryType":"npm","version":"1.4.0"}]}
EOF
  cat >"${FAKE_REPO}/.claude-plugin/plugin.json" <<'EOF'
{"version":"1.4.0"}
EOF
  cat >"${FAKE_REPO}/.claude-plugin/marketplace.json" <<'EOF'
{"plugins":[{"version":"1.4.0"}]}
EOF
  cat >"${FAKE_REPO}/gemini-extension.json" <<'EOF'
{"version":"1.4.0"}
EOF
  cat >"${FAKE_REPO}/architecture/mcp-mikrotik-rest.calm.json" <<'EOF'
{"metadata":[{"qa-11x":{"version":"1.3.0"}}]}
EOF
  # Fake docker runs node directly inside FAKE_REPO
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "node" ]]; then
    shift
    cd "${FAKE_REPO}" && exec node "\$@"
  fi
  shift
done
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"calm.json"* ]]
}

@test "publicar-mcp.sh exits 1 when npmjs CDN propagation does not converge after VERIFY_ATTEMPTS" {
  FAKE_REPO="${TMP_DIR}/cdn-fail"
  mkdir -p "${FAKE_REPO}/.claude-plugin" "${FAKE_REPO}/architecture" "${FAKE_REPO}/dist" "${FAKE_REPO}/src"
  touch "${FAKE_REPO}/dist/cli.js"
  cat >"${FAKE_REPO}/package.json" <<'EOF'
{"name":"@sinfallas/mcp-mikrotik-rest","version":"1.4.0","mcpName":"io.github.tecno-consultores/mcp-mikrotik-rest"}
EOF
  cat >"${FAKE_REPO}/server.json" <<'EOF'
{"name":"io.github.tecno-consultores/mcp-mikrotik-rest","version":"1.4.0","packages":[{"registryType":"npm","version":"1.4.0"}]}
EOF
  cat >"${FAKE_REPO}/.claude-plugin/plugin.json" <<'EOF'
{"version":"1.4.0"}
EOF
  cat >"${FAKE_REPO}/.claude-plugin/marketplace.json" <<'EOF'
{"plugins":[{"version":"1.4.0"}]}
EOF
  cat >"${FAKE_REPO}/gemini-extension.json" <<'EOF'
{"version":"1.4.0"}
EOF
  cat >"${FAKE_REPO}/architecture/mcp-mikrotik-rest.calm.json" <<'EOF'
{"metadata":[{"qa-11x":{"version":"1.4.0"}}]}
EOF
  printf '## [1.4.0]\n' >"${FAKE_REPO}/CHANGELOG.md"
  printf '## [1.4.0]\n' >"${FAKE_REPO}/CHANGELOG.es.md"

  POLL_COUNT_FILE="${TMP_DIR}/poll.count"
  echo 0 >"${POLL_COUNT_FILE}"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
ARGS="\$*"
if [[ "\$ARGS" == *"pnpm view"* ]]; then
  c=\$(cat "${POLL_COUNT_FILE}")
  echo \$((c + 1)) >"${POLL_COUNT_FILE}"
  echo "1.3.0"
  exit 0
fi
if [[ "\$ARGS" == *"pnpm pack --dry-run"* ]]; then
  echo "total files: 5"
  exit 0
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" \
    MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" \
    NPM_TOKEN="npm_fake_live_token_0123456789abcdef" \
    MCP_VERIFY_DELAY=0 \
    MCP_VERIFY_ATTEMPTS=6 \
    bash "${SCRIPT}" --skip-tests
  [ "$status" -eq 1 ]
  [[ "$output" == *"CDN propagation"* ]] || [[ "$output" == *"did not converge"* ]]
  # 1 pre-publish check + 6 propagation polls = 7 pnpm view calls
  [ "$(cat "${POLL_COUNT_FILE}")" -ge 6 ]
}

@test "publicar-mcp.sh rejects symlinked .env and non-HTTPS NPM_REGISTRY" {
  FAKE_REPO="${TMP_DIR}/sec-repo"
  mkdir -p "${FAKE_REPO}"
  cat >"${FAKE_REPO}/package.json" <<'EOF'
{"name":"@sinfallas/mcp-mikrotik-rest","version":"1.4.0","mcpName":"io.github.tecno-consultores/mcp-mikrotik-rest"}
EOF
  printf 'NPM_TOKEN=npm_fake\n' >"${TMP_DIR}/real-secret.env"
  ln -s "${TMP_DIR}/real-secret.env" "${FAKE_REPO}/.env"

  run env MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"must not be a symlink"* ]]

  rm -f "${FAKE_REPO}/.env"
  run env MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" NPM_REGISTRY="http://insecure.example/" bash "${SCRIPT}" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"NPM_REGISTRY must use https://"* ]]
}

setup_valid_publish_fixture() {
  local dir="$1"
  mkdir -p "${dir}/.claude-plugin" "${dir}/architecture" "${dir}/dist" "${dir}/src"
  touch "${dir}/dist/cli.js"
  cat >"${dir}/package.json" <<'EOF'
{"name":"@sinfallas/mcp-mikrotik-rest","version":"3.0.0","mcpName":"io.github.tecno-consultores/mcp-mikrotik-rest"}
EOF
  cat >"${dir}/server.json" <<'EOF'
{"name":"io.github.tecno-consultores/mcp-mikrotik-rest","version":"3.0.0","packages":[{"registryType":"npm","version":"3.0.0"}]}
EOF
  cat >"${dir}/.claude-plugin/plugin.json" <<'EOF'
{"version":"3.0.0"}
EOF
  cat >"${dir}/.claude-plugin/marketplace.json" <<'EOF'
{"plugins":[{"version":"3.0.0"}]}
EOF
  cat >"${dir}/gemini-extension.json" <<'EOF'
{"version":"3.0.0"}
EOF
  cat >"${dir}/architecture/mcp-mikrotik-rest.calm.json" <<'EOF'
{"metadata":[{"qa-11x":{"version":"3.0.0"}}]}
EOF
  printf '## [3.0.0]\n' >"${dir}/CHANGELOG.md"
  printf '## [3.0.0]\n' >"${dir}/CHANGELOG.es.md"
}

@test "publicar-mcp.sh blocks missing CHANGELOG entry, dirty git working tree, forbidden tarball files, and REMOTE_EXISTS" {
  FAKE_REPO="${TMP_DIR}/pub-checks"
  setup_valid_publish_fixture "${FAKE_REPO}"
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  # 1. Missing CHANGELOG entry
  printf '## [2.0.0]\n' >"${FAKE_REPO}/CHANGELOG.md"
  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"CHANGELOG.md does not contain an entry"* ]]
  printf '## [3.0.0]\n' >"${FAKE_REPO}/CHANGELOG.md"

  # 2. Dirty git working tree blocks live publish
  git -C "${FAKE_REPO}" init -q
  git -C "${FAKE_REPO}" config user.email "qa@example.invalid"
  git -C "${FAKE_REPO}" config user.name "QA Bot"
  git -C "${FAKE_REPO}" add .
  git -C "${FAKE_REPO}" commit -q -m "init"
  printf 'dirty\n' >"${FAKE_REPO}/dirty.txt"
  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" NPM_TOKEN="npm_fake_live_token_0123456789abcdef" bash "${SCRIPT}" --skip-tests
  [ "$status" -eq 1 ]
  [[ "$output" == *"uncommitted changes"* ]]
  rm -f "${FAKE_REPO}/dirty.txt"

  # 3. Forbidden files in pack --dry-run (src/ or *.map)
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"pack --dry-run"* ]]; then
  echo "dist/cli.js.map"
  exit 0
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"
  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}" --dry-run --skip-tests
  [ "$status" -eq 1 ]
  [[ "$output" == *"Forbidden files"* ]]

  # 4. REMOTE_EXISTS blocks republishing an already-live version
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"pack --dry-run"* ]]; then
  echo "dist/cli.js"
  exit 0
fi
if [[ "$*" == *"view"* ]]; then
  echo "3.0.0"
  exit 0
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"
  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" NPM_TOKEN="npm_fake_live_token_0123456789abcdef" bash "${SCRIPT}" --skip-tests
  [ "$status" -eq 1 ]
  [[ "$output" == *"already published"* ]]
}

@test "publicar-mcp.sh --dry-run --registry validates server.json parity and runs mcp-publisher validation" {
  FAKE_REPO="${TMP_DIR}/pub-reg"
  setup_valid_publish_fixture "${FAKE_REPO}"
  LOG_FILE="${TMP_DIR}/reg.log"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${LOG_FILE}"
if [[ "\$*" == *"pack --dry-run"* ]]; then
  echo "dist/cli.js"
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" MCP_MIKROTIK_REPO_ROOT="${FAKE_REPO}" bash "${SCRIPT}" --dry-run --skip-tests --registry
  [ "$status" -eq 0 ]
  [[ "$output" == *"DRY-RUN PASSED"* ]]
  grep -Fq 'mcp-publisher validate' "${LOG_FILE}"
}

@test "publicar-mcp.sh pre-publish .tgz smoke enforces set -eu, avoids host glob breakout, and executes fail-closed checks" {
  FAKE_REPO="${TMP_DIR}/pub-pack-smoke"
  setup_valid_publish_fixture "${FAKE_REPO}"
  touch "${FAKE_REPO}/decoy-host.tgz"
  PACK_SH_FILE="${TMP_DIR}/pub-pack-sh.txt"
  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == *"pack --dry-run"* ]]; then
  echo "dist/cli.js"
  exit 0
fi
while [[ \$# -gt 0 ]]; do
  if [[ "\$1" == "-c" && \$# -ge 2 && "\$2" == *"pnpm pack --pack-destination"* ]]; then
    printf '%s\n' "\$2" > "${PACK_SH_FILE}"
  fi
  shift
done
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run bash -c 'cd "$1" && PATH="$2" MCP_MIKROTIK_REPO_ROOT="$1" bash "$3" --dry-run --skip-tests' _ \
    "${FAKE_REPO}" "${FAKE_BIN}:${PATH}" "${SCRIPT}"
  [ "$status" -eq 0 ]
  [ -f "${PACK_SH_FILE}" ]
  grep -Fq 'set -eu' "${PACK_SH_FILE}"
  grep -Fq -- '-name "*.tgz"' "${PACK_SH_FILE}"
  grep -Eq '^[[:space:]]*test -n "\$TGZ_PATH"[[:space:]]*$' "${PACK_SH_FILE}"
  grep -Eq '^[[:space:]]*test -n "\$SYM_VER"[[:space:]]*$' "${PACK_SH_FILE}"
  run grep -Fq 'decoy-host.tgz' "${PACK_SH_FILE}"
  [ "$status" -ne 0 ]

  # Execute the exact captured pre-publish [4/5] POSIX /bin/sh smoke script against fake pnpm/tar stubs
  PACK_WORK="${TMP_DIR}/pub-pack-work"
  PACK_BIN="${TMP_DIR}/pub-pack-bin"
  PACK_TMP_RECORD="${TMP_DIR}/pub-pack-tmp.txt"
  CLI_RAN_FILE="${TMP_DIR}/pub-cli-ran.txt"
  mkdir -p "${PACK_WORK}" "${PACK_BIN}"
  touch "${PACK_WORK}/decoy-host.tgz"

  cat >"${PACK_BIN}/pnpm" <<'EOF'
#!/usr/bin/env bash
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

  # Positive control: valid tarball passes and cleans up TMP_DIR
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "valid" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "$status" -eq 0 ]
  [ "$output" = "3.0.0" ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (a) Failing pnpm pack exits non-zero and cleans up temp dir via EXIT trap
  : >"${PACK_TMP_RECORD}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "fail-pack" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "$status" -ne 0 ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (b) Missing .tgz (test -n "$TGZ_PATH") exits non-zero despite decoy-host.tgz in cwd
  : >"${PACK_TMP_RECORD}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "empty-tgz" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "$status" -ne 0 ]
  [ -s "${PACK_TMP_RECORD}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (c1) Forbidden implementacion.md fails closed before CLI execution
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "forbidden-file" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "$status" -ne 0 ]
  [ ! -s "${CLI_RAN_FILE}" ]
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]

  # (c2) Empty --version (test -n "$SYM_VER") fails closed non-zero
  : >"${PACK_TMP_RECORD}"
  : >"${CLI_RAN_FILE}"
  run bash -c 'cd "$1" && env PACK_MODE="$2" PACK_TMP_RECORD="$3" CLI_RAN_FILE="$4" PATH="$5" /bin/sh "$6"' _ \
    "${PACK_WORK}" "empty-version" "${PACK_TMP_RECORD}" "${CLI_RAN_FILE}" "${PACK_BIN}:${PATH}" "${PACK_SH_FILE}"
  [ "$status" -ne 0 ]
  grep -Fq 'ran:--version' "${CLI_RAN_FILE}"
  [ ! -d "$(cat "${PACK_TMP_RECORD}")" ]
}
