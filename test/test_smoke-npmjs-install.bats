#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/smoke-npmjs-install.sh"
  TMP_DIR="$(mktemp -d)"
  FAKE_BIN="${TMP_DIR}/bin"
  mkdir -p "${FAKE_BIN}"
}

teardown() {
  rm -rf "${TMP_DIR}"
}

@test "smoke-npmjs-install.sh --help exits 0 and prints usage without invoking docker" {
  run bash "${SCRIPT}" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage:"* ]]
  [[ "$output" == *"registry.npmjs.org"* ]]
}

@test "smoke-npmjs-install.sh rejects unknown flags with exit 1" {
  run bash "${SCRIPT}" --bogus-flag
  [ "$status" -eq 1 ]
  [[ "$output" == *"Unknown option"* ]]
}

@test "smoke-npmjs-install.sh invokes pinned Node 26 non-root Docker with PKG_TAG 1.3.0, export-compliance, and 24/29 MCP tools" {
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@"
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" bash "${SCRIPT}" 1.3.0
  [ "$status" -eq 0 ]
  [[ "$output" == *"--cap-drop=ALL"* ]]
  [[ "$output" == *"no-new-privileges:true"* ]]
  [[ "$output" == *"sinfallas/base-node-ionic:26@sha256:"* ]]
  [[ "$output" == *"PKG_TAG=1.3.0"* ]]
  [[ "$output" == *"2025-03-26"* ]]
  [[ "$output" == *"mikrotik_search_docs"* ]]
  [[ "$output" == *"export-compliance"* ]]
  [[ "$output" == *"resources.length !== 5"* ]]
  [[ "$output" == *"}, 24)"* ]]
  [[ "$output" == *"}, 29)"* ]]
}
