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

@test "smoke-npmjs-install.sh invokes pinned Node 26 non-root Docker with v2.0.0 counts (25/5/9 RO & 29/6/10 RW)" {
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@"
EOF
  chmod +x "${FAKE_BIN}/docker"

  run env PATH="${FAKE_BIN}:${PATH}" bash "${SCRIPT}" 2.0.0
  [ "$status" -eq 0 ]
  [[ "$output" == *"--cap-drop=ALL"* ]]
  [[ "$output" == *"no-new-privileges:true"* ]]
  [[ "$output" == *"sinfallas/base-node-ionic:26@sha256:"* ]]
  [[ "$output" == *"PKG_TAG=2.0.0"* ]]
  [[ "$output" == *"2025-03-26"* ]]
  [[ "$output" == *"mikrotik_search_docs"* ]]
  [[ "$output" == *"export-compliance"* ]]
  [[ "$output" == *"25, 9, 5"* ]]
  [[ "$output" == *"29, 10, 6"* ]]
}

@test "smoke-npmjs-install.sh SMOKE_LOCAL_TGZ executes real Node stdio MCP handshake (25/5/9 RO & 29/6/10 RW) against packed tarball" {
  PKG_STAGE="${TMP_DIR}/stage/package"
  mkdir -p "${PKG_STAGE}"
  cp -a "${REPO_ROOT}/package.json" "${REPO_ROOT}/dist" "${REPO_ROOT}/assets" "${PKG_STAGE}/"
  LOCAL_TGZ="${TMP_DIR}/mcp-mikrotik-rest-local.tgz"
  tar -czf "${LOCAL_TGZ}" -C "${TMP_DIR}/stage" package

  run env \
    SMOKE_LOCAL_TGZ="${LOCAL_TGZ}" \
    SMOKE_LOCAL_NODE_MODULES="${REPO_ROOT}/node_modules" \
    SMOKE_NO_DOCKER=1 \
    bash "${SCRIPT}"
  [ "$status" -eq 0 ]
  [[ "$output" == *"PASS [npmjs] --version:"* ]]
  [[ "$output" == *"stdio-ro"* ]] || [[ "$output" == *'"tools":25,"prompts":9,"resources":5'* ]]
  [[ "$output" == *'"tools":29,"prompts":10,"resources":6'* ]]
  [[ "$output" == *"CLEAN-ROOM NPMJS SMOKE TEST PASSED"* ]]
}
