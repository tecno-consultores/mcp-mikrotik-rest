#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
  CLI_DIST="${REPO_ROOT}/dist/cli.js"
  if [ ! -f "${CLI_DIST}" ]; then
    echo "ERROR: Built CLI artifact missing at ${CLI_DIST}. Run 'make qa-build' first." >&2
    return 1
  fi
  TEST_TMP="$(mktemp -d)"
  node "${CLI_DIST}" completion bash > "${TEST_TMP}/comp.bash"
  node "${CLI_DIST}" completion zsh > "${TEST_TMP}/comp.zsh"
  node "${CLI_DIST}" completion fish > "${TEST_TMP}/comp.fish"
}

teardown() {
  rm -rf "${TEST_TMP}"
}

@test "bash completion passes bash -n and provides subcommand-scoped flags and enum values" {
  run bash -n "${TEST_TMP}/comp.bash"
  [ "${status}" -eq 0 ]

  # serve --transport -> stdio http (not sarif or uninstall flags)
  run bash -c '
    source "'"${TEST_TMP}"'/comp.bash"
    COMP_WORDS=(mcp-mikrotik-rest serve --transport "")
    COMP_CWORD=3
    _mcp_mikrotik_rest_completions
    printf "%s\n" "${COMPREPLY[@]}"
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"stdio"* ]]
  [[ "${output}" == *"http"* ]]
  [[ "${output}" != *"sarif"* ]]

  # export-compliance --format -> sarif rosgrid-bundle
  run bash -c '
    source "'"${TEST_TMP}"'/comp.bash"
    COMP_WORDS=(mcp-mikrotik-rest export-compliance --format "")
    COMP_CWORD=3
    _mcp_mikrotik_rest_completions
    printf "%s\n" "${COMPREPLY[@]}"
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"sarif"* ]]
  [[ "${output}" == *"rosgrid-bundle"* ]]

  # doctor flags stay scoped to doctor (no --transport or --no-backup)
  run bash -c '
    source "'"${TEST_TMP}"'/comp.bash"
    COMP_WORDS=(mcp-mikrotik-rest doctor "--")
    COMP_CWORD=2
    _mcp_mikrotik_rest_completions
    printf "%s\n" "${COMPREPLY[@]}"
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--strict"* ]]
  [[ "${output}" == *"--offline"* ]]
  [[ "${output}" != *"--transport"* ]]
  [[ "${output}" != *"--no-backup"* ]]

  # Alias print-config resolves to mcp-config --client and --approval-mode values
  run bash -c '
    source "'"${TEST_TMP}"'/comp.bash"
    COMP_WORDS=(mcp-mikrotik-rest print-config --client "")
    COMP_CWORD=3
    _mcp_mikrotik_rest_completions
    printf "%s\n" "${COMPREPLY[@]}"
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"antigravity"* ]]
  [[ "${output}" == *"vscode"* ]]

  run bash -c '
    source "'"${TEST_TMP}"'/comp.bash"
    COMP_WORDS=(mcp-mikrotik-rest mcp-config --approval-mode "")
    COMP_CWORD=3
    _mcp_mikrotik_rest_completions
    printf "%s\n" "${COMPREPLY[@]}"
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"auto"* ]]
  [[ "${output}" == *"code-only"* ]]
  [[ "${output}" == *"elicitation-required"* ]]
}

@test "zsh completion passes zsh -n and exposes subcommand-scoped _arguments with enum values" {
  run zsh -n "${TEST_TMP}/comp.zsh"
  [ "${status}" -eq 0 ]

  # Verify real zsh executes _mcp_mikrotik_rest with mocked _arguments capturing scoped specs
  run zsh -c '
    source "'"${TEST_TMP}"'/comp.zsh"
    _describe() { printf "DESCRIBE:%s\n" "$1"; }
    _values() { printf "VALUES:%s\n" "$*"; }
    _arguments() { printf "ARGS:%s\n" "$*"; }

    words=(mcp-mikrotik-rest serve --transport "")
    CURRENT=4
    _mcp_mikrotik_rest

    words=(mcp-mikrotik-rest export-compliance --format "")
    CURRENT=4
    _mcp_mikrotik_rest

    words=(mcp-mikrotik-rest print-config --client "")
    CURRENT=4
    _mcp_mikrotik_rest

    words=(mcp-mikrotik-rest --read-only "")
    CURRENT=3
    _mcp_mikrotik_rest
  '
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"(stdio http)"* ]]
  [[ "${output}" == *"(sarif rosgrid-bundle)"* ]]
  [[ "${output}" == *"antigravity"* ]]
  [[ "${output}" == *"--read-only[Force read-only mode]"* ]]
  [[ "${output}" == *"--stdio[Start MCP server over stdio]"* ]]
}

@test "fish completion passes fish -n and resolves live subcommand-scoped flag and enum completions" {
  run fish -n "${TEST_TMP}/comp.fish"
  [ "${status}" -eq 0 ]

  run fish -c "source '${TEST_TMP}/comp.fish'; complete -C 'mcp-mikrotik-rest serve --transport '"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"stdio"* ]]
  [[ "${output}" == *"http"* ]]

  run fish -c "source '${TEST_TMP}/comp.fish'; complete -C 'mcp-mikrotik-rest export-compliance --format '"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"sarif"* ]]
  [[ "${output}" == *"rosgrid-bundle"* ]]

  run fish -c "source '${TEST_TMP}/comp.fish'; complete -C 'mcp-mikrotik-rest doctor --'"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--strict"* ]]
  [[ "${output}" != *"--transport"* ]]

  run fish -c "source '${TEST_TMP}/comp.fish'; complete -C 'mcp-mikrotik-rest print-config --client '"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"antigravity"* ]]

  run fish -c "source '${TEST_TMP}/comp.fish'; complete -C 'mcp-mikrotik-rest mcp-config --approval-mode '"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"code-only"* ]]
  [[ "${output}" == *"elicitation-required"* ]]
}
