#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Clean-room Rule Zero Docker smoke test for the published npmjs package:
#   @sinfallas/mcp-mikrotik-rest
# Mounts ZERO repository files or node_modules in registry mode — verifies an end-user machine
# installing and launching directly from registry.npmjs.org via npx.
# Supports SMOKE_LOCAL_TGZ=<path> for offline pre-publish & BATS validation against a packed .tgz.
#
# Usage:
#   ./scripts/smoke-npmjs-install.sh            # tests @latest
#   ./scripts/smoke-npmjs-install.sh 3.1.0      # tests @3.1.0

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unexpected extra arguments: $*" >&2
  echo "Use --help to see supported options." >&2
  exit 1
fi

case "${1:-}" in
  -h | --help)
    cat <<'EOF'
Usage: ./scripts/smoke-npmjs-install.sh [VERSION_OR_TAG]

Runs a clean-room non-root ephemeral Docker smoke test against registry.npmjs.org
for @sinfallas/mcp-mikrotik-rest (zero local files mounted).
Set SMOKE_LOCAL_TGZ=/path/to/pkg.tgz to execute the same Node handshake runner
against a local packed tarball offline.

Arguments:
  VERSION_OR_TAG   npm dist-tag or SemVer version (default: latest)

Options:
  -h, --help       Show this help message and exit 0
EOF
    exit 0
    ;;
  -*)
    echo "Unknown option: $1" >&2
    echo "Use --help to see supported options." >&2
    exit 1
    ;;
esac

PKG_TAG="${1:-latest}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

# shellcheck disable=SC2016
SMOKE_RUNNER_JS='
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const localTgz = process.env.SMOKE_LOCAL_TGZ || "";
const localNodeModules = process.env.SMOKE_LOCAL_NODE_MODULES || "";
const pkg = `@sinfallas/mcp-mikrotik-rest@${process.env.PKG_TAG || "latest"}`;
const dummySecret = "SmokeOnlyDummyPass!987654";

let cliBin = "npx";
let cliPrefixArgs = ["--yes", pkg];
let tempStageDir = "";

if (localTgz) {
  tempStageDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-smoke-tgz-"));
  execFileSync("tar", ["-xzf", localTgz, "-C", tempStageDir], { stdio: "ignore" });
  const extractedPkgDir = path.join(tempStageDir, "package");
  if (localNodeModules && !fs.existsSync(path.join(extractedPkgDir, "node_modules"))) {
    fs.symlinkSync(localNodeModules, path.join(extractedPkgDir, "node_modules"));
  }
  cliBin = process.execPath;
  cliPrefixArgs = [path.join(extractedPkgDir, "dist", "cli.js")];
}

function runCli(args) {
  return execFileSync(cliBin, [...cliPrefixArgs, ...args], {
    encoding: "utf8",
    timeout: 60_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function checkStdioMode(label, extraArgs, envOverrides, expectedTools, expectedPrompts, expectedResources) {
  return new Promise((resolve, reject) => {
    const env = {
      ...process.env,
      MIKROTIK_HOST: "https://192.0.2.1",
      MIKROTIK_USERNAME: "mcp-ro",
      MIKROTIK_PASSWORD: dummySecret,
      MIKROTIK_TLS_FINGERPRINT_SHA256: "0".repeat(64),
      ...envOverrides,
    };
    const child = spawn(cliBin, [...cliPrefixArgs, "serve", "--stdio", ...extraArgs], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdoutBuf = "";
    let stderrBuf = "";
    const responses = new Map();
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${label}: timed out waiting for JSON-RPC responses`));
    }, 60_000);

    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk.toString("utf8");
      const lines = stdoutBuf.split("\n");
      stdoutBuf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          clearTimeout(timer);
          child.kill("SIGKILL");
          reject(new Error(`${label}: non-JSON stdout line: ${line.slice(0, 120)}`));
          return;
        }
        if (msg.id !== undefined) responses.set(msg.id, msg);
        if (msg.id === 1) {
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "prompts/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 4, method: "resources/list", params: {} }) + "\n");
          child.stdin.write(JSON.stringify({
            jsonrpc: "2.0",
            id: 5,
            method: "tools/call",
            params: { name: "mikrotik_search_docs", arguments: { query: "BGP", max_results: 2 } },
          }) + "\n");
        }
        if (responses.has(2) && responses.has(3) && responses.has(4) && responses.has(5)) {
          clearTimeout(timer);
          child.stdin.end();
          child.kill("SIGTERM");
          const tools = responses.get(2)?.result?.tools ?? [];
          const prompts = responses.get(3)?.result?.prompts ?? [];
          const resources = responses.get(4)?.result?.resources ?? [];
          const docsCall = responses.get(5)?.result;
          const allText = JSON.stringify([...responses.values()]) + stderrBuf;
          if (allText.includes(dummySecret)) {
            reject(new Error(`${label}: secret leaked in stdout/stderr`));
            return;
          }
          if (tools.length !== expectedTools) {
            reject(new Error(`${label}: expected ${expectedTools} tools, got ${tools.length}`));
            return;
          }
          if (prompts.length !== expectedPrompts || resources.length !== expectedResources) {
            reject(new Error(`${label}: expected ${expectedPrompts} prompts & ${expectedResources} resources, got ${prompts.length}/${resources.length}`));
            return;
          }
          if (!docsCall || docsCall.isError || !Array.isArray(docsCall.content) || docsCall.content.length === 0) {
            reject(new Error(`${label}: tools/call mikrotik_search_docs failed`));
            return;
          }
          resolve({ tools: tools.length, prompts: prompts.length, resources: resources.length, docs_ok: true });
        }
      }
    });
    child.stderr.on("data", (c) => { stderrBuf += c.toString("utf8"); });
    child.on("error", (err) => { clearTimeout(timer); reject(err); });
    child.stdin.write(JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "npmjs-smoke", version: "3.1.0" } },
    }) + "\n");
  });
}

(async () => {
  try {
    const version = runCli(["--version"]).trim();
    if (!/^\d+\.\d+\.\d+/.test(version)) {
      throw new Error(`Unexpected --version output: ${version}`);
    }
    console.log("PASS [npmjs] --version:", version);

    const help = runCli(["--help"]);
    for (const cmd of ["serve", "doctor", "mcp-config", "install-skill", "export-compliance"]) {
      if (!help.includes(cmd)) throw new Error(`--help missing subcommand: ${cmd}`);
    }
    console.log("PASS [npmjs] --help subcommands verified (including export-compliance)");

    const exportHelp = runCli(["export-compliance", "--help"]);
    if (!exportHelp.includes("sarif") || !exportHelp.includes("rosgrid-bundle")) {
      throw new Error(`Unexpected export-compliance --help output: ${exportHelp}`);
    }
    console.log("PASS [npmjs] export-compliance --help verified");

    const rawCfg = runCli(["mcp-config", "--client", "antigravity", "--print"]);
    const jsonStart = rawCfg.indexOf("{");
    const antigravityCfg = JSON.parse(jsonStart >= 0 ? rawCfg.slice(jsonStart) : rawCfg);
    const entry = antigravityCfg?.mcpServers?.["mikrotik-rest"];
    if (!entry || !Array.isArray(entry.args) || !entry.args.some((a) => String(a).startsWith("@sinfallas/mcp-mikrotik-rest"))) {
      throw new Error(`Invalid mcp-config output: ${JSON.stringify(antigravityCfg)}`);
    }
    console.log("PASS [npmjs] mcp-config --client antigravity --print verified");

    const skillDry = runCli(["install-skill", "--target", "antigravity", "--dry-run"]);
    if (!skillDry.includes("mikrotik-noc-operator")) {
      throw new Error(`Unexpected install-skill --dry-run output: ${skillDry}`);
    }
    console.log("PASS [npmjs] install-skill --target antigravity --dry-run verified");

    const ro = await checkStdioMode("stdio-ro", ["--read-only"], { MIKROTIK_ENABLE_MUTATIONS: "false" }, 26, 9, 5);
    console.log("PASS [npmjs] stdio read-only MCP handshake + tools/call:", JSON.stringify(ro));

    const rw = await checkStdioMode("stdio-rw", [], { MIKROTIK_ENABLE_MUTATIONS: "true" }, 30, 10, 6);
    console.log("PASS [npmjs] stdio mutations-enabled MCP handshake + tools/call:", JSON.stringify(rw));

    console.log("\n✅ CLEAN-ROOM NPMJS SMOKE TEST PASSED");
  } finally {
    if (tempStageDir) {
      fs.rmSync(tempStageDir, { recursive: true, force: true });
    }
  }
})().catch((err) => {
  console.error("FAIL [npmjs]:", err.message);
  process.exit(1);
});
'

if [ -n "${SMOKE_LOCAL_TGZ:-}" ] && [ "${SMOKE_NO_DOCKER:-0}" = "1" ]; then
  echo "▶ Running offline local tarball smoke test against ${SMOKE_LOCAL_TGZ}..."
  PKG_TAG="${PKG_TAG}" \
    SMOKE_LOCAL_TGZ="${SMOKE_LOCAL_TGZ}" \
    SMOKE_LOCAL_NODE_MODULES="${SMOKE_LOCAL_NODE_MODULES:-}" \
    node -e "${SMOKE_RUNNER_JS}"
  exit 0
fi

DOCKER_EXTRA_ARGS=()
if [ -n "${SMOKE_LOCAL_TGZ:-}" ]; then
  echo "▶ Running offline Docker smoke test against local tarball ${SMOKE_LOCAL_TGZ}..."
  DOCKER_EXTRA_ARGS+=(
    --network none
    -v "${SMOKE_LOCAL_TGZ}:/tmp/local-pkg.tgz:ro"
    -e "SMOKE_LOCAL_TGZ=/tmp/local-pkg.tgz"
  )
  if [ -n "${SMOKE_LOCAL_NODE_MODULES:-}" ]; then
    DOCKER_EXTRA_ARGS+=(
      -v "${SMOKE_LOCAL_NODE_MODULES}:/tmp/local-nm:ro"
      -e "SMOKE_LOCAL_NODE_MODULES=/tmp/local-nm"
    )
  fi
else
  echo "▶ Running clean-room npmjs install smoke test for @sinfallas/mcp-mikrotik-rest@${PKG_TAG}..."
fi

docker run --rm --restart=no \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e NPM_CONFIG_CACHE=/tmp/.npm \
  -e PKG_TAG="${PKG_TAG}" \
  ${DOCKER_EXTRA_ARGS[@]+"${DOCKER_EXTRA_ARGS[@]}"} \
  -w /tmp \
  "${NODE_IMAGE}" \
  node -e "${SMOKE_RUNNER_JS}"
