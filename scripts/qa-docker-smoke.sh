#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Shared Production Dockerfile Smoke & Real-World Integration Test (REQ-313).
# Verifies:
#   1. Non-root UID 10001 + --read-only + --cap-drop=ALL + --version parity
#   2. Default stdio CMD JSON-RPC initialize/tools/list handshake + Dockerfile HEALTHCHECK (stdio branch)
#   3. Real HTTPS call from pruned production image to TLS-pinned mock RouterOS on internal Docker network
#      + 401 unauth + 200 mikrotik_get_router_health + Dockerfile HEALTHCHECK (HTTP branch)

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unexpected extra arguments: $*" >&2
  exit 1
fi

case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/qa-docker-smoke.sh [--help]"
    echo "Builds Dockerfile and runs non-root UID 10001 stdio, HTTP, HEALTHCHECK, and internal HTTPS mock smoke tests."
    exit 0
    ;;
  *)
    echo "ERROR: Unknown option: $1" >&2
    exit 1
    ;;
esac

ROOT_DIR="${MCP_MIKROTIK_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "${ROOT_DIR}"

NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
export QA_UID QA_GID

NET_NAME="mcp-mikrotik-smoke-net-$$"
MOCK_CID=""
HTTP_CID=""
STDIO_CID=""
TMP_DIR=""

cleanup() {
  for cid in "${HTTP_CID}" "${STDIO_CID}" "${MOCK_CID}"; do
    if [ -n "${cid}" ]; then
      docker rm -f "${cid}" >/dev/null 2>&1 || true
    fi
  done
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
}

trap 'cleanup' EXIT

echo "[Docker Smoke 1/4] Building production image & verifying UID 10001 + --version..."
docker build -t mcp-mikrotik-rest:qa-smoke .
EXPECTED_VER="$(docker compose -f docker-compose.qa.yml run --rm -T qa-runner node -p 'require("./package.json").version' | tr -d '\r\n')"
docker run --rm --restart=no --network none --read-only \
  --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  mcp-mikrotik-rest:qa-smoke --version | grep -Fx "${EXPECTED_VER}"
docker run --rm --restart=no --network none --read-only \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  --entrypoint sh mcp-mikrotik-rest:qa-smoke -c 'test "$(id -u)" = "10001"'

HC_SCRIPT="$(docker inspect --format '{{index .Config.Healthcheck.Test 3}}' mcp-mikrotik-rest:qa-smoke)"
if [ -z "${HC_SCRIPT}" ]; then
  echo "ERROR: Could not extract Dockerfile HEALTHCHECK script from mcp-mikrotik-rest:qa-smoke" >&2
  exit 1
fi

echo "[Docker Smoke 2/4] Verifying default stdio CMD JSON-RPC handshake + stdio HEALTHCHECK..."
STDIO_OUT="$(printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"docker-smoke","version":"1.0.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | \
  docker run -i --rm --restart=no --network none --read-only \
    --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -e MIKROTIK_HOST="https://192.0.2.1" \
    -e MIKROTIK_USERNAME="mcp-ro" \
    -e MIKROTIK_PASSWORD="fake-docker-smoke-pass-012345" \
    -e MIKROTIK_TLS_FINGERPRINT_SHA256="0000000000000000000000000000000000000000000000000000000000000000" \
    mcp-mikrotik-rest:qa-smoke)"
printf '%s\n' "${STDIO_OUT}" | grep -q '"mikrotik_get_router_health"'

STDIO_CID="$(docker run -d -i --rm --restart=no --network none --read-only \
  --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -e MIKROTIK_HOST="https://192.0.2.1" \
  -e MIKROTIK_USERNAME="mcp-ro" \
  -e MIKROTIK_PASSWORD="fake-docker-smoke-pass-012345" \
  -e MIKROTIK_TLS_FINGERPRINT_SHA256="0000000000000000000000000000000000000000000000000000000000000000" \
  mcp-mikrotik-rest:qa-smoke)"
sleep 1
docker exec "${STDIO_CID}" node -e "${HC_SCRIPT}"
docker rm -f "${STDIO_CID}" >/dev/null 2>&1 || true
STDIO_CID=""

echo "[Docker Smoke 3/4] Starting internal TLS-pinned mock RouterOS HTTPS container..."
docker network create --internal "${NET_NAME}" >/dev/null
TMP_DIR="$(mktemp -d /tmp/mcp-docker-smoke.XXXXXX)"
cat >"${TMP_DIR}/mock-ros.mjs" <<'EOF'
import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';

execFileSync('openssl', [
  'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
  '-keyout', '/tmp/key.pem', '-out', '/tmp/cert.pem', '-days', '1', '-nodes',
  '-subj', '/CN=mock-ros', '-addext', 'subjectAltName=DNS:mock-ros',
], { stdio: 'ignore' });
const certPem = fs.readFileSync('/tmp/cert.pem', 'utf8');
const keyPem = fs.readFileSync('/tmp/key.pem', 'utf8');
const fp = new crypto.X509Certificate(certPem).fingerprint256.replaceAll(':', '').toLowerCase();
const expectedAuth = `Basic ${Buffer.from('mcp-ro:fake-docker-smoke-pass-012345').toString('base64')}`;
const routes = {
  'system/identity': { name: 'docker-mock-chr-01' },
  'system/resource': {
    version: '7.18.2 (stable)', 'board-name': 'CHR', 'architecture-name': 'x86_64',
    uptime: '1d2h3m', 'cpu-count': '2', 'cpu-load': '4',
    'free-memory': '400000000', 'total-memory': '512000000',
    'free-hdd-space': '900000000', 'total-hdd-space': '1073741824',
  },
  'system/routerboard': { routerboard: 'false' },
  'system/health': [],
  'system/health/print': [],
  'system/resource/cpu': [{ '.id': '*1', cpu: 'cpu0', load: '4' }],
  'system/resource/cpu/print': [{ '.id': '*1', cpu: 'cpu0', load: '4' }],
  'system/ntp/client': { enabled: 'true', status: 'synchronized' },
  'certificate': [],
  'certificate/print': [],
  'ip/service': [],
  'ip/service/print': [],
};
const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
  if (req.headers.authorization !== expectedAuth) {
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 401 }));
    return;
  }
  const clean = (req.url ?? '').split('?')[0].replace(/^\/rest\/?/, '');
  if (Object.hasOwn(routes, clean)) {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(routes[clean]));
    return;
  }
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 404, detail: `Not found: ${clean}` }));
});
server.listen(8443, '0.0.0.0', () => {
  console.log(`MOCK_ROS_FP=${fp}`);
});
EOF

MOCK_CID="$(docker run -d --rm --restart=no --network "${NET_NAME}" --network-alias mock-ros \
  --read-only --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
  -v "${TMP_DIR}/mock-ros.mjs:/tmp/mock-ros.mjs:ro" \
  "${NODE_IMAGE}" node /tmp/mock-ros.mjs)"

MOCK_FP=""
for _ in $(seq 1 30); do
  MOCK_FP="$(docker logs "${MOCK_CID}" 2>/dev/null | sed -n 's/^MOCK_ROS_FP=\([0-9a-f]\{64\}\)$/\1/p' | head -n 1 || true)"
  if [ -n "${MOCK_FP}" ]; then
    break
  fi
  sleep 0.2
done
if [ -z "${MOCK_FP}" ]; then
  echo "ERROR: Mock RouterOS HTTPS container did not publish TLS fingerprint." >&2
  docker logs "${MOCK_CID}" >&2 || true
  exit 1
fi

echo "[Docker Smoke 4/4] Verifying pruned HTTP container -> live HTTPS mock RouterOS + HTTP HEALTHCHECK..."
HTTP_CID="$(docker run -d --rm --restart=no --network "${NET_NAME}" --read-only \
  --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -e MIKROTIK_HOST="https://mock-ros:8443" \
  -e MIKROTIK_USERNAME="mcp-ro" \
  -e MIKROTIK_PASSWORD="fake-docker-smoke-pass-012345" \
  -e MIKROTIK_ROUTER_ID="smoke-chr" \
  -e MIKROTIK_TLS_FINGERPRINT_SHA256="${MOCK_FP}" \
  -e MCP_HTTP_HOST="127.0.0.1" \
  -e MCP_HTTP_PORT="3000" \
  -e MCP_HTTP_BEARER_TOKEN="fake-docker-bearer-token-0123456789abcdef" \
  -e MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,::1/128" \
  mcp-mikrotik-rest:qa-smoke serve --transport http --port 3000 --read-only)"

docker exec "${HTTP_CID}" node -e '
(async () => {
  const u = "http://127.0.0.1:3000/mcp";
  let ok = false;
  for (let i = 0; i < 30; i += 1) {
    try {
      if ((await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status === 401) {
        ok = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!ok) {
    console.error("HTTP container never returned 401 on /mcp");
    process.exit(1);
  }
  const h = await fetch(u, {
    method: "POST",
    headers: {
      authorization: "Bearer fake-docker-bearer-token-0123456789abcdef",
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "mikrotik_get_router_health", arguments: { router_id: "smoke-chr" } },
    }),
  });
  const txt = await h.text();
  if (h.status !== 200 || !txt.includes("docker-mock-chr-01") || !txt.includes("7.18.2")) {
    console.error("Live HTTPS tool call failed:", h.status, txt.slice(0, 400));
    process.exit(1);
  }
  console.log("Docker live HTTP + internal HTTPS TLS-pinned RouterOS call OK (docker-mock-chr-01 / 7.18.2)");
})().catch((e) => { console.error(e); process.exit(1); });
'

docker exec "${HTTP_CID}" node -e "${HC_SCRIPT}"
echo "PASS: Dockerfile smoke certified (UID 10001 read-only, default stdio CMD + HEALTHCHECK, internal HTTPS mock + HTTP HEALTHCHECK)."
