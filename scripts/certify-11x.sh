#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
#
# Shared POSIX/Docker QA-11X Enterprise Certification Orchestrator (Rule Zero).
# Requires zero GNU make on the host; invoked by both Makefile (`certify`)
# and `.agents/scripts/certify_task_completion.sh`.

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SKIP_MUTATION=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-mutation)
      SKIP_MUTATION=1
      shift
      ;;
    -h | --help)
      cat <<'EOF'
Usage: bash ./scripts/certify-11x.sh [OPTIONS]

Runs the full QA-11X Enterprise certification pipeline inside serialized
ephemeral non-root Docker containers (1 container at a time, zero host tools,
zero GNU make dependency).

Options:
  --skip-mutation  Skip Stryker full-repo mutation stage (PR fast mode)
  -h, --help       Show this help message and exit 0
EOF
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      echo "Use --help to see supported options." >&2
      exit 1
      ;;
  esac
done

ROOT_DIR="${MCP_MIKROTIK_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "${ROOT_DIR}"

NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
export QA_UID QA_GID

SMOKE_CID=""
COMPOSE_ACTIVE=0

cleanup() {
  if [ -n "${SMOKE_CID}" ]; then
    docker rm -f "${SMOKE_CID}" >/dev/null 2>&1 || true
    SMOKE_CID=""
  fi
  if [ "${COMPOSE_ACTIVE}" -eq 1 ]; then
    docker compose -f docker-compose.qa.yml --profile dast down --remove-orphans >/dev/null 2>&1 || true
    COMPOSE_ACTIVE=0
  fi
}

trap 'cleanup' EXIT

compose_qa() {
  docker compose -f docker-compose.qa.yml "$@"
}

compose_run() {
  compose_qa run --rm -T "$@"
}

run_docker_smoke() {
  local expected_ver
  expected_ver="$(compose_run qa-runner node -p 'require("./package.json").version' | tr -d '\r\n')"
  docker build -t mcp-mikrotik-rest:qa-smoke .
  docker run --rm --restart=no --network none --read-only \
    --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    mcp-mikrotik-rest:qa-smoke --version | grep -Fx "${expected_ver}"
  docker run --rm --restart=no --network none --read-only \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    --entrypoint sh mcp-mikrotik-rest:qa-smoke -c 'test "$(id -u)" = "10001"'

  SMOKE_CID="$(docker run -d --rm --network none --read-only \
    --tmpfs /tmp:size=32M,noexec,nosuid,nodev \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -e MIKROTIK_HOST="https://192.0.2.1" \
    -e MIKROTIK_USERNAME="mcp-ro" \
    -e MIKROTIK_PASSWORD="fake-docker-smoke-pass-012345" \
    -e MIKROTIK_TLS_FINGERPRINT_SHA256="0000000000000000000000000000000000000000000000000000000000000000" \
    -e MCP_HTTP_HOST="127.0.0.1" \
    -e MCP_HTTP_PORT="3000" \
    -e MCP_HTTP_BEARER_TOKEN="fake-docker-bearer-token-0123456789abcdef" \
    -e MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,::1/128" \
    mcp-mikrotik-rest:qa-smoke serve --transport http --port 3000 --read-only)"

  docker exec "${SMOKE_CID}" node -e '(async()=>{const u="http://127.0.0.1:3000/mcp";let ok=false;for(let i=0;i<30;i++){try{if((await fetch(u,{method:"POST",headers:{"content-type":"application/json"},body:"{}"})).status===401){ok=true;break;}}catch{}await new Promise(r=>setTimeout(r,150));}if(!ok){console.error("HTTP container never returned 401 on /mcp");process.exit(1);}const a=await fetch(u,{method:"POST",headers:{authorization:"Bearer fake-docker-bearer-token-0123456789abcdef","content-type":"application/json",accept:"application/json, text/event-stream"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list",params:{}})});const t=await a.text();if(a.status!==200||!t.includes("mikrotik_get_router_health")){console.error("Authenticated /mcp probe failed:",a.status,t.slice(0,200));process.exit(1);}console.log("Docker live HTTP smoke OK (401 unauth + 200 tools/list + UID 10001 read-only)");})().catch(e=>{console.error(e);process.exit(1);})'
  docker exec "${SMOKE_CID}" node -e 'fetch("http://127.0.0.1:3000/healthz",{method:"GET",signal:AbortSignal.timeout(3000)}).then(async r=>{const j=await r.json();process.exit(r.status===200&&j.status==="ok"?0:1);}).catch(()=>process.exit(1))'
  docker rm -f "${SMOKE_CID}" >/dev/null 2>&1 || true
  SMOKE_CID=""
}

run_pack_smoke() {
  # shellcheck disable=SC2016
  compose_run qa-runner sh -c '
    test -f dist/cli.js || pnpm run build
    pnpm pack --dry-run
    TMP_DIR=$(mktemp -d /tmp/mcp-mikrotik-smoke.XXXXXX)
    trap "rm -rf $TMP_DIR" EXIT
    pnpm pack --pack-destination "$TMP_DIR" >/dev/null
    TGZ=$(find "$TMP_DIR" -maxdepth 1 -name '*.tgz' | head -n 1)
    test -n "$TGZ"
    mkdir -p "$TMP_DIR/extract"
    tar -xzf "$TGZ" -C "$TMP_DIR/extract"
    test -f "$TMP_DIR/extract/package/dist/cli.js"
    test -f "$TMP_DIR/extract/package/assets/SKILL.md"
    test -f "$TMP_DIR/extract/package/README.md"
    test ! -f "$TMP_DIR/extract/package/implementacion.md"
    ln -s /app/node_modules "$TMP_DIR/extract/package/node_modules"
    ln -s "$TMP_DIR/extract/package/dist/cli.js" "$TMP_DIR/mcp-mikrotik-rest"
    SYM_VER=$("$TMP_DIR/mcp-mikrotik-rest" --version)
    test -n "$SYM_VER" && echo "$SYM_VER"
    "$TMP_DIR/mcp-mikrotik-rest" --help >/dev/null
  '
}

run_zap_gate() {
  mkdir -p reports
  export BDD_BEARER_TOKEN="fake-bdd-fixture-bearer-token-0123456789abcdef"
  COMPOSE_ACTIVE=1
  compose_qa up -d --wait qa-bdd-sut
  local rc=0
  compose_qa --profile dast run --rm -T zap || rc=$?
  compose_qa --profile dast down --remove-orphans >/dev/null 2>&1 || true
  COMPOSE_ACTIVE=0
  if [ "${rc}" -ne 0 ]; then
    exit "${rc}"
  fi
  compose_run qa-runner node -e 'const fs=require("node:fs");const r=JSON.parse(fs.readFileSync("reports/zap-dast-report.json","utf8"));const alerts=(r.site||[]).flatMap((s)=>s.alerts||[]);const blocking=alerts.filter((a)=>Number(a.riskcode)>=2);if(blocking.length>0){console.error("ZAP_BLOCKING_ALERTS:",JSON.stringify(blocking.map((a)=>({name:a.name,risk:a.riskdesc,count:a.count}))));process.exit(1);}console.log("ZAP DAST report verified OK (0 Medium/High alerts, total informational/low:",alerts.length,")");'
}

run_mutation_gate() {
  # shellcheck disable=SC2016
  compose_run qa-runner sh -c '
    if ! command -v ps >/dev/null 2>&1; then
      mkdir -p /tmp/bin
      printf "%s\n" \
        "#!/bin/sh" \
        "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" \
        "[ -z \"\$ppid\" ] && exit 1; found=0" \
        "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" \
        "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps
      chmod +x /tmp/bin/ps
      export PATH="/tmp/bin:$PATH"
    fi
    pnpm run test:mutation
  '
}

echo "=== QA-11X Enterprise Certification Pipeline (Rule Zero Ephemeral Docker) ==="

echo "[1/11] Build, Typecheck, ESLint, Prettier & Unit/Integration Suite (perFile >=95%)..."
compose_run qa-runner sh -c 'pnpm run build && pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit'

echo "[2/11] ShellCheck + BATS Suite..."
docker image inspect mcp-mikrotik-rest-qa-bash:local >/dev/null 2>&1 || compose_qa build qa-bash
compose_run qa-bash

echo "[3/11] Playwright Chromium + axe-core Widget E2E Suite..."
docker image inspect mcp-mikrotik-rest-qa-e2e:local >/dev/null 2>&1 || compose_qa build qa-e2e
compose_run qa-e2e

echo "[4/11] Chaos, Active OWASP DAST & Load Performance Suites..."
compose_run qa-chaos
compose_run qa-dast
compose_run qa-perf

echo "[5/11] Karate 2.1.4 API BDD Suite..."
COMPOSE_ACTIVE=1
compose_qa up -d --wait qa-bdd-sut
bdd_rc=0
compose_run qa-bdd || bdd_rc=$?
compose_qa down --remove-orphans >/dev/null 2>&1 || true
COMPOSE_ACTIVE=0
if [ "${bdd_rc}" -ne 0 ]; then
  exit "${bdd_rc}"
fi

echo "[6/11] Authenticated OWASP ZAP DAST Gate..."
run_zap_gate

echo "[7/11] Production Dockerfile Smoke Test (UID 10001 read-only + /healthz)..."
run_docker_smoke

echo "[8/11] Packaging & Isolated Tarball Smoke Test..."
run_pack_smoke

echo "[9/11] Supply-Chain Security (pnpm audit, Secrets, Trivy IaC/CVE) & Offline CycloneDX 1.5 SBOM..."
docker run --rm --restart=no \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
  -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
  -e NODE_OPTIONS="--max-old-space-size=4096" \
  -v "${ROOT_DIR}:/app" -w /app \
  "${NODE_IMAGE}" pnpm audit --prod --audit-level=high
bash ./scripts/verificar-secretos.sh
bash ./scripts/auditar-infra.sh
bash ./scripts/generar-sbom-cyclonedx.sh

echo "[10/11] 6-Manifest, CALM & Bilingual Governance Parity..."
compose_run qa-runner node scripts/verify-governance.mjs

if [ "${SKIP_MUTATION}" -eq 0 ]; then
  echo "[11/11] Full-Repo Stryker Mutation Testing (MSI >= 80%)..."
  run_mutation_gate
else
  echo "[11/11] Full-Repo Stryker Mutation Testing SKIPPED (--skip-mutation)."
fi

echo "=== QA-11X Enterprise Certification Pipeline PASSED ==="
