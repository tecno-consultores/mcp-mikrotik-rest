#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Autonomous Rule-Zero Docker publisher for @sinfallas/mcp-mikrotik-rest
# Publishes to npmjs.org and optionally to the Official MCP Registry (registry.modelcontextprotocol.io).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo -e "\e[31mERROR: Do not run this script as root on the host.\e[0m" >&2
  exit 1
fi

DRY_RUN=false
SKIP_TESTS=false
PUBLISH_REGISTRY=false
REGISTRY_ONLY=false
CLI_OTP=""
IMAGE_NAME="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
HAS_ENV_MCP_REGISTRY_URL=0
if [ -n "${MCP_REGISTRY_URL:-}" ]; then
  HAS_ENV_MCP_REGISTRY_URL=1
fi
MCP_REGISTRY_URL="${MCP_REGISTRY_URL:-https://registry.modelcontextprotocol.io}"
MCP_PUBLISHER_VERSION="v1.8.16"
MCP_PUBLISHER_SHA256_AMD64="6e2f799550cf843c6fd3350498d56cc49be3dc0af1e6237eb0e6435c7a9d5c05"
MCP_PUBLISHER_SHA256_ARM64="5a967e51a24389b496f65e02fc9ce6bb187763c1de59e37a8f3018323e295a6a"
HAS_ENV_NPM_REGISTRY=0
if [ -n "${NPM_REGISTRY:-}" ]; then
  HAS_ENV_NPM_REGISTRY=1
fi
NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmjs.org/}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=true
      shift
      ;;
    --registry)
      PUBLISH_REGISTRY=true
      shift
      ;;
    --registry-only)
      PUBLISH_REGISTRY=true
      REGISTRY_ONLY=true
      shift
      ;;
    --otp)
      if [[ -z "${2:-}" ]] || [[ "${2:-}" == -* ]]; then
        echo "ERROR: --otp requires a 6-digit code (e.g. --otp 123456)." >&2
        exit 1
      fi
      CLI_OTP="$2"
      shift 2
      ;;
    --otp=*)
      CLI_OTP="${1#*=}"
      if [[ -z "${CLI_OTP}" ]]; then
        echo "ERROR: --otp requires a 6-digit code (e.g. --otp=123456)." >&2
        exit 1
      fi
      shift
      ;;
    -h | --help)
      cat <<'EOF'
======================================================================
  Autonomous MCP Publisher (@sinfallas/mcp-mikrotik-rest) — Rule Zero
======================================================================
Usage: ./scripts/publicar-mcp.sh [OPTIONS]

Options:
  --dry-run       Run lint, typecheck, tests, packaging, and smoke checks without publishing
  --skip-tests    Skip unit test suite if already validated
  --registry      Also validate/publish server.json to registry.modelcontextprotocol.io
  --registry-only Only validate/publish server.json to the Official MCP Registry
  --otp <code>    6-digit 2FA/OTP code (when token does not have Bypass 2FA enabled)
  -h, --help      Show this help message

Authentication (Rule Zero non-root Docker):
  Copy .env.example to .env (chmod 600) and fill:
    - NPM_TOKEN=npm_...          (Granular Access Token with Bypass 2FA on @sinfallas)
    - MCP_GITHUB_TOKEN=ghp_...   (GitHub Classic PAT with read:org scope for Official MCP Registry)
======================================================================
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Use --help to see supported options." >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_MIKROTIK_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
PACKAGE_JSON="${REPO_ROOT}/package.json"

if [ ! -f "${PACKAGE_JSON}" ]; then
  echo -e "\e[31mERROR: package.json not found in ${REPO_ROOT}.\e[0m" >&2
  exit 1
fi

read_json_string_field() {
  local key="$1"
  local file_path="$2"
  local top_level
  top_level="$(sed -n "s/^[[:space:]]\{1,2\}\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "${file_path}" | head -n 1)"
  if [ -n "${top_level}" ]; then
    printf '%s' "${top_level}"
    return 0
  fi
  sed -n "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "${file_path}" | head -n 1
}

PKG_NAME="$(read_json_string_field "name" "${PACKAGE_JSON}")"
PKG_VERSION="$(read_json_string_field "version" "${PACKAGE_JSON}")"

echo "======================================================================"
echo "  Autonomous MCP Publisher — QA-11X Enterprise (Rule Zero Docker)"
echo "======================================================================"
echo "  Package:  ${PKG_NAME}"
echo "  Version:  ${PKG_VERSION}"
echo "  Mode:     $([ "${DRY_RUN}" = true ] && echo "Dry-Run Simulation" || echo "Live Publish")"
echo "======================================================================"

read_dotenv_value() {
  local key="$1"
  local env_path="$2"
  local raw_line raw_val first_char

  raw_line="$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "${env_path}" | head -n 1 || true)"
  if [ -z "${raw_line}" ]; then
    return 0
  fi
  raw_val="${raw_line#*=}"
  raw_val="${raw_val#"${raw_val%%[![:space:]]*}"}"
  first_char="${raw_val%"${raw_val#?}"}"
  if [ "${first_char}" = '"' ]; then
    raw_val="${raw_val#\"}"
    raw_val="${raw_val%%\"*}"
  elif [ "${first_char}" = "'" ]; then
    raw_val="${raw_val#\'}"
    raw_val="${raw_val%%\'*}"
  else
    raw_val="${raw_val%%[[:space:]]#*}"
    raw_val="${raw_val%"${raw_val##*[![:space:]]}"}"
  fi
  printf '%s' "${raw_val}"
}

ENV_FILE="${REPO_ROOT}/.env"
if [ -L "${ENV_FILE}" ]; then
  echo -e "\e[31mERROR: .env must not be a symlink (${ENV_FILE}).\e[0m" >&2
  exit 1
fi
if [ -f "${ENV_FILE}" ]; then
  ENV_PERMS="$(stat -c "%a" "${ENV_FILE}" 2>/dev/null || stat -f "%Lp" "${ENV_FILE}" 2>/dev/null || echo "600")"
  if [ "${ENV_PERMS}" != "600" ]; then
    echo "Tightening permissions on .env (${ENV_PERMS} -> 600)..."
    chmod 600 "${ENV_FILE}"
  fi
  TOKEN_VAL="$(read_dotenv_value 'NPM_TOKEN' "${ENV_FILE}")"
  if [ -z "${NPM_TOKEN:-}" ] && [ -n "${TOKEN_VAL}" ]; then
    NPM_TOKEN="${TOKEN_VAL}"
  fi
  REG_VAL="$(read_dotenv_value 'NPM_REGISTRY' "${ENV_FILE}")"
  if [ "${HAS_ENV_NPM_REGISTRY}" -eq 0 ] && [ -n "${REG_VAL}" ]; then
    NPM_REGISTRY="${REG_VAL}"
  fi
  OTP_VAL="$(read_dotenv_value 'NPM_OTP' "${ENV_FILE}")"
  if [ -z "${NPM_OTP:-}" ] && [ -n "${OTP_VAL}" ]; then
    NPM_OTP="${OTP_VAL}"
  fi
  MCP_GH_TOKEN_VAL="$(read_dotenv_value 'MCP_GITHUB_TOKEN' "${ENV_FILE}")"
  if [ -z "${MCP_GITHUB_TOKEN:-}" ] && [ -n "${MCP_GH_TOKEN_VAL}" ]; then
    MCP_GITHUB_TOKEN="${MCP_GH_TOKEN_VAL}"
  fi
  MCP_REG_URL_VAL="$(read_dotenv_value 'MCP_REGISTRY_URL' "${ENV_FILE}")"
  if [ "${HAS_ENV_MCP_REGISTRY_URL}" -eq 0 ] && [ -n "${MCP_REG_URL_VAL}" ]; then
    MCP_REGISTRY_URL="${MCP_REG_URL_VAL}"
  fi
fi

if [ -n "${MCP_GITHUB_TOKEN:-}" ]; then
  if [[ "${MCP_GITHUB_TOKEN}" == *"YOUR_TOKEN"* ]] || [[ "${MCP_GITHUB_TOKEN}" == *"TU_TOKEN"* ]] || [[ "${MCP_GITHUB_TOKEN}" == *"placeholder"* ]] || [[ "${MCP_GITHUB_TOKEN}" =~ ^ghp_[xX]+$ ]]; then
    MCP_GITHUB_TOKEN=""
  fi
fi

if [[ "${NPM_REGISTRY}" != https://* ]]; then
  echo -e "\e[31mERROR: NPM_REGISTRY must use https:// (got '${NPM_REGISTRY}').\e[0m" >&2
  exit 1
fi
if [[ "${MCP_REGISTRY_URL}" != https://* ]]; then
  echo -e "\e[31mERROR: MCP_REGISTRY_URL must use https:// (got '${MCP_REGISTRY_URL}').\e[0m" >&2
  exit 1
fi

if [ -n "${CLI_OTP}" ]; then
  NPM_OTP="${CLI_OTP}"
fi

if [ "${DRY_RUN}" = false ] && [ "${REGISTRY_ONLY}" = false ]; then
  if [ -z "${NPM_TOKEN:-}" ] || [[ "${NPM_TOKEN}" == *"YOUR_TOKEN"* ]] || [[ "${NPM_TOKEN}" == *"TU_TOKEN"* ]] || [[ "${NPM_TOKEN}" == *"placeholder"* ]] || [[ "${NPM_TOKEN}" =~ ^npm_[xX]+$ ]]; then
    echo -e "\n\e[31mERROR: NPM_TOKEN is missing or still set to a placeholder.\e[0m" >&2
    echo "Copy .env.example to .env (chmod 600) and set NPM_TOKEN=npm_..., or test with --dry-run." >&2
    exit 1
  fi
  echo "OK: NPM_TOKEN detected."
fi

CURRENT_UID="$(id -u)"
CURRENT_GID="$(id -g)"

run_docker_offline() {
  docker run --rm --network none --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${CURRENT_UID}:${CURRENT_GID}" \
    -e HOME=/tmp \
    -e NPM_CONFIG_CACHE=/tmp/.npm \
    -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store \
    -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_OPTIONS="--max-old-space-size=4096" \
    -v "${REPO_ROOT}:/app" -w /app \
    "${IMAGE_NAME}" "$@"
}

echo "[Pre-Check] Verifying SemVer, mcpName, and governance parity across manifests..."
if [ -f "${REPO_ROOT}/scripts/verify-governance.mjs" ]; then
  run_docker_offline node scripts/verify-governance.mjs
else
  # shellcheck disable=SC2016
  run_docker_offline node -e '
    const fs = require("node:fs");
    const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
    const srv = JSON.parse(fs.readFileSync("server.json", "utf8"));
    const plugin = JSON.parse(fs.readFileSync(".claude-plugin/plugin.json", "utf8"));
    const market = JSON.parse(fs.readFileSync(".claude-plugin/marketplace.json", "utf8"));
    const gemini = JSON.parse(fs.readFileSync("gemini-extension.json", "utf8"));
    const calm = JSON.parse(fs.readFileSync("architecture/mcp-mikrotik-rest.calm.json", "utf8"));
    if (!pkg.mcpName || pkg.mcpName !== srv.name) {
      console.error("Mismatch between package.json#mcpName and server.json#name");
      process.exit(1);
    }
    const versions = {
      "server.json": srv.version,
      ".claude-plugin/plugin.json": plugin.version,
      ".claude-plugin/marketplace.json#plugins[0]": market.plugins?.[0]?.version,
      "gemini-extension.json": gemini.version,
      "architecture/mcp-mikrotik-rest.calm.json": calm.metadata?.[0]?.["qa-11x"]?.version
    };
    if (Array.isArray(srv.packages)) {
      srv.packages.forEach((p, idx) => {
        versions[`server.json#packages[${idx}](${p?.registryType ?? "unknown"})`] = p?.version;
      });
    }
    for (const [label, ver] of Object.entries(versions)) {
      if (ver !== pkg.version) {
        console.error(`Version mismatch in ${label}: expected ${pkg.version}, found ${ver}`);
        process.exit(1);
      }
    }
    console.log(`Manifest parity verified for ${pkg.name}@${pkg.version} (${pkg.mcpName}).`);
  '
fi

for cl in CHANGELOG.md CHANGELOG.es.md; do
  if [ -f "${REPO_ROOT}/${cl}" ] && ! grep -qF "## [${PKG_VERSION}]" "${REPO_ROOT}/${cl}"; then
    echo -e "\e[31mERROR [Pre-Check]: ${cl} does not contain an entry for ## [${PKG_VERSION}].\e[0m" >&2
    exit 1
  fi
done

if [ "${DRY_RUN}" = false ] && [ -e "${REPO_ROOT}/.git" ] && command -v git >/dev/null 2>&1; then
  if [ -n "$(git -C "${REPO_ROOT}" status --porcelain)" ]; then
    echo -e "\e[31mERROR [Pre-Check]: Git working tree has uncommitted changes; commit cleanly before live publish.\e[0m" >&2
    exit 1
  fi
fi

resolve_mcp_publisher_asset() {
  local host_arch="${MCP_PUBLISHER_ARCH:-$(uname -m)}"
  case "${host_arch}" in
    x86_64 | amd64)
      MCP_PUB_URL="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_amd64.tar.gz"
      MCP_PUB_SHA="${MCP_PUBLISHER_SHA256_AMD64}"
      ;;
    aarch64 | arm64)
      MCP_PUB_URL="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_arm64.tar.gz"
      MCP_PUB_SHA="${MCP_PUBLISHER_SHA256_ARM64}"
      ;;
    *)
      echo -e "\e[31mERROR [MCP Registry]: Unsupported host architecture for mcp-publisher: ${host_arch}\e[0m" >&2
      exit 1
      ;;
  esac
}

validate_mcp_registry_prerequisites() {
  SERVER_JSON="${REPO_ROOT}/server.json"
  if [ ! -f "${SERVER_JSON}" ]; then
    echo -e "\e[31mERROR [MCP Registry]: server.json not found in ${REPO_ROOT}.\e[0m" >&2
    exit 1
  fi
  PKG_MCP_NAME="$(read_json_string_field "mcpName" "${PACKAGE_JSON}")"
  SERVER_NAME="$(read_json_string_field "name" "${SERVER_JSON}")"
  SERVER_VERSION="$(read_json_string_field "version" "${SERVER_JSON}")"
  if [ -z "${PKG_MCP_NAME}" ] || [ "${SERVER_NAME}" != "${PKG_MCP_NAME}" ]; then
    echo -e "\e[31mERROR [MCP Registry]: server.json#name (${SERVER_NAME:-empty}) != package.json#mcpName (${PKG_MCP_NAME:-missing}).\e[0m" >&2
    exit 1
  fi
  if [ "${SERVER_VERSION}" != "${PKG_VERSION}" ]; then
    echo -e "\e[31mERROR [MCP Registry]: server.json#version (${SERVER_VERSION:-empty}) != package.json#version (${PKG_VERSION}).\e[0m" >&2
    exit 1
  fi
  echo "OK [MCP Registry]: Local parity verified (${SERVER_NAME}@${SERVER_VERSION})."
}

publish_mcp_registry() {
  resolve_mcp_publisher_asset
  echo -e "\n[MCP Registry] Validating ${SERVER_NAME}@${SERVER_VERSION} against ${MCP_REGISTRY_URL}..."
  REMOTE_MCP_NAME="$(
    docker run --rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL \
      -u "${CURRENT_UID}:${CURRENT_GID}" -e HOME=/tmp -e pnpm_config_manage_package_manager_versions=false "${IMAGE_NAME}" \
      pnpm view "${PKG_NAME}@${PKG_VERSION}" mcpName --registry="${NPM_REGISTRY}" 2>/dev/null | head -n 1 | tr -d '[:space:]' || true
  )"
  if [ "${REMOTE_MCP_NAME}" != "${SERVER_NAME}" ]; then
    if [ "${DRY_RUN}" = true ]; then
      echo "NOTE [MCP Registry]: ${PKG_NAME}@${PKG_VERSION} on npmjs does not yet advertise mcpName=${SERVER_NAME} (current: ${REMOTE_MCP_NAME:-missing})."
    else
      echo -e "\e[31mERROR [MCP Registry]: ${PKG_NAME}@${PKG_VERSION} on npmjs does not advertise mcpName=${SERVER_NAME} (current: ${REMOTE_MCP_NAME:-missing}).\e[0m" >&2
      echo "Publish to npmjs first, then re-run with --registry-only." >&2
      exit 1
    fi
  else
    echo "OK [MCP Registry]: Live npm ownership verified (${PKG_NAME}@${PKG_VERSION} -> ${REMOTE_MCP_NAME})."
  fi

  local reg_tty_args=()
  local reg_auth_env_args=()
  local auth_method="github"
  local reg_mode="validate"
  if [ "${DRY_RUN}" = false ]; then
    reg_mode="publish"
    if [ -n "${MCP_GITHUB_TOKEN:-}" ]; then
      auth_method="github-token"
      export MCP_GITHUB_TOKEN
      reg_auth_env_args+=(-e MCP_GITHUB_TOKEN)
    elif [ -t 0 ] && [ -t 1 ]; then
      reg_tty_args=(-it)
    else
      echo -e "\e[31mERROR [MCP Registry]: Missing MCP_GITHUB_TOKEN in .env (Classic PAT with scope read:org).\e[0m" >&2
      exit 1
    fi
    echo "Publishing ${SERVER_NAME}@${SERVER_VERSION} to ${MCP_REGISTRY_URL} (auth: ${auth_method})..."
  fi

  if ! docker run --rm --restart=no --read-only \
    --tmpfs /tmp:size=64M,exec,nosuid,nodev \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    ${reg_tty_args[@]+"${reg_tty_args[@]}"} \
    -u "${CURRENT_UID}:${CURRENT_GID}" -e HOME=/tmp \
    -e MCP_PUB_URL="${MCP_PUB_URL}" -e MCP_PUB_SHA="${MCP_PUB_SHA}" \
    -e MCP_REGISTRY_URL="${MCP_REGISTRY_URL}" \
    -e MCP_MODE="${reg_mode}" -e MCP_AUTH="${auth_method}" \
    ${reg_auth_env_args[@]+"${reg_auth_env_args[@]}"} \
    -v "${SERVER_JSON}:/app/server.json:ro" -w /app "${IMAGE_NAME}" \
    sh -c 'set -eu; set +x; umask 077; curl -fsSL "$MCP_PUB_URL" -o /tmp/m.tgz; printf "%s  /tmp/m.tgz\n" "$MCP_PUB_SHA" | sha256sum -c - >/dev/null; tar -xzf /tmp/m.tgz -C /tmp mcp-publisher; /tmp/mcp-publisher validate /app/server.json; if [ "$MCP_MODE" = publish ]; then if [ "$MCP_AUTH" = github-token ]; then /tmp/mcp-publisher login github --token "$MCP_GITHUB_TOKEN"; else /tmp/mcp-publisher login "$MCP_AUTH"; fi && /tmp/mcp-publisher publish /app/server.json; fi'; then
    echo -e "\e[31mERROR [MCP Registry]: Validation or publish with mcp-publisher (${MCP_PUBLISHER_VERSION}) failed.\e[0m" >&2
    exit 1
  fi

  if [ "${DRY_RUN}" = true ]; then
    echo "OK [MCP Registry]: Dry-run validation succeeded with mcp-publisher ${MCP_PUBLISHER_VERSION}."
    return 0
  fi

  echo "Checking indexing at ${MCP_REGISTRY_URL}/v0.1/servers..."
  if docker run --rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${CURRENT_UID}:${CURRENT_GID}" -e HOME=/tmp "${IMAGE_NAME}" \
    curl -fsSL "${MCP_REGISTRY_URL}/v0.1/servers?search=${SERVER_NAME}" 2>/dev/null | grep -qF "${SERVER_NAME}"; then
    echo -e "\e[32mOK [MCP Registry]: ${SERVER_NAME}@${SERVER_VERSION} indexed at ${MCP_REGISTRY_URL}.\e[0m"
  else
    echo -e "\e[33mWARN [MCP Registry]: Publish submitted; indexing may take a few seconds.\e[0m"
  fi
}

if [ "${PUBLISH_REGISTRY}" = true ]; then
  validate_mcp_registry_prerequisites
fi

if [ "${REGISTRY_ONLY}" = true ]; then
  publish_mcp_registry
  exit 0
fi

ensure_fresh_dist_before_pack() {
  local dist_dir="${REPO_ROOT}/dist"
  local dist_entry="${dist_dir}/cli.js"
  local src_dir="${REPO_ROOT}/src"
  local stale_files=""
  local map_files=""

  if [ -d "${src_dir}" ] && [ -f "${dist_entry}" ]; then
    stale_files="$(find "${src_dir}" -type f -newer "${dist_entry}" -print -quit 2>/dev/null || true)"
  fi
  if [ -d "${dist_dir}" ]; then
    map_files="$(find "${dist_dir}" -type f -name '*.map' -print -quit 2>/dev/null || true)"
  fi

  if [ ! -f "${dist_entry}" ] || [ -n "${stale_files}" ] || [ -n "${map_files}" ]; then
    echo "[Pre-Pack] Rebuilding dist/cli.js in offline ephemeral Docker..."
    run_docker_offline pnpm --silent run build
    stale_files=""
    map_files=""
    if [ -d "${src_dir}" ] && [ -f "${dist_entry}" ]; then
      stale_files="$(find "${src_dir}" -type f -newer "${dist_entry}" -print -quit 2>/dev/null || true)"
    fi
    if [ -d "${dist_dir}" ]; then
      map_files="$(find "${dist_dir}" -type f -name '*.map' -print -quit 2>/dev/null || true)"
    fi
    if [ ! -f "${dist_entry}" ] || [ -n "${stale_files}" ] || [ -n "${map_files}" ]; then
      echo -e "\e[31mERROR [Pre-Pack]: dist/cli.js missing, stale, or contains *.map files.\e[0m" >&2
      exit 1
    fi
  fi
  echo "OK [Pre-Pack]: dist/cli.js is fresh and free of source maps."
}

echo "[1/5] Running typecheck, lint, and format check in offline Docker..."
run_docker_offline sh -c "pnpm --silent run typecheck && pnpm --silent run lint && pnpm --silent run format:check"

echo "[2/5] Building TypeScript dist/ bundle in offline Docker..."
run_docker_offline pnpm --silent run build

if [ "${SKIP_TESTS}" = false ]; then
  echo "[3/5] Running Vitest unit & integration suite (>=95% coverage) in offline Docker..."
  run_docker_offline pnpm --silent run test:unit
else
  echo "[3/5] Skipping unit tests (--skip-tests enabled)."
fi

ensure_fresh_dist_before_pack
echo "[4/5] Auditing npm tarball contents and running isolated .tgz smoke test..."
PACK_OUTPUT="$(run_docker_offline pnpm pack --dry-run 2>&1)"
if printf '%s\n' "${PACK_OUTPUT}" | grep -qE '(^|[[:space:]])(src/|.*\.map$|implementacion\.md$)'; then
  echo -e "\e[31mERROR [Pre-Pack]: Forbidden files (src/, *.map, or implementacion.md) found in npm pack --dry-run.\e[0m" >&2
  exit 1
fi
PACK_SUMMARY="$(printf '%s\n' "${PACK_OUTPUT}" | grep -E "package size:|unpacked size:|total files:|\.tgz" || true)"
printf '%s\n' "${PACK_SUMMARY}" | sed 's/^/  /'

# shellcheck disable=SC2016
run_docker_offline sh -c '
  set -eu
  TMP_DIR="$(mktemp -d /tmp/mcp-mikrotik-smoke.XXXXXX)"
  trap "rm -rf \"$TMP_DIR\"" EXIT
  pnpm pack --pack-destination "$TMP_DIR" >/dev/null
  TGZ_PATH="$(find "$TMP_DIR" -maxdepth 1 -name "*.tgz" | head -n 1)"
  test -n "$TGZ_PATH"
  TGZ="$(basename "$TGZ_PATH")"
  mkdir -p "$TMP_DIR/extract"
  tar -xzf "$TMP_DIR/$TGZ" -C "$TMP_DIR/extract"
  test -f "$TMP_DIR/extract/package/dist/cli.js"
  test -f "$TMP_DIR/extract/package/assets/SKILL.md"
  test -f "$TMP_DIR/extract/package/README.md"
  test ! -f "$TMP_DIR/extract/package/implementacion.md"
  ln -s /app/node_modules "$TMP_DIR/extract/package/node_modules"
  ln -s "$TMP_DIR/extract/package/dist/cli.js" "$TMP_DIR/mcp-mikrotik-rest"
  SYM_VER="$("$TMP_DIR/mcp-mikrotik-rest" --version)"
  test -n "$SYM_VER"
  echo "$SYM_VER"
  "$TMP_DIR/mcp-mikrotik-rest" --help >/dev/null
'

echo -e "\n[5/5] Checking package state on ${NPM_REGISTRY}..."
ESCAPED_PKG_VERSION="${PKG_VERSION//./\\.}"
REMOTE_EXISTS=false
if [ "${DRY_RUN}" = false ]; then
  if docker run --rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${CURRENT_UID}:${CURRENT_GID}" -e HOME=/tmp -e pnpm_config_manage_package_manager_versions=false "${IMAGE_NAME}" \
    pnpm view "${PKG_NAME}@${PKG_VERSION}" version --registry="${NPM_REGISTRY}" 2>/dev/null | grep -q "^${ESCAPED_PKG_VERSION}$"; then
    REMOTE_EXISTS=true
  fi
fi

if [ "${REMOTE_EXISTS}" = true ]; then
  echo -e "\n\e[31mERROR: ${PKG_NAME}@${PKG_VERSION} is already published on ${NPM_REGISTRY}.\e[0m" >&2
  echo "Bump version in package.json and manifests, update CHANGELOG.md, and retry." >&2
  exit 1
fi

if [ "${DRY_RUN}" = true ]; then
  if [ "${PUBLISH_REGISTRY}" = true ]; then
    publish_mcp_registry
  fi
  echo "======================================================================"
  echo -e "\e[32m  DRY-RUN PASSED: ${PKG_NAME}@${PKG_VERSION} meets QA-11X Enterprise gates\e[0m"
  echo "======================================================================"
  exit 0
fi

ensure_fresh_dist_before_pack
echo -e "\nPublishing ${PKG_NAME}@${PKG_VERSION} to ${NPM_REGISTRY}..."

DOCKER_TTY_ARGS=()
if [ -t 0 ] && [ -t 1 ]; then
  DOCKER_TTY_ARGS=(-it)
fi

export NPM_TOKEN
export NPM_OTP="${NPM_OTP:-}"
export NPM_REGISTRY

if ! docker run --rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL \
  ${DOCKER_TTY_ARGS[@]+"${DOCKER_TTY_ARGS[@]}"} \
  -u "${CURRENT_UID}:${CURRENT_GID}" \
  -e HOME=/tmp \
  -e NPM_CONFIG_CACHE=/tmp/.npm \
  -e PNPM_HOME=/tmp/.pnpm \
  -e pnpm_config_store_dir=/tmp/.pnpm-store \
  -e pnpm_config_manage_package_manager_versions=false \
  -v "${REPO_ROOT}:/app" \
  -w /app \
  -e NPM_TOKEN \
  -e NPM_OTP \
  -e NPM_REGISTRY \
  "${IMAGE_NAME}" \
  sh -c 'umask 077; case "${NPM_REGISTRY}" in https://*) ;; *) echo "ERROR: NPM_REGISTRY must use https://" >&2; exit 1 ;; esac; reg_norm="${NPM_REGISTRY%/}/"; reg_host="${reg_norm#https://}"; reg_host="${reg_host#//}"; trap "rm -f /tmp/.npmrc" EXIT; printf "//%s:_authToken=%s\nregistry=%s\n" "${reg_host}" "${NPM_TOKEN}" "${NPM_REGISTRY}" > /tmp/.npmrc && chmod 600 /tmp/.npmrc && export NPM_CONFIG_USERCONFIG=/tmp/.npmrc && export npm_config_userconfig=/tmp/.npmrc && if [ -n "${NPM_OTP:-}" ]; then pnpm publish --access public --no-git-checks --ignore-scripts --registry="${NPM_REGISTRY}" --otp="${NPM_OTP}"; else pnpm publish --access public --no-git-checks --ignore-scripts --registry="${NPM_REGISTRY}"; fi'; then
  echo -e "\n\e[31mERROR: npm publish failed (check credentials, 2FA/OTP, or package permissions).\e[0m" >&2
  exit 1
fi

echo -e "\nVerifying CDN propagation on ${NPM_REGISTRY}..."
VERIFY_ATTEMPTS="${MCP_VERIFY_ATTEMPTS:-18}"
VERIFY_DELAY="${MCP_VERIFY_DELAY:-10}"
VERIFIED_REMOTE_VERSION=""
for attempt in $(seq 1 "${VERIFY_ATTEMPTS}"); do
  VERIFIED_REMOTE_VERSION="$(
    docker run --rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL \
      -u "${CURRENT_UID}:${CURRENT_GID}" -e HOME=/tmp -e pnpm_config_manage_package_manager_versions=false "${IMAGE_NAME}" \
      pnpm view "${PKG_NAME}@${PKG_VERSION}" version --registry "${NPM_REGISTRY}" 2>/dev/null |
      grep -E '^[0-9]+\.[0-9]+\.[0-9]+' |
      head -n 1 |
      tr -d '[:space:]' || true
  )"
  if [ "${VERIFIED_REMOTE_VERSION}" = "${PKG_VERSION}" ]; then
    echo -e "\e[32mOK: ${PKG_NAME}@${PKG_VERSION} live on npmjs CDN (attempt ${attempt}/${VERIFY_ATTEMPTS}).\e[0m"
    break
  fi
  if [ "${attempt}" -lt "${VERIFY_ATTEMPTS}" ]; then
    sleep "${VERIFY_DELAY}"
  fi
done

if [ "${VERIFIED_REMOTE_VERSION}" != "${PKG_VERSION}" ]; then
  echo -e "\e[31mERROR: npmjs CDN propagation did not converge to ${PKG_VERSION} after ${VERIFY_ATTEMPTS} attempts (last seen: ${VERIFIED_REMOTE_VERSION:-none}).\e[0m" >&2
  exit 1
fi

if [ "${PUBLISH_REGISTRY}" = true ]; then
  publish_mcp_registry
fi

echo "SUCCESS: ${PKG_NAME}@${PKG_VERSION} published — install via: npx -y ${PKG_NAME}"
exit 0
