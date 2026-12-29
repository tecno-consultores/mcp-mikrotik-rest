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
  TMP_DIR="$(mktemp -d)"
}

teardown() {
  rm -rf "${TMP_DIR}"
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

@test "Makefile ensures qa-perf, qa-dast, qa-chaos, qa-e2e, qa-bdd, qa-zap, and qa-mutation depend on qa-build" {
  for target in qa-bdd qa-e2e qa-perf qa-dast qa-chaos qa-zap qa-mutation; do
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

@test "lefthook.yml pre-push executes unit tests, qa-bats with --build, and verificar-secretos.sh" {
  local prepush_block
  prepush_block="$(awk '/^pre-push:/{flag=1} flag{print}' "${LEFTHOOK}")"
  [[ "${prepush_block}" == *"qa-unit"* || "${prepush_block}" == *"test:unit"* ]]
  [[ "${prepush_block}" == *"qa-bats"* || "${prepush_block}" == *"--build --rm -T qa-bash"* ]]
  [[ "${prepush_block}" == *"verificar-secretos.sh"* ]]
}

@test "zap.yaml injects authenticated Bearer header, seeds parameterized tools/call probes, enforces onFail: error alert gates, and targets /healthz, /mcp and RFC 9728 metadata" {
  grep -Fq 'replacer' "${ZAP_FILE}"
  grep -Fq 'Authorization' "${ZAP_FILE}"
  grep -Fq 'Bearer fake-bdd-fixture-bearer-token-0123456789abcdef' "${ZAP_FILE}"
  grep -Fq '/healthz' "${ZAP_FILE}"
  grep -Fq '/.well-known/oauth-protected-resource' "${ZAP_FILE}"
  grep -Fq 'mikrotik_query_readonly' "${ZAP_FILE}"
  grep -Fq 'mikrotik_search_docs' "${ZAP_FILE}"
  grep -Fq 'mikrotik_get_router_logs' "${ZAP_FILE}"
  grep -Fq 'activeScan' "${ZAP_FILE}"
  grep -Fq 'type: alert' "${ZAP_FILE}"
  grep -Fq 'onFail: error' "${ZAP_FILE}"
}

@test "docker-compose.qa.yml parses cleanly via YAML schema validator and Node 26 digests match across repo and docs" {
  run node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const { createRequire } = require("node:module");
    const root = process.argv[1];
    const yaml = createRequire(path.join(root, "package.json"))("yaml");
    const compose = fs.readFileSync(path.join(root, "docker-compose.qa.yml"), "utf8");
    const parsedDoc = yaml.parseDocument(compose, { uniqueKeys: true });
    if (parsedDoc.errors.length > 0) {
      console.error("YAML syntax errors in docker-compose.qa.yml:", parsedDoc.errors);
      process.exit(1);
    }
    const doc = parsedDoc.toJS();
    if (!doc || typeof doc.services !== "object" || doc.services === null) {
      console.error("Missing services map in docker-compose.qa.yml");
      process.exit(1);
    }
    const requiredServices = [
      "qa-runner",
      "qa-bash",
      "qa-bdd-sut",
      "qa-bdd",
      "qa-e2e",
      "qa-perf",
      "qa-dast",
      "qa-chaos",
      "zap",
    ];
    for (const name of requiredServices) {
      if (!doc.services[name]) {
        console.error("Missing required compose service:", name);
        process.exit(1);
      }
    }
    if (!/^sinfallas\/karatelabs:.*@sha256:[0-9a-f]{64}$/.test(String(doc.services["qa-bdd"].image ?? ""))) {
      console.error("qa-bdd must use digest-pinned sinfallas/karatelabs image");
      process.exit(1);
    }
    if (doc.networks?.qa_bdd_internal?.internal !== true) {
      console.error("networks.qa_bdd_internal.internal must be true");
      process.exit(1);
    }
    const roServices = new Set(["qa-bash", "qa-bdd", "qa-bdd-sut", "qa-e2e", "qa-perf", "qa-dast", "qa-chaos", "zap"]);
    for (const [name, svc] of Object.entries(doc.services)) {
      if (typeof svc.user !== "string" || svc.user.length === 0 || /^(root|0(:0)?)$/.test(svc.user)) {
        console.error("Service must declare non-root user:", name, svc.user);
        process.exit(1);
      }
      if (!Array.isArray(svc.security_opt) || !svc.security_opt.includes("no-new-privileges:true")) {
        console.error("Service missing no-new-privileges:true:", name);
        process.exit(1);
      }
      if (!Array.isArray(svc.cap_drop) || !svc.cap_drop.includes("ALL")) {
        console.error("Service missing cap_drop ALL:", name);
        process.exit(1);
      }
      if (String(svc.restart) !== "no") {
        console.error("Service restart must be no:", name, svc.restart);
        process.exit(1);
      }
      if (svc.pull_policy === "missing") {
        console.error("Service must not use pull_policy: missing:", name);
        process.exit(1);
      }
      if (svc.build) {
        if (svc.build.dockerfile !== "Dockerfile.qa") {
          console.error("Local build service must use Dockerfile.qa:", name);
          process.exit(1);
        }
      } else if (!/@sha256:[0-9a-f]{64}$/.test(String(svc.image ?? ""))) {
        console.error("External service image must be pinned by @sha256 digest:", name, svc.image);
        process.exit(1);
      }
      const vols = Array.isArray(svc.volumes) ? svc.volumes.map(String) : [];
      if (vols.some((v) => v.includes("/var/run/docker.sock"))) {
        console.error("Forbidden docker.sock mount in service:", name);
        process.exit(1);
      }
      if (roServices.has(name) && !vols.some((v) => v.endsWith(":ro"))) {
        console.error("Service must mount repository read-only (:ro):", name);
        process.exit(1);
      }
    }
    const files = [
      "Dockerfile",
      "Dockerfile.qa",
      "docker-compose.qa.yml",
      "Makefile",
      "scripts/certify-11x.sh",
      "scripts/publicar-mcp.sh",
      "scripts/smoke-npmjs-install.sh",
      "scripts/qa-docker-smoke.sh",
      "docs/LIVE_CHR_TESTING.md",
      "docs/LIVE_CHR_TESTING.es.md",
    ];
    const digests = new Set();
    const re = /sinfallas\/base-node-ionic:26@sha256:([0-9a-f]{64})/g;
    for (const rel of files) {
      const text = fs.readFileSync(path.join(root, rel), "utf8");
      const matches = [...text.matchAll(re)].map((m) => m[1]);
      if (matches.length === 0) {
        console.error("Missing pinned Node 26 digest in", rel);
        process.exit(1);
      }
      for (const d of matches) digests.add(d);
    }
    if (digests.size !== 1) {
      console.error("Drifted Node 26 digests across repo:", [...digests]);
      process.exit(1);
    }
  ' "${REPO_ROOT}"
  [ "$status" -eq 0 ]
}

@test "Makefile qa-zap recipe runs down --remove-orphans and propagates non-zero exit when zap fails" {
  FAKE_BIN="${TMP_DIR}/bin"
  LOG_FILE="${TMP_DIR}/qa-zap-docker.log"
  RECIPE_SH="${TMP_DIR}/qa-zap-recipe.sh"
  mkdir -p "${FAKE_BIN}"

  node -e '
    const fs = require("node:fs");
    const lines = fs.readFileSync(process.argv[1], "utf8").split("\n");
    const start = lines.findIndex((l) => /^qa-zap:/.test(l));
    if (start === -1) process.exit(1);
    const composeQa = "QA_UID=\"1000\" QA_GID=\"1000\" docker compose -f docker-compose.qa.yml";
    const composeRun = composeQa + " run --rm -T";
    const out = [];
    let continued = false;
    for (let i = start + 1; i < lines.length; i += 1) {
      if (!lines[i].startsWith("\t")) break;
      let cmd = lines[i].slice(1);
      if (!continued && cmd.startsWith("@")) cmd = cmd.slice(1);
      cmd = cmd.split("$(COMPOSE_RUN)").join(composeRun).split("$(COMPOSE_QA)").join(composeQa).split("$$").join("$");
      out.push(cmd);
      continued = cmd.trimEnd().endsWith("\\");
    }
    fs.writeFileSync(process.argv[2], out.join("\n") + "\n", "utf8");
  ' "${MAKEFILE}" "${RECIPE_SH}"

  cat >"${FAKE_BIN}/docker" <<EOF
#!/usr/bin/env bash
printf 'docker %s\n' "\$*" >> "${LOG_FILE}"
if [[ "\$*" == *"--profile dast run --rm -T zap"* ]]; then
  exit 1
fi
exit 0
EOF
  chmod +x "${FAKE_BIN}/docker"

  run bash -c 'cd "$1" && PATH="$2" /bin/sh "$3"' _ "${TMP_DIR}" "${FAKE_BIN}:${PATH}" "${RECIPE_SH}"
  [ "$status" -eq 1 ]
  grep -Fq 'up -d --wait qa-bdd-sut' "${LOG_FILE}"
  grep -Fq -- '--profile dast run --rm -T zap' "${LOG_FILE}"
  grep -Fq -- '--profile dast down --remove-orphans' "${LOG_FILE}"
  run grep -Fq 'qa-runner' "${LOG_FILE}"
  [ "$status" -ne 0 ]
}

@test "Makefile qa-all includes qa-ai-evals, qa-docker, and qa-sbom, and Promptfoo uses real offline provider (not echo)" {
  local qa_all_line
  qa_all_line="$(grep -E '^qa-all:' "${MAKEFILE}")"
  [[ "${qa_all_line}" == *"qa-ai-evals"* ]]
  [[ "${qa_all_line}" == *"qa-docker"* ]]
  [[ "${qa_all_line}" == *"qa-sbom"* ]]
  run grep -E '^[[:space:]]*-[[:space:]]+id:[[:space:]]*echo' "${REPO_ROOT}/ai-evals/promptfooconfig.yaml"
  [ "$status" -ne 0 ]
  grep -Fq 'mcpOfflineProvider.mjs' "${REPO_ROOT}/ai-evals/promptfooconfig.yaml"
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
