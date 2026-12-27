#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"
}

@test "Task 14: enterprise governance files, shared certify-11x.sh orchestrator and design spec exist" {
  [ -f "${REPO_ROOT}/.github/CODEOWNERS" ]
  [ -x "${REPO_ROOT}/.agents/scripts/certify_task_completion.sh" ]
  [ -x "${REPO_ROOT}/scripts/certify-11x.sh" ]
  [ -x "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" ]
  grep -q 'scripts/certify-11x\.sh' "${REPO_ROOT}/.agents/scripts/certify_task_completion.sh"
  [ -f "${REPO_ROOT}/GEMINI_EXTENSION.es.md" ]
  [ -f "${REPO_ROOT}/docs/superpowers/specs/2026-12-08-mcp-mikrotik-rest-v140-design.md" ]
  [ ! -e "${REPO_ROOT}/docs/superpowers/specs/2026-12-06-mcp-mikrotik-rest-design.md" ]
}

@test "Task 14: assets/SKILL.md stays strictly below 20,480 bytes" {
  local size
  size="$(wc -c < "${REPO_ROOT}/assets/SKILL.md" | tr -d '[:space:]')"
  [ "${size}" -gt 0 ]
  [ "${size}" -lt 20480 ]
}

@test "Task 14: zero stale GHCR OCI, GitHub Actions, output_path?, 22 MCP, or 44 runtime claims" {
  run node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const root = process.argv[1];
    const forbidden = [
      /ghcr\.io\/tecno-consultores\/mcp-mikrotik-rest/,
      /zero GitHub Actions/i,
      /sin GitHub Actions/i,
      /output_path\?/,
      /syslog_remote\?/,
      /tests\/unit\/realTimeoutsAndSockets\.test\.ts/,
      /22 MCP/,
      /44 runtime/,
    ];
    const targets = [
      path.join(root, "server.json"),
      path.join(root, ".env.example"),
      path.join(root, "assets/SKILL.md"),
      path.join(root, "AGENTS.md"),
      path.join(root, "TESTING.md"),
      path.join(root, "TESTING.es.md"),
      path.join(root, "SECURITY.md"),
      path.join(root, "SECURITY.es.md"),
      path.join(root, "ROADMAP.md"),
      path.join(root, "ROADMAP.es.md"),
    ];
    for (const f of fs.readdirSync(root)) {
      if (/^README.*\.md$/.test(f)) targets.push(path.join(root, f));
    }
    for (const dir of ["docs", "scripts"]) {
      const stack = [path.join(root, dir)];
      while (stack.length > 0) {
        const cur = stack.pop();
        for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
          const full = path.join(cur, ent.name);
          if (ent.isDirectory()) {
            if (ent.name === "superpowers") continue;
            stack.push(full);
          } else if (ent.isFile()) {
            if (dir === "scripts" && ent.name === "verify-governance.mjs") continue;
            targets.push(full);
          }
        }
      }
    }
    const hits = [];
    for (const file of targets) {
      if (!fs.existsSync(file)) continue;
      const lines = fs.readFileSync(file, "utf8").split("\n");
      lines.forEach((line, idx) => {
        for (const re of forbidden) {
          if (re.test(line)) {
            hits.push(`${path.relative(root, file)}:${idx + 1}: matched ${re}`);
          }
        }
      });
    }
    if (hits.length > 0) {
      console.error(hits.join("\n"));
      process.exit(1);
    }
  ' "${REPO_ROOT}"
  [ "$status" -eq 0 ]
}

@test "Task 14: 1:1 EN/ES markdown parity and matching H2 heading counts in root and docs/" {
  run node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const root = process.argv[1];
    const skipRoot = new Set(["AGENTS.md", "CLAUDE.md", "implementacion.md", "AUDITORIA_DEBATE.md"]);
    const dirs = [root, path.join(root, "docs")];
    const errors = [];
    for (const dir of dirs) {
      const files = fs.readdirSync(dir).filter((f) => f.endsWith(".md") && !f.endsWith(".es.md"));
      for (const enFile of files) {
        if (dir === root && skipRoot.has(enFile)) continue;
        const esFile = enFile.replace(/\.md$/, ".es.md");
        const enPath = path.join(dir, enFile);
        const esPath = path.join(dir, esFile);
        if (!fs.existsSync(esPath)) {
          errors.push(`Missing Spanish counterpart: ${path.relative(root, esPath)}`);
          continue;
        }
        const countH2 = (p) => fs.readFileSync(p, "utf8").split("\n").filter((l) => /^## /.test(l)).length;
        const enH2 = countH2(enPath);
        const esH2 = countH2(esPath);
        if (enH2 !== esH2) {
          errors.push(`H2 count mismatch for ${path.relative(root, enPath)} (${enH2}) vs ${path.relative(root, esPath)} (${esH2})`);
        }
      }
    }
    if (errors.length > 0) {
      console.error(errors.join("\n"));
      process.exit(1);
    }
  ' "${REPO_ROOT}"
  [ "$status" -eq 0 ]
}

@test "Task 14: generar-sbom-cyclonedx.sh produces deterministic CycloneDX 1.5 JSON SBOM offline" {
  local out_sbom="${BATS_TEST_TMPDIR}/sbom.cdx.json"
  run env SBOM_DIRECT_NODE=1 SBOM_OUT_FILE="${out_sbom}" "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh"
  [ "$status" -eq 0 ]
  [ -f "${out_sbom}" ]
  run node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const sbom = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const pkg = JSON.parse(fs.readFileSync(path.join(process.argv[2], "package.json"), "utf8"));
    if (sbom.bomFormat !== "CycloneDX" || sbom.specVersion !== "1.5") {
      console.error("Invalid CycloneDX header:", sbom.bomFormat, sbom.specVersion);
      process.exit(1);
    }
    if (sbom.metadata?.component?.version !== pkg.version) {
      console.error("Unexpected component version:", sbom.metadata?.component?.version, "expected:", pkg.version);
      process.exit(1);
    }
    const byName = new Map((sbom.components || []).map((c) => [c.name, c]));
    for (const req of ["@modelcontextprotocol/sdk", "undici", "yaml", "zod"]) {
      const comp = byName.get(req);
      if (!comp || comp.scope !== "required") {
        console.error("Missing or non-required runtime dependency in SBOM:", req, comp?.scope);
        process.exit(1);
      }
    }
    const leakedPnpm = (sbom.components || []).filter((c) => c.name.startsWith("@pnpm/exe."));
    if (leakedPnpm.length > 0) {
      console.error("SBOM leaked packageManagerDependencies binaries:", leakedPnpm.map((c) => c.name));
      process.exit(1);
    }
    const requiredTransitive = byName.get("ajv");
    if (!requiredTransitive || requiredTransitive.scope !== "required") {
      console.error("Expected transitive runtime dep ajv to have scope=required, got:", requiredTransitive?.scope);
      process.exit(1);
    }
    const devDep = byName.get("vitest");
    if (devDep && devDep.scope !== "optional") {
      console.error("Expected devDependency vitest to have scope=optional, got:", devDep.scope);
      process.exit(1);
    }
  ' "${out_sbom}" "${REPO_ROOT}"
  [ "$status" -eq 0 ]

  local out_sbom_2="${BATS_TEST_TMPDIR}/sbom-2.cdx.json"
  run env SBOM_DIRECT_NODE=1 SBOM_OUT_FILE="${out_sbom_2}" "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh"
  [ "$status" -eq 0 ]
  cmp -s "${out_sbom}" "${out_sbom_2}"
}

@test "REQ-313: verify-governance.mjs fails closed on manifest version drift, stale doc claims, missing CHANGELOG heading, and >100-char server description" {
  local copy_dir="${BATS_TEST_TMPDIR}/gov-copy"
  mkdir -p "${copy_dir}/.agents/scripts" "${copy_dir}/.claude-plugin" "${copy_dir}/.github" "${copy_dir}/architecture" "${copy_dir}/docs" "${copy_dir}/scripts" "${copy_dir}/assets"
  cp -a "${REPO_ROOT}/.qa-11x.json" "${REPO_ROOT}/AGENTS.md" "${REPO_ROOT}/package.json" "${REPO_ROOT}/server.json" \
    "${REPO_ROOT}/gemini-extension.json" "${REPO_ROOT}/GEMINI_EXTENSION.md" "${REPO_ROOT}/GEMINI_EXTENSION.es.md" \
    "${REPO_ROOT}/README.md" "${REPO_ROOT}/README.es.md" "${REPO_ROOT}/CHANGELOG.md" "${REPO_ROOT}/CHANGELOG.es.md" \
    "${REPO_ROOT}/TESTING.md" "${REPO_ROOT}/TESTING.es.md" "${REPO_ROOT}/SECURITY.md" "${REPO_ROOT}/SECURITY.es.md" \
    "${REPO_ROOT}/ROADMAP.md" "${REPO_ROOT}/ROADMAP.es.md" "${copy_dir}/"
  cp -a "${REPO_ROOT}/.agents/boundaries.json" "${copy_dir}/.agents/"
  if [ -f "${REPO_ROOT}/.agents/scripts/certify_task_completion.sh" ]; then
    cp -a "${REPO_ROOT}/.agents/scripts/certify_task_completion.sh" "${copy_dir}/.agents/scripts/"
  fi
  cp -a "${REPO_ROOT}/.claude-plugin/plugin.json" "${REPO_ROOT}/.claude-plugin/marketplace.json" "${copy_dir}/.claude-plugin/"
  cp -a "${REPO_ROOT}/.github/CODEOWNERS" "${copy_dir}/.github/"
  cp -a "${REPO_ROOT}/architecture/mcp-mikrotik-rest.calm.json" "${copy_dir}/architecture/"
  cp -a "${REPO_ROOT}/scripts/certify-11x.sh" "${REPO_ROOT}/scripts/generar-sbom-cyclonedx.sh" "${REPO_ROOT}/scripts/verify-governance.mjs" "${copy_dir}/scripts/"
  cp -a "${REPO_ROOT}/assets/SKILL.md" "${copy_dir}/assets/"
  cp -a "${REPO_ROOT}"/docs/*.md "${copy_dir}/docs/"

  # Baseline passes
  run bash -c "cd '${copy_dir}' && node scripts/verify-governance.mjs"
  [ "$status" -eq 0 ]

  # 1. Manifest version drift fails
  node -e 'const fs=require("node:fs");const p=process.argv[1];const j=JSON.parse(fs.readFileSync(p,"utf8"));j.version="0.0.1";fs.writeFileSync(p,JSON.stringify(j,null,2));' "${copy_dir}/server.json"
  run bash -c "cd '${copy_dir}' && node scripts/verify-governance.mjs"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Version mismatch"* ]]
  cp -a "${REPO_ROOT}/server.json" "${copy_dir}/server.json"

  # 2. >100-char server.json description fails
  node -e 'const fs=require("node:fs");const p=process.argv[1];const j=JSON.parse(fs.readFileSync(p,"utf8"));j.description="x".repeat(105);fs.writeFileSync(p,JSON.stringify(j,null,2));' "${copy_dir}/server.json"
  run bash -c "cd '${copy_dir}' && node scripts/verify-governance.mjs"
  [ "$status" -eq 1 ]
  [[ "$output" == *"<= 100 chars"* ]]
  cp -a "${REPO_ROOT}/server.json" "${copy_dir}/server.json"

  # 3. Stale doc claim fails
  printf '\nLegacy 22 MCP tools reference.\n' >>"${copy_dir}/README.md"
  run bash -c "cd '${copy_dir}' && node scripts/verify-governance.mjs"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Stale governance claim"* ]]
  cp -a "${REPO_ROOT}/README.md" "${copy_dir}/README.md"

  # 4. Missing CHANGELOG.es.md heading fails
  printf '# Changelog\n' >"${copy_dir}/CHANGELOG.es.md"
  run bash -c "cd '${copy_dir}' && node scripts/verify-governance.mjs"
  [ "$status" -eq 1 ]
  [[ "$output" == *"missing release heading"* ]]
}
