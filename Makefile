# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit mutation bdd perf dast chaos bats docker all \
	qa-install qa-build qa-lint qa-format qa-typecheck qa-unit qa-mutation \
	qa-bats qa-bdd qa-perf qa-dast qa-chaos qa-docker qa-security qa-pack \
	qa-all smoke-npm sync-governance certify publish-mcp-dry publish-mcp \
	publish-mcp-registry clean

NODE_IMAGE := sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4
BASH_QA_IMAGE := sinfallas/base-bash-qa@sha256:a8f15e0f0dd31ed0184f6ba9e7d7a096c27b6e1c5a19cac35c277a50145dab8e
QA_UID := $(shell id -u)
QA_GID := $(shell id -g)

DOCKER_NODE_OFFLINE = docker run --rm --restart=no --network none \
	--security-opt=no-new-privileges:true --cap-drop=ALL \
	-u "$(QA_UID):$(QA_GID)" \
	-e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
	-e NODE_OPTIONS="--max-old-space-size=4096" \
	-v "$(CURDIR):/app" -w /app \
	$(NODE_IMAGE)

DOCKER_NODE_NET = docker run --rm --restart=no \
	--security-opt=no-new-privileges:true --cap-drop=ALL \
	-u "$(QA_UID):$(QA_GID)" \
	-e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
	-e NODE_OPTIONS="--max-old-space-size=4096" \
	-v "$(CURDIR):/app" -w /app \
	$(NODE_IMAGE)

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Ephemeral Non-Root Docker):"
	@echo "  make qa-install      Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build        Compile TypeScript dist/ bundle"
	@echo "  make qa-lint         Run TypeScript typecheck + ESLint (--max-warnings 0)"
	@echo "  make qa-format       Run Prettier format check"
	@echo "  make qa-unit         Run Vitest suite with >=95% coverage thresholds"
	@echo "  make qa-bats         Run ShellCheck + BATS Bash script tests"
	@echo "  make qa-bdd          Run Karate 2.1.4 BDD HTTP contract suite"
	@echo "  make qa-perf         Run HTTP load/stress & rate-limit resilience benchmark"
	@echo "  make qa-dast         Run active OWASP HTTP security DAST audit"
	@echo "  make qa-chaos        Run fault-injection chaos resilience suite"
	@echo "  make qa-docker       Build production Dockerfile and smoke-test non-root UID 10001"
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod & Trivy IaC/secret/CVE scan"
	@echo "  make qa-pack         Verify npm pack --dry-run and isolated .tgz smoke test"
	@echo "  make smoke-npm       Run clean-room npx smoke test against live registry.npmjs.org"
	@echo "  make qa-all          Run full offline QA gate (lint, format, unit, bats, bdd, perf, dast, chaos, pack, governance)"
	@echo "  make sync-governance Verify all 6 manifests, CALM architecture, and bilingual docs"
	@echo "  make certify         Run full Enterprise QA-11X certification pipeline"
	@echo "  make publish-mcp-dry Dry-run npmjs + Official MCP Registry validation in local Docker"
	@echo "  make publish-mcp     Publish to npmjs + Official MCP Registry in local Docker (.env)"
	@echo "  make clean           Clean L1 ephemeral caches (preserving reports/)"

qa-install:
	$(DOCKER_NODE_NET) pnpm install --frozen-lockfile --ignore-scripts

qa-build:
	$(DOCKER_NODE_OFFLINE) pnpm run build

qa-typecheck:
	$(DOCKER_NODE_OFFLINE) pnpm run typecheck

qa-lint:
	$(DOCKER_NODE_OFFLINE) sh -c "pnpm run typecheck && pnpm run lint"

qa-format:
	$(DOCKER_NODE_OFFLINE) pnpm run format:check

qa-unit:
	$(DOCKER_NODE_OFFLINE) pnpm run test:unit

qa-bats:
	docker run --rm --restart=no --network none \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(CURDIR):/app:ro" -w /app \
		$(BASH_QA_IMAGE) sh -c "shellcheck scripts/*.sh && bats test/*.bats"

qa-bdd: qa-build
	QA_UID="$(QA_UID)" QA_GID="$(QA_GID)" docker compose -f docker-compose.qa.yml run --rm qa-bdd; \
		rc=$$?; \
		QA_UID="$(QA_UID)" QA_GID="$(QA_GID)" docker compose -f docker-compose.qa.yml down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-perf:
	$(DOCKER_NODE_OFFLINE) node test/load-test.mjs

qa-dast:
	$(DOCKER_NODE_OFFLINE) node test/dast-audit.mjs

qa-chaos:
	$(DOCKER_NODE_OFFLINE) node test/chaos-test.mjs

qa-docker:
	docker build -t mcp-mikrotik-rest:qa-smoke .
	docker run --rm --restart=no --network none --read-only \
		--tmpfs /tmp:size=32M,noexec,nosuid,nodev \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		mcp-mikrotik-rest:qa-smoke --version
	docker run --rm --restart=no --network none --read-only \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		--entrypoint sh mcp-mikrotik-rest:qa-smoke -c 'test "$$(id -u)" = "10001"'

qa-mutation:
	$(DOCKER_NODE_OFFLINE) sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$$# -gt 0 ]; do if [ \"\$$1\" = \"--ppid\" ] && [ -n \"\$$2\" ]; then ppid=\"\$$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$$f\" ] || continue; line=\$$(cat \"\$$f\" 2>/dev/null) || continue; rest=\$${line##*) }; set -- \$$rest; if [ \"\$$2\" = \"\$$ppid\" ]; then pid=\$${f#/proc/}; echo \"\$${pid%/stat}\"; found=1; fi; done" "[ \"\$$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$$PATH"; fi && pnpm run test:mutation'

qa-security:
	$(DOCKER_NODE_NET) pnpm audit --prod --audit-level=high
	./scripts/auditar-infra.sh

qa-pack:
	$(DOCKER_NODE_OFFLINE) sh -c '\
		test -f dist/cli.js || npm run build; \
		npm pack --dry-run && \
		TMP_DIR=$$(mktemp -d /tmp/mcp-mikrotik-smoke.XXXXXX) && \
		trap "rm -rf $$TMP_DIR" EXIT && \
		TGZ=$$(npm pack --pack-destination "$$TMP_DIR" | tail -n 1) && \
		mkdir -p "$$TMP_DIR/extract" && \
		tar -xzf "$$TMP_DIR/$$TGZ" -C "$$TMP_DIR/extract" && \
		test -f "$$TMP_DIR/extract/package/dist/cli.js" && \
		test -f "$$TMP_DIR/extract/package/assets/SKILL.md" && \
		test -f "$$TMP_DIR/extract/package/README.md" && \
		test ! -f "$$TMP_DIR/extract/package/implementacion.md" && \
		ln -s /app/node_modules "$$TMP_DIR/extract/package/node_modules" && \
		ln -s "$$TMP_DIR/extract/package/dist/cli.js" "$$TMP_DIR/mcp-mikrotik-rest" && \
		SYM_VER=$$("$$TMP_DIR/mcp-mikrotik-rest" --version) && \
		test -n "$$SYM_VER" && echo "$$SYM_VER" && \
		"$$TMP_DIR/mcp-mikrotik-rest" --help >/dev/null \
	'

sync-governance:
	$(DOCKER_NODE_OFFLINE) node -e '\
		const fs = require("node:fs"); \
		const required = [ \
			".qa-11x.json", "AGENTS.md", ".agents/boundaries.json", \
			"architecture/mcp-mikrotik-rest.calm.json", "server.json", \
			".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", \
			"gemini-extension.json", "README.md", "README.es.md", \
			"CHANGELOG.md", "CHANGELOG.es.md", "TESTING.md", "TESTING.es.md", \
			"SECURITY.md", "SECURITY.es.md", "ROADMAP.md", "ROADMAP.es.md" \
		]; \
		for (const f of required) { \
			if (!fs.existsSync(f)) { console.error("Missing required governance file:", f); process.exit(1); } \
		} \
		const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")); \
		const srv = JSON.parse(fs.readFileSync("server.json", "utf8")); \
		const plugin = JSON.parse(fs.readFileSync(".claude-plugin/plugin.json", "utf8")); \
		const market = JSON.parse(fs.readFileSync(".claude-plugin/marketplace.json", "utf8")); \
		const gemini = JSON.parse(fs.readFileSync("gemini-extension.json", "utf8")); \
		const calm = JSON.parse(fs.readFileSync("architecture/mcp-mikrotik-rest.calm.json", "utf8")); \
		if (pkg.mcpName !== srv.name) { console.error("mcpName mismatch"); process.exit(1); } \
		const calmVer = calm.metadata?.[0]?.["qa-11x"]?.version; \
		if (!Array.isArray(srv.packages) || srv.packages.length < 2) { \
			console.error("server.json must declare both npm and oci packages"); process.exit(1); \
		} \
		const regTypes = new Set(srv.packages.map((p) => p?.registryType)); \
		if (!regTypes.has("npm") || !regTypes.has("oci")) { \
			console.error("server.json packages must include npm and oci"); process.exit(1); \
		} \
		const versionChecks = [ \
			["server.json", srv.version], \
			["plugin.json", plugin.version], \
			["marketplace.json", market.plugins?.[0]?.version], \
			["gemini-extension.json", gemini.version], \
			["calm.json", calmVer] \
		]; \
		srv.packages.forEach((p, idx) => { \
			versionChecks.push(["server.json#packages[" + idx + "](" + (p?.registryType ?? "unknown") + ")", p?.version]); \
		}); \
		for (const [label, v] of versionChecks) { \
			if (v !== pkg.version) { console.error("Version mismatch in", label, v, "!=", pkg.version); process.exit(1); } \
		} \
		if (!Array.isArray(calm.nodes) || calm.nodes.length < 4 || !Array.isArray(calm.relationships) || calm.relationships.length < 3) { \
			console.error("Invalid CALM architecture graph"); process.exit(1); \
		} \
		console.log("Governance & CALM parity verified OK for", pkg.name, pkg.version, "(" + srv.packages.length + " registry packages)"); \
	'

lint: qa-lint
unit: qa-unit
mutation: qa-mutation
bats: qa-bats
bdd: qa-bdd
perf: qa-perf
dast: qa-dast
chaos: qa-chaos
docker: qa-docker
all: qa-all

qa-all: qa-lint qa-format qa-unit qa-bats qa-bdd qa-perf qa-dast qa-chaos qa-pack sync-governance

smoke-npm:
	./scripts/smoke-npmjs-install.sh

certify: qa-all qa-docker qa-mutation qa-security

publish-mcp-dry:
	./scripts/publicar-mcp.sh --dry-run --registry

publish-mcp:
	./scripts/publicar-mcp.sh --registry

publish-mcp-registry:
	./scripts/publicar-mcp.sh --registry-only

clean:
	./scripts/limpieza.sh
