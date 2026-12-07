# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit mutation all qa-install qa-build qa-lint qa-format qa-typecheck qa-unit qa-mutation qa-security qa-pack qa-all smoke-npm sync-governance certify publish-mcp-dry publish-mcp publish-mcp-registry clean

NODE_IMAGE := sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4
TRIVY_IMAGE := aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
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
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod & Trivy FS scan"
	@echo "  make qa-pack         Verify npm pack --dry-run and isolated .tgz smoke test"
	@echo "  make smoke-npm       Run clean-room npx smoke test against live registry.npmjs.org"
	@echo "  make qa-all          Run full offline QA gate (lint, format, build, unit, pack)"
	@echo "  make sync-governance Verify governance files and CALM architecture"
	@echo "  make certify             Run full Enterprise QA-11X certification pipeline"
	@echo "  make publish-mcp-dry     Dry-run npmjs + Official MCP Registry validation in local Docker"
	@echo "  make publish-mcp         Publish to npmjs + Official MCP Registry in local Docker (.env)"
	@echo "  make publish-mcp-registry Publish server.json to Official MCP Registry only (.env)"
	@echo "  make clean               Clean L1 ephemeral caches (preserving reports/)"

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

qa-mutation:
	$(DOCKER_NODE_OFFLINE) sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$$# -gt 0 ]; do if [ \"\$$1\" = \"--ppid\" ] && [ -n \"\$$2\" ]; then ppid=\"\$$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$$f\" ] || continue; line=\$$(cat \"\$$f\" 2>/dev/null) || continue; rest=\$${line##*) }; set -- \$$rest; if [ \"\$$2\" = \"\$$ppid\" ]; then pid=\$${f#/proc/}; echo \"\$${pid%/stat}\"; found=1; fi; done" "[ \"\$$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$$PATH"; fi && pnpm run test:mutation'

qa-security:
	$(DOCKER_NODE_NET) pnpm audit --prod --audit-level=high
	docker run --rm --restart=no --network none \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$(QA_UID):$(QA_GID)" \
		-e HOME=/tmp \
		-v "$(CURDIR):/app:ro" -w /app \
		$(TRIVY_IMAGE) fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,.local-lab /app || \
	docker run --rm --restart=no --network none \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		-u "$(QA_UID):$(QA_GID)" \
		-e HOME=/tmp \
		-v "$(CURDIR):/app:ro" -w /app \
		$(TRIVY_IMAGE) fs --scanners misconfig,secret --severity HIGH,CRITICAL --exit-code 1 --skip-dirs node_modules,dist,coverage,.stryker-tmp,.git,.local-lab /app

qa-pack:
	$(DOCKER_NODE_OFFLINE) sh -c '\
		npm run build && \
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
		for (const f of [".qa-11x.json", "AGENTS.md", ".agents/boundaries.json", "architecture/mcp-mikrotik-rest.calm.json", "server.json", ".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", "gemini-extension.json", "README.md", "CHANGELOG.md", "TESTING.md", "SECURITY.md", "ROADMAP.md"]) { \
			if (!fs.existsSync(f)) { console.error("Missing required governance file:", f); process.exit(1); } \
		} \
		const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")); \
		const srv = JSON.parse(fs.readFileSync("server.json", "utf8")); \
		if (pkg.mcpName !== srv.name) { console.error("mcpName mismatch"); process.exit(1); } \
		if (pkg.version !== srv.version) { console.error("server.json version mismatch"); process.exit(1); } \
		console.log("Governance sync verified OK for", pkg.name, pkg.version); \
	'

lint: qa-lint

unit: qa-unit

mutation: qa-mutation

all: qa-all

qa-all: qa-lint qa-format qa-build qa-unit qa-pack sync-governance

smoke-npm:
	./scripts/smoke-npmjs-install.sh

certify: qa-all qa-mutation qa-security

publish-mcp-dry:
	./scripts/publicar-mcp.sh --dry-run --registry

publish-mcp:
	./scripts/publicar-mcp.sh --registry

publish-mcp-registry:
	./scripts/publicar-mcp.sh --registry-only

clean:
	rm -rf .stryker-tmp coverage dist *.tgz
