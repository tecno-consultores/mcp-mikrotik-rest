# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit mutation bdd e2e perf dast chaos bats zap docker sbom all \
	qa-install qa-build qa-lint qa-format qa-typecheck qa-unit qa-mutation \
	qa-bats qa-bdd qa-e2e qa-perf qa-dast qa-chaos qa-zap qa-docker \
	qa-security qa-sbom qa-pack qa-all smoke-npm sync-governance certify \
	publish-mcp-dry publish-mcp publish-mcp-registry clean

NODE_IMAGE := sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4
QA_UID := $(shell id -u)
QA_GID := $(shell id -g)

COMPOSE_QA = QA_UID="$(QA_UID)" QA_GID="$(QA_GID)" docker compose -f docker-compose.qa.yml
COMPOSE_RUN = $(COMPOSE_QA) run --rm -T

DOCKER_NODE_NET = docker run --rm --restart=no \
	--security-opt=no-new-privileges:true --cap-drop=ALL \
	-u "$(QA_UID):$(QA_GID)" \
	-e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
	-e NODE_OPTIONS="--max-old-space-size=4096" \
	-v "$(CURDIR):/app" -w /app \
	$(NODE_IMAGE)

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Ephemeral Non-Root Docker via docker-compose.qa.yml):"
	@echo "  make qa-install      Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build        Compile TypeScript dist/ bundle"
	@echo "  make qa-lint         Run TypeScript typecheck, ESLint (--max-warnings 0), and secret scan"
	@echo "  make qa-format       Run Prettier format check"
	@echo "  make qa-unit         Run Vitest suite with >=95% coverage thresholds"
	@echo "  make qa-bats         Run ShellCheck + BATS tests (bash, zsh, fish) in qa-bash"
	@echo "  make qa-bdd          Run Karate 2.1.4 BDD HTTP contract suite against qa-bdd-sut"
	@echo "  make qa-e2e          Run headless Chromium Playwright + axe-core widget E2E suite"
	@echo "  make qa-perf         Run HTTP load/stress & rate-limit resilience benchmark"
	@echo "  make qa-dast         Run active OWASP HTTP security DAST audit"
	@echo "  make qa-chaos        Run fault-injection & Safe Mode blackout rollback chaos suite"
	@echo "  make qa-zap          Run authenticated OWASP ZAP scan against qa-bdd-sut"
	@echo "  make qa-docker       Build local Dockerfile and smoke-test non-root UID 10001"
	@echo "  make qa-mutation     Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security     Run pnpm audit --prod, secret scan & Trivy IaC/CVE scan"
	@echo "  make qa-sbom         Generate deterministic offline CycloneDX 1.5 SBOM"
	@echo "  make qa-pack         Verify npm pack --dry-run and isolated .tgz smoke test"
	@echo "  make smoke-npm       Run clean-room npx smoke test against live registry.npmjs.org"
	@echo "  make qa-all          Run full PR QA gate (lint, format, unit, bats, bdd, e2e, perf, dast, chaos, pack, governance)"
	@echo "  make sync-governance Verify all 6 manifests, CALM architecture, and bilingual docs"
	@echo "  make certify         Run full Enterprise QA-11X certification pipeline"
	@echo "  make publish-mcp-dry Dry-run npmjs + Official MCP Registry validation in local Docker"
	@echo "  make publish-mcp     Publish to npmjs + Official MCP Registry in local Docker (.env)"
	@echo "  make clean           Clean L1 ephemeral caches (preserving reports/ and dist/)"

qa-install:
	$(DOCKER_NODE_NET) pnpm install --frozen-lockfile --ignore-scripts

qa-build:
	$(COMPOSE_RUN) qa-runner pnpm run build

qa-typecheck:
	$(COMPOSE_RUN) qa-runner pnpm run typecheck

qa-lint:
	$(COMPOSE_RUN) qa-runner sh -c "pnpm run typecheck && pnpm run lint"
	./scripts/verificar-secretos.sh

qa-format:
	$(COMPOSE_RUN) qa-runner pnpm run format:check

qa-unit:
	$(COMPOSE_RUN) qa-runner pnpm run test:unit

qa-bats: qa-build
	@docker image inspect mcp-mikrotik-rest-qa-bash:local >/dev/null 2>&1 || $(COMPOSE_QA) build qa-bash
	$(COMPOSE_RUN) qa-bash

qa-bdd: qa-build
	$(COMPOSE_QA) up -d --wait qa-bdd-sut && $(COMPOSE_RUN) qa-bdd; \
		rc=$$?; \
		$(COMPOSE_QA) down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-e2e: qa-build
	@docker image inspect mcp-mikrotik-rest-qa-e2e:local >/dev/null 2>&1 || $(COMPOSE_QA) build qa-e2e
	$(COMPOSE_RUN) qa-e2e

qa-perf: qa-build
	$(COMPOSE_RUN) qa-perf

qa-dast: qa-build
	$(COMPOSE_RUN) qa-dast

qa-chaos: qa-build
	$(COMPOSE_RUN) qa-chaos

qa-zap: qa-build
	mkdir -p reports
	@set -eu; \
		export BDD_BEARER_TOKEN="fake-bdd-fixture-bearer-token-0123456789abcdef"; \
		$(COMPOSE_QA) up -d --wait qa-bdd-sut && $(COMPOSE_QA) --profile dast run --rm -T zap; \
		rc=$$?; \
		$(COMPOSE_QA) --profile dast down --remove-orphans >/dev/null 2>&1 || true; \
		exit $$rc

qa-docker:
	docker build -t mcp-mikrotik-rest:qa-smoke .
	docker run --rm --restart=no --network none --read-only \
		--tmpfs /tmp:size=32M,noexec,nosuid,nodev \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		mcp-mikrotik-rest:qa-smoke --version | grep -Fx "1.4.0"
	docker run --rm --restart=no --network none --read-only \
		--security-opt=no-new-privileges:true --cap-drop=ALL \
		--entrypoint sh mcp-mikrotik-rest:qa-smoke -c 'test "$$(id -u)" = "10001"'
	@set -euo pipefail; \
		CID=$$(docker run -d --rm --network none --read-only \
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
			mcp-mikrotik-rest:qa-smoke serve --transport http --port 3000 --read-only); \
		trap 'docker rm -f "$$CID" >/dev/null 2>&1 || true' EXIT; \
		docker exec "$$CID" node -e '\
			(async () => { \
				const url = "http://127.0.0.1:3000/mcp"; \
				let ready = false; \
				for (let i = 0; i < 30; i += 1) { \
					try { \
						const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }); \
						if (r.status === 401) { ready = true; break; } \
					} catch {} \
					await new Promise((res) => setTimeout(res, 150)); \
				} \
				if (!ready) { console.error("HTTP container never returned 401 on /mcp"); process.exit(1); } \
				const authed = await fetch(url, { \
					method: "POST", \
					headers: { authorization: "Bearer fake-docker-bearer-token-0123456789abcdef", "content-type": "application/json", accept: "application/json, text/event-stream" }, \
					body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }) \
				}); \
				const text = await authed.text(); \
				if (authed.status !== 200 || !text.includes("mikrotik_get_router_health")) { \
					console.error("Authenticated /mcp probe failed:", authed.status, text.slice(0, 200)); process.exit(1); \
				} \
				console.log("Docker live HTTP smoke OK (401 unauth + 200 tools/list + UID 10001 read-only)"); \
			})().catch((e) => { console.error(e); process.exit(1); });' && \
		docker exec "$$CID" node -e 'fetch("http://127.0.0.1:3000/mcp",{method:"POST",signal:AbortSignal.timeout(3000)}).then(r=>process.exit([200,401,405].includes(r.status)?0:1)).catch(()=>process.exit(1))'

qa-mutation:
	$(COMPOSE_RUN) qa-runner sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$$# -gt 0 ]; do if [ \"\$$1\" = \"--ppid\" ] && [ -n \"\$$2\" ]; then ppid=\"\$$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$$f\" ] || continue; line=\$$(cat \"\$$f\" 2>/dev/null) || continue; rest=\$${line##*) }; set -- \$$rest; if [ \"\$$2\" = \"\$$ppid\" ]; then pid=\$${f#/proc/}; echo \"\$${pid%/stat}\"; found=1; fi; done" "[ \"\$$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$$PATH"; fi && pnpm run test:mutation'

qa-security:
	$(DOCKER_NODE_NET) pnpm audit --prod --audit-level=high
	./scripts/verificar-secretos.sh
	./scripts/auditar-infra.sh

qa-sbom:
	./scripts/generar-sbom-cyclonedx.sh

qa-pack: qa-build
	$(COMPOSE_RUN) qa-runner sh -c '\
		test -f dist/cli.js || pnpm run build; \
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
	$(COMPOSE_RUN) qa-runner node -e '\
		const fs = require("node:fs"); \
		const required = [ \
			".qa-11x.json", "AGENTS.md", ".agents/boundaries.json", \
			"architecture/mcp-mikrotik-rest.calm.json", "server.json", \
			".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", \
			"gemini-extension.json", "GEMINI_EXTENSION.md", "GEMINI_EXTENSION.es.md", \
			".github/CODEOWNERS", ".agents/scripts/certify_task_completion.sh", \
			"scripts/generar-sbom-cyclonedx.sh", "README.md", "README.es.md", \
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
		if (pkg.version !== "1.4.0") { \
			console.error("Expected package.json version 1.4.0, got", pkg.version); process.exit(1); \
		} \
		if (!Array.isArray(srv.packages) || srv.packages.length !== 1) { \
			console.error("server.json must declare exactly 1 npm registry package (npmjs-only policy)"); process.exit(1); \
		} \
		const regTypes = new Set(srv.packages.map((p) => p?.registryType)); \
		if (!regTypes.has("npm") || regTypes.has("oci")) { \
			console.error("server.json packages must include only npm and never oci"); process.exit(1); \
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
		console.log("Governance & CALM parity verified OK for", pkg.name, pkg.version, "(npmjs-only, 1 registry package)"); \
	'

lint: qa-lint
unit: qa-unit
mutation: qa-mutation
bats: qa-bats
bdd: qa-bdd
e2e: qa-e2e
perf: qa-perf
dast: qa-dast
chaos: qa-chaos
zap: qa-zap
docker: qa-docker
sbom: qa-sbom
all: qa-all

qa-all: qa-lint qa-format qa-unit qa-bats qa-bdd qa-e2e qa-perf qa-dast qa-chaos qa-pack sync-governance

smoke-npm:
	./scripts/smoke-npmjs-install.sh

certify: qa-all qa-zap qa-docker qa-mutation qa-security qa-sbom

publish-mcp-dry:
	./scripts/publicar-mcp.sh --dry-run --registry

publish-mcp:
	./scripts/publicar-mcp.sh --registry

publish-mcp-registry:
	./scripts/publicar-mcp.sh --registry-only

clean:
	./scripts/limpieza.sh
