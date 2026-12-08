<!-- SPDX-License-Identifier: MIT -->

# Live CHR Lab Verification & Release Guide

[Leer en Español](./LIVE_CHR_TESTING.es.md) · [README](../README.md) · [Testing & QA](../TESTING.md)

This guide covers three operational workflows:

1. Running the **38-scenario automated live verification suite** (`scripts/live-chr-suite.mjs`, including `--self-test-mock` offline mode and real CHR lab devices covering `place-before` idempotent ordered-chain rollback, multi-step `:do {} on-error={}` + `verify_ping_target` reachable/unreachable auto-rollback, `/rest/console/inspect`, `remote_syslog_siem` RouterOS `>= 7.18` `remote-log-format`, CIS auto-remediation, SARIF 2.1.0 & RoSGrid CLI export, OTLP spans, interactive widgets, HTTP RBAC scoped tokens, compact query, and Ed25519 signed baseline tamper detection).
2. Running the **clean-room `npmjs.org` install smoke test** (`scripts/smoke-npmjs-install.sh`) with zero local files mounted.
3. Publishing a verified `v1.4.0` release to **npmjs** and the **Official MCP Registry** (`npmjs`-only policy; local `Dockerfile` is self-build only).

---

## 1. Preparing a Local Lab CSV (Never Committed)

Create a private `.local-lab/` directory (`0700` permissions — already ignored by `.gitignore`, `.dockerignore`, and Trivy scans) and place your dedicated test CHR credentials in `.local-lab/routers.csv` (`0600` permissions):

```bash
mkdir -p -m 0700 .local-lab
chmod 600 .local-lab/routers.csv
```

Expected CSV headers — both **6-column** (compact) and **10-column** (extended lab fleet) formats are supported automatically:

```csv
# 6-column format
router_id,role,host,port,ros_user,ros_password
r1,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>
r5,ACCESS,10.250.3.45,443,rosgrid_agent,<lab-password>
r6,ACCESS,10.250.3.46,443,rosgrid_agent,<lab-password>

# 10-column format (extended fleet metadata)
router_id,name,role,host,port,ros_user,ros_password,allow_writes,tags,tls_fingerprint_sha256
r1,Edge BGP 01,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>,false,"edge,lab",
```

> **Warning:** Only target dedicated lab/CHR devices in `--write-routers`. Never run live mutation tests against production routers.

---

## 2. Running the Automated 38-Scenario CHR Suite (Rule Zero Docker)

Run the compiled MCP server inside a non-root ephemeral Docker container — either against your real lab (`--network host`) or 100% offline against the built-in hermetic mock fleet (`--self-test-mock`, verified in `tests/integration/liveChrSelfTest.test.ts`):

```bash
# Offline hermetic self-test (38/38 scenarios against MockRouterOsServer + local UDP syslog/OTLP)
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -f docker-compose.qa.yml run --rm -T qa-runner \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --self-test-mock"

# Live CHR lab verification
docker run --rm --restart=no \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  --network host \
  -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
  -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
  -v "$PWD:/app" -w /app \
  sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6"
```

Add `--offline-external` if the lab container has no Internet egress (skips live NIST NVD and `manual.mikrotik.com` queries while keeping all local RouterOS tests active).

### What the 38 Automated Scenarios Validate

| Category                       | Verified Scenarios                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **TLS & Inventory**            | Real SHA-256 TOFU pinning match across all CHRs, live `TLS_PIN_MISMATCH` fail-closed, `0644` & plaintext rejection                                                                                                                                                                                                                                                                                                                         |
| **CLI & Discovery**            | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), MCP tools, 10 SOP prompts, `mikrotik://` resources                                                                                                                                                                                                                                                                                                                        |
| **Adversarial Guard**          | 5-barrier denylist (34 paths, 35 mutating verbs incl. `wg-import` & `show-client-config`), traversal, anti-OOM caps, strict Zod `-32602`                                                                                                                                                                                                                                                                                                   |
| **Diagnostics**                | Microsecond ping RTT (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                                                                                                                                                                   |
| **ISP & Topology**             | BGP/OSPF/MPLS/VRF/PPP/Queues scopes, neighbor/bridge/VLAN/WireGuard/IPsec topology, triage snapshot                                                                                                                                                                                                                                                                                                                                        |
| **Security & Docs**            | All 36 CIS directives (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), offline + live NIST NVD CVEs, MikroTik docs + SSRF block                                                                                                                                                                                                                                                                                                                  |
| **Config Diff**                | Consecutive `rest_snapshot` (zero false drift), baseline traversal rejection, double-lock + live `export_file`                                                                                                                                                                                                                                                                                                                             |
| **Safe Mode 60s**              | Double-lock block, destructive denylist, dynamic `[D]` block, `PUT` -> non-consuming `dry_run` -> wrong code -> live apply -> replay block, `PATCH` boolean rollback (`yes`/`no`), `DELETE` rollback executed live on `/system/scheduler`, singleton `POST ip/dns/set`                                                                                                                                                                     |
| **Natural 30s Rollback (#30)** | **Scenario 30:** Arms a real 30-second `/system/scheduler` rollback on `r5`, inserts a real marker address-list entry, leaves the scheduler untouched until RouterOS's clock expires (~30s), and verifies both automatic entry removal and scheduler self-cleanup (with guaranteed `finally` guard)                                                                                                                                        |
| **WireGuard Live**             | `interface/wireguard` + `peers` full CRUD on `r5`, `private-key === "[REDACTED]"`, `wg-import` / `show-client-config` blocked, peer `DELETE` rollback preserving writable `public-key`, interface `DELETE` rollback restoring the **exact same WireGuard keypair** live on `/system/scheduler`                                                                                                                                             |
| **Static Routes Live**         | `/ip/route` anti-OOM cap, RFC 5737 blackhole route `PUT`/`PATCH`/`DELETE` + live scheduler rollback emitting bare `blackhole` flag and stripping `immediate-gw`/`static`/`ecmp`                                                                                                                                                                                                                                                            |
| **Firewall ACL & Drift**       | Multi-entry `ip/firewall/address-list` + passthrough `ip/firewall/filter` rule triggering real positive drift in `mikrotik_diff_config` and cleanly returning to zero drift                                                                                                                                                                                                                                                                |
| **DNS Static & Lists**         | `interface/list` + `interface/list/member` inspection and `ip/dns/static` `PUT`/`PATCH`/`DELETE` + live scheduler rollback on `r6`                                                                                                                                                                                                                                                                                                         |
| **Corporate Workflow**         | Live validation on `r1`, `r5`, & `caps1` of triage `total_inspected >= 4` + `alerts[]`, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, zero L2 MNDP self-loops, zero `0.0.0.0`/broadcast conntrack spikes, `wireguard_peers`, CAPsMAN `wifi_rf`, and `mtu_blackhole_detected`                                                                                                                                                             |
| **Transports, npmjs & Leak**   | Spawned local `stdio`, Stateless HTTP (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), live `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` against `caps1`, raw zero-secret-leak scanner across every payload                                                                                                                                                                                                       |
| **v1.4.0 Hardening (#31–#38)** | Live `/rest/console/inspect` across `7.21.5`/`7.25.2` + `modern_v7`, MCP & CLI `export-compliance` SARIF/RoSGrid (`0600`), `remote_syslog_siem` (`remote-log-format=syslog` on `>= 7.18`), OTLP spans, WCAG UI widgets, idempotent `place-before` `DELETE` rollback (executed twice), 3-op LIFO `:do {} on-error={}` + reachable/unreachable `verify_ping_target`, HTTP RBAC scoped tokens, compact query, and Ed25519 `.sig` tamper guard |

---

## 3. Automated & Live-CHR Verification Scenarios 31–38 (`v1.4.0`)

Scenarios **31–38** are automated inside `scripts/live-chr-suite.mjs` (verified both offline via `--self-test-mock` and live against all 7 EVE-NG CHRs `r1..r6` + `caps1`), covering `place-before` idempotent ordered-chain rollback, multi-step LIFO transactions with reachable/unreachable `verify_ping_target`, `/rest/console/inspect`, CIS auto-remediation + `remote_syslog_siem` (`remote-log-format=syslog` on RouterOS `>= 7.18`), SARIF 2.1.0/RoSGrid CLI export, OTLP traces, WCAG 2.1 AA UI widgets, HTTP RBAC scoped tokens, compact query pagination, and Ed25519 signed baselines:

### Scenario 31 — Middle Firewall Rule `DELETE` with 30s Auto-Rollback & `place-before` Verification (`r5-branch`)

1. Ensure `r5-branch` has at least 3 static rules in `/ip/firewall/filter` (`R_top`, `R_mid` lab test rule, `R_bot`) and `allow_writes: true` + `MIKROTIK_ENABLE_MUTATIONS=true`.
2. Record the ordered `.id` / comment sequence via `mikrotik_query_readonly(router_id="r5-branch", ros_path="ip/firewall/filter", proplist=[".id", "chain", "action", "comment"])`.
3. Plan deletion of the middle rule via `mikrotik_plan_network_change(router_id="r5-branch", ros_path="ip/firewall/filter/<R_mid_id>", http_method="DELETE", payload={}, justification="Scenario 31 place-before test")`.
4. Confirm `rollback_script_preview` wraps the inverse `/ip/firewall/filter add ... place-before=<R_bot_id>` inside `:do { ... } on-error={}`.
5. Trigger or allow a 30-second Safe Mode rollback window (`safemode_seconds: 30`) to execute on RouterOS, then re-query `/ip/firewall/filter`.
6. **Pass criteria:** `R_mid` is restored in its **exact original position immediately before `R_bot`**, and zero `mcp-safemode-*` jobs remain in `/system/scheduler`.

### Scenario 32 — Multi-Step 3-Operation Transaction with `:do {} on-error={}` & `verify_ping_target`

1. Call `mikrotik_plan_network_change` on `r5-branch` with `steps` containing 3 lab operations (e.g., `PUT ip/firewall/address-list` entry A, `PUT ip/firewall/address-list` entry B, `PUT ip/dns/static` lab record) AND `verify_ping_target: "<reachable-lab-gateway-ip>"`.
2. Confirm `rollback_script_preview` emits all 3 inverse commands in strict **LIFO** order (`step 3 -> step 2 -> step 1`), each enclosed in `:do { ... } on-error={}`, followed unconditionally by `/system/scheduler remove [find name="..."]`.
3. Execute `mikrotik_apply_planned_change` with `dry_run: true` first (verify proposal is not consumed), then execute live (`safemode_seconds: 60`).
4. **Pass criteria:** `status === "APPLIED_AND_VERIFIED"`, post-change `/rest/ping` probe succeeds against `verify_ping_target`, scheduler is disarmed cleanly, and repeating with an unreachable RFC 5737 `verify_ping_target` (e.g., `198.51.100.254`) keeps the scheduler armed so all 3 steps revert automatically in LIFO order.

### Scenario 33 — Live `mikrotik_inspect_menu_schema` & Pre-Flight `/rest/console/inspect` on RouterOS `v7.x`

1. Run `mikrotik_inspect_menu_schema(router_id="r1-edge", menu_path="ip/service")` and `mikrotik_inspect_menu_schema(router_id="r1-edge", menu_path="ip/firewall/filter")`.
2. Verify `source === "live_console_inspect"` (or clean `static_compatibility_dictionary` degradation with warning if the router user lacks `/rest/console/inspect` privileges, HTTP `403`) and confirm version-accurate attributes (`address` on `7.13–7.23` vs `available-from` on `>= 7.24`).
3. Call `mikrotik_plan_network_change` with an intentionally misspelled payload key (e.g., `acton: "accept"` on `ip/firewall/filter`) and verify pre-flight validation reports `unknown_keys: ["acton"]` with suggestion `action`.
4. Confirm `mikrotik_query_readonly(router_id="r1-edge", ros_path="console/inspect")` remains **blocked** by the 34-path read-only denylist.

### Scenario 34 — End-to-End CIS Auto-Remediation Workflow (`r5-branch`)

1. Run `mikrotik_run_cis_audit(router_id="r5-branch", profile="base")` and note failing directives (e.g., `CIS-1.14` NTP client or `CIS-1.04` cleartext service alongside protected `CIS-1.01`/`CIS-1.05`).
2. Run `mikrotik_plan_cis_remediation(router_id="r5-branch", profile="base", management_cidr="10.255.0.0/24", ntp_servers=["216.239.35.0"], max_steps=5)`.
3. Verify the response cleanly separates remediable multi-step `steps[]` (matching `r5-branch`'s RouterOS version) from `manual_only_directives` (protected `user`, `certificate`, `routerboard`, `ip/ssh`).
4. Review `rollback_script_preview`, run `mikrotik_apply_planned_change(..., dry_run=true)`, apply live with `confirmation_code`, and re-run `mikrotik_run_cis_audit` to verify improved score with zero service disruption.

### Scenario 35 — Fleet Compliance SARIF 2.1.0 CLI Export (`r1..r6`)

1. Run the 9th CLI subcommand inside Rule Zero Docker against your 6-CHR lab inventory (`r1..r6`):
   ```bash
   mcp-mikrotik-rest export-compliance --format sarif --output /tmp/fleet.sarif
   ```
2. Verify file permissions are strictly `0600` (`stat -c '%a' /tmp/fleet.sarif`), JSON parses cleanly against SARIF `2.1.0` (`version === "2.1.0"`, `$schema === "https://json.schemastore.org/sarif-2.1.0.json"`), `sha256_digest` matches `sha256sum /tmp/fleet.sarif`, CIS + NVD CVE + TLS `/certificate` results are consolidated across `r1..r6`, zero router passwords or `Authorization` headers appear in the file, and zero outbound HTTP calls are attempted to third-party SIEM/RoSGrid servers.
3. Repeat with `--format rosgrid-bundle --output /tmp/fleet-rosgrid.json` to verify `schema_version === "rosgrid-federation-bundle/v1"`.

---

## 4. Clean-Room `npmjs.org` Install Smoke Test (Zero Repo Files Mounted)

Verify that any blank machine installing directly from `registry.npmjs.org` works end-to-end (runs inside non-root Docker with `-w /tmp` and zero local code or `node_modules` mounted):

```bash
./scripts/smoke-npmjs-install.sh        # Tests @latest from registry.npmjs.org (or pass a specific version e.g. 1.4.0)
# Or via Makefile:
make smoke-npm
```

---

## 5. Publishing `v1.4.0` to npmjs & Official MCP Registry (`npmjs`-Only Policy)

Releases publish exclusively as the signed `@sinfallas/mcp-mikrotik-rest` npm package (`npmjs.org` + **Official MCP Registry** `https://registry.modelcontextprotocol.io`; no public Docker/OCI image is pushed to GHCR or Docker Hub, while `Dockerfile` remains available for local self-builds). You can publish **100% locally in ephemeral non-root Docker** (`./scripts/publicar-mcp.sh --registry`) or via the SHA-40 commit-pinned GitHub Actions tag workflow (`.github/workflows/publish.yml` triggered on `v*` tags) with npmjs OIDC provenance.

### Local Docker Release Prerequisites

1. **Create your local `.env` (`0600`, gitignored) from `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Fill the two required tokens in `.env`:**
   - `NPM_TOKEN`: Granular Access Token from `https://www.npmjs.com/settings/<user>/tokens` with **Read and write** on `@sinfallas` and **[x] Bypass two-factor authentication (2FA)** checked.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT from `https://github.com/settings/tokens` with only the `read:org` scope (authorizes publishing `io.github.tecno-consultores/mcp-mikrotik-rest` on `registry.modelcontextprotocol.io`).
3. **Clean Git Tree & 6-Manifest Parity:** Verify `make sync-governance` passes across `package.json`, `server.json` (single `npm` package — `npmjs`-only policy), `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, and `architecture/mcp-mikrotik-rest.calm.json` at version `1.4.0`.

### Release Commands (Rule Zero Local Docker)

```bash
# 1. Dry-run full audit, lint, tests, npm pack, symlink smoke, and mcp-publisher server.json validation
./scripts/publicar-mcp.sh --dry-run --registry

# 2. Live publish to npmjs.org AND Official MCP Registry (registry.modelcontextprotocol.io)
./scripts/publicar-mcp.sh --registry

# Optional: publish/update Official MCP Registry entry only (after npmjs propagation)
./scripts/publicar-mcp.sh --registry-only
```

### Post-Publish Smoke Verification

```bash
npx -y @sinfallas/mcp-mikrotik-rest@1.4.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.4.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
