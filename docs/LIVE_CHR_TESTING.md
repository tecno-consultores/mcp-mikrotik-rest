<!-- SPDX-License-Identifier: MIT -->

# Live CHR Lab Verification & Release Guide

[Leer en Español](./LIVE_CHR_TESTING.es.md) · [README](../README.md) · [Testing & QA](../TESTING.md)

This guide covers three operational workflows:

1. Running the **38-scenario automated live verification suite** (`scripts/live-chr-suite.mjs`, including `--self-test-mock` offline mode and real CHR lab devices covering `place-before` idempotent ordered-chain rollback, multi-step `:do {} on-error={}` + `verify_ping_target` reachable/unreachable auto-rollback, `/rest/console/inspect`, `remote_syslog_siem` RouterOS `>= 7.18` `remote-log-format`, CIS auto-remediation, SARIF 2.1.0 & RoSGrid CLI export, OTLP spans, interactive widgets, HTTP RBAC scoped tokens, compact query, and Ed25519 signed baseline tamper detection).
2. Running the **clean-room `npmjs.org` install smoke test** (`scripts/smoke-npmjs-install.sh`) with zero local files mounted.
3. Publishing a verified `v2.0.0` release to **npmjs** and the **Official MCP Registry** (`npmjs`-only policy; local `Dockerfile` is self-build only).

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

# 10-column format (extended fleet metadata; tags accept commas or semicolons; honors allow_writes & tls_fingerprint_sha256)
router_id,name,role,host,port,ros_user,ros_password,allow_writes,tags,tls_fingerprint_sha256
r1,Edge BGP 01,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>,false,"edge,lab",
```

> **Note on dynamic fleet selection:** `scripts/live-chr-suite.mjs` dynamically picks test targets from the loaded CSV roles/write flags with zero hardcoded router IDs (`r1`/`r5`/`r6`/`caps1`). Passing no writable routers emits explicit `SKIP` records for Category C mutation scenarios instead of silently skipping them.

> **Warning:** Only target dedicated lab/CHR devices in `--write-routers` (or CSV `allow_writes=true`). Never run live mutation tests against production routers.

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

| Category                       | Verified Scenarios                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS & Inventory**            | Real SHA-256 TOFU pinning match across all CHRs, live `TLS_PIN_MISMATCH` fail-closed, `0644` & plaintext rejection                                                                                                                                                                                                                                                                                                                                             |
| **CLI & Discovery**            | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), MCP tools, 10 SOP prompts, `mikrotik://` resources                                                                                                                                                                                                                                                                                                                                            |
| **Adversarial Guard**          | 5-barrier denylist (35 paths, 35 mutating verbs incl. `wg-import` & `show-client-config`), traversal, anti-OOM caps, strict Zod `-32602`                                                                                                                                                                                                                                                                                                                       |
| **Diagnostics**                | Microsecond ping RTT (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                                                                                                                                                                                       |
| **ISP & Topology**             | BGP/OSPF/MPLS/VRF/PPP/Queues scopes, neighbor/bridge/VLAN/WireGuard/IPsec topology, triage snapshot                                                                                                                                                                                                                                                                                                                                                            |
| **Security & Docs**            | All 36 CIS directives (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), offline + live NIST NVD CVEs, MikroTik docs + SSRF block                                                                                                                                                                                                                                                                                                                                      |
| **Config Diff**                | Consecutive `rest_snapshot` (zero false drift), baseline traversal rejection, double-lock + live `export_file`                                                                                                                                                                                                                                                                                                                                                 |
| **Safe Mode 60s**              | Double-lock block, destructive denylist, dynamic `[D]` block, `PUT` -> non-consuming `dry_run` -> wrong code -> live apply -> replay block, `PATCH` boolean rollback (`yes`/`no`), `DELETE` rollback executed live on `/system/scheduler`, singleton `POST ip/dns/set`                                                                                                                                                                                         |
| **Natural 30s Rollback (#30)** | **Scenario 30:** Executes real `mikrotik_apply_planned_change` with an unreachable `verify_ping_target` on the selected writable CHR, leaves the router-clock Safe Mode scheduler armed until RouterOS expires it (~30s), and verifies both automatic entry removal and scheduler self-cleanup (with guaranteed `finally` guard)                                                                                                                               |
| **WireGuard Live**             | `interface/wireguard` + `peers` full CRUD on `r5`, `private-key === "[REDACTED]"`, `wg-import` / `show-client-config` blocked, peer `DELETE` rollback preserving writable `public-key`, interface `DELETE` rollback restoring the **exact same WireGuard keypair** live on `/system/scheduler`                                                                                                                                                                 |
| **Static Routes Live**         | `/ip/route` anti-OOM cap, RFC 5737 blackhole route `PUT`/`PATCH`/`DELETE` + live scheduler rollback emitting bare `blackhole` flag and stripping `immediate-gw`/`static`/`ecmp`                                                                                                                                                                                                                                                                                |
| **Firewall ACL & Drift**       | Multi-entry `ip/firewall/address-list` + passthrough `ip/firewall/filter` rule triggering real positive drift in `mikrotik_diff_config` and cleanly returning to zero drift                                                                                                                                                                                                                                                                                    |
| **DNS Static & Lists**         | `interface/list` + `interface/list/member` inspection and `ip/dns/static` `PUT`/`PATCH`/`DELETE` + live scheduler rollback on `r6`                                                                                                                                                                                                                                                                                                                             |
| **Corporate Workflow**         | Live validation on `r1`, `r5`, & `caps1` of triage `total_inspected >= 4` + `alerts[]`, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, zero L2 MNDP self-loops, zero `0.0.0.0`/broadcast conntrack spikes, `wireguard_peers`, CAPsMAN `wifi_rf`, and `mtu_blackhole_detected`                                                                                                                                                                                 |
| **Transports, npmjs & Leak**   | Spawned local `stdio`, Stateless HTTP (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), live `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` against `caps1`, raw zero-secret-leak scanner across every payload                                                                                                                                                                                                                           |
| **v2.0.0 Hardening (#31–#38)** | Live `/rest/console/inspect` across `7.21.5`/`7.25.2` + `modern_v7`, MCP & CLI `export-compliance` SARIF/RoSGrid (`0600`), `remote_syslog_siem` (`remote-log-format=syslog` on `>= 7.18` + real UDP receiver), OTLP spans, WCAG UI widgets, idempotent `place-before` `DELETE` rollback (executed twice), 3-op LIFO `:do {} on-error={}` + reachable/unreachable `verify_ping_target`, HTTP RBAC scoped tokens, compact query, and Ed25519 `.sig` tamper guard |

---

## 3. Automated & Live-CHR Verification Scenarios 30–38 (`v2.0.0`)

Scenarios **30–38** are automated inside `scripts/live-chr-suite.mjs` (verified both offline via `--self-test-mock` and live against CHR fleets), matching the exact scenario numbering executed by the script:

### Scenario 30 — Real `mikrotik_apply_planned_change` Natural 30s Auto-Rollback

- Plans and executes a real Safe Mode mutation via `mikrotik_apply_planned_change` with an unreachable RFC 5737 `verify_ping_target` on a writable CHR, confirms the scheduler remains armed, waits for RouterOS's clock to trigger automatic rollback, and verifies entry removal + scheduler self-cleanup.

### Scenario 31 — Live `/rest/console/inspect` & `mikrotik_inspect_modern_v7` (All 6 Domains)

- Verifies `type="self"` row filtering, RouterOS `7.13–7.23` (`address`) vs `>= 7.24` (`available-from`) schema accuracy, pre-flight unknown-key warnings, permanent blocking of `console/inspect` in `mikrotik_query_readonly` (35-path denylist), and all 6 `mikrotik_inspect_modern_v7` domains (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`).

### Scenario 32 — MCP & CLI `export-compliance` (`sarif` 2.1.0 + `rosgrid-bundle`) & Read-Only `output_file` Block

- Verifies `0600` local file permissions, SARIF `2.1.0` schema + `rosgrid-federation-bundle/v1` structure, matching `sha256_digest`, zero leaked secrets, zero outbound push, and fail-closed rejection of `output_file` in read-only mode.

### Scenario 33 — CIS Auto-Remediation + 9th Blueprint `remote_syslog_siem` + Real Ephemeral UDP Syslog Receiver

- Compiles failed CIS controls via `mikrotik_plan_cis_remediation` (separating `manual_only_directives`), applies `remote_syslog_siem` (emitting `remote-log-format=syslog` on RouterOS `>= 7.18`), and verifies real RouterOS UDP syslog packet delivery against an ephemeral UDP listener (with zero tautological `127.0.0.1` self-pings).

### Scenario 34 — Live Ephemeral HTTP OTLP Collector & Trace Propagation

- Captures flushed OTLP/HTTP JSON trace spans against an ephemeral loopback collector with custom `MCP_OTLP_HEADERS`, verifying allowed attributes (`21`-key allowlist) and zero leaked secrets.

### Scenario 35 — Interactive MCP Apps Widgets (`mikrotik://ui/topology-l2` & `mikrotik://ui/cis-scorecard`)

- Validates SHA-256 CSP (`base-uri 'none'; form-action 'none'`), SVG rendering, `"Refresh"` trigger, and zero leaked secrets across both live widgets.

### Scenario 36 — Middle Firewall Rule `DELETE` with Idempotent `place-before` Across 2 Scheduler Runs

- Deletes a middle rule in `/ip/firewall/filter`, confirms `:do { ... } on-error={}` + `place-before=*NEXT_ID` restoration in the exact original position, and verifies idempotency across two consecutive scheduler runs.

### Scenario 37 — Multi-Step 3-Op LIFO Transaction (`:do {} on-error={}`) with Reachable & Unreachable `verify_ping_target`

- Executes a 3-operation Safe Mode batch first with a reachable lab gateway (`APPLIED_AND_VERIFIED`, clean scheduler disarm) and then with an unreachable RFC 5737 `verify_ping_target` verifying automatic LIFO rollback of all 3 operations.

### Scenario 38 — HTTP RBAC Scoped Tokens, Compact Query Pagination & Ed25519 Signed Baseline Tamper Guard

- Verifies `viewer`/`noc-l1` vs `admin` scoped RBAC enforcement over Streamable HTTP, `mikrotik_query_readonly` `offset`/`compact: true` pagination, and fail-closed `BASELINE_SIGNATURE_INVALID` rejection on tampered Ed25519 `.sig` baselines.

---

## 4. Clean-Room `npmjs.org` Install Smoke Test (Zero Repo Files Mounted)

Verify that any blank machine installing directly from `registry.npmjs.org` works end-to-end (runs inside non-root Docker with `-w /tmp` and zero local code or `node_modules` mounted):

```bash
./scripts/smoke-npmjs-install.sh        # Tests @latest from registry.npmjs.org (or pass a specific version e.g. 2.0.0)
# Or via Makefile:
make smoke-npm
```

---

## 5. Publishing `v2.0.0` to npmjs & Official MCP Registry (`npmjs`-Only Policy)

Releases publish exclusively as the signed `@sinfallas/mcp-mikrotik-rest` npm package (`npmjs.org` + **Official MCP Registry** `https://registry.modelcontextprotocol.io`; no public Docker/OCI image is pushed to GHCR or Docker Hub, while `Dockerfile` remains available for local self-builds). You can publish **100% locally in ephemeral non-root Docker** (`./scripts/publicar-mcp.sh --registry`) or via the SHA-40 commit-pinned GitHub Actions tag workflow (`.github/workflows/publish.yml` triggered on `v*` tags) with npmjs OIDC provenance.

### Local Docker Release Prerequisites

1. **Create your local `.env` (`0600`, gitignored) from `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Fill the two required tokens in `.env`:**
   - `NPM_TOKEN`: Granular Access Token from `https://www.npmjs.com/settings/<user>/tokens` with **Read and write** on `@sinfallas` and **[x] Bypass two-factor authentication (2FA)** checked.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT from `https://github.com/settings/tokens` with only the `read:org` scope (authorizes publishing `io.github.tecno-consultores/mcp-mikrotik-rest` on `registry.modelcontextprotocol.io`).
3. **Clean Git Tree & 6-Manifest Parity:** Verify `make sync-governance` passes across `package.json`, `server.json` (single `npm` package — `npmjs`-only policy), `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, and `architecture/mcp-mikrotik-rest.calm.json` at version `2.0.0`.

### Release Commands (Rule Zero Local Docker)

```bash
# 1. Dry-run full audit, lint, tests, npm pack, symlink smoke, and mcp-publisher server.json validation
bash ./scripts/publicar-mcp.sh --dry-run --registry

# 2. Live publish to npmjs.org AND Official MCP Registry (registry.modelcontextprotocol.io)
bash ./scripts/publicar-mcp.sh --registry

# Optional: publish/update Official MCP Registry entry only (after npmjs propagation)
bash ./scripts/publicar-mcp.sh --registry-only
```

### Post-Publish Smoke Verification

```bash
npx -y @sinfallas/mcp-mikrotik-rest@2.0.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@2.0.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
