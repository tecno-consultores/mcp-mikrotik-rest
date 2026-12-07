<!-- SPDX-License-Identifier: MIT -->

# Live CHR Lab Verification & npmjs Release Guide

[Leer en Español](./LIVE_CHR_TESTING.es.md) · [README](../README.md) · [Testing & QA](../TESTING.md)

This guide covers two operational workflows:

1. Running the **30-scenario live verification suite** (`scripts/live-chr-suite.mjs`) against dedicated MikroTik Cloud Hosted Router (CHR) lab devices (including WireGuard, static routes, firewall ACL/drift, static DNS, corporate diagnostic workflow regressions, live published `npmjs.org` `npx` stdio, and **Scenario 30: real live 30-second Safe Mode natural auto-rollback** on `r5`).
2. Running the **clean-room `npmjs.org` install smoke test** (`scripts/smoke-npmjs-install.sh`) with zero local files mounted.
3. Publishing a verified release to **npmjs** and the **Official MCP Registry**.

---

## 1. Preparing a Local Lab CSV (Never Committed)

Create a private `.local-lab/` directory (`0700` permissions — already ignored by `.gitignore`, `.dockerignore`, and Trivy scans) and place your dedicated test CHR credentials in `.local-lab/routers.csv` (`0600` permissions):

```bash
mkdir -p -m 0700 .local-lab
chmod 600 .local-lab/routers.csv
```

Expected CSV headers:

```csv
router_id,role,host,port,ros_user,ros_password
r1,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>
r5,ACCESS,10.250.3.45,443,rosgrid_agent,<lab-password>
r6,ACCESS,10.250.3.46,443,rosgrid_agent,<lab-password>
```

> **Warning:** Only target dedicated lab/CHR devices in `--write-routers`. Never run live mutation tests against production routers.

---

## 2. Running the Live 30-Scenario CHR Suite (Rule Zero Docker)

Run the compiled MCP server inside a non-root ephemeral Docker container with host networking (so it can reach your lab subnet) and zero host writes:

```bash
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

### What the 30 Scenarios Validate

| Category                     | Verified Scenarios                                                                                                                                                                                                                                                                             |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS & Inventory**          | Real SHA-256 TOFU pinning match across all CHRs, live `TLS_PIN_MISMATCH` fail-closed, `0644` & plaintext rejection                                                                                                                                                                             |
| **CLI & Discovery**          | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), 25 tools, 10 SOP prompts, 3 `mikrotik://` resources                                                                                                                                                                           |
| **Adversarial Guard**        | 5-barrier denylist (34 paths, 35 mutating verbs incl. `wg-import` & `show-client-config`), traversal, anti-OOM caps, strict Zod `-32602`                                                                                                                                                       |
| **Diagnostics**              | Microsecond ping RTT (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                       |
| **ISP & Topology**           | BGP/OSPF/MPLS/VRF/PPP/Queues scopes, neighbor/bridge/VLAN/WireGuard/IPsec topology, triage snapshot                                                                                                                                                                                            |
| **Security & Docs**          | All 36 CIS directives (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), offline + live NIST NVD CVEs, MikroTik docs + SSRF block                                                                                                                                                                      |
| **Config Diff**              | Consecutive `rest_snapshot` (zero false drift), baseline traversal rejection, double-lock + live `export_file`                                                                                                                                                                                 |
| **Safe Mode 60s**            | Double-lock block, destructive denylist, dynamic `[D]` block, `PUT` -> non-consuming `dry_run` -> wrong code -> live apply -> replay block, `PATCH` boolean rollback (`yes`/`no`), `DELETE` rollback executed live on `/system/scheduler`, singleton `POST ip/dns/set`                         |
| **Natural 30s Rollback (#30)** | **Scenario 30:** Arms a real 30-second `/system/scheduler` rollback on `r5`, inserts a real marker address-list entry, leaves the scheduler untouched until RouterOS's clock expires (~30s), and verifies both automatic entry removal and scheduler self-cleanup (with guaranteed `finally` guard) |
| **WireGuard Live**           | `interface/wireguard` + `peers` full CRUD on `r5`, `private-key === "[REDACTED]"`, `wg-import` / `show-client-config` blocked, peer `DELETE` rollback preserving writable `public-key`, interface `DELETE` rollback restoring the **exact same WireGuard keypair** live on `/system/scheduler` |
| **Static Routes Live**       | `/ip/route` anti-OOM cap, RFC 5737 blackhole route `PUT`/`PATCH`/`DELETE` + live scheduler rollback emitting bare `blackhole` flag and stripping `immediate-gw`/`static`/`ecmp`                                                                                                                |
| **Firewall ACL & Drift**     | Multi-entry `ip/firewall/address-list` + passthrough `ip/firewall/filter` rule triggering real positive drift in `mikrotik_diff_config` and cleanly returning to zero drift                                                                                                                    |
| **DNS Static & Lists**       | `interface/list` + `interface/list/member` inspection and `ip/dns/static` `PUT`/`PATCH`/`DELETE` + live scheduler rollback on `r6`                                                                                                                                                             |
| **Corporate Workflow**       | Live validation on `r1`, `r5`, & `caps1` of triage `total_inspected >= 4` + `alerts[]`, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, zero L2 MNDP self-loops, zero `0.0.0.0`/broadcast conntrack spikes, `wireguard_peers`, CAPsMAN `wifi_rf`, and `mtu_blackhole_detected`                 |
| **Transports, npmjs & Leak** | Spawned local `stdio`, Stateless HTTP (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), live `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` against `caps1`, raw zero-secret-leak scanner across every payload                                                           |

### Clean-Room `npmjs.org` Install Smoke Test (Zero Repo Files Mounted)

Verify that any blank machine installing directly from `registry.npmjs.org` works end-to-end (runs inside non-root Docker with `-w /tmp` and zero local code or `node_modules` mounted):

```bash
./scripts/smoke-npmjs-install.sh        # Tests @latest from registry.npmjs.org (or pass a specific version e.g. 1.2.0)
# Or via Makefile:
make smoke-npm
```

---

## 3. Publishing v1.2.0 to npmjs & Official MCP Registry (100% Local Docker)

All publishing executes exclusively inside local ephemeral non-root Docker containers (**zero GitHub Actions / external CI runners**), targeting both **npmjs.org** (`@sinfallas/mcp-mikrotik-rest`) and the **Official MCP Registry** (`https://registry.modelcontextprotocol.io` under `io.github.tecno-consultores/mcp-mikrotik-rest`, the exact same registry used by `@sinfallas/mcp-qa-11x`).

### Prerequisites

1. **Create your local `.env` (`0600`, gitignored) from `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Fill the two required tokens in `.env`:**
   - `NPM_TOKEN`: Granular Access Token from `https://www.npmjs.com/settings/<user>/tokens` with **Read and write** on `@sinfallas` and **[x] Bypass two-factor authentication (2FA)** checked.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT from `https://github.com/settings/tokens` with only the `read:org` scope (authorizes publishing `io.github.tecno-consultores/mcp-mikrotik-rest` on `registry.modelcontextprotocol.io`).
3. **Clean Git Tree & Version Parity:** Ensure all changes are committed locally and `package.json`, `server.json`, `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, `CHANGELOG.md`, and `CHANGELOG.es.md` share the exact same version (`1.2.0`).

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
npx -y @sinfallas/mcp-mikrotik-rest@1.2.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.2.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
