<!-- SPDX-License-Identifier: MIT -->

# Live CHR Lab Verification & npmjs Release Guide

[Leer en Español](./LIVE_CHR_TESTING.es.md) · [README](../README.md) · [Testing & QA](../TESTING.md)

This guide covers two operational workflows:

1. Running the **23-scenario live verification suite** (`scripts/live-chr-suite.mjs`) against dedicated MikroTik Cloud Hosted Router (CHR) lab devices.
2. Publishing a verified release to **npmjs** and the **Official MCP Registry**.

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

## 2. Running the Live 23-Scenario CHR Suite (Rule Zero Docker)

Run the compiled MCP server inside a non-root ephemeral Docker container with host networking (so it can reach your lab subnet) and zero host writes:

```bash
docker run --rm --restart=no \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  --network host \
  -v "$PWD:/workspace" -w /workspace \
  sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6"
```

Add `--offline-external` if the lab container has no Internet egress (skips live NIST NVD and `manual.mikrotik.com` queries while keeping all local RouterOS tests active).

### What the 23 Scenarios Validate

| Category              | Verified Scenarios                                                                                                                                                                                                                                                     |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS & Inventory**   | Real SHA-256 TOFU pinning match across all CHRs, live `TLS_PIN_MISMATCH` fail-closed, `0644` & plaintext rejection                                                                                                                                                     |
| **CLI & Discovery**   | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), 25 tools, 10 SOP prompts, 3 `mikrotik://` resources                                                                                                                                                   |
| **Adversarial Guard** | 5-barrier denylist, verb blocking, path traversal, anti-OOM caps, strict Zod `-32602` validation                                                                                                                                                                       |
| **Diagnostics**       | Microsecond ping RTT (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1472 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                               |
| **ISP & Topology**    | BGP/OSPF/MPLS/VRF/PPP/Queues scopes, neighbor/bridge/VLAN/WireGuard/IPsec topology, triage snapshot                                                                                                                                                                    |
| **Security & Docs**   | All 36 CIS directives (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), offline + live NIST NVD CVEs, MikroTik docs + SSRF block                                                                                                                                              |
| **Config Diff**       | Consecutive `rest_snapshot` (zero false drift), baseline traversal rejection, double-lock + live `export_file`                                                                                                                                                         |
| **Safe Mode 60s**     | Double-lock block, destructive denylist, dynamic `[D]` block, `PUT` -> non-consuming `dry_run` -> wrong code -> live apply -> replay block, `PATCH` boolean rollback (`yes`/`no`), `DELETE` rollback executed live on `/system/scheduler`, singleton `POST ip/dns/set` |
| **Transports & Leak** | Spawned `stdio` process (clean JSON-RPC stdout), Stateless HTTP (`401`/`200` + OSHP headers), global zero-secret-leak scan                                                                                                                                             |

---

## 3. Publishing v1.0.0 to npmjs & Official MCP Registry (100% Local Docker)

All publishing executes exclusively inside local ephemeral non-root Docker containers (**zero GitHub Actions / external CI runners**), targeting both **npmjs.org** (`@sinfallas/mcp-mikrotik-rest`) and the **Official MCP Registry** (`https://registry.modelcontextprotocol.io` under `io.github.tecno-consultores/mcp-mikrotik-rest`, the exact same registry used by `@sinfallas/mcp-qa-11x`).

### Prerequisites

1. **Create your local `.env` (`0600`, gitignored) from `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Fill the two required tokens in `.env`:**
   - `NPM_TOKEN`: Granular Access Token from `https://www.npmjs.com/settings/<user>/tokens` with **Read and write** on `@sinfallas` and **[x] Bypass two-factor authentication (2FA)** checked.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT from `https://github.com/settings/tokens` with only the `read:org` scope (authorizes publishing `io.github.tecno-consultores/mcp-mikrotik-rest` on `registry.modelcontextprotocol.io`).
3. **Clean Git Tree & Version Parity:** Ensure all changes are committed locally and `package.json`, `server.json`, `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, `CHANGELOG.md`, and `CHANGELOG.es.md` share the exact same version (`1.0.0`).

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
npx -y @sinfallas/mcp-mikrotik-rest@1.0.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.0.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
