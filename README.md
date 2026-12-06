# `@sinfallas/mcp-mikrotik-rest`

[![npm version](https://img.shields.io/npm/v/@sinfallas/mcp-mikrotik-rest.svg)](https://www.npmjs.com/package/@sinfallas/mcp-mikrotik-rest)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-blue)](https://modelcontextprotocol.io/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)

**A standalone, zero-trust Model Context Protocol (MCP) server for MikroTik RouterOS v7.13+ using exclusively the native HTTPS REST API (`/rest/*`).**

Designed for NOC engineers, ISPs, and NetOps teams who want AI agents (Claude, Cursor, Antigravity, Hermes, VS Code, etc.) to diagnose, audit, and safely operate MikroTik routers—without SSH scraping, legacy binary API ports, or uncontrolled write access.

---

## Why Native REST API Instead of SSH or Legacy API?

Most MikroTik automation wrappers rely on SSH screen scraping or the legacy binary API (`8728`/`8729`). `@sinfallas/mcp-mikrotik-rest` targets **RouterOS v7.13+ HTTPS REST (`/rest/*`)** directly:

- **Structured JSON end-to-end:** deterministic schemas, native `.id` handling (`*1A`), and server-side `.query` / `.proplist` filtering.
- **Zero SSH footprint:** no shell escaping pitfalls, PTY hangs, or command-injection surfaces.
- **TLS-native:** standard HTTPS (`www-ssl`) with custom CA / certificate verification support.
- **Least-privilege RBAC:** leverages RouterOS v7's granular `rest-api` policy without requiring SSH, WinBox, or FTP service exposure.

---

## Key Features

- **Read-Only by Default:** All mutating tools are disabled unless explicitly enabled (`MIKROTIK_ALLOW_WRITES=true`).
- **Single Router or Multi-Router Fleet:** Connect to one router via environment variables or manage an entire fleet via a local inventory file.
- **Automatic Secret Redaction:** Passwords, PPP/RADIUS secrets, WireGuard private keys, BGP keys, and certificates are automatically replaced with `[REDACTED]` before reaching the LLM context.
- **Layered L1–L3 NOC Diagnostics:** Hardware health (CPU, RAM, temp, voltage), SFP/QSFP optical DDM (`tx-power`/`rx-power`), interface CRC/drops, BGP/OSPF/BFD/MPLS state, Conntrack utilization, and bounded Ping/Traceroute probes.
- **Anti-OOM & CPU Guards:** Enforces row/payload limits on large tables (e.g., full BGP tables or Conntrack) and blocks heavy profiling when router CPU is critically saturated.
- **Security & Hardening Audits:** Built-in checks against CIS-aligned RouterOS hardening baselines and configuration drift comparisons.
- **Opt-In Safe Mode Guardrails:** Optional mutation workflows with explicit confirmation, dry-run diff previews, and timed rollback protection to prevent remote lockouts.
- **Official MikroTik Docs Grounding:** Optional syntax verification against `https://manual.mikrotik.com/llms.txt` to prevent hallucinated RouterOS v6/v7 parameters.
- **Built-In NOC Playbooks (MCP Prompts):** Pre-packaged troubleshooting workflows for WAN/BGP flapping, CPU saturation, CGNAT/Conntrack exhaustion, optical degradation, and security audits.

---

## Prerequisites

1. **Node.js 20+** (for running via `npx` or global install).
2. **MikroTik RouterOS v7.13+** with HTTPS REST API (`www-ssl`) enabled.
3. A dedicated, least-privilege RouterOS user restricted to your management CIDR.

### Recommended RouterOS v7.13+ Setup (Read-Only)

```rsc
# 1. Create a strict read-only REST API group
/user/group/add name=mcp-readonly policy=rest-api,read,test

# 2. Create a dedicated service user restricted by source IP/CIDR
/user/add name=mcp-agent group=mcp-readonly password="CHANGE_ME_STRONG_PASSWORD" address=192.0.2.10/32

# 3. Ensure HTTPS REST API (www-ssl) is enabled and restricted
/ip/service/set www-ssl disabled=no certificate=your-tls-cert address=192.0.2.10/32
```

> **Note for opt-in writes:** Only add `write` (and `policy` if using scheduler-based Safe Mode rollback) to a dedicated group if you intentionally enable mutation tools. Never grant `sensitive` unless explicitly required.

---

## Quick Start

Run directly with `npx`:

```bash
npx -y @sinfallas/mcp-mikrotik-rest
```

Or install globally:

```bash
npm install -g @sinfallas/mcp-mikrotik-rest
mcp-mikrotik-rest
```

---

## Configuration

### Mode 1: Single Router (Environment Variables)

| Variable | Required | Default | Description |
| :--- | :---: | :---: | :--- |
| `MIKROTIK_HOST` | Yes* | — | Base HTTPS URL of the router (e.g., `https://192.168.88.1` or `https://router.example.com:443`). |
| `MIKROTIK_USERNAME` | Yes* | — | Dedicated RouterOS REST API username. |
| `MIKROTIK_PASSWORD` | Yes* | — | Password for the RouterOS REST API user. |
| `MIKROTIK_CA_CERT_PATH` | No | — | Path to a custom PEM CA certificate for self-signed router certificates. |
| `MIKROTIK_TLS_INSECURE` | No | `false` | Set `true` **only** in isolated lab environments with untrusted self-signed certs. |
| `MIKROTIK_ALLOW_WRITES` | No | `false` | Enables opt-in mutation tools (`false` enforces strict read-only mode). |
| `MIKROTIK_SAFE_MODE_SECONDS` | No | `60` | Rollback timeout window (seconds) for guarded mutations. |
| `MIKROTIK_TIMEOUT_MS` | No | `10000` | HTTP request timeout per REST call in milliseconds. |
| `MIKROTIK_INVENTORY_PATH` | No | — | Path to a multi-router JSON inventory file (*replaces single-router env vars*). |

### Mode 2: Multi-Router Fleet (`MIKROTIK_INVENTORY_PATH`)

Create a local inventory file with strict permissions (`chmod 600 routers.json`):

```json
{
  "routers": [
    {
      "id": "core-bgp-01",
      "host": "https://10.0.0.1",
      "username": "mcp-agent",
      "passwordEnv": "ROUTER_CORE_BGP_01_PASS",
      "role": "core",
      "allowWrites": false
    },
    {
      "id": "bras-pop-north",
      "host": "https://10.0.0.2:8443",
      "username": "mcp-agent",
      "passwordEnv": "ROUTER_BRAS_NORTH_PASS",
      "role": "bras",
      "allowWrites": false
    }
  ]
}
```

> Passwords are referenced via `passwordEnv` so plaintext secrets stay out of inventory files.

---

## MCP Client Configuration

### Claude Desktop / Cursor / Antigravity (`mcpServers`)

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest"],
      "env": {
        "MIKROTIK_HOST": "https://192.168.88.1",
        "MIKROTIK_USERNAME": "mcp-agent",
        "MIKROTIK_PASSWORD": "YOUR_PASSWORD",
        "MIKROTIK_ALLOW_WRITES": "false"
      }
    }
  }
}
```

---

## Capabilities Overview

### Core Tool Categories

| Category | Capabilities | Mode |
| :--- | :--- | :---: |
| **Inventory & Telemetry** | Fleet listing, system resources (CPU/RAM/uptime/temperature/voltage), routerboard & package versions | Read-Only |
| **L1 / L2 & Optical** | Interface counters (CRC/FCS/drops/link-downs), SFP/QSFP DDM optical power, MNDP/LLDP neighbor topology | Read-Only |
| **L3 Routing & Transport** | BGP sessions & looking glass, OSPF adjacencies, BFD, inactive IPv4/IPv6 routes, MPLS/LDP/VPLS | Read-Only |
| **Performance & Traffic** | Per-core CPU saturation, FastPath/FastTrack/L3HW status, Conntrack utilization, bounded Ping/Traceroute | Read-Only |
| **Universal REST Query** | Read-only `/rest/*` query engine with `.query`/`.proplist`, strict denylist, anti-OOM caps, and secret redaction | Read-Only |
| **Security & Grounding** | CIS-inspired RouterOS security audit, syslog filtering, and official MikroTik v7 docs lookup (`llms.txt`) | Read-Only |
| **Guarded Mutations** *(opt-in)* | Controlled `/rest/*` changes with singleton `/set` handling, dry-run preview, and Safe Mode rollback | Write (`opt-in`) |

### Built-In MCP Prompts (NOC SOPs)

- `sop_router_triage` — Rapid L1→L3 health & bottleneck assessment.
- `sop_wan_routing_bgp_ospf` — BGP/OSPF/BFD flapping investigation.
- `sop_cpu_and_conntrack` — Single-core saturation & CGNAT/Conntrack exhaustion triage.
- `sop_security_hardening_audit` — CIS-aligned RouterOS security posture audit.
- `sop_safe_change_workflow` — Docs-grounded, Safe Mode-protected configuration change checklist.

---

## Security Model

1. **Zero-Trust Defaults:** Write operations are physically unregistered unless `MIKROTIK_ALLOW_WRITES=true`.
2. **Sensitive Field Sanitization:** Responses pass through a recursive redaction filter targeting credentials, keys, tokens, and secrets before serialization.
3. **RouterOS v7 REST Invariants:** Enforces `POST <menu>/set` for singleton menus (`/ip/dns`, `/system/clock`, `/snmp`, `/system/ntp/client`), rejects edits on `[D]` dynamic entries, and guards destructive endpoints.
4. **No Telemetry or External Calls:** All traffic stays strictly between your MCP host and your routers (except optional on-demand documentation lookups to `manual.mikrotik.com`).

---

## Looking for a Full Multi-Tenant Web NOC Platform?

`@sinfallas/mcp-mikrotik-rest` is a lightweight, standalone MCP server inspired by the operational principles of **[RoSGrid](https://rosgrid.net)**.

If your ISP or enterprise needs a centralized multi-tenant web console with a WinBox-style interface, 11-role RBAC, PostgreSQL Row-Level Security (RLS), encrypted credential vaults, immutable WORM audit logs, and human Maker-Checker approvals, check out **[RoSGrid](https://rosgrid.net)**.

---

## Disclaimer

This is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by MikroTikls SIA**. *MikroTik* and *RouterOS* are registered trademarks of MikroTikls SIA.

---

## License

Licensed under the [MIT License](./LICENSE).
