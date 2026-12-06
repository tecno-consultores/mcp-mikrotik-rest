# MikroTik RouterOS v7 REST MCP Extension

This Gemini CLI extension connects `@sinfallas/mcp-mikrotik-rest` over `stdio` for zero-trust MikroTik RouterOS v7.13+ fleet diagnostics, 36-directive CIS compliance auditing, NIST NVD CVE checks, and opt-in Safe Mode 60s mutations.

## Operational Guidance

1. Read `mikrotik://skill/noc-operator` before running multi-step diagnostics or proposing RouterOS changes.
2. Start fleet triage with `mikrotik_list_routers` and `mikrotik_router_triage_snapshot`.
3. Mutations remain disabled by default (`MIKROTIK_ENABLE_MUTATIONS=false`); when enabled, always run `mikrotik_plan_network_change` and obtain explicit human confirmation before `mikrotik_apply_planned_change`.
