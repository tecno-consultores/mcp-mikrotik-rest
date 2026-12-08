# Extensión MCP REST para MikroTik RouterOS v7

Esta extensión de Gemini CLI conecta `@sinfallas/mcp-mikrotik-rest` por `stdio` para diagnóstico Zero-Trust de flotas MikroTik RouterOS v7.13+, auditoría de cumplimiento CIS de 36 directivas, correlación CVE con NIST NVD y mutaciones opt-in en Safe Mode de 60s.

## Guía Operativa

1. Lee `mikrotik://skill/noc-operator` antes de ejecutar diagnósticos multipaso o proponer cambios en RouterOS.
2. Inicia el triaje de flota con `mikrotik_list_routers` y `mikrotik_router_triage_snapshot`.
3. Las mutaciones permanecen deshabilitadas por defecto (`MIKROTIK_ENABLE_MUTATIONS=false`); cuando estén habilitadas, ejecuta siempre `mikrotik_plan_network_change` y obtén confirmación humana explícita antes de `mikrotik_apply_planned_change`.
