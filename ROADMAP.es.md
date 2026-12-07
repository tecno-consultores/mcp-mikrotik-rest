# Hoja de Ruta (Roadmap)

> [English](ROADMAP.md) | **Español**

Hoja de ruta estratégica de `@sinfallas/mcp-mikrotik-rest` bajo gobernanza QA-11X Enterprise.

---

## v1.0.0 — Base Completada

- [x] Cliente REST HTTPS Zero-Trust exclusivo para MikroTik RouterOS v7.13+ con pinning TOFU SHA-256 y tope `5 MiB`.
- [x] 25 Tools MCP `2025-03-26` (21 solo-lectura + 4 mutaciones opt-in fail-closed) con `TOOL_ANNOTATIONS` y `structuredContent`.
- [x] 10 Prompts SOP de NOC sanitizados y 3 Resources `mikrotik://` incluyendo `SKILL.md` embebido (`< 20 KB`).
- [x] Catálogo canónico de 36 directivas CIS RouterOS v7 (16 Base + 10 ISP + 10 CORP, fail-closed, exención CHR).
- [x] Correlación CVE NIST NVD v2.0 (`v4.0 -> v2.0`, `NVD_API_KEY` opcional, catálogo semilla offline).
- [x] `mikrotik_diff_config` modo dual (`rest_snapshot` determinista sin contadores volátiles + `export_file` con doble candado).
- [x] Motor Safe Mode 60s determinista sincronizado con `/rest/system/clock` y verbos REST/CLI reales de RouterOS v7.
- [x] Transporte dual (`stdio` con `QA-CLI-TTY-01` + Streamable HTTP stateless `POST /mcp`).
- [x] CLI completo de 8 subcomandos y manifiestos multi-ecosistema (`server.json`, Claude Plugin, Gemini Extension).
- [x] Certificación QA-11X Enterprise (`>= 95%` cobertura, `CC <= 5`, Stryker `MSI >= 80%`, FINOS CALM, Docker Regla Cero) y validación en vivo contra 7 CHRs (`7.21.5` y `7.25.2`).

---

## v1.1.0 y v1.1.1 — Endurecimiento Operativo y Hardware Real Completado

- [x] Suite de flujo de diagnóstico corporativo de 7 etapas y escenario #29 en CHR vivo (`tests/integration/corporateDiagnosticWorkflow.test.ts`).
- [x] Guía de flota de 6 routers, perfil privilegiado `mcp-rw`, expansión `~/` en instalación limpia y Quick Start verificado en RouterOS `7.13–7.25+`.
- [x] Smoke test limpio contra `registry.npmjs.org` en Docker (`scripts/smoke-npmjs-install.sh`).

---

## v1.2.0 — Endurecimiento Enterprise, Semántica RouterOS v7 y Pirámide QA-11X de 13 Capas Completada

- [x] Seguridad y Transporte P0: timeout explícito de handshake TLS TOFU (`ETIMEDOUT`), `MCP_HTTP_TRUSTED_PROXY_HOPS`, normalización IPv6 con IPv4 embebido, CIDR pre-ruta + `415 Content-Type` pre-parseo + cabeceras RFC HTTP, 34 rutas bloqueadas, 28 subcadenas secretas, auditoría NDJSON anti-symlink y 5 CVEs RouterOS v7 verificados en NVD con paginación v2.0 y caché negativa de 5 min.
- [x] Semántica real RouterOS v7 P1 en PoE `/monitor`, L1/SFP QSFP multilane, detección MTU 1500B DF, Looking Glass `/routing/route`, las 36 directivas CIS (`output.filter-chain`, perfiles WiFi, rechazo de `auth="simple"`), `configDiff` preservando orden firewall, extracción HTML Confluence y claves con punto / reversión `unset` en Safe Mode.
- [x] Pirámide Enterprise QA-11X completa de 13 capas (`101` tests Vitest `>= 95%`, Stryker ampliado a 14 módulos `80.11%` MSI, ShellCheck + 10 BATS, Karate 2.1.4 BDD, Carga/Estrés, DAST Activo + ZAP, Chaos + Pumba, Dockerfile `UID 10001` `--read-only`, Trivy IaC/Secretos, DAG AST limpio) más **30/30 escenarios CHR en vivo** incluyendo auto-rollback natural real de 30s (`r5`).

---

## v1.3.0 — MCP 2026 Enterprise, Safe Mode Multi-Paso, RBAC/JWT y Exportación de Cumplimiento Completada

- [x] Safe Mode 60s multi-paso (`1..10` ops) con rollback LIFO `:do {} on-error={}`, restauración exacta `place-before=*NEXT_ID` en tablas ordenadas, compensación activa REST `4xx` y verificación opcional `verify_ping_target`.
- [x] 8 plantillas tipadas (`firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record`, `ntp_client_hardening`) y planificador de auto-remediación CIS adaptado a versión (`mikrotik_plan_cis_remediation`).
- [x] Uso dual de `/rest/console/inspect` (pre-vuelo dentro de `mikrotik_plan_network_change` + `mikrotik_inspect_menu_schema` con caché LRU y fallback estático offline `7.13..7.25+`).
- [x] Mejoras MCP `2026`: `outputSchema` estricto en las 29 herramientas, `elicitation` adaptable con `MIKROTIK_APPROVAL_MODE` y widgets interactivos anti-XSS (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`).
- [x] Perfiles `MIKROTIK_TOOLSET_PROFILE`, RBAC HTTP multi-operador `0600` (`token_env`), verificación local JWT `ES256`/`RS256` (anti-confusión de algoritmos) y RFC 9728 `/.well-known/oauth-protected-resource`.
- [x] Circuit breaker por router (`CLOSED -> OPEN -> HALF_OPEN`) y paginación compacta (`offset`, `compact: true`, `proplist_hint`) en `mikrotik_query_readonly`.
- [x] Auditoría de ciclo de vida TLS `/certificate` (`mikrotik_get_router_health` y `doctor`) e inspección de dominios RouterOS modernos `v7.13–v7.25+` (`mikrotik_inspect_modern_v7`: `certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`).
- [x] Líneas base firmadas criptográficamente (`SHA-256` + **Ed25519** detached `<baseline>.sig`) y captura local `0600` en `mikrotik_diff_config`.
- [x] Exportación masiva de cumplimiento de flota (`mikrotik_export_compliance_sarif` + CLI `export-compliance` local `0600` en **SARIF 2.1.0** o **RoSGrid Federation Bundle v1**, cero push externo) y telemetría OTLP opt-in cero-secretos (`MCP_OTLP_ENDPOINT`).
- [x] Empaquetado multi-transporte `server.json` (`npm` `stdio` + GHCR `oci` `streamable-http`), CI GitHub Actions fijado por SHA-40 (`qa-11x-pr.yml` + `publish.yml`), Stryker ampliado a 22 módulos, FINOS CALM `1.3.0` con 7 controles y Escenarios CHR 31–35.

---

## v2.0.0 — Exploración Futura

- [ ] Autenticación mutua TLS (mTLS) nativa con certificados de cliente contra endpoints REST RouterOS v7.
- [ ] Orquestación programada de ventanas de mantenimiento multi-router con oleadas de dependencia y compuertas de telemetría post-cambio.
