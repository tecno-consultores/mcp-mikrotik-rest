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

## v1.3.0 — Mejoras Operativas Planificadas

- [ ] Integración opcional de repositorios de líneas base firmadas (verificación SHA-256) para `mikrotik_diff_config`.
- [ ] Directivas extendidas para RouterOS v7.24+ BGP EVPN, validación RPKI/ROA y auditoría de contenedores (`/container`).
- [ ] Exportación masiva de cumplimiento de flota en JSON/SARIF 2.1.0 para ingestión en SIEM.
- [ ] Exportación opcional de trazas OpenTelemetry (OTLP) en modo HTTP gateway (estrictamente opt-in, cero secretos).

---

## v2.0.0 — Exploración Futura

- [ ] Planes transaccionales multi-paso atómicos dentro de Safe Mode 60s con ordenamiento de dependencias.
- [ ] Autenticación mutua TLS (mTLS) nativa con certificados de cliente contra endpoints REST RouterOS v7.
