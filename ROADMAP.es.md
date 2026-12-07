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

## v1.1.0 — Mejoras Operativas Planificadas

- [ ] Integración opcional de repositorios de líneas base firmadas (verificación SHA-256) para `mikrotik_diff_config`.
- [ ] Directivas extendidas para RouterOS v7.24+ BGP EVPN, validación RPKI/ROA y auditoría de contenedores (`/container`).
- [ ] Exportación masiva de cumplimiento de flota en JSON/SARIF 2.1.0 para ingestión en SIEM.
- [ ] Exportación opcional de trazas OpenTelemetry (OTLP) en modo HTTP gateway (estrictamente opt-in, cero secretos).

---

## v1.2.0 — Exploración Futura

- [ ] Planes transaccionales multi-paso atómicos dentro de Safe Mode 60s con ordenamiento de dependencias.
- [ ] Autenticación mutua TLS (mTLS) nativa con certificados de cliente contra endpoints REST RouterOS v7.
