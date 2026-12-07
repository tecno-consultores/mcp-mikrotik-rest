# Historial de Cambios

> [English](CHANGELOG.md) | **Español**

Todos los cambios relevantes de `@sinfallas/mcp-mikrotik-rest` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [No publicado]

### Corregido

- **Hallazgos en Hardware Real MikroTik RouterOS `7.21.5 (long-term)` y `7.25.2` (`probes.ts`, `cis/rulesBase.ts`, `cis/helpers.ts`, `mcp/tools/security.ts`, `configDiff.ts`, `safeMode.ts`):**
  - Parseo de RTT compuesto/microsegundos en RouterOS v7 (`"1ms316us"`, `"512us"`, `"1s250ms"`, `"500ns"`), eliminando el falso `100%` de pérdida en pings sub-milisegundo.
  - Corrección de `CIS-1.10` al singleton real `/rest/tool/bandwidth-server` (en lugar de `/rest/tool/bandwidth-test`).
  - Exclusión de entradas dinámicas (`dynamic="true"`) en `/rest/ip/service` para `CIS-1.04`, `CIS-1.05` y `CIS-1.06`.
  - Preservación de metadatos de política no secretos (`minimum-password-length`, `password-authentication`, `allow-empty-password`) a través de `cis/helpers.ts` y el borde MCP `toDualToolResult`.
  - Eliminación de contadores volátiles (`rx-byte`, `tx-byte`, `cache-used`, `freq-drift`, `bytes`, `packets`, etc.) y filas `dynamic="true"` en `mikrotik_diff_config(source="rest_snapshot")` para evitar drift falso entre snapshots consecutivos.
  - Endurecimiento de scripts CLI de rollback en Safe Mode 60s: omisión de `creation-time` y atributos solo-lectura en `DELETE`, y conversión de booleanos REST (`"true"`/`"false"`) a booleanos CLI nativos de RouterOS (`yes`/`no`).
- **Suite Exhaustiva en Vivo (`scripts/live-chr-suite.mjs`) y Documentación Bilingüe EN/ES:** 23 pruebas end-to-end verificadas en vivo contra 7 CHRs dedicados (`7.21.5` y `7.25.2`) y guías técnicas completas en inglés y español.
- **Paridad de Documentación, Validación `ip_version`, Memoización CIS, Redactor JSON y Publicación 100% Docker Local:** alineación completa de variables de entorno, validación IPv4/IPv6 `-32602` incluyendo IPv6 entre corchetes, memoización canónica por auditoría CIS, redacción de secretos dentro de strings JSON serializados (`98.84%` MSI), eliminación total de GitHub Actions y `.env.example` para publicación local en `npmjs.org` y el Official MCP Registry (`registry.modelcontextprotocol.io`).

## [1.0.0] - 2026-12-06

### Añadido

- Cliente REST HTTPS Zero-Trust RouterOS v7.13+ con TLS 1.2+, pinning TOFU SHA-256, tope `5 MiB`, pool de conexiones y reintentos idempotentes.
- 25 Tools MCP `2025-03-26` (21 solo-lectura + 4 mutaciones fail-closed con doble candado y Safe Mode 60s), 10 Prompts SOP y 3 Resources `mikrotik://`.
- Motor CIS RouterOS v7 de 36 directivas (16 Base + 10 ISP + 10 CORP), motor NIST NVD v2.0 (CVSS `v4.0 -> v2.0` + semilla offline) y grounding oficial en `manual.mikrotik.com`.
- Transporte dual `stdio` (`QA-CLI-TTY-01`) + Streamable HTTP stateless (`POST /mcp`), 8 subcomandos CLI (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `upgrade`, `uninstall`, `completion`) y manifiestos oficiales (`server.json`, `.claude-plugin/`, `gemini-extension.json`, `scripts/publicar-mcp.sh`).
