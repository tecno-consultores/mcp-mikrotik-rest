# Historial de Cambios

> [English](CHANGELOG.md) | **Español**

Todos los cambios relevantes de `@sinfallas/mcp-mikrotik-rest` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [No publicado]

### Añadido

- **Guía Paso a Paso de Flota (6 Routers) y Usuario Privilegiado (`mcp-rw`) (`README.md`, `README.es.md`, `docs/ROUTEROS_SETUP.md`, `docs/ROUTEROS_SETUP.es.md`):** Guías bilingües EN/ES listas para copiar y pegar con bucle `openssl` SHA-256, `routers.yaml` de 6 routers con roles y permisos mixtos, JSON completos de `mcp_config.json` (Solo Lectura vs. Privilegiado con `MIKROTIK_ENABLE_MUTATIONS=true`), tabla de rutas por IDE, consejo sobre `rest-api`/`api` y primer prompt de verificación.
- **Prueba Limpia de Instalación desde `npmjs.org` (`scripts/smoke-npmjs-install.sh`, `Makefile` `smoke-npm`):** Ejecuta `npx --yes @sinfallas/mcp-mikrotik-rest@latest` dentro de Docker no-root sin montar ningún archivo local ni `node_modules`, validando subcomandos CLI y handshake `stdio` tanto en solo lectura (`21` tools) como con mutaciones (`25` tools).
- **Suite en Vivo Ampliada a 28 Escenarios (`scripts/live-chr-suite.mjs`, `docs/LIVE_CHR_TESTING.{md,es.md}`):** Incorpora 5 nuevos escenarios basados en la documentación oficial de MikroTik RouterOS v7: ciclo completo **WireGuard** (interfaz + peer + `private-key` `[REDACTED]` + rollback restaurando el mismo par de claves), **rutas estáticas `/ip/route`** blackhole RFC 5737, **address-lists + regla filter `passthrough`** con drift positivo y retorno a cero, **DNS estático (`ip/dns/static`) + `interface/list`**, y ejecución real **`npx @sinfallas/mcp-mikrotik-rest@latest`** contra `caps1` (28/28 PASS, 0 fugas).

### Corregido

- **Endurecimiento WireGuard y Correcciones de Rollback en RouterOS `7.21.5` (`readonlyGuard.ts`, `safeMode.ts`):**
  - Bloqueo de `wg-import` y `show-client-config` en `MUTATING_EXACT_VERBS` (ahora 35 verbos exactos).
  - Corrección del escape CLI dentro de comillas dobles en `escapeRouterOsCliValue()`: se eliminan `\[` y `\]` (inválidos en scripting RouterOS y causantes de `expected comment value` sobre comentarios `[mcp-sm:...]`) manteniendo `\`, `"`, `$`, `?` escapados para neutralizar `$[...]`.
  - Depuración por menú (`public-key` se omite en `interface/wireguard` y se conserva en `interface/wireguard/peers`), 19 atributos solo lectura adicionales de rutas y peers WireGuard (`immediate-gw`, `local-address`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.) y soporte de flags sin valor (`"blackhole": ""` -> `blackhole` desnudo).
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
