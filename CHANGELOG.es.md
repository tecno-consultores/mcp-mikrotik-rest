# Historial de Cambios

> [English](CHANGELOG.md) | **Español**

Todos los cambios relevantes de `@sinfallas/mcp-mikrotik-rest` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [No publicado]

## [1.2.0] - 2026-12-07

### Añadido

- **Pirámide QA-11X Enterprise Completa (13 Capas) y Contratos de Mundo Real (`test/`, `tests/unit/p0HardeningRealWorld.test.ts`, `tests/unit/p1RouterOsSemanticsRealWorld.test.ts`, `tests/unit/p2RealWorldContracts.test.ts`, `docker-compose.qa.yml`, `Makefile`, `zap.yaml`):**
  - Suite `Vitest` ampliada a **101 pruebas** (`>= 95%` en las 4 métricas; `98.66%` líneas) con sockets TCP/TLS colgados reales, subprocesos CLI vía symlink OS + `SIGTERM` + `bash -n`, parseo real JSON/YAML/TOML para los 22 IDEs, rotación NDJSON multi-ciclo (`0600`), expiración real de ventana rate-limit, paridad estricta del mock RouterOS v7, validación cruzada de manifiestos/CALM y fixtures trimodales (Virgen / Nominal / Degradado).
  - **Stryker** ampliado de 9 a **14 módulos críticos** (`client.ts`, `inventory.ts`, `configDiff.ts`, `mutationPlanner.ts`, `pathGuard.ts`; `4.478` mutantes, `MSI 80.11% >= 80%`).
  - Nuevas capas Enterprise: **ShellCheck + BATS** (`10/10` tests, `0` warnings), **Karate 2.1.4 BDD** (`test/api_test.feature`, `6/6` escenarios), **Carga/Estrés** (`test/load-test.mjs`: `100/100` OK, `p95 = 125ms`, `429 Retry-After`), **DAST Activo OWASP** (`test/dast-audit.mjs` + `zap.yaml`, `6/6` sondas), **Chaos** (`test/chaos-test.mjs` + perfil `pumba`), **smoke test Docker UID 10001 `--read-only`** (`make qa-docker`) y scripts QA-11X offline (`verificar-secretos.sh`, `auditar-infra.sh`, `limpieza.sh`, `actualizar-grafos-graphify.sh`).
  - **Escenario 30 en vivo** en `scripts/live-chr-suite.mjs`: verificación real de **auto-rollback natural de 30s de Safe Mode** y autolimpieza del scheduler sobre el CHR `r5` (`30/30` escenarios PASS, `0` fugas).
- **Mejoras Retrocompatibles HTTP y Tools:**
  - `MCP_HTTP_TRUSTED_PROXY_HOPS` (`1..10`, defecto `1`) para extracción de IP desde la derecha en `X-Forwarded-For`.
  - Alias `threshold_packets` junto a `threshold_pps` en `mikrotik_detect_traffic_anomalies`.

### Corregido

- **P0 Seguridad, Timeouts TLS, Endurecimiento HTTP, Symlinks CLI y Catálogo CVE Verificado:**
  - Timeout explícito de handshake TLS y destrucción de socket (`ETIMEDOUT`) en `createPinnedTlsConnector()`, precedencia TLS unificada (`tofu_pin > ca_bundle > insecure_lab > system_ca`), eliminación de doble slash en `client.print('menu/')` y endurecimiento de `buildRestPath`.
  - Transporte Streamable HTTP (`/mcp`): hop derecho confiable en `X-Forwarded-For`, normalización IPv6 con IPv4 embebido (`64:ff9b::192.0.2.1`, `::ffff:7f00:1`, `/104`), validación CIDR antes de ruta/método, rechazo pre-parseo `415 Unsupported Media Type` para `Content-Type` no JSON, cabeceras RFC (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate: Bearer`, `Retry-After`), `Bearer` insensible a mayúsculas, rate-limit atómico en lotes, `413` con `Connection: close` + `req.destroy()`, apagado limpio en `SIGINT`/`SIGTERM`/`stdin` EOF y `HttpAuditLogger` protegido contra symlinks (módulo puro `src/security/symlinkGuard.ts` manteniendo el DAG AST 100% limpio).
  - `readonlyGuard.ts` ampliado a **34 rutas bloqueadas** (`ip/ipsec/installed-sa`, `system/console`), `redactor.ts` ampliado a **28 subcadenas secretas** (`enc_key`, `static_key`, `cak`, preservación de DAGs/`Date`/`RegExp`/`Map`/`Set`/`Buffer` y contraseñas con `@` en URLs), `ssrfGuard.ts` y `pathGuard.ts`.
  - Correcciones CLI en `upgrade.ts` (symlinks `.bin` de npm/npx), `uninstall.ts` (filtrado `--client`, `.jsonc`, `.hermes/config.yaml`, `0600` `.bak`), `doctor.ts` (regex exacto `@version`, `realpathSync`, concurrencia `5`, `--json` en `stdout`), `mcpConfig.ts`, `completion.ts` (Fish `\'`) e `installSkill.ts` (`~/` + alias `claude-code`).
  - Catálogo offline en `cveMatcher.ts` reemplazado por **5 CVEs reales de RouterOS v7 verificados en NVD** (eliminado `CVE-2025-24810` de WordPress y corregidos rangos), paginación NVD v2.0 (`cpeName` + `startIndex` + `Primary` CVSS + `Rejected`/`negate`) y caché negativa de 5 min.
- **P1 Semántica Real de RouterOS v7 en Todos los Servicios (100% Compatible v1.x):**
  - `topology.ts` migrado a `POST /rest/interface/ethernet/poe/monitor` (`once: ""`), resolución de puertos bridge (`bridge,ether2`), deduplicación de `router_ids`, detección de ciclos y aislamiento de routers offline.
  - `l1.ts` (`stats: ""`, `ethernet/monitor`, `rx-error`/`tx-error`, `only_anomalies` antes del límite 32), `sfp.ts` (QSFP multilane separado por comas, cobre/DAC vs `NO_SIGNAL`, HTTP 403/timeout explícito), `normalizers.ts` (`500ms` y `7.18-rc1`), `profile.ts` (`l3-hw-offloading`), `conntrack.ts` (`byDst`, `.proplist` mínimo, IPv6), `probes.ts` (MTU 1500B real, egress PPPoE/WireGuard/IPv6, Torch `dst-address6` y degradación limpia sin permiso `sniff`, conteo de saltos únicos) y `triage.ts`/`isp.ts`/`logs.ts` (`bgp/connection` vs `bgp/session`, `qos_drops_count`, `degraded_probes[]`, `/ip/pool/used`, menús singleton).
  - `routing.ts` (`/routing/route` IPv4+IPv6, `.query` en servidor, BGP+OSPF paralelo), **36 directivas CIS** (`CIS-2.06` `output.filter-chain` + `/routing/bgp/template`, CIDRs separados por coma, `CIS-1.05` `tls-version`, `"auto"`, `CIS-1.15` `/system/logging`, `CIS-1.16`/`3.10` orden y `!invalid`, `CIS-2.07` rechazo de `auth="simple"`, `CIS-2.08`, `CIS-3.04`/`3.05` perfiles WiFi + `wps` + `wpa2-eap` + paquete `wireless`), `configDiff.ts` (orden de reglas firewall, truncado `> 4095B` por `entry.size`, `# serial number =`, `/snmp community name=`), `docsGrounding.ts` (limpieza HTML Confluence, 1 redirección controlada, URLs con `)`) y `safeMode.ts` (claves v7 con punto como `output.filter-chain`/`security.wps`, `created.ret ?? created['.id']`, reversión `unset`, `blackhole` en UPDATE, timeout acotado y no desarmar ante 408/429).
- **Infraestructura, Scripts y Documentación Bilingüe:**
  - Reparación integral de `Dockerfile`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `scripts/publicar-mcp.sh` y `scripts/smoke-npmjs-install.sh`.
  - Conversión de enlaces relativos en `README.md` y `README.es.md` a URLs absolutas (0 enlaces rotos en `npmjs.org`) y paridad documental/manifiestos 100% EN↔ES para `v1.2.0`.

## [1.1.1] - 2026-12-07

### Corregido

- **Expansión `~/` en Instalación Limpia y Diagnóstico de `doctor` (`src/config/env.ts`, `src/config/inventory.ts`, `src/cli/doctor.ts`):**
  - Expansión automática de rutas que inician con `~/` mediante `expandLeadingTilde()` en `MIKROTIK_INVENTORY_FILE`, `MIKROTIK_BASELINES_DIR`, `MCP_HTTP_AUDIT_LOG_PATH`, `MIKROTIK_CA_CERT_PATH`, `ca_cert_path` y `golden_rsc_path`, evitando `ENOENT` en archivos `mcp_config.json`.
  - Visualización en línea del motivo `error="..."` para routers inalcanzables en la salida de texto de `doctor` (antes solo aparecía en `--json`).
- **Quick Start de Instalación Limpia Verificado en Vivo (`README.md`, `README.es.md`, `docs/ROUTEROS_SETUP.md`, `docs/ROUTEROS_SETUP.es.md`, `assets/SKILL.md`):**
  - Incorporados todos los pasos faltantes detectados en simulación real sobre RouterOS `7.21.5` y `7.25.2`: prerrequisitos y reloj NTP, creación y firma de certificados TLS (`mcp-ca` + `mcp-https`), bloques separados para `7.13–7.23` (`address=`) vs `>= 7.24` (`available-from=`), regla de firewall TCP `443` en `chain=input`, política obligatoria `policy=rest-api,api,...` (evitando `HTTP 500 std failure: not allowed (9)` mientras `/ip/service/disable api` mantiene cerrado el puerto `8728`), prueba previa con `curl`, ejecución de `doctor` antes de editar el IDE, reemplazo de placeholders de `mcp-config --install` en modo Flota y tabla rápida de resolución de errores.

## [1.1.0] - 2026-12-06

### Añadido

- **Suite de Flujo de Diagnóstico Corporativo y Detección de Errores (`tests/integration/corporateDiagnosticWorkflow.test.ts`, Escenario 29 en `scripts/live-chr-suite.mjs`):** Simulación completa en 7 etapas de diagnóstico de red corporativa (triaje L1/L2, VPN WireGuard, controlador WiFi CAPsMAN, anomalías conntrack, perfil CIS corporativo, CVEs offline y cero fugas) más pruebas de inyección de fallos para esquemas `-32602`, HTTP `403` fail-closed en CIS, guardia de CPU saturada, aislamiento ante caída parcial de flota, barreras solo lectura y remediación `dry_run` con doble candado.
- **Guía Paso a Paso de Flota (6 Routers) y Usuario Privilegiado (`mcp-rw`) (`README.md`, `README.es.md`, `docs/ROUTEROS_SETUP.md`, `docs/ROUTEROS_SETUP.es.md`):** Guías bilingües EN/ES listas para copiar y pegar con bucle `openssl` SHA-256, `routers.yaml` de 6 routers con roles y permisos mixtos, JSON completos de `mcp_config.json` (Solo Lectura vs. Privilegiado con `MIKROTIK_ENABLE_MUTATIONS=true`), tabla de rutas por IDE, consejo sobre `rest-api`/`api` y primer prompt de verificación.
- **Prueba Limpia de Instalación desde `npmjs.org` (`scripts/smoke-npmjs-install.sh`, `Makefile` `smoke-npm`):** Ejecuta `npx --yes @sinfallas/mcp-mikrotik-rest@latest` dentro de Docker no-root sin montar ningún archivo local ni `node_modules`, validando subcomandos CLI y handshake `stdio` tanto en solo lectura (`21` tools) como con mutaciones (`25` tools).
- **Endurecimiento y Suite de Regresión para Diagnóstico de Red Corporativa (`triage.ts`, `l1.ts`, `topology.ts`, `conntrack.ts`, `isp.ts`, `probes.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`):**
  - Añadidas alertas accionables `alerts[]` (`HIGH_CPU_LOAD`, `HIGH_MEMORY_USAGE`, `CONNTRACK_SATURATION`, `BGP_PEERS_DOWN`, `OSPF_NEIGHBORS_NOT_FULL`, `BFD_SESSIONS_DOWN`, `L1_ANOMALIES`, `QOS_DROPS`, `UNCLEAN_REBOOT_DETECTED`, `CRITICAL_LOGS`) en `mikrotik_router_triage_snapshot` y `total_inspected` en `inspectInterfacesAndL1`.
  - Filtrados los vecinos MNDP auto-referenciados (self-loop) en `mikrotik_get_l2_topology`.
  - Filtrado ruido broadcast/no-unicast (`0.0.0.0`, `255.255.255.255`, `::`) en `mikrotik_detect_traffic_anomalies` (`ignored_broadcast_entries`), eliminando falsos positivos de `0.0.0.0`.
  - Enriquecido `mikrotik_inspect_isp_services` con `dhcp_servers` + `dhcp_networks` (`ipam_pools`), `bridge_vlans` (`switching_rogue_dhcp`), `wireguard_peers` (`sdwan_tunnels`) y telemetría completa de CAPsMAN (`capsman`, `remote_caps`, `registration_table`) en `wifi_rf`.
  - Añadido indicador determinista `mtu_blackhole_detected` en `mikrotik_run_360_diagnostics`.
  - `mikrotik_check_fleet_cves` ahora tolera caídas parciales de sucursales (reporta `status: "offline"` con error redactado por router sin abortar la auditoría CVE del resto de la flota).
  - Añadidas 6 pruebas de integración de flujo corporativo (`tests/integration/corporateDiagnosticWorkflow.test.ts`) y escenario #29 en vivo (`Corporate Workflow Live`) en `scripts/live-chr-suite.mjs`.
- **Suite en Vivo Ampliada a 28 Escenarios (`scripts/live-chr-suite.mjs`, `docs/LIVE_CHR_TESTING.{md,es.md}`):** Incorpora 5 nuevos escenarios basados en la documentación oficial de MikroTik RouterOS v7: ciclo completo **WireGuard** (interfaz + peer + `private-key` `[REDACTED]` + rollback restaurando el mismo par de claves), **rutas estáticas `/ip/route`** blackhole RFC 5737, **address-lists + regla filter `passthrough`** con drift positivo y retorno a cero, **DNS estático (`ip/dns/static`) + `interface/list`**, y ejecución real **`npx @sinfallas/mcp-mikrotik-rest@latest`** contra `caps1` (28/28 PASS, 0 fugas).

### Corregido

- **Calidad de Señal y Telemetría de Diagnóstico Corporativo (`conntrack.ts`, `isp.ts`, `l1.ts`, `probes.ts`, `topology.ts`, `triage.ts`):**
  - Filtrado de endpoints broadcast/no especificados (`0.0.0.0`, `255.255.255.255`, `::`, `unknown`) en `mikrotik_detect_traffic_anomalies` (reportando `ignored_broadcast_entries`) para eliminar falsos positivos de picos DDoS por DHCP Discover.
  - Incorporación de `wireguard_peers` (con `preshared-key`/`private-key` redactados) en `sdwan_tunnels`, `dhcp_servers` + `dhcp_networks` en `ipam_pools`, `bridge_vlans` en `switching_rogue_dhcp` y telemetría CAPsMAN (`capsman`, `remote_caps`, `registration_table`) en `wifi_rf` para controladores RouterOS `7.25.2` sin radios locales.
  - Inclusión de `total_inspected` en `mikrotik_inspect_interfaces_and_l1`, alertas accionables `alerts[]` en `mikrotik_router_triage_snapshot`, indicador `mtu_blackhole_detected` en `mikrotik_run_360_diagnostics` y filtrado de auto-enlaces MNDP en `mikrotik_get_l2_topology`.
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
