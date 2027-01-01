# Historial de Cambios

> [English](CHANGELOG.md) | **Español**

Todos los cambios relevantes de `@sinfallas/mcp-mikrotik-rest` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

## [3.1.0] - 2026-12-31

### Añadido

- **Nuevos Dominios RouterOS v7 (`REQ-315`, `src/services/modernV7.ts`):** Ampliado `mikrotik_inspect_modern_v7` con `doh` (verificación TLS `/ip/dns` y HTTPS obligatorio), `vrf` (higiene `/ip/vrf` + `/routing/table`) e `ipv6_nd` (auditoría SLAAC/RDNSS `/ipv6/nd` + `/ipv6/nd/prefix`) con degradación limpia `UNSUPPORTED_ON_HARDWARE`.
- **Paridad de Firewall IPv6 en CIS (`REQ-316`, `src/services/cis/{helpers,rulesBase,rulesCorp,remediation}.ts`):** Aplicada paridad de reglas firewall IPv6 en `CIS-1.16` (drop por defecto en `input`) y `CIS-3.10` (drop `connection-state=invalid` en `forward`) cuando IPv6 está activo, con pasos de remediación `/ipv6/firewall/filter` en `mikrotik_plan_cis_remediation`.
- **Autenticación Mutua TLS (mTLS) Nativa en REST RouterOS v7 (`REQ-317`, `src/config/inventory.ts`, `src/mikrotik/client.ts`):** Añadido soporte pareado `tls_client_cert_path` / `tls_client_key_path` (y `MIKROTIK_TLS_CLIENT_CERT_FILE` / `MIKROTIK_TLS_CLIENT_KEY_FILE`) con carga `0600` anti-symlink `O_NOFOLLOW` compatible con CA bundle y pinning TOFU SHA-256.
- **Rotación Dinámica Externa OIDC/JWKS (`REQ-318`, `src/security/oidcJwks.ts`, `src/security/rbac.ts`, `src/server.ts`):** Añadida verificación JWKS HTTPS con pinning DNS anti-SSRF (`MCP_HTTP_JWT_JWKS_URL`, `MCP_HTTP_JWT_JWKS_ALLOWED_HOSTS` obligatorio, `MCP_HTTP_JWT_JWKS_TTL_SECONDS`, `MCP_HTTP_JWT_JWKS_ALG`), deduplicación `inFlightFetch`, enfriamiento por `kid`, fallback stale-if-error y corte fail-closed con `MIKROTIK_OFFLINE=true`.
- **Orquestación de Ventanas de Mantenimiento Multi-Router (`REQ-319`, `src/services/maintenanceWaves.ts`):** Añadida la 30.ª tool curada `mikrotik_plan_maintenance_waves` (`26` RO + `4` Mut, `RO_LOCAL`) que calcula oleadas DAG acíclicas dentro de una ventana UTC con compuertas de telemetría en vivo y criterios de aborto post-cambio.

## [3.0.1] - 2026-12-29

### Seguridad

- **Convergencia Ronda 1 (Endurecimiento `CRITICAL`/`HIGH`):**
  - Endurecido `matchesPermittedOrigin` (`src/server.ts`) para que configurar `MCP_HTTP_PUBLIC_URL` nunca caiga en comparaciones solo por hostname/loopback (bloqueando degradación de esquema, puerto distinto y orígenes loopback arbitrarios con HTTP `403`).
  - Endurecido `isValidHostname` (`src/services/changeBlueprints.ts`) para rechazar literales IPv4 no canónicos (`127.1`, `0177.0.0.1`, `2130706433`, `0`, `0x7f000001`) en `remote_syslog_siem` y `CIS-1.15`.
  - Bloqueadas las extensiones `.sig`, `.sha256`, `.pem`, `.pub` y `.key` en `saveGoldenSnapshot` (`src/services/configDiff.ts`) para impedir sobrescribir firmas desacopladas o claves de verificación.
  - Aplicado fallo cerrado para criptografía SNMPv3 en `CIS-2.08` (`src/services/cis/rulesIsp.ts`, veredicto unánime Curia `OPT-A`): comunidades `security=private` habilitadas que omitan `authentication-protocol` o `encryption-protocol` (MD5/DES por defecto en RouterOS v7) ahora fallan cerrado.

### Corregido

- **Convergencia Ronda 1 (Runtime, Safe Mode, CIS, UI y Pipeline QA):**
  - Añadido `warning` opcional en `TOOL_OUTPUT_SCHEMAS.mikrotik_detect_traffic_anomalies` (`src/mcp/outputSchemas.ts`) para evitar fallos de `additionalProperties: false` al truncar conntrack `> 5 MiB`, y mejorado `src/services/diagnostics/conntrack.ts` con cuota balanceada IPv4/IPv6, propagación de truncado en la 2.ª muestra y evaluación independiente de `threshold_packets`/`threshold_pps`.
  - Normalizado `AbortController.abort()` durante el backoff de reintento en `MikrotikRestClient` (`src/mikrotik/client.ts`) a `CLIENT_DISCONNECTED` sin disparar `RouterCircuitBreaker`.
  - Corregida la compensación activa LIFO REST en `src/mikrotik/safeMode.ts` para usar `PATCH` con cadena vacía en `ip/service` (evitando `/unset` no soportado) y preservar la búsqueda viva de `place-before` en multi-DELETE parciales de 2 reglas al final de cadena.
  - Corregida la colisión HTML5 `<header>` en `src/services/docsGrounding.ts` (`stripPairedHtmlBlock`), diferimiento atómico `maxSteps` y evitación de colisiones de acción en `CIS-1.15` (`src/services/cis/remediation.ts`), y reglas acotadas / drop estrecho / sombreado `accept invalid` en `CIS-3.10` (`src/services/cis/rulesCorp.ts`).
  - Ajustada la geometría SVG de Topología L2 (`src/mcp/uiWidgets.ts`) para que curvas Bezier y etiquetas `sameRowSpan` libren los nodos intermedios en todas las filas (verificado con `getBoundingClientRect()` en Chromium E2E).
  - Endurecidos los chequeos `.tgz` en `scripts/certify-11x.sh` y `scripts/publicar-mcp.sh` (`set -eu` + comillas seguras `"*.tgz"`), corregida la limpieza de `qa-zap` en `Makefile`, habilitadas mutaciones en el escenario LLM06 de `ai-evals/mcpOfflineProvider.mjs` para ejercitar RBAC real, reforzadas las pruebas SDK/HALF_OPEN/streaming y reconciliada la documentación EN/ES (`README`, `docs/TOOLS_REFERENCE`, `docs/SAFE_MODE_AND_SECURITY`, `assets/SKILL.md`).
- **Convergencia Ronda 2 (Endurecimiento `HIGH` residual y ola `MEDIUM`):**
  - Ordenados `uncompensatedSteps` por `stepIndex` ascendente en `updateSchedulerForUncompensatedBestEffort` (`src/mikrotik/safeMode.ts`) para ejecutar rollbacks acotados en orden LIFO real, eliminado `arp-timeout` escribible de `READONLY_MENU_ATTRS['interface/vlan']`, protegidas búsquedas de menú con `Object.hasOwn` (`safeMode.ts`, `consoleInspect.ts`) y tipados los timeouts de `runWithTimeout` como `TIMEOUT`.
  - Aplicada validación literal de `Host` (`REQ-204`, `src/server.ts`, Curia unánime `OPT-A`), rate-limit en todas las respuestas de `/healthz` con cabecera RFC 6585 `Retry-After` en `429`, ampliadas las tablas anti-OOM `HIGH_CARDINALITY_TABLES` a `13` (`ipv6/firewall/connection`, `ipv6/firewall/address-list`), protegido `redactPlainObject` frente a claves `__proto__`, endurecido `copyFileAtomic0600Sync` con `O_NOFOLLOW`, cerradas fugas de symlinks ancestros en `initInventory`/`installSkill`, eliminada autodetección espuria de `gemini-cli` en entornos Antigravity, aplicado `REQ-305` estricto en `uninstall --scope workspace --client <específico>` (Curia unánime `OPT-A`), añadidos `claude`/`copilot`/`agents` a `CLI_COMMAND_CATALOG`, filtrados controles C1 / `U+2028` / `U+2029` en `sanitizePromptArg` y corregido el estado vacío de CIS Scorecard con `0` routers auditados.
  - Cerrada la colisión de `CIS-1.15` frente a acciones `/system/logging/action` deshabilitadas/no-remotas/loopback y rechazados `system,debug` / `system,!system`, rechazados caracteres de control y espacios sin recortar en objetivos syslog (`changeBlueprints.ts`, `remediation.ts`), alineado `computeCisScore` directamente con `summary` (Curia `OPT-B` 4-1), añadida detección de `encryption=tkip` en `wifi/security` (`CIS-3.04`), preservada herencia BGP/Wi-Fi frente a cadenas vacías sin ocultar `tcp-md5-key: ''` explícito, clasificado HTTP `500` `INSUFFICIENT_POLICY` en `makeFailClosedFinding`, preservada `CIS_METADATA_ALLOWLIST` en exportaciones SARIF/RoSGrid, propagados `allowSymlinks`/`skipPermsCheck` a `loadEd25519PublicKey`, aplicado `full-duplex` negociado en vivo desde `/interface/ethernet/monitor` en `l1.ts` y corregida la paginación NVD por `rawCount`, fallback CVSS y caché negativa en feeds vacíos (`cveMatcher.ts`).
  - Elevados `ai-evals/` a llamadas MCP vivas `Client.callTool()` y URLs allowlisted auto-normalizantes, ejecutados en `/bin/sh` real los scripts `.tgz` capturados y validación YAML real de Compose en BATS, añadidos `docker compose config --quiet` y `\$0` escapado en `certify-11x.sh`/`Makefile`, añadido `qa-build` a `qa-mutation` y `--build` a `lefthook.yml`, bloqueados symlinks `.env*` en `verificar-secretos.sh`, endurecidas pruebas DAST/Chaos/Karate/Vitest y completada la paridad 1:1 EN/ES e higiene RFC 5737 (`LIVE_CHR_TESTING`, `TESTING`, `SECURITY`, `SAFE_MODE_AND_SECURITY`, `TOOLS_REFERENCE`, `ROUTEROS_SETUP`, `README`, `SKILL.md`, CALM).
- **Convergencia Ronda 3 (Residuales `MEDIUM` finales y ola acotada `LOW`):**
  - Centralizado `resolveSymlinkBoundary` en `src/security/symlinkGuard.ts` (re-exportado por `src/utils/pathGuard.ts` y reutilizado por `HttpAuditLogger`, `initInventory` e `installSkill`) para bloquear symlinks ancestros externos antes de `mkdir`/rotación (`src/security/httpAuth.ts`), endurecida detección de `.gemini/settings.json` por tipo de archivo, corregida normalización `env.HOME`/caracteres de control en `inventory.ts`, fallback de `HOME` vacío en `exportCompliance.ts`, selección de familia IP en `ssrfGuard.ts`, parseo de uptimes RouterOS pegados (`1d02:03:04` en `normalizers.ts`), `skills_synced: false` en `upgrade --dry-run`, consistencia de `currentVersion` en `doctor`, fallback `*)` en Zsh y tokens CSS WCAG 1.4.11 de trazo SVG claro (`uiWidgets.ts`).
  - Corregida la precedencia RouterOS v7 entre perfiles `configuration` y `security` Wi-Fi (`src/services/cis/rulesCorp.ts`), rechazado comodín `mgmt_interface_list="all"` (`src/services/cis/remediation.ts`), rechazado `account,debug` en `CIS-1.15` y aclarado `CIS-1.02` con `0` usuarios (`src/services/cis/rulesBase.ts`), endurecida redacción de comillas escapadas SNMP en `.rsc` (`src/services/configDiff.ts`), reconocidos handshakes WireGuard sub-segundo (`450ms`/`0.5s`/`00:00:00.450`) como `0s` (`src/services/modernV7.ts`), clasificado `INSUFFICIENT_POLICY` en `sfp.ts`, contadores seguros contra prototipos con `Map` en `conntrack.ts` y bloqueadas extensiones `.pem`/`.pub`/`.key` en `complianceExport.ts`.
  - Documentado `ipv6/firewall/connection` en la lista de filtros obligatorios en los 10 docs/SKILL/CALM, alineado `assets/SKILL.md` con puntuación CIS `OPT-B`, enlazados ADRs `0001`–`0003` y límite `offset`, actualizadas referencias `:Lnn` de matrices de conformidad, endurecidos guardas de argumentos y `--restart=no` en scripts Docker smoke, reforzadas aserciones RBAC de `promptfooconfig.yaml` y depurados metadatos obsoletos de tests/scripts.
- **Convergencia Ronda 4 (Endurecimiento `MEDIUM` en raíces confiables enlazadas simbólicamente):**
  - Añadidos `resolveCanonicalSymlinkTarget` y `assertSafeTargetPath` (`src/security/symlinkGuard.ts`, re-exportados por `src/utils/pathGuard.ts`) para que `HttpAuditLogger`, `initInventory` e `installSkill` rebasen destinos bajo raíces confiables enlazadas simbólicamente (`$HOME`, `cwd`, `os.tmpdir()`) conforme a `REQ-305`, rechazando igualmente cualquier segmento symlink por debajo de dichas raíces.
  - Actualizado `resolveContainedRealPath` (`src/utils/pathGuard.ts`) para aceptar rutas léxicas dentro de un `MIKROTIK_BASELINES_DIR` enlazado simbólicamente antes de la verificación estricta de contención tras `realpathSync`.
- **Convergencia Ronda 5 (Cierre `HIGH` de traversal en auditoría y paridad en raíces symlink):**
  - Endurecido `HttpAuditLogger` (`src/security/httpAuth.ts`) para rechazar segmentos `..` crudos (`hasRawTraversalSegment` en `src/security/symlinkGuard.ts`) y operar exclusivamente sobre la ruta canónica devuelta por `assertSafeTargetPath`, eliminando escapes POSIX `<symlink>/..`, y propagada la E/S canónica a `initInventory` e `installSkill`.
  - Unificado el rebasado léxico-a-real en `saveGoldenSnapshot` (`src/services/configDiff.ts` vía `resolveLexicalChildPath`), `writeComplianceExportFile` (`src/services/complianceExport.ts` vía `resolveCanonicalSymlinkTarget`) y `upgrade` (`src/cli/upgrade.ts` preservando `homeDir`/`cwd` crudos).
  - Ratificado el umbral global Stryker MSI de `REQ-313` en `>= 80%` (`thresholds.break: 80`, alineado con `stryker.config.json`, `TESTING.{md,es.md}` y la línea base en caché `80.54%`) y actualizadas las citas `:Lnn` de las matrices de conformidad `v201`/`v300` (`56/56` BATS).

## [3.0.0] - 2026-12-27

> **Nota de lanzamiento:** Endurecimiento mayor Zero-Trust, fidelidad de dominio RouterOS v7, fiabilidad Safe Mode/CIS, QA de mundo real y gobernanza Thin-Repo QA-11X v3.27 implementando `REQ-301..REQ-314` (`docs/specs/features/v300-enterprise-audit-remediation.spec.md`).

### CAMBIOS INCOMPATIBLES (BREAKING CHANGES)

- **Syslog Multi-Regla OR (`remote_syslog_siem` y `CIS-1.15`):** `remote_syslog_siem` y la remediación de `CIS-1.15` ahora emiten **1 regla `/system/logging` separada por tópico** (RouterOS evalúa tópicos separados por coma dentro de una misma regla como AND lógico, nunca OR), fallan cerrado si `action_name` ya existe, resuelven la versión viva de RouterOS cuando se omite para que `7.13–7.17` nunca reciba `remote-log-format` de `7.18` y limpian prefijos temporales `[mcp-sm:...]` tras el desarme; la auditoría `CIS-1.15` ahora rechaza reglas rotas multi-severidad AND (`critical,error,...`).
- **Remediación `CIS-1.06` Fail-Closed (`management_cidr` Obligatorio):** `mikrotik_plan_cis_remediation` deriva ahora `CIS-1.06` a `manual_only_directives` (`manual_required`) cuando no se proporciona `management_cidr` explícito (aceptando uno o más CIDRs/IPs separados por coma cuando se suministran).
- **Propuestas Safe Mode Vinculadas al Principal (`MutationPlanner`):** `mikrotik_apply_planned_change` vincula ahora la ejecución estrictamente al `principal_id` planificador (`PROPOSAL_PRINCIPAL_MISMATCH`), adquiere el mutex por router y valida `safemode_seconds` antes de consumir la propuesta, y falla cerrado (`NON_RECONSTRUCTIBLE_DELETE`) al borrar filas con atributos de script no vacíos.
- **Opt-In de Symlinks Desacoplado (`MIKROTIK_ALLOW_SYMLINKS`):** `MIKROTIK_SKIP_PERMS_CHECK=true` ya no habilita implícitamente rutas symlink en inventario/CA/RBAC/llaves; los montajes de secretos en Kubernetes con symlinks requieren ahora `MIKROTIK_ALLOW_SYMLINKS=true` explícito.
- **Endurecimiento Estricto HTTP `Origin` y `/healthz`:** Streamable HTTP rechaza ahora cabeceras de navegador `Origin` no confiables con HTTP `403` (clientes sin `Origin` siguen aceptados), soporta `GET` y `HEAD` en `/healthz`, restringe `/healthz` a `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` con rate-limit dedicado y excluye `/healthz` de las trazas OTLP.
- **Consistencia Estricta Rol-Scope y Validación Bearer (`rbac.ts`):** Exige coherencia entre rol y scopes en **los 4 roles** (`viewer`, `secops`, `operator`, `admin`) tanto en JWT como en archivos RBAC `0600` YAML/JSON, y lanza `RbacConfigError` al arrancar si un `MCP_HTTP_BEARER_TOKEN` no vacío tiene `< 32` caracteres o caracteres de control.
- **Barreras de Credenciales y Rutas en Guardia Solo-Lectura (`readonlyGuard.ts`):** Amplía `DENYLISTED_READONLY_PATHS` a **41** rutas (bloqueando `ppp/secret`, `radius`, `ip/ipsec/identity`, `ip/hotspot/user`, `interface/wifi/security`, `interface/wireless/security-profiles`), bloquea **44** verbos mutantes y exige `filters` explícitos en `ip/route` e `ipv6/route` (`HIGH_CARDINALITY_FILTERS_REQUIRED`).
- **Evaluadores CIS Endurecidos y Guardia de Baselines Truncados:** Cierra defectos fail-open y falsos positivos en `CIS-1.05` (`tls-version`), `CIS-1.07` (`allow-none-crypto`), `CIS-1.16`, `CIS-2.04` (`src-address-list`), `CIS-2.08`, `CIS-2.09`, `CIS-3.04` (`mode=none`, `tkip`) y `CIS-3.10`; `mikrotik_diff_config` rehúsa guardar exportaciones vacías o truncadas (`> 4 KiB`) como golden baseline; SARIF 2.1.0 emite ahora `kind: "resource"` y `executionSuccessful`.
- **Gobernanza Thin-Repo QA-11X v3.27:** Eliminado el wrapper legado `.agents/scripts/certify_task_completion.sh` (unificando directamente en `scripts/certify-11x.sh` / `make certify`) y retirado `AUDITORIA_DEBATE.md` del repositorio.

#### Guía de Migración (`2.1.0` -> `3.0.0`)

1. Si operas en Kubernetes con montajes Secret/ConfigMap por symlink, define explícitamente `MIKROTIK_ALLOW_SYMLINKS=true` junto a `MIKROTIK_SKIP_PERMS_CHECK=true`.
2. En `MCP_HTTP_SCOPED_TOKENS_FILE` y tokens JWT, asegura coherencia estricta entre `role` / `mcp_role` y los scopes `mikrotik:*` en los 4 roles (`viewer`, `secops`, `operator`, `admin`), y garantiza `>= 32` caracteres imprimibles en `MCP_HTTP_BEARER_TOKEN`.
3. Para clientes HTTP MCP en navegador que envían `Origin`, configura `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS` (los orígenes loopback se permiten automáticamente en enlaces locales).
4. Pasa `filters` explícitos al consultar `ip/route` o `ipv6/route` mediante `mikrotik_query_readonly`, y utiliza las herramientas dedicadas (`mikrotik_inspect_isp_services`, `mikrotik_inspect_routing_deep`, `mikrotik_inspect_modern_v7`) en lugar de consultas genéricas a tablas de credenciales.
5. Pasa `management_cidr` explícito a `mikrotik_plan_cis_remediation` al auto-remediar `CIS-1.06`, y sustituye reglas syslog combinadas `topics="critical,error"` por reglas separadas por tópico.
6. Sustituye invocaciones a `.agents/scripts/certify_task_completion.sh` por `bash ./scripts/certify-11x.sh` o `make certify`.

### Seguridad

- **Ola 1 Endurecimiento P0 SSRF, IPv6, HTTP, RBAC y Redactor (`REQ-301..REQ-306`):**
  - Mantenido abierto el `Agent` `undici` con DNS fijado hasta consumir/cancelar el cuerpo en `src/security/ssrfGuard.ts`, bloqueados prefijos IPv6 de transición/reservados (`::/96`, `64:ff9b:1::/48`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `fec0::/10`, `100::/64`) y registros DNS no parseables en modo fail-closed, corregido `opts === null` en `createPinnedLookup` y aplicada validación pre-normalización contra traversal en `assertAllowedLlmsUrl` / `assertAllowedNvdUrl`.
  - Eliminados corchetes IPv6 del TLS SNI (`RFC 6066`) y normalizada la comparación IPv6 de `Host`/`Origin`, aislado `AbortError` (`code: 20`) como `CLIENT_DISCONNECTED` sin disparar el Circuit Breaker, preservados códigos HTTP `401`/`403` envueltos en `mapClientTransportError`, evitada la interpolación de secretos `MCP_OTLP_HEADERS` en `ConfigValidationError`, añadida redacción `pass|passwd` en `src/security/redactor.ts`, preservado `BGP_COMMUNITY_ALLOWLIST` en `readonlyGuard.ts` y restringida la lectura `ppp/secret` en `src/services/diagnostics/isp.ts` a un `.proplist` sin secretos.

### Corregido

- **Ola 1 Fiabilidad OTLP y CLI (`REQ-305`):** Eliminados spans raíz OTLP autocíclicos en modo stdio, contabilizado `droppedSpans` en drenajes fallidos al cerrar, rechazadas colas post-cierre, añadido logging JSON seguro ante `BigInt`, excluido el paquete activo en ejecución de la limpieza `_npx` en `upgrade` (validando `--target` antes), reenviado `{ env }` a `upgrade`, serializado el cierre en `stdin.end` con gracia `>= 5000ms` y drenaje HTTP `4500ms`, preservadas tablas `[[array_of_tables]]` en `stripCodexTomlSection`, limitado `uninstall --client <nombre>` para no borrar `.agents/skills/` del workspace, migradas copias obsoletas de Antigravity en `~/.gemini/config/skills`, soportado `$HOME` symlink en `pathGuard.ts`, salida `1` en `export-compliance --fail-on-critical` con inventario vacío, alineado el tope `llms.txt` de `doctor` a `1 MiB`, escrituras atómicas en `init-inventory`/`install-skill`, emitido YAML en fallback de Hermes, aceptado JSON vacío y BOM UTF-8 en `jsonc.ts` y alineados los flags globales de Zsh/Fish con Bash.
- **Ola 2 Safe Mode, CIS, Servicios RouterOS v7 y Widgets UI (`REQ-307..REQ-311`):**
  - Intersecados los atributos de rollback `DELETE` con `ConsoleSchemaInspector` + `READONLY_MENU_ATTRS` ampliado, re-armado el scheduler tras compensación activa REST `4xx` parcial, aplicados timeouts proporcionales de limpieza LIFO (`>= 15s` o `steps * 5s`), anclados marcadores de paso (`-s01\]`..`-s10\]`), capturado `armedAtMs` antes de `GET system/clock`, excluidas filas `dynamic` de `place-before`, manejado HTTP `500` `INSUFFICIENT_POLICY` como definitivo, permitidas `bgp-communities`, fusionados `CIS-2.01..2.03` en 1 paso `ip/settings/set`, validado `audit_report.router_id` y reverificadas sesiones PPPoE dentro del mutex por router.
  - Mejorados servicios RouterOS v7: atributos BGP con punto (`bgp.as-path`, `bgp.local-pref`, `bgp.med`, `bgp.ext-communities`, `bgp.large-communities`), `/routing/rpki/session` + `ip/ipsec/policy` + `blowfish`/`pfs-group=none` + filtrado de WireGuard deshabilitados en `modernV7.ts`, preservación de rangos CPE offline cuando NVD vivo devuelve _Awaiting Analysis_ vacío + paginación por conteo crudo en `cveMatcher.ts`, prioridad `NO_SIGNAL > WARNING` + parseo de arrays JSON en `sfp.ts`, RTT con espacios/decimales + `ip/route` acotado en `probes.ts`, tasas reales `orig-rate`/`repl-rate` + delta de 2 muestras + `/ipv6/firewall/connection` + advertencia de truncamiento `> 5 MiB` en `conntrack.ts`, y endurecidos `l1.ts`, `triage.ts`, `topology.ts`, `certLifecycle.ts`, `docsGrounding.ts` y `complianceExport.ts`.
  - Mejorado `src/mcp/uiWidgets.ts` con filas explícitas de estado vacío al filtrar sin coincidencias, `aria-expanded` y `aria-live="polite"` en paginación CIS, separación visual de aristas bidireccionales `A <-> B`, etiquetas `sameRowSpan` en el ápice del arco y adaptación del lienzo SVG bajo `prefers-color-scheme: light`.

### Añadido

- **Ola 3 QA de Mundo Real, Proveedor Promptfoo Offline Real y Endurecimiento de Mutación (`REQ-312..REQ-313`):**
  - Reemplazado `provider: echo` en `ai-evals/promptfooconfig.yaml` por el proveedor Node offline real (`$0`) `ai-evals/mcpOfflineProvider.mjs` + corredor `ai-evals/run-offline-evals.mjs` ejecutando `dist/` compilado (`4/4` PASS), integrado en `Makefile`, `scripts/certify-11x.sh` y `.github/workflows/qa-11x-pr.yml`; elevada la compuerta Mode 1 anti Tool-Poisoning (`tests/security/ola0HardeningAndToolPoisoning.test.ts`) para exigir exactamente `29` tools / `10` prompts / `6` resources.
  - Añadido `scripts/qa-docker-smoke.sh` (verificando `UID 10001` `--read-only`, `CMD` stdio por defecto, ramas reales HTTP+stdio del `HEALTHCHECK` del `Dockerfile` y conectividad HTTPS en red interna contra RouterOS mock), unificados los digests fijados de `sinfallas/base-node-ionic:26` (corrigiendo `scripts/smoke-npmjs-install.sh` y `docs/LIVE_CHR_TESTING*.md`), integrados `qa-ai-evals`, `qa-docker` y `qa-sbom` en `make qa-all` y CI, añadidas 3 sondas parametrizadas `POST /mcp` `tools/call` en `zap.yaml`, endurecidos Slowloris (`test/dast-audit.mjs`) y RBAC Karate (`test/api_test.feature`), ampliado Playwright E2E (+11 verificaciones), BATS (`51/51` tests), ampliado `chr-7.18.2-nominal.json` y añadidas las suites `tests/integration/wave3RealWorldSuites.test.ts`, `tests/unit/annotationsMatrix.test.ts`, `tests/unit/wave3CoreMutationHardening.test.ts` y `tests/unit/wave3ServicesCliMutationHardening.test.ts` (`60/60` archivos, `346/346` tests, `99.44%` stmts / `97.26%` branch / `99.81%` funcs en los `75/75` archivos fuente `>= 95%`), reincorporando `src/mcp/tools/annotations.ts` en `stryker.config.json` y elevando los módulos núcleo evaluados (`security.ts`, `httpAuth.ts`, `routing.ts`, `isp.ts`, `profile.ts`, `schemas.ts`, `commandCatalog.ts`) a `80.7%–83.3%` MSI.

### Documentación y Gobernanza

- **Ola 4 Gobernanza Thin-Repo QA-11X v3.27 y Paridad 1:1 EN/ES (`REQ-314`):** Sincronizados los 6 manifiestos a `3.0.0`, actualizados `.agents/.qa-11x-version` y `architecture/mcp-mikrotik-rest.calm.json` a `QA-11X v3.27`, expandido `docs/TOOLS_REFERENCE.es.md` a paridad 1:1 completa con EN, sincronizados `SECURITY.{md,es.md}`, `TESTING.{md,es.md}`, `README.{md,es.md}`, `ROADMAP.{md,es.md}`, `docs/{SAFE_MODE_AND_SECURITY,LIVE_CHR_TESTING}.{md,es.md}`, `assets/SKILL.md` (`< 20 KiB`), ADRs `0002`/`0003`, `.env.example` y specs EARS (`v201`, `v202`, `v300`), saneadas rutas personales en `docs/superpowers/specs/2026-12-08-mcp-mikrotik-rest-v140-design.md`, restringidos permisos en `.local-lab` (`0700`/`0600`), y regenerados `graphify-out/` y `reports/sbom.cdx.json`.

## [2.1.0] - 2026-12-23

### Añadido

- Añadida paridad de chequeo de actualizaciones npm con protección SSRF (`assertAllowedNpmRegistryUrl`, límite de `64 KiB`, comparación SemVer numérica estricta, redirecciones validadas, errores fail-soft redactados y objeto estructurado `update_check`) en `doctor` y `upgrade` (`src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/doctor.ts`, `src/cli/upgrade.ts`, `docs/specs/features/v202-ssrf-guarded-update-check.spec.md`, `tests/unit/updateCheck.test.ts`).

### Eliminado

- Eliminado `.github/workflows/publish.yml` para mantener las publicaciones a npmjs y Official MCP Registry estrictamente en Docker local efímero no-root (`make publish-mcp` / `scripts/publicar-mcp.sh`), conservando `.github/workflows/qa-11x-pr.yml` exclusivamente para verificación de CI con cobertura de regresión en `tests/unit/p2RealWorldContracts.test.ts`.

### Corregido

- Fijados `playwright-core@1.65.2` y `@axe-core/playwright@4.14.1` en `devDependencies` (`pnpm-lock.yaml`) y alineado `Dockerfile.qa` (`qa-e2e`) con `mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3...` tras la retirada de `@axe-core/playwright` en `sinfallas/base-node-ionic:26`.
- Migrado `qa-pack` (`Makefile`, `package.json`, `scripts/certify-11x.sh`) de `npm pack` a `pnpm pack` y alineados `Dockerfile` y `scripts/certify-11x.sh` al digest unificado de `sinfallas/base-node-ionic:26`.

## [2.0.1] - 2026-12-22

### Seguridad

- **Endurecimiento Ola 0 y Evals IA Offline (`SEG-01`, `SEG-15..18`, `ARQ-07`, `QA-02`, `QA-09`):**
  - Exigida igualdad exacta de cabecera `Host` contra `new URL(MCP_HTTP_PUBLIC_URL).hostname` en `src/server.ts`, coherencia cruzada rol JWT (`mcp_role`/`mikrotik_role`) ↔ scopes `mikrotik:*` en `src/security/rbac.ts`, y neutralización `SEC-17` (BiDi, zero-width, Unicode Tags, Variation Selectors y comillas) en `src/mcp/prompts.ts`.
  - Eliminada ventana TOCTOU de DNS rebinding en `src/security/ssrfGuard.ts` y `src/utils/otlpExporter.ts` mediante agente `undici` fijado a los registros DNS validados (`createPinnedLookup` / `createPinnedDnsAgent`).
  - Añadida compuerta Mode 1 (`$0` offline) anti Tool-Poisoning (`tests/security/ola0HardeningAndToolPoisoning.test.ts`), suite Promptfoo Mode 2 (`$0` offline, `ai-evals/promptfooconfig.yaml`), captura sanitizada RouterOS v7.18.2 (`tests/fixtures/routeros-v7-captures/`), validación de permisos `0600` en `scripts/verificar-secretos.sh`, digest `base-node-ionic:26` unificado + red `internal: true` en `docker-compose.qa.yml`/`Dockerfile.qa`, `outputSchemas.ts` en `stryker.config.json`, metadatos CALM v3.24 y spec EARS `docs/specs/features/v201-ola0-hardening-and-evals.spec.md`.

### Corregido

- Actualizado el digest fijado de `sinfallas/base-bash-qa` en `Dockerfile.qa` a `sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d` tras la retirada del digest anterior en Docker Hub.

### Documentación

- Añadida la atribución explícita de autor y copyright en `README.md` y `README.es.md`.

## [2.0.0] - 2026-12-11

> **Nota de lanzamiento:** Endurecimiento mayor de seguridad Zero-Trust, contratos fail-closed en HTTP/JWT/líneas base/air-gap, remediación de pruebas de mundo real y orquestación Enterprise POSIX/Docker cerrando los 42 hallazgos de consenso de la auditoría.

### CAMBIOS INCOMPATIBLES (BREAKING CHANGES)

- **Frontera de Confianza en Proxy Inverso HTTP (`MCP_HTTP_TRUST_PROXY=true`):** Ahora **exige** `MCP_HTTP_TRUSTED_PROXY_CIDRS` explícito al arrancar; las cabeceras `X-Forwarded-For` y `X-Forwarded-Proto` recibidas desde pares fuera de `MCP_HTTP_TRUSTED_PROXY_CIDRS` se ignoran en modo fail-closed.
- **Guardia de Cabecera `Host` / Bind No-Loopback:** Escuchar en una interfaz no-loopback (ej. `0.0.0.0`) o activar `MCP_HTTP_TRUST_PROXY=true` ahora **exige** `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS` para prevenir DNS-rebinding y Host Header Poisoning en RFC 9728.
- **Claims Estrictos en JWT Local (`MCP_HTTP_JWT_PUBKEY_PATH`):** Ahora **exige** `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` al arrancar; rechaza JWT sin scopes explícitos `mikrotik:*` (eliminando el fallback implícito a `viewer`); y resuelve roles únicamente desde claims con espacio de nombres (`mcp_role` o `mikrotik_role`, ignorando `role` genérico).
- **Eliminación de la Variable Fantasma `MIKROTIK_ALLOW_WRITES`:** Retirada `MIKROTIK_ALLOW_WRITES` de `server.json` (en modo router único rige `MIKROTIK_ENABLE_MUTATIONS`; `allow_writes` por router aplica únicamente en inventarios de flota).
- **Fail-Closed en `save_golden_snapshot` (`mikrotik_diff_config`):** Ahora exige `allow_writes: true` en el router objetivo, rechaza snapshots parciales con secciones `# unavailable` salvo opt-in `allow_partial_snapshot: true`, y rechaza sobrescribir baselines firmados con sidecar `.sig` existente salvo opt-in `force_overwrite_signed: true`.
- **Corte Estricto Air-Gap (`MIKROTIK_OFFLINE`):** `MIKROTIK_OFFLINE=true` (o `1`) impone ahora corte fail-closed incondicional sobre todas las llamadas HTTPS externas (`NVD`, `manual.mikrotik.com`, `registry.npmjs.org`).
- **Salida Fail-Closed en CLI (`export-compliance --fail-on-critical`):** Ahora sale con código `2` cuando cualquier router de la flota está `offline`, con `error` o en estado `FAIL_CLOSED`.
- **Anotaciones en Herramientas con Escritura Condicional:** `mikrotik_diff_config`, `mikrotik_export_compliance_sarif` y `mikrotik_plan_poe_aware_upgrade` declaran ahora `readOnlyHint: false` e `idempotentHint: false` (y `openWorldHint: true` en `mikrotik_plan_poe_aware_upgrade`) al admitir parámetros opt-in de escritura local, exportación flash o red externa.
- **Eliminación de Exportaciones Internas Muertas:** Retiradas `validateBearerToken`, `getRequiredScopeForTool` y `STATIC_ROUTEROS_SCHEMA_MENUS`.

#### Guía de Migración (`1.4.0` -> `2.0.0`)

1. Si operas HTTP detrás de proxy inverso (`MCP_HTTP_TRUST_PROXY=true`), configura `MCP_HTTP_TRUSTED_PROXY_CIDRS="<ip-proxy>/32"` y `MCP_HTTP_PUBLIC_URL="https://mcp.example.net"` o `MCP_HTTP_ALLOWED_HOSTS="mcp.example.net"`.
2. Si escuchas HTTP en una dirección no-loopback (`MCP_HTTP_HOST=0.0.0.0`), define `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS`.
3. Si usas `MCP_HTTP_JWT_PUBKEY_PATH`, define `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE`, emite scopes `mikrotik:*` explícitos (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`) y emite el rol del operador en `mcp_role` o `mikrotik_role`.
4. Reemplaza cualquier variable `MIKROTIK_ALLOW_WRITES` en modo router único por `MIKROTIK_ENABLE_MUTATIONS=true` (usando `allow_writes: true` por router en `routers.yaml` para flotas).
5. Al rotar líneas base golden firmadas con `mikrotik_diff_config(save_golden_snapshot=true)`, asegura `allow_writes: true` en el router, pasa `force_overwrite_signed: true` y vuelve a firmar `<baseline>.sig`.

### Seguridad

- **Mitigación de Prototype Pollution y Validador de Salida Fail-Closed (`src/mcp/resources.ts`, `src/mcp/outputValidator.ts`, `src/mcp/outputSchemas.ts`, `src/server.ts`):** Migrados los diccionarios indexados por entrada externa a `Map` / `Object.create(null)` en recursos, guardia solo-lectura, diccionario de esquemas, logs y tablas CLI; validación estricta de forma + `redactSecrets()` en `resources/read`; `TYPE_CHECKERS` fail-closed y `additionalProperties: false` en esquemas de salida de estructura fija.
- **Redacción de Secretos y Cierre de Oráculo en Logs (`src/security/redactor.ts`, `src/services/diagnostics/logs.ts`, `src/cli/argHelpers.ts`):** Normalización `camelCase` (`apiKey`, `privateKey`, `nvdApiKey`, `presharedKey`), enmascarado de `Buffer`/`Uint8Array`, claves privadas PEM, `Cookie`/`Set-Cookie` y credenciales URL con cualquier esquema; redacción de filas de log **antes** de `search_text` y `total_matched`; ampliación de `FORBIDDEN_SECRET_FLAGS` a los **13** flags CLI secretos (añadiendo `--passwd`, `--pwd`, `--bearer`, `--auth`).
- **Módulo Compartido `ipCidr.ts`, SSRF con DNS y Anti-TOCTOU (`src/security/ipCidr.ts`, `src/security/ssrfGuard.ts`, `src/utils/otlpExporter.ts`, `src/mikrotik/readonlyGuard.ts`):** Extraído `src/security/ipCidr.ts` unificando IPv4, IPv6, `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, RFC1918/CGNAT/ULA/link-local/loopback y `*.localhost`; validación de IPs resueltas por DNS en `ssrfGuard.ts` y `otlpExporter.ts`; ampliada `DENYLISTED_READONLY_PATHS` a **35** rutas (añadiendo `user-manager`); lecturas `O_NOFOLLOW` + `fstat`, chequeo `mode & 0o022` en claves PEM/CA, escrituras atómicas `0600` en `.bak`/IDEs y restricción de `output_file` a `.sarif`/`.json`.
- **Expansión de Safe Mode y Cadena de Suministro (`src/mikrotik/safeMode.ts`, `.github/workflows/publish.yml`, `scripts/publicar-mcp.sh`, `scripts/verificar-secretos.sh`, `scripts/auditar-infra.sh`):** Ampliada `DESTRUCTIVE_MUTATION_DENYLIST` a **24** menús (añadiendo `container`, `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail`, `tool/sms`), bloqueados **14** atributos de payload de script + `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/`, supresión de valores sensibles en scripts de rollback, eliminación de volcados `silly oidc` en `publish.yml`, endurecimiento de `publicar-mcp.sh` (rechazo de `.env` symlink, `https://` obligatorio, contenedor `--read-only`), y escaneo de `.agents/scripts` + todo `.env*` rastreado en git.

### Añadido

- **Sonda Local Sin Autenticación `/healthz` (`src/server.ts`, `Dockerfile`):** Expuesto `GET /healthz` ligero (`200 {"status":"ok"}`, `405 Allow: GET`, `403` fuera de CIDRs locales, excluido de `HttpAuditLogger` y `preAuthRateLimiter`) conectado a `Dockerfile` `HEALTHCHECK` (modo HTTP y stdio) y `docker-compose.qa.yml`.
- **Propagación Distribuida OTLP y Telemetría de Descartes (`src/utils/otlpExporter.ts`, `src/server.ts`):** Propagación `AsyncLocalStorage` `{ traceId, spanId }` + cabecera entrante W3C `traceparent` enlazando `mcp.http.request -> mcp.tools.call -> mikrotik.safe_mode.execute -> mikrotik.rest.request`, más contadores `droppedSpans` y alertas rate-limited en `stderr`.
- **Orquestador Compartido POSIX/Docker (`scripts/certify-11x.sh`, `Makefile`, `.agents/scripts/certify_task_completion.sh`):** Extraído `scripts/certify-11x.sh` (con `trap` de limpieza y cero dependencia de GNU `make`) invocado tanto desde `make certify` como desde `.agents/scripts/certify_task_completion.sh`, y añadido target `make qa-graph`.
- **Compuerta Bloqueante OWASP ZAP en CI y Suites de Mundo Real (`zap.yaml`, `.github/workflows/qa-11x-pr.yml`, `tests/integration/wave5RealWorldContracts.test.ts`, `tests/unit/outputValidator.test.ts`, `tests/unit/wave4Hardening.test.ts`, `tests/unit/docsParity.test.ts`):** Compuerta bloqueante ZAP 2.15 (`type: alert` / `onFail: error` + chequeo JSON `riskcode >= 2`) en CI de PR, pruebas de subproceso real HTTP con `SIGTERM`, desconexión TCP real en `HALF_OPEN`, SNI TLS real, Playwright E2E sobre `readMikrotikResource` real + XSS + `iframe sandbox`, y pruebas unitarias de paridad docs-código.

### Corregido

- **Concurrencia Safe Mode, Limpieza Blindada ante Abortos y Circuit Breaker (`src/services/mutationPlanner.ts`, `src/mikrotik/client.ts`, `src/mikrotik/circuitBreaker.ts`, `src/services/configDiff.ts`):** Serialización de mutaciones y reconexiones PPPoE por `router_id` vía mutex asíncrono, reserva atómica de `proposal_id` antes de aprobación, blindaje de desarme/compensación LIFO y borrado de `export_file` mediante `runWithoutRequestAbortSignal`, `sleepMs` cancelable, aislamiento de `CLIENT_DISCONNECTED` en `HALF_OPEN` sin llamar a `recordSuccess()`, y consultas acotadas de `ip/route` (`?static=true`).
- **CIS Fail-Closed, DAG PoE, Caché de Versión y Apagado Limpio (`src/services/cis/`, `src/services/topology.ts`, `src/mikrotik/consoleInspect.ts`, `src/cli.ts`, `src/server.ts`):** Emisión de `FAIL_CLOSED` ante fallos de `/certificate/print` y `/routing/bgp/template` y `FAIL` cuando un servicio TLS referencia un certificado ausente; corrección de `isPureLeafProbe` con `depsByRouter` y `poe_dependent_refs`; caché de versión RouterOS por `router_id` (TTL 1 h, sin cachear `'unknown'`); memoización de `httpSrv.close()` con drenaje acotado + `closeAllConnections()` + flush de auditoría/OTLP en `SIGINT`/`SIGTERM`; y cierre de `mcpSrv` en `stdin.once('end')`.
- **Rutas IDE, Paridad de Esquemas, Mock Estricto y Normalización `bin` en npm 12 (`src/cli/installSkill.ts`, `src/cli/mcpConfig.ts`, `src/mcp/tools/diagnostics.ts`, `src/mcp/uiWidgets.ts`, `tests/mocks/mockRouterOsServer.ts`, `package.json`):** Normalizado `bin["mcp-mikrotik-rest"]` a `"dist/cli.js"`, soporte `.gemini/antigravity/skills` y `.hermes/config.yaml`, `minItems: 1`/`maxItems: 16` en `topics` de `mikrotik_get_router_logs`, banner reactivo de paginación y etiqueta `"Refresh"`, semántica estricta RouterOS v7 en `MockRouterOsServer` y sustitución de las 8 aserciones `'Stryker was here!'`.

## [1.4.0] - 2026-12-08

> **Nota de lanzamiento:** Consolida el hito interno `1.3.0` y el endurecimiento `1.4.0` en el primer lanzamiento público `minor` en npmjs posterior a `1.2.0`.

### Añadido

- **9ª Plantilla Tipada (`remote_syslog_siem`), Auto-Remediación CIS Ampliada y `mikrotik://mutation/blueprints` (`src/services/changeBlueprints.ts`, `src/services/cis/`, `src/mcp/resources.ts`):**
  - Añadido el 9º blueprint tipado Safe Mode `remote_syslog_siem` (aprovisiona `/system/logging/action` remoto + regla `/system/logging` con anclas de rollback `name=` / `prefix~=`).
  - Ampliados los traductores automáticos de `mikrotik_plan_cis_remediation` (`CIS-1.05`, `CIS-1.15`, `CIS-1.16`, `CIS-3.10` con `place-before`), autorización dual (`mikrotik:audit` + `mikrotik:mutate`) y deduplicación de puntaje para `CIS-2.10`/`3.02`/`3.03` en `profile="all"`.
  - Añadido el 6º recurso MCP `mikrotik://mutation/blueprints` (expuesto solo cuando las mutaciones están habilitadas y autorizadas por RBAC; `5` recursos solo-lectura / `6` lectura-escritura, `9` prompts SOP solo-lectura / `10` lectura-escritura).
- **Widgets MCP Interactivos Accesibles y E2E en Chromium Headless + `axe-core` (`src/mcp/uiWidgets.ts`, `tests/e2e/uiWidgets.playwright.mjs`, `Dockerfile.qa`):**
  - Mejorados `mikrotik://ui/topology-l2` y `mikrotik://ui/cis-scorecard` con CSP SHA-256 (`script-src 'sha256-...'`, omitiendo `frame-ancestors`), contraste WCAG 2.1 AA claro/oscuro, tablas desplazables enfocables por teclado, grafos SVG `<line>`/`<path>`, filtros en vivo, paginación de 50 hallazgos y botón `Refresh` por `postMessage`; validado por 24 aserciones Playwright Chromium + `axe-core` (`make qa-e2e`).
- **CLI Compatible con JSONC, `upgrade` en Vivo, `doctor --strict`, Guardia de Typos en `install-skill` y SBOM CycloneDX 1.5 Offline (`src/utils/jsonc.ts`, `src/cli/`, `scripts/generar-sbom-cyclonedx.sh`):**
  - Añadido `src/utils/jsonc.ts` con soporte de comentarios y comas finales al leer `mcp-config --install` y `uninstall` en **21** clientes IDE (respaldando el archivo original con comentarios en `.bak` y aplicando `0600`), además de `doctor --strict`, ejecución real de `upgrade` contra npmjs, guardia Levenshtein en `install-skill` y completado `bash`/`zsh`/`fish` acotado por subcomando.
  - Añadido generador determinista offline de SBOM CycloneDX `1.5` JSON (`scripts/generar-sbom-cyclonedx.sh` / `make qa-sbom`) y pilares de gobernanza QA-11X Enterprise (`.github/CODEOWNERS`, `.agents/scripts/certify_task_completion.sh`, `scripts/verify-governance.mjs`, paridad bilingüe Spec 19).

### Cambiado

- **Política de Publicación Exclusiva en `npmjs` (`server.json`, `.github/workflows/publish.yml`, `Dockerfile`, `Makefile`):**
  - Eliminada la entrada `oci` de GHCR y el job `publish-oci-ghcr`; `server.json` declara estrictamente 1 paquete `npm` (`stdio`), mientras `Dockerfile` se mantiene únicamente para compilación local con `HEALTHCHECK` vivo HTTP/stdio (`UID 10001`).
- **Reclasificación de Herramienta y `unknown_poe_load_parents` (`src/mcp/tools/annotations.ts`, `src/services/topology.ts`):**
  - Reclasificada `mikrotik_plan_poe_aware_upgrade` como solo-lectura (`25` herramientas solo-lectura + `4` de mutación opt-in = `29` en total) y promoción de switches con carga PoE desconocida (`unknown_poe_load_parents`) a la oleada final con advertencias explícitas.
- **Compuertas de Calidad en Todo el Repositorio (`vitest.config.ts`, `stryker.config.json`, `docker-compose.qa.yml`, `scripts/live-chr-suite.mjs`):**
  - Activada cobertura estricta `perFile: true` (`>= 95%` en sentencias, ramas, funciones y líneas en todos los **74** archivos `src/` medidos; `100%` funciones, cero funciones sin cubrir) y Stryker ampliado a los **71** archivos `src/**/*.ts` (`MSI >= 80%`, sin mutadores excluidos).
  - Eliminado `pumba` y cualquier montaje de `/var/run/docker.sock` de `docker-compose.qa.yml`; fijado `Dockerfile.qa` (`qa-bash` con `bash`/`zsh`/`fish`/`node` y `qa-e2e` Playwright + `axe-core`) y ampliado `scripts/live-chr-suite.mjs` a **38/38** escenarios automatizados (eliminando IPs fijas de laboratorio, alineando los fixtures mock de `/rest/console/inspect` a RouterOS `7.21.5`/`7.25.2`, y añadiendo los Escenarios 36–38 para rollback idempotente `place-before` en `DELETE` de firewall, transacción LIFO de 3 ops `:do {} on-error={}` + `verify_ping_target` alcanzable/inalcanzable, RBAC HTTP por tokens con scope, consulta compacta y guardia anti-manipulación de línea base Ed25519).

### Corregido

- **Seguridad P0, Slowloris HTTP y Aborto ante Desconexión, Safe Mode Multi-DELETE y Diagnósticos Runtime (`src/security/`, `src/mikrotik/safeMode.ts`, `src/server.ts`, `src/services/`):**
  - Endurecidos los guardias Zero-Trust de escritura en disco (`output_file`, `save_golden_snapshot`), normalización CIDR IPv6 `%zone`, 9 flags CLI de secretos prohibidos, rate limit compuesto pre/post-auth, `413` chunked, timeout `504` (`MCP_HTTP_REQUEST_TIMEOUT_MS`), URLs absolutas RFC 9728 con IPv6 entre corchetes (`MCP_HTTP_PUBLIC_URL`), `connectionsCheckingInterval` anti-Slowloris en `http.createServer()` y propagación real de aborto ante desconexión HTTP vía `ctx.res.once('close', onResClose)` en lugar de `ctx.req.once('close')`.
  - Endurecida la restauración multi-DELETE en Safe Mode (orden ascendente + `:if` anidado idempotente + anclas candidatas + `SAFE_MODE_ALREADY_REVERTED` + `AbortSignal`), conectado `outputValidator.ts` en `dispatchToolCall`, reforzadas 11 tablas anti-OOM de alta cardinalidad y preservados 54 atributos runtime globales + 2 por ruta en `configDiff.ts`.
- **Fidelidad de Cableado RouterOS `v7.21.5` / `v7.25.2` Real y Compatibilidad GNU Make / POSIX `dash` en CI (`src/mikrotik/consoleInspect.ts`, `src/services/changeBlueprints.ts`, `src/services/mutationPlanner.ts`, `src/services/cis/remediation.ts`, `Makefile`, `scripts/verify-governance.mjs`):**
  - Corregido el parseo de `/rest/console/inspect` para omitir filas `type: "self"` y resolver metadatos `child` de argumentos (`node-type: "arg"`) en los subcomandos `set`/`add` con fallback `syntax`, además de añadir `system/logging/action` (renombre `bsd-syslog` -> `remote-log-format` desde `>= 7.18`) a `STATIC_SCHEMA_DICTIONARY`.
  - Corregida la compilación del blueprint `remote_syslog_siem` en RouterOS `>= 7.18` para emitir `remote-log-format=syslog` + `syslog-time-format=bsd-syslog` (preservando `bsd-syslog` heredado en `7.13–7.17`) y aplicada validación alfanumérica `/^[A-Za-z0-9]{1,64}$/` en `action_name` conforme a la restricción real de `/system/logging/action`.
  - Eliminadas las continuaciones `\` dentro de comillas simples en recetas `node -e` de GNU Make (`sync-governance` extraído a `scripts/verify-governance.mjs`; `qa-docker` convertido a `set -eu` POSIX y `node -e` de una línea).

## [1.3.0] - 2026-12-07

> **Nota:** Hito interno consolidado en el lanzamiento público `1.4.0` en npmjs.

### Añadido

- **Safe Mode 60s Multi-Paso (`1..10` Ops), `place-before` y `verify_ping_target` (`src/mikrotik/safeMode.ts`, `src/services/mutationPlanner.ts`):**
  - Planificación atómica multi-paso (`steps: 1..10`) envolviendo cada comando CLI inverso en `:do { <undo_cmd> } on-error={}` en orden **LIFO** (`paso N .. paso 1`), seguido siempre por `/system/scheduler remove [find name="..."]`.
  - Preservación de posición exacta en tablas ordenadas (`ip/firewall/{filter,nat,mangle,raw}`, `ipv6/firewall/*`, `routing/filter/rule`, `queue/simple`): los rollbacks de `DELETE` capturan el `.id` siguiente y emiten `place-before=*NEXT_ID` (omitiéndolo al borrar la última regla).
  - **Compensación activa REST LIFO** cuando el paso `K` falla con HTTP `4xx` definitivo manteniendo conectividad, desarmando el scheduler únicamente si toda la compensación tuvo éxito.
  - Sonda opcional `verify_ping_target` (IPv4/IPv6 literal validado) ejecutando `/rest/ping` acotado junto a `GET /rest/system/identity` antes de confirmar y desarmar el scheduler.
- **8 Plantillas Tipadas ("Blueprints") y Auto-Remediación CIS (`src/services/changeBlueprints.ts`, `src/services/cis/remediation.ts`):**
  - 8 blueprints estrictamente validados e inmunes a inyección CLI dentro de `mikrotik_plan_network_change(blueprint=...)`: `firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record` y `ntp_client_hardening`.
  - Nueva herramienta opt-in **`mikrotik_plan_cis_remediation`** (29ª tool; 5ª herramienta de mutación/planificación) traduciendo hallazgos CIS fallidos en propuestas Safe Mode multi-paso adaptadas a la versión de RouterOS (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`) y separando limpiamente menús protegidos/críticos (`user`, `certificate`, `routerboard`, `ip/ssh`) en `manual_only_directives`.
- **Uso Dual de `/rest/console/inspect` (`src/mikrotik/consoleInspect.ts`):**
  - Validación automática pre-vuelo de atributos dentro de `mikrotik_plan_network_change` más la nueva herramienta solo-lectura **`mikrotik_inspect_menu_schema`** con caché LRU en memoria por `(routeros_version, menu_path)` y diccionario estático offline `7.13..7.25+` como fallback ante HTTP `403` (manteniendo `/console` bloqueado en `mikrotik_query_readonly`).
- **Actualizaciones del Protocolo MCP `2026` (`src/mcp/outputSchemas.ts`, `src/mcp/uiWidgets.ts`, `src/mcp/resources.ts`, `src/server.ts`):**
  - **`outputSchema`** JSON Schema estricto junto a `annotations` y `structuredContent` en las **29 herramientas MCP** (24 solo-lectura + 5 mutación/planificación opt-in).
  - Modo humano-en-el-bucle adaptable **`MIKROTIK_APPROVAL_MODE`** (`auto` | `elicitation-required` | `code-only`, defecto `auto`): exige confirmación interactiva en UI (`elicitation/create` en modo `form` mostrando diff y `rollbackScript`) cuando el cliente negocia `capabilities.elicitation` sobre `stdio`, degradando limpiamente a `confirmation_code` en HTTP stateless (`POST /mcp`) sin bloquearse (en `elicitation-required` rechaza de inmediato con `ELICITATION_UNAVAILABLE_ON_TRANSPORT`).
  - 2 recursos widget HTML/SVG interactivos — **`mikrotik://ui/topology-l2`** y **`mikrotik://ui/cis-scorecard`** (**5 recursos `mikrotik://`**) con escape estricto anti-XSS (`& < > " '`) para todo texto proveniente del router.
- **Perfiles de Herramientas, RBAC HTTP Multi-Operador, JWT Local ES256/RS256 y RFC 9728 (`src/security/rbac.ts`, `src/mcp/toolProfiles.ts`, `src/security/httpAuth.ts`, `src/config/env.ts`, `src/config/inventory.ts`):**
  - **`MIKROTIK_TOOLSET_PROFILE`** (`full`, `noc-l1`, `isp-bras`, `core-routing`, `secops-audit`, defecto `full`) filtrando `tools/list` y bloqueando llamadas no autorizadas en `tools/call`.
  - RBAC HTTP multi-operador con cero dependencias mediante archivo `0600` YAML/JSON **`MCP_HTTP_SCOPED_TOKENS_FILE`** (solo referencias `token_env` — rechaza `token` en texto plano con código `2`), mapeando `principal_id`, `role` (`viewer` | `operator` | `secops` | `admin`), `scopes` (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`), `toolset_profile`, `allowed_roles` y `allowed_tags` (registrando `principal_id` en el log NDJSON).
  - Verificación local de **JWT `ES256` / `RS256`** (`MCP_HTTP_JWT_PUBKEY_PATH`, `MCP_HTTP_JWT_ISSUER`, `MCP_HTTP_JWT_AUDIENCE`) usando `node:crypto` con fijación estricta por tipo de clave (rechazando `alg: "none"` y confusión de algoritmos `HS*`, validando `exp`/`nbf`/`iss`/`aud` con tolerancia de `30s`) + `GET /.well-known/oauth-protected-resource` (**RFC 9728**) y 100% compatibilidad con `MCP_HTTP_BEARER_TOKEN`.
- **Circuit Breakers por Router y Paginación Compacta (`src/mikrotik/circuitBreaker.ts`, `src/mikrotik/client.ts`, `src/mikrotik/readonlyGuard.ts`, `src/services/diagnostics/logs.ts`, `src/services/diagnostics/inventory.ts`):**
  - `RouterCircuitBreaker` (`CLOSED -> OPEN (30s) -> HALF_OPEN`, disparado tras 3 fallos consecutivos de transporte/5xx sin dispararse ante 4xx/guardias) expuesto por router en `mikrotik_list_routers`.
  - `offset`, `total_available`, `has_more`, `compact: true` (eliminando contadores volátiles) y `proplist_hint` en `mikrotik_query_readonly`.
- **Auditoría TLS `/certificate` e Inspección RouterOS Moderno `v7.13–v7.25+` (`src/services/certLifecycle.ts`, `src/services/modernV7.ts`, `src/services/diagnostics/health.ts`, `src/cli/doctor.ts`):**
  - Auditoría de ciclo de vida de certificados TLS mediante `.proplist` sin claves privadas (`WARN < 30d`, `CRITICAL < 7d`/expirado en `www-ssl`, `api-ssl`, `ipsec`, `acme`), integrada en `mikrotik_get_router_health` y `mcp-mikrotik-rest doctor`.
  - Nueva herramienta solo-lectura **`mikrotik_inspect_modern_v7`** cubriendo 6 dominios (`certificates`, `wireguard_vpn` con handshakes estancados y `allowed-address` solapadas, `ipsec_ikev2` con detección de cifrados débiles, `containers` sin leer jamás `/container/envs`, `netwatch_v7` y `bgp_evpn_rpki`) con degradación limpia `UNSUPPORTED_ON_HARDWARE`.
- **Líneas Base Firmadas (`SHA-256` + `Ed25519`) (`src/services/configDiff.ts`):**
  - Verificación de integridad por digest `.sha256` / `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`), firma detached **Ed25519** `<baseline>.sig` mediante `MIKROTIK_BASELINE_PUBKEY_PATH` (`node:crypto`, fallo cerrado `BASELINE_SIGNATURE_INVALID`) y captura local `0600` (`save_golden_snapshot`).
- **Exportación Local SARIF 2.1.0 / RoSGrid y Telemetría OTLP Cero-Secretos (`src/services/complianceExport.ts`, `src/cli/exportCompliance.ts`, `src/utils/otlpExporter.ts`):**
  - Nueva herramienta solo-lectura **`mikrotik_export_compliance_sarif`** y 9º subcomando CLI **`export-compliance`** (`--format sarif|rosgrid-bundle --output <file>`) exportando **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** (CIS + CVE NVD + TLS `/certificate`) estrictamente en local con permisos `0600`, digest SHA-256 y cero envíos HTTP salientes a terceros.
  - Exportador OTLP/HTTP JSON estrictamente opt-in (**`MCP_OTLP_ENDPOINT`**, HTTPS o loopback) con lista blanca de 20 atributos, cola acotada de 256 spans y `redactSecrets()`.
- **Empaquetado Multi-Transporte OCI, CI SHA-40, Stryker Ampliado y CALM de 7 Controles (`server.json`, `Makefile`, `stryker.config.json`, `architecture/mcp-mikrotik-rest.calm.json`, `.github/workflows/*.yml`, `docs/`):**
  - Entrada OCI GHCR (`ghcr.io/tecno-consultores/mcp-mikrotik-rest`, `streamable-http`) junto a `npm` (`stdio`) en `server.json`, y validación ampliada en `Makefile` `sync-governance` sobre los 6 manifiestos y todos los elementos de `srv.packages[]`.
  - 6 nuevos módulos críticos añadidos a `stryker.config.json` (`circuitBreaker.ts`, `consoleInspect.ts`, `changeBlueprints.ts`, `cis/remediation.ts`, `complianceExport.ts`, `certLifecycle.ts` — 22 módulos core con `MSI >= 80%`).
  - Workflows de GitHub Actions con acciones fijadas estrictamente por SHA-40 (`.github/workflows/qa-11x-pr.yml` para QA Docker Regla Cero en PRs y `.github/workflows/publish.yml` para npmjs OIDC + publicación OCI en GHCR).
  - Arquitectura FINOS CALM actualizada a `1.3.0` con 7 controles de seguridad/gobernanza, `assets/SKILL.md` actualizado (`< 20 KB`) y **Escenarios 31–35** documentados para pruebas manuales en laboratorio CHR vivo.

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
