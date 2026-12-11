<!-- SPDX-License-Identifier: MIT -->

# Pruebas en Vivo sobre Laboratorio CHR y Guía de Publicación

[Read in English](./LIVE_CHR_TESTING.md) · [README](../README.es.md) · [Pruebas y QA](../TESTING.es.md)

Esta guía documenta tres flujos operativos clave:

1. Ejecutar la **suite automatizada de 38 escenarios** (`scripts/live-chr-suite.mjs`, incluyendo el modo offline `--self-test-mock` y laboratorio MikroTik CHR real cubriendo rollback idempotente `place-before`, transacciones multi-paso `:do {} on-error={}` + `verify_ping_target` alcanzable/inalcanzable, `/rest/console/inspect`, `remote_syslog_siem` con `remote-log-format` en RouterOS `>= 7.18`, auto-remediación CIS, exportación CLI SARIF 2.1.0/RoSGrid, spans OTLP, widgets UI, RBAC HTTP con tokens por scope, consulta compacta y verificación Ed25519 de líneas base).
2. Ejecutar la **prueba limpia de instalación desde `npmjs.org`** (`scripts/smoke-npmjs-install.sh`) sin montar ningún archivo local ni `node_modules`.
3. Publicar una versión certificada `v2.0.0` en **npmjs** y en el **Official MCP Registry** (política exclusiva `npmjs`; `Dockerfile` es solo para compilación local).

---

## 1. Preparación del CSV de Laboratorio Local (Nunca Subido a Git)

Crea un directorio privado `.local-lab/` (permisos `0700`, ya excluido en `.gitignore`, `.dockerignore` y escaneos Trivy) y coloca los accesos de tus CHR dedicados en `.local-lab/routers.csv` (permisos `0600`):

```bash
mkdir -p -m 0700 .local-lab
chmod 600 .local-lab/routers.csv
```

Columnas esperadas del CSV — se admiten automáticamente ambos formatos **6 columnas** (compacto) y **10 columnas** (flota extendida):

```csv
# Formato de 6 columnas
router_id,role,host,port,ros_user,ros_password
r1,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>
r5,ACCESS,10.250.3.45,443,rosgrid_agent,<lab-password>
r6,ACCESS,10.250.3.46,443,rosgrid_agent,<lab-password>

# Formato de 10 columnas (metadatos extendidos; tags acepta comas o punto y coma; respeta allow_writes y tls_fingerprint_sha256)
router_id,name,role,host,port,ros_user,ros_password,allow_writes,tags,tls_fingerprint_sha256
r1,Edge BGP 01,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>,false,"edge,lab",
```

> **Selección dinámica de flota:** `scripts/live-chr-suite.mjs` elige los routers dinámicamente según roles y `allow_writes` del CSV sin IDs fijos (`r1`/`r5`/`r6`/`caps1`). Si no se habilita ningún router con escritura, emite registros `SKIP` explícitos para la Categoría C en lugar de omitirla en silencio.

> **Advertencia:** Incluye únicamente routers CHR dedicados de laboratorio en `--write-routers` (o `allow_writes=true` en el CSV). Nunca ejecutes pruebas de mutación en vivo contra routers en producción.

---

## 2. Ejecución de la Suite Automatizada de 38 Escenarios (Regla Cero Docker)

Ejecuta el servidor MCP compilado dentro de un contenedor Docker efímero no-root — ya sea contra tu laboratorio real (`--network host`) o 100% offline contra la flota mock hermética integrada (`--self-test-mock`, verificada en `tests/integration/liveChrSelfTest.test.ts`):

```bash
# Auto-prueba hermética offline (38/38 escenarios contra MockRouterOsServer + syslog UDP/OTLP local)
QA_UID="$(id -u)" QA_GID="$(id -g)" docker compose -f docker-compose.qa.yml run --rm -T qa-runner \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --self-test-mock"

# Verificación en vivo contra laboratorio CHR
docker run --rm --restart=no \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  --network host \
  -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
  -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
  -v "$PWD:/app" -w /app \
  sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6"
```

Agrega `--offline-external` si el entorno del laboratorio no tiene salida a Internet (omite las consultas en vivo a NIST NVD y `manual.mikrotik.com`, manteniendo activas todas las pruebas contra RouterOS).

### Cobertura de los 38 Escenarios Automatizados

| Categoría                           | Escenarios Verificados                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS e Inventario**                | Pinning TLS TOFU SHA-256 real en todos los CHR, fallo cerrado `TLS_PIN_MISMATCH`, rechazo `0644` y texto plano                                                                                                                                                                                                                                                                                                                                                    |
| **CLI y Descubrimiento**            | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), herramientas MCP, 10 prompts SOP y recursos `mikrotik://`                                                                                                                                                                                                                                                                                                                                        |
| **Guardia Adversarial**             | 5 barreras (35 rutas prohibidas, 35 verbos mutantes incluyendo `wg-import` y `show-client-config`, traversal, anti-OOM) y Zod `-32602`                                                                                                                                                                                                                                                                                                                            |
| **Diagnóstico**                     | RTT de ping en microsegundos (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                                                                                                                                                                                  |
| **ISP y Topología**                 | Ámbitos BGP/OSPF/MPLS/VRF/PPP/Queues, vecinos/bridge/VLAN/WireGuard/IPsec, triage snapshot                                                                                                                                                                                                                                                                                                                                                                        |
| **Seguridad y Docs**                | Las 36 directivas CIS (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), CVE NIST NVD offline y en vivo, docs MikroTik + anti-SSRF                                                                                                                                                                                                                                                                                                                                        |
| **Diff de Configuración**           | `rest_snapshot` consecutivos (cero deriva falsa), rechazo traversal, doble candado + `export_file` real                                                                                                                                                                                                                                                                                                                                                           |
| **Safe Mode 60s**                   | Bloqueo doble candado, denylist destructiva, bloqueo dinámico `[D]`, `PUT` -> `dry_run` no destructivo -> código erróneo -> aplicación -> bloqueo replay, rollback booleano `PATCH` (`yes`/`no`), rollback `DELETE` ejecutado en vivo en `/system/scheduler`, singleton `POST ip/dns/set`                                                                                                                                                                         |
| **Rollback Natural 30s (#30)**      | **Escenario 30:** Ejecuta `mikrotik_apply_planned_change` real con un `verify_ping_target` inalcanzable sobre el CHR con escritura seleccionado, mantiene el scheduler de Safe Mode armado hasta que expira el reloj de RouterOS (~30s) y verifica eliminación automática + autolimpieza del scheduler (con `finally` garantizado)                                                                                                                                |
| **WireGuard en Vivo**               | CRUD completo de `interface/wireguard` y `peers` en `r5`, `private-key === "[REDACTED]"`, bloqueo de `wg-import` / `show-client-config`, rollback de peer preservando `public-key` y rollback de interfaz restaurando el **mismo par de claves WireGuard** en `/system/scheduler`                                                                                                                                                                                 |
| **Rutas Estáticas en Vivo**         | Tope anti-OOM en `/ip/route`, ruta blackhole RFC 5737 `PUT`/`PATCH`/`DELETE` + rollback real en scheduler emitiendo flag desnudo `blackhole` y omitiendo `immediate-gw`/`static`/`ecmp`                                                                                                                                                                                                                                                                           |
| **Firewall ACL y Drift**            | Múltiples entradas `ip/firewall/address-list` + regla `passthrough` en `ip/firewall/filter` disparando drift positivo real en `mikrotik_diff_config` y volviendo limpiamente a drift cero                                                                                                                                                                                                                                                                         |
| **DNS Estático y Listas**           | Consulta de `interface/list` + `interface/list/member` y ciclo `PUT`/`PATCH`/`DELETE` + rollback en vivo sobre `ip/dns/static` en `r6`                                                                                                                                                                                                                                                                                                                            |
| **Flujo Corporativo**               | Validación en vivo en `r1`, `r5` y `caps1` de `total_inspected >= 4` + `alerts[]` en triaje, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, cero auto-enlaces MNDP en L2, cero falsos positivos `0.0.0.0`/broadcast en conntrack, `wireguard_peers`, CAPsMAN en `wifi_rf` y `mtu_blackhole_detected`                                                                                                                                                             |
| **Transportes, npmjs y Fugas**      | Proceso `stdio` local, HTTP Stateless (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), ejecución real `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` contra `caps1` y escáner global de cero fugas sobre respuestas crudas                                                                                                                                                                                                                 |
| **Endurecimiento v2.0.0 (#31–#38)** | `/rest/console/inspect` en vivo (`7.21.5`/`7.25.2`) + `modern_v7`, MCP y CLI `export-compliance` SARIF/RoSGrid (`0600`), `remote_syslog_siem` (`remote-log-format=syslog` en `>= 7.18` + receptor UDP real), spans OTLP, widgets WCAG, rollback `place-before` idempotente (ejecutado 2 veces), LIFO 3-ops `:do {} on-error={}` + `verify_ping_target` alcanzable/inalcanzable, RBAC HTTP por scope, consulta compacta y guardia anti-manipulación Ed25519 `.sig` |

---

## 3. Escenarios Automatizados y en CHR Vivo 30–38 (`v2.0.0`)

Los escenarios **30–38** están automatizados dentro de `scripts/live-chr-suite.mjs` (verificados tanto offline con `--self-test-mock` como en vivo sobre flotas CHR), coincidiendo con la numeración exacta del script:

### Escenario 30 — Auto-Rollback Natural de 30s vía `mikrotik_apply_planned_change` Real

- Planifica y ejecuta una mutación real con `mikrotik_apply_planned_change` y un `verify_ping_target` RFC 5737 inalcanzable en un CHR con escritura, confirma que el scheduler queda armado, espera la reversión automática del reloj de RouterOS y valida la limpieza completa.

### Escenario 31 — `/rest/console/inspect` en Vivo y `mikrotik_inspect_modern_v7` (6 Dominios)

- Verifica el filtrado de filas `type="self"`, precisión de atributos en `7.13–7.23` (`address`) vs `>= 7.24` (`available-from`), advertencias pre-vuelo ante claves desconocidas, bloqueo permanente de `console/inspect` en `mikrotik_query_readonly` (denylist de 35 rutas) y los 6 dominios de `mikrotik_inspect_modern_v7`.

### Escenario 32 — MCP y CLI `export-compliance` (`sarif` 2.1.0 + `rosgrid-bundle`) y Bloqueo `output_file` en Solo-Lectura

- Valida permisos locales `0600`, esquema SARIF `2.1.0` + `rosgrid-federation-bundle/v1`, coincidencia de `sha256_digest`, cero fugas de secretos, cero push saliente y rechazo fail-closed de `output_file` en modo solo-lectura.

### Escenario 33 — Auto-Remediación CIS + 9º Blueprint `remote_syslog_siem` + Receptor UDP Syslog Efímero Real

- Compila directivas CIS fallidas mediante `mikrotik_plan_cis_remediation` (aislando `manual_only_directives`), aplica `remote_syslog_siem` (`remote-log-format=syslog` en RouterOS `>= 7.18`) y verifica la entrega real de paquetes UDP syslog contra un receptor UDP efímero (sin auto-ping tautológico `127.0.0.1`).

### Escenario 34 — Colector HTTP OTLP Efímero en Vivo y Propagación de Trazas

- Recibe spans OTLP/HTTP JSON volcados contra un colector loopback efímero con cabeceras `MCP_OTLP_HEADERS`, validando la lista blanca de **21 atributos** y cero fugas de secretos.

### Escenario 35 — Widgets Interactivos MCP Apps (`mikrotik://ui/topology-l2` y `mikrotik://ui/cis-scorecard`)

- Valida CSP SHA-256 (`base-uri 'none'; form-action 'none'`), renderizado SVG, botón `"Refresh"` y cero fugas de secretos en ambos widgets en vivo.

### Escenario 36 — Borrado de Regla Intermedia de Firewall con `place-before` Idempotente en 2 Ejecuciones

- Elimina una regla intermedia en `/ip/firewall/filter`, verifica la restauración `:do { ... } on-error={}` + `place-before=*NEXT_ID` en su posición exacta original y confirma idempotencia en dos ejecuciones consecutivas del scheduler.

### Escenario 37 — Transacción Multi-Paso LIFO de 3 Ops (`:do {} on-error={}`) con `verify_ping_target` Alcanzable e Inalcanzable

- Ejecuta un lote Safe Mode de 3 operaciones primero con gateway alcanzable (`APPLIED_AND_VERIFIED`, desarme limpio) y luego con una IP RFC 5737 inalcanzable confirmando el rollback automático LIFO de los 3 pasos.

### Escenario 38 — RBAC HTTP por Tokens con Scope, Consulta Compacta y Guardia Anti-Manipulación Ed25519

- Verifica RBAC HTTP (`viewer`/`noc-l1` vs `admin`), paginación `offset`/`compact: true` en `mikrotik_query_readonly` y rechazo fail-closed `BASELINE_SIGNATURE_INVALID` ante manipulación de firmas Ed25519 `.sig`.

---

## 4. Prueba Limpia de Instalación desde `npmjs.org` (Sin Archivos Locales Montados)

Valida que cualquier máquina nueva que instale directamente desde `registry.npmjs.org` funciona de punta a punta (contenedor Docker no-root en `/tmp` sin código local ni `node_modules` montados):

```bash
bash ./scripts/smoke-npmjs-install.sh        # Prueba @latest desde registry.npmjs.org (o pasa una versión ej. 2.0.0)
# O vía Makefile:
make smoke-npm
```

---

## 5. Publicación de `v2.0.0` en npmjs y Official MCP Registry (Política `npmjs`-Only)

Las publicaciones se distribuyen exclusivamente como paquete npm firmado `@sinfallas/mcp-mikrotik-rest` en `npmjs.org` + **Official MCP Registry** (`https://registry.modelcontextprotocol.io`; no se publica ninguna imagen Docker/OCI en GHCR ni Docker Hub, mientras `Dockerfile` permanece disponible para compilación local). Puedes publicar **100% en Docker local efímero no-root** (`bash ./scripts/publicar-mcp.sh --registry`) o mediante el workflow de GitHub Actions fijado por SHA-40 (`.github/workflows/publish.yml`, disparado en tags `v*`) con OIDC provenance en npmjs.

### Prerrequisitos para Publicación en Docker Local

1. **Crea tu `.env` local (`0600`, excluido de git) a partir de `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Completa los dos tokens requeridos en `.env`:**
   - `NPM_TOKEN`: Granular Access Token en `https://www.npmjs.com/settings/<usuario>/tokens` con permiso **Read and write** sobre `@sinfallas` y la casilla **[x] Bypass two-factor authentication (2FA)** marcada.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT en `https://github.com/settings/tokens` con el scope exclusivo `read:org` (autoriza el namespace `io.github.tecno-consultores/mcp-mikrotik-rest` en `registry.modelcontextprotocol.io`).
3. **Árbol Git Limpio y Paridad de 6 Manifiestos:** Confirma que `make sync-governance` aprueba en `package.json`, `server.json` (paquete único `npm`, política `npmjs`-only), `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json` y `architecture/mcp-mikrotik-rest.calm.json` con versión `2.0.0`.

### Comandos de Publicación (Regla Cero Docker Local)

```bash
# 1. Simulación completa (lint, tests, build, npm pack, smoke binario y validación server.json con mcp-publisher)
bash ./scripts/publicar-mcp.sh --dry-run --registry

# 2. Publicación real en npmjs.org Y Official MCP Registry (registry.modelcontextprotocol.io)
bash ./scripts/publicar-mcp.sh --registry

# Opcional: publicar/actualizar solo en el Official MCP Registry (una vez propagado en npmjs)
bash ./scripts/publicar-mcp.sh --registry-only
```

### Verificación Post-Publicación

```bash
npx -y @sinfallas/mcp-mikrotik-rest@2.0.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@2.0.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
