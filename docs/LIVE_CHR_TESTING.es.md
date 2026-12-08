<!-- SPDX-License-Identifier: MIT -->

# Pruebas en Vivo sobre Laboratorio CHR y Guía de Publicación

[Read in English](./LIVE_CHR_TESTING.md) · [README](../README.es.md) · [Pruebas y QA](../TESTING.es.md)

Esta guía documenta tres flujos operativos clave:

1. Ejecutar la **suite automatizada de 38 escenarios** (`scripts/live-chr-suite.mjs`, incluyendo el modo offline `--self-test-mock` y laboratorio MikroTik CHR real cubriendo rollback idempotente `place-before`, transacciones multi-paso `:do {} on-error={}` + `verify_ping_target` alcanzable/inalcanzable, `/rest/console/inspect`, `remote_syslog_siem` con `remote-log-format` en RouterOS `>= 7.18`, auto-remediación CIS, exportación CLI SARIF 2.1.0/RoSGrid, spans OTLP, widgets UI, RBAC HTTP con tokens por scope, consulta compacta y verificación Ed25519 de líneas base).
2. Ejecutar la **prueba limpia de instalación desde `npmjs.org`** (`scripts/smoke-npmjs-install.sh`) sin montar ningún archivo local ni `node_modules`.
3. Publicar una versión certificada `v1.4.0` en **npmjs** y en el **Official MCP Registry** (política exclusiva `npmjs`; `Dockerfile` es solo para compilación local).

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

# Formato de 10 columnas (metadatos de flota extendidos)
router_id,name,role,host,port,ros_user,ros_password,allow_writes,tags,tls_fingerprint_sha256
r1,Edge BGP 01,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>,false,"edge,lab",
```

> **Advertencia:** Incluye únicamente routers CHR dedicados de laboratorio en `--write-routers`. Nunca ejecutes pruebas de mutación en vivo contra routers en producción.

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

| Categoría                           | Escenarios Verificados                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS e Inventario**                | Pinning TLS TOFU SHA-256 real en todos los CHR, fallo cerrado `TLS_PIN_MISMATCH`, rechazo `0644` y texto plano                                                                                                                                                                                                                                                                                                                                |
| **CLI y Descubrimiento**            | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), herramientas MCP, 10 prompts SOP y recursos `mikrotik://`                                                                                                                                                                                                                                                                                                                    |
| **Guardia Adversarial**             | 5 barreras (34 rutas prohibidas, 35 verbos mutantes incluyendo `wg-import` y `show-client-config`, traversal, anti-OOM) y Zod `-32602`                                                                                                                                                                                                                                                                                                        |
| **Diagnóstico**                     | RTT de ping en microsegundos (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                                                                                                                                                              |
| **ISP y Topología**                 | Ámbitos BGP/OSPF/MPLS/VRF/PPP/Queues, vecinos/bridge/VLAN/WireGuard/IPsec, triage snapshot                                                                                                                                                                                                                                                                                                                                                    |
| **Seguridad y Docs**                | Las 36 directivas CIS (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), CVE NIST NVD offline y en vivo, docs MikroTik + anti-SSRF                                                                                                                                                                                                                                                                                                                    |
| **Diff de Configuración**           | `rest_snapshot` consecutivos (cero deriva falsa), rechazo traversal, doble candado + `export_file` real                                                                                                                                                                                                                                                                                                                                       |
| **Safe Mode 60s**                   | Bloqueo doble candado, denylist destructiva, bloqueo dinámico `[D]`, `PUT` -> `dry_run` no destructivo -> código erróneo -> aplicación -> bloqueo replay, rollback booleano `PATCH` (`yes`/`no`), rollback `DELETE` ejecutado en vivo en `/system/scheduler`, singleton `POST ip/dns/set`                                                                                                                                                     |
| **Rollback Natural 30s (#30)**      | **Escenario 30:** Programa un `/system/scheduler` real de 30s en `r5`, crea una entrada address-list de prueba, deja expirar el reloj de RouterOS (~30s) sin desarmar y verifica tanto la eliminación automática de la entrada como la autolimpieza del scheduler (con limpieza garantizada en `finally`)                                                                                                                                     |
| **WireGuard en Vivo**               | CRUD completo de `interface/wireguard` y `peers` en `r5`, `private-key === "[REDACTED]"`, bloqueo de `wg-import` / `show-client-config`, rollback de peer preservando `public-key` y rollback de interfaz restaurando el **mismo par de claves WireGuard** en `/system/scheduler`                                                                                                                                                             |
| **Rutas Estáticas en Vivo**         | Tope anti-OOM en `/ip/route`, ruta blackhole RFC 5737 `PUT`/`PATCH`/`DELETE` + rollback real en scheduler emitiendo flag desnudo `blackhole` y omitiendo `immediate-gw`/`static`/`ecmp`                                                                                                                                                                                                                                                       |
| **Firewall ACL y Drift**            | Múltiples entradas `ip/firewall/address-list` + regla `passthrough` en `ip/firewall/filter` disparando drift positivo real en `mikrotik_diff_config` y volviendo limpiamente a drift cero                                                                                                                                                                                                                                                     |
| **DNS Estático y Listas**           | Consulta de `interface/list` + `interface/list/member` y ciclo `PUT`/`PATCH`/`DELETE` + rollback en vivo sobre `ip/dns/static` en `r6`                                                                                                                                                                                                                                                                                                        |
| **Flujo Corporativo**               | Validación en vivo en `r1`, `r5` y `caps1` de `total_inspected >= 4` + `alerts[]` en triaje, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, cero auto-enlaces MNDP en L2, cero falsos positivos `0.0.0.0`/broadcast en conntrack, `wireguard_peers`, CAPsMAN en `wifi_rf` y `mtu_blackhole_detected`                                                                                                                                         |
| **Transportes, npmjs y Fugas**      | Proceso `stdio` local, HTTP Stateless (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), ejecución real `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` contra `caps1` y escáner global de cero fugas sobre respuestas crudas                                                                                                                                                                                             |
| **Endurecimiento v1.4.0 (#31–#38)** | `/rest/console/inspect` en vivo (`7.21.5`/`7.25.2`) + `modern_v7`, MCP y CLI `export-compliance` SARIF/RoSGrid (`0600`), `remote_syslog_siem` (`remote-log-format=syslog` en `>= 7.18`), spans OTLP, widgets WCAG, rollback `place-before` idempotente (ejecutado 2 veces), LIFO 3-ops `:do {} on-error={}` + `verify_ping_target` alcanzable/inalcanzable, RBAC HTTP por scope, consulta compacta y guardia anti-manipulación Ed25519 `.sig` |

---

## 3. Escenarios Automatizados y en CHR Vivo 31–38 (`v1.4.0`)

Los escenarios **31–38** están automatizados dentro de `scripts/live-chr-suite.mjs` (verificados tanto offline con `--self-test-mock` como en vivo sobre los 7 CHRs EVE-NG `r1..r6` + `caps1`), cubriendo rollback idempotente `place-before`, transacciones multi-paso LIFO con `verify_ping_target` alcanzable/inalcanzable, `/rest/console/inspect`, auto-remediación CIS + `remote_syslog_siem` (`remote-log-format=syslog` en RouterOS `>= 7.18`), exportación CLI SARIF 2.1.0/RoSGrid, trazas OTLP, widgets UI WCAG 2.1 AA, RBAC HTTP con tokens por scope, paginación compacta y líneas base firmadas con Ed25519:

### Escenario 31 — Borrado de Regla Intermedia en `/ip/firewall/filter` con Auto-Rollback 30s y `place-before` (`r5-branch`)

1. Asegúrate de que `r5-branch` tenga al menos 3 reglas estáticas en `/ip/firewall/filter` (`R_top`, regla intermedia de laboratorio `R_mid`, `R_bot`) y doble candado activo (`allow_writes: true` + `MIKROTIK_ENABLE_MUTATIONS=true`).
2. Registra el orden inicial de `.id` / comentarios mediante `mikrotik_query_readonly(router_id="r5-branch", ros_path="ip/firewall/filter", proplist=[".id", "chain", "action", "comment"])`.
3. Planifica el borrado de `R_mid` con `mikrotik_plan_network_change(router_id="r5-branch", ros_path="ip/firewall/filter/<R_mid_id>", http_method="DELETE", payload={}, justification="Escenario 31 prueba place-before")`.
4. Confirma que `rollback_script_preview` envuelve el comando inverso `/ip/firewall/filter add ... place-before=<R_bot_id>` dentro de `:do { ... } on-error={}`.
5. Permite que el rollback automático de 30s (`safemode_seconds: 30`) se ejecute en RouterOS y consulta nuevamente `/ip/firewall/filter`.
6. **Criterio de éxito:** `R_mid` queda restaurada en su **posición exacta inmediatamente antes de `R_bot`** y no queda ninguna tarea `mcp-safemode-*` en `/system/scheduler`.

### Escenario 32 — Transacción Multi-Paso de 3 Operaciones con `:do {} on-error={}` y `verify_ping_target`

1. Llama a `mikrotik_plan_network_change` en `r5-branch` pasando `steps` con 3 operaciones de laboratorio (ej. 2 entradas en `ip/firewall/address-list` + 1 registro `ip/dns/static`) y `verify_ping_target: "<ip-gateway-alcanzable>"`.
2. Verifica que `rollback_script_preview` emite los 3 comandos inversos en orden estricto **LIFO** (`paso 3 -> paso 2 -> paso 1`), cada uno dentro de `:do { ... } on-error={}`, seguido siempre por `/system/scheduler remove [find name="..."]`.
3. Ejecuta `mikrotik_apply_planned_change` primero con `dry_run: true` (sin consumir la propuesta) y luego en vivo (`safemode_seconds: 60`).
4. **Criterio de éxito:** `status === "APPLIED_AND_VERIFIED"`, la sonda `/rest/ping` hacia `verify_ping_target` responde correctamente, el scheduler se desarma limpio, y al repetir con una IP RFC 5737 inalcanzable (ej. `198.51.100.254`) el scheduler permanece armado revirtiendo los 3 pasos automáticamente en orden LIFO.

### Escenario 33 — `mikrotik_inspect_menu_schema` y Validación Pre-Vuelo `/rest/console/inspect` en RouterOS `v7.x`

1. Ejecuta `mikrotik_inspect_menu_schema(router_id="r1-edge", menu_path="ip/service")` y `mikrotik_inspect_menu_schema(router_id="r1-edge", menu_path="ip/firewall/filter")`.
2. Confirma `source === "live_console_inspect"` (o degradación limpia a `static_compatibility_dictionary` con advertencia ante HTTP `403`) y verifica los atributos específicos de versión (`address` en `7.13–7.23` vs `available-from` en `>= 7.24`).
3. Envía una clave mal escrita en `mikrotik_plan_network_change` (ej. `acton: "accept"` en `ip/firewall/filter`) y verifica que el pre-vuelo reporta `unknown_keys: ["acton"]` sugiriendo `action`.
4. Verifica que `mikrotik_query_readonly(router_id="r1-edge", ros_path="console/inspect")` sigue **bloqueado** por la denylist de 34 rutas.

### Escenario 34 — Flujo Completo de Auto-Remediación CIS (`r5-branch`)

1. Ejecuta `mikrotik_run_cis_audit(router_id="r5-branch", profile="base")` e identifica directivas fallidas (ej. `CIS-1.14` NTP o `CIS-1.04` servicios en claro junto a `CIS-1.01`/`CIS-1.05` protegidas).
2. Ejecuta `mikrotik_plan_cis_remediation(router_id="r5-branch", profile="base", management_cidr="10.255.0.0/24", ntp_servers=["216.239.35.0"], max_steps=5)`.
3. Confirma la separación limpia entre `steps[]` remediables adaptados a la versión de RouterOS y `manual_only_directives` (menús protegidos `user`, `certificate`, `routerboard`, `ip/ssh`).
4. Revisa `rollback_script_preview`, valida con `mikrotik_apply_planned_change(..., dry_run=true)`, aplica con `confirmation_code` y re-ejecuta `mikrotik_run_cis_audit` verificando mejora de puntaje sin interrupción de servicio.

### Escenario 35 — Exportación CLI de Cumplimiento SARIF 2.1.0 Contra `r1..r6`

1. Ejecuta el 9º subcomando CLI dentro de Docker Regla Cero contra tu inventario de 6 CHRs (`r1..r6`):
   ```bash
   mcp-mikrotik-rest export-compliance --format sarif --output /tmp/fleet.sarif
   ```
2. Confirma permisos estrictos `0600` (`stat -c '%a' /tmp/fleet.sarif`), JSON SARIF `2.1.0` válido (`version === "2.1.0"`, `$schema === "https://json.schemastore.org/sarif-2.1.0.json"`), coincidencia exacta de `sha256_digest` con `sha256sum /tmp/fleet.sarif`, consolidación de hallazgos CIS + CVE NVD + TLS `/certificate` en `r1..r6`, cero contraseñas o cabeceras `Authorization` y cero llamadas HTTP salientes hacia servidores externos.
3. Repite con `--format rosgrid-bundle --output /tmp/fleet-rosgrid.json` comprobando `schema_version === "rosgrid-federation-bundle/v1"`.

---

## 4. Prueba Limpia de Instalación desde `npmjs.org` (Sin Archivos Locales Montados)

Valida que cualquier máquina nueva que instale directamente desde `registry.npmjs.org` funciona de punta a punta (contenedor Docker no-root en `/tmp` sin código local ni `node_modules` montados):

```bash
./scripts/smoke-npmjs-install.sh        # Prueba @latest desde registry.npmjs.org (o pasa una versión ej. 1.4.0)
# O vía Makefile:
make smoke-npm
```

---

## 5. Publicación de `v1.4.0` en npmjs y Official MCP Registry (Política `npmjs`-Only)

Las publicaciones se distribuyen exclusivamente como paquete npm firmado `@sinfallas/mcp-mikrotik-rest` en `npmjs.org` + **Official MCP Registry** (`https://registry.modelcontextprotocol.io`; no se publica ninguna imagen Docker/OCI en GHCR ni Docker Hub, mientras `Dockerfile` permanece disponible para compilación local). Puedes publicar **100% en Docker local efímero no-root** (`./scripts/publicar-mcp.sh --registry`) o mediante el workflow de GitHub Actions fijado por SHA-40 (`.github/workflows/publish.yml`, disparado en tags `v*`) con OIDC provenance en npmjs.

### Prerrequisitos para Publicación en Docker Local

1. **Crea tu `.env` local (`0600`, excluido de git) a partir de `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Completa los dos tokens requeridos en `.env`:**
   - `NPM_TOKEN`: Granular Access Token en `https://www.npmjs.com/settings/<usuario>/tokens` con permiso **Read and write** sobre `@sinfallas` y la casilla **[x] Bypass two-factor authentication (2FA)** marcada.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT en `https://github.com/settings/tokens` con el scope exclusivo `read:org` (autoriza el namespace `io.github.tecno-consultores/mcp-mikrotik-rest` en `registry.modelcontextprotocol.io`).
3. **Árbol Git Limpio y Paridad de 6 Manifiestos:** Confirma que `make sync-governance` aprueba en `package.json`, `server.json` (paquete único `npm`, política `npmjs`-only), `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json` y `architecture/mcp-mikrotik-rest.calm.json` con versión `1.4.0`.

### Comandos de Publicación (Regla Cero Docker Local)

```bash
# 1. Simulación completa (lint, tests, build, npm pack, smoke binario y validación server.json con mcp-publisher)
./scripts/publicar-mcp.sh --dry-run --registry

# 2. Publicación real en npmjs.org Y Official MCP Registry (registry.modelcontextprotocol.io)
./scripts/publicar-mcp.sh --registry

# Opcional: publicar/actualizar solo en el Official MCP Registry (una vez propagado en npmjs)
./scripts/publicar-mcp.sh --registry-only
```

### Verificación Post-Publicación

```bash
npx -y @sinfallas/mcp-mikrotik-rest@1.4.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.4.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
