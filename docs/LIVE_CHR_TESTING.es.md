<!-- SPDX-License-Identifier: MIT -->

# Pruebas en Vivo sobre Laboratorio CHR y Guía de Publicación en npmjs

[Read in English](./LIVE_CHR_TESTING.md) · [README](../README.es.md) · [Pruebas y QA](../TESTING.es.md)

Esta guía documenta dos flujos operativos clave:

1. Ejecutar la **suite de verificación en vivo de 30 escenarios** (`scripts/live-chr-suite.mjs`) contra dispositivos de laboratorio MikroTik Cloud Hosted Router (CHR), incluyendo WireGuard, rutas estáticas, firewall ACL/drift, DNS estático, regresiones de diagnóstico corporativo, ejecución real `npx` desde `npmjs.org` y el **Escenario 30: auto-rollback natural real de 30s de Safe Mode** sobre `r5`.
2. Ejecutar la **prueba limpia de instalación desde `npmjs.org`** (`scripts/smoke-npmjs-install.sh`) sin montar ningún archivo local ni `node_modules`.
3. Publicar una versión certificada en **npmjs** y en el **Official MCP Registry**.

---

## 1. Preparación del CSV de Laboratorio Local (Nunca Subido a Git)

Crea un directorio privado `.local-lab/` (permisos `0700`, ya excluido en `.gitignore`, `.dockerignore` y escaneos Trivy) y coloca los accesos de tus CHR dedicados en `.local-lab/routers.csv` (permisos `0600`):

```bash
mkdir -p -m 0700 .local-lab
chmod 600 .local-lab/routers.csv
```

Columnas esperadas del CSV:

```csv
router_id,role,host,port,ros_user,ros_password
r1,EDGE_BGP,10.250.3.41,443,rosgrid_agent,<lab-password>
r5,ACCESS,10.250.3.45,443,rosgrid_agent,<lab-password>
r6,ACCESS,10.250.3.46,443,rosgrid_agent,<lab-password>
```

> **Advertencia:** Incluye únicamente routers CHR dedicados de laboratorio en `--write-routers`. Nunca ejecutes pruebas de mutación en vivo contra routers en producción.

---

## 2. Ejecución de la Suite de 30 Escenarios en Vivo (Regla Cero Docker)

Ejecuta el servidor MCP compilado dentro de un contenedor Docker efímero no-root con red de host (para alcanzar la subred del laboratorio) y cero escrituras en el host:

```bash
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

### Cobertura de los 30 Escenarios

| Categoría                      | Escenarios Verificados                                                                                                                                                                                                                                                                                |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS e Inventario**           | Pinning TLS TOFU SHA-256 real en todos los CHR, fallo cerrado `TLS_PIN_MISMATCH`, rechazo `0644` y texto plano                                                                                                                                                                                        |
| **CLI y Descubrimiento**       | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), 25 herramientas, 10 prompts SOP, 3 recursos                                                                                                                                                                                          |
| **Guardia Adversarial**        | 5 barreras (34 rutas prohibidas, 35 verbos mutantes incluyendo `wg-import` y `show-client-config`, traversal, anti-OOM) y Zod `-32602`                                                                                                                                                                |
| **Diagnóstico**                | RTT de ping en microsegundos (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1500 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                                      |
| **ISP y Topología**            | Ámbitos BGP/OSPF/MPLS/VRF/PPP/Queues, vecinos/bridge/VLAN/WireGuard/IPsec, triage snapshot                                                                                                                                                                                                            |
| **Seguridad y Docs**           | Las 36 directivas CIS (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), CVE NIST NVD offline y en vivo, docs MikroTik + anti-SSRF                                                                                                                                                                            |
| **Diff de Configuración**      | `rest_snapshot` consecutivos (cero deriva falsa), rechazo traversal, doble candado + `export_file` real                                                                                                                                                                                               |
| **Safe Mode 60s**              | Bloqueo doble candado, denylist destructiva, bloqueo dinámico `[D]`, `PUT` -> `dry_run` no destructivo -> código erróneo -> aplicación -> bloqueo replay, rollback booleano `PATCH` (`yes`/`no`), rollback `DELETE` ejecutado en vivo en `/system/scheduler`, singleton `POST ip/dns/set`             |
| **Rollback Natural 30s (#30)** | **Escenario 30:** Programa un `/system/scheduler` real de 30s en `r5`, crea una entrada address-list de prueba, deja expirar el reloj de RouterOS (~30s) sin desarmar y verifica tanto la eliminación automática de la entrada como la autolimpieza del scheduler (con limpieza garantizada en `finally`) |
| **WireGuard en Vivo**          | CRUD completo de `interface/wireguard` y `peers` en `r5`, `private-key === "[REDACTED]"`, bloqueo de `wg-import` / `show-client-config`, rollback de peer preservando `public-key` y rollback de interfaz restaurando el **mismo par de claves WireGuard** en `/system/scheduler`                     |
| **Rutas Estáticas en Vivo**    | Tope anti-OOM en `/ip/route`, ruta blackhole RFC 5737 `PUT`/`PATCH`/`DELETE` + rollback real en scheduler emitiendo flag desnudo `blackhole` y omitiendo `immediate-gw`/`static`/`ecmp`                                                                                                               |
| **Firewall ACL y Drift**       | Múltiples entradas `ip/firewall/address-list` + regla `passthrough` en `ip/firewall/filter` disparando drift positivo real en `mikrotik_diff_config` y volviendo limpiamente a drift cero                                                                                                             |
| **DNS Estático y Listas**      | Consulta de `interface/list` + `interface/list/member` y ciclo `PUT`/`PATCH`/`DELETE` + rollback en vivo sobre `ip/dns/static` en `r6`                                                                                                                                                                |
| **Flujo Corporativo**          | Validación en vivo en `r1`, `r5` y `caps1` de `total_inspected >= 4` + `alerts[]` en triaje, `dhcp_servers`/`dhcp_networks`, `bridge_vlans`, cero auto-enlaces MNDP en L2, cero falsos positivos `0.0.0.0`/broadcast en conntrack, `wireguard_peers`, CAPsMAN en `wifi_rf` y `mtu_blackhole_detected` |
| **Transportes, npmjs y Fugas** | Proceso `stdio` local, HTTP Stateless (`401 WWW-Authenticate`/`200` + `Referrer-Policy`/OSHP), ejecución real `npx --yes @sinfallas/mcp-mikrotik-rest@latest serve --stdio` contra `caps1` y escáner global de cero fugas sobre respuestas crudas                                                      |

### Prueba Limpia de Instalación desde `npmjs.org` (Sin Archivos Locales Montados)

Valida que cualquier máquina nueva que instale directamente desde `registry.npmjs.org` funciona de punta a punta (contenedor Docker no-root en `/tmp` sin código local ni `node_modules` montados):

```bash
./scripts/smoke-npmjs-install.sh        # Prueba @latest desde registry.npmjs.org (o pasa una versión ej. 1.2.0)
# O vía Makefile:
make smoke-npm
```

---

## 3. Publicación de v1.2.0 en npmjs y Official MCP Registry (100% Docker Local)

Toda publicación se ejecuta exclusivamente dentro de contenedores Docker efímeros no-root locales (**cero GitHub Actions / runners externos**), publicando en **npmjs.org** (`@sinfallas/mcp-mikrotik-rest`) y en el **Official MCP Registry** (`https://registry.modelcontextprotocol.io` bajo `io.github.tecno-consultores/mcp-mikrotik-rest`, el mismo registro oficial donde se publica `@sinfallas/mcp-qa-11x`).

### Prerrequisitos

1. **Crea tu `.env` local (`0600`, excluido de git) a partir de `.env.example`:**
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
2. **Completa los dos tokens requeridos en `.env`:**
   - `NPM_TOKEN`: Granular Access Token en `https://www.npmjs.com/settings/<usuario>/tokens` con permiso **Read and write** sobre `@sinfallas` y la casilla **[x] Bypass two-factor authentication (2FA)** marcada.
   - `MCP_GITHUB_TOKEN`: GitHub Classic PAT en `https://github.com/settings/tokens` con el scope exclusivo `read:org` (autoriza el namespace de organización `io.github.tecno-consultores/mcp-mikrotik-rest` en `registry.modelcontextprotocol.io`).
3. **Árbol Git Limpio y Paridad de Versión:** Confirma todos los cambios localmente y verifica que `package.json`, `server.json`, `.claude-plugin/{plugin,marketplace}.json`, `gemini-extension.json`, `CHANGELOG.md` y `CHANGELOG.es.md` tengan exactamente la versión `1.2.0`.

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
npx -y @sinfallas/mcp-mikrotik-rest@1.2.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.2.0 mcp-config --client claude-desktop
curl -fsSL "https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.tecno-consultores/mcp-mikrotik-rest"
```
