<!-- SPDX-License-Identifier: MIT -->

# Pruebas en Vivo sobre Laboratorio CHR y Guía de Publicación en npmjs

[Read in English](./LIVE_CHR_TESTING.md) · [README](../README.es.md) · [Pruebas y QA](../TESTING.es.md)

Esta guía documenta dos flujos operativos clave:

1. Ejecutar la **suite de verificación en vivo de 23 escenarios** (`scripts/live-chr-suite.mjs`) contra dispositivos de laboratorio MikroTik Cloud Hosted Router (CHR).
2. Publicar una versión certificada en **npmjs** y en el **Official MCP Registry**.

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

## 2. Ejecución de la Suite de 23 Escenarios en Vivo (Regla Cero Docker)

Ejecuta el servidor MCP compilado dentro de un contenedor Docker efímero no-root con red de host (para alcanzar la subred del laboratorio) y cero escrituras en el host:

```bash
docker run --rm --restart=no \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  --network host \
  -v "$PWD:/workspace" -w /workspace \
  sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 \
  sh -c "pnpm run build && node scripts/live-chr-suite.mjs --csv .local-lab/routers.csv --write-routers r5,r6"
```

Agrega `--offline-external` si el entorno del laboratorio no tiene salida a Internet (omite las consultas en vivo a NIST NVD y `manual.mikrotik.com`, manteniendo activas todas las pruebas contra RouterOS).

### Cobertura de los 23 Escenarios

| Categoría                 | Escenarios Verificados                                                                                                                                                                                                                                                                    |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **TLS e Inventario**      | Pinning TLS TOFU SHA-256 real en todos los CHR, fallo cerrado `TLS_PIN_MISMATCH`, rechazo `0644` y texto plano                                                                                                                                                                            |
| **CLI y Descubrimiento**  | `doctor --offline --json` (`meets_min_713`, `cis_policy_ready`), 25 herramientas, 10 prompts SOP, 3 recursos                                                                                                                                                                              |
| **Guardia Adversarial**   | 5 barreras (lista de denegación, verbos, traversal, anti-OOM) y validación estricta Zod `-32602`                                                                                                                                                                                          |
| **Diagnóstico**           | RTT de ping en microsegundos (`1ms316us`), traceroute, 360° multi-MTU DF (`64/512/1472 B` + Torch), CPU profile, Conntrack, logs                                                                                                                                                          |
| **ISP y Topología**       | Ámbitos BGP/OSPF/MPLS/VRF/PPP/Queues, vecinos/bridge/VLAN/WireGuard/IPsec, triage snapshot                                                                                                                                                                                                |
| **Seguridad y Docs**      | Las 36 directivas CIS (`base`/`isp`/`corp`/`all`, `EXEMPT_CHR`), CVE NIST NVD offline y en vivo, docs MikroTik + anti-SSRF                                                                                                                                                                |
| **Diff de Configuración** | `rest_snapshot` consecutivos (cero deriva falsa), rechazo traversal, doble candado + `export_file` real                                                                                                                                                                                   |
| **Safe Mode 60s**         | Bloqueo doble candado, denylist destructiva, bloqueo dinámico `[D]`, `PUT` -> `dry_run` no destructivo -> código erróneo -> aplicación -> bloqueo replay, rollback booleano `PATCH` (`yes`/`no`), rollback `DELETE` ejecutado en vivo en `/system/scheduler`, singleton `POST ip/dns/set` |
| **Transportes y Fugas**   | Proceso `stdio` real (stdout JSON-RPC limpio), HTTP Stateless (`401`/`200` + OSHP), escaneo global de cero fugas                                                                                                                                                                          |

---

## 3. Publicación de la Versión v1.0.0 en npmjs y Official MCP Registry

### Prerrequisitos

1. **Cuenta npmjs y Permisos de Scope:** Verifica acceso de publicación al scope `@sinfallas` para el paquete `@sinfallas/mcp-mikrotik-rest`.
2. **Sincronización de Metadatos:** Promueve los cambios de `## [Unreleased]` a `## [1.0.0]` en `CHANGELOG.md` y `CHANGELOG.es.md`, y confirma paridad de versión en `package.json`, `server.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` y `gemini-extension.json`.
3. **Método de Autenticación:**
   - **Opción A — GitHub Actions OIDC Trusted Publishing (Recomendado, `--provenance`):**
     Configura `@sinfallas/mcp-mikrotik-rest` en npmjs.com en **Package Settings -> Trusted Publishers (GitHub Actions)** apuntando al repositorio `tecno-consultores/mcp-mikrotik-rest` y al workflow `publish.yml`.
   - **Opción B — Script Docker Autónomo (`scripts/publicar-mcp.sh`):**
     Crea un archivo local `.env` (`chmod 600 .env`, excluido de git) con un Granular Access Token (`NPM_TOKEN` con permiso **Read and write** sobre `@sinfallas` + **Bypass 2FA**) y opcionalmente `MCP_GITHUB_TOKEN` (GitHub Classic PAT con scope `read:org`) para el Official MCP Registry.

### Comandos de Publicación

**Opción A (GitHub Actions OIDC con Provenance):**

```bash
git push origin main
git tag -a v1.0.0 -m "Release @sinfallas/mcp-mikrotik-rest v1.0.0"
git push origin v1.0.0
```

Una vez publicado `1.0.0` en npmjs, registra la entrada en el Official MCP Registry (`io.github.tecno-consultores/mcp-mikrotik-rest`):

```bash
./scripts/publicar-mcp.sh --registry-only
```

**Opción B (Script Docker Autónomo Regla Cero):**

```bash
# 1. Simulación completa (auditoría, build, npm pack y validación de server.json)
./scripts/publicar-mcp.sh --dry-run --registry

# 2. Publicación real en npmjs + Official MCP Registry
./scripts/publicar-mcp.sh --registry
```

### Verificación Post-Publicación

```bash
npx -y @sinfallas/mcp-mikrotik-rest@1.0.0 --version
npx -y @sinfallas/mcp-mikrotik-rest@1.0.0 mcp-config --client claude-desktop
```
