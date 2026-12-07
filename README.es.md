# `@sinfallas/mcp-mikrotik-rest`

> **Idiomas:** [English](README.md) | **Español** · **Sitio Web:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/es/)

Servidor **Model Context Protocol (MCP `2025-03-26`)** autónomo y **Zero-Trust** para flotas **MikroTik RouterOS v7.13+** sobre la API REST HTTPS nativa (`/rest/*`) — **cero SSH**, **cero Telnet**, **cero bases de datos ni cachés externos**.

Diseñado para equipos NOC de ISP, WISP, Carrier, Enterprise y SecOps que operan con Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent y más de 21 clientes MCP.

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](SECURITY.es.md)

---

## Capacidades Principales

- **25 Tools MCP** (21 solo-lectura por defecto + 4 mutaciones opt-in fail-closed) con `annotations` MCP `2025-03-26` explícitas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) y salida dual `content` + `structuredContent`.
- **10 Prompts SOP de NOC** (`sop_*`) con saneamiento NFKC y eliminación de caracteres de control en argumentos.
- **3 Resources `mikrotik://`**: manual operativo embebido `< 20 KB` (`mikrotik://skill/noc-operator`), inventario pasivo (`mikrotik://fleet/inventory`) y topología L2/PoE consolidada (`mikrotik://fleet/topology/l2`).
- **Benchmark CIS RouterOS v7 Canónico de 36 Directivas** (16 Base con `CIS-1.13 protected-routerboot` exento automáticamente en CHR, 10 ISP/Carrier y 10 Corporate/Enterprise) — estrictamente **fail-closed** (`FAIL_CLOSED` en HTTP `403`, con memoización por auditoría).
- **Inteligencia CVE NIST NVD v2.0** (`mikrotik_check_fleet_cves`) con cadena CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, `NVD_API_KEY` opcional, caché RAM 24h y catálogo semilla offline de CVEs críticos de RouterOS v7.
- **Diff de Configuración Modo Dual (`mikrotik_diff_config`)**: snapshot declarativo puro REST por defecto (sin contadores volátiles ni filas dinámicas) + `source="export_file"` opcional protegido por doble candado con limpieza en `finally` y aviso de truncado `>= 4 KiB`.
- **Safe Mode 60s Determinista**: sincronizado con `/rest/system/clock` del propio router, verbos REST reales de RouterOS v7 (`PUT`, `PATCH`, `DELETE` bloqueando `dynamic=true` y eliminando `creation-time`, `POST`), booleanos CLI `yes`/`no`, política mínima de scheduler (`read,write,policy,test`) y `allow_writes: false` por defecto en flota.
- **Arquitectura Zero-Trust**: aislamiento split-credential (`password_env` únicamente), HTTPS-only TLS 1.2+ con pinning TOFU SHA-256, guardia solo-lectura de 5 barreras, redacción recursiva global `[REDACTED]`, guardia SSRF y Streamable HTTP stateless (`POST /mcp`).
- **CLI de Ciclo de Vida Completo (8 subcomandos)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall` y `completion` (`bash|zsh|fish`).

---

## Inicio Rápido

### 1. Modo Router Único (Solo Lectura por Defecto)

```bash
export MIKROTIK_HOST="192.168.88.1"
export MIKROTIK_USERNAME="mcp_ro"
export MIKROTIK_PASSWORD="tu-clave-robusta"
# Opcional: huella SHA-256 de 64 caracteres hex del certificado del router (TOFU)
export MIKROTIK_TLS_FINGERPRINT_SHA256="aa:bb:cc:..."
```

Verifica conectividad, versión de RouterOS (`>= 7.13`) y políticas REST:

```bash
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

Arranca el servidor MCP sobre `stdio` (en terminales interactivas imprime ayuda para evitar bloqueos; usa `--stdio` para pruebas manuales en TTY):

```bash
npx -y @sinfallas/mcp-mikrotik-rest serve --stdio
```

### 2. Modo Flota Multi-Router (YAML o JSON)

Genera una plantilla `0600` (`.yaml`, `.yml` o `.json`):

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

Ejemplo `routers.yaml` (`chmod 600`):

```yaml
routers:
  - router_id: core-bgp-01
    name: Core BGP Router 01
    host: https://10.255.0.1
    port: 443
    username: mcp_ro
    password_env: MIKROTIK_PASS_CORE_01
    role: CORE
    allow_writes: false
    tags:
      - bgp
      - pop-central
    # Opcional: huella SHA-256 de 64 hex del certificado autofirmado (TOFU)
    # tls_fingerprint_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
```

```bash
export MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml"
export MIKROTIK_PASS_CORE_01="secreto-robusto-para-core-01"
```

> **Invariante de seguridad:** los campos `password` en texto plano dentro del archivo de inventario y los flags CLI de secretos (`--password`, `--token`, `--secret`, `--api-key`) son **rechazados de inmediato** al arrancar (código de salida `2`).

---

## Instalación en IDEs de IA y Agentes CLI

```bash
# Imprimir bloque de configuración para Claude Code, Antigravity, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Hermes, etc.
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client claude-code --print

# Fusión quirúrgica automática en todos los clientes detectados (crea backup .bak y permisos 0600)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install

# Instalar la Skill operativa embebida (SKILL.md) con sello de versión
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

---

## Preparación en MikroTik RouterOS v7 (Mínimo Privilegio)

```routeros
# Perfil NOC solo-lectura (recomendado por defecto)
/user/group/add name=mcp-ro policy=rest-api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CAMBIAR_CLAVE_ROBUSTA"

# Perfil extendido para auditoría CIS completa (añade 'policy' para /user; evita 'sensitive')
/user/group/add name=mcp-cis policy=rest-api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff

# Perfil opcional de escritura Safe Mode 60s (solo si MIKROTIK_ENABLE_MUTATIONS=true y allow_writes=true)
/user/group/add name=mcp-rw policy=rest-api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
```

> Habilita `www-ssl` con certificado TLS válido y deshabilita `www`, `telnet`, `ftp` y `api` en texto plano. En RouterOS `>= 7.24`, restringe `/ip/service/set www-ssl available-from=...`.

---

## Transporte Streamable HTTP Stateless (`POST /mcp`)

```bash
export MCP_HTTP_BEARER_TOKEN="$(openssl rand -hex 32)"   # Obligatorio, >= 32 caracteres
export MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,10.255.0.0/24"
export MCP_HTTP_HOST="127.0.0.1"                         # Loopback por defecto
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

---

## Documentación Detallada (English & Español)

| Guía                                                   | English                                                          | Español                                                                |
| ------------------------------------------------------ | ---------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Resumen e Inicio Rápido                                | [README.md](README.md)                                           | [README.es.md](README.es.md)                                           |
| Referencia Completa de 25 Tools, 10 SOPs y 3 Resources | [docs/TOOLS_REFERENCE.md](docs/TOOLS_REFERENCE.md)               | [docs/TOOLS_REFERENCE.es.md](docs/TOOLS_REFERENCE.es.md)               |
| Configuración RouterOS v7, TLS/TOFU y 21+ IDEs         | [docs/ROUTEROS_SETUP.md](docs/ROUTEROS_SETUP.md)                 | [docs/ROUTEROS_SETUP.es.md](docs/ROUTEROS_SETUP.es.md)                 |
| Seguridad Zero-Trust, 36 Reglas CIS y Safe Mode 60s    | [docs/SAFE_MODE_AND_SECURITY.md](docs/SAFE_MODE_AND_SECURITY.md) | [docs/SAFE_MODE_AND_SECURITY.es.md](docs/SAFE_MODE_AND_SECURITY.es.md) |
| Pruebas en Vivo con CHRs y Guía de Publicación npmjs   | [docs/LIVE_CHR_TESTING.md](docs/LIVE_CHR_TESTING.md)             | [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md)             |
| Política de Seguridad                                  | [SECURITY.md](SECURITY.md)                                       | [SECURITY.es.md](SECURITY.es.md)                                       |
| Pruebas y Certificación QA-11X Enterprise              | [TESTING.md](TESTING.md)                                         | [TESTING.es.md](TESTING.es.md)                                         |
| Historial de Cambios y Hoja de Ruta                    | [CHANGELOG.md](CHANGELOG.md) / [ROADMAP.md](ROADMAP.md)          | [CHANGELOG.es.md](CHANGELOG.es.md) / [ROADMAP.es.md](ROADMAP.es.md)    |

---

## Licencia

MIT — consulta [LICENSE](LICENSE).
