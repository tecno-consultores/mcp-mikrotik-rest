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

> **¿Instalación desde cero?** RouterOS **no** trae certificado HTTPS, servicio `www-ssl` activo, regla de firewall TCP 443 ni usuario REST por defecto. Sigue primero la [Instalación Limpia Paso a Paso](#paso-a-paso-instalación-limpia-router-único-o-flota-de-6-routers) (o [docs/ROUTEROS_SETUP.es.md](docs/ROUTEROS_SETUP.es.md)) y luego usa los comandos rápidos de abajo.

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

## Paso a Paso: Instalación Limpia (Router Único o Flota de 6 Routers)

Sigue estos 7 pasos verificados en vivo desde un RouterOS v7.13+ limpio y una estación de trabajo Linux/macOS nueva, sin pasos ocultos.

### Paso 0 — Prerrequisitos y Reloj del Router

En tu **estación de trabajo**:

```bash
node -v        # Requiere Node.js >= 20.19.0
openssl version
# Obtén la IP de tu estación/bastión NOC (se usa como 10.255.0.10/32 en las ACLs de RouterOS):
hostname -I | awk '{print $1}'   # macOS: ipconfig getifaddr en0
```

En **cada router MikroTik** (WinBox/Terminal), verifica fecha y hora antes de generar certificados TLS para evitar fechas inválidas:

```routeros
/system/clock/print
# Si la fecha está desfasada, sincroniza NTP primero:
/system/ntp/client/set enabled=yes servers=pool.ntp.org
```

### Paso 1 — RouterOS: Genera y Firma el Certificado TLS HTTPS

Omite este paso solo si tu router ya tiene un certificado HTTPS firmado (cambia `10.255.0.1` por la IP de gestión de cada router):

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca

# Espera ~5 segundos y confirma que ambos certificados aparezcan firmados/confiables antes del Paso 2:
/certificate/print
```

### Paso 2 — RouterOS: Habilita REST HTTPS (`www-ssl`), Permite TCP 443 en Firewall y Desactiva Texto Plano

> **Nota de versión:** RouterOS `7.13 – 7.23` usa `address=`; RouterOS `>= 7.24` lo reemplazó por `available-from=`. Ejecuta **únicamente** el bloque que corresponda a tu `/system/resource/print`.

**RouterOS 7.13 – 7.23:**

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

**RouterOS >= 7.24:**

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

### Paso 3 — RouterOS: Crea el Grupo y Usuario de Mínimo Privilegio + Prueba REST con `curl`

Elige **Opción A — Solo Lectura + Auditoría CIS completa (`mcp-cis`, recomendado por defecto)** o **Opción B — Privilegiado con Safe Mode 60s (`mcp-rw`, opt-in)**:

```routeros
# Opción A — Solo Lectura + Auditoría CIS de 36 reglas (recomendado por defecto)
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CLAVE_UNICA_ROBUSTA"

# Opción B — Usuario Privilegiado con Safe Mode 60s (nunca otorgues 'sensitive' ni 'reboot')
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CLAVE_UNICA_ROBUSTA"
```

> **¿Por qué `rest-api,api,...`?** La API REST de RouterOS v7 se apoya internamente en la capa de permisos `api`; omitir `api` devuelve `HTTP 500 std failure: not allowed (9)` en toda consulta. Al ejecutar `/ip/service/disable api` en el Paso 2, el puerto binario `8728` queda totalmente cerrado.

Comprueba desde tu estación que HTTPS, el firewall TCP 443 y el usuario funcionan antes de configurar el MCP:

```bash
curl -k -sS -u "mcp_cis:CLAVE_UNICA_ROBUSTA" https://10.255.0.1/rest/system/identity
# Esperado: {"name":"identidad-de-tu-router"}
```

### Paso 4 — Estación: Extrae las Huellas TLS SHA-256 (TOFU)

Para certificados autofirmados, obtén las huellas SHA-256 exactas (nunca uses `NODE_TLS_REJECT_UNAUTHORIZED=0`):

```bash
# Un router o el listado completo de tus 6 routers:
for ip in 10.255.0.1 10.255.0.2 10.255.0.3 10.255.0.4 10.255.0.5 10.255.0.6; do
  fp=$(openssl s_client -connect "${ip}:443" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  echo "${ip} -> ${fp}"
done
```

### Paso 5 — Estación: Crea tu Inventario `routers.yaml` (`chmod 600`) (Modo Flota)

Salta al Paso 6 si usas Modo Router Único con `MIKROTIK_HOST`. Para una flota multi-router (ej. 6 routers):

```bash
mkdir -p -m 700 ~/.config/mcp-mikrotik-rest
cat <<'EOF' > ~/.config/mcp-mikrotik-rest/routers.yaml
routers:
  - router_id: r1-edge
    name: Edge BGP 01
    host: https://10.255.0.1
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R1
    role: EDGE_BGP
    allow_writes: false
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R1"
    tags: [bgp, edge]

  - router_id: r2-core
    name: Core OSPF 01
    host: https://10.255.0.2
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R2
    role: CORE
    allow_writes: false
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R2"
    tags: [core, ospf]

  - router_id: r3-bras
    name: BRAS PPPoE 01
    host: https://10.255.0.3
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R3
    role: BRAS
    allow_writes: false
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R3"
    tags: [bras, pppoe]

  - router_id: r4-access
    name: Torre Acceso Norte
    host: https://10.255.0.4
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R4
    role: ACCESS
    allow_writes: false
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R4"
    tags: [access, pop-norte]

  - router_id: r5-sucursal
    name: Sucursal Lab
    host: https://10.255.0.5
    port: 443
    username: mcp_rw
    password_env: MIKROTIK_PASS_R5
    role: CORP
    allow_writes: true    # Solo los routers con allow_writes: true aceptan escrituras Safe Mode
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R5"
    tags: [sucursal, lab]

  - router_id: r6-capsman
    name: Controlador CAPsMAN WiFi
    host: https://10.255.0.6
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R6
    role: CAPSMAN
    allow_writes: false
    tls_fingerprint_sha256: "REEMPLAZAR_64_HEX_FP_R6"
    tags: [wifi, capsman]
EOF
chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml
```

### Paso 6 — Estación: Verifica Conectividad y Permisos con `doctor` Antes del IDE

Ejecuta `doctor` **antes** de tocar tu IDE para detectar al instante cualquier error de firewall, huella TLS o permisos:

```bash
MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml" \
MIKROTIK_PASS_R1="..." MIKROTIK_PASS_R2="..." MIKROTIK_PASS_R3="..." \
MIKROTIK_PASS_R4="..." MIKROTIK_PASS_R5="..." MIKROTIK_PASS_R6="..." \
npx -y @sinfallas/mcp-mikrotik-rest doctor
# Confirma que cada router muestre: reachable=true version=7.x >=7.13=true cis_policy=true
```

### Paso 7 — Registra el MCP y la Skill NOC en tu IDE de IA, Reinicia y Prueba tu Primer Prompt

```bash
# Inyección automática en Antigravity (o cambia 'antigravity' por cursor, claude-desktop, claude-code, vscode, gemini-cli, auto)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client antigravity --install
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target antigravity
```

> **Importante:** `mcp-config --install` escribe placeholders de router único (`MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`). Abre el archivo MCP de tu IDE (en Antigravity: `~/.gemini/antigravity/mcp_config.json` o `~/.gemini/config/mcp_config.json`; tabla por IDE en [docs/ROUTEROS_SETUP.es.md](docs/ROUTEROS_SETUP.es.md)) y **reemplaza** el bloque `env` con tus datos verificados (las rutas con `~/` inicial se expanden automáticamente):

**Configuración de Flota Solo Lectura (Por Defecto):**

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve", "--read-only"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "~/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_PASS_R1": "CLAVE_ROBUSTA_R1",
        "MIKROTIK_PASS_R2": "CLAVE_ROBUSTA_R2",
        "MIKROTIK_PASS_R3": "CLAVE_ROBUSTA_R3",
        "MIKROTIK_PASS_R4": "CLAVE_ROBUSTA_R4",
        "MIKROTIK_PASS_R5": "CLAVE_ROBUSTA_R5",
        "MIKROTIK_PASS_R6": "CLAVE_ROBUSTA_R6"
      }
    }
  }
}
```

Reinicia Antigravity / tu IDE y pega este primer prompt de verificación:

> _"Lista los 6 routers MikroTik de mi flota, revisa su versión de RouterOS y salud CPU/RAM, y ejecuta una auditoría CIS base en `r1-edge`."_

---

## Cómo Usar un Usuario Privilegiado (`mcp-rw` + Doble Candado Safe Mode 60s)

Si deseas que el agente IA pueda aplicar cambios (reglas de firewall, address-lists, peers WireGuard, rutas estáticas, DNS) con rollback automático a 60 segundos, solo cambian **3 cosas exactas** (Doble Candado):

1. **En MikroTik:** Crea el grupo y usuario `mcp-rw` (`policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,...`) — nunca otorgues `sensitive`, `reboot`, `ftp` ni `ssh`.
2. **En `routers.yaml`:** Cambia `username: mcp_rw` y `allow_writes: true` **únicamente** en los routers donde autorices escrituras (puedes dejar `allow_writes: false` en tus routers Core/Edge de producción dentro del mismo archivo).
3. **En `mcp_config.json`:** Quita `"--read-only"` de `args` y agrega `"MIKROTIK_ENABLE_MUTATIONS": "true"` en `env`:

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "/home/TU_USUARIO/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_ENABLE_MUTATIONS": "true",
        "MIKROTIK_PASS_R1": "CLAVE_ROBUSTA_R1",
        "MIKROTIK_PASS_R5": "CLAVE_ROBUSTA_R5_RW"
      }
    }
  }
}
```

**Protecciones activas incluso con `mcp-rw` habilitado:**

- **Confirmación bifásica:** Toda escritura exige `mikrotik_plan_network_change` (genera `proposal_id` + `confirmation_code` de un solo uso válido 5 min + vista previa del script de rollback) antes de `mikrotik_apply_planned_change`.
- **Rollback automático en 60s:** Antes de aplicar, el servidor programa un `/system/scheduler` usando el reloj `/system/clock + 60s` del propio router; si se pierde acceso, RouterOS revierte automáticamente.
- **14 rutas destructivas bloqueadas permanentemente:** Incluso con `mcp-rw` + Doble Candado activos, el MCP bloquea siempre `system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `file`, `console`, `import`, `system/script` y `system/scheduler`.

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
# Perfil NOC solo-lectura mínimo
/user/group/add name=mcp-ro policy=rest-api,api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CAMBIAR_CLAVE_ROBUSTA"

# Perfil extendido para auditoría CIS completa de 36 reglas (recomendado por defecto; evita 'sensitive')
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CAMBIAR_CLAVE_ROBUSTA"

# Perfil opcional de escritura Safe Mode 60s (solo si MIKROTIK_ENABLE_MUTATIONS=true y allow_writes=true)
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CAMBIAR_CLAVE_ROBUSTA"
```

> Genera/firma primero el certificado TLS (`mcp-ca` + `mcp-https`), habilita `www-ssl` (`address=` en `7.13–7.23`, `available-from=` en `>= 7.24`), permite TCP `443` en `chain=input` desde tu IP de gestión y deshabilita `www`, `telnet`, `ftp` y `api` en texto plano. Guía completa y resolución de problemas: [docs/ROUTEROS_SETUP.es.md](docs/ROUTEROS_SETUP.es.md).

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
