# `@sinfallas/mcp-mikrotik-rest`

> **Idiomas:** [English](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md) | **Español** · **Sitio Web:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/es/)

Servidor **Model Context Protocol (MCP `2025-03-26`)** autónomo y **Zero-Trust** para flotas **MikroTik RouterOS v7.13+** sobre la API REST HTTPS nativa (`/rest/*`) — **cero SSH**, **cero Telnet**, **cero bases de datos ni cachés externos**.

Diseñado para equipos NOC de ISP, WISP, Carrier, Enterprise y SecOps que operan con Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent y 22 clientes MCP.

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)

---

## Capacidades Principales

- **25 Tools MCP** (21 solo-lectura por defecto + 4 mutaciones opt-in fail-closed) con `annotations` MCP `2025-03-26` explícitas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) y salida dual `content` + `structuredContent`.
- **10 Prompts SOP de NOC** (`sop_*`) con saneamiento NFKC y eliminación de caracteres de control en argumentos.
- **3 Resources `mikrotik://`**: manual operativo embebido `< 20 KB` (`mikrotik://skill/noc-operator`), inventario pasivo (`mikrotik://fleet/inventory`) y topología L2/PoE consolidada (`mikrotik://fleet/topology/l2`).
- **Benchmark CIS RouterOS v7 Canónico de 36 Directivas** (16 Base con `CIS-1.13 protected-routerboot` exento automáticamente en CHR, 10 ISP/Carrier y 10 Corporate/Enterprise) — estrictamente **fail-closed** (`FAIL_CLOSED` en HTTP `403`, con memoización por auditoría).
- **Inteligencia CVE NIST NVD v2.0** (`mikrotik_check_fleet_cves`) con consultas paginadas `cpeName`, cadena CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0` (prioridad `Primary`), `NVD_API_KEY` opcional, caché RAM 24h + caché negativa 5 min y catálogo offline de **5 CVEs RouterOS v7 verificados en NVD**.
- **Diff de Configuración Modo Dual (`mikrotik_diff_config`)**: snapshot declarativo puro REST por defecto (preservando orden de reglas firewall y eliminando contadores volátiles) + `source="export_file"` opcional protegido por doble candado con limpieza en `finally` y detección de truncado `> 4095B` por `entry.size`.
- **Safe Mode 60s Determinista**: sincronizado con `/rest/system/clock` del propio router, verbos REST reales de RouterOS v7 (`PUT`, `PATCH`, `DELETE` bloqueando `dynamic=true` y eliminando `creation-time`, `POST`), claves v7 con punto (`output.filter-chain`, `security.wps`), reversión `unset` para atributos antes indefinidos, booleanos CLI `yes`/`no`, política mínima de scheduler (`read,write,policy,test`) y `allow_writes: false` por defecto en flota.
- **Arquitectura Zero-Trust**: aislamiento split-credential (`password_env` únicamente), HTTPS-only TLS 1.2+ con pinning TOFU SHA-256 y timeouts explícitos de handshake (`ETIMEDOUT`), guardia solo-lectura de 5 barreras (**34 rutas bloqueadas**, **35 verbos mutantes + 12 prefijos**), redacción recursiva global de **28 subcadenas** `[REDACTED]`, guardia SSRF y Streamable HTTP stateless (`POST /mcp`).
- **CLI de Ciclo de Vida Completo (8 subcomandos)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall` y `completion` (`bash|zsh|fish`).

---

## Inicio Rápido

> **¿Instalación desde cero?** RouterOS **no** trae certificado HTTPS, servicio `www-ssl` activo, regla de firewall TCP 443 ni usuario REST por defecto. Sigue primero la [Instalación Limpia Paso a Paso](#paso-a-paso-instalación-limpia-router-único-o-flota-de-6-routers) (o [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)) y luego usa los comandos rápidos de abajo.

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

> **Importante:** `mcp-config --install` escribe placeholders de router único (`MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`). Abre el archivo MCP de tu IDE (en Antigravity: `~/.gemini/antigravity/mcp_config.json` o `~/.gemini/config/mcp_config.json`; tabla por IDE en [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)) y **reemplaza** el bloque `env` con tus datos verificados (las rutas con `~/` inicial se expanden automáticamente):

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

> Genera/firma primero el certificado TLS (`mcp-ca` + `mcp-https`), habilita `www-ssl` (`address=` en `7.13–7.23`, `available-from=` en `>= 7.24`), permite TCP `443` en `chain=input` desde tu IP de gestión y deshabilita `www`, `telnet`, `ftp` y `api` en texto plano. Guía completa y resolución de problemas: [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md).

---

## Catálogo de Tools MCP (25 Tools)

### Telemetría, Routing, Seguridad y Documentación Solo Lectura (21 Tools)

| Tool                                  | Propósito                                                                                                                                                  |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_list_routers`               | Lista metadatos de flota y sondeo opcional de conectividad en vivo (cero secretos).                                                                        |
| `mikrotik_get_router_health`          | CPU, RAM, uptime, modelo, versión RouterOS, firmware RouterBOARD, temperatura, voltaje, PSU y ventiladores.                                                |
| `mikrotik_check_sfp_optical_ddm`      | Óptica SFP/SFP+/QSFP DOM/DDM (Rx/Tx multilane, temperatura, bias, alarmas, cobre/DAC vs `NO_SIGNAL`).                                                      |
| `mikrotik_inspect_interfaces_and_l1`  | Contadores Ethernet L1/L2 (flags, velocidad degradada, MTU/L2MTU, link-downs, RX FCS/CRC, errores/drops) y muestreo acotado de tráfico.                    |
| `mikrotik_get_l2_topology`            | Grafo consolidado MNDP/LLDP/PoE (`/interface/ethernet/poe/monitor`) en uno o varios routers con detección de ciclos y aislamiento ante caídas.             |
| `mikrotik_query_readonly`             | Consulta REST genérica protegida (`GET` / `POST .../print` + singletons) con `.proplist`, `.query` y guardia de 5 barreras (34 rutas, 35 verbos).          |
| `mikrotik_inspect_routing_bgp_ospf`   | Sesiones/conexiones BGP (redactando `tcp-md5-key`) y vecinos/instancias OSPF consultados en paralelo.                                                      |
| `mikrotik_query_bgp_looking_glass`    | Búsqueda exacta de prefijos IPv4/IPv6 sobre `/routing/route` RIB/FIB preservando comunidades BGP (`bgp-communities`, `communities`, `ext/large`).          |
| `mikrotik_inspect_routing_deep`       | Sesiones BFD, conexiones BGP, filtros v7, rutas inactivas IPv4/IPv6, MPLS/LDP/VPLS, RADIUS saneado y caché DNS pasivo.                                     |
| `mikrotik_run_live_diagnostic`        | `ping` acotado (1..5 paquetes) o `traceroute` (1..30 saltos) con resumen RTT/pérdida y validación estricta `ip_version` (`ipv4`/`ipv6`).                   |
| `mikrotik_run_360_diagnostics`        | Diagnóstico compuesto: pings multi-MTU DF (64/512/1500B trama IPv4), logs correlacionados y Torch acotado sobre egress dinámico (degradación sin `sniff`). |
| `mikrotik_profile_router_performance` | Profiler CPU (`/tool/profile` protegido si CPU `>= 95%`), estado FastPath/FastTrack/L3HW switch offload y alertas monocore (`>= 90%`).                     |
| `mikrotik_detect_traffic_anomalies`   | Utilización Conntrack IPv4/IPv6, top habladores origen/destino (`threshold_packets` / `threshold_pps`) e indicadores SYN/UDP flood.                        |
| `mikrotik_inspect_isp_services`       | Subsistemas ISP/Enterprise (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).                                   |
| `mikrotik_get_router_logs`            | Entradas de log filtradas por severidad, tópico y texto con saneamiento de secretos.                                                                       |
| `mikrotik_run_cis_audit`              | Benchmark CIS RouterOS v7 canónico de 36 directivas (`base`, `isp`, `corp` o `all`), estrictamente fail-closed.                                            |
| `mikrotik_check_fleet_cves`           | Correlación de versiones de flota contra NIST NVD v2.0 + 5 CVEs RouterOS v7 verificados offline (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`).                     |
| `mikrotik_router_triage_snapshot`     | Instantánea rápida NOC de una sola llamada (salud, logs críticos, drops L1, estado routing y alertas sintetizadas).                                        |
| `mikrotik_diff_config`                | Snapshot declarativo REST (`source="rest_snapshot"` por defecto) y diff contra golden baseline (`source="export_file"` bajo doble candado).                |
| `mikrotik_search_docs`                | Búsqueda sobre documentación oficial MikroTik RouterOS v7 (`manual.mikrotik.com`, lista blanca SSRF).                                                      |
| `mikrotik_get_doc_topic`              | Recuperación y limpieza HTML de páginas oficiales de documentación MikroTik (`manual.mikrotik.com`).                                                       |

### Tools de Mutación y Planificación Opt-In Fail-Closed (4 Tools)

Exigen **ambos** candados: `MIKROTIK_ENABLE_MUTATIONS=true` (sin `--read-only`) **y** `allow_writes: true` por router en el inventario.

| Tool                               | Propósito                                                                                                                                           |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_plan_network_change`     | Crea una propuesta efímera de un solo uso (`proposal_id` + `confirmation_code`, TTL 5 min / 300s) con vista previa del script de rollback RouterOS. |
| `mikrotik_apply_planned_change`    | Ejecuta la propuesta dentro de Safe Mode 60s determinista (soporta `dry_run: true` sin consumir propuesta y verificación/reversión automática).     |
| `mikrotik_reconnect_pppoe_session` | Vista previa y reconexión dirigida de un suscriptor PPPoE activo (`pppoe_username`, `reason`, `confirm: true` explícito para desconectar).          |
| `mikrotik_plan_poe_aware_upgrade`  | Plan de actualización por oleadas DAG inverso (hojas PoE primero, switches PoE/core al final); pasivo por defecto (`check_for_updates: false`).     |

---

## Prompts SOP (10) y Resources (3)

- **Prompts:** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_safe_change_plan_and_safemode`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`.
- **Resources:** `mikrotik://skill/noc-operator`, `mikrotik://fleet/inventory`, `mikrotik://fleet/topology/l2`.

---

## Transporte Streamable HTTP Stateless (`POST /mcp`)

```bash
export MCP_HTTP_BEARER_TOKEN="$(openssl rand -hex 32)"   # Obligatorio, >= 32 caracteres
export MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,10.255.0.0/24"
export MCP_HTTP_HOST="127.0.0.1"                         # Loopback por defecto
export MCP_HTTP_TRUST_PROXY="false"                      # Activar solo detrás de proxy inverso confiable
export MCP_HTTP_TRUSTED_PROXY_HOPS="1"                   # Hops derechos confiables en XFF (1..10)
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

El modo HTTP evalúa listas CIDR IPv4/IPv6 (incluyendo IPv4 embebido como `::ffff:127.0.0.1` y `64:ff9b::192.0.2.1`) **antes** de exponer rutas o métodos, resuelve el hop derecho confiable de `X-Forwarded-For` según `MCP_HTTP_TRUSTED_PROXY_HOPS`, valida tokens Bearer en tiempo constante (`crypto.timingSafeEqual`), rechaza `Content-Type` no JSON con `415 Unsupported Media Type`, emite cabeceras RFC/OWASP (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate: Bearer`, `Retry-After`), aplica rate limiting atómico por lote (`60` lecturas/min, `15` mutaciones/min), limita cuerpos a `1 MiB` (`413` + `Connection: close`) y escribe auditoría NDJSON `0600` protegida contra symlinks con rotación `.1`.

---

## Referencia CLI (8 Subcomandos)

| Comando                                                                                     | Descripción                                                                                                      |
| ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `mcp-mikrotik-rest serve [--transport stdio\|http] [--port 3000] [--read-only] [--stdio]`   | Arranca el servidor MCP sobre `stdio` o Streamable HTTP stateless.                                               |
| `mcp-mikrotik-rest doctor [--offline] [--json]`                                             | Valida inventario, permisos `0600`, HTTPS/TOFU, RouterOS `>= 7.13`, cachés `npx` obsoletos y drift de IDE/skill. |
| `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`                              | Crea una plantilla `0600` YAML o JSON de inventario de flota.                                                    |
| `mcp-mikrotik-rest install-skill [--target auto\|...] [--dry-run] [--json]`                 | Instala idempotentemente `SKILL.md` embebido con sello de versión.                                               |
| `mcp-mikrotik-rest mcp-config [--client <name\|auto\|all>] [--print\|--install]`            | Imprime o instala quirúrgicamente la configuración MCP en 22 clientes (alias `print-config`).                    |
| `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]` | Purga cachés `~/.npm/_npx` antiguos y resincroniza skills instaladas.                                            |
| `mcp-mikrotik-rest uninstall [--scope global\|workspace\|all] [--client <name\|all>]`       | Elimina entradas MCP y skills instaladas (jamás borra inventarios de routers).                                   |
| `mcp-mikrotik-rest completion <bash\|zsh\|fish>`                                            | Genera scripts dinámicos de autocompletado para shell.                                                           |

---

## Documentación Detallada (English & Español)

| Guía                                                   | English                                                                                                                                                                                   | Español                                                                                                                                                                                               |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resumen e Inicio Rápido                                | [README.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md)                                                                                                   | [README.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md)                                                                                                         |
| Referencia Completa de 25 Tools, 10 SOPs y 3 Resources | [docs/TOOLS_REFERENCE.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.md)                                                                       | [docs/TOOLS_REFERENCE.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.es.md)                                                                             |
| Configuración RouterOS v7, TLS/TOFU y 22 IDEs          | [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)                                                                         | [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)                                                                               |
| Seguridad Zero-Trust, 36 Reglas CIS y Safe Mode 60s    | [docs/SAFE_MODE_AND_SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.md)                                                         | [docs/SAFE_MODE_AND_SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.es.md)                                                               |
| Pruebas en Vivo con CHRs y Guía de Publicación npmjs   | [docs/LIVE_CHR_TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.md)                                                                     | [docs/LIVE_CHR_TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.es.md)                                                                           |
| Política de Seguridad                                  | [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)                                                                                               | [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)                                                                                                     |
| Pruebas y Certificación QA-11X Enterprise (13 Capas)   | [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md)                                                                                                 | [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md)                                                                                                       |
| Historial de Cambios y Hoja de Ruta                    | [CHANGELOG.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.md) / [ROADMAP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.md) | [CHANGELOG.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.es.md) / [ROADMAP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.es.md) |

---

## Desarrollo y Certificación QA-11X Enterprise

Las 13 capas QA-11X Enterprise — tipado, ESLint (`CC <= 5`), Prettier, Vitest (`101` pruebas, `>= 95%`), Stryker ampliado (`14` módulos, `80.11%` MSI), ShellCheck + BATS (`10/10`), Karate 2.1.4 BDD (`6/6`), Carga/Estrés, DAST Activo OWASP, Chaos, Dockerfile producción `UID 10001` `--read-only`, Trivy IaC/secretos, FINOS CALM, DAG AST Graphify y `30/30` escenarios CHR en vivo (incluyendo auto-rollback natural real de 30s) — se ejecutan dentro de contenedores Docker efímeros no-root (Regla Cero). Consulta [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md) y [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md).

```bash
make qa-all        # Offline: lint, format, unit (>=95%), BATS, Karate BDD, perf, DAST, chaos, pack, gobernanza
make qa-docker     # Build Dockerfile producción + smoke test UID 10001 --read-only
make qa-mutation   # Stryker offline en 14 módulos críticos (MSI >= 80%)
make qa-security   # pnpm audit --prod + Trivy IaC/secretos/CVE
make certify       # Pipeline completo de certificación Enterprise QA-11X
make smoke-npm     # Smoke test limpio con npx directo contra registry.npmjs.org
```

## Licencia

MIT — consulta [LICENSE](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE).
