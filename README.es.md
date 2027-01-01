# `@sinfallas/mcp-mikrotik-rest`

> **Idiomas:** [English](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md) | **Español** · **Sitio Web:** [mcp-mikrotik-rest.tecnoconsultores.net](https://mcp-mikrotik-rest.tecnoconsultores.net/es/)

Servidor **Model Context Protocol (MCP `2025-03-26` + extensiones `2026`)** autónomo y **Zero-Trust** para flotas **MikroTik RouterOS v7.13+** sobre la API REST HTTPS nativa (`/rest/*`) — **cero SSH**, **cero Telnet**, **cero bases de datos ni cachés externos**.

Diseñado para equipos NOC de ISP, WISP, Carrier, Enterprise y SecOps que operan con Claude Code, Claude Desktop, Cursor, Antigravity, Gemini CLI, Windsurf, VS Code Copilot, OpenAI Codex, Hermes Agent y 21 clientes MCP.

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE)
[![Node.js >=20.19.0](https://img.shields.io/badge/Node.js-%3E%3D20.19.0-green.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/package.json)
[![RouterOS >=7.13](https://img.shields.io/badge/RouterOS-%3E%3D7.13-orange.svg)](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)

[![MikroTik RouterOS v7 REST MCP server](https://mcprush.com/badge/mikrotik-routeros-v7-rest-mcp/card.svg)](https://mcprush.com/to/mikrotik-routeros-v7-rest-mcp?ref=badge)

---

## Capacidades Principales

- **30 Tools MCP** (26 solo-lectura por defecto + 4 mutaciones opt-in fail-closed) con **`outputSchema`** JSON Schema estricto + **`outputValidator`** en tiempo de ejecución, `annotations` MCP explícitas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), salida dual `content` + `structuredContent`, orquestación de oleadas de mantenimiento (`mikrotik_plan_maintenance_waves`) y 5 perfiles de herramientas (`MIKROTIK_TOOLSET_PROFILE`: `full`, `noc-l1`, `isp-bras`, `core-routing`, `secops-audit`).
- **9 Prompts SOP Solo-Lectura / 10 Lectura-Escritura** (`sop_*`) con saneamiento NFKC y eliminación de caracteres de control (`sop_safe_change_plan_and_safemode` expuesto únicamente con mutaciones autorizadas).
- **5 Resources Solo-Lectura / 6 Lectura-Escritura `mikrotik://`**: manual operativo embebido `< 20 KB` (`mikrotik://skill/noc-operator`), inventario pasivo (`mikrotik://fleet/inventory`), topología L2/PoE (`mikrotik://fleet/topology/l2`), 2 widgets HTML/SVG WCAG 2.1 AA con CSP SHA-256 anti-XSS (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) y `mikrotik://mutation/blueprints` opt-in.
- **Safe Mode 60s Multi-Paso (`1..10` Ops), 9 Blueprints Tipados y Auto-Remediación CIS**: sincronizado con `/rest/system/clock`, envuelve cada undo LIFO en `:do { ... } on-error={}` + `/system/scheduler remove`, restaura tablas ordenadas con multi-DELETE ascendente e `:if` anidado `place-before=*NEXT_ID`, ejecuta compensación activa REST LIFO ante HTTP `4xx`, soporta `AbortSignal`, detección `SAFE_MODE_ALREADY_REVERTED`, sonda `verify_ping_target`, pre-vuelo `/rest/console/inspect`, `MIKROTIK_APPROVAL_MODE` y `mikrotik_plan_cis_remediation` con scope dual (incluyendo `remote_syslog_siem`).
- **Benchmark CIS de 36 Directivas, Ciclo de Vida TLS `/certificate` e Inspector Moderno v7**: estrictamente **fail-closed** (`FAIL_CLOSED` en HTTP `403`, exención CHR en `CIS-1.13`, paridad de reglas firewall IPv6 en `CIS-1.16` y `CIS-3.10`), alertas de expiración TLS sin claves privadas en `mikrotik_get_router_health` y `doctor`, y 9 dominios en `mikrotik_inspect_modern_v7` (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`, `doh`, `vrf`, `ipv6_nd`).
- **Inteligencia CVE NIST NVD v2.0 y Exportación Local SARIF 2.1.0 / RoSGrid**: consultas paginadas `cpeName` + 5 CVEs RouterOS v7 verificados offline, más `mikrotik_export_compliance_sarif` y subcomando CLI `export-compliance` escribiendo reportes locales `0600` con digest SHA-256 y cero push externo.
- **Diff de Configuración Firmado (`mikrotik_diff_config`)**: snapshot declarativo puro REST por defecto (preservando orden firewall y filtrando contadores volátiles), verificación `.sha256` / `expected_baseline_sha256` + firma detached **Ed25519** `<baseline>.sig` (`MIKROTIK_BASELINE_PUBKEY_PATH`), captura local `0600` (`save_golden_snapshot`) y `source="export_file"` bajo doble candado.
- **Seguridad Zero-Trust, RBAC/JWT/JWKS Multi-Operador, mTLS y Resiliencia**: aislamiento `password_env` / `token_env` (`MIKROTIK_ALLOW_SYMLINKS` desacoplado de `MIKROTIK_SKIP_PERMS_CHECK`), HTTPS-only TLS 1.2+ con pinning TOFU SHA-256 y autenticación mutua mTLS nativa con certificados de cliente (`MIKROTIK_TLS_CLIENT_CERT_FILE` / `MIKROTIK_TLS_CLIENT_KEY_FILE`), `RouterCircuitBreaker` por router (`CLOSED -> OPEN -> HALF_OPEN`), guardia solo-lectura de 5 barreras (**41 rutas**, **44 verbos + 12 prefijos**, **13 tablas anti-OOM** incluyendo `ipv6/firewall/connection` e `ipv6/firewall/address-list`, filtros obligatorios en `ip/route`/`ipv6/route`/`routing/route`/`ip/firewall/connection`/`ipv6/firewall/connection`, paginación compacta `offset`), redacción recursiva de **27 subcadenas + 5 tokens acotados** (`camelCase`/`cak`/`cookie`/`set_cookie`/`pass`/`passwd`/Buffer/PEM/Cookie), guardia SSRF con agente DNS fijado (`src/security/ipCidr.ts`, corte air-gap `MIKROTIK_OFFLINE`), Streamable HTTP endurecido (`POST /mcp` + `GET`/`HEAD /healthz` local, listas blancas Origin/Host/proxy fail-closed, RBAC `0600` con consistencia rol-scope en los 4 roles, JWT local `ES256`/`RS256` y rotación dinámica externa OIDC/JWKS vía `MCP_HTTP_JWT_JWKS_URL` con `iss`/`aud`/`mikrotik:*`/`mcp_role` obligatorios, RFC 9728 `/.well-known/oauth-protected-resource`) y OTLP opt-in cero-secretos (`MCP_OTLP_ENDPOINT`, **21** atributos + W3C `traceparent`).
- **CLI de Ciclo de Vida Completo (9 subcomandos)**: `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config` (`print-config`), `upgrade`, `uninstall`, `completion` (`bash|zsh|fish`) y `export-compliance`.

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

> **Invariante de seguridad:** los campos `password` en texto plano dentro del archivo de inventario y los **13** flags CLI de secretos (`--password`, `--passwd`, `--pass`, `--pwd`, `--token`, `--bearer`, `--bearer-token`, `--http-bearer-token`, `--auth`, `--secret`, `--api-key`, `--apikey`, `--nvd-api-key`) son **rechazados de inmediato** al arrancar (código de salida `2`).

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

- **Confirmación bifásica y `elicitation` adaptable:** Toda escritura exige `mikrotik_plan_network_change` (clásico, multi-paso `1..10` ops o 9 blueprints tipados incluyendo `remote_syslog_siem`) o `mikrotik_plan_cis_remediation` (`proposal_id` + `confirmation_code` de un solo uso válido 5 min + pre-vuelo `/rest/console/inspect` + vista previa de rollback LIFO) antes de `mikrotik_apply_planned_change`. Con `MIKROTIK_APPROVAL_MODE=auto` (defecto), los clientes `stdio` con `capabilities.elicitation` muestran formulario humano en UI; HTTP stateless (`POST /mcp`) degrada limpiamente a `confirmation_code` sin bloquearse.
- **Rollback automático multi-paso LIFO en 60s:** Antes de aplicar, el servidor programa un `/system/scheduler` según `/system/clock + 60s` envolviendo cada undo en `:do { ... } on-error={}` (preservando orden en tablas firewall vía `place-before=*NEXT_ID`) y verificando opcionalmente `/rest/ping` (`verify_ping_target`) antes de desarmar.
- **24 rutas destructivas bloqueadas permanentemente y defensa de atributos script:** Incluso con `mcp-rw` + Doble Candado activos (mantén las cuentas solo-lectura `mcp-cis` estrictamente segregadas de `mcp-rw` por el alcance de `write+policy`), el MCP bloquea siempre **24** menús destructivos (`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/console`, `system/clock`, `system/routerboard/settings`, `file`, `console`, `import`, `system/script`, `system/scheduler`, `snmp/community`, `container`, `container/envs`, `ip/ipsec/key`, `tool/fetch`, `tool/e-mail`, `tool/sms`) y todos los **14+** atributos de payload de script (`on-*`, `*-script`).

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

### Distribución Nativa Multi-Ecosistema

- **Official MCP Registry (Paquete Exclusivo `npmjs`)**: `server.json` (`io.github.tecno-consultores/mcp-mikrotik-rest`) publicando el paquete `npm` (`stdio`) firmado (`@sinfallas/mcp-mikrotik-rest`)
- **Contenedor Local de Compilación Propia (`UID 10001`, `--read-only`)**: compila localmente con `docker build -t mcp-mikrotik-rest:local .` (no se publica imagen pública en GHCR ni Docker Hub)
- **Plugin / Marketplace Claude Code**: `.claude-plugin/plugin.json` y `.claude-plugin/marketplace.json`
- **Extensión Gemini CLI**: `gemini-extension.json` y `GEMINI_EXTENSION.es.md`
- **Autocompletado de Shell**: `mcp-mikrotik-rest completion bash|zsh|fish`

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

## Catálogo de Tools MCP (29 Tools — Todas con `outputSchema` y `annotations`)

### Telemetría, Esquemas, RouterOS Moderno v7, Routing, Seguridad y Cumplimiento (25 Tools)

| Tool                                  | Propósito                                                                                                                                                                                                           |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_list_routers`               | Lista metadatos visibles por RBAC, sondeo opcional de conectividad y estado `circuit_breaker` por router (cero secretos).                                                                                           |
| `mikrotik_get_router_health`          | CPU, RAM, uptime, modelo, versión RouterOS, firmware RouterBOARD, sensores y resumen de expiración TLS `/certificate` sin claves privadas.                                                                          |
| `mikrotik_check_sfp_optical_ddm`      | Óptica SFP/SFP+/QSFP DOM/DDM (Rx/Tx multilane, temperatura, bias, alarmas, cobre/DAC vs `NO_SIGNAL`).                                                                                                               |
| `mikrotik_inspect_interfaces_and_l1`  | Contadores Ethernet L1/L2 (flags, velocidad degradada, MTU/L2MTU, link-downs, RX FCS/CRC, errores/drops) y muestreo acotado de tráfico.                                                                             |
| `mikrotik_get_l2_topology`            | Grafo consolidado MNDP/LLDP/PoE (`/interface/ethernet/poe/monitor`) en uno o varios routers con detección de ciclos y aislamiento ante caídas.                                                                      |
| `mikrotik_plan_poe_aware_upgrade`     | Plan solo-lectura de actualización por oleadas DAG inverso (hojas PoE primero, switches PoE/core al final; promueve `unknown_poe_load_parents` a la oleada final).                                                  |
| `mikrotik_query_readonly`             | Consulta REST genérica protegida (`GET` / `POST .../print` + singletons) con `.proplist`, `.query`, `offset`, `compact: true`, `proplist_hint` y 5 barreras (41 rutas, 44 verbos, 12 prefijos, 13 tablas anti-OOM). |
| `mikrotik_inspect_menu_schema`        | Descubrimiento dual de esquemas `/rest/console/inspect` (`syntax` \| `child`) cacheado por `(routeros_version, menu_path)` con fallback offline `7.13..7.25+`.                                                      |
| `mikrotik_inspect_modern_v7`          | Inspección de 6 dominios RouterOS v7 (`certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers` sin `/container/envs`, `netwatch_v7`, `bgp_evpn_rpki`).                                                          |
| `mikrotik_inspect_routing_bgp_ospf`   | Sesiones/conexiones BGP (redactando `tcp-md5-key`) y vecinos/instancias OSPF consultados en paralelo.                                                                                                               |
| `mikrotik_query_bgp_looking_glass`    | Búsqueda exacta de prefijos IPv4/IPv6 sobre `/routing/route` RIB/FIB preservando comunidades BGP (`bgp-communities`, `communities`, `ext/large`).                                                                   |
| `mikrotik_inspect_routing_deep`       | Sesiones BFD, conexiones BGP, filtros v7, rutas inactivas IPv4/IPv6, MPLS/LDP/VPLS, RADIUS saneado y caché DNS pasivo.                                                                                              |
| `mikrotik_run_live_diagnostic`        | `ping` acotado (1..5 paquetes) o `traceroute` (1..30 saltos) con resumen RTT/pérdida y validación estricta `ip_version` (`ipv4`/`ipv6`).                                                                            |
| `mikrotik_run_360_diagnostics`        | Diagnóstico compuesto: pings multi-MTU DF (64/512/1500B trama IPv4), logs correlacionados y Torch acotado sobre egress dinámico (degradación sin `sniff`).                                                          |
| `mikrotik_profile_router_performance` | Profiler CPU (`/tool/profile` protegido si CPU `>= 95%`), estado FastPath/FastTrack/L3HW switch offload y alertas monocore (`>= 90%`).                                                                              |
| `mikrotik_detect_traffic_anomalies`   | Utilización Conntrack IPv4/IPv6, top habladores origen/destino (`threshold_packets` / `threshold_pps`) e indicadores SYN/UDP flood.                                                                                 |
| `mikrotik_inspect_isp_services`       | Subsistemas ISP/Enterprise (`ppp_bras`, `ipam_pools`, `qos_queues`, `switching_rogue_dhcp`, `sdwan_tunnels`, `wifi_rf`).                                                                                            |
| `mikrotik_get_router_logs`            | Entradas de log filtradas por severidad, tópico y texto con saneamiento de secretos.                                                                                                                                |
| `mikrotik_run_cis_audit`              | Benchmark CIS RouterOS v7 canónico de 36 directivas (`base`, `isp`, `corp` o `all`), estrictamente fail-closed.                                                                                                     |
| `mikrotik_check_fleet_cves`           | Correlación de versiones de flota contra NIST NVD v2.0 + 5 CVEs RouterOS v7 verificados offline (CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`).                                                                              |
| `mikrotik_export_compliance_sarif`    | Exportación local `0600` de cumplimiento de flota (CIS + CVE NVD + TLS `/certificate`) en **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** (cero push externo).                                                   |
| `mikrotik_router_triage_snapshot`     | Instantánea rápida NOC de una sola llamada (salud, logs críticos, drops L1, estado routing y alertas sintetizadas).                                                                                                 |
| `mikrotik_diff_config`                | Snapshot declarativo REST y diff firmado (`SHA-256` + **Ed25519** `<baseline>.sig`, captura local `0600` `save_golden_snapshot`, `export_file` bajo doble candado).                                                 |
| `mikrotik_search_docs`                | Búsqueda sobre documentación oficial MikroTik RouterOS v7 (`manual.mikrotik.com`, lista blanca SSRF).                                                                                                               |
| `mikrotik_get_doc_topic`              | Recuperación y limpieza HTML de páginas oficiales de documentación MikroTik (`manual.mikrotik.com`).                                                                                                                |

### Tools de Mutación Opt-In Fail-Closed (4 Tools)

Exigen **ambos** candados: `MIKROTIK_ENABLE_MUTATIONS=true` (sin `--read-only`) **y** `allow_writes: true` por router en el inventario.

| Tool                               | Propósito                                                                                                                                                                                                             |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mikrotik_plan_network_change`     | Crea una propuesta (`TTL 5 min`) en modo clásico, multi-paso (`1..10` ops LIFO `:do {} on-error={}` + `place-before`) o 9 blueprints tipados (`remote_syslog_siem`, etc.) con pre-vuelo `console/inspect`.            |
| `mikrotik_apply_planned_change`    | Ejecuta Safe Mode 60s simple/multi-paso (`dry_run: true`, compensación activa REST `4xx`, `SAFE_MODE_ALREADY_REVERTED`, sonda `verify_ping_target` y `elicitation` adaptable `MIKROTIK_APPROVAL_MODE`).               |
| `mikrotik_plan_cis_remediation`    | Compila controles CIS fallidos en propuestas Safe Mode multi-paso adaptadas a versión (`7.13–7.23` vs `>= 7.24`, exige `mikrotik:audit` + `mikrotik:mutate`), separando menús protegidos en `manual_only_directives`. |
| `mikrotik_reconnect_pppoe_session` | Vista previa y reconexión dirigida de un suscriptor PPPoE activo (`pppoe_username`, `reason`, `confirm: true` explícito para desconectar).                                                                            |

---

## Prompts SOP (9 RO / 10 RW) y Resources (5 RO / 6 RW)

- **Prompts:** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`, más opt-in `sop_safe_change_plan_and_safemode` (solo RW).
- **Resources:** `mikrotik://skill/noc-operator`, `mikrotik://fleet/inventory`, `mikrotik://fleet/topology/l2`, `mikrotik://ui/topology-l2` (widget WCAG 2.1 AA con CSP SHA-256), `mikrotik://ui/cis-scorecard` (widget WCAG 2.1 AA con CSP SHA-256), más opt-in `mikrotik://mutation/blueprints` (solo RW).

---

## Transporte Streamable HTTP Stateless (`POST /mcp`), RBAC, JWT Local y OTLP

```bash
# Opción A: Bearer heredado mono-operador (>= 32 caracteres)
export MCP_HTTP_BEARER_TOKEN="$(openssl rand -hex 32)"
# Opción B: RBAC multi-operador en archivo 0600 YAML/JSON (solo referencias token_env)
export MCP_HTTP_SCOPED_TOKENS_FILE="$HOME/.config/mcp-mikrotik-rest/http-rbac.yaml"
# Opción C: Verificación JWT local ES256/RS256 PEM (anti-confusión de algoritmos)
export MCP_HTTP_JWT_PUBKEY_PATH="$HOME/.config/mcp-mikrotik-rest/jwt-pub.pem"
export MCP_HTTP_JWT_ISSUER="https://idp.example.net"
export MCP_HTTP_JWT_AUDIENCE="mcp-mikrotik-rest"

# Red, políticas, líneas base firmadas y telemetría OTLP cero-secretos opcional
export MCP_HTTP_ALLOWED_CIDRS="127.0.0.1/32,10.255.0.0/24"
export MCP_HTTP_HOST="127.0.0.1"                         # Loopback por defecto (no-loopback exige PUBLIC_URL o ALLOWED_HOSTS)
export MCP_HTTP_TRUST_PROXY="false"                      # Activar solo detrás de proxy inverso confiable (exige TRUSTED_PROXY_CIDRS)
export MCP_HTTP_TRUSTED_PROXY_CIDRS="127.0.0.1/32"       # Obligatorio cuando MCP_HTTP_TRUST_PROXY=true
export MCP_HTTP_TRUSTED_PROXY_HOPS="1"                   # Hops derechos confiables en XFF (1..10)
export MCP_HTTP_PUBLIC_URL="https://mcp.example.net"     # Origen externo canónico para metadatos RFC 9728 y guardia Host
export MCP_HTTP_ALLOWED_HOSTS="mcp.example.net"          # Lista blanca explícita de cabecera Host (alternativa a MCP_HTTP_PUBLIC_URL)
export MCP_HTTP_REQUEST_TIMEOUT_MS="60000"               # Timeout por solicitud 504 (100..300000 ms)
export MCP_HTTP_AUDIT_LOG_PATH="/var/log/mcp-mikrotik/audit.ndjson"
export MCP_HTTP_AUDIT_MAX_BYTES="10485760"               # Umbral de rotación del log (>= 1024 bytes)
export MIKROTIK_OFFLINE="false"                          # true/1 corta todas las llamadas HTTPS externas (NVD/docs/npmjs)
export LOG_LEVEL="info"                                  # error | warn | info | debug
export MIKROTIK_TOOLSET_PROFILE="full"                   # full | noc-l1 | isp-bras | core-routing | secops-audit
export MIKROTIK_APPROVAL_MODE="auto"                     # auto | elicitation-required | code-only
export MIKROTIK_BASELINE_PUBKEY_PATH="$HOME/.config/mcp-mikrotik-rest/baseline-ed25519.pub.pem"
export MCP_OTLP_ENDPOINT="http://127.0.0.1:4318/v1/traces"
export MCP_OTLP_HEADERS="x-tenant=noc"                   # Cabeceras OTLP k=v separadas por coma

npx -y @sinfallas/mcp-mikrotik-rest serve --transport http --port 3000
```

También puede construirse localmente como contenedor **no-root `UID 10001`** (`docker build -t mcp-mikrotik-rest:local .`, sin imagen pública en GHCR/Docker Hub; la distribución oficial es exclusivamente el paquete `npm` en `npmjs.org` y `server.json`). El modo HTTP expone además `GET`/`HEAD /healthz` (`200 {"status":"ok"}`, restringido a `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` con su rate limiter dedicado que responde `429 Retry-After`, excluido de auditoría y trazas OTLP), evalúa listas CIDR IPv4/IPv6 vía `src/security/ipCidr.ts` **antes** de exponer rutas o métodos, exige `MCP_HTTP_TRUSTED_PROXY_CIDRS` con `MCP_HTTP_TRUST_PROXY=true` y `MCP_HTTP_PUBLIC_URL`/`MCP_HTTP_ALLOWED_HOSTS` en bind no-loopback o tras proxy, soporta RBAC `0600` (`viewer` | `operator` | `secops` | `admin`, `allowed_tags`/`allowed_roles`), verificación local JWT `ES256`/`RS256` (exigiendo `iss`/`aud`, scopes `mikrotik:*` explícitos y `mcp_role`/`mikrotik_role`, rechazando `alg: "none"` y `HS*`, exponiendo URLs absolutas RFC 9728 en `GET /.well-known/oauth-protected-resource`) y Bearer heredado, rechaza `Content-Type` no JSON con `415`, emite cabeceras RFC/OWASP, aplica rate limiting compuesto pre/post-auth normalizado a `/64` en IPv6 (`60` lecturas/min, `15` mutaciones/min), limita cuerpos (incluyendo chunked) a `1 MiB` (`413` + `Connection: close`), aplica protección Slowloris + timeout `504` y escribe auditoría NDJSON append-only `0600` con atribución `principal_id` y rotación `.1`.

---

## Referencia CLI (9 Subcomandos)

| Comando                                                                                                | Descripción                                                                                                            |
| ------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `mcp-mikrotik-rest serve [--transport stdio\|http] [--port 3000] [--read-only] [--stdio]`              | Arranca el servidor MCP sobre `stdio` o Streamable HTTP stateless.                                                     |
| `mcp-mikrotik-rest doctor [--offline] [--strict] [--json]`                                             | Valida inventario, `0600`, HTTPS/TOFU, RouterOS `>= 7.13`, expiración TLS `/certificate`, cachés y drift IDE.          |
| `mcp-mikrotik-rest init-inventory [--output <file>] [--force]`                                         | Crea una plantilla `0600` YAML o JSON de inventario de flota.                                                          |
| `mcp-mikrotik-rest install-skill [--target auto\|...] [--dry-run] [--json]`                            | Instala idempotentemente `SKILL.md` embebido (`< 20 KB`) con sello de versión y guardia Levenshtein.                   |
| `mcp-mikrotik-rest mcp-config [--client <name\|auto\|all>] [--print\|--install]`                       | Imprime o instala quirúrgicamente configuración compatible con JSONC en 21 clientes (`print-config`, respaldo `.bak`). |
| `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]`            | Actualiza desde npmjs, purga cachés `~/.npm/_npx` antiguos y resincroniza skills instaladas.                           |
| `mcp-mikrotik-rest uninstall [--scope global\|workspace\|all] [--client <name\|all>]`                  | Elimina entradas MCP (compatible con JSONC, respaldo `.bak`) y skills instaladas (jamás borra inventarios).            |
| `mcp-mikrotik-rest completion <bash\|zsh\|fish>`                                                       | Genera scripts dinámicos de autocompletado acotados por subcomando.                                                    |
| `mcp-mikrotik-rest export-compliance --format sarif\|rosgrid-bundle --output <archivo> [--online-cve]` | Exporta reporte local `0600` **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** con digest SHA-256 (cero push).        |

---

## Documentación Detallada (English & Español)

| Guía                                                           | English                                                                                                                                                                                   | Español                                                                                                                                                                                               |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resumen e Inicio Rápido                                        | [README.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.md)                                                                                                   | [README.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/README.es.md)                                                                                                         |
| Referencia Completa de 29 Tools, 9 Blueprints, 5 Perfiles y UI | [docs/TOOLS_REFERENCE.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.md)                                                                       | [docs/TOOLS_REFERENCE.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/TOOLS_REFERENCE.es.md)                                                                             |
| Configuración RouterOS v7, TLS/TOFU y 21 IDEs                  | [docs/ROUTEROS_SETUP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.md)                                                                         | [docs/ROUTEROS_SETUP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/ROUTEROS_SETUP.es.md)                                                                               |
| Seguridad Zero-Trust, RBAC/JWT, 36 CIS y Safe Mode Multi-Paso  | [docs/SAFE_MODE_AND_SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.md)                                                         | [docs/SAFE_MODE_AND_SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/SAFE_MODE_AND_SECURITY.es.md)                                                               |
| Pruebas en Vivo con CHRs (Escenarios 1–38) y Publicación       | [docs/LIVE_CHR_TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.md)                                                                     | [docs/LIVE_CHR_TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/LIVE_CHR_TESTING.es.md)                                                                           |
| Política de Seguridad                                          | [SECURITY.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.md)                                                                                               | [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md)                                                                                                     |
| Pruebas y Certificación QA-11X Enterprise (13 Capas)           | [TESTING.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.md)                                                                                                 | [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md)                                                                                                       |
| Historial de Cambios y Hoja de Ruta                            | [CHANGELOG.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.md) / [ROADMAP.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.md) | [CHANGELOG.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/CHANGELOG.es.md) / [ROADMAP.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/ROADMAP.es.md) |
| ADR-0001: Arquitectura REST-Only Cero SSH                      | [docs/adr/0001-rest-only-zero-ssh-architecture.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0001-rest-only-zero-ssh-architecture.md)                     | Solo inglés                                                                                                                                                                                           |
| ADR-0002: Rollback Safe Mode 60s vía Scheduler                 | [docs/adr/0002-safemode-scheduler-rollback.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0002-safemode-scheduler-rollback.md)                             | Solo inglés                                                                                                                                                                                           |
| ADR-0003: Diff de Configuración Dual-Mode                      | [docs/adr/0003-dual-mode-config-diff.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/docs/adr/0003-dual-mode-config-diff.md)                                         | Solo inglés                                                                                                                                                                                           |

---

## Desarrollo y Certificación QA-11X Enterprise

Las 13 capas QA-11X Enterprise — tipado, ESLint (`CC <= 5`), Prettier, Vitest (`perFile >= 95%` en las 4 métricas sobre **76** archivos `src/`, `>= 95%` / `99.81%` funciones), Stryker en todo el repositorio (**75** archivos `src/` mutados, `MSI >= 80%`, sin mutadores excluidos), ShellCheck + BATS (`bash`/`zsh`/`fish`), Playwright Chromium + `axe-core` E2E (`33/33` ejecuciones vivas incl. `iframe sandbox`), Karate 2.1.4 BDD (`15/15`), Carga/Estrés (`100/100`), DAST Activo OWASP (`14/14`) + OWASP ZAP 2.15 bloqueante en CI de PR, Chaos (`5/5`), Dockerfile local `UID 10001` `--read-only` (`/healthz`), Trivy IaC/secretos, SBOM CycloneDX `1.5` offline, FINOS CALM `3.0.0` (7 controles), DAG AST Graphify, CI GitHub Actions fijado por SHA-40 y 38/38 Escenarios CHR automatizados (`--self-test-mock` + laboratorio EVE-NG vivo) — se ejecutan dentro de contenedores Docker efímeros no-root (Regla Cero). Consulta [TESTING.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/TESTING.es.md) y [SECURITY.es.md](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/SECURITY.es.md).

```bash
make qa-all        # Offline: lint, format, unit (perFile >= 95%), qa-ai-evals, BATS, Karate BDD, Playwright E2E, perf, DAST, chaos, qa-docker, qa-sbom, pack, gobernanza
make qa-zap        # Escaneo autenticado OWASP ZAP 2.15 bloqueante + chequeo JSON riskcode >= 2 (también en CI de PR)
make qa-docker     # Build Dockerfile local + smoke test UID 10001 --read-only + HTTP vivo + HEALTHCHECK /healthz
make qa-mutation   # Stryker offline en los 75 archivos src/ mutados (MSI >= 80%)
make qa-security   # pnpm audit --prod + Trivy IaC/secretos/CVE
make qa-sbom       # SBOM CycloneDX 1.5 JSON determinista offline (reports/sbom.cdx.json)
make qa-graph      # Refrescar grafo AST Graphify en Docker offline
make certify       # Pipeline compartido POSIX/Docker de certificación Enterprise QA-11X (bash ./scripts/certify-11x.sh)
make smoke-npm     # Smoke test limpio con npx directo contra registry.npmjs.org
```

## Licencia

MIT — consulta [LICENSE](https://github.com/tecno-consultores/mcp-mikrotik-rest/blob/main/LICENSE).

- **Autor:** Jesus Palencia (`<sinfallas@gmail.com>`)
- **Copyright:** `Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)`
