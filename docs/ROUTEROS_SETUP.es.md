# Configuración de MikroTik RouterOS v7, Pinning TLS/TOFU e Integración con IDEs

> [English](ROUTEROS_SETUP.md) | **Español** · [Volver al README](../README.es.md)

---

## 1. Preparación de la API REST HTTPS en RouterOS v7.13+

### Paso 0: Prerrequisitos y Reloj del Router

En tu **estación de trabajo** (Linux/macOS):

```bash
node -v        # Requiere Node.js >= 20.19.0
openssl version
# Consulta tu IP de gestión (reemplaza 10.255.0.10/32 abajo por esta IP):
hostname -I | awk '{print $1}'   # macOS: ipconfig getifaddr en0
```

En **cada equipo RouterOS v7.13+** (WinBox/Terminal), valida el reloj para que los certificados generados tengan vigencia válida:

```routeros
/system/clock/print
# Si el reloj está desfasado:
/system/ntp/client/set enabled=yes servers=pool.ntp.org
```

### Paso 1: Generar o Importar un Certificado TLS

Omite este paso solo si el router ya dispone de un certificado TLS firmado (reemplaza `10.255.0.1` por la IP de cada router):

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca

# Espera ~5 segundos y confirma que ambos aparezcan firmados/confiables antes del Paso 2:
/certificate/print
```

### Paso 2: Habilitar `www-ssl`, Permitir TCP 443 en Firewall y Deshabilitar Texto Plano

Ejecuta **únicamente** el bloque correspondiente a tu `/system/resource/print` (`address=` y `available-from=` son mutuamente excluyentes según versión):

En **RouterOS 7.13 – 7.23** (`address`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

En **RouterOS >= 7.24** (`available-from`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
/ip/firewall/filter/add chain=input protocol=tcp dst-port=443 src-address=10.255.0.10/32 action=accept place-before=0 comment="Allow MCP HTTPS REST"
```

### Paso 3: Crear Usuarios RouterOS de Mínimo Privilegio (sin `sensitive` ni `reboot`)

```routeros
# Perfil A — Diagnóstico NOC Solo-Lectura estricto (mínimo)
/user/group/add name=mcp-ro policy=rest-api,api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CAMBIAR_CLAVE_RO"

# Perfil B — Solo-Lectura Extendido + Auditoría CIS completa de 36 directivas (recomendado por defecto; añade 'policy' SIN 'write' para leer /user)
/user/group/add name=mcp-cis policy=rest-api,api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CAMBIAR_CLAVE_CIS"

# Perfil C — Escrituras Opt-In con Safe Mode 60s (SEGREGAR estrictamente: usar SOLO en routers con allow_writes: true)
/user/group/add name=mcp-rw policy=rest-api,api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff,!local,!web,!password
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CAMBIAR_CLAVE_RW"
```

> **Segregación de Seguridad (`mcp-cis` vs `mcp-rw`):** Nunca reutilices credenciales `mcp_rw` en routers de solo lectura. Como RouterOS concede privilegios de políticas y schedulers al combinar `write` + `policy` (necesario para el rollback `/system/scheduler` de Safe Mode), mantén `mcp-cis` (`!write`) en todos los nodos solo-lectura y restringe `mcp-rw` exclusivamente a equipos dedicados con `allow_writes: true` y ACL `address=` por IP de origen.

> **Por qué `policy=rest-api,api,...` es obligatorio:** la API REST de RouterOS v7 se apoya internamente en la capa de permisos `api`. Omitir `api` hace que RouterOS rechace **toda** petición REST con `HTTP 500 std failure: not allowed (9)`. Al mantener `/ip/service/disable api` (Paso 2), el puerto binario TCP `8728` sigue completamente cerrado.

### Paso 4: Verificación Previa de REST HTTPS con `curl`

Valida directamente desde tu estación antes de tocar el servidor MCP:

```bash
curl -k -sS -u "mcp_cis:CAMBIAR_CLAVE_CIS" https://10.255.0.1/rest/system/identity
# Esperado: {"name":"identidad-de-tu-router"}
```

---

## 2. Obtener Huellas TLS SHA-256 (TOFU Pinning)

Para un solo router (funciona con certificados autofirmados sin usar jamás `NODE_TLS_REJECT_UNAUTHORIZED=0`):

```bash
openssl s_client -connect 10.255.0.1:443 -servername router.example.local </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | cut -d= -f2
```

Para una **flota de 6 routers**, extrae las 6 huellas normalizadas de 64 hex en un solo bucle:

```bash
for ip in 10.255.0.1 10.255.0.2 10.255.0.3 10.255.0.4 10.255.0.5 10.255.0.6; do
  fp=$(openssl s_client -connect "${ip}:443" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  echo "${ip} -> ${fp}"
done
```

Coloca los 64 caracteres hexadecimales (con o sin `:`) en `MIKROTIK_TLS_FINGERPRINT_SHA256` (router único) o por router en `tls_fingerprint_sha256` dentro de `routers.yaml`.

---

## 3. Inventario Multi-Router (`routers.yaml` / `routers.json`)

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

### Ejemplo Completo de Flota de 6 Routers (Roles Mixtos y Solo-Lectura / Escritura Mixta)

Puedes combinar routers de solo lectura (`allow_writes: false`) y routers con escritura autorizada (`allow_writes: true`) en el mismo `~/.config/mcp-mikrotik-rest/routers.yaml` (`chmod 600`):

```yaml
routers:
  - router_id: r1-edge # Slug ^[a-z0-9][a-z0-9_-]{0,63}$
    name: Edge BGP PoP Norte
    host: https://10.255.0.1 # Hostname, IP, [IPv6] o URL https://
    port: 443 # 1..65535 (por defecto 443)
    username: mcp_cis
    password_env: MIKROTIK_PASS_R1 # SOLO nombre de variable de entorno (rechaza 'password' literal)
    role: EDGE_BGP # EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP
    tags: [bgp, pop-norte]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R1'
    # ca_cert_path: "/etc/ssl/private/isp-ca.pem"  # Bundle CA personalizado opcional
    # golden_rsc_path: "r1-edge.rsc"               # Opcional relativo a MIKROTIK_BASELINES_DIR
    allow_writes: false # Por defecto false (doble candado)

  - router_id: r2-core
    name: Core OSPF 01
    host: https://10.255.0.2
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R2
    role: CORE
    tags: [core, ospf]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R2'
    allow_writes: false

  - router_id: r3-bras
    name: BRAS PPPoE 01
    host: https://10.255.0.3
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R3
    role: BRAS
    tags: [bras, pppoe]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R3'
    allow_writes: false

  - router_id: r4-access
    name: Torre Acceso Norte
    host: https://10.255.0.4
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R4
    role: ACCESS
    tags: [access, pop-norte]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R4'
    allow_writes: false

  - router_id: r5-sucursal
    name: Sucursal Lab
    host: https://10.255.0.5
    port: 443
    username: mcp_rw
    password_env: MIKROTIK_PASS_R5
    role: CORP
    tags: [sucursal, lab]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R5'
    allow_writes: true # Autorizado para cambios bifásicos con Safe Mode 60s

  - router_id: r6-capsman
    name: Controlador CAPsMAN WiFi
    host: https://10.255.0.6
    port: 443
    username: mcp_cis
    password_env: MIKROTIK_PASS_R6
    role: CAPSMAN
    tags: [wifi, capsman]
    tls_fingerprint_sha256: 'REEMPLAZAR_64_HEX_FP_R6'
    allow_writes: false
```

Aplica permisos `0600` y valida los 6 routers antes de conectar tu cliente IA:

```bash
chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml
MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml" \
MIKROTIK_PASS_R1="..." MIKROTIK_PASS_R2="..." MIKROTIK_PASS_R3="..." \
MIKROTIK_PASS_R4="..." MIKROTIK_PASS_R5="..." MIKROTIK_PASS_R6="..." \
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

---

## 4. Integración con 21 IDEs y Agentes CLI (Solo Lectura vs. Privilegiado)

Usa `mcp-config` para imprimir o fusionar quirúrgicamente (parseo compatible con JSONC, respaldando los comentarios originales en `.bak` y aplicando permisos `0600`) para Antigravity, Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, OpenAI Codex (TOML), Gemini CLI, Hermes Agent, OpenCode, Zed, Cline, Roo Code, Kilo Code, Amazon Q, JetBrains AI, Devin, Augment, Trae, Continue (YAML) y Goose (YAML):

```bash
# Vista previa de instalación automática en clientes MCP detectados
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install --dry-run

# O apunta directamente a un IDE (antigravity, cursor, claude-desktop, vscode, gemini-cli)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client antigravity --install

# Instalar la Skill operativa embebida (SKILL.md) con sello de versión
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

### Rutas del Archivo MCP según tu Cliente IA

| Cliente IA         | Ruta por Defecto del Archivo de Configuración MCP                                                                                              |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| **Antigravity**    | `~/.gemini/antigravity/mcp_config.json` (skills en `~/.gemini/antigravity/skills`, respaldo `~/.gemini/config/`)                               |
| **Hermes Agent**   | `~/.hermes/mcp.json` (con respaldo automático YAML en `.hermes/config.yaml`)                                                                   |
| **Claude Code**    | `~/.claude.json` (o `.mcp.json` del proyecto)                                                                                                  |
| **Claude Desktop** | `~/.config/Claude/claude_desktop_config.json` (Linux) · `~/Library/Application Support/Claude/` (macOS)                                        |
| **Cursor**         | `~/.cursor/mcp.json` (o `.cursor/mcp.json`)                                                                                                    |
| **VS Code**        | `~/.config/Code/User/mcp.json` (Linux) · `~/Library/Application Support/Code/User/mcp.json` (macOS) · `%APPDATA%\Code\User\mcp.json` (Windows) |
| **Gemini CLI**     | `~/.gemini/settings.json`                                                                                                                      |
| **OpenAI Codex**   | `~/.codex/config.toml`                                                                                                                         |

### `mcp_config.json` Completo de Flota — Modo A: Solo Lectura (Por Defecto)

> **Nota:** `mcp-config --install` genera variables placeholder de router único (`MIKROTIK_HOST`, `MIKROTIK_USERNAME`, `MIKROTIK_PASSWORD`). Reemplaza ese bloque `env` por tu configuración verificada de Flota (las rutas con `~/` inicial se expanden automáticamente).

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

### `mcp_config.json` Completo de Flota — Modo B: Privilegiado (`mcp-rw` + Doble Candado Safe Mode 60s)

Quita `"--read-only"` de `args` y agrega `"MIKROTIK_ENABLE_MUTATIONS": "true"` en `env`. Las escrituras siguen bloqueadas en cualquier router de `routers.yaml` con `allow_writes: false` (y los 24 menús destructivos + atributos de script permanecen bloqueados globalmente):

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "~/.config/mcp-mikrotik-rest/routers.yaml",
        "MIKROTIK_ENABLE_MUTATIONS": "true",
        "MIKROTIK_PASS_R1": "CLAVE_ROBUSTA_R1",
        "MIKROTIK_PASS_R2": "CLAVE_ROBUSTA_R2",
        "MIKROTIK_PASS_R3": "CLAVE_ROBUSTA_R3",
        "MIKROTIK_PASS_R4": "CLAVE_ROBUSTA_R4",
        "MIKROTIK_PASS_R5": "CLAVE_ROBUSTA_R5_RW",
        "MIKROTIK_PASS_R6": "CLAVE_ROBUSTA_R6"
      }
    }
  }
}
```

### Primer Prompt de Verificación (Tras Reiniciar el IDE)

> _"Lista los 6 routers MikroTik de mi flota, revisa su versión de RouterOS y salud CPU/RAM, y ejecuta una auditoría CIS base en `r1-edge`."_

---

## 5. Resolución Rápida de Problemas en Instalación Limpia

| Error / Síntoma                                           | Causa Raíz                                                                 | Solución Exacta                                                                                                             |
| --------------------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `HTTP 500 std failure: not allowed (9)`                   | La política del grupo tiene `rest-api` sin `api`                           | Agrega `api` en `/user/group/set <grupo> policy=rest-api,api,...` (manteniendo `/ip/service/disable api`).                  |
| `input does not match any value of certificate`           | Se habilitó `www-ssl` antes de crear/firmar `mcp-https`                    | Ejecuta el Paso 1 (`/certificate/add` + `/certificate/sign`) y espera a que `/certificate/print` los muestre firmados.      |
| `expected end of command` en `address=`/`available-from=` | Parámetro incorrecto para la versión de RouterOS                           | Usa `address=` en RouterOS `7.13 – 7.23`, o `available-from=` en RouterOS `>= 7.24`.                                        |
| `ETIMEDOUT` / `ECONNREFUSED` en puerto `443`              | El firewall `defconf` bloquea TCP 443 en `chain=input` o `www-ssl` apagado | Agrega la regla `chain=input dst-port=443 action=accept place-before=0` y revisa `/ip/service/print`.                       |
| `HTTP 401 Unauthorized`                                   | Clave errónea o IP de estación fuera del CIDR `address=` del usuario       | Verifica tu IP con `hostname -I` y confirma que `address=` en `/user/print` y la ACL de `www-ssl` incluyan tu IP de origen. |
| `TLS_PIN_MISMATCH` / error de certificado autofirmado     | Falta la huella SHA-256 o el certificado cambió                            | Re-ejecuta `openssl s_client` de la Sección 2 y pega la huella exacta de 64 hex.                                            |
| `Insecure inventory permissions (0644)`                   | `routers.yaml` tiene permisos de lectura para grupo/otros                  | Ejecuta `chmod 600 ~/.config/mcp-mikrotik-rest/routers.yaml`.                                                               |

### Actualización y Desinstalación Limpia

```bash
# Actualizar purgando cachés obsoletos de ~/.npm/_npx y resincronizando skills
npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade

# Desinstalar limpiamente (nunca borra los inventarios de routers del usuario)
npx -y @sinfallas/mcp-mikrotik-rest uninstall --scope all --dry-run
```
