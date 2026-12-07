# Configuración de MikroTik RouterOS v7, Pinning TLS/TOFU e Integración con IDEs

> [English](ROUTEROS_SETUP.md) | **Español** · [Volver al README](../README.es.md)

---

## 1. Preparación de la API REST HTTPS en RouterOS v7.13+

### Paso 1: Generar o Importar un Certificado TLS

```routeros
/certificate/add name=mcp-ca common-name=mcp-ca key-usage=key-cert-sign,crl-sign days-valid=3650
/certificate/sign mcp-ca
/certificate/add name=mcp-https common-name=router.example.local subject-alt-name=IP:10.255.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=1825
/certificate/sign mcp-https ca=mcp-ca
```

### Paso 2: Habilitar `www-ssl` y Deshabilitar Servicios en Texto Plano

En **RouterOS 7.13 – 7.23** (`address`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 address=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
```

En **RouterOS >= 7.24** (`available-from`):

```routeros
/ip/service/set www-ssl disabled=no certificate=mcp-https tls-version=only-1.2 available-from=10.255.0.10/32
/ip/service/disable telnet,ftp,www,api
```

### Paso 3: Crear Usuarios RouterOS de Mínimo Privilegio (sin `sensitive`)

```routeros
# Perfil A — Diagnóstico NOC Solo-Lectura estricto (por defecto)
/user/group/add name=mcp-ro policy=rest-api,read,test,!write,!policy,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_ro group=mcp-ro address=10.255.0.10/32 password="CAMBIAR_CLAVE_RO"

# Perfil B — Solo-Lectura Extendido + Auditoría CIS completa de 36 directivas (añade 'policy' para leer /user)
/user/group/add name=mcp-cis policy=rest-api,read,test,policy,!write,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_cis group=mcp-cis address=10.255.0.10/32 password="CAMBIAR_CLAVE_CIS"

# Perfil C — Escrituras Opt-In con Safe Mode 60s (solo en routers con allow_writes: true)
/user/group/add name=mcp-rw policy=rest-api,read,write,policy,test,!sensitive,!reboot,!ftp,!ssh,!telnet,!winbox,!romon,!sniff
/user/add name=mcp_rw group=mcp-rw address=10.255.0.10/32 password="CAMBIAR_CLAVE_RW"
```

> **Consejo sobre `rest-api` y `api` en RouterOS:** la documentación oficial de MikroTik RouterOS v7 indica que la API REST se conecta internamente a la capa API. Si algún router devuelve HTTP `403` teniendo solo `rest-api`, agrega `api` a la propiedad `policy=` del grupo, manteniendo `/ip/service/disable api` para dejar cerrado el puerto binario 8728.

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

## 4. Integración con más de 21 IDEs y Agentes CLI (Solo Lectura vs. Privilegiado)

```bash
# Vista previa de instalación automática en clientes MCP detectados
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install --dry-run

# O apunta directamente a un IDE (antigravity, cursor, claude-desktop, vscode, gemini-cli)
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client antigravity --install

# Instalar la Skill operativa embebida (SKILL.md) con sello de versión
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto
```

### Rutas del Archivo MCP según tu Cliente IA

| Cliente IA         | Ruta por Defecto del Archivo de Configuración MCP                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------- |
| **Antigravity**    | `~/.gemini/antigravity/mcp_config.json` (o respaldo `~/.gemini/config/mcp_config.json`)                 |
| **Claude Code**    | `~/.claude.json` (o `.mcp.json` del proyecto)                                                           |
| **Claude Desktop** | `~/.config/Claude/claude_desktop_config.json` (Linux) · `~/Library/Application Support/Claude/` (macOS) |
| **Cursor**         | `~/.cursor/mcp.json` (o `.cursor/mcp.json`)                                                             |
| **VS Code**        | `.vscode/mcp.json` (o `mcp.json` de usuario)                                                            |
| **Gemini CLI**     | `~/.gemini/settings.json`                                                                               |
| **OpenAI Codex**   | `~/.codex/config.toml`                                                                                  |

### `mcp_config.json` Completo de Flota — Modo A: Solo Lectura (Por Defecto)

```json
{
  "mcpServers": {
    "mikrotik-rest": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-mikrotik-rest", "serve", "--read-only"],
      "env": {
        "MIKROTIK_INVENTORY_FILE": "/home/TU_USUARIO/.config/mcp-mikrotik-rest/routers.yaml",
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

Quita `"--read-only"` de `args` y agrega `"MIKROTIK_ENABLE_MUTATIONS": "true"` en `env`. Las escrituras siguen bloqueadas en cualquier router de `routers.yaml` con `allow_writes: false` (y los 14 menús destructivos permanecen bloqueados globalmente):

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

### Actualización y Desinstalación Limpia

```bash
# Actualizar purgando cachés obsoletos de ~/.npm/_npx y resincronizando skills
npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade

# Desinstalar limpiamente (nunca borra los inventarios de routers del usuario)
npx -y @sinfallas/mcp-mikrotik-rest uninstall --scope all --dry-run
```
