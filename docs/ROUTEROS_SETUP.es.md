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

---

## 2. Obtener la Huella TLS SHA-256 (TOFU Pinning)

```bash
openssl s_client -connect 10.255.0.1:443 -servername router.example.local </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256 \
  | cut -d= -f2
```

Coloca los 64 caracteres hexadecimales (con o sin `:`) en `MIKROTIK_TLS_FINGERPRINT_SHA256` o por router en `tls_fingerprint_sha256` dentro de `routers.yaml`.

---

## 3. Inventario Multi-Router (`routers.yaml` / `routers.json`)

```bash
npx -y @sinfallas/mcp-mikrotik-rest init-inventory --output ~/.config/mcp-mikrotik-rest/routers.yaml
```

```yaml
routers:
  - router_id: edge-bgp-01 # Slug ^[a-z0-9][a-z0-9_-]{0,63}$
    name: Edge BGP PoP Norte
    host: https://10.255.0.1 # Hostname, IP, [IPv6] o URL https://
    port: 443 # 1..65535 (por defecto 443)
    username: mcp_cis
    password_env: MIKROTIK_PASS_EDGE_01 # SOLO nombre de variable de entorno (rechaza 'password' literal)
    role: EDGE_BGP # EDGE_BGP | CORE | BRAS | ACCESS | CAPSMAN | CORP
    tags:
      - bgp
      - pop-norte
    tls_fingerprint_sha256: '117b3203a7debac0...'
    allow_writes: false # Por defecto false (doble candado)
```

Valida permisos `0600`, pinning TLS y versión `>= 7.13`:

```bash
export MIKROTIK_INVENTORY_FILE="$HOME/.config/mcp-mikrotik-rest/routers.yaml"
export MIKROTIK_PASS_EDGE_01="..."
npx -y @sinfallas/mcp-mikrotik-rest doctor
```

---

## 4. Integración con más de 21 IDEs y Agentes CLI

```bash
# Vista previa de instalación automática en clientes MCP detectados
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install --dry-run

# Instalar con backup .bak y permisos 0600
npx -y @sinfallas/mcp-mikrotik-rest mcp-config --client auto --install

# Instalar la Skill operativa embebida (SKILL.md) con sello de versión
npx -y @sinfallas/mcp-mikrotik-rest install-skill --target auto

# Actualizar purgando cachés obsoletos de ~/.npm/_npx y resincronizando skills
npx -y @sinfallas/mcp-mikrotik-rest@latest upgrade

# Desinstalar limpiamente (nunca borra los inventarios de routers del usuario)
npx -y @sinfallas/mcp-mikrotik-rest uninstall --scope all --dry-run
```
