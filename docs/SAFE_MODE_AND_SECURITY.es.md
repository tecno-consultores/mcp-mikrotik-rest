<!-- SPDX-License-Identifier: MIT -->

# Arquitectura de Seguridad, Benchmark CIS y Safe Mode 60s

[Read in English](./SAFE_MODE_AND_SECURITY.md) · [README](../README.es.md) · [Referencia de Herramientas](./TOOLS_REFERENCE.es.md) · [Configuración RouterOS](./ROUTEROS_SETUP.es.md)

`@sinfallas/mcp-mikrotik-rest` está diseñado bajo un modelo de **Operaciones de Red Zero-Trust y Fail-Closed**. El modo de solo lectura es el comportamiento por defecto inmutable, toda ruta destructiva está bloqueada permanentemente y las escrituras opt-in se envuelven en un planificador determinista **Safe Mode 60s** basado en el reloj del propio router.

---

## 1. Defensa de Cinco Barreras en Solo Lectura (`mikrotik_query_readonly`)

Cada consulta REST genérica atraviesa cinco barreras independientes en `src/mikrotik/readonlyGuard.ts`:

1. **Barrera de Ruta Canónica y Traversal:** Hasta 3 rondas de `decodeURIComponent()` + normalización Unicode `NFKC`; rechaza caracteres de control, `?`, `#`, `\`, `..`, `.`, segmentos vacíos, prefijo/sufijo `rest/` y cualquier valor fuera de `^[a-z0-9-]+(?:/[a-z0-9-]+)*$`.
2. **Lista de Denegación Sensible de 34 Rutas:** Bloquea credenciales, certificados, archivos, scripts, schedulers, backups, firmware, generadores de tráfico y menús de consola/exportación (coincidencia exacta o por prefijo):
   - `user`, `certificate`, `file`, `snmp/community`, `container/envs`, `ip/ipsec/key`, `ip/ipsec/installed-sa`
   - `system/script`, `system/scheduler`, `system/license`, `system/reset-configuration`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/routerboard/settings`, `disk/format-drive`
   - `ip/ssh`, `ip/cloud`, `ip/service`
   - `tool/fetch`, `tool/sniffer`, `tool/e-mail`, `tool/user-manager`, `tool/sms`, `tool/bandwidth-test`, `tool/flood-ping`, `tool/traffic-generator`, `tool/mac-scan`, `tool/ping-speed`
   - `import`, `export`, `console`, `system/console`
3. **Barrera de Verbos y Prefijos Mutantes:** Rechaza los **35 verbos mutantes exactos** (`add`, `set`, `remove`, `enable`, `disable`, `reset`, `run`, `install`, `load`, `save`, `export`, `import`, `upgrade`, `downgrade`, `reboot`, `shutdown`, `flush`, `clear`, `start`, `stop`, `kill`, `disconnect`, `reconnect`, `send`, `sign`, `release`, `renew`, `cancel`, `make-static`, `reset-counters`, `force-update`, `check-for-updates`, `format-drive`, `wg-import`, `show-client-config`) y **12 prefijos mutantes** (`add-`, `set-`, `remove-`, `delete-`, `reset-`, `clear-`, `flush-`, `enable-`, `disable-`, `format-`, `import-`, `export-`).
4. **Compuerta Anti-OOM de 9 Tablas de Alta Cardinalidad:** Exige `.proplist` o `filters` e impone un tope estricto (`limit <= 100`, protegido contra `NaN`) en `ip/route`, `ipv6/route`, `ip/firewall/connection`, `ppp/active`, `ip/arp`, `ipv6/neighbor`, `ip/dhcp-server/lease`, `interface/bridge/host` e `ip/firewall/address-list`.
5. **Redacción Recursiva de Secretos:** Toda respuesta REST y carga `structuredContent` (incluyendo `err.cause` y grafos DAG) pasa por `redactSecrets()` antes de devolverse al LLM, censurando **28** subcadenas secretas normalizadas (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `cak`, `token`, `community`, `jwt`, credenciales URL incluso con `@`, etc.), preservando metadatos CIS no secretos (`minimum-password-length`, `password-authentication`).

---

## 2. Aislamiento de Credenciales y Pinning TLS TOFU SHA-256

- **Cero Secretos en Texto Plano en YAML:** El inventario de flota (`routers.yaml`) debe tener permisos `0600` (archivos legibles por grupo/otros como `0644` se rechazan). Cada router define `username` y la referencia de variable de entorno `password_env`; los campos literales `password:` se rechazan de inmediato al arrancar.
- **Sin Deshabilitación Global de TLS:** Nunca se utiliza `NODE_TLS_REJECT_UNAUTHORIZED=0`. Cada router emplea la CA del sistema, un bundle CA propio (`ca_cert_path`) o **pinning TLS TOFU SHA-256** explícito (`tls_fingerprint_sha256` verificado dentro de `checkServerIdentity` del socket TLS de `undici`).
- **Protección SNI IPv4/IPv6:** Las direcciones IP literales nunca se envían como TLS `servername`, evitando rechazos RFC 6066 en Node.js 22+/26 mientras se mantiene el pinning estricto.
- **Lista Blanca Saliente Anti-SSRF:** Las consultas de documentación y CVE están restringidas estrictamente a HTTPS puerto 443 sobre `manual.mikrotik.com` y `services.nvd.nist.gov` (sin IPs literales, sin userinfo, sin path traversal, tope de `1 MiB` y timeout de `10s`).

---

## 3. Doble Candado de Escritura y Ciclo de Vida Safe Mode 60s

Las operaciones de escritura están **deshabilitadas por defecto**. Para habilitarlas en un router específico deben activarse **ambos candados**:

1. Variable global de entorno: `MIKROTIK_ENABLE_MUTATIONS=true` (estrictamente `"true"` o `"false"`; el flag CLI `--read-only` siempre fuerza solo lectura)
2. Bandera por router en `routers.yaml`: `allow_writes: true` (valor por defecto `false` para todos los routers de la flota)

### 14 Rutas Destructivas Bloqueadas Permanentemente

Incluso con el Doble Candado activo, estos menús se rechazan siempre (`DESTRUCTIVE_PATH_BLOCKED`):

`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `file`, `console`, `import`, `system/script`, `system/scheduler`.

### Ejecución Bifásica Safe Mode 60s

```text
1. mikrotik_plan_network_change (Fase 1 — cero mutaciones en el router)
   ├── Valida método (PUT / PATCH / DELETE / POST canónico .../set)
   ├── Rechaza filas dinámicas [D] y caracteres de inyección CLI
   ├── Captura estado previo y genera proposal_id + confirmation_code de un solo uso (TTL 5 min)
   └── Construye script CLI de rollback (limpia 44 attrs solo lectura, claves con punto + unset, bools a yes/no)

2. mikrotik_apply_planned_change (Fase 2 — safemode_seconds: 30..300, defecto 60)
   ├── dry_run=true verifica el plan SIN consumir el confirmation_code
   ├── Lee /system/clock del router (nunca el reloj del host) y agenda rollback a reloj + safemode_seconds
   ├── Ejecuta la mutación REST (PUT / PATCH / DELETE / POST .../set)
   ├── Verifica conectividad REST post-cambio (HTTP 200 en /system/identity)
   ├── ÉXITO -> elimina el scheduler de rollback (cero tareas residuales)
   └── FALLO / PÉRDIDA DE ACCESO -> el router ejecuta el rollback automático en <= safemode_seconds
```

### Garantías de Rollback Verificadas en Vivo (RouterOS v7.21.5 / v7.25.2)

- **Mapeo Booleano y Flags sin Valor (`yes` / `no`, `blackhole`):** La API REST devuelve `"true"`/`"false"`, pero el CLI de RouterOS rechaza `disabled="false"`. `formatCliAttrPair()` convierte booleanos a `yes`/`no` sin comillas (preservando texto literal en `comment`, `name` y `list`), y emite flags de ruta sin valor (como `"blackhole": ""`) como `blackhole` desnudo.
- **Depuración de Atributos Solo Lectura y por Menú:** 44 atributos dinámicos/solo-lectura (`.id`, `dynamic`, `running`, `invalid`, `creation-time`, `immediate-gw`, `local-address`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.) más reglas por menú (`public-key` se omite en `interface/wireguard` y se conserva en `interface/wireguard/peers`) se depuran al reconstruir comandos `add` de rollback `DELETE`.
- **Defensa contra Inyección CLI:** Rechaza caracteres de control ASCII (CR/LF/NUL) y escapa `\`, `"`, `$`, `?` dentro de cadenas con comillas dobles de RouterOS (manteniendo `[` y `]` como texto válido y neutralizando sustitución `$[...]` mediante `\$`).

---

## 4. Benchmark de Seguridad CIS RouterOS v7 (36 Directivas)

`mikrotik_run_cis_audit` evalúa hasta **36 directivas** en tres perfiles combinables (`base`, `isp`, `corp` o `all`). Cada directiva resuelve permisos faltantes o plataformas virtuales de forma determinista (`PASS`, `FAIL`, `EXEMPT_CHR`, `NOT_APPLICABLE` o `FAIL_CLOSED`).

### Perfil Base (16 Directivas — `CIS-1.01` .. `CIS-1.16`)

| ID       | Control                                                                  |
| -------- | ------------------------------------------------------------------------ |
| CIS-1.01 | Usuario `admin` por defecto deshabilitado o renombrado                   |
| CIS-1.02 | Usuarios administrativos restringidos por CIDR origen (`/user address`)  |
| CIS-1.03 | Política robusta de contraseñas (`minimum-password-length>=12`, cat.>=3) |
| CIS-1.04 | Servicios en texto claro (`telnet`, `ftp`, `www`, `api`) deshabilitados  |
| CIS-1.05 | Servicios TLS (`www-ssl`, `api-ssl`) con certificado válido y TLS >= 1.2 |
| CIS-1.06 | Servicios activos restringidos (`address` y `available-from` en >=7.24)  |
| CIS-1.07 | SSH endurecido (`strong-crypto=yes`, `forwarding-enabled=no`)            |
| CIS-1.08 | MAC-Server / MAC-WinBox restringidos y `mac-ping` deshabilitado          |
| CIS-1.09 | Neighbor discovery restringido desde WAN (`MGMT` o `none`)               |
| CIS-1.10 | Servidor de bandwidth-test deshabilitado (`/tool/bandwidth-server`)      |
| CIS-1.11 | Consultas DNS remotas deshabilitadas (`allow-remote-requests=no`)        |
| CIS-1.12 | IP Cloud DDNS deshabilitado (`ddns-enabled=no`)                          |
| CIS-1.13 | Protected RouterBOOT activo (`EXEMPT_CHR` en CHR/x86 virtuales)          |
| CIS-1.14 | Cliente NTP habilitado y sincronizado                                    |
| CIS-1.15 | Envío remoto de syslog configurado                                       |
| CIS-1.16 | Cadena `input` del firewall con regla explícita `drop` no dinámica       |

### Perfil ISP (10 Directivas — `CIS-2.01` .. `CIS-2.10`)

| ID       | Control                                                              |
| -------- | -------------------------------------------------------------------- |
| CIS-2.01 | Reverse Path Filtering (`rp-filter=strict` o `loose`)                |
| CIS-2.02 | Redirecciones ICMP deshabilitadas (`send-redirects=no`, `accept=no`) |
| CIS-2.03 | TCP SYN cookies habilitadas (`tcp-syncookies=yes`)                   |
| CIS-2.04 | Filtrado de ingreso de prefijos bogon/martian configurado            |
| CIS-2.05 | Sesiones BGP endurecidas (BFD / max-prefix / TCP-MD5 o GTSM)         |
| CIS-2.06 | Filtros explícitos `input.filter` y `output.filter-chain` (incl. `/routing/bgp/template`) en peers BGP |
| CIS-2.07 | Autenticación de interfaz OSPF habilitada (SHA/MD5)                  |
| CIS-2.08 | SNMP deshabilitado o endurecido a SNMPv3 `authPriv`                  |
| CIS-2.09 | Rate-limiting del plano de control en `input` o VRF de gestión       |
| CIS-2.10 | Proxy, SOCKS, UPnP y RoMON deshabilitados en borde ISP               |

### Perfil Corporativo / Enterprise (10 Directivas — `CIS-3.01` .. `CIS-3.10`)

| ID       | Control                                                                 |
| -------- | ----------------------------------------------------------------------- |
| CIS-3.01 | Compartición SMB deshabilitada (`/ip/smb`)                              |
| CIS-3.02 | UPnP deshabilitado (`/ip/upnp`)                                         |
| CIS-3.03 | Web Proxy y SOCKS deshabilitados (`/ip/proxy`, `/ip/socks`)             |
| CIS-3.04 | Wi-Fi WPA3/WPA2-AES obligatorio y WPS deshabilitado (`/interface/wifi`) |
| CIS-3.05 | Protección de gestión Wi-Fi activa y FT/PMKID endurecido                |
| CIS-3.06 | Puertos PoE sin modo inseguro `forced-on`                               |
| CIS-3.07 | Bridge VLAN filtering activo en bridges L2                              |
| CIS-3.08 | DHCP snooping activo en bridges de acceso                               |
| CIS-3.09 | Puertos Ethernet físicos sin uso deshabilitados administrativamente     |
| CIS-3.10 | Cadena `forward` descarta paquetes `connection-state=invalid`           |

---

## 5. Endurecimiento del Transporte Stateless Streamable HTTP

Al ejecutar `mcp-mikrotik-rest serve --transport http --port 3000`:

- **Loopback por Defecto:** Escucha únicamente en `127.0.0.1:3000` (`MCP_HTTP_HOST` / `MCP_HTTP_PORT`) salvo sobrescritura explícita.
- **CIDR IPv4/IPv6 Pre-Ruta y Hops Confiables:** Evalúa `MCP_HTTP_ALLOWED_CIDRS` (normalizando `::ffff:` e IPv6 con IPv4 embebido como `64:ff9b::192.0.2.1`) **antes** de revelar rutas o métodos, tomando el hop derecho confiable de `X-Forwarded-For` mediante `MCP_HTTP_TRUSTED_PROXY_HOPS` (`1..10`, defecto `1`, solo con `MCP_HTTP_TRUST_PROXY=true`).
- **Bearer en Tiempo Constante y Validación `Content-Type` Pre-Parseo:** Requiere `MCP_HTTP_BEARER_TOKEN` (`crypto.timingSafeEqual`, RFC 9110 `Bearer` insensible a mayúsculas, emite `WWW-Authenticate: Bearer` en `401`) y rechaza `Content-Type` no JSON con `415 Unsupported Media Type`.
- **Rate Limiting Atómico por Lote y Tope de Carga:** Rate limiting atómico por IP (`60` lecturas/min, `15` mutaciones/min, `Retry-After` en `429`, máximo `10,000` clientes) y tope de `1 MiB` (`413` + `Connection: close` + `req.destroy()`).
- **Cabeceras de Seguridad OWASP/RFC (OSHP):** Toda respuesta emite `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` y `Cache-Control: no-store` (más `Allow: POST` en `405`).
- **Registro de Auditoría NDJSON Anti-Symlink:** Traza `0600` opcional (`MCP_HTTP_AUDIT_LOG_PATH`, verificada vía `symlinkGuard`) con rotación `.1` (`10 MiB` por defecto) y redacción garantizada sin secretos.
