<!-- SPDX-License-Identifier: MIT -->

# Arquitectura de Seguridad, Benchmark CIS y Safe Mode 60s Multi-Paso

[Read in English](./SAFE_MODE_AND_SECURITY.md) · [README](../README.es.md) · [Referencia de Herramientas](./TOOLS_REFERENCE.es.md) · [Configuración RouterOS](./ROUTEROS_SETUP.es.md)

`@sinfallas/mcp-mikrotik-rest` está diseñado bajo un modelo de **Operaciones de Red Zero-Trust y Fail-Closed**. El modo de solo lectura es el comportamiento por defecto inmutable, toda ruta destructiva está bloqueada permanentemente y las escrituras opt-in (simples o multi-paso) se envuelven en un planificador determinista **Safe Mode 60s** LIFO basado en el reloj del propio router.

---

## 1. Defensa de Cinco Barreras en Solo Lectura (`mikrotik_query_readonly`)

Cada consulta REST genérica atraviesa cinco barreras independientes en `src/mikrotik/readonlyGuard.ts`:

1. **Barrera de Ruta Canónica y Traversal:** Hasta 3 rondas de `decodeURIComponent()` + normalización Unicode `NFKC`; rechaza caracteres de control, `?`, `#`, `\`, `..`, `.`, segmentos vacíos, prefijo/sufijo `rest/` y cualquier valor fuera de `^[a-z0-9-]+(?:/[a-z0-9-]+)*$`.
2. **Lista de Denegación Sensible de 41 Rutas:** Bloquea credenciales, certificados, archivos, scripts, schedulers, backups, firmware, generadores de tráfico y menús de consola/exportación (coincidencia exacta o por prefijo):
   - `user`, `user-manager`, `certificate`, `file`, `snmp/community`, `container/envs`, `ip/ipsec/key`, `ip/ipsec/identity`, `ip/ipsec/installed-sa`, `ppp/secret`, `radius`, `ip/hotspot/user`, `interface/wifi/security`, `interface/wireless/security-profiles`
   - `system/script`, `system/scheduler`, `system/license`, `system/reset-configuration`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/routerboard/settings`, `disk/format-drive`
   - `ip/ssh`, `ip/cloud`, `ip/service`
   - `tool/fetch`, `tool/sniffer`, `tool/e-mail`, `tool/user-manager`, `tool/sms`, `tool/bandwidth-test`, `tool/flood-ping`, `tool/traffic-generator`, `tool/mac-scan`, `tool/ping-speed`
   - `import`, `export`, `console`, `system/console`
   > **Nota:** `/console` permanece bloqueado permanentemente en `mikrotik_query_readonly`. La inspección de esquemas (`mikrotik_inspect_menu_schema` y pre-vuelo) consulta únicamente `/rest/console/inspect` (`request: "syntax" | "child"`), y la auditoría TLS (`certLifecycle.ts`) consulta `/certificate` usando un `.proplist` estricto sin claves privadas.
3. **Barrera de Verbos y Prefijos Mutantes:** Rechaza los **44 verbos mutantes exactos** (`add`, `set`, `remove`, `enable`, `disable`, `reset`, `run`, `install`, `load`, `save`, `export`, `import`, `upgrade`, `downgrade`, `reboot`, `shutdown`, `flush`, `clear`, `start`, `stop`, `kill`, `disconnect`, `reconnect`, `send`, `sign`, `release`, `renew`, `cancel`, `make-static`, `reset-counters`, `force-update`, `check-for-updates`, `format-drive`, `wg-import`, `show-client-config`, `move`, `unset`, `delete`, `create`, `restore`, `power-cycle`, `blink`, `comment`, `wol`) y **12 prefijos mutantes** (`add-`, `set-`, `remove-`, `delete-`, `reset-`, `clear-`, `flush-`, `enable-`, `disable-`, `format-`, `import-`, `export-`).
4. **Compuerta Anti-OOM de 13 Tablas, Paginación Guiada y `group_by` Seguro:** Exige `.proplist` o `filters` (los filtros siguen siendo estrictamente obligatorios en `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection` e `ipv6/firewall/connection`, incluso al usar `group_by`) e impone un tope uniforme por página (`limit <= 100`, protegido contra `NaN` — tamaño de página, no corte duro de la tabla) en todas las tablas, incluidas las 13 de alta cardinalidad (`ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection`, `ipv6/firewall/connection`, `ppp/active`, `ip/arp`, `ipv6/neighbor`, `ip/dhcp-server/lease`, `interface/bridge/host`, `ip/firewall/address-list`, `ipv6/firewall/address-list` e `interface/wifi/registration-table`; el `.proplist` por defecto de `address-list` IPv4/IPv6 incluye `'dynamic'`). Soporta `offset` (`0..10000`), `total_available`, `has_more`, `next_offset` (omitido si supera `10000`), `pagination_hint` accionable, `compact: true` (limpieza de contadores volátiles), `proplist_hint` y `group_by` en memoria validado estrictamente (`1..64` caracteres cumpliendo `^\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$`, cero caracteres de control, `.proplist: [group_by]` mínimo y `Map<string, number>` inmune a prototipos).
5. **Redacción Recursiva de Secretos:** Toda respuesta REST, cada valor evaluado en `group_by` (redactado en contexto `{ [group_by]: rawValue }` **antes** de contar para colapsar columnas sensibles a `"[REDACTED]"` sin filtrar cardinalidad de secretos distintos y preservando `BGP_COMMUNITY_ALLOWLIST`) y toda carga `structuredContent` (incluyendo `err.cause` y grafos DAG) pasa por `redactSecrets()` antes de devolverse al LLM, censurando **27** subcadenas secretas normalizadas (`password`, `passphrase`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `token`, `community`, `jwt`, etc.) más **5** tokens secretos acotados (`cak`, `cookie`, `set_cookie`, `pass`, `passwd`), claves privadas PEM, cabeceras `Cookie`/`Set-Cookie` y credenciales URL incluso con `@`, preservando metadatos CIS no secretos (`minimum-password-length`, `password-authentication`).

---

## 2. Aislamiento de Credenciales, Circuit Breakers, Baselines Firmados y TLS TOFU

- **Cero Secretos en Texto Plano en YAML/JSON:** El inventario de flota (`routers.yaml`) y el archivo RBAC HTTP (`MCP_HTTP_SCOPED_TOKENS_FILE`) deben tener permisos `0600`. Los campos literales `password:` / `token:` se rechazan al arrancar (código `2`); solo se admiten referencias `password_env` / `token_env`.
- **Sin Deshabilitación Global de TLS:** Nunca se utiliza `NODE_TLS_REJECT_UNAUTHORIZED=0`. Cada router usa **pinning TLS TOFU SHA-256** (`tls_fingerprint_sha256` en `checkServerIdentity` de `undici`), bundle CA privado (`ca_cert_path`) o la CA del sistema con timeouts explícitos de handshake (`ETIMEDOUT`).
- **Circuit Breaker por Router (`src/mikrotik/circuitBreaker.ts`):** Transiciona `CLOSED -> OPEN (30s) -> HALF_OPEN` tras 3 fallos consecutivos de transporte/5xx, fallando rápido con `CIRCUIT_OPEN` para evitar que un router caído bloquee la flota (errores 4xx o guardias de seguridad nunca disparan el breaker).
- **Líneas Base Golden Firmadas (`mikrotik_diff_config`):** Valida sidecars `.sha256` o `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) **y** firmas detached **Ed25519** (`<baseline>.sig`) verificadas localmente con `MIKROTIK_BASELINE_PUBKEY_PATH` vía `node:crypto` (fallo cerrado `BASELINE_SIGNATURE_INVALID` si falta o no coincide). La captura local (`save_golden_snapshot: true`) falla cerrado salvo que el router tenga `allow_writes: true`, rechaza snapshots parciales `# unavailable` sin `allow_partial_snapshot: true`, rehúsa sobrescribir baselines `.sig` sin `force_overwrite_signed: true` y escribe atómicamente dentro de `MIKROTIK_BASELINES_DIR` con modo `0600` y guardia anti-symlink.
- **Lista Blanca Saliente Anti-SSRF (`MIKROTIK_OFFLINE`) y OTLP Cero-Secretos:** Las consultas de documentación, CVE y versión están bloqueadas a HTTPS puerto 443 sobre `manual.mikrotik.com`, `services.nvd.nist.gov` y `registry.npmjs.org` (IPs DNS verificadas vía `src/security/ipCidr.ts`, cortadas incondicionalmente cuando `MIKROTIK_OFFLINE=true`). El exportador OTLP opcional (`MCP_OTLP_ENDPOINT`) solo admite `https://` o loopback (`127.0.0.1`, `localhost`, `[::1]`), propaga W3C `traceparent` mediante `AsyncLocalStorage`, registra `droppedSpans` y aplica una lista blanca estricta de **21** atributos no secretos pasados por `redactSecrets()`.

---

## 3. Doble Candado de Escritura y Ciclo de Vida Safe Mode 60s Multi-Paso

Las operaciones de escritura están **deshabilitadas por defecto**. Para habilitarlas en un router específico deben activarse **ambos candados**:

1. Variable global de entorno: `MIKROTIK_ENABLE_MUTATIONS=true` (estrictamente `"true"` o `"false"`; el flag CLI `--read-only` siempre fuerza solo lectura)
2. Bandera por router en `routers.yaml`: `allow_writes: true` (valor por defecto `false` para todos los routers de la flota)

### 24 Rutas Destructivas Bloqueadas Permanentemente y Defensa de Atributos Script

Incluso con el Doble Candado activo, estos **24** menús se rechazan siempre (`DESTRUCTIVE_PATH_BLOCKED`):

`system/reset-configuration`, `system/license`, `disk/format-drive`, `user`, `certificate`, `system/reboot`, `system/shutdown`, `system/backup`, `system/package`, `system/console`, `system/clock`, `system/routerboard/settings`, `file`, `console`, `import`, `system/script`, `system/scheduler`, `snmp/community`, `container`, `container/envs`, `ip/ipsec/key`, `tool/fetch`, `tool/e-mail`, `tool/sms`.

Adicionalmente, **14** atributos explícitos de payload de script (`up-script`, `down-script`, `test-script`, `lease-script`, `binding-script`, `on-up`, `on-down`, `on-login`, `on-logout`, `on-master`, `on-backup`, `on-fail`, `script`, `on-event`) y cualquier clave que cumpla `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/` se bloquean incondicionalmente (`SCRIPT_ATTRIBUTE_BLOCKED`), con una única excepción congelada estrictamente booleana (`SAFE_NON_SCRIPT_MENU_ATTRS`) para el flag RFC 4861 `on-link` (`yes|no|true|false`) exclusivamente en `ipv6/nd/prefix` e `ipv6/nd/prefix/default`; los valores sensibles se suprimen en scripts de rollback.

> **Advertencia de Segregación de Cuentas (`mcp-cis` vs `mcp-rw`):** Mantén estrictamente separadas las credenciales de auditoría solo-lectura (`mcp-cis`, `policy` sin `write`) de las credenciales opt-in de escritura (`mcp-rw`, `write + policy` requeridas para `/system/scheduler` únicamente en routers con `allow_writes: true`), ya que combinar `write + policy` amplía privilegios en RouterOS.

### Ejecución Bifásica Safe Mode 60s Multi-Paso (`1..10` Ops, Blueprints y Remediación CIS)

```text
1. mikrotik_plan_network_change (o mikrotik_plan_cis_remediation) — Fase 1 (cero mutaciones en el router)
   ├── Modos: clásico (1 paso) | multi-paso (steps: 1..10) | 9 blueprints tipados (incl. remote_syslog_siem) | auto-remediación CIS
   ├── Validación pre-vuelo de atributos vía /rest/console/inspect (caché LRU + fallback 7.13..7.25+)
   ├── Rechaza filas dinámicas [D], 24 menús destructivos, 14+ atributos de script y caracteres de inyección CLI
   ├── Tablas ordenadas (firewall filter/nat/mangle/raw, routing/filter/rule, queue/simple): captura .id siguiente para place-before=*NEXT_ID
   ├── Captura estado previo y genera proposal_id + confirmation_code de un solo uso (TTL 5 min)
   └── Genera script LIFO: cada undo envuelto en `:do { <undo_cmd> } on-error={}` + `/system/scheduler remove`

2. mikrotik_apply_planned_change — Fase 2 (safemode_seconds: 10..300, defecto 60)
   ├── Mutex asíncrono por router_id serializa mutaciones y reconexiones PPPoE concurrentes
   ├── dry_run=true verifica el plan SIN consumir el confirmation_code
   ├── Aprobación adaptable vía MIKROTIK_APPROVAL_MODE (auto | elicitation-required | code-only):
   │   ├── stdio + capabilities.elicitation -> formulario humano en UI (diff + rollbackScript) + confirmation_code
   │   ├── cancel / -32601 / fallo de transporte -> fail-closed (ELICITATION_CANCELED | ELICITATION_UNAVAILABLE_ON_TRANSPORT | ELICITATION_TRANSPORT_ERROR) con pista a MIKROTIK_APPROVAL_MODE=code-only para hosts stdio headless/daemon (sin consumir la propuesta)
   │   ├── HTTP stateless POST /mcp (auto) -> fallback limpio a confirmation_code sin bloquearse
   │   └── elicitation-required sin soporte UI -> error inmediato ELICITATION_UNAVAILABLE_ON_TRANSPORT
   ├── Lee /system/clock del router (nunca el reloj del host) y agenda rollback LIFO a reloj + safemode_seconds
   ├── Ejecuta pasos REST 1..N; ante HTTP 4xx definitivo en paso K, ejecuta compensación activa REST LIFO blindada ante abortos
   ├── Verifica conectividad post-cambio: GET /rest/system/identity + sonda opcional verify_ping_target (/rest/ping)
   ├── ÉXITO -> elimina el scheduler bajo runWithoutRequestAbortSignal (cero tareas residuales)
   └── FALLO / PÉRDIDA DE ACCESO / PING FALLIDO -> preserva el scheduler para rollback LIFO automático en <= safemode_seconds
```

### Garantías de Rollback Verificadas en Vivo (RouterOS v7.21.5 / v7.25.2)

- **Aislamiento LIFO (`:do {} on-error={}`):** Cada sentencia CLI inversa corre dentro de `:do { ... } on-error={}` en orden inverso (`paso N .. paso 1`), seguida siempre por `/system/scheduler remove [find name="..."]` para evitar que un fallo parcial detenga undos anteriores o deje tareas huérfanas.
- **Restauración de Posición (`place-before=*NEXT_ID`):** Borrar una o más reglas en una tabla ordenada captura las anclas `.id` candidatas en orden ascendente al planificar y emite comandos `:if` anidados idempotentes con `place-before=*NEXT_ID` en el `add` de rollback (omitiéndolo al borrar la última regla).
- **Mapeo Booleano, Claves con Punto y Flags sin Valor:** Convierte booleanos a `yes`/`no`, soporta claves v7 con punto (`output.filter-chain`, `security.wps`), emite `unset` para claves recién agregadas y emite flags sin valor (`blackhole`) limpiamente.
- **Depuración de Atributos Solo Lectura y Defensa contra Inyección CLI:** Limpia **54** atributos volátiles/solo-lectura globales (`.id`, `dynamic`, `running`, `invalid`, `creation-time`, `immediate-gw`, `static`, `ecmp`, `hw-offloaded`, `last-handshake`, `rx`, `tx`, etc.) más **6** conjuntos por menú (`interface/wireguard`, `interface/vlan`, `interface/bridge/port`, `ip/dhcp-server/lease`, `ip/route` incl. `local-address`, `ipv6/route` — 29 entradas por menú en total) antes de reconstruir comandos `DELETE`, rechaza CR/LF/NUL y escapa `\`, `"`, `$`, `?` neutralizando `$[...]`.

---

## 4. Benchmark de Seguridad CIS RouterOS v7 (36 Directivas) y Auto-Remediación

`mikrotik_run_cis_audit` evalúa hasta **36 directivas** en tres perfiles combinables (`base`, `isp`, `corp` o `all`) de forma determinista (`PASS`, `FAIL`, `EXEMPT_CHR`, `NOT_APPLICABLE` o `FAIL_CLOSED`).

`mikrotik_plan_cis_remediation` traduce hallazgos fallidos a propuestas Safe Mode multi-paso adaptadas a la versión de RouterOS (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`), separando siempre menús protegidos/críticos (`user`, `certificate`, `routerboard`, `ip/ssh`) en `manual_only_directives`.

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

| ID       | Control                                                                                                |
| -------- | ------------------------------------------------------------------------------------------------------ |
| CIS-2.01 | Reverse Path Filtering (`rp-filter=strict` o `loose`)                                                  |
| CIS-2.02 | Redirecciones ICMP deshabilitadas (`send-redirects=no`, `accept=no`)                                   |
| CIS-2.03 | TCP SYN cookies habilitadas (`tcp-syncookies=yes`)                                                     |
| CIS-2.04 | Filtrado de ingreso de prefijos bogon/martian configurado                                              |
| CIS-2.05 | Sesiones BGP endurecidas (BFD / max-prefix / TCP-MD5 o GTSM)                                           |
| CIS-2.06 | Filtros explícitos `input.filter` y `output.filter-chain` (incl. `/routing/bgp/template`) en peers BGP |
| CIS-2.07 | Autenticación de interfaz OSPF habilitada (SHA/MD5)                                                    |
| CIS-2.08 | SNMP deshabilitado o endurecido a SNMPv3 `authPriv`                                                    |
| CIS-2.09 | Rate-limiting del plano de control en `input` o VRF de gestión                                         |
| CIS-2.10 | Proxy, SOCKS, UPnP y RoMON deshabilitados en borde ISP                                                 |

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

## 5. Transporte Streamable HTTP Endurecido, RBAC Multi-Operador, JWT Local y RFC 9728

Al ejecutar `mcp-mikrotik-rest serve --transport http --port 3000`:

- **Loopback por Defecto y `/healthz` Local:** Escucha únicamente en `127.0.0.1:3000` (`MCP_HTTP_HOST` / `MCP_HTTP_PORT`) salvo sobrescritura explícita, rechaza cabeceras `Origin` no confiables con HTTP `403` y expone `GET`/`HEAD /healthz` ligero (`200 {"status":"ok"}`, `405` `Allow: GET, HEAD` en otros métodos, restringido a `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` con rate-limit dedicado, excluido de `HttpAuditLogger` y trazas OTLP).
- **CIDR IPv4/IPv6 Pre-Ruta, Proxies Confiables y Guardia `Host`:** Evalúa `MCP_HTTP_ALLOWED_CIDRS` vía `src/security/ipCidr.ts` **antes** de revelar rutas o métodos; exige `MCP_HTTP_TRUSTED_PROXY_CIDRS` cuando `MCP_HTTP_TRUST_PROXY=true` (ignorando `X-Forwarded-For`/`X-Forwarded-Proto` de pares no confiables); y exige `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS` en bind no-loopback o tras proxy (protección DNS-rebinding y RFC 9728 Host Header Poisoning).
- **RBAC Multi-Operador `0600` (`MCP_HTTP_SCOPED_TOKENS_FILE`):** Archivo YAML/JSON que referencia exclusivamente variables de entorno vía `token_env` (rechazando `token` literal), asignando `principal_id`, `role` (`viewer` | `operator` | `secops` | `admin`), `scopes` (`mikrotik:read`, `mikrotik:audit`, `mikrotik:mutate`), `toolset_profile`, `allowed_roles` y `allowed_tags`. Aplicado en `tools/list`, `tools/call`, visibilidad de flota y registrado como `principal_id` en los logs NDJSON.
- **JWT Asimétrico Local (`MCP_HTTP_JWT_PUBKEY_PATH` + `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` obligatorios):** Verifica tokens `ES256` (P-256) o `RS256` (`>= 2048` bits) localmente vía `node:crypto` fijado al tipo de clave pública cargada — rechazando `alg: "none"`, confusión `HS*` y JWT sin scopes `mikrotik:*` explícitos (sin fallback a `viewer`), leyendo roles únicamente de `mcp_role`/`mikrotik_role` y validando `exp`/`nbf`/`iss`/`aud` con tolerancia de `30s`. Expone metadatos **RFC 9728** en `GET /.well-known/oauth-protected-resource`.
- **Bearer Heredado (`MCP_HTTP_BEARER_TOKEN`):** Compatible al 100% (`>= 32` chars, `crypto.timingSafeEqual`, `Bearer` insensible a mayúsculas, `WWW-Authenticate: Bearer` en `401`).
- **Validación `415`, Rate Limiting `/64`, Cabeceras OSHP y ZAP Bloqueante en CI:** Rechaza `Content-Type` no JSON con `415`, aplica rate limiting atómico normalizado a `/64` en IPv6 (`60` lecturas/min, `15` mutaciones/min, `Retry-After` en `429`), tope de `1 MiB` (`413` + `Connection: close`), cabeceras OWASP/RFC completas, validación bloqueante OWASP ZAP 2.15 en CI (`make qa-zap`) y auditoría NDJSON append-only `0600` anti-symlink (`MCP_HTTP_AUDIT_LOG_PATH`) con cola acotada y rotación `.1`.
- **Widgets Anti-XSS y Exportación Local:** `mikrotik://ui/topology-l2` y `mikrotik://ui/cis-scorecard` aplican CSP `base-uri 'none'; form-action 'none'` y escapan todas las cadenas del router (`& < > " '`), y `mikrotik_export_compliance_sarif` / `export-compliance` escriben archivos `.sarif`/`.json` `0600` estrictamente en local con cero push externo.
