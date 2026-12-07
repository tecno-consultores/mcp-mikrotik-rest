# Política de Seguridad y Modelo de Amenazas Zero-Trust

> [English](SECURITY.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` está diseñado bajo una postura **Zero-Trust, Solo-Lectura por Defecto** para redes MikroTik RouterOS v7 críticas de ISP, Carrier y Enterprise.

---

## Versiones Soportadas

| Versión | Soportada |
| ------- | --------- |
| `1.x`   | Sí        |
| `< 1.0` | No        |

---

## Resumen de Controles de Seguridad

### 1. Cero SSH / Cero Telnet / REST Exclusivo sobre HTTPS

- Se comunica únicamente con MikroTik RouterOS `>= 7.13` vía API REST HTTPS nativa (`/rest/*`) sobre TLS 1.2+.
- Nunca utiliza HTTP en texto plano (`http://`), SSH, Telnet, WinBox ni la API binaria heredada (`8728`/`8729`).
- Soporta **pinning TLS TOFU SHA-256** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) y CA privada (`MIKROTIK_CA_CERT_PATH`) sin jamás activar `NODE_TLS_REJECT_UNAUTHORIZED=0`.

### 2. Aislamiento Split-Credential

- Jamás acepta secretos por argumentos CLI (`--password`, `--token`, `--secret`, `--api-key` abortan con código de salida `2`).
- Los archivos de inventario de flota (`.yaml`, `.yml`, `.json`) **rechazan** campos `password` en texto plano y solo admiten `password_env`.
- Exige permisos POSIX estrictos `0600` (solo propietario) sobre `MIKROTIK_INVENTORY_FILE`.

### 3. Guardia Solo-Lectura de 5 Barreras (`src/mikrotik/readonlyGuard.ts`)

1. **Lista blanca de métodos:** solo `GET` y `POST` hacia `/print`.
2. **Normalización de ruta (3x `decodeURIComponent` + NFKC):** bloquea `..`, barras codificadas (`%2f`, `%5c`), bytes NUL, caracteres de control e inyección de query.
3. **Denylist de 32 rutas sensibles/DoS:** bloquea `/user`, `/certificate`, `/file`, `/snmp/community`, `/ip/ipsec/key`, `/system/backup`, `/system/script`, `/system/scheduler`, `/tool/fetch`, `/tool/bandwidth-test`, `/tool/flood-ping`, etc.
4. **Denylist de verbos mutantes:** bloquea 33 verbos mutantes exactos y 12 prefijos mutantes en cualquier segmento de la ruta.
5. **Tope de respuesta de `5 MiB` y barrera anti-OOM en 9 tablas de alta cardinalidad** (`limit <= 100`).

### 4. Doble Candado de Mutación y Safe Mode 60s

Las operaciones mutantes (`mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_reconnect_pppoe_session`, `mikrotik_plan_poe_aware_upgrade` con `check_for_updates=true` y `mikrotik_diff_config` con `source="export_file"`) exigen **ambos**:

1. `MIKROTIK_ENABLE_MUTATIONS=true` (y sin flag CLI `--read-only`), **y**
2. `allow_writes: true` por router en el inventario de flota (por defecto `false`).

El motor **Safe Mode 60s**:

- Sincroniza el scheduler de reversión con `/rest/system/clock` del propio router.
- Crea el scheduler temporal con política mínima explícita (`policy=read,write,policy,test`), valores booleanos CLI nativos (`yes`/`no`) y sin atributos solo-lectura (`creation-time`, etc.).
- Etiqueta creaciones con `[mcp-sm:<id>]` (y revierte con `comment~"mcp-sm:<id>"`), bloquea mutación/borrado sobre entradas `dynamic=true`, usa propuestas de uso único (TTL 5 min, código aleatorio de 128 bits) y soporta `dry_run: true` sin consumir la propuesta.

### 5. Redacción Recursiva de Secretos y Auditoría CIS Fail-Closed

- Toda salida de tools, logs y errores pasa por `src/security/redactor.ts` (preservando únicamente comunidades BGP allowlisted en Looking Glass y metadatos no secretos de política CIS como `minimum-password-length` y `password-authentication`).
- El motor CIS de 36 directivas falla cerrado (`FAIL_CLOSED`) ante HTTP `403` o errores de telemetría.

### 6. Guardia SSRF y Transporte HTTP Endurecido

- Las consultas externas solo permiten `https://manual.mikrotik.com` y `https://services.nvd.nist.gov`, bloqueando redirecciones e IPs privadas/loopback/link-local/RFC1918/CGNAT/ULA.
- Streamable HTTP stateless (`POST /mcp`) escucha en `MCP_HTTP_HOST` (`127.0.0.1` por defecto), valida `MCP_HTTP_BEARER_TOKEN` (`>= 32` chars con `timingSafeEqual`), restringe `MCP_HTTP_ALLOWED_CIDRS`, aplica rate limiting (60 lecturas/min, 15 mutaciones/min), limita cuerpos a `1 MiB` y escribe auditoría NDJSON rotada en `MCP_HTTP_AUDIT_LOG_PATH`.

---

## Reporte de Vulnerabilidades

**No** abras issues públicos en GitHub para reportar vulnerabilidades de seguridad. Repórtalas de forma privada en:
`https://github.com/tecno-consultores/mcp-mikrotik-rest/security/advisories/new`

Respondemos en menos de 48 horas y coordinamos corrección antes de la divulgación pública.
