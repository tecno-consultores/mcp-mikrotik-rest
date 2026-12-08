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

### 1. Cero SSH / Cero Telnet / REST Exclusivo sobre HTTPS y Circuit Breakers

- Se comunica únicamente con MikroTik RouterOS `>= 7.13` vía API REST HTTPS nativa (`/rest/*`) sobre TLS 1.2+ (preservando `ADR-0001`).
- Nunca utiliza HTTP en texto plano (`http://`), SSH, Telnet, WinBox ni la API binaria heredada (`8728`/`8729`).
- Soporta **pinning TLS TOFU SHA-256** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) y CA privada (`MIKROTIK_CA_CERT_PATH`) con timeouts explícitos de handshake TLS (`ETIMEDOUT`) y precedencia determinista (`tofu_pin > ca_bundle > insecure_lab > system_ca`), sin jamás activar `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Cada router mantiene un `RouterCircuitBreaker` (`CLOSED -> OPEN (30s) -> HALF_OPEN`) que aísla nodos caídos tras 3 fallos consecutivos de transporte/5xx sin dispararse ante rechazos 4xx o guardias de seguridad.

### 2. Aislamiento Split-Credential y Líneas Base Firmadas

- Jamás acepta secretos por argumentos CLI (**9** flags prohibidos: `--password`, `--token`, `--secret`, `--api-key`, `--passwd`, `--pass`, `--pwd`, `--bearer`, `--auth` abortan con código de salida `2`).
- Los inventarios de flota (`.yaml`, `.yml`, `.json`) y los archivos RBAC HTTP (`MCP_HTTP_SCOPED_TOKENS_FILE`) **rechazan** campos literales `password` / `token` y admiten únicamente referencias `password_env` / `token_env`.
- Exige guardias Zero-Trust de escritura en disco (permisos POSIX `0600`, rechazo de symlinks y confinamiento `realpath` en `MIKROTIK_BASELINES_DIR` / raíz del workspace) sobre inventarios, RBAC, snapshots golden (`save_golden_snapshot`) y exportaciones de cumplimiento (`output_file`).
- Las líneas base de `mikrotik_diff_config` soportan verificación criptográfica por digest `.sha256` / `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) y firma detached **Ed25519** (`<baseline>.sig` verificada con `MIKROTIK_BASELINE_PUBKEY_PATH` vía `node:crypto`, fallando cerrado con `BASELINE_SIGNATURE_INVALID` si falta o es inválida).

### 3. Guardia Solo-Lectura de 5 Barreras (`src/mikrotik/readonlyGuard.ts`)

1. **Lista blanca de métodos:** solo `GET` y `POST` hacia `/print`.
2. **Normalización de ruta (3x `decodeURIComponent` + NFKC):** bloquea `..`, barras codificadas (`%2f`, `%5c`), bytes NUL, caracteres de control e inyección de query.
3. **Denylist de 34 rutas sensibles/DoS:** bloquea `/user`, `/certificate`, `/file`, `/snmp/community`, `/container/envs`, `/ip/ipsec/key`, `/ip/ipsec/installed-sa`, `/system/backup`, `/system/script`, `/system/scheduler`, `/system/console`, `/console`, `/tool/fetch`, `/tool/bandwidth-test`, `/tool/flood-ping`, etc. (Las auditorías dedicadas de ciclo de vida TLS `/certificate` y `/rest/console/inspect` usan consultas `.proplist`/`syntax` estrictas sin claves privadas ni exposición de `/console` en consultas genéricas.)
4. **Denylist de verbos mutantes:** bloquea **35** verbos mutantes exactos (incluyendo `wg-import` y `show-client-config`) y **12** prefijos mutantes en cualquier segmento de la ruta.
5. **Tope de respuesta de `5 MiB` y barrera anti-OOM en 11 tablas de alta cardinalidad** (`limit <= 100`, protegido contra `NaN`), más paginación `offset` y modo `compact: true`.

### 4. Doble Candado, Safe Mode 60s Multi-Paso y Aprobación Humana Adaptable

Las operaciones mutantes (**4** herramientas mutantes protegidas: `mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_plan_cis_remediation`, `mikrotik_reconnect_pppoe_session`, además de `mikrotik_diff_config` con `source="export_file"`; `mikrotik_plan_poe_aware_upgrade` es estrictamente solo-lectura) exigen **ambos**:

1. `MIKROTIK_ENABLE_MUTATIONS=true` (y sin flag CLI `--read-only`), **y**
2. `allow_writes: true` por router en el inventario de flota (por defecto `false`).

El motor **Safe Mode 60s** (operación única, multi-paso `1..10` ops, **9** blueprints tipados incluyendo `remote_syslog_siem`, o auto-remediación CIS con scope dual):

- Sincroniza el scheduler de reversión con `/rest/system/clock` del propio router (política mínima `policy=read,write,policy,test`).
- Envuelve cada comando CLI inverso dentro de `:do { <undo_cmd> } on-error={}` en orden **LIFO** (`paso N .. paso 1`), seguido siempre por `/system/scheduler remove [find name="..."]`, garantizando ejecución completa de todos los undos y autolimpieza.
- Restaura la posición exacta en tablas ordenadas (`ip/firewall/{filter,nat,mangle,raw}`, `ipv6/firewall/*`, `routing/filter/rule`, `queue/simple`) mediante restauración ascendente multi-DELETE con `:if` anidado idempotente y anclas candidatas `place-before=*NEXT_ID`, etiqueta creaciones con `[mcp-sm:<id>]` (o `name=`/`prefix~=` en `system/logging*`) y bloquea mutación/borrado sobre filas `dynamic=true`.
- Aplica **compensación activa REST LIFO** si el paso `K` falla con HTTP `4xx` manteniendo conectividad, soporta cancelación `AbortSignal`, detecta `SAFE_MODE_ALREADY_REVERTED` si el scheduler ya disparó y soporta la sonda opcional `verify_ping_target` (`/rest/ping`) junto a `GET /rest/system/identity` antes de desarmar el scheduler.
- Usa propuestas de un solo uso (TTL 5 min, código aleatorio de 128 bits), `dry_run: true` sin consumir propuesta y **`MIKROTIK_APPROVAL_MODE`** (`auto` | `elicitation-required` | `code-only`): exige confirmación humana interactiva en UI (`elicitation/create`) cuando el cliente `stdio` la negocia, degradando limpiamente a `confirmation_code` en HTTP stateless (`POST /mcp`) sin colgar, mientras `elicitation-required` falla cerrado con `ELICITATION_UNAVAILABLE_ON_TRANSPORT`.

### 5. Redacción Recursiva, Widgets Anti-XSS, CIS Fail-Closed y OTLP/SARIF Cero-Secretos

- Toda salida de tools, logs, exportaciones de cumplimiento, spans OTLP y errores (incluyendo `err.cause` y grafos DAG) pasa por `src/security/redactor.ts`, redactando **28** subcadenas secretas normalizadas (`password`, `secret`, `private_key`, `preshared_key`, `enc_key`, `static_key`, `cak`, `community`, `token`, `jwt`, URLs con `@` en contraseña, etc.), preservando únicamente comunidades BGP allowlisted en Looking Glass y metadatos no secretos de política CIS.
- Los widgets interactivos (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) aplican CSP estricta SHA-256 (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-...'`) y escape HTML/SVG (`& < > " '`) sobre cada cadena procedente del router para prevenir XSS almacenado, validado en Chromium headless + `axe-core`.
- El motor CIS de 36 directivas falla cerrado (`FAIL_CLOSED`) ante HTTP `403`, y `mikrotik_plan_cis_remediation` separa menús protegidos (`user`, `certificate`, `routerboard`, `ip/ssh`) en `manual_only_directives`.
- Las exportaciones de cumplimiento (`mikrotik_export_compliance_sarif` y CLI `export-compliance`) escriben **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** estrictamente en local (`0600`, digest SHA-256) con **cero push HTTP saliente** hacia backends externos.
- El exportador opcional OpenTelemetry OTLP/HTTP (`MCP_OTLP_ENDPOINT`, solo HTTPS o loopback) aplica una lista blanca estricta de 20 atributos, cola acotada de 256 spans y `redactSecrets()`.

### 6. Guardia SSRF, Transporte HTTP Endurecido, RBAC Multi-Operador y JWT Local

- Las consultas externas solo permiten `https://manual.mikrotik.com` (máximo 1 redirección controlada en el mismo origen), `https://services.nvd.nist.gov` y `https://registry.npmjs.org` (`doctor`/`upgrade`), validando traversal pre-URL, cancelando streams en `ResponseTooLargeError` y bloqueando IPs privadas/loopback/link-local/RFC1918/CGNAT/ULA/IPv4-mapeado.
- Streamable HTTP stateless (`POST /mcp`) escucha en `MCP_HTTP_HOST` (`127.0.0.1` por defecto), evalúa `MCP_HTTP_ALLOWED_CIDRS` (normalizando IPv6 con IPv4 embebido y limpiando sufijos `%zone`) **antes** de revelar rutas/métodos, extrae el hop derecho confiable vía `MCP_HTTP_TRUSTED_PROXY_HOPS` (`1..10`, defecto `1`) y admite tres modos de autenticación:
  1. **RBAC multi-operador `0600` (`MCP_HTTP_SCOPED_TOKENS_FILE`):** secretos exclusivamente por `token_env` mapeados a `principal_id` legible, `role` (`viewer` | `operator` | `secops` | `admin`), `scopes`, `toolset_profile`, `allowed_roles` y `allowed_tags`.
  2. **JWT asimétrico local (`MCP_HTTP_JWT_PUBKEY_PATH` + `MCP_HTTP_JWT_ISSUER` / `MCP_HTTP_JWT_AUDIENCE`):** verifica firmas `ES256` (P-256) o `RS256` (`>= 2048` bits) localmente vía `node:crypto` fijado al tipo de clave cargada — rechazando incondicionalmente `alg: "none"` y ataques de confusión `HS*`, validando `exp`/`nbf`/`iss`/`aud` con tolerancia de `30s` — y expone metadatos **RFC 9728** con URLs absolutas (IPv6 entre corchetes y `MCP_HTTP_PUBLIC_URL`) en `GET /.well-known/oauth-protected-resource`.
  3. **Bearer heredado (`MCP_HTTP_BEARER_TOKEN`):** token `>= 32` caracteres comparado con `crypto.timingSafeEqual` (`Bearer` insensible a mayúsculas).
- Rechaza `Content-Type` no JSON con `415 Unsupported Media Type`, emite cabeceras RFC/OWASP completas (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate`, `Retry-After`), aplica rate limiting compuesto pre/post-auth por lote (`60` lecturas/min, `15` mutaciones/min), limita cuerpos (incluyendo chunked) a `1 MiB` (`413` + `Connection: close`), aplica `headersTimeout`/`connectionsCheckingInterval` anti-Slowloris y timeout por solicitud `504` (`MCP_HTTP_REQUEST_TIMEOUT_MS`), y escribe auditoría NDJSON `0600` anti-symlink (`MCP_HTTP_AUDIT_LOG_PATH`, `MCP_HTTP_AUDIT_MAX_BYTES`) con atribución `principal_id` y rotación `.1`.
- **Cadena de Suministro y SBOM CycloneDX 1.5 Offline:** Las publicaciones se realizan exclusivamente en `npmjs` + Official MCP Registry (`server.json` declara estrictamente 1 paquete `npm`; `Dockerfile` es solo para compilación local), validado con `pnpm audit --prod --audit-level=high`, Trivy FS IaC/secretos y `reports/sbom.cdx.json` determinista offline (`make qa-sbom`).

---

## Reporte de Vulnerabilidades

**No** abras issues públicos en GitHub para reportar vulnerabilidades de seguridad. Repórtalas de forma privada en:
`https://github.com/tecno-consultores/mcp-mikrotik-rest/security/advisories/new`

Respondemos en menos de 48 horas y coordinamos corrección antes de la divulgación pública.
