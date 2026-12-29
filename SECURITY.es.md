# Política de Seguridad y Modelo de Amenazas Zero-Trust

> [English](SECURITY.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` está diseñado bajo una postura **Zero-Trust, Solo-Lectura por Defecto** para redes MikroTik RouterOS v7 críticas de ISP, Carrier y Enterprise.

---

## Versiones Soportadas

| Versión | Soportada |
| ------- | --------- |
| `3.x`   | Sí        |
| `< 3.0` | No        |

---

## Resumen de Controles de Seguridad

### 1. Cero SSH / Cero Telnet / REST Exclusivo sobre HTTPS y Circuit Breakers

- Se comunica únicamente con MikroTik RouterOS `>= 7.13` vía API REST HTTPS nativa (`/rest/*`) sobre TLS 1.2+ (preservando `ADR-0001`).
- Nunca utiliza HTTP en texto plano (`http://`), SSH, Telnet, WinBox ni la API binaria heredada (`8728`/`8729`).
- Soporta **pinning TLS TOFU SHA-256** (`MIKROTIK_TLS_FINGERPRINT_SHA256` / `tls_fingerprint_sha256`) y CA privada (`MIKROTIK_CA_CERT_PATH`) con timeouts explícitos de handshake TLS (`ETIMEDOUT`) y precedencia determinista (`tofu_pin > ca_bundle > insecure_lab > system_ca`), sin jamás activar `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Cada router mantiene un `RouterCircuitBreaker` (`CLOSED -> OPEN (30s) -> HALF_OPEN`) que aísla nodos caídos tras 3 fallos consecutivos de transporte/5xx sin dispararse ante rechazos 4xx, `CLIENT_DISCONNECTED` ni guardias de seguridad (las desconexiones de cliente liberan sondas `HALF_OPEN` sin cerrar el circuito como éxito).

### 2. Aislamiento Split-Credential y Líneas Base Firmadas

- Jamás acepta secretos por argumentos CLI (**13** flags prohibidos: `--password`, `--passwd`, `--pass`, `--pwd`, `--token`, `--bearer`, `--bearer-token`, `--http-bearer-token`, `--auth`, `--secret`, `--api-key`, `--apikey`, `--nvd-api-key` abortan con código de salida `2`).
- Los inventarios de flota (`.yaml`, `.yml`, `.json`) y los archivos RBAC HTTP (`MCP_HTTP_SCOPED_TOKENS_FILE`) **rechazan** campos literales `password` / `token` y admiten únicamente referencias `password_env` / `token_env` (abiertos con `O_NOFOLLOW` + `fstat`, rechazando permisos `mode & 0o022` en claves PEM/CA).
- Exige guardias Zero-Trust de escritura en disco (permisos POSIX `0600`, rechazo de symlinks salvo `MIKROTIK_ALLOW_SYMLINKS=true` desacoplado de `MIKROTIK_SKIP_PERMS_CHECK`, escrituras atómicas `O_NOFOLLOW`/`O_EXCL` `0600` y confinamiento `realpath` en `MIKROTIK_BASELINES_DIR` / raíz del workspace) sobre inventarios, RBAC, snapshots golden (`save_golden_snapshot`) y exportaciones de cumplimiento (`output_file`, restringido estrictamente a extensiones `.sarif`/`.json`).
- Las líneas base de `mikrotik_diff_config` soportan verificación criptográfica por digest `.sha256` / `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) y firma detached **Ed25519** (`<baseline>.sig` verificada con `MIKROTIK_BASELINE_PUBKEY_PATH` vía `node:crypto`, fallando cerrado con `BASELINE_SIGNATURE_INVALID` si falta o es inválida). Guardar un snapshot golden (`save_golden_snapshot: true`) falla cerrado salvo que el router tenga `allow_writes: true`, rechaza snapshots parciales (`# unavailable`) sin `allow_partial_snapshot: true` y rechaza sobrescribir baselines firmados (`.sig`) sin `force_overwrite_signed: true`.

### 3. Guardia Solo-Lectura de 5 Barreras (`src/mikrotik/readonlyGuard.ts`)

1. **Lista blanca de métodos:** solo `GET` y `POST` hacia `/print`.
2. **Normalización de ruta (3x `decodeURIComponent` + NFKC):** bloquea `..`, barras codificadas (`%2f`, `%5c`), bytes NUL, caracteres de control e inyección de query.
3. **Denylist de rutas sensibles/DoS:** bloquea **41** rutas sensibles/DoS incluyendo `/user`, `/user-manager`, `/certificate`, `/file`, `/snmp/community`, `/container/envs`, `/ip/ipsec/key`, `/ip/ipsec/identity`, `/ip/ipsec/installed-sa`, `/ppp/secret`, `/radius`, `/ip/hotspot/user`, `/interface/wifi/security`, `/interface/wireless/security-profiles`, `/system/backup`, `/system/script`, `/system/scheduler`, `/system/console`, `/console`, `/tool/fetch`, `/tool/bandwidth-test`, `/tool/flood-ping`, etc. (Las auditorías dedicadas de ciclo de vida TLS `/certificate` y `/rest/console/inspect` usan consultas `.proplist`/`syntax` estrictas sin claves privadas ni exposición de `/console` en consultas genéricas.)
4. **Denylist de verbos mutantes:** bloquea **44** verbos mutantes exactos (incluyendo `wg-import`, `show-client-config`, `move`, `unset`, `delete`, `create`, `restore`, `power-cycle`, `blink`, `comment`, `wol`) y **12** prefijos mutantes en cualquier segmento de la ruta.
5. **Tope de respuesta de `5 MiB` y barrera anti-OOM:** limita cada respuesta HTTP a `5 MiB` e impone `limit <= 100` en **13** tablas de alta cardinalidad (protegido contra `NaN`, exigiendo `filters` en `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection` e `ipv6/firewall/connection`), más paginación `offset` y modo `compact: true`.

### 4. Doble Candado, Safe Mode 60s Multi-Paso y Aprobación Humana Adaptable

Las operaciones mutantes (**4** herramientas mutantes protegidas: `mikrotik_plan_network_change`, `mikrotik_apply_planned_change`, `mikrotik_plan_cis_remediation`, `mikrotik_reconnect_pppoe_session`, más opciones condicionales en `mikrotik_diff_config`, `mikrotik_export_compliance_sarif` y `mikrotik_plan_poe_aware_upgrade` — todas marcadas con `readOnlyHint: false`) exigen **ambos**:

1. `MIKROTIK_ENABLE_MUTATIONS=true` (y sin flag CLI `--read-only`), **y**
2. `allow_writes: true` por router en el inventario de flota (por defecto `false`).

El motor **Safe Mode 60s** (`safemode_seconds: 10..300`, defecto `60`, operación única, multi-paso `1..10` ops, **9** blueprints tipados incluyendo `remote_syslog_siem`, o auto-remediación CIS con scope dual):

- Bloquea permanentemente **24** menús destructivos (`DESTRUCTIVE_MUTATION_DENYLIST`, incluyendo `/container`, `/system/console`, `/system/clock`, `/system/routerboard/settings`, `/tool/fetch`, `/tool/e-mail`, `/tool/sms`) y **14** atributos explícitos de payload de script (`FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` + `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/`), evita volcar secretos en scripts de rollback y serializa mutaciones por `router_id` mediante mutex asíncrono.
- **Segregación de Cuentas RouterOS (`mcp-cis` vs `mcp-rw`):** Mantén estrictamente separadas las cuentas de auditoría solo-lectura (`mcp-cis`, `policy` sin `write`) de las cuentas opt-in de escritura (`mcp-rw`, `write + policy` solo en routers con `allow_writes: true`), ya que combinar `write + policy` amplía privilegios en RouterOS.
- Sincroniza el scheduler de reversión con `/rest/system/clock` del propio router (política mínima `policy=read,write,policy,test`), blindando el desarme y la compensación LIFO ante abortos con `runWithoutRequestAbortSignal`.
- Envuelve cada comando CLI inverso dentro de `:do { <undo_cmd> } on-error={}` en orden **LIFO** (`paso N .. paso 1`), seguido siempre por `/system/scheduler remove [find name="..."]`, garantizando ejecución completa de todos los undos y autolimpieza.
- Restaura la posición exacta en tablas ordenadas (`ip/firewall/{filter,nat,mangle,raw}`, `ipv6/firewall/*`, `routing/filter/rule`, `queue/simple`) mediante restauración ascendente multi-DELETE con `:if` anidado idempotente y anclas candidatas `place-before=*NEXT_ID`, etiqueta creaciones con `[mcp-sm:<id>]` (o `name=`/`prefix~=` en `system/logging*`) y bloquea mutación/borrado sobre filas `dynamic=true`.
- Aplica **compensación activa REST LIFO** si el paso `K` falla con HTTP `4xx` manteniendo conectividad, soporta cancelación `AbortSignal`, detecta `SAFE_MODE_ALREADY_REVERTED` si el scheduler ya disparó y soporta la sonda opcional `verify_ping_target` (`/rest/ping`) junto a `GET /rest/system/identity` antes de desarmar el scheduler.
- Usa propuestas de un solo uso (TTL 5 min, código aleatorio de 128 bits, vinculadas estrictamente al `principal_id` planificador con protección `PROPOSAL_PRINCIPAL_MISMATCH`), `dry_run: true` sin consumir propuesta y **`MIKROTIK_APPROVAL_MODE`** (`auto` | `elicitation-required` | `code-only`): exige confirmación humana interactiva en UI (`elicitation/create`) cuando el cliente `stdio` la negocia, degradando limpiamente a `confirmation_code` en HTTP stateless (`POST /mcp`) sin colgar, mientras `elicitation-required` falla cerrado con `ELICITATION_UNAVAILABLE_ON_TRANSPORT`.

### 5. Redacción Recursiva, Widgets Anti-XSS, CIS Fail-Closed y OTLP/SARIF Cero-Secretos

- Toda salida de tools, recursos, logs (redactados **antes** de `search_text` para cerrar oráculos de existencia de secretos), exportaciones de cumplimiento, spans OTLP y errores (incluyendo `err.cause` y grafos DAG) pasa por `src/security/redactor.ts`, redactando **27** subcadenas secretas normalizadas más **5** tokens secretos acotados (`cak`, `cookie`, `set_cookie`, `pass`, `passwd`) (con separación `camelCase -> snake_case`, enmascarado de `Buffer`/`Uint8Array`, claves PEM, `Cookie`/`Set-Cookie` y credenciales URL con cualquier esquema incluso con `@`), preservando únicamente comunidades BGP allowlisted en Looking Glass y metadatos no secretos de política CIS.
- Los widgets interactivos (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) aplican CSP estricta SHA-256 (`default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-...'`) y escape HTML/SVG (`& < > " '`) sobre cada cadena procedente del router para prevenir XSS almacenado, validado en Chromium headless + `axe-core` incluyendo `iframe sandbox="allow-scripts"`.
- El motor CIS de 36 directivas falla cerrado (`FAIL_CLOSED`) ante HTTP `403` o errores en `/certificate/print` (`CIS-1.05`) y `/routing/bgp/template` (`CIS-2.05`/`2.06`), marca `FAIL` cuando un servicio TLS referencia un certificado ausente, y `mikrotik_plan_cis_remediation` separa menús protegidos (`user`, `certificate`, `routerboard`, `ip/ssh`) en `manual_only_directives`.
- Las exportaciones de cumplimiento (`mikrotik_export_compliance_sarif` y CLI `export-compliance`, con salida `2` bajo `--fail-on-critical` ante routers `offline`/`error`/`FAIL_CLOSED`) escriben **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** estrictamente en local (`0600`, solo `.sarif`/`.json`, digest SHA-256) con **cero push HTTP saliente** hacia backends externos.
- El exportador opcional OpenTelemetry OTLP/HTTP (`MCP_OTLP_ENDPOINT`, solo HTTPS o loopback, IPs DNS verificadas con `src/security/ipCidr.ts`) aplica una lista blanca estricta de **21 atributos** (`OTLP_ALLOWED_ATTRIBUTE_KEYS`), propagación `AsyncLocalStorage` + W3C `traceparent`, cola acotada de 256 spans con métrica `droppedSpans` y `redactSecrets()`.

### 6. Guardia SSRF, Transporte HTTP Endurecido, RBAC Multi-Operador y JWT Local

- Las consultas externas solo permiten `https://manual.mikrotik.com` (máximo 1 redirección controlada en el mismo origen), `https://services.nvd.nist.gov` y `https://registry.npmjs.org` (`doctor`/`upgrade`), cortándose incondicionalmente cuando `MIKROTIK_OFFLINE=true` (o `1`), validando traversal pre-URL, verificando IPs resueltas por DNS vía `src/security/ipCidr.ts` con agentes `undici` DNS-fijados seguros en streaming, cancelando streams en `ResponseTooLargeError` / 3xx y bloqueando IPs privadas/loopback/link-local/RFC1918/CGNAT/ULA/NAT64/6to4/Teredo/IPv4-compatible/IPv4-mapeado.
- Streamable HTTP stateless (`POST /mcp` más `GET`/`HEAD /healthz` restringido a `loopback ∪ MCP_HTTP_ALLOWED_CIDRS` con rate-limit dedicado y excluido de trazas OTLP) escucha en `MCP_HTTP_HOST` (`127.0.0.1` por defecto), evalúa `MCP_HTTP_ALLOWED_CIDRS` (vía `src/security/ipCidr.ts`) **antes** de revelar rutas/métodos, rechaza cabeceras `Origin` no confiables con HTTP `403`, exige `MCP_HTTP_TRUSTED_PROXY_CIDRS` cuando `MCP_HTTP_TRUST_PROXY=true` (ignorando `X-Forwarded-For`/`X-Forwarded-Proto` de pares no confiables), exige `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS` en bind no-loopback o tras proxy (protección DNS-rebinding y RFC 9728 Host Header Poisoning) y admite tres modos de autenticación:
  1. **RBAC multi-operador `0600` (`MCP_HTTP_SCOPED_TOKENS_FILE`):** secretos exclusivamente por `token_env` mapeados a `principal_id` legible, `role` (`viewer` | `operator` | `secops` | `admin`, exigiendo consistencia estricta rol-scope en los 4 roles), `scopes`, `toolset_profile`, `allowed_roles` y `allowed_tags`.
  2. **JWT asimétrico local (`MCP_HTTP_JWT_PUBKEY_PATH` + `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` obligatorios):** verifica firmas `ES256` (P-256) o `RS256` (`>= 2048` bits) localmente vía `node:crypto` fijado al tipo de clave cargada — rechazando incondicionalmente `alg: "none"`, ataques de confusión `HS*`, contradicciones rol-scope en los 4 roles y JWT sin scopes `mikrotik:*` explícitos (sin fallback a `viewer`), leyendo roles exclusivamente de `mcp_role`/`mikrotik_role`, validando `exp`/`nbf`/`iss`/`aud` con tolerancia de `30s` — y expone metadatos **RFC 9728** con URLs absolutas en `GET /.well-known/oauth-protected-resource`.
  3. **Bearer heredado (`MCP_HTTP_BEARER_TOKEN`):** token `>= 32` caracteres (fallo cerrado `RbacConfigError` si es menor o contiene caracteres de control) comparado con `crypto.timingSafeEqual` (`Bearer` insensible a mayúsculas).
- Rechaza `Content-Type` no JSON con `415 Unsupported Media Type`, emite cabeceras RFC/OWASP completas (`Referrer-Policy: no-referrer`, `Allow: POST`, `WWW-Authenticate`, `Retry-After`), aplica rate limiting compuesto pre/post-auth normalizado a `/64` en IPv6 (`60` lecturas/min, `15` mutaciones/min), limita cuerpos (incluyendo chunked) a `1 MiB` (`413` + `Connection: close`), aplica `headersTimeout`/`connectionsCheckingInterval` anti-Slowloris, drenaje limpio ante `SIGTERM` (`4500ms` HTTP / `5000ms` gracia CLI + flush auditoría/OTLP) y timeout `504` (`MCP_HTTP_REQUEST_TIMEOUT_MS`), y escribe auditoría NDJSON append-only `0600` anti-symlink (`MCP_HTTP_AUDIT_LOG_PATH`, `MCP_HTTP_AUDIT_MAX_BYTES`) con cola acotada, atribución `principal_id` y rotación `.1`.
- **Cadena de Suministro, OWASP ZAP Bloqueante en CI y SBOM CycloneDX 1.5 Offline:** Las publicaciones se realizan exclusivamente en `npmjs` + Official MCP Registry (`server.json` declara estrictamente 1 paquete `npm`; `Dockerfile` es solo para compilación local), validado con OWASP ZAP 2.15 bloqueante en CI de PR (`make qa-zap`, incluyendo sondas parametrizadas `tools/call`), evaluaciones Promptfoo offline reales (`$0`, `ai-evals/mcpOfflineProvider.mjs`), `pnpm audit --prod --audit-level=high`, Trivy FS IaC/secretos (cubriendo `scripts/` y todo `.env*` rastreado) y `reports/sbom.cdx.json` determinista offline (`make qa-sbom`).

---

## Documentación de Seguridad y Registros de Decisiones de Arquitectura (ADRs)

- [docs/SAFE_MODE_AND_SECURITY.es.md](docs/SAFE_MODE_AND_SECURITY.es.md) — Detalle de la guardia solo-lectura de 5 barreras, benchmark CIS de 36 directivas y ciclo de vida Safe Mode 60s.
- [ADR-0001: Arquitectura REST-Only Cero SSH](docs/adr/0001-rest-only-zero-ssh-architecture.md)
- [ADR-0002: Rollback Safe Mode 60s vía Scheduler](docs/adr/0002-safemode-scheduler-rollback.md)
- [ADR-0003: Diff de Configuración Dual-Mode](docs/adr/0003-dual-mode-config-diff.md)

---

## Reporte de Vulnerabilidades

**No** abras issues públicos en GitHub para reportar vulnerabilidades de seguridad.

Reporta sospechas de vulnerabilidades de forma privada mediante GitHub Security Advisories en:
`https://github.com/tecno-consultores/mcp-mikrotik-rest/security/advisories/new`

Incluye:

- Versión afectada y versión de RouterOS
- Pasos de reproducción o prueba de concepto
- Comportamiento esperado frente al comportamiento real de la frontera de seguridad

Confirmamos la recepción en menos de 48 horas y coordinamos la corrección y el aviso antes de la divulgación pública.
