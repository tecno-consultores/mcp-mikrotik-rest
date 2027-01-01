# Referencia Completa de la Superficie MCP (30 Tools, 9/10 Prompts SOP, 5/6 Resources y 9 Comandos CLI)

> [English](TOOLS_REFERENCE.md) | **Español** · [Volver al README](../README.es.md)

`@sinfallas/mcp-mikrotik-rest` implementa **Model Context Protocol (MCP `2025-03-26` + extensiones `2026`)** sobre `@modelcontextprotocol/sdk`. Cada una de las **30 herramientas** devuelve cargas duales `content` (texto JSON redactado) y `structuredContent`, declara **`outputSchema`** JSON Schema estricto y **`annotations`** MCP explícitas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), y valida parámetros estrictamente (JSON-RPC `-32602` ante tipos inválidos, booleanos en texto como `"false"`, `NaN`/`Infinity`, decimales donde se exige entero o bytes NUL `\x00`).

---

## 1. Herramientas Solo-Lectura (26 — Siempre Habilitadas, Filtrables por Perfil)

### 1.1 Inventario, Salud, Capa 1/2 y Topología (7 Tools)

#### 1. `mikrotik_list_routers`

- **Anotaciones:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- **Parámetros:** `status_filter?: "online" | "offline" | "all"`, `role_filter?: "EDGE_BGP" | "CORE" | "BRAS" | "ACCESS" | "CAPSMAN" | "CORP"`, `tag?: string`
- **Comportamiento:** Ejecuta sondeos HTTPS concurrentes acotados (máx. concurrencia `5`) contra `/rest/system/resource` y `/rest/system/identity` sobre la flota configurada (filtrada por `ScopedPrincipal` RBAC `allowed_roles` / `allowed_tags` cuando está activo), devolviendo disponibilidad, versión de RouterOS, modelo de placa, modo TLS (`tofu_pin | ca_bundle | system_ca | insecure_lab`), instantánea del **`circuit_breaker`** por router (`CLOSED | OPEN | HALF_OPEN`) y etiquetas sin exponer credenciales jamás.

#### 2. `mikrotik_get_router_health`

- **Parámetros:** `router_id: string`
- **Comportamiento:** Consolida `/rest/system/resource`, `/rest/system/health` (degradable en CHR), `/rest/system/routerboard` (degradable en CHR), `/rest/system/identity` y un resumen de ciclo de vida **TLS `/certificate`** sin claves privadas (`WARN < 30d`, `CRITICAL < 7d`/expirado, `soonest_expiry_days`) en porcentaje de CPU, uso de RAM/HDD, segundos de uptime, arquitectura, placa, sensores y versiones de firmware.

#### 3. `mikrotik_check_sfp_optical_ddm`

- **Parámetros:** `router_id: string`, `interface_name?: string`
- **Comportamiento:** Autodescubre hasta 16 interfaces SFP/SFP+/QSFP y ejecuta consultas de monitoreo óptico DDM (soportando carriles en arrays JSON), clasificando potencia Rx/Tx (dBm), corriente de polarización y temperatura en `OPTIMAL | WARNING | CRITICAL | NO_SIGNAL` (priorizando `NO_SIGNAL` por encima de `WARNING`). Degrada limpiamente en CHR virtuales sin hardware SFP.

#### 4. `mikrotik_inspect_interfaces_and_l1`

- **Parámetros:** `router_id: string`, `interface_names?: string[]`, `include_traffic_sample?: boolean (defecto true)`, `only_anomalies?: boolean (defecto false)`
- **Comportamiento:** Inspecciona contadores Ethernet L1/L2 (`rx-fcs-error`, `rx-drop`, `tx-drop`, `link-downs`, MTU/L2MTU, negociación degradada `10/100Mbps`, banderas `[R]/[D]/[X]/[I]`) más muestreos acotados `monitor-traffic`.

#### 5. `mikrotik_get_l2_topology`

- **Parámetros:** `router_id?: string`, `include_poe?: boolean (defecto true)`
- **Comportamiento:** Construye un grafo físico L2 a partir de `/rest/ip/neighbor` (MNDP/LLDP/CDP, resolviendo puertos miembro de bridge como `bridge,ether2` y filtrando auto-enlaces) y `POST /rest/interface/ethernet/poe/monitor` (`once: ""`, degradable en CHR) con detección de ciclos y aislamiento de routers fuera de línea en uno o múltiples nodos.

#### 6. `mikrotik_plan_poe_aware_upgrade`

- **Anotaciones:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true` (porque el opt-in `check_for_updates: true` dispara comprobaciones salientes de actualización en RouterOS)
- **Parámetros:** `router_ids: string[]`, `channel?: "stable" | "long-term" | "testing" | "development"`, `safety_stop_threshold_percent?: number [0.1..100]`, `check_for_updates?: boolean (defecto false)`
- **Comportamiento:** Planificador pasivo de actualizaciones en oleadas DAG inversas (`GET /rest/system/package/update` + topología L2/PoE -> hojas PoE primero, switches PoE/core al final; jamás reinicia). Los switches con carga PoE activa o desconocida se promueven a la oleada final en `unknown_poe_load_parents` con advertencias explícitas. Si `check_for_updates === true`, exige el doble candado de escritura en cada router antes de invocar `check-for-updates`.

#### 6b. `mikrotik_plan_maintenance_waves`

- **Anotaciones:** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`
- **Parámetros:** `router_ids: string[]`, `dependencies?: { router_id: string, depends_on: string }[]`, `window_start_utc: string`, `window_duration_minutes: int [5..1440]`, `max_parallel_per_wave?: int [1..20]`, `estimated_minutes_per_wave?: int [1..120]`, `telemetry_gates?: { max_cpu_pct?, min_free_memory_pct?, require_bgp_sessions_established?, max_interface_errors? }`
- **Comportamiento:** Calcula oleadas acíclicas de mantenimiento multi-router dentro de una ventana UTC programada, sondeando compuertas de telemetría previas al cambio (`/system/resource`, opcional `/routing/bgp/session` y contadores de errores `/interface`) y emitiendo `READY | BLOCKED_BY_TELEMETRY | WINDOW_EXCEEDED` con criterios de aborto post-cambio (estrictamente solo-lectura).

---

### 1.2 Consulta Universal Zero-Trust, Esquemas, RouterOS Moderno v7 y Routing (9 Tools)

#### 7. `mikrotik_query_readonly`

- **Parámetros:** `router_id: string`, `ros_path: string`, `filters?: Record<string, string>`, `proplist?: string[]`, `limit?: int [1..100] (defecto 50, tamaño de página)`, `offset?: int [0..10000] (defecto 0)`, `compact?: boolean (defecto false)`, `group_by?: string (1..64 caracteres cumpliendo ^\.?[a-z0-9]+(?:[.-][a-z0-9]+)*$)`
- **Comportamiento:** Motor universal Zero-Trust RouterOS v7 `POST /rest/<menu>/print` (más fallback solo-lectura de singletons) protegido por 5 barreras obligatorias (3x `decodeURIComponent` + NFKC, **41 rutas prohibidas**, **44 verbos mutantes + 12 prefijos**, **13** tablas anti-OOM de alta cardinalidad paginadas uniformemente a `limit <= 100` por página — NO un corte duro de la tabla — incluyendo `'dynamic'` en el `.proplist` por defecto de `ip/firewall/address-list` e `ipv6/firewall/address-list` y con `filters` obligatorios en `ip/route`, `ipv6/route`, `routing/route`, `ip/firewall/connection` e `ipv6/firewall/connection`, además de redacción recursiva `[REDACTED]` de 27 subcadenas + 5 tokens acotados preservando comunidades BGP allowlisted). Devuelve `total_available`, `offset`, `returned_count`, `total_returned`, `has_more`, `truncated`, `next_offset` opcional (cuando `has_more` y `offset + returned_count <= 10000`), `pagination_hint` accionable (cuando `has_more`), `proplist_hint` opcional en filas anchas y elimina contadores volátiles con `compact: true`. Cuando se especifica `group_by`, envía `.proplist: [group_by]` mínimo si se omite `proplist` (o añade `group_by` si falta en un `proplist` explícito), redacta cada valor en contexto `{ [group_by]: rawValue }` antes de contar en un `Map<string, number>` inmune a prototipos (normalizando ausentes/`null`/`""` a `"(empty)"`), ordena deterministamente (`count` DESC, `value` ASC), pagina los grupos con `limit`/`offset` y devuelve `group_by`, `total_groups`, `groups: [{ value, count }]` e `items: []`.

#### 8. `mikrotik_inspect_menu_schema`

- **Parámetros:** `router_id: string`, `menu_path: string`, `routeros_version?: string`
- **Comportamiento:** Inspector solo-lectura dual sobre `/rest/console/inspect` (`request: "syntax" | "child"`) que devuelve atributos exactos de RouterOS, comandos hijo y notas de renombrado por versión (ej., `address` -> `available-from` en `>= 7.24`). Cacheado en memoria por `(router_id, routeros_version, menu_path)` con caché LRU de TTL 1 hora; degrada limpiamente con advertencia a un diccionario estático embebido de compatibilidad RouterOS `7.13..7.25+` cuando `/rest/console/inspect` devuelve HTTP `403`. `/console` permanece permanentemente bloqueado dentro de `mikrotik_query_readonly`.

#### 9. `mikrotik_inspect_modern_v7`

- **Parámetros:** `router_id: string`, `domain: "certificates" | "wireguard_vpn" | "ipsec_ikev2" | "containers" | "netwatch_v7" | "bgp_evpn_rpki" | "doh" | "vrf" | "ipv6_nd"`, `stale_handshake_seconds?: int (defecto 180)`
- **Comportamiento:** Auditoría profunda solo-lectura de subsistemas modernos RouterOS `v7.13–v7.25+`:
  - `certificates`: ciclo de vida TLS `/certificate` (`WARN < 30d`, `CRITICAL < 7d`/expirado, RSA `< 2048` bits, usos `www-ssl`/`api-ssl`/`ipsec`/`acme`, cero claves privadas vía `.proplist` estricto).
  - `wireguard_vpn`: inventario de interfaces activas y peers (omitiendo interfaces deshabilitadas), handshakes estancados (`> stale_handshake_seconds`) y CIDRs `allowed-address` solapados (redactando claves).
  - `ipsec_ikev2`: perfiles IKEv2, propuestas, políticas (`ip/ipsec/policy`), peers activos y detección de cifrados débiles (`des`, `3des`, `blowfish`, `md5`, `sha1`, `modp768`, `modp1024`, `pfs-group=none`, modo IKEv1 `main`/`aggressive`).
  - `containers`: auditoría de estado/configuración/montajes de `/container` (sin tocar jamás `/container/envs`).
  - `netwatch_v7`: tipos de sonda `/tool/netwatch` (`icmp`, `http-get`, `https-get`, `tcp-conn`, `dns`, `simple`) y alertas caídas.
  - `bgp_evpn_rpki`: instancias/VPNs BGP EVPN y sesiones/estado de validación RPKI (`/routing/rpki/session`).
  - `doh`: verificación TLS DNS-over-HTTPS en `/ip/dns` (`verify-doh-cert`), esquema HTTPS obligatorio e higiene de `allow-remote-requests`.
  - `vrf`: asignación completa de interfaces en `/ip/vrf` y detección de tablas FIB personalizadas huérfanas en `/routing/table`.
  - `ipv6_nd`: higiene SLAAC/RDNSS, `ra-lifetime` y banderas `autonomous`/`on-link` en `/ipv6/nd` y `/ipv6/nd/prefix`.
  - Degrada limpiamente con `status: "UNSUPPORTED_ON_HARDWARE"` cuando no están instalados los paquetes opcionales.

#### 10. `mikrotik_inspect_routing_bgp_ospf`

- **Parámetros:** `router_id: string`, `protocol?: "bgp" | "ospf" | "all" (defecto "all")`
- **Comportamiento:** Inspecciona sesiones y conexiones BGP v7 (redactando `tcp-md5-key`) y vecinos e instancias OSPF v7 en paralelo.

#### 11. `mikrotik_query_bgp_looking_glass`

- **Parámetros:** `router_id: string`, `query_type?: "route" | "advertised" (defecto "route")`, `prefix?: string`, `peer_session?: string`
- **Comportamiento:** Consulta rutas BGP IPv4/IPv6 activas vía `/routing/route` o prefijos `advertised` filtrados en servidor solicitando atributos con punto de RouterOS v7 (`bgp.as-path`, `bgp.local-pref`, `bgp.med`, `bgp.ext-communities`, `bgp.large-communities`) y preservando explícitamente comunidades BGP allowlisted (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).

#### 12. `mikrotik_inspect_routing_deep`

- **Parámetros:** `router_id: string`, `dns_test_domain?: string`, `limit?: int [1..100] (defecto 50)`
- **Comportamiento:** Consolida sesiones BFD, conexiones BGP sanitizadas, reglas de filtro de ruteo v7, rutas inactivas IPv4/IPv6, MPLS/LDP/VPLS, servidores RADIUS sanitizados e inspección pasiva de caché DNS (`/rest/ip/dns` + `POST /rest/ip/dns/cache/print`, cero sondas ICMP activas).

#### 13. `mikrotik_run_live_diagnostic`

- **Parámetros:** `router_id: string`, `tool: "ping" | "traceroute"`, `target: string`, `count?: int [1..5] (defecto 4)`, `vrf?: string`, `src_address?: string`, `interface?: string`, `size?: int [28..1500]`, `do_not_fragment?: boolean`, `max_hops?: int [1..30]`, `ip_version?: "ipv4" | "ipv6"`
- **Comportamiento:** Ping/traceroute acotado con parseo real de microsegundos, espacios y decimales de RouterOS v7 (`"1ms316us"`, `"512us"`, `"1s250ms"` -> `rtt_min_ms`, `rtt_avg_ms`, `rtt_max_ms`, `packet_loss_pct`). Rechaza incompatibilidades literales IPv4/IPv6 con JSON-RPC `-32602` antes de tocar el router.

#### 14. `mikrotik_run_360_diagnostics`

- **Parámetros:** `router_id: string`, `target_ip: string`, `interface?: string`
- **Comportamiento:** Triaje integral 360° en una sola llamada: pings multi-MTU con DF (`64`, `512`, `1500 B` trama IPv4 completa -> `mtu_blackhole_detected`), correlación de `/rest/log` filtrada por destino/egress y `/rest/tool/torch` acotado a 2s sobre la interfaz de salida resuelta dinámicamente por LPM acotado en `ip/route`/`ipv6/route` (degradando limpiamente cuando falta el permiso `sniff`).

#### 15. `mikrotik_profile_router_performance`

- **Parámetros:** `router_id: string`, `include_profile?: boolean (defecto true)`, `duration_seconds?: int [1..3] (defecto 2)`, `force_on_high_cpu?: boolean (defecto false)`
- **Comportamiento:** Inspecciona la carga CPU por núcleo (alertando con núcleo individual `>= 90%`), estado FastPath/FastTrack/L3HW y `/rest/tool/profile` protegido por una guardia anti-saturación `CPU >= 95%` salvo booleano estricto `force_on_high_cpu === true`.

---

### 1.3 Subsistemas ISP, Auditoría CIS, CVEs, Exportación de Cumplimiento, Logs, Diff Firmado y Triaje (8 Tools)

#### 16. `mikrotik_detect_traffic_anomalies`

- **Parámetros:** `router_id: string`, `threshold_packets?: int (defecto 1000, alias preferido)`, `threshold_pps?: int (alias retrocompatible)`, `threshold_conns?: int (defecto 500)`
- **Comportamiento:** Evalúa `/rest/ip/firewall/connection/tracking` (IPv4 + IPv6 `total-ip6-entries` -> `conntrack.utilization_pct`) más muestreo acotado de conexiones por IP con `.proplist` mínimo en `/ip/firewall/connection` y `/ipv6/firewall/connection` (máx. `2000` filas dentro del tope `5 MiB` con advertencia explícita ante truncamiento, midiendo tasas reales `orig-rate`/`repl-rate` o delta de 2 muestras para `threshold_pps` e ignorando endpoints broadcast/no especificados).

#### 17. `mikrotik_inspect_isp_services`

- **Parámetros:** `router_id: string`, `scope: "ppp_bras" | "ipam_pools" | "qos_queues" | "switching_rogue_dhcp" | "sdwan_tunnels" | "wifi_rf"`, `limit?: int [1..100] (defecto 50)`
- **Comportamiento:** Inspecciona subsistemas ISP/corporativos especializados (usando `.proplist` sin secretos en `ppp/secret`) con limpieza `[REDACTED]` automática y degradación limpia en CHR.

#### 18. `mikrotik_get_router_logs`

- **Parámetros:** `router_id: string`, `limit?: int [1..500] (defecto 50)`, `severity_min?: "debug" | "info" | "warning" | "error" | "critical"`, `topic_contains?: string`, `topics?: string | string[] [1..16]`, `search_text?: string`
- **Comportamiento:** Lectura filtrada de `/rest/log/print` aplicando `redactSecrets()` **antes** de evaluar `search_text` y `total_matched` para impedir oráculos de existencia de secretos.

#### 19. `mikrotik_run_cis_audit`

- **Parámetros:** `router_id: string`, `profile?: "all" | "base" | "isp" | "corp" (defecto "all")`
- **Comportamiento:** Evalúa el **Benchmark CIS RouterOS v7 canónico de 36 directivas** (`16 Base + 10 ISP + 10 CORP`) con deduplicación de lecturas REST por auditoría, soporte `available-from` en RouterOS `>= 7.24`, exclusión de filas `dynamic="true"`, exención CHR automática en `CIS-1.13`, rechazo de reglas syslog rotas multi-severidad AND en `CIS-1.15`, `FAIL_CLOSED` ante HTTP `403` o errores en `/certificate/print` y `/routing/bgp/template`, y `evidence[]` sanitizada.

#### 20. `mikrotik_check_fleet_cves`

- **Anotaciones:** `openWorldHint: true` (cortada fail-closed cuando `MIKROTIK_OFFLINE=true` u `offline_only: true`)
- **Parámetros:** `router_id?: string`, `offline_only?: boolean (defecto false)`
- **Comportamiento:** Consulta NIST NVD v2.0 (`services.nvd.nist.gov`, `cpeName` paginado por conteo crudo, protegido contra SSRF, `NVD_API_KEY` opcional, caché positiva 24h + negativa 5 min), prioriza CVSS `Primary` `v4.0 -> v3.1 -> v3.0 -> v2.0`, filtra entradas `Rejected`/`negate`, preserva rangos CPE curados cuando NVD vivo devuelve _Awaiting Analysis_ sin rangos, reporta `unanalyzed_cves` y fusiona con el catálogo offline embebido de **5 CVEs RouterOS v7 verificados en NVD**.

#### 21. `mikrotik_export_compliance_sarif`

- **Anotaciones:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true` (escritura local opt-in `output_file` + consulta NVD online opcional)
- **Parámetros:** `format?: "sarif" | "rosgrid-bundle" (defecto "sarif")`, `router_id?: string`, `cis_profile?: "all" | "base" | "isp" | "corp" (defecto "all")`, `include_cve?: boolean (defecto true)`, `offline_cve_only?: boolean (defecto false)`, `output_file?: string`
- **Comportamiento:** Consolida hallazgos de flota (**36 directivas CIS + coincidencias CVE NIST NVD v2.0 + alertas de expiración TLS `/certificate`**) en JSON válido **SARIF 2.1.0** (`sarif-2.1.0.json`, con `kind: "resource"` y `executionSuccessful`) o **RoSGrid Federation Bundle v1** (`rosgrid-federation-bundle/v1`) con `sha256_digest`. El parámetro opcional `output_file` (solo `.sarif` o `.json`, rechazando `.rsc`/`.sha256`/`.sig`) escribe estrictamente en local con modo POSIX `0600` (aplicando guardias Zero-Trust anti-symlink y confinamiento al directorio de trabajo) — **cero push saliente** a backends externos.

#### 22. `mikrotik_router_triage_snapshot`

- **Parámetros:** `router_id: string`
- **Comportamiento:** Instantánea NOC compuesta en una sola llamada que combina salud/CPU, anomalías L1, resumen BGP/OSPF/BFD, utilización Conntrack, descartes QoS, `alerts[]` sintetizadas y logs recientes de error/críticos.

#### 23. `mikrotik_diff_config`

- **Anotaciones:** `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: false` (porque el opt-in `save_golden_snapshot` escribe localmente y `source="export_file"` ejecuta exportación en flash del router)
- **Parámetros:** `router_id: string`, `baseline_file_path?: string`, `compare_with_golden?: boolean (defecto false)`, `source?: "rest_snapshot" | "export_file" (defecto "rest_snapshot")`, `expected_baseline_sha256?: string`, `save_golden_snapshot?: boolean (defecto false)`, `write_sha256_sidecar?: boolean (defecto false)`, `allow_partial_snapshot?: boolean (defecto false)`, `force_overwrite_signed?: boolean (defecto false)`
- **Comportamiento:**
  - `source="rest_snapshot"` (defecto): Instantánea determinista pura solo-lectura que preserva el orden de reglas firewall (`filter`/`nat`/`raw`), acota `ip/route` (`?static=true`) y elimina contadores volátiles y filas `dynamic="true"`.
  - **Integridad de Líneas Base Firmadas:** Valida sidecar `.sha256` o `expected_baseline_sha256` (`BASELINE_DIGEST_MISMATCH`) **y** firma detached **Ed25519** opcional `<baseline>.sig` cuando está configurada `MIKROTIK_BASELINE_PUBKEY_PATH` (fallando cerrado con `BASELINE_SIGNATURE_INVALID`).
  - **Captura Golden Local Fail-Closed `0600`:** Activar `save_golden_snapshot: true` exige `allow_writes: true` en el router, rechaza exportaciones vacías o truncadas (`> 4 KiB`) así como snapshots con secciones `# unavailable` salvo `allow_partial_snapshot: true`, rehúsa sobrescribir baselines con sidecar `.sig` existente salvo `force_overwrite_signed: true`, y escribe atómicamente (`O_NOFOLLOW`/`O_EXCL`) dentro de `MIKROTIK_BASELINES_DIR` con modo `0600` (más sidecar `.sha256` opcional).
  - `source="export_file"`: Estrictamente protegido por el doble candado (`MIKROTIK_ENABLE_MUTATIONS=true` + `allow_writes=true`), limpia archivos temporales en `finally` bajo `runWithoutRequestAbortSignal` y emite `TRUNCATED_4KIB_WARNING` cuando `entry.size > 4095`.

---

### 1.4 Grounding Documental Oficial MikroTik (2 Tools)

#### 24. `mikrotik_search_docs`

- **Anotaciones:** `openWorldHint: true` (cortada fail-closed cuando `MIKROTIK_OFFLINE=true`)
- **Parámetros:** `query: string`, `category?: string`, `max_results?: int [1..10] (defecto 5)`
- **Comportamiento:** Busca en `https://manual.mikrotik.com/llms.txt` (caché RAM de 24h + índice embebido offline de RouterOS v7).

#### 25. `mikrotik_get_doc_topic`

- **Anotaciones:** `openWorldHint: true` (cortada fail-closed cuando `MIKROTIK_OFFLINE=true`)
- **Parámetros:** `doc_path_or_url: string`, `max_characters?: int [256..32000] (defecto 8000)`
- **Comportamiento:** Recupera documentación oficial desde `https://manual.mikrotik.com/docs/...` (convirtiendo HTML de Confluence a texto limpio legible) con lista blanca estricta anti-SSRF + validación DNS fijada (`ipCidr.ts`), máx. 1 redirección controlada en el mismo origen, timeout de 10s y límite de respuesta de `1 MiB`.

---

## 2. Herramientas de Mutación Opt-In (4 — Desregistradas por Defecto)

Deshabilitadas y ocultas de `tools/list` salvo que `MIKROTIK_ENABLE_MUTATIONS=true` (sin `--read-only`). Los routers en flota requieren adicionalmente `allow_writes: true`.

#### 26. `mikrotik_plan_network_change`

- **Parámetros:** `router_id: string`, `justification: string`, **exactamente un** modo de planificación:
  - Clásico de un paso: `ros_path`, `http_method: "PUT" | "PATCH" | "DELETE" | "POST"`, `payload`
  - Multi-paso (`1..10` ops): `steps: Array<{ ros_path, http_method, payload }>`
  - Blueprint tipado: `blueprint: { name, params }` (9 blueprints — ver Sección 3)
  - Opcionales: `verify_ping_target?: string` (IPv4/IPv6 literal), `routeros_version?: string`, `strict_schema_validation?: boolean`
- **Comportamiento:** Ejecuta validación pre-vuelo de esquema `/rest/console/inspect`, soporta menús singleton RouterOS v7 (`POST <menu>/set`, incl. `ipv6/nd/prefix/default`, `interface/bridge/settings`, `ip/dhcp-server/config`, `system/ntp/server`, etc.; rechaza `PATCH`/`DELETE` en singletons con `SINGLETON_REQUIRES_POST_SET` / `SINGLETON_DELETE_UNSUPPORTED`), permite `on-link` estrictamente booleano (`yes|no|true|false`) únicamente en `ipv6/nd/prefix` e `ipv6/nd/prefix/default` manteniendo bloqueados todos los atributos de script (`SCRIPT_ATTRIBUTE_BLOCKED`), captura estado `before` (intersecando atributos escribibles de `DELETE` con `ConsoleSchemaInspector`, fallando cerrado con `NON_RECONSTRUCTIBLE_DELETE` ante campos de script no vacíos y excluyendo filas `dynamic` de las anclas candidatas ascendentes `place-before=*NEXT_ID`), envuelve cada comando inverso LIFO en `:do { ... } on-error={}` + `/system/scheduler remove`, vincula la propuesta al `principal_id` planificador y almacena una propuesta efímera de un solo uso (`TTL 5 min`, código de confirmación de 128 bits) sin mutar el router.

#### 27. `mikrotik_apply_planned_change`

- **Anotaciones:** `destructiveHint: true`
- **Parámetros:** `proposal_id: string`, `confirmation_code: string`, `safemode_seconds?: int [10..300] (defecto 60)`, `dry_run?: boolean (defecto false)`
- **Comportamiento:** Adquiere el mutex de escritura por router y valida `safemode_seconds`, `principal_id` (`PROPOSAL_PRINCIPAL_MISMATCH`), doble candado y **`MIKROTIK_APPROVAL_MODE`** adaptable (`ELICITATION_DECLINED` vs `ELICITATION_CANCELED` vs `ELICITATION_UNAVAILABLE_ON_TRANSPORT` vs `ELICITATION_TRANSPORT_ERROR`, sugiriendo `MIKROTIK_APPROVAL_MODE=code-only` en hosts `stdio` headless/daemon sin modal UI) antes de consumir la propuesta; captura `armedAtMs` antes de leer `/rest/system/clock` y arma `/system/scheduler` (`policy="read,write,policy,test"`); ejecuta 1..10 pasos (aplicando compensación activa REST LIFO blindada ante abortos y re-armado del scheduler si el paso `K` recibe HTTP `4xx`, soportando `AbortSignal`); verifica `/rest/system/identity` + sonda opcional `verify_ping_target` (`/rest/ping`); desarma en éxito (`APPLIED_AND_VERIFIED`, limpiando prefijos temporales `[mcp-sm:...]` en logging tras desarmar) o reporta `SAFE_MODE_ALREADY_REVERTED` / `SAFE_MODE_ROLLBACK_TRIGGERED` ante timeout o corte de conectividad.

#### 28. `mikrotik_plan_cis_remediation`

- **Parámetros:** `router_id: string`, `profile?: "all" | "base" | "isp" | "corp" (defecto "all")`, `control_ids?: string[]`, `max_steps?: int [1..10]`, `management_cidr?: string`, `mgmt_interface_list?: string`, `ntp_servers?: string[]`, `syslog_server?: string`, `syslog_port?: int [1..65535]`, `justification?: string`, `verify_ping_target?: string`, `routeros_version?: string`, `strict_schema_validation?: boolean`
- **Comportamiento:** Requiere ambos scopes `mikrotik:audit` y `mikrotik:mutate` en modo RBAC. Ejecuta internamente una auditoría CIS actualizada (mientras que el helper interno del servicio valida `audit_report.router_id === router_id` cuando se suministra un reporte programáticamente) y compila controles auto-remediables fallidos (`CIS-1.04`, `1.06` exigiendo `management_cidr` explícito, `1.08`, `1.09`, `1.10`, `1.11`, `1.12`, `1.14`, `1.15` emitiendo 1 regla OR por tópico, `2.01..2.03` fusionados, `2.10`, `3.01`, `3.02`, `3.03`, `3.06`, `3.09`, `3.10`) en una propuesta Safe Mode multi-paso adaptada a la versión de RouterOS (`7.13–7.23` `address=` vs `>= 7.24` `available-from=`) lista para revisión y `mikrotik_apply_planned_change`, aislando limpiamente directivas protegidas/de alto riesgo — incluyendo `CIS-1.05` (`certificate`), `CIS-1.16` (`ip/firewall/filter` default input drop), `user`/`user/settings`, `system/routerboard`, `ip/ssh` y controles BGP/OSPF/SNMP/Wi-Fi/Bridge — además de `CIS-1.06` sin parámetros en `manual_only_directives`.

#### 29. `mikrotik_reconnect_pppoe_session`

- **Anotaciones:** `destructiveHint: true`
- **Parámetros:** `router_id: string`, `pppoe_username: string`, `reason: string`, `confirm?: boolean (defecto false)`
- **Comportamiento:** Previsualiza la sesión PPPoE activa cuando `confirm !== true`; reverifica y resuelve dinámicamente el `.id` en `/rest/ppp/active` dentro del mutex del router y desconecta únicamente cuando `confirm === true`.

---

## 3. Nueve Plantillas Tipadas de Cambio ("Blueprints" en `mikrotik_plan_network_change`)

| Blueprint                     | Menú(s) Destino                                          | Parámetros Requeridos                                         | Parámetros Opcionales                                                                                                                                 |
| ----------------------------- | -------------------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `firewall_address_list_entry` | `ip/firewall/address-list`, `ipv6/firewall/address-list` | `list` + `address` (`add`) \| `item_id` (`remove`)            | `action`, `ip_version`, `timeout`, `disabled`, `comment`                                                                                              |
| `wireguard_peer_onboard`      | `interface/wireguard/peers`                              | `interface`, `public_key`, `allowed_address`                  | `name`, `endpoint_address`, `endpoint_port`, `persistent_keepalive`, `preshared_key`, `disabled`, `comment`                                           |
| `vlan_interface_provision`    | `interface/vlan`, `ip/address`                           | `name`, `vlan_id`, `interface`                                | `mtu`, `ip_address`, `disabled`, `comment`                                                                                                            |
| `nat_port_forward`            | `ip/firewall/nat`                                        | `protocol`, `dst_port`, `to_addresses`                        | `to_ports`, `in_interface`, `in_interface_list`, `dst_address`, `src_address`, `src_address_list`, `place_before`, `disabled`, `comment`              |
| `bgp_peer_admin_state`        | `routing/bgp/connection`                                 | `connection_id`, `disabled`                                   | `comment`                                                                                                                                             |
| `dhcp_static_lease`           | `ip/dhcp-server/lease`                                   | `address`, `mac_address`                                      | `server`, `lease_time`, `disabled`, `comment`                                                                                                         |
| `dns_static_record`           | `ip/dns/static`                                          | `name`, `address` (A/AAAA) \| `cname` (CNAME) \| `text` (TXT) | `type`, `ttl`, `disabled`, `comment`                                                                                                                  |
| `ntp_client_hardening`        | `system/ntp/client`                                      | `servers`                                                     | `enabled`, `mode`, `vrf`                                                                                                                              |
| `remote_syslog_siem`          | `system/logging/action`, `system/logging`                | `remote_address`                                              | `action_name` (`^[A-Za-z0-9]{1,64}$`, falla cerrado si ya existe), `remote_port`, `topics` (1 regla OR separada por tópico), `bsd_syslog` (`>= 7.18`) |

---

## 4. Cinco Perfiles de Herramientas (`MIKROTIK_TOOLSET_PROFILE`)

Configura `MIKROTIK_TOOLSET_PROFILE` globalmente (defecto `full`) o por principal HTTP RBAC (`toolset_profile` en `MCP_HTTP_SCOPED_TOKENS_FILE` / claim JWT):

| Perfil         | Rol Operativo             | Alcance de Herramientas (Membresía Exacta en `src/mcp/toolProfiles.ts`)                                                                                                                                                                                                                                                                                                                                                                         |
| -------------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `full`         | Admin NOC / NetOps Senior | Las **30** tools (26 solo-lectura + 4 de mutación opt-in si el doble candado y los scopes lo permiten).                                                                                                                                                                                                                                                                                                                                         |
| `noc-l1`       | Triaje NOC Nivel 1        | **18** tools solo-lectura: `list_routers`, `get_router_health`, `check_sfp_optical_ddm`, `inspect_interfaces_and_l1`, `get_l2_topology`, `plan_poe_aware_upgrade`, `plan_maintenance_waves`, `query_readonly`, `run_live_diagnostic`, `run_360_diagnostics`, `profile_router_performance`, `detect_traffic_anomalies`, `get_router_logs`, `router_triage_snapshot`, `inspect_menu_schema`, `inspect_modern_v7`, `search_docs`, `get_doc_topic`. |
| `isp-bras`     | Operación ISP / BRAS      | **22** tools: las 18 de `noc-l1` + `inspect_isp_services` + opt-in `reconnect_pppoe_session`, `plan_network_change`, `apply_planned_change` (sin herramientas BGP/OSPF/Looking Glass).                                                                                                                                                                                                                                                          |
| `core-routing` | Routing Core / Backbone   | **23** tools: inventario, salud, SFP DDM, L1/L2, planificador PoE y oleadas de mantenimiento, `query_readonly`, `inspect_routing_bgp_ospf`, `query_bgp_looking_glass`, `inspect_routing_deep`, sondas live/360°, rendimiento, logs, triage, `diff_config`, esquemas, `modern_v7`, docs + opt-in `plan_network_change`, `apply_planned_change`.                                                                                                  |
| `secops-audit` | Auditoría SecOps          | **15** tools: `list_routers`, `get_router_health`, `query_readonly`, `get_router_logs`, `run_cis_audit`, `check_fleet_cves`, `diff_config`, `export_compliance_sarif`, `inspect_menu_schema`, `inspect_modern_v7`, `plan_maintenance_waves`, `search_docs`, `get_doc_topic` + opt-in `plan_cis_remediation`, `apply_planned_change`.                                                                                                            |

---

## 5. 9/10 Prompts SOP, 5/6 Resources `mikrotik://` y 9 Subcomandos CLI

### Prompts (`prompts/list`, `prompts/get`)

1. `sop_router_health_and_triage` (`router_id*`)
2. `sop_wan_routing_bgp_ospf_instability` (`router_id*`, `prefix?`)
3. `sop_security_cis_audit_and_drift` (`router_id*`)
4. `sop_topology_l2_and_poe_upgrade_plan` (`router_id?`)
5. `sop_cve_and_log_incident_response` (`router_id?`)
6. `sop_mikrotik_docs_grounding` (`topic_query*`)
7. `sop_cpu_saturation_triage` (`router_id*`)
8. `sop_cgnat_conntrack_exhaustion` (`router_id*`)
9. `sop_radius_pppoe_and_mpls_diagnostics` (`router_id*`)
10. `sop_safe_change_plan_and_safemode` (`router_id*`, `change_goal*`) — opt-in RW únicamente (oculto en modo solo-lectura o sin `mikrotik:mutate`)

### Resources (`resources/list`, `resources/read`)

1. `mikrotik://skill/noc-operator` (`text/markdown`, `< 20 KB`) — Manual operativo NOC embebido (`assets/SKILL.md`).
2. `mikrotik://fleet/inventory` (`application/json`) — Metadatos pasivos de flota, estado de circuit breaker y disponibilidad cacheada (cero secretos).
3. `mikrotik://fleet/topology/l2` (`application/json`) — Grafo L2 consolidado MNDP/LLDP/PoE de la flota.
4. `mikrotik://ui/topology-l2` (`text/html`) — Widget interactivo HTML/SVG WCAG 2.1 AA de topología L2/PoE con CSP SHA-256 y escape estricto `& < > " '`.
5. `mikrotik://ui/cis-scorecard` (`text/html`) — Widget interactivo HTML/SVG WCAG 2.1 AA de cumplimiento CIS de 36 directivas con CSP SHA-256, filtros y paginación de 50 filas.
6. `mikrotik://mutation/blueprints` (`application/json`) — Catálogo de esquemas tipados de los 9 blueprints Safe Mode (opt-in RW únicamente; oculto en modo solo-lectura o sin `mikrotik:mutate`).

### Subcomandos CLI (9)

1. `mcp-mikrotik-rest serve [--transport stdio|http] [--port 3000] [--read-only] [--stdio]`
2. `mcp-mikrotik-rest doctor [--offline] [--strict] [--json]` (incluye alertas de expiración TLS `/certificate` y código de salida estricto)
3. `mcp-mikrotik-rest init-inventory [--output <archivo>] [--force]`
4. `mcp-mikrotik-rest install-skill [--target auto|...] [--dry-run] [--json]` (con guardia Levenshtein contra errores tipográficos)
5. `mcp-mikrotik-rest mcp-config [--client <nombre|auto|all>] [--print|--install]` (alias `print-config`; parseo compatible con JSONC y respaldo `.bak` en 21 clientes)
6. `mcp-mikrotik-rest upgrade [--cache-only] [--target auto] [--offline] [--dry-run] [--json]` (chequeo en vivo contra npmjs + limpieza de caché `_npx`)
7. `mcp-mikrotik-rest uninstall [--scope global|workspace|all] [--client <nombre|all>]` (parseo compatible con JSONC y respaldo `.bak`)
8. `mcp-mikrotik-rest completion <bash|zsh|fish>` (autocompletado por subcomando)
9. `mcp-mikrotik-rest export-compliance --format <sarif|rosgrid-bundle> --output <archivo> [--router <id>] [--profile all|base|isp|corp] [--online-cve] [--fail-on-critical]` (sale con código `1` ante inventario vacío y `2` bajo `--fail-on-critical` cuando cualquier router está crítico, `offline`, en `error` o `FAIL_CLOSED`)
