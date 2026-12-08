# Referencia Completa de la Superficie MCP (29 Tools, 9/10 Prompts SOP, 5/6 Resources y 9 Comandos CLI)

> [English](TOOLS_REFERENCE.md) | **Español** · [Volver al README](../README.es.md)

`@sinfallas/mcp-mikrotik-rest` implementa **Model Context Protocol (MCP `2025-03-26` + extensiones `2026`)** sobre `@modelcontextprotocol/sdk`. Cada una de las **29 herramientas** devuelve salida dual `content` (JSON redactado) + `structuredContent`, declara **`outputSchema`** JSON Schema estricto y `annotations` MCP explícitas (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), y valida parámetros estrictamente (JSON-RPC `-32602` ante tipos inválidos, strings `"false"`, `NaN`/`Infinity`, floats donde se exige entero o bytes NUL `\x00`).

---

## 1. Herramientas Solo-Lectura (25 — Siempre Habilitadas, Filtrables por Perfil)

### 1.1 Inventario, Salud, Capa 1/2 y Topología (6 Tools)

1. **`mikrotik_list_routers`** (`status_filter?`, `role_filter?`, `tag?`) — Sondeo HTTPS concurrente acotado (máx. 5 en paralelo) sobre `/rest/system/resource` e `identity` filtrado por `ScopedPrincipal` RBAC; reporta estado, versión RouterOS, modelo, modo TLS/TOFU y estado **`circuit_breaker`** (`CLOSED | OPEN | HALF_OPEN`) sin exponer credenciales.
2. **`mikrotik_get_router_health`** (`router_id`) — Consolida CPU%, RAM/HDD, uptime, arquitectura, sensores, RouterBOARD (degradación limpia en CHR) y resumen de ciclo de vida **TLS `/certificate`** (`WARN < 30d`, `CRITICAL < 7d`/expirado, sin claves privadas).
3. **`mikrotik_check_sfp_optical_ddm`** (`router_id`, `interface_name?`) — Autodescubre hasta 16 puertos SFP/QSFP y clasifica DDM óptico (`OPTIMAL | WARNING | CRITICAL | NO_SIGNAL`) con degradación limpia en CHR.
4. **`mikrotik_inspect_interfaces_and_l1`** (`router_id`, `interface_names?`, `include_traffic_sample?: true`, `only_anomalies?: false`) — Contadores L1/L2 (CRC/FCS, drops, `link-downs`, velocidad degradada `10/100Mbps`, flags `[R]/[D]/[X]/[I]`) + muestreo `monitor-traffic`.
5. **`mikrotik_get_l2_topology`** (`router_id?`, `include_poe?: true`) — Grafo L2 físico vía `/rest/ip/neighbor` (MNDP/LLDP/CDP, puertos bridge `bridge,ether2`, sin auto-enlaces) y `POST /rest/interface/ethernet/poe/monitor` (`once: ""`), con detección de ciclos y aislamiento ante caídas.
6. **`mikrotik_plan_poe_aware_upgrade`** (`router_ids[]`, `channel?`, `safety_stop_threshold_percent?`, `check_for_updates?: false`) — Planificador solo-lectura en oleadas DAG inversas (hojas PoE primero, switches/core al final; promueve switches con carga desconocida a `unknown_poe_load_parents` con advertencias; jamás reinicia dispositivos).

### 1.2 Consulta Universal Zero-Trust, Esquemas, RouterOS Moderno v7 y Routing (9 Tools)

7. **`mikrotik_query_readonly`** (`router_id`, `ros_path`, `filters?`, `proplist?`, `limit?: 50 [1..100]`, `offset?: 0`, `compact?: false`) — Motor universal `POST /rest/<menu>/print` (y singletons) protegido por las 5 barreras de seguridad (3x `decodeURIComponent` + NFKC, **34 rutas prohibidas**, **35 verbos + 12 prefijos**, **11** tablas anti-OOM y **28 subcadenas** `[REDACTED]`). Devuelve `total_available`, `offset`, `has_more`, `proplist_hint` y elimina contadores volátiles con `compact: true`.
8. **`mikrotik_inspect_menu_schema`** (`router_id`, `menu_path`, `routeros_version?`) — Inspector solo-lectura de `/rest/console/inspect` (`syntax` | `child`) con caché LRU por `(router_id, routeros_version, menu_path)` TTL 1h y fallback estático offline `7.13..7.25+` ante HTTP `403` (manteniendo `/console` bloqueado en `mikrotik_query_readonly`).
9. **`mikrotik_inspect_modern_v7`** (`router_id`, `domain: certificates|wireguard_vpn|ipsec_ikev2|containers|netwatch_v7|bgp_evpn_rpki`, `stale_handshake_seconds?: 180`) — Inspección profunda de dominios RouterOS `v7.13–v7.25+`: certificados TLS sin claves privadas, handshakes estancados y `allowed-address` solapadas en WireGuard, cifrados débiles IPsec/IKEv2, `/container` (jamás `/container/envs`), Netwatch v7 y BGP EVPN/RPKI con degradación `UNSUPPORTED_ON_HARDWARE`.
10. **`mikrotik_inspect_routing_bgp_ospf`** (`router_id`, `protocol?: bgp|ospf|all`) — Sesiones/conexiones BGP v7 (redactando `tcp-md5-key`) y vecinos/instancias OSPF v7 consultados en paralelo.
11. **`mikrotik_query_bgp_looking_glass`** (`router_id`, `query_type?: route|advertised`, `prefix?`, `peer_session?`) — Looking Glass BGP IPv4/IPv6 sobre `/routing/route` y prefijos anunciados preservando comunidades allowlisted (`bgp-communities`, `communities`, `ext-communities`, `large-communities`).
12. **`mikrotik_inspect_routing_deep`** (`router_id`, `dns_test_domain?`, `limit?: 50 [1..100]`) — BFD, BGP sanitizado, filtros v7, rutas inactivas IPv4/IPv6, MPLS/LDP/VPLS, RADIUS sanitizado y caché DNS pasiva (`/rest/ip/dns/cache/print`, cero sondas ICMP).
13. **`mikrotik_run_live_diagnostic`** (`router_id`, `tool: ping|traceroute`, `target`, `count?: 4 [1..5]`, `vrf?`, `src_address?`, `interface?`, `size?: [28..1500]`, `do_not_fragment?`, `max_hops?: [1..30]`, `ip_version?: ipv4|ipv6`) — Ping/traceroute acotado con parseo real de microsegundos RouterOS v7 (`"1ms316us"`, `"512us"`, `"1s250ms"`) y rechazo `-32602` ante incompatibilidad IPv4/IPv6 literal.
14. **`mikrotik_run_360_diagnostics`** (`router_id`, `target_ip`, `interface?`) — Ping multi-MTU DF (`64`, `512`, `1500 B` trama IPv4 completa -> `mtu_blackhole_detected`), correlación filtrada de `/rest/log` y `/rest/tool/torch` acotado 2s sobre egress dinámico (degradación limpia sin permiso `sniff`).
15. **`mikrotik_profile_router_performance`** (`router_id`, `include_profile?: true`, `duration_seconds?: 2 [1..3]`, `force_on_high_cpu?: false`) — CPU por núcleo (`>= 90%`), FastPath/FastTrack/L3HW switch offload y `/rest/tool/profile` con guardia anti-saturación `CPU >= 95%`.

### 1.3 Subsistemas ISP, CIS (36), CVE NVD, Exportación SARIF/RoSGrid, Logs, Diff Firmado y Triage (8 Tools)

15. **`mikrotik_detect_traffic_anomalies`** (`router_id`, `threshold_packets?: 1000`, `threshold_pps?: 1000`, `threshold_conns?: 500`) — Saturación Conntrack IPv4/IPv6 (`utilization_pct`) + muestreo acotado de conexiones por IP origen/destino con `.proplist` mínimo (máx. `2000` filas, ignorando broadcast/no especificados).
16. **`mikrotik_inspect_isp_services`** (`router_id`, `scope: ppp_bras|ipam_pools|qos_queues|switching_rogue_dhcp|sdwan_tunnels|wifi_rf`, `limit?: 50`) — Inspección especializada ISP/corporativa (incluyendo `/ip/pool/used`, `wireguard_peers` y CAPsMAN) con redacción y degradación limpia en CHR.
17. **`mikrotik_get_router_logs`** (`router_id`, `limit?: 50 [1..500]`, `severity_min?`, `topic_contains?`, `search_text?`) — Lectura filtrada y redactada de `/rest/log/print`.
18. **`mikrotik_run_cis_audit`** (`router_id`, `profile?: all|base|isp|corp`) — Motor canónico de **36 directivas CIS RouterOS v7** (`16 Base + 10 ISP + 10 CORP`) con memoización por auditoría, `output.filter-chain` + plantillas BGP, perfiles WiFi, soporte `available-from` (`>= 7.24`), exclusión de filas `dynamic="true"`, exención CHR en `CIS-1.13` y modo `FAIL_CLOSED` ante HTTP `403`.
19. **`mikrotik_check_fleet_cves`** (`router_id?`, `offline_only?: false`) — Motor NIST NVD v2.0 paginado (`cpeName`, prioridad `Primary` CVSS `v4.0 -> v3.1 -> v3.0 -> v2.0`, filtro `Rejected`/`negate`, caché 24h + caché negativa 5 min) fusionado con **5 CVEs RouterOS v7 verificados en NVD** offline.
20. **`mikrotik_export_compliance_sarif`** (`format?: sarif|rosgrid-bundle`, `router_id?`, `cis_profile?: all`, `include_cve?: true`, `offline_cve_only?: false`, `output_file?`) — Consolida hallazgos CIS + CVE NVD + TLS `/certificate` en **SARIF 2.1.0** o **RoSGrid Federation Bundle v1** con digest `sha256_digest` y escritura local opcional `0600` (con guardias Zero-Trust anti-symlink/confinamiento y **cero push externo**).
21. **`mikrotik_router_triage_snapshot`** (`router_id`) — Snapshot NOC compuesto en 1 llamada (salud/CPU, anomalías L1, BGP/OSPF/BFD comparando `bgp/connection` vs `bgp/session`, Conntrack, `qos_drops_count`, `alerts[]`, `degraded_probes[]` y logs críticos).
22. **`mikrotik_diff_config`** (`router_id`, `baseline_file_path?`, `compare_with_golden?: false`, `source?: rest_snapshot|export_file`, `expected_baseline_sha256?`, `save_golden_snapshot?: false`, `write_sha256_sidecar?: false`) — Snapshot declarativo puro REST por defecto (preservando orden firewall y filtrando contadores volátiles), verificación criptográfica `.sha256` / `expected_baseline_sha256` + firma detached **Ed25519** `<baseline>.sig` vía `MIKROTIK_BASELINE_PUBKEY_PATH` (`BASELINE_SIGNATURE_INVALID`), captura local `0600` (`save_golden_snapshot`), y modo `export_file` bajo doble candado.

### 1.4 Grounding Documental Oficial MikroTik v7 (2 Tools)

23. **`mikrotik_search_docs`** (`query`, `category?`, `max_results?: 5 [1..10]`) — Búsqueda sobre `manual.mikrotik.com/llms.txt` (caché 24h + índice canónico offline embebido).
24. **`mikrotik_get_doc_topic`** (`doc_path_or_url`, `max_characters?: 8000 [256..32000]`) — Recuperación y limpieza HTML Confluence desde `https://manual.mikrotik.com/docs/...` con guardia anti-SSRF estricta (máx. 1 redirección controlada en el mismo origen, 10s, `1 MiB`).

---

## 2. Herramientas de Mutación Opt-In (4 — Desactivadas por Defecto)

Solo se exponen cuando `MIKROTIK_ENABLE_MUTATIONS=true` (sin `--read-only`) y en flota requieren además `allow_writes: true` en el router objetivo:

26. **`mikrotik_plan_network_change`** (`router_id`, `justification`, modo único: clásico `ros_path`/`http_method`/`payload`, multi-paso `steps` `1..10` o `blueprint: { name, params }` entre 9 blueprints; opcionales `verify_ping_target`, `routeros_version`, `strict_schema_validation`) — Ejecuta validación pre-vuelo `/rest/console/inspect`, captura estado previo y anclas ascendentes multi-DELETE (`place-before=*NEXT_ID` en tablas ordenadas), envuelve cada undo LIFO en `:do { ... } on-error={}` + `/system/scheduler remove` y crea propuesta efímera de un solo uso (TTL 5 min).
27. **`mikrotik_apply_planned_change`** (`proposal_id`, `confirmation_code`, `safemode_seconds?: 60 [30..300]`, `dry_run?: false`) — Aplica **`MIKROTIK_APPROVAL_MODE`** (`auto` pide `elicitation/create` en `stdio` y degrada a `confirmation_code` en HTTP stateless), arma `/system/scheduler` según `/rest/system/clock`, ejecuta 1..10 pasos con compensación activa REST LIFO ante HTTP `4xx` y soporte `AbortSignal`, verifica `/rest/system/identity` + `verify_ping_target` (`/rest/ping`) y desarma en éxito o reporta `SAFE_MODE_ALREADY_REVERTED` / `SAFE_MODE_ROLLBACK_TRIGGERED`.
28. **`mikrotik_plan_cis_remediation`** (`router_id`, `profile?: all`, `control_ids?`, `max_steps?: 1..10`, `management_cidr?`, `mgmt_interface_list?`, `ntp_servers?`, `syslog_remote?`, `justification?`, `verify_ping_target?`) — Exige scopes `mikrotik:audit` + `mikrotik:mutate`; traduce hallazgos CIS fallidos (`1.04`, `1.05`, `1.06`, `1.09`, `1.10`, `1.14`, `1.15`, `1.16`, `2.10`, `3.03`, `3.10`, etc.) en propuestas Safe Mode multi-paso adaptadas a versión (`7.13–7.23` vs `>= 7.24`) separando menús protegidos en `manual_only_directives`.
29. **`mikrotik_reconnect_pppoe_session`** (`router_id`, `pppoe_username`, `reason`, `confirm?: false`) — Vista previa con `confirm !== true`; desconexión dinámica por `.id` solo con `confirm === true`.

---

## 3. 9 Plantillas Tipadas ("Blueprints" en `mikrotik_plan_network_change`)

| Blueprint                     | Menú(s) Destino                                          | Parámetros Requeridos                                         | Parámetros Opcionales                                                                                                                    |
| ----------------------------- | -------------------------------------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `firewall_address_list_entry` | `ip/firewall/address-list`, `ipv6/firewall/address-list` | `list` + `address` (`add`) \| `item_id` (`remove`)            | `action`, `ip_version`, `timeout`, `disabled`, `comment`                                                                                 |
| `wireguard_peer_onboard`      | `interface/wireguard/peers`                              | `interface`, `public_key`, `allowed_address`                  | `name`, `endpoint_address`, `endpoint_port`, `persistent_keepalive`, `preshared_key`, `disabled`, `comment`                              |
| `vlan_interface_provision`    | `interface/vlan`, `ip/address`                           | `name`, `vlan_id`, `interface`                                | `mtu`, `ip_address`, `disabled`, `comment`                                                                                               |
| `nat_port_forward`            | `ip/firewall/nat`                                        | `protocol`, `dst_port`, `to_addresses`                        | `to_ports`, `in_interface`, `in_interface_list`, `dst_address`, `src_address`, `src_address_list`, `place_before`, `disabled`, `comment` |
| `bgp_peer_admin_state`        | `routing/bgp/connection`                                 | `connection_id`, `disabled`                                   | `comment`                                                                                                                                |
| `dhcp_static_lease`           | `ip/dhcp-server/lease`                                   | `address`, `mac_address`                                      | `server`, `lease_time`, `disabled`, `comment`                                                                                            |
| `dns_static_record`           | `ip/dns/static`                                          | `name`, `address` (A/AAAA) \| `cname` (CNAME) \| `text` (TXT) | `type`, `ttl`, `disabled`, `comment`                                                                                                     |
| `ntp_client_hardening`        | `system/ntp/client`                                      | `servers`                                                     | `enabled`, `mode`, `vrf`                                                                                                                 |
| `remote_syslog_siem`          | `system/logging/action`, `system/logging`                | `remote_address`                                              | `action_name` (`^[A-Za-z0-9]{1,64}$`), `remote_port`, `topics`, `bsd_syslog` (`remote-log-format=syslog` en RouterOS `>= 7.18`)          |

---

## 4. 5 Perfiles de Herramientas (`MIKROTIK_TOOLSET_PROFILE`)

| Perfil         | Rol Operativo             | Alcance de Herramientas                                                                                                                 |
| -------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `full`         | Admin NOC / NetOps Senior | Las 25 tools solo-lectura (+ 4 de mutación si el doble candado y los scopes lo permiten).                                               |
| `noc-l1`       | Triaje NOC Nivel 1        | Inventario, triage, salud/certs, SFP DDM, interfaces L1, topología L2, planificador PoE, sondas live/360°, rendimiento, logs y docs.    |
| `isp-bras`     | Operación ISP / BRAS      | Inventario, triage, salud, subsistemas ISP BRAS/IPAM/QoS, anomalías conntrack/CGNAT, BGP/OSPF, Looking Glass, logs y PPPoE (opt-in).    |
| `core-routing` | Routing Core / Backbone   | Inventario, BGP/OSPF, Looking Glass, routing profundo (BFD/MPLS/VRF), modern v7 EVPN/RPKI, L1/SFP/L2, sondas live/360°, esquemas/docs.  |
| `secops-audit` | Auditoría SecOps          | Inventario, CIS 36 reglas, CVEs NIST NVD, modern v7/certs TLS, diff firmado, exportación SARIF/RoSGrid, remediación CIS (opt-in), logs. |

---

## 5. 9/10 Prompts SOP, 5/6 Resources (`mikrotik://`) y 9 Subcomandos CLI

- **Prompts SOP (9 RO / 10 RW):** `sop_router_health_and_triage`, `sop_wan_routing_bgp_ospf_instability`, `sop_security_cis_audit_and_drift`, `sop_topology_l2_and_poe_upgrade_plan`, `sop_cve_and_log_incident_response`, `sop_mikrotik_docs_grounding`, `sop_cpu_saturation_triage`, `sop_cgnat_conntrack_exhaustion`, `sop_radius_pppoe_and_mpls_diagnostics`, más opt-in `sop_safe_change_plan_and_safemode` (solo RW).
- **Resources (5 RO / 6 RW):** `mikrotik://skill/noc-operator` (`assets/SKILL.md` `< 20 KB`), `mikrotik://fleet/inventory` (pasivo, cero secretos), `mikrotik://fleet/topology/l2` (grafo MNDP/LLDP/PoE), `mikrotik://ui/topology-l2` (widget WCAG 2.1 AA con CSP SHA-256), `mikrotik://ui/cis-scorecard` (widget WCAG 2.1 AA con CSP SHA-256), más opt-in `mikrotik://mutation/blueprints` (catálogo de los 9 blueprints, solo RW).
- **Subcomandos CLI (9):** `serve`, `doctor [--strict]` (con alertas TLS `/certificate`), `init-inventory`, `install-skill` (guardia Levenshtein), `mcp-config` (`print-config`, parseo compatible con JSONC y respaldo `.bak` en 21 clientes), `upgrade` (en vivo contra npmjs), `uninstall` (parseo compatible con JSONC y respaldo `.bak`), `completion` (por subcomando), **`export-compliance --format sarif|rosgrid-bundle --output <archivo> [--online-cve]`** (`0600` local).
