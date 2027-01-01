# Hoja de Ruta (Roadmap)

> [English](ROADMAP.md) | **Español**

Hoja de ruta estratégica de `@sinfallas/mcp-mikrotik-rest` bajo gobernanza QA-11X Enterprise.

| Fase / Hito         | Versión        | Estado     | Resumen                                                                                              |
| ------------------- | -------------- | ---------- | ---------------------------------------------------------------------------------------------------- |
| Base                | `v1.0.0`       | Completado | Cliente REST HTTPS Zero-Trust, 25 tools, 36 directivas CIS, Safe Mode 60s, transporte dual           |
| Endurecimiento Vivo | `v1.1.0–1.1.1` | Completado | Flujo corporativo de 7 etapas, guía de flota de 6 routers, smoke Docker limpio contra npmjs          |
| Pirámide QA-11X     | `v1.2.0`       | Completado | Seguridad P0 TLS/HTTP/SSRF, semántica RouterOS v7, pirámide de 13 capas, 30 escenarios CHR en vivo   |
| MCP 2026 y RBAC     | `v1.3.0`       | Completado | Safe Mode multi-paso, 8 blueprints, remediación CIS, RBAC/JWT/RFC 9728, SARIF/RoSGrid, OTLP          |
| Enterprise 11X      | `v1.4.0`       | Completado | 9º blueprint `remote_syslog_siem`, Playwright+axe E2E, `perFile >= 95%`, Stryker 71 arch. >=80%      |
| Auditoría ZeroTrust | `v2.0.0`       | Completado | Cierre 42/42 auditoría: HTTP/JWT/baselines/air-gap fail-closed, `/healthz`, ZAP bloqueante CI, POSIX |
| Paridad Update      | `v2.1.0`       | Completado | Chequeo npm `update_check` anti-SSRF en `doctor`/`upgrade`, publicación local-only, `pnpm pack`      |
| Enterprise v3.0     | `v3.0.0–3.0.1` | Completado | Remediación 14 REQs + 3 rondas convergencia: SSRF/IPv6/Origin/RBAC, Safe Mode/CIS, evals offline     |
| Enterprise v3.1     | `v3.1.0`       | Completado | Dominios `modernV7` DoH/VRF/IPv6 ND, paridad CIS IPv6, mTLS REST, JWKS/OIDC y oleadas mantenimiento  |
| Safe Mode v3.1.1    | `v3.1.1`       | Completado | 15 singletons RouterOS v7, allowlist booleana `on-link`, diagnóstico elicitación y ergonomía CLI     |
| Consulta UX v3.2.0  | `v3.2.0`       | Completado | `next_offset`/`pagination_hint` guiados, `group_by` seguro en memoria y `dynamic` en `address-list`  |

---

## v1.0.0 — Base Completada

- [x] Cliente REST HTTPS Zero-Trust exclusivo para MikroTik RouterOS v7.13+ con pinning TOFU SHA-256 y tope `5 MiB`.
- [x] 25 Tools MCP `2025-03-26` (21 solo-lectura + 4 mutaciones opt-in fail-closed) con `TOOL_ANNOTATIONS` y `structuredContent`.
- [x] 10 Prompts SOP de NOC sanitizados y 3 Resources `mikrotik://` incluyendo `SKILL.md` embebido (`< 20 KB`).
- [x] Catálogo canónico de 36 directivas CIS RouterOS v7 (16 Base + 10 ISP + 10 CORP, fail-closed, exención CHR).
- [x] Correlación CVE NIST NVD v2.0 (`v4.0 -> v2.0`, `NVD_API_KEY` opcional, catálogo semilla offline).
- [x] `mikrotik_diff_config` modo dual (`rest_snapshot` determinista sin contadores volátiles + `export_file` con doble candado).
- [x] Motor Safe Mode 60s determinista sincronizado con `/rest/system/clock` y verbos REST/CLI reales de RouterOS v7.
- [x] Transporte dual (`stdio` con `QA-CLI-TTY-01` + Streamable HTTP stateless `POST /mcp`).
- [x] CLI completo de 8 subcomandos y manifiestos multi-ecosistema (`server.json`, Claude Plugin, Gemini Extension).
- [x] Certificación QA-11X Enterprise (`>= 95%` cobertura, `CC <= 5`, Stryker `MSI >= 80%`, FINOS CALM, Docker Regla Cero) y validación en vivo contra 7 CHRs (`7.21.5` y `7.25.2`).

---

## v1.1.0 y v1.1.1 — Endurecimiento Operativo y Hardware Real Completado

- [x] Suite de flujo de diagnóstico corporativo de 7 etapas y escenario #29 en CHR vivo (`tests/integration/corporateDiagnosticWorkflow.test.ts`).
- [x] Guía de flota de 6 routers, perfil privilegiado `mcp-rw`, expansión `~/` en instalación limpia y Quick Start verificado en RouterOS `7.13–7.25+`.
- [x] Smoke test limpio contra `registry.npmjs.org` en Docker (`scripts/smoke-npmjs-install.sh`).

---

## v1.2.0 — Endurecimiento Enterprise, Semántica RouterOS v7 y Pirámide QA-11X de 13 Capas Completada

- [x] Seguridad y Transporte P0: timeout explícito de handshake TLS TOFU (`ETIMEDOUT`), `MCP_HTTP_TRUSTED_PROXY_HOPS`, normalización IPv6 con IPv4 embebido, CIDR pre-ruta + `415 Content-Type` pre-parseo + cabeceras RFC HTTP, 34 rutas bloqueadas, 28 subcadenas secretas, auditoría NDJSON anti-symlink y 5 CVEs RouterOS v7 verificados en NVD con paginación v2.0 y caché negativa de 5 min.
- [x] Semántica real RouterOS v7 P1 en PoE `/monitor`, L1/SFP QSFP multilane, detección MTU 1500B DF, Looking Glass `/routing/route`, las 36 directivas CIS (`output.filter-chain`, perfiles WiFi, rechazo de `auth="simple"`), `configDiff` preservando orden firewall, extracción HTML Confluence y claves con punto / reversión `unset` en Safe Mode.
- [x] Pirámide Enterprise QA-11X completa de 13 capas (`101` tests Vitest `>= 95%`, Stryker ampliado a 14 módulos `80.11%` MSI, ShellCheck + 10 BATS, Karate 2.1.4 BDD, Carga/Estrés, DAST Activo + ZAP, Chaos + Pumba, Dockerfile `UID 10001` `--read-only`, Trivy IaC/Secretos, DAG AST limpio) más **30/30 escenarios CHR en vivo** incluyendo auto-rollback natural real de 30s (`r5`).

---

## v1.3.0 — MCP 2026 Enterprise, Safe Mode Multi-Paso, RBAC/JWT y Exportación de Cumplimiento Completada

- [x] Safe Mode 60s multi-paso (`1..10` ops) con rollback LIFO `:do {} on-error={}`, restauración exacta `place-before=*NEXT_ID` en tablas ordenadas, compensación activa REST `4xx` y verificación opcional `verify_ping_target`.
- [x] 8 plantillas tipadas (`firewall_address_list_entry`, `wireguard_peer_onboard`, `vlan_interface_provision`, `nat_port_forward`, `bgp_peer_admin_state`, `dhcp_static_lease`, `dns_static_record`, `ntp_client_hardening`) y planificador de auto-remediación CIS adaptado a versión (`mikrotik_plan_cis_remediation`).
- [x] Uso dual de `/rest/console/inspect` (pre-vuelo dentro de `mikrotik_plan_network_change` + `mikrotik_inspect_menu_schema` con caché LRU y fallback estático offline `7.13..7.25+`).
- [x] Mejoras MCP `2026`: `outputSchema` estricto en las 29 herramientas, `elicitation` adaptable con `MIKROTIK_APPROVAL_MODE` y widgets interactivos anti-XSS (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`).
- [x] Perfiles `MIKROTIK_TOOLSET_PROFILE`, RBAC HTTP multi-operador `0600` (`token_env`), verificación local JWT `ES256`/`RS256` (anti-confusión de algoritmos) y RFC 9728 `/.well-known/oauth-protected-resource`.
- [x] Circuit breaker por router (`CLOSED -> OPEN -> HALF_OPEN`) y paginación compacta (`offset`, `compact: true`, `proplist_hint`) en `mikrotik_query_readonly`.
- [x] Auditoría de ciclo de vida TLS `/certificate` (`mikrotik_get_router_health` y `doctor`) e inspección de dominios RouterOS modernos `v7.13–v7.25+` (`mikrotik_inspect_modern_v7`: `certificates`, `wireguard_vpn`, `ipsec_ikev2`, `containers`, `netwatch_v7`, `bgp_evpn_rpki`).
- [x] Líneas base firmadas criptográficamente (`SHA-256` + **Ed25519** detached `<baseline>.sig`) y captura local `0600` en `mikrotik_diff_config`.
- [x] Exportación masiva de cumplimiento de flota (`mikrotik_export_compliance_sarif` + CLI `export-compliance` local `0600` en **SARIF 2.1.0** o **RoSGrid Federation Bundle v1**, cero push externo) y telemetría OTLP opt-in cero-secretos (`MCP_OTLP_ENDPOINT`).
- [x] Empaquetado multi-transporte `server.json` (`npm` `stdio` + GHCR `oci` `streamable-http`), CI GitHub Actions fijado por SHA-40 (`qa-11x-pr.yml` + `publish.yml`), Stryker ampliado a 22 módulos, FINOS CALM `1.3.0` con 7 controles y Escenarios CHR 31–35.

---

## v1.4.0 — Endurecimiento Enterprise, Mutación Repo Completo, Playwright E2E y Paridad `npmjs`-Only Completada

- [x] Endurecimiento de seguridad Zero-Trust P0: guardias de escritura en disco (`output_file`, `save_golden_snapshot`), normalización CIDR IPv6 `%zone`, 9 flags CLI de secretos prohibidos, rate limit compuesto pre/post-auth, `413` chunked, timeout `504` (`MCP_HTTP_REQUEST_TIMEOUT_MS`), anti-Slowloris `connectionsCheckingInterval`, URLs absolutas RFC 9728 con IPv6 entre corchetes (`MCP_HTTP_PUBLIC_URL`) y validación unificada con `outputValidator.ts`.
- [x] Restauración multi-DELETE ascendente en Safe Mode, `:if` anidado idempotente + anclas candidatas, `SAFE_MODE_ALREADY_REVERTED`, `AbortSignal`, 9º blueprint tipado `remote_syslog_siem`, auto-remediación CIS ampliada (`CIS-1.05`/`1.15`/`1.16`/`3.10`) y 6º recurso `mikrotik://mutation/blueprints`.
- [x] Reclasificación de `mikrotik_plan_poe_aware_upgrade` como solo-lectura (`25` RO + `4` Mut = `29` herramientas, `5` RO / `6` RW recursos, `9` RO / `10` RW prompts) con promoción de `unknown_poe_load_parents` y 11 tablas anti-OOM de alta cardinalidad.
- [x] Widgets UI interactivos WCAG 2.1 AA (`mikrotik://ui/topology-l2`, `mikrotik://ui/cis-scorecard`) con CSP SHA-256, tablas enfocables por teclado, filtros, paginación y 24 aserciones E2E en Chromium headless + `axe-core` (`Dockerfile.qa` `qa-e2e`).
- [x] CLI compatible con JSONC (`mcp-config`, `uninstall` en 21 clientes IDE, respaldando comentarios originales en `.bak`), `doctor --strict`, `upgrade` en vivo contra npmjs, guardia Levenshtein en `install-skill` y completado `bash`/`zsh`/`fish` por subcomando.
- [x] Política de publicación exclusiva en `npmjs` (1 entrada `npm` en `server.json`, `Dockerfile` solo local con `HEALTHCHECK` HTTP/stdio vivo), SBOM CycloneDX `1.5` offline determinista (`make qa-sbom`), cobertura `perFile >= 95%` en las 4 métricas, Stryker en los 71 archivos fuente (`MSI >= 80%`, sin mutadores excluidos), 38/38 escenarios CHR automatizados (`--self-test-mock`) y paridad bilingüe 1:1 EN/ES bajo QA-11X Spec 19.

---

## v2.0.0 — Remediación Integral de Auditoría y Endurecimiento Zero-Trust Fail-Closed Completado

- [x] Cierre de seguridad Zero-Trust P0/P1: registros `Map` anti-prototype-pollution, `outputValidator.ts` fail-closed con `additionalProperties: false`, redacción `camelCase`/Buffer/PEM/Cookie, redacción de logs previa a búsqueda, módulo compartido `src/security/ipCidr.ts` + validación DNS SSRF, contratos fail-closed HTTP (`MCP_HTTP_TRUSTED_PROXY_CIDRS`, `MCP_HTTP_ALLOWED_HOSTS`, JWT `iss`+`aud`+`mikrotik:*`+`mcp_role`) y corte air-gap `MIKROTIK_OFFLINE`.
- [x] Endurecimiento de Safe Mode y concurrencia: denylist destructiva de 24 rutas, 14 atributos de script + regex, mutex por `router_id` + reserva atómica en `MutationPlanner`, limpieza blindada con `runWithoutRequestAbortSignal`, aislamiento `CLIENT_DISCONNECTED` en `HALF_OPEN`, CIS `FAIL_CLOSED` en `/certificate` y `/routing/bgp/template`, `save_golden_snapshot` fail-closed y drenaje limpio HTTP ante `SIGTERM`.
- [x] QA de mundo real y gobernanza Enterprise: sonda local `GET /healthz`, compuerta bloqueante OWASP ZAP 2.15 en CI de PR (`make qa-zap`), `MockRouterOsServer` estricto RouterOS v7, Playwright E2E sobre `readMikrotikResource` real + `iframe sandbox`, 15/15 Karate BDD, 14/14 DAST, Stryker en 72 archivos (`MSI >= 80%`), orquestador POSIX/Docker compartido `scripts/certify-11x.sh`, versionado dinámico en 6 manifiestos (`2.0.0`) y pruebas unitarias de paridad docs-código.

---

## v2.1.0 — Paridad `update_check` Anti-SSRF y Política de Publicación Local Completada

- [x] Añadido chequeo de versión npm con guardia SSRF (`update_check`, tope `64 KiB`, SemVer numérico estricto, redirecciones validadas y omisión air-gap) en `doctor` y `upgrade` (`SPEC-V202-UPDATE-CHECK`).
- [x] Eliminado `.github/workflows/publish.yml` para imponer publicación exclusivamente en Docker efímero local (`scripts/publicar-mcp.sh`), migrado `qa-pack` a `pnpm pack` y alineados los digests de Playwright `1.65.2` + `@axe-core/playwright`.

---

## v3.0.0 — Remediación Integral de Auditoría Enterprise, Fidelidad RouterOS v7 y QA de Mundo Real Completada

- [x] **Ola 1 (`REQ-301..REQ-306`):** Ciclo de vida streaming DNS-fijado en `undici` y bloqueo IPv6 SSRF fail-closed, aislamiento `AbortError` en circuit breaker, normalización SNI/Host IPv6 RFC 6066, HTTP `Origin` `403` + `/healthz` GET/HEAD con CIDR y rate-limit, consistencia rol-scope en los 4 roles RBAC, guardia solo-lectura de `41` rutas/`44` verbos + filtros en `ip/route`/`ipv6/route` + desacoplamiento `MIKROTIK_ALLOW_SYMLINKS`, fiabilidad OTLP stdio y CLI (`_npx`, Codex TOML, Antigravity, logger `BigInt`) y compuerta Mode 1 Tool-Poisoning `29/10/6`.
- [x] **Ola 2 (`REQ-307..REQ-311`):** `remote_syslog_siem` multi-regla OR + limpieza post-desarme + `CIS-1.15` endurecido, intersección de esquema en `DELETE` Safe Mode + `NON_RECONSTRUCTIBLE_DELETE` + re-armado del scheduler + `MutationPlanner` vinculado al principal, `CIS-1.06` fail-closed (`management_cidr`) + evaluadores CIS endurecidos + guardia `> 4 KiB` en golden baselines, mejoras v7 (BGP con punto, RPKI, IPsec, NVD, SFP, sondas, tasas Conntrack+IPv6) y widgets WCAG 2.1 AA con estados vacíos, arcos SVG bidireccionales y lienzo claro.
- [x] **Ola 3 (`REQ-312..REQ-313`):** Proveedor Promptfoo Node offline real (`$0`, `ai-evals/mcpOfflineProvider.mjs`) conectado a `Makefile`/CI, `scripts/qa-docker-smoke.sh` (`HEALTHCHECK` HTTP+stdio real + HTTPS interno), sondas `tools/call` en ZAP, aserciones endurecidas en Slowloris y Karate RBAC, Playwright E2E ampliado (+11 chequeos), BATS (`51/51`), captura `chr-7.18.2-nominal.json` ampliada, suites reales CLI/PTY/HTTP/29-tools/syslog UDP+TCP (`60/60` archivos Vitest, `346/346` tests, `75/75` archivos `>= 95%`) y `annotations.ts` reincorporado en `stryker.config.json`.
- [x] **Ola 4 (`REQ-314`):** Limpieza de gobernanza Thin-Repo QA-11X v3.27, paridad documental 1:1 EN/ES (`docs/TOOLS_REFERENCE.es.md` expandido 1:1 con EN), sincronización de 6 manifiestos a `3.0.0` con `BREAKING CHANGES`, permisos `0700`/`0600` en `.local-lab` y regeneración de Graphify AST + SBOM CycloneDX 1.5.

---

## v3.1.0 — Dominios Modern v7, Paridad CIS IPv6, mTLS, JWKS/OIDC Dinámico y Oleadas de Mantenimiento Completado

- [x] Nuevos dominios en `mikrotik_inspect_modern_v7`: DNS-over-HTTPS (`doh`), tablas de ruteo (`vrf`) y descubrimiento de vecinos IPv6 / SLAAC (`ipv6_nd`) (`REQ-315`).
- [x] Paridad completa de reglas firewall IPv6 dentro de `CIS-1.16` y `CIS-3.10` con soporte de remediación `/ipv6/firewall/filter` (`REQ-316`).
- [x] Autenticación mutua TLS (mTLS) nativa con certificados de cliente contra endpoints REST RouterOS v7 (`REQ-317`).
- [x] Rotación dinámica externa de llaves públicas JWKS / OIDC para verificación JWT en Streamable HTTP tras listas blancas HTTPS con pinning DNS anti-SSRF (`REQ-318`).
- [x] Orquestación programada de ventanas de mantenimiento multi-router (`mikrotik_plan_maintenance_waves`, 30.ª tool) con oleadas DAG de dependencia y compuertas de telemetría en vivo (`REQ-319`).

---

## v3.1.1 — Singletons Safe Mode, `on-link` Booleano Estricto y Diagnóstico de Elicitación Headless Completado

- [x] Ampliado `CANONICAL_SINGLETON_MENUS` con 15 singletons no destructivos RouterOS v7.13–7.25+ (`ipv6/nd/prefix/default`, `interface/bridge/settings`, `ip/dhcp-server/config`, `system/ntp/server`, etc.; excluyendo `system/watchdog`), esquemas offline en `consoleInspect.ts` y errores accionables `SINGLETON_REQUIRES_POST_SET` / `SINGLETON_DELETE_UNSUPPORTED` (`REQ-321`).
- [x] Eliminado el falso positivo `SCRIPT_ATTRIBUTE_BLOCKED` sobre el booleano RFC 4861 `on-link` (`yes|no|true|false`) exclusivamente en `ipv6/nd/prefix` e `ipv6/nd/prefix/default` en los 4 call sites de `safeMode.ts`, manteniendo fail-closed valores no booleanos y todos los atributos de script reales (`REQ-322`).
- [x] Diferenciados los códigos fail-closed de elicitación (`ELICITATION_DECLINED`, `ELICITATION_CANCELED`, `ELICITATION_UNAVAILABLE_ON_TRANSPORT`, `ELICITATION_TRANSPORT_ERROR`) en `mikrotik_apply_planned_change` y `mikrotik_reconnect_pppoe_session`, añadido `mcp-config --approval-mode` en 21 clientes + autocompletado Bash/Zsh/Fish y expuestos `approval_mode` / `approval_hint` informativos en `doctor` (`REQ-323`).

---

## v3.2.0 — Paginación Guiada, `group_by` Zero-Trust y Paridad `dynamic` en `address-list` Completado

- [x] Añadidos `next_offset` (`<= 10000`) y `pagination_hint` accionable en `mikrotik_query_readonly`, además de descripciones explícitas por propiedad en `inputSchema` manteniendo `limit: 1..100` uniforme (`REQ-325`, `REQ-328`).
- [x] Añadida agregación Zero-Trust en memoria `group_by` (`1..64` chars, validación plana libre de ReDoS, `.proplist: [group_by]` mínimo, redacción previa al conteo preservando `BGP_COMMUNITY_ALLOWLIST`, normalización `"(empty)"`, `Map` inmune a prototipos, orden determinista `count` DESC / `value` ASC, `groups[]` paginados con `items: []`) preservando íntegras las 5 barreras (`REQ-326`).
- [x] Añadido `'dynamic'` a `DEFAULT_HIGH_CARDINALITY_PROPLISTS` en `firewall/address-list` IPv4 e IPv6 (`REQ-327`).
