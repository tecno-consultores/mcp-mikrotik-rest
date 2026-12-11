# Guía de Pruebas y Aseguramiento de Calidad (QA-11X Enterprise)

> [English](TESTING.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` aplica compuertas **QA-11X Enterprise**. Cada etapa corre en **contenedores Docker efímeros no-root** (Regla Cero) con `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, en modo offline (`--network none`) para pruebas unitarias, integración, lint, mutación, Playwright E2E, SBOM y empaquetado.

---

## Compuertas y Umbrales de Calidad

| Compuerta                                  | Herramienta                                                               | Umbral                                                                                                                                        | Modo           |
| ------------------------------------------ | ------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| Tipado estricto                            | `tsc -p tsconfig.typecheck.json --noEmit`                                 | `0` errores (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                                              | Docker Offline |
| Análisis estático y complejidad            | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`)         | `0` errores, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3`                        | Docker Offline |
| Formato                                    | `prettier --check`                                                        | `100%` conforme en `.ts`, `.mjs`, `.json`, `.yml`, `.md`                                                                                      | Docker Offline |
| Pruebas Unitarias, Seguridad e Integración | `vitest run --coverage` (`v8`, `perFile: true`)                           | `perFile` `>= 95%` statements/branches/functions/lines en todos los archivos `src/` medidos (`100%` funciones)                                | Docker Offline |
| Pruebas de Mutación Repo Completo          | `stryker run` (`@stryker-mutator/vitest-runner`) — **72 archivos `src/`** | `MSI >= 80%` (`break: 80`, `perTest`, `ignoreStatic: true`, sin mutadores excluidos, caché incremental)                                       | Docker Offline |
| Scripts Bash, Empaquetado y Paridad        | `Dockerfile.qa` `qa-bash` (`shellcheck` + `bats test/*.bats`)             | `0` warnings ShellCheck (`scripts/*.sh` + `.agents/scripts/*.sh`) + todas las suites BATS aprobadas (`bash`/`zsh`/`fish`/`node` y gobernanza) | Docker Offline |
| Widgets E2E en Navegador y Accesibilidad   | `Dockerfile.qa` `qa-e2e` (Chromium Headless + `axe-core`)                 | `22/22` ejecuciones Chromium (`readMikrotikResource` vivo, XSS, `0` WCAG 2.1 AA, CSP SHA-256, filtros, teclado, `iframe`)                     | Docker Offline |
| Contratos BDD Caja Negra                   | Karate `2.1.4` (`test/api_test.feature` sobre SUT HTTP en vivo)           | `15/15` escenarios HTTP aprobados (`/healthz`, `200`/`401`/`403`/`405`/`415`/`429`, RBAC, RFC 9728)                                           | Docker Offline |
| Carga, Estrés y Rate-Limit                 | `node test/load-test.mjs`                                                 | `100/100` concurrentes JSON-RPC con payload verificado OK, `0` 5xx, `p95 <= 500ms`, `429 Retry-After`                                         | Docker Offline |
| DAST Activo OWASP y ZAP Bloqueante         | `node test/dast-audit.mjs` + `zap.yaml` (compuerta CI `make qa-zap`)      | `14/14` sondas OWASP (incl. XFF no confiable y `Host: evil.example`) + ZAP 2.15 `onFail: error` y chequeo JSON `riskcode >= 2`                | Docker Offline |
| Inyección de Caos                          | `node test/chaos-test.mjs` (cero `docker.sock` / cero `pumba`)            | `5/5` escenarios de fallo: blackhole TLS (`<= 2000ms`), partición de flota, circuit breaker, rollback por timeout en Safe Mode                | Docker Offline |
| Smoke Contenedor Local                     | `docker build` + `--read-only --cap-drop=ALL --network none`              | Imagen local no-root `UID 10001` (`2.0.0`), HTTP vivo `401` + `200 tools/list` + `GET /healthz` `200` + `HEALTHCHECK` salida `0`              | Docker         |
| Empaquetado y Smoke `.tgz`                 | `npm pack --dry-run` + extracción + symlink CLI                           | `dist/cli.js`, `assets/SKILL.md` (`< 20 KB`), `README.md` incluidos; sin `src/`, `implementacion.md` ni `*.map`                               | Docker Offline |
| Seguridad SCA, IaC, Secretos y SBOM        | `pnpm audit --prod --audit-level=high` + Trivy FS + CycloneDX `1.5` SBOM  | `0` CVEs/misconfigs/secretos HIGH/CRITICAL (incl. `.agents/scripts` y `.env*` rastreados) + `reports/sbom.cdx.json` offline                   | Docker         |
| Arquitectura y Topología AST               | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manif.      | Grafo CALM `2.0.0` válido (7 controles), `0` ciclos AST + paridad SemVer/`@version`/`mcpName` en 6 manifiestos (`npmjs`-only)                 | Docker Offline |
| Validación en Hardware/CHR Real            | `scripts/live-chr-suite.mjs` (`--self-test-mock` + laboratorio CHR)       | `38/38` escenarios automatizados (`place-before`, multi-paso LIFO, `/console/inspect`, `remote_syslog_siem`, CIS, SARIF, OTLP, RBAC, Ed25519) | Docker Lab     |

---

## Servidor Mock Hermético de RouterOS v7 (`tests/mocks/mockRouterOsServer.ts`)

Todas las interacciones RouterOS v7 se validan herméticamente sin red externa mediante `MockRouterOsServer` y `tests/helpers/realNetworkHarnesses.ts`:

- Genera por instancia un certificado TLS autofirmado ECDSA `prime256v1` en loopback (`127.0.0.1`) con huella SHA-256 calculada para pruebas reales de pinning TOFU.
- Simula la semántica REST `/rest/*` estricta de RouterOS v7: `GET`, `PUT` (creación con `.id` automático, rechazando `place-before`, `disabled: 'false'` por defecto), `PATCH` (actualización), `DELETE` (rechazando `dynamic=true` y borrados por nombre), `POST .../print` (objeto plano en singletons y arreglos en tablas con `.proplist` y `.query` RPN), derivación de llaves WireGuard, ejecución estricta de scripts CLI de rollback, latencia selectiva (`forcedDelayByPath`) y transmisión real de paquetes UDP syslog.
- Simula modos realistas de fallo: HTTP `403` (verificando fallo cerrado CIS y fallback estático de `/rest/console/inspect`), reintentos `429`/`503`, transiciones del circuit breaker por router, CHR vs RouterBOARD físico (`CIS-1.13`), rollback ascendente multi-DELETE con `place-before`, payloads `> 5 MiB` y truncamiento `>= 4 KiB` en `/rest/file`.

---

## Distribución de Suites de Prueba

- `tests/unit/securityAndUtils.test.ts` — Redactor de secretos (28 subcadenas incl. `camelCase`/Buffer/PEM/Cookie + 13 flags CLI prohibidos), guardia SSRF + `ipCidr.ts`, normalización CIDR IPv6 `%zone`, autenticación HTTP, rate-limit, rotación de auditoría, logger y rutas IDE.
- `tests/unit/outputValidator.test.ts`, `tests/unit/wave4Hardening.test.ts`, `tests/unit/docsParity.test.ts` — `outputValidator` fail-closed (`additionalProperties: false`, tipos desconocidos, claves prototipo), corte `MIKROTIK_OFFLINE`, rutas IDE/Hermes YAML y paridad código-documentación.
- `tests/unit/rbacAndJwt.test.ts` — RBAC `0600` (`token_env`), validación real JWT PEM `ES256`/`RS256` (`iss`/`aud` obligatorios, scopes `mikrotik:*` explícitos, `mcp_role`/`mikrotik_role`, rechazo `alg: "none"`/`HS256`), URLs absolutas RFC 9728 y visibilidad de flota por `ScopedPrincipal`.
- `tests/unit/otlpExporter.test.ts`, `tests/integration/otlpRealCollector.test.ts` — Exportador OTLP/HTTP JSON cero-secretos (`MCP_OTLP_ENDPOINT`, `MCP_OTLP_HEADERS`), lista blanca de **21 atributos**, herencia `AsyncLocalStorage` + W3C `traceparent`, validación DNS SSRF, cola acotada de 256 spans (`droppedSpans`) y sanitización.
- `tests/unit/configAndClient.test.ts`, `tests/unit/circuitBreaker.test.ts`, `tests/unit/consoleInspect.test.ts` — Inventario único/flota, permisos `0600`, cliente HTTPS, pinning TOFU, guardia de 11 tablas de alta cardinalidad, circuit breaker y `/rest/console/inspect` con TTL de 1h por router.
- `tests/security/adversarial.test.ts` — Matriz anti-prototype-pollution (`constructor`, `__proto__`, `prototype`, `toString`, `valueOf`, `hasOwnProperty`), oráculo de redacción previa en logs, path traversal, barras codificadas, caracteres de control, guardias Zero-Trust de escritura en disco (`output_file`, `save_golden_snapshot`), 13 flags CLI prohibidos, sanitización de prompts, evasión SSRF y spoofing HTTP.
- `tests/unit/services.test.ts`, `tests/unit/cisAllBranches.test.ts`, `tests/unit/safeModeAndMutations.test.ts`, `tests/unit/safeModeMultiStep.test.ts` — Diagnósticos, L1/SFP/L2 (`unknown_poe_load_parents`), BGP/OSPF/Looking Glass, ISP, 36 directivas CIS (`FAIL_CLOSED` en `/certificate` y `/routing/bgp/template`), NVD CVE, `configDiff` dual y Safe Mode multi-paso (`SAFE_MODE_ALREADY_REVERTED`, `AbortSignal`, multi-DELETE ascendente).
- `tests/unit/changeBlueprintsAndCisRemediation.test.ts`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts` — Los 9 blueprints tipados (`remote_syslog_siem` con envío real UDP syslog RFC3164/RFC5424), validación pre-vuelo, concurrencia mutex por router y auto-remediación CIS de ciclo completo.
- `tests/unit/complianceExport.test.ts`, `tests/unit/modernV7AndCerts.test.ts`, `tests/unit/signedBaselineAndCompactQuery.test.ts`, `tests/unit/cliLifecycle.test.ts`, `tests/unit/mcpProtocol2026.test.ts` — Exportación SARIF/RoSGrid, TLS `/certificate` y `modernV7`, líneas base firmadas (`save_golden_snapshot` fail-closed), CLI compatible con JSONC (`21` clientes IDE, `doctor --strict`, `upgrade` en vivo, `completion`), y `25 RO + 4 Mut = 29` tools + `5/6` recursos + `9/10` prompts + `outputValidator`.
- `tests/unit/perFileCoverageGaps.test.ts`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `tests/unit/mutationHardeningV140.test.ts`, `tests/unit/mutationKillPassV140.test.ts`, `tests/unit/mutationKillPass2V140.test.ts`, `tests/unit/mockRouterOsFidelity.test.ts`, `tests/integration/realTimeoutsAndSockets.test.ts` — Cierre de cobertura `perFile >= 95%` en las 4 métricas (`100%` funciones), fidelidad estricta RouterOS `7.21.5`/`7.25.2`, eliminación de mutantes (`MSI >= 80%` global sin aserciones artificiales) y arneses reales de sockets/timeouts/UDP/OTLP.
- `tests/integration/mcpE2e.test.ts`, `tests/integration/corporateDiagnosticWorkflow.test.ts`, `tests/integration/mcpHttpRbacAndElicitation.test.ts`, `tests/integration/wave5RealWorldContracts.test.ts`, `tests/integration/liveChrSelfTest.test.ts` — E2E MCP completo (`stdio` + HTTP + RBAC/JWT + elicitation + OTLP), `/healthz`, TLS SNI real, desconexión TCP real `CLIENT_DISCONNECTED` en `HALF_OPEN`, subproceso HTTP real ante `SIGTERM`, subproceso CLI `upgrade`, las 29 herramientas MCP, flujo corporativo de 7 etapas y auto-prueba mock `38/38` de `live-chr-suite`.
- `tests/e2e/uiWidgets.playwright.mjs` — 22 ejecuciones en Chromium headless + `axe-core` sobre HTML real de `readMikrotikResource` + payloads XSS (WCAG 2.1 AA, CSP SHA-256, filtro router, `.edge-dimmed`, `WARN`/paginación expandir/colapsar, `<details>`, navegación por teclado e `iframe sandbox="allow-scripts"` `postMessage`, vía `make qa-e2e`).
- `test/` (`api_test.feature`, `start-bdd-fixture.mjs`, `load-test.mjs`, `dast-audit.mjs`, `chaos-test.mjs`, `test_*.bats`) — Karate 2.1.4 BDD (`15/15`), Carga/Estrés (`100/100`), DAST OWASP activo (`14/14`), Caos (`5/5`) y suites BATS (`test_publicar-mcp`, `test_smoke-npmjs-install`, `test_qa_compose_topology`, `test_docs_and_governance_parity`, `test_shell_completions`, `test_maintenance_scripts`, `test_security_scripts`).

---

## Alcance de Mutación Stryker en Todo el Repositorio (72 Archivos, `MSI >= 80%`)

`stryker.config.json` muta el árbol completo `src/**/*.ts` (**72 archivos fuente**, excluyendo únicamente tipos declarativos, anotaciones estáticas, catálogo CIS estático y esquemas JSON estáticos, sin mutadores excluidos):

- `vitest.stryker.config.ts` ejecuta con `pool: 'threads', isolate: false`, `coverageAnalysis: "perTest"`, `ignoreStatic: true`, `incremental: true` (`.agents/.cache/stryker/incremental.json`) y `thresholds.break: 80`.
- Compuerta verificada en todo el repositorio: **`MSI >= 80%`** en los 72 archivos (`src/security/`, `src/mikrotik/`, `src/services/`, `src/mcp/`, `src/cli/`, `src/utils/`).

---

## Comandos QA (Regla Cero — 1 Contenedor a la Vez)

```bash
# Refresco AST Graphify y auditoría topológica (.agents/boundaries.json, 0 ciclos)
make qa-graph

# Validación offline completa (lint, format, unit perFile >=95%, bats, bdd, e2e, perf, dast, chaos, pack, gobernanza)
make qa-all

# Capas individuales Enterprise
make qa-bats
make qa-e2e
make qa-bdd
make qa-perf
make qa-dast
make qa-chaos
make qa-zap
make qa-docker
make qa-sbom
make sync-governance

# Pruebas de mutación Stryker (72 archivos src/, MSI >= 80%)
make qa-mutation

# Auditoría de dependencias + Trivy IaC/secretos/CVE
make qa-security

# Certificación Enterprise completa (orquestador POSIX/Docker compartido; también invocado por .agents/scripts/certify_task_completion.sh)
make certify
# O directamente sin GNU make:
bash ./scripts/certify-11x.sh
```

Consulta [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md) para ejecutar la suite de 38 escenarios contra flotas MikroTik CHR dedicadas o en modo `--self-test-mock`.
