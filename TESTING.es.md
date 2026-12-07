# Guía de Pruebas y Aseguramiento de Calidad (QA-11X Enterprise)

> [English](TESTING.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` aplica compuertas **QA-11X Enterprise**. Cada etapa corre en **contenedores Docker efímeros no-root** (Regla Cero) con `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, en modo offline (`--network none`) para pruebas unitarias, integración, lint, mutación y empaquetado.

---

## Compuertas y Umbrales de Calidad

| Compuerta                                  | Herramienta                                                            | Umbral                                                                                                                 | Modo           |
| ------------------------------------------ | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | -------------- |
| Tipado estricto                            | `tsc -p tsconfig.typecheck.json --noEmit`                              | `0` errores (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                                       | Docker Offline |
| Análisis estático y complejidad            | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`)      | `0` errores, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `max-depth <= 3` | Docker Offline |
| Formato                                    | `prettier --check`                                                     | `100%` conforme                                                                                                        | Docker Offline |
| Pruebas Unitarias, Seguridad e Integración | `vitest run --coverage` (`v8`)                                         | `>= 95%` statements, branches, functions y lines                                                                       | Docker Offline |
| Pruebas de Mutación                        | `stryker run` — **22 módulos críticos**                                | `MSI >= 80%` (`break: 80`, `perTest`, `ignoreStatic: true`, `concurrency: 4`)                                          | Docker Offline |
| Scripts Bash y Empaquetado                 | `shellcheck scripts/*.sh` + `bats test/*.bats`                         | `0` warnings ShellCheck + suite BATS aprobada                                                                          | Docker Offline |
| Contratos BDD Caja Negra                   | Karate `2.1.4` (`test/api_test.feature` sobre SUT HTTP en vivo)        | Escenarios HTTP aprobados (`200`/`401`/`403`/`405`/`415`/`429` + RFC 9728 `/.well-known/oauth-protected-resource`)     | Docker Offline |
| Carga, Estrés y Rate-Limit                 | `node test/load-test.mjs`                                              | `100/100` concurrentes OK, `0` 5xx, `p95 <= 500ms`, `429 Retry-After`                                                  | Docker Offline |
| DAST Activo OWASP                          | `node test/dast-audit.mjs` + `zap.yaml`                                | Todas las sondas OWASP verificadas (`XFF` spoof pre-ruta, `401`, `405`, `415`, `413`, `429` lote)                      | Docker Offline |
| Inyección de Caos                          | `node test/chaos-test.mjs` + perfil `pumba`                            | Blackhole TLS abortado en `< 200ms` (`ETIMEDOUT`) + partición de flota y circuit breaker aislados                      | Docker Offline |
| Smoke Contenedor de Producción             | `docker build` + `--read-only --cap-drop=ALL --network none`           | Ejecución no-root `UID 10001` (`--version` verificado) con `HEALTHCHECK`                                               | Docker         |
| Empaquetado y Smoke `.tgz`                 | `npm pack --dry-run` + extracción + symlink CLI                        | `dist/cli.js`, `assets/SKILL.md` (`< 20 KB`), `README.md` incluidos; sin `src/` ni `*.map`                             | Docker Offline |
| Seguridad SCA, IaC y Secretos              | `pnpm audit --prod --audit-level=high` + Trivy FS (`auditar-infra.sh`) | `0` vulnerabilidades, misconfigs (Dockerfile/Compose/CI) o secretos HIGH/CRITICAL                                      | Docker         |
| Arquitectura y Topología AST               | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manif.   | Grafo CALM válido (7 controles), `0` violaciones/ciclos AST + paridad SemVer/`mcpName` en 6 manif. y `npm`+`oci`       | Docker Offline |
| Validación en Hardware/CHR Real            | `scripts/live-chr-suite.mjs` + Escenarios manuales **31–35**           | `30/30` automatizados + `31–35` manuales v1.3.0 (`place-before`, multi-paso LIFO, `/console/inspect`, CIS, SARIF)      | Docker Lab     |

---

## Alcance de Mutación Stryker (22 Módulos Críticos, `MSI >= 80%`)

`stryker.config.json` cubre 22 módulos de seguridad, transporte, configuración y servicios de dominio:

- `src/security/**/*.ts` (`httpAuth.ts`, `rbac.ts`, `redactor.ts`, `ssrfGuard.ts`, `symlinkGuard.ts`)
- `src/mikrotik/`: `circuitBreaker.ts`, `client.ts`, `consoleInspect.ts`, `normalizers.ts`, `readonlyGuard.ts`, `safeMode.ts`
- `src/config/`: `env.ts`, `inventory.ts`
- `src/services/`: `certLifecycle.ts`, `changeBlueprints.ts`, `cis/evaluator.ts`, `cis/remediation.ts`, `complianceExport.ts`, `configDiff.ts`, `cveMatcher.ts`, `mutationPlanner.ts`
- `src/utils/pathGuard.ts`

---

## Comandos QA (Regla Cero — 1 Contenedor a la Vez)

```bash
# Refresco AST Graphify y auditoría topológica (.agents/boundaries.json, 0 ciclos)
./scripts/actualizar-grafos-graphify.sh

# Validación offline completa (lint, format, unit >=95%, bats, bdd, perf, dast, chaos, pack, gobernanza)
make qa-all

# Capas individuales Enterprise
make qa-bats
make qa-bdd
make qa-perf
make qa-dast
make qa-chaos
make qa-docker
make sync-governance

# Pruebas de mutación Stryker (22 módulos críticos, MSI >= 80%)
make qa-mutation

# Auditoría de dependencias + Trivy IaC/secretos/CVE
make qa-security

# Certificación Enterprise completa
make certify
```

Consulta [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md) para ejecutar la suite contra flotas MikroTik CHR dedicadas y los Escenarios manuales **31–35**.
