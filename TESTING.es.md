# Guía de Pruebas y Aseguramiento de Calidad (QA-11X Enterprise)

> [English](TESTING.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` aplica compuertas **QA-11X Enterprise**. Cada etapa corre en **contenedores Docker efímeros no-root** (Regla Cero) con `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, en modo offline (`--network none`) para pruebas unitarias, integración, lint, mutación y empaquetado.

---

## Compuertas y Umbrales de Calidad

| Compuerta                                  | Herramienta                                                            | Umbral                                                                                        | Modo           |
| ------------------------------------------ | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | -------------- |
| Tipado estricto                            | `tsc -p tsconfig.typecheck.json --noEmit`                              | `0` errores (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)              | Docker Offline |
| Análisis estático y complejidad            | `eslint --max-warnings 0` (`src/`, `tests/`, `scripts/`, `test/`)      | `0` errores, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`             | Docker Offline |
| Formato                                    | `prettier --check`                                                     | `100%` conforme                                                                               | Docker Offline |
| Pruebas Unitarias, Seguridad e Integración | `vitest run --coverage` (`v8`) — **101 pruebas**                       | `>= 95%` statements, branches, functions y lines (`98.66%` líneas verificado)                 | Docker Offline |
| Pruebas de Mutación                        | `stryker run` — **14 módulos críticos**                                | `MSI >= 80%` (`break: 80`, `80.11%` verificado en `4.478` mutantes)                           | Docker Offline |
| Scripts Bash y Empaquetado                 | `shellcheck scripts/*.sh` + `bats test/*.bats`                         | `0` warnings ShellCheck + `10/10` pruebas BATS aprobadas                                      | Docker Offline |
| Contratos BDD Caja Negra                   | Karate `2.1.4` (`test/api_test.feature` sobre SUT HTTP en vivo)        | `6/6` escenarios HTTP aprobados (`200`/`401`/`403`/`405`/`415`/`429`)                         | Docker Offline |
| Carga, Estrés y Rate-Limit                 | `node test/load-test.mjs`                                              | `100/100` concurrentes OK, `0` 5xx, `p95 <= 500ms` (`125ms` real), `429 Retry-After`          | Docker Offline |
| DAST Activo OWASP                          | `node test/dast-audit.mjs` + `zap.yaml`                                | `6/6` sondas OWASP verificadas (`XFF` spoof pre-ruta, `401`, `405`, `415`, `413`, `429` lote) | Docker Offline |
| Inyección de Caos                          | `node test/chaos-test.mjs` + perfil `pumba`                            | Blackhole TLS abortado en `< 200ms` (`ETIMEDOUT`) + partición de flota aislada                | Docker Offline |
| Smoke Contenedor de Producción             | `docker build` + `--read-only --cap-drop=ALL --network none`           | Ejecución no-root `UID 10001` (`--version` verificado) con `HEALTHCHECK`                      | Docker         |
| Empaquetado y Smoke `.tgz`                 | `npm pack --dry-run` + extracción + symlink CLI                        | `dist/cli.js`, `assets/SKILL.md`, `README.md` incluidos; sin `src/` ni `*.map`                | Docker Offline |
| Seguridad SCA, IaC y Secretos              | `pnpm audit --prod --audit-level=high` + Trivy FS (`auditar-infra.sh`) | `0` vulnerabilidades, misconfigs o secretos HIGH/CRITICAL                                     | Docker         |
| Arquitectura y Topología AST               | FINOS CALM (`mcp-mikrotik-rest.calm.json`) + Graphify AST + 6 manif.   | Grafo CALM válido, `0` violaciones/ciclos AST + paridad SemVer/`mcpName` en 6 manifiestos     | Docker Offline |
| Validación en Hardware/CHR Real            | `scripts/live-chr-suite.mjs` contra 7 CHRs (`7.21.5` y `7.25.2`)       | `30/30` escenarios en vivo (`0` fugas), incluyendo Escenario 30 auto-rollback natural de 30s  | Docker Lab     |

---

## Comandos QA (Regla Cero)

```bash
# Validación offline completa (lint, format, unit >=95%, bats, bdd, perf, dast, chaos, pack, gobernanza)
make qa-all

# Capas individuales Enterprise
make qa-bats
make qa-bdd
make qa-perf
make qa-dast
make qa-chaos
make qa-docker

# Pruebas de mutación Stryker (14 módulos, MSI >= 80%)
make qa-mutation

# Auditoría de dependencias + Trivy IaC/secretos/CVE
make qa-security

# Certificación Enterprise completa
make certify
```

Consulta [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md) para ejecutar la suite exhaustiva contra flotas MikroTik CHR dedicadas.
