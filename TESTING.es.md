# Guía de Pruebas y Aseguramiento de Calidad (QA-11X Enterprise)

> [English](TESTING.md) | **Español**

`@sinfallas/mcp-mikrotik-rest` aplica compuertas **QA-11X Enterprise**. Cada etapa corre en **contenedores Docker efímeros no-root** (Regla Cero) con `--rm --restart=no --security-opt=no-new-privileges:true --cap-drop=ALL`, en modo offline (`--network none`) para pruebas unitarias, integración, lint, mutación y empaquetado.

---

## Compuertas y Umbrales de Calidad

| Compuerta                                  | Herramienta                                                            | Umbral                                                                                           | Modo           |
| ------------------------------------------ | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | -------------- |
| Tipado estricto                            | `tsc -p tsconfig.typecheck.json --noEmit`                              | `0` errores (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`)                 | Docker Offline |
| Análisis estático y complejidad            | `eslint --max-warnings 0`                                              | `0` errores, `0` warnings, `complexity <= 5`, `sonarjs/cognitive-complexity <= 5`                | Docker Offline |
| Formato                                    | `prettier --check`                                                     | `100%` conforme                                                                                  | Docker Offline |
| Pruebas Unitarias, Seguridad e Integración | `vitest run --coverage` (`v8`)                                         | `>= 95%` statements, branches, functions y lines                                                 | Docker Offline |
| Pruebas de Mutación                        | `stryker run`                                                          | `MSI >= 80%` (`break: 80`) en los 9 módulos críticos de seguridad y dominio                      | Docker Offline |
| Empaquetado y Smoke `.tgz`                 | `npm pack --dry-run` + extracción + symlink CLI                        | `dist/cli.js`, `assets/SKILL.md`, `README.md` incluidos; sin `src/`, `*.map` ni archivos locales | Docker Offline |
| Seguridad SCA e IaC                        | `pnpm audit --prod --audit-level=high` + Trivy FS                      | `0` vulnerabilidades, misconfigs o secretos HIGH/CRITICAL                                        | Docker         |
| Arquitectura y Gobernanza                  | FINOS CALM (`architecture/mcp-mikrotik-rest.calm.json`) + Graphify AST | Grafo topológico sin ciclos + paridad SemVer/`mcpName`                                           | Docker Offline |
| Validación en Hardware/CHR Real            | `scripts/live-chr-suite.mjs`                                           | 23 suites en vivo contra CHRs RouterOS `7.21.5` y `7.25.2` (0 fugas de secretos)                 | Docker Lab     |

---

## Comandos QA (Regla Cero)

```bash
# Validación offline completa (typecheck, lint, format, build, unit >=95%, pack smoke, gobernanza)
make qa-all

# Pruebas de mutación Stryker (MSI >= 80%)
make qa-mutation

# Auditoría de dependencias + Trivy FS
make qa-security

# Certificación Enterprise completa
make certify
```

Consulta [docs/LIVE_CHR_TESTING.es.md](docs/LIVE_CHR_TESTING.es.md) para ejecutar la suite exhaustiva contra flotas MikroTik CHR dedicadas.
