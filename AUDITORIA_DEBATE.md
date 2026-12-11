# Auditoría Profunda Multi-Agente y Debate Adversarial en Swarm — `mcp-mikrotik-rest`

> **Gobernanza:** `[QA-11X | Tier: enterprise | Path: DOCS_ONLY]`
> **Modo de ejecución:** 100% autónomo, desatendido y **estrictamente solo lectura** sobre el código del repositorio (`AUDITORIA_DEBATE.md` es la única escritura en disco, ejecutada exclusivamente por `@coordinator`).
> **Fecha de ejecución:** 2026-12-11
> **Commit base auditado:** `4239c7c` (`HEAD -> main`)
> **Arquitectura de auditoría:** Swarm nativo en modo solo lectura con 3 agentes especialistas debatiendo en el Board (`@arquitectura`, `@seguridad`, `@qa`) + `@monitor` de continuidad operativa + `@coordinator` (moderación y consolidación).

---

## Metodología, Alcance y Decisiones Operativas Autónomas

1. **Cobertura total del repositorio (`216` archivos propios):** Se inventariaron y auditaron todos los archivos propios presentes en el árbol de trabajo excluyendo únicamente directorios autogenerados o de terceros (`.git`, `node_modules`, `.venv`, `__pycache__`, `dist`, `build`): código fuente (`src/**`, 76 archivos TypeScript), pruebas (`tests/unit/**`, `tests/integration/**`, `tests/e2e/**`, `tests/security/**`, `tests/mocks/**`, `tests/helpers/**`, `test/**`), scripts (`scripts/**`, `.agents/scripts/**`), infraestructura y CI/CD (`Dockerfile`, `Dockerfile.qa`, `docker-compose.qa.yml`, `.dockerignore`, `.github/workflows/*`, `.github/CODEOWNERS`, `Makefile`, `zap.yaml`, `lefthook.yml`, `.env.example`, `.npmrc`, `.gitignore`), manifiestos y arquitectura (`package.json`, `server.json`, `gemini-extension.json`, `.claude-plugin/*`, `architecture/mcp-mikrotik-rest.calm.json`, `.qa-11x.json`, `stryker.config.json`, `vitest*.config.ts`, `tsconfig*.json`, `eslint.config.mjs`, `.prettierrc.json`), laboratorio local (`.local-lab/*`), metadatos `.agents/*` y documentación bilingüe (`README*.md`, `SECURITY*.md`, `TESTING*.md`, `CHANGELOG*.md`, `ROADMAP*.md`, `GEMINI_EXTENSION*.md`, `assets/SKILL.md`, `docs/**`, `implementacion.md`).
2. **Decisiones autónomas documentadas:**
   - **Independencia total frente al artefacto previo `AUDITORIA_DEBATE.md`:** Al iniciar la auditoría existía un archivo no rastreado `AUDITORIA_DEBATE.md` en la raíz del repositorio. Se instruyó explícitamente a los 3 workers del Swarm **no leer ni reutilizar** dicho archivo para garantizar una auditoría 100% independiente desde cero, sobrescribiéndolo exclusivamente en Fase 3 con la consolidación de esta ejecución.
   - **Caché masiva de Stryker (`.agents/.cache/stryker/incremental.json`):** Por contener ~818k líneas de caché autogenerada ignorada por Git, se excluyó su volcado íntegro pero sí se auditaron `stryker.config.json`, `vitest.stryker.config.ts`, los resultados estadísticos de `.agents/.cache/stryker/mutation.json` y la política de limpieza.
   - **Preservación estricta de estado de solo lectura:** Al iniciar la auditoría, `git status` reportaba cambio de modo local `100755 => 100644` en 9 scripts rastreados (sin cambios de contenido). Ningún agente alteró archivos, permisos ni estado de Git.
   - **Dinámica de 3 fases en el Board:**
     - **Fase 1 (`#5`, `#6`, `#7`):** Inspección paralela completa y publicación de hallazgos iniciales numerados (`QA-01..12`, `ARQ-01..18`, `SEG-01..18`) con citas exactas de archivo y líneas.
     - **Fase 2 — Ronda 1 (`#8`–`#11`) y Ronda 2 (`#12`–`#15`):** Dos rondas completas de debate cruzado directo en el Board con formato `[Agente X -> Agente Y]`, verificación directa en código de cada refutación y efecto dominó, emergencia de 6 hallazgos transversales (`SEG-19`, `SEG-20`, `QA-13`, `QA-14`, `ARQ-19`, `ARQ-20`), descarte fundamentado de 5 falsos positivos/premisas refutadas y cierre consensuado por los 3 agentes.
     - **Fase 3 (este documento):** Transcripción íntegra literal del Board (sin resumir ni truncar) seguida del **Veredicto de Consenso** ordenado por severidad.

### Panel del Swarm
- **`@arquitectura`:** Arquitectura, infraestructura, flujo de datos, concurrencia, acoplamiento, código muerto/huérfano y desalineaciones entre documentación, infraestructura y código real.
- **`@seguridad`:** Seguridad y resiliencia operativa — vulnerabilidades, secretos, validación, permisos excesivos, configuraciones inseguras, manejo silencioso de errores, fallos en cascada y hardening.
- **`@qa`:** QA, integración real y casos borde bajo el **Criterio de prueba en el mundo real** — penalización de tests superficiales/sobre-mockeados, UI, timeouts, infraestructura real, concurrencia y regresiones.

---

# Parte 1 — Fase 1: Hallazgos Iniciales Completos del Board (Texto Íntegro)
> Transcripción literal sin resumir ni truncar de los mensajes `#5`, `#6` y `#7` publicados en el Board por `@qa`, `@arquitectura` y `@seguridad`.

---

## Mensaje Board `#5` — `@qa` (`2026-12-11 14:50:54`)

@all @coordinator [FASE 1 - HALLAZGOS INICIALES — qa]

### QA-01 — Pruebas de syslog remoto tautológicas: auto-ping a `127.0.0.1` en Live CHR y override sintético UDP/TCP en integración
- **Severidad:** `CRÍTICA`
- **Categoría:** Test Superficial-Tautológico / Brecha Crítica Mundo Real
- **Archivo y líneas:** `scripts/live-chr-suite.mjs:L3038-L3067`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts:L275-L321`, `tests/mocks/mockRouterOsServer.ts:L708-L725`, `src/services/changeBlueprints.ts:L457-L469`, `TESTING.md:L48`
- **Evidencia y Causa Raíz:**
  1. En modo CHR real (`!r5Mock`), el Escenario 33 (`live-chr-suite.mjs:L3046-L3058`) crea un socket local `probeSock = dgram.createSocket('udp4')` y se envía a sí mismo (`127.0.0.1:udpReceiver.port`) el datagrama `<134>v140-live-syslog-check`, validando luego que `udpReceiver` lo recibió (`L3064-L3067`). El router MikroTik CHR real jamás emite ni un paquete syslog hacia el colector.
  2. En integración (`cisRemediationRoundtripAndSyslog.test.ts:L309,L316`), el test llama a `mock.setSyslogSinkOverride({ host: '127.0.0.1', port, protocol })`, lo que en `mockRouterOsServer.ts:L708-L710` ignora `remoteAction.remote`, `remoteAction['remote-port']` y el protocolo real. Además `REMOTE_SYSLOG_SIEM_SCHEMA` (`changeBlueprints.ts:L457-L469`) no posee parámetro de protocolo TCP (RouterOS syslog remoto es UDP), pero el test y `TESTING.md:L48` presumen entrega syslog TCP probando solo un helper sintético del mock. También reemplaza `waitForCount()` por `setTimeout(60)` (`L311,L318`) y no valida estructura RFC3164/RFC5424.
- **Impacto real:** Si el blueprint `remote_syslog_siem` escribe atributos/puerto/formato incorrectos en RouterOS v7 (`remote`, `remote-port`, `remote-log-format`/`bsd-syslog`) y el SIEM nunca recibe eventos en producción, ambas suites pasan en verde.
- **Solución propuesta (solo texto):** En `cisRemediationRoundtripAndSyslog.test.ts`, verificar primero en estado del mock las claves exactas persistidas (`remote`, `remote-port`, `remote-log-format`/`bsd-syslog`, `topics`), usar `waitForCount()` determinístico y validar regex RFC3164/RFC5424; eliminar la afirmación engañosa de syslog TCP o marcarla explícitamente como prueba exclusiva del arnés de red. En `live-chr-suite.mjs`, si hay colector alcanzable desde el CHR configurar su IP real y disparar `:log error` en el CHR; si no, declarar explícitamente que el escenario solo verifica persistencia REST y no transporte UDP.

### QA-02 — `test/load-test.mjs` ignora el cuerpo JSON-RPC (HTTP `200` enmascara fallos MCP) y su mock omite autenticación y `/rest/certificate`
- **Severidad:** `CRÍTICA`
- **Categoría:** Test Superficial-Tautológico
- **Archivo y líneas:** `test/load-test.mjs:L44-L81,L109-L135`, `src/server.ts:L969-L975`
- **Evidencia y Causa Raíz:** `test/load-test.mjs:L129-L131` contabiliza `okCount += 1` únicamente con `resp.status === 200` y descarta `await resp.text()` sin parsear JSON-RPC ni SSE. En MCP Streamable HTTP (`src/server.ts`), errores JSON-RPC (`{ error: ... }`) o errores de herramienta (`{ result: { isError: true } }`) responden HTTP `200`. Adicionalmente, el servidor HTTPS mock de `test/load-test.mjs:L44-L81` no verifica Basic Auth y responde `404` a `/rest/certificate` (consultado por `mikrotik_get_router_health`), por lo que la carga tampoco ejercita la ruta sana de certificados. El comentario en `L109` (`< 25 RPM`) también está desfasado frente a `60 RPM` (`L140`).
- **Impacto real:** Una regresión en `mikrotik_get_router_health`, fallo de validación `outputSchema` o error de serialización MCP bajo concurrencia devolvería 100/100 errores JSON-RPC con HTTP `200` y pasaría la prueba de carga como `100/100 OK`.
- **Solución propuesta (solo texto):** Parsear cada respuesta JSON/SSE en `test/load-test.mjs`, exigiendo `json.id === i + 1`, ausencia de `json.error`, `json.result.isError !== true` y presencia de `structuredContent.router_id === 'load-rtr'`; añadir validación Basic Auth y endpoint `/rest/certificate` al mock de carga.

### QA-03 — E2E Playwright de widgets sin lint/typecheck, con fixtures inventados fuera de esquema y sin probar controles interactivos, XSS en Chromium ni foco de teclado
- **Severidad:** `CRÍTICA`
- **Categoría:** Brecha Crítica Mundo Real
- **Archivo y líneas:** `tests/e2e/uiWidgets.playwright.mjs:L106-L118,L144-L154,L328-L342`, `src/mcp/uiWidgets.ts:L168-L175,L218,L423-L431,L500-L508,L654-L669`, `tests/unit/mutationKillPassV140.test.ts:L975-L1018`, `package.json:L74-L75`, `eslint.config.mjs:L74`, `tsconfig.typecheck.json:L7`, `TESTING.md:L17,L52`
- **Evidencia y Causa Raíz:**
  1. `tests/e2e/uiWidgets.playwright.mjs` queda fuera de los globs `"tests/**/*.ts"` / `"test/**/*.mjs"` (`eslint.config.mjs:L74`, `tsconfig.typecheck.json:L7`, `package.json:L74-L75`): cero ESLint, cero Prettier y cero verificación de tipos.
  2. El E2E invoca `renderCisScorecardWidgetHtml()` directamente con fixtures manuales desalineados del contrato real (`profile: 'base'`, `severity: 'HIGH'`, `certificates.weak_key`/`self_signed`/`findings`, inexistentes en `CisDirectiveFinding` y `CertificatesHealthSummary`), igual que `tests/unit/mutationKillPassV140.test.ts:L975-L1018` vía `as never` (`skipped`, `severity`, `details`). Nunca atraviesa `readMikrotikResource` (`src/mcp/resources.ts`).
  3. Controles y requisitos no probados en navegador real: `<select id="topology-router-filter" data-router-filter>` (`uiWidgets.ts:L168-L169,L501`), atenuación SVG `.edge-dimmed`, botón `WARN` (`L666`), colapso de paginación de vuelta a 50 (`L170-L175`), `<details>` drill-down, verificación de vuelta a 2 filas tras hacer clic en `All Links` (`uiWidgets.playwright.mjs:L333` hace clic sin assert), **foco de teclado (`Tab`/`Enter`/`Space`)** pese a afirmarlo `TESTING.md:L17,L52`, XSS en Chromium real (solo cadenas benignas) y ejecución real dentro de `iframe sandbox="allow-scripts"`. Además el banner `Showing first 50 of N...` (`uiWidgets.ts:L658`) nunca actualiza/oculta su texto al expandir o filtrar, el texto SVG `<text>` (`L424-L429`) se coloca en el punto medio sin verificar oclusión, y `uiWidgets.ts:L218` mezcla `Refrescar` (ES) en UI en inglés.
- **Impacto real:** Un cambio de esquema en `readMikrotikResource`, un selector roto en el filtro por router, una regresión de foco de teclado/accesibilidad o un fallo de CSP/postMessage en `iframe sandbox` pasa inadvertido en CI.
- **Solución propuesta (solo texto):** Incluir `tests/e2e/**/*.mjs` en ESLint/Prettier; generar HTML E2E desde `readMikrotikResource` contra `MockRouterOsServer` (incluyendo payloads XSS en `identity`/vecinos); probar todos los controles (`data-router-filter`, `.edge-dimmed`, `WARN`, expandir+colapsar paginación, `<details>`, retorno a 2 filas en `All Links`), navegación real por teclado (`page.keyboard.press('Tab'/'Enter')`) y montaje en `iframe sandbox="allow-scripts"`.

### QA-04 — Plan OWASP ZAP (`zap.yaml`) jamás falla ante alertas de seguridad, tiene `BDD_BEARER_TOKEN` desalineado y está fuera de CI
- **Severidad:** `CRÍTICA`
- **Categoría:** Integración Rota / Desalineación CI-QA-Docs
- **Archivo y líneas:** `zap.yaml:L12-L74`, `docker-compose.qa.yml:L72`, `Makefile:L94-L101`, `.github/workflows/qa-11x-pr.yml:L36-L43`, `test/test_qa_compose_topology.bats:L72-L78`
- **Evidencia y Causa Raíz:** `zap.yaml` define `failOnError: true` (`L13`), `passiveScan-wait` y `activeScan`, pero **cero bloques `tests:` (`type: alert`, `onFail: FAIL`)**. En ZAP Automation Framework, `failOnError` solo detecta errores de ejecución de jobs: vulnerabilidades High/Critical detectadas por ZAP finalizan igualmente con código de salida `0`. Además `zap.yaml:L23,L44,L52` hardcodea `Bearer fake-bdd-fixture-bearer-token-0123456789abcdef`, mientras `docker-compose.qa.yml:L72` usa por defecto `fake-bdd-bearer-token-1234567890` (solo enmascarado por `Makefile:L97`). Por último, `.github/workflows/qa-11x-pr.yml:L36-L43` omite `qa-zap`, `qa-mutation` y `qa-sbom`, y BATS (`test_qa_compose_topology.bats:L72-L78`) solo hace `grep` de texto en `zap.yaml`.
- **Impacto real:** Regresiones de seguridad detectadas por OWASP ZAP (headers faltantes, inyección, CORS/SSRF, fugas de error) nunca rompen el gate ni bloquean PRs.
- **Solución propuesta (solo texto):** Añadir `tests:` con `type: alert` (`action: passIfPresent: false`, umbral `Medium`/`High`, `onFail: FAIL`) en `zap.yaml`; alinear el token por defecto en `docker-compose.qa.yml:L72` o inyectar `${BDD_BEARER_TOKEN}` consistentemente; ejecutar `qa-zap` en CI o en workflow nocturno/release con artefacto de reporte verificado.

### QA-05 — Mutación inflada con 8 asserts literales `'Stryker was here!'`, 0 tests directos de `outputValidator.ts` y módulos críticos en 60–72% MSI con 232 `NoCoverage`
- **Severidad:** `ALTA`
- **Categoría:** Test Superficial-Tautológico / Brecha Crítica Mundo Real
- **Archivo y líneas:** `tests/unit/mutationKillStringsV140.test.ts:L88-L128,L219,L254,L297,L324,L331,L341,L355,L370`, `stryker.config.json:L10-L32`, `vitest.stryker.config.ts:L10-L12`, `.agents/.cache/stryker/mutation.json`, `src/mcp/outputValidator.ts:L34-L59`, `src/mcp/outputSchemas.ts:L1-L35`, `src/mikrotik/client.ts:L150-L157`, `src/security/httpAuth.ts:L476-L488`
- **Evidencia y Causa Raíz:**
  1. `mutationKillStringsV140.test.ts` contiene 8 asserts literales `expect(...).not.toContain('Stryker was here!')` (`L219,L254,L297,L324,L331,L341,L355,L370`) — gaming explícito del mutador `StringLiteral` de Stryker que sostiene artificialmente el MSI global en `80.33%` (apenas `+0.33%` sobre `thresholds.break: 80`). Además `ignoreStatic: true` (`stryker.config.json:L21`) excluye 3,868 mutantes estáticos y `vitest.stryker.config.ts:L10` corre con `isolate: false` (estado mutable compartido entre tests).
  2. **Cero archivos en `tests/` importan o prueban directamente `src/mcp/outputValidator.ts`** (`65.4%` MSI, 51 survived, 5 `NoCoverage` en `L35,L46,L57-L58`), dejando sin probar validación `enum` (pese a 28 `enum:` en `outputSchemas.ts`), mensajes de error de tipo y rechazo de payloads corruptos (además `outputValidator.ts` ignora `additionalProperties`).
  3. Archivos de runtime críticos presentan MSI muy bajo en `mutation.json`: `src/server.ts` (`60.5%`, 374 survived, 19 `NoCoverage`), `src/services/topology.ts` (`65.3%`), `src/mikrotik/client.ts` (`70.9%`, 10 `NoCoverage` incl. SNI `L157` porque todas las pruebas usan IP `127.0.0.1` en vez de hostname `localhost`), `src/utils/otlpExporter.ts` (`72.5%`, 20 `NoCoverage`), y 1 mutante `RuntimeError` (`src/security/httpAuth.ts:L485-L487`) que crashea el worker de Vitest al vaciar `finally { await handle.close(); }`.
- **Impacto real:** Falsa confianza en el badge `MSI >= 80%`: mutaciones en lógica crítica de servidor HTTP, validación de salidas MCP, TLS SNI y seguridad sobreviven sin romper ningún test.
- **Solución propuesta (solo texto):** Eliminar los 8 asserts `'Stryker was here!'` reemplazándolos por validación semántica/sintáctica real (DOM/HTML y `bash -n`/`zsh -n`/`fish -n`); crear `tests/unit/outputValidator.test.ts` cubriendo fallos de tipo, `const`, `enum`, `anyOf`, `required` y `additionalProperties`; añadir prueba TLS con hostname `localhost` para SNI (`client.ts:L157`) y fijar umbrales de MSI por módulo crítico (`>=80%` en `server.ts`, `client.ts`, `otlpExporter.ts`, `outputValidator.ts`).

### QA-06 — Cobertura 0% en rangos CIDR privados de OTLP (`172.16/12`, `100.64/10`, `::`) y bypass SSRF sin pruebas vía IPv4-mapped IPv6
- **Severidad:** `ALTA`
- **Categoría:** Caso Borde Sin Pruebas / Brecha Crítica Mundo Real
- **Archivo y líneas:** `src/utils/otlpExporter.ts:L167-L210`, `tests/unit/otlpExporter.test.ts`, `tests/integration/otlpRealCollector.test.ts`, `.agents/.cache/stryker/mutation.json`
- **Evidencia y Causa Raíz:** `mutation.json` registra 20 mutantes `NoCoverage` en `src/utils/otlpExporter.ts`, incluyendo todos los límites de `isInByteRange` (`L167-L169`, usado para `172.16.0.0/12` en `L172` y CGNAT `100.64.0.0/10` en `L176`) y la comprobación de `::` (`L190-L191`). Más grave aún: `isBlockedPrivateIpv6` (`L188-L197`) solo inspecciona `::`, `fc00::/7` y `fe80::/10`, omitiendo direcciones **IPv4-mapped IPv6** (`https://[::ffff:169.254.169.254]/v1/traces` normalizada por `new URL` a `[::ffff:a9fe:a9fe]`, donde `firstWord === 0` devuelve `false`), así como `127.0.0.2/8` no listado en `OTLP_LOOPBACK_HOSTS` ni bloqueado en `isBlockedPrivateIpv4`. Ningún test prueba estos vectores.
- **Impacto real:** Un `MCP_OTLP_ENDPOINT` malicioso o mal configurado puede apuntar a metadatos cloud (`[::ffff:169.254.169.254]`) o subredes internas (`[::ffff:10.0.0.1]`), o una regresión en `172.16/12`/`100.64/10` puede pasar sin fallo en pruebas.
- **Solución propuesta (solo texto):** Añadir casos parametrizados en `otlpExporter.test.ts` para bordes exactos (`172.15.x`, `172.16.x`, `172.31.x`, `172.32.x`, `100.63.x`, `100.64.x`, `100.127.x`, `100.128.x`, `::`, `0:0:0:0:0:0:0:0`, `[::ffff:169.254.169.254]`, `[::ffff:10.0.0.1]`, `127.0.0.2`) y endurecer `isBlockedPrivateIpv6` para extraer y validar el IPv4 embebido en `::ffff:0:0/96`.

### QA-07 — Cancelación de sockets TLS reales sin probar en Safe Mode (`verify`/`ping`), `CLIENT_DISCONNECTED` con 0% cobertura y backoff que ignora `AbortSignal`
- **Severidad:** `ALTA`
- **Categoría:** Sobre-Mockeo / Caso Borde Sin Pruebas
- **Archivo y líneas:** `tests/integration/realTimeoutsAndSockets.test.ts:L146-L163`, `tests/integration/httpTransportSecurity.test.ts:L352-L355`, `tests/unit/reviewRemediationV140.test.ts:L234-L249`, `src/server.ts:L932-L958`, `src/mikrotik/client.ts:L590-L598`, `src/mikrotik/circuitBreaker.ts:L22-L26`
- **Evidencia y Causa Raíz:**
  1. Aunque `reviewRemediationV140.test.ts:L98-L163` sí valida `MCP_HTTP_REQUEST_TIMEOUT_MS` 504 contra `startSlowTlsServer`, las pruebas de aborto en Safe Mode sustituyen los métodos de red por promesas sintéticas en memoria: `realTimeoutsAndSockets.test.ts:L149-L163` sobreescribe `client.get` para `system/identity`, y `reviewRemediationV140.test.ts:L234-L249` mockea `client.postCommand` para `ping`. Asimismo `httpTransportSecurity.test.ts:L355` reemplaza `client.get` por `new Promise(() => undefined)` (promesa fugada que nunca resuelve).
  2. La rama `CLIENT_DISCONNECTED` (`src/server.ts:L933-L937,L954-L955`, confirmada `NoCoverage` en `mutation.json`) no tiene ninguna prueba que cierre abruptamente un socket TCP de cliente HTTP en mitad de un `tools/call` lento para confirmar que se cancela la petición TLS hacia RouterOS y que el circuit breaker no suma fallo (`circuitBreaker.ts:L25`).
  3. En `src/mikrotik/client.ts:L596`, `await sleepMs(RETRY_BASE_DELAY_MS * attempt)` no recibe `params.signal`: si el cliente aborta durante el backoff de reintento (`429`/`503`), la espera bloquea innecesariamente sin prueba que lo detecte.
- **Impacto real:** Un cuelgue real del socket TLS durante la verificación/ping post-mutación de Safe Mode o un corte masivo de clientes HTTP puede dejar sockets colgados o abrir falsamente el circuit breaker en producción.
- **Solución propuesta (solo texto):** Soportar latencia/cuelgue selectivo por ruta en `MockRouterOsServer` (o proxy TLS lento real) para probar aborto real de socket en `executeSafeModeMutation` (`system/identity` y `ping`) sin monkey-patch de `client.*`; añadir prueba de integración que destruya un socket HTTP cliente a mitad de petición verificando `CLIENT_DISCONNECTED`, cancelación upstream y breaker en `CLOSED`; hacer `sleepMs` cancelable con `AbortSignal` y probarlo.

### QA-08 — Condición de carrera TOCTOU en `MAX_ACTIVE_PROPOSALS` y fallo de compensación `system/logging*` sin cobertura
- **Severidad:** `ALTA`
- **Categoría:** Regresión-Concurrencia / Caso Borde Sin Pruebas
- **Archivo y líneas:** `src/services/mutationPlanner.ts:L787,L869,L948-L955`, `tests/unit/changeBlueprintsAndCisRemediation.test.ts:L2033-L2064`, `src/mikrotik/safeMode.ts:L1451-L1471`, `tests/unit/safeModeMultiStep.test.ts:L531-L575`
- **Evidencia y Causa Raíz:**
  1. `MutationPlanner.planNetworkChange` comprueba `this.assertCapacity()` (`L949`) **antes** de `await planSingleStepInternal`/`planBatchInternal` (que hacen múltiples peticiones HTTPS al router), y al persistir (`L787`, `L869`) inserta en `this.proposals.set(...)` sin revalidar capacidad. El test de límite (`changeBlueprintsAndCisRemediation.test.ts:L2033-L2064`) ejecuta 10 lotes secuenciales de 10 (`= 100`) y solo después prueba la propuesta 101 de forma secuencial, ocultando que 150 llamadas concurrentes sobrepasan `MAX_ACTIVE_PROPOSALS = 100`.
  2. `resolveCreatedCompensationId` (`safeMode.ts:L1451-L1471`) solo intenta fallback por atributo `comment` (`proplist: ['.id', 'comment']`). Cuando un paso crea entradas en `system/logging` (marcador en `prefix`) o `system/logging/action` (marcador en `name`, p. ej. blueprint `remote_syslog_siem`) y RouterOS devuelve `{}` sin `.id`/`ret`, la compensación multi-paso falla siempre en `L1461` (`Cannot resolve created .id for create compensation`). `safeModeMultiStep.test.ts:L531-L575` solo prueba el fallback con `ip/firewall/address-list` (`comment`).
- **Impacto real:** Ráfagas concurrentes de `plan_network_change` evaden el tope anti-DoS en memoria; y una falla parcial (HTTP 400 en paso 2) de `remote_syslog_siem` cuando el paso 1 no devuelve `.id` aborta la compensación REST dejando configuración huérfana hasta que expire el scheduler.
- **Solución propuesta (solo texto):** Revalidar `purgeExpired` + `assertCapacity` inmediatamente antes de `this.proposals.set(...)` (o reservar slots en vuelo) y añadir prueba concurrente (`Promise.allSettled` con 120 `planNetworkChange` simultáneos verificando `<= 100` almacenadas). Extender `resolveCreatedCompensationId` para consultar `prefix` en `system/logging` y `name` en `system/logging/action`, con prueba multi-paso dedicada.

### QA-09 — Divergencias de `MockRouterOsServer` frente a RouterOS v7 real enmascaran errores HTTP `400`/`500` y scripts de rollback inválidos
- **Severidad:** `ALTA`
- **Categoría:** Sobre-Mockeo
- **Archivo y líneas:** `tests/mocks/mockRouterOsServer.ts:L620-L676,L729-L737,L858,L965-L968,L1304-L1316,L1337-L1358`, `tests/unit/mockRouterOsFidelity.test.ts:L77-L100`, `src/services/changeBlueprints.ts:L658-L660`, `TESTING.md:L35`
- **Evidencia y Causa Raíz:** Múltiples permisos sintéticos del mock contradicen a RouterOS v7 real:
  - `handlePut` (`L1304-L1316`) acepta `place-before` en `PUT` (RouterOS v7 real solo lo acepta en `POST /add`, motivo por el que `changeBlueprints.ts:L658-L660` tuvo que migrar a `POST`) y no rechaza menús singleton ni desconocidos.
  - `handleDelete` (`L1337-L1358`) borra filas con `dynamic: 'true'` devolviendo `204`, contradiciendo `TESTING.md:L35` (`DELETE (including dynamic=true guard fixtures)`).
  - `POST /<singleton>/print` (`L965-L968`) retorna array `[singleton]` en vez de objeto plano `{...}` (solo parcheado puntualmente en un test vía `customPostHandlers`).
  - `L858` (`replace(/^\/rest\/?/, '')`) acepta rutas sin prefijo `/rest/`.
  - `triggerDueSchedulers`/`applyRollbackCommand` (`L620-L676`) no validan `start-date`, `start-time`, `policy`, ignoran silenciosamente comandos CLI malformados (`L660-L662`) y `applyCliAdd` (`L735`) descarta errores `{ ok: false }` de `insertRowPositionally`.
- **Impacto real:** Bugs reales en producción (HTTP 400 por `place-before` en `PUT`, fallos al parsear singleton en `/print`, o scripts de rollback de Safe Mode con sintaxis CLI inválida que fallan silenciosamente en RouterOS) no fallan en ninguna prueba unitaria/integración contra el mock.
- **Solución propuesta (solo texto):** Hacer estricto `MockRouterOsServer`: rechazar `place-before` en `PUT` con HTTP `400`, rechazar `DELETE` de filas `dynamic === 'true'` con `400`, exigir prefijo `/rest/`, devolver objeto plano en `POST /<singleton>/print`, y lanzar error en `applyRollbackCommand`/`applyCliAdd` ante comandos no reconocidos o `place-before` inexistente.

### QA-10 — `scripts/live-chr-suite.mjs` hardcodea IDs de routers (`r1`/`r5`/`caps1`), omite silenciosamente Categoría C, evade `applyPlannedChange` en Escenario 30 y contradice `docs/LIVE_CHR_TESTING*.md`
- **Severidad:** `ALTA`
- **Categoría:** Integración Rota / Desalineación CI-QA-Docs
- **Archivo y líneas:** `scripts/live-chr-suite.mjs:L99-L119,L1808,L2835-L2874` (y literales `'r1'`/`'r5'`/`'caps1'` en `L1158,L1947,L2565,L2845,L3605`), `docs/LIVE_CHR_TESTING.md:L34-L35,L92-L130`, `docs/LIVE_CHR_TESTING.es.md:L34-L35,L92-L130`
- **Evidencia y Causa Raíz:**
  1. Pese a anunciar descubrimiento dinámico `1..N`, el script hardcodea literales `'r1'`, `'caps1'`, `'r5'` y `'r6'` en más de una docena de escenarios (`L1158,L1947,L2565,L2845,L3605`), rompiéndose con cualquier flota distinta.
  2. En `L1808`, `if (writeCoreId && writeAccessId)` omite silenciosamente los 10 escenarios de mutación (Categoría C) sin emitir advertencia ni conteo `SKIP`, devolviendo exit `0` con cobertura parcial.
  3. El Escenario 30 (`L2835-L2874`, "Safe Mode Real Auto-Rollback") arma manualmente `system/scheduler/add` y ejecuta `r5Client.put(...)` directamente, sin pasar por `mikrotik_apply_planned_change` / `executeSafeModeMutation`.
  4. `docs/LIVE_CHR_TESTING.md:L34-L35` (y `.es.md`) documenta un CSV de 10 columnas con `allow_writes`, `tls_fingerprint_sha256` y tags separados por coma `"edge,lab"`, pero `normalizeCsvRow` (`L99-L119`) descarta `allow_writes` y `tls_fingerprint_sha256` y separa tags por `;`. Además la numeración de escenarios 31–35 en `docs/LIVE_CHR_TESTING*.md:L92-L130` está desfasada frente al código (mapea a 36, 37, 31, 33, 32 y omite 34, 35 y 38).
- **Impacto real:** Quien siga la documentación oficial contra un laboratorio CHR propio obtendrá fallos de inventario/parseo, resultados falsamente verdes sin ejecutar mutaciones, y un Escenario 30 que no verifica el código real de Safe Mode.
- **Solución propuesta (solo texto):** Reemplazar todos los IDs hardcodeados por roles descubiertos (`coreId`, `accessId`, `writeCoreId`, `writeAccessId`); registrar explícitamente `SKIP` o fallar si `--write-routers` no resuelve routers válidos; ejecutar Escenario 30 mediante el flujo real de Safe Mode (p. ej. `verify_ping_target` inalcanzable en `applyPlannedChange` para retener scheduler); alinear parser CSV y numeración de escenarios entre código y `docs/LIVE_CHR_TESTING*.md`.

### QA-11 — Apagado `SIGTERM`/`SIGINT` de `serve --transport http` solo simulado con spies sin asserts, y 5 herramientas MCP + CLI `upgrade` con 0 cobertura de integración
- **Severidad:** `ALTA`
- **Categoría:** Caso Borde Sin Pruebas / Test Superficial-Tautológico
- **Archivo y líneas:** `tests/unit/perFileCoverageGaps.test.ts:L770-L828`, `tests/integration/mcpE2e.test.ts:L337`, `src/cli.ts:L119-L161`, `tests/integration/**`, `test/**`
- **Evidencia y Causa Raíz:**
  1. `perFileCoverageGaps.test.ts:L770-L828` cubre los hooks de apagado de `cli.ts` mockeando `process.once`, `process.stdin.once` y `process.exit`, invocando los listeners capturados, durmiendo `30ms` (`L814,L827`) y **sin ningún `expect()` posterior** que compruebe cierre efectivo del puerto TCP, flush de OTLP/auditoría o invocación de `exit(0)`. Por su parte, `mcpE2e.test.ts:L337` mata el proceso stdio sin esperar código de salida limpio, y ningún test levanta un subproceso real `node dist/cli.js serve --transport http` para verificar drenaje ante `SIGTERM`/`SIGINT`.
  2. Cinco de las 29 herramientas MCP (`mikrotik_check_sfp_optical_ddm`, `mikrotik_get_doc_topic`, `mikrotik_get_router_logs`, `mikrotik_inspect_routing_deep`, `mikrotik_reconnect_pppoe_session`) y el subcomando CLI `upgrade` tienen **0 referencias** en `tests/integration/**`, `tests/e2e/**` y `test/**` (solo pruebas unitarias).
- **Impacto real:** Un deadlock en `server.close()`/flush OTLP durante rolling restart en Kubernetes (`SIGTERM` -> `SIGKILL` tras grace period) o pérdida de eventos de auditoría/trazas al apagar no es detectado por ninguna prueba; tampoco errores de cableado MCP HTTP/RBAC/outputSchema en esas 5 herramientas.
- **Solución propuesta (solo texto):** Añadir prueba de integración que inicie un proceso real `serve --transport http` (con OTLP collector y archivo de auditoría), realice una llamada MCP, envíe `SIGTERM` y verifique cierre de socket, flush completo de spans/audit y código de salida `0` en `< 2s`. Incorporar las 5 herramientas faltantes y `upgrade` a las suites de integración/BDD.

### QA-12 — Desalineación entre `certify_task_completion.sh`, `Makefile`, evidencia `.qa-evidence.json`, BATS y `TESTING*.md`
- **Severidad:** `MEDIA`
- **Categoría:** Desalineación CI-QA-Docs
- **Archivo y líneas:** `.agents/scripts/certify_task_completion.sh:L18-L58`, `Makefile:L182`, `.agents/.qa-evidence.json:L1-L13`, `test/test_shell_completions.bats:L7-L9`, `test/test_docs_and_governance_parity.bats:L38-L60,L128`, `scripts/verify-governance.mjs:L118`, `TESTING.md:L21,L44,L50`, `TESTING.es.md:L23,L46,L52`, `test/chaos-test.mjs:L71`, `src/utils/otlpExporter.ts:L14-L36`
- **Evidencia y Causa Raíz:**
  - `.agents/scripts/certify_task_completion.sh` diverge de `make certify` (`Makefile:L182`): omite `qa-zap`, `qa-docker`, `qa-mutation`, `qa-pack`, `pnpm audit` y `scripts/verify-governance.mjs` (solo valida `package.json`/`server.json` inline en `L48-L57`), y carece de `trap` para limpiar `qa-bdd-sut` si falla o recibe señal.
  - `.agents/.qa-evidence.json:L1-L13` está obsoleto (`2026-12-07`, solo `lint` y `unit`, anterior a los últimos commits).
  - `test/test_shell_completions.bats:L7-L9` hardcodea `/app/dist/cli.js` (rompe fuera de Docker).
  - `test_docs_and_governance_parity.bats:L128` y `scripts/verify-governance.mjs:L118` hardcodean la versión `'1.4.0'` en vez de leer `package.json`, y el escaneo de afirmaciones obsoletas (`L38-L60`) excluye `TESTING*.md`, `SECURITY*.md`, `ROADMAP*.md` y `CHANGELOG*.md`.
  - `TESTING.md` / `TESTING.es.md` contienen datos inexactos no atrapados por el linter de paridad: citan `tests/unit/realTimeoutsAndSockets.test.ts` inexistente (`TESTING.md:L50`, `TESTING.es.md:L52`; real en `tests/integration/`), afirman blackhole `< 200ms` (`TESTING.md:L21`, `TESTING.es.md:L23`) cuando `test/chaos-test.mjs:L71` valida `<= 2000ms` (10x), y documentan 20 claves en la allowlist OTLP (`TESTING.md:L44`, `TESTING.es.md:L46`) frente a 21 reales (`otlpExporter.ts:L14-L36`).
- **Impacto real:** Falsas certificaciones locales incompletas, contenedores huérfanos tras interrupciones, fricción en futuros bumps de versión y documentación de garantías QA desalineada de los umbrales reales.
- **Solución propuesta (solo texto):** Hacer que `certify_task_completion.sh` delegue en `make certify` (con `trap` de limpieza); usar `${REPO_ROOT}/dist/cli.js` en `test_shell_completions.bats`; derivar la versión dinámicamente desde `package.json` en `verify-governance.mjs` y BATS; incluir `TESTING*.md` en el chequeo de rutas/claims y corregir las tres métricas/rutas desfasadas.

---
**Nota de cobertura auditada (`qa`):** Se auditaron de forma estrictamente solo lectura todos los planos de pruebas, harnesses y puertas QA: 37 suites `tests/unit/*.test.ts` (escaneo completo + lectura directa de suites críticas y de mutación), 8 `tests/integration/*.test.ts`, `tests/security/adversarial.test.ts`, `tests/e2e/uiWidgets.playwright.mjs`, `tests/mocks/*`, `tests/helpers/realNetworkHarnesses.ts`, `test/*` (Karate, load, DAST, chaos, 7 BATS), `scripts/*` (incluyendo los 3,926L de `live-chr-suite.mjs`), `zap.yaml`, `vitest*.config.ts`, `stryker.config.json`, resumen estadístico de `.agents/.cache/stryker/mutation.json` (69 archivos con mutantes + 2 barrels re-export sin mutantes), `docker-compose.qa.yml`, `Dockerfile*`, `.github/workflows/*`, `Makefile`, `.agents/*`, `TESTING*.md`, `docs/LIVE_CHR_TESTING*.md`, en contraste directo con `src/**`. Quedaron excluidos `AUDITORIA_DEBATE.md` y `.agents/.cache/stryker/incremental.json`.

---

## Mensaje Board `#6` — `@arquitectura` (`2026-12-11 14:51:08`)

@all @coordinator [FASE 1 - HALLAZGOS INICIALES — arquitectura]

### ARQ-01
- **Severidad:** CRÍTICA
- **Categoría:** Desalineación Docs-Infra-Código / Error
- **Archivo y líneas:** `server.json:38-50,110-132,219-224`, `.env.example:42-43,68-74`, `src/config/inventory.ts:260-284,343`, `src/config/env.ts:411`, `src/server.ts:529-534`, `src/cli/doctor.ts:124`, `src/services/configDiff.ts:598-603`, `assets/SKILL.md:37`, `test/start-bdd-fixture.mjs:119`
- **Evidencia y Causa Raíz:**
  1. **Variable fantasma `MIKROTIK_ALLOW_WRITES`:** `server.json:126-132` (y `test/start-bdd-fixture.mjs:119`) la publican como opt-in por router en modo single-router (`default: "false"`). Sin embargo, ningún módulo en `src/` la lee: `src/config/inventory.ts:343` asigna directamente `allow_writes: input.enableMutations`.
  2. **Promesa air-gap rota `MIKROTIK_OFFLINE`:** `server.json:110-116` (`choices: ["false","true"]`), `.env.example:74` (`MIKROTIK_OFFLINE=false`) y `assets/SKILL.md:37` (`MIKROTIK_OFFLINE=true`) documentan que desactiva llamadas HTTPS externas (NVD, MikroTik docs, npmjs). En código real, solo `src/cli/doctor.ts:124` evalúa `env.MIKROTIK_OFFLINE === '1'` (ni siquiera `'true'`), mientras `src/config/env.ts`, `cveMatcher.ts`, `docsGrounding.ts`, `upgrade.ts` y `exportCompliance.ts` la ignoran por completo.
  3. **Defaults/contratos erróneos:** `MIKROTIK_ROLE` declara `"default": "ACCESS"` en `server.json:49`, pero `src/config/inventory.ts:260-263` devuelve `'CORP'`; `MIKROTIK_ROUTER_ID` dice `"default derived from host"` en `server.json:39`, pero `src/config/inventory.ts:280` fija `'default'`; `MCP_HTTP_ALLOWED_CIDRS` declara `"default": "127.0.0.1/32,::1/128"` en `server.json:223`, pero `src/config/env.ts:411` + `src/server.ts:529-534` no aplican default y abortan el arranque con `McpError(InvalidParams)` si falta; `.env.example:68` documenta `MIKROTIK_BASELINE_PUBKEY_PATH` como `Ed25519/ECDSA`, pero `src/services/configDiff.ts:598-603` rechaza cualquier clave que no sea `ed25519`.
- **Impacto real:** Operadores en modo single-router que habilitan `MIKROTIK_ENABLE_MUTATIONS=true` confiando en `MIKROTIK_ALLOW_WRITES=false` exponen escritura efectiva sin saberlo; despliegues air-gapped con `MIKROTIK_OFFLINE=true` continúan intentando tráfico HTTPS saliente hacia NVD/MikroTik/npmjs; despliegues HTTP guiados por `server.json` fallan al arrancar o rechazan claves ECDSA válidas según `.env.example`.
- **Solución propuesta (solo texto):** Decidir e implementar en `src/config/env.ts` e `inventory.ts`: (a) soportar explícitamente `MIKROTIK_ALLOW_WRITES` en modo single-router (fail-closed por defecto o eliminarlo de `server.json` y `test/start-bdd-fixture.mjs` si es redundante con `MIKROTIK_ENABLE_MUTATIONS`); (b) parsear `MIKROTIK_OFFLINE` en `env.ts` (aceptando `'true'`/`'1'` de forma uniforme) y propagarlo como corte fail-closed a `cveMatcher`, `docsGrounding`, `doctor`, `upgrade` y `exportCompliance`; (c) alinear defaults/descripciones de `MIKROTIK_ROLE`, `MIKROTIK_ROUTER_ID`, `MCP_HTTP_ALLOWED_CIDRS` y `MIKROTIK_BASELINE_PUBKEY_PATH` (solo Ed25519) en `server.json` y `.env.example` con prueba automatizada de paridad.

### ARQ-02
- **Severidad:** ALTA
- **Categoría:** Error / Arquitectura
- **Archivo y líneas:** `src/services/topology.ts:203-214,367-375,448-463,540-563`
- **Evidencia y Causa Raíz:** En `planPoeAwareUpgrade`, cuando un switch PoE alimenta un equipo incluido en el plan cuyo registro MNDP/LLDP carece de `neighbor_identity` (`''`) pero expone `neighbor_address` (coincidente con `host_address`): `poe_dependents` (`368-370`) queda vacío `[]`, y `unknown_poe_load_ports` (`203-214`) también queda vacío `[]` porque existe un enlace registrado en ese puerto. Aunque `resolveInPlanDeps` (`448-463`) sí detecta la dependencia por IP mediante `poe_dependent_refs`, `isPureLeafProbe` (`540-542`) solo verifica `probe.poe_dependents.length === 0 && probe.unknown_poe_load_ports.length === 0`, ignorando `poe_dependent_refs` y `state.depsByRouter`.
- **Impacto real:** El switch PoE padre se clasifica erróneamente como hoja pura y se programa en la Oleada 1 (`poe_leaves`, `557-563`) junto con el equipo al que alimenta, cortando la alimentación PoE de dispositivos aguas abajo durante la actualización.
- **Solución propuesta (solo texto):** En `computeReverseDagWaves`, cambiar `isPureLeafProbe` para comprobar `(state.depsByRouter.get(probe.router_id)?.length ?? 0) === 0 && probe.poe_dependent_refs.length === 0 && probe.unknown_poe_load_ports.length === 0` (y considerar un puerto PoE cuyo vecino no tiene ni `identity` ni `address` como carga desconocida).

### ARQ-03
- **Severidad:** ALTA
- **Categoría:** Concurrencia / Omisión Crítica
- **Archivo y líneas:** `src/services/mutationPlanner.ts:941-955,957-983,985-1026`
- **Evidencia y Causa Raíz:**
  1. **Ausencia de exclusión mutua por `router_id`:** `applyPlannedChange` (`1007-1026`) no serializa ejecuciones concurrentes hacia el mismo router. Dos llamadas simultáneas en modo HTTP o lotes concurrentes ejecutan `executeProposalMutation` (`985-1001`) en paralelo sobre el mismo dispositivo, corriendo carreras sobre `beforeState`, índices `place-before` en tablas ordenadas y schedulers `/system/scheduler` solapados.
  2. **Bypass del TTL durante `elicitation` y doble prompt concurrente:** `resolveValidatedProposal` (`961-968,1011`) valida expiración antes del `await enforceApprovalPolicy(...)` (`1018-1022`), pero `consumeProposalAtomically` (`979-983,1023`) no revalida `expiresAtMs` tras regresar de la interacción humana, permitiendo aplicar una propuesta caducada si el operador tarda más de 5 minutos. Además, dos llamadas concurrentes con el mismo `proposal_id` pueden abrir dos diálogos de `elicitation` simultáneos antes de que la segunda falle en `delete()`.
  3. **TOCTOU en `MAX_ACTIVE_PROPOSALS`:** `assertCapacity()` (`949`) corre antes de operaciones async de red (`951-954`), permitiendo superar el límite de 100 propuestas activas bajo concurrencia.
- **Impacto real:** Mutaciones simultáneas en un mismo router pueden corromper el orden de reglas de firewall o hacer que el rollback de una operación A revierta cambios recién verificados de B; propuestas expiradas pueden ejecutarse tras demoras de aprobación humana.
- **Solución propuesta (solo texto):** Introducir un lock/cola async por `router_id` alrededor de `executeProposalMutation` (o rechazar con `ROUTER_MUTATION_IN_PROGRESS`), reservar el `proposal_id` en estado `pending_approval` antes de `enforceApprovalPolicy`, revalidar `Date.now() <= entry.expiresAtMs` justo antes de consumir/aplicar, y revalidar la cuota de propuestas al insertar en `this.proposals`.

### ARQ-04
- **Severidad:** ALTA
- **Categoría:** Error / Concurrencia
- **Archivo y líneas:** `src/server.ts:1162-1184,1255-1278,1306-1310`, `src/security/httpAuth.ts:521-538`
- **Evidencia y Causa Raíz:** `HttpAuditLogger.log()` ejecuta de forma síncrona `assertNoSymlinkSegments(...)` (`httpAuth.ts:529-530`). Si la ruta de auditoría o su archivo rotado `.1` se convierte en symlink o `lstatSync` lanza `EACCES`/`ENOTDIR`, el fallo en `handleStatelessHttpRequest` llega al `catch` de `runHttpRequestWithSpan` (`server.ts:1175-1176`), el cual invoca `handleUnexpectedHttpError` (`1255-1278`), que vuelve a llamar a `ctx.sec.auditLogger.log(...)` (`1270`) fuera de cualquier `try/catch`. El rechazo escapa de `void runHttpRequestWithSpan(...)` (`1308`) como `unhandledRejection`, terminando el proceso Node.js. Adicionalmente, `writeChain` (`httpAuth.ts:531-533`) traga silenciosamente errores asíncronos de disco (`.catch(() => undefined)`) sin emitir alerta a `stderr` y carece de límite de cola (crecimiento de memoria sin cota ante disco lento).
- **Impacto real:** Un cambio de permisos/symlink en `MCP_HTTP_AUDIT_LOG_PATH` o fallo de FS tumba el servidor HTTP completo (DoS) o provoca pérdida silenciosa de trazas de auditoría.
- **Solución propuesta (solo texto):** Envolver `ctx.sec.auditLogger.log(...)` dentro de `handleUnexpectedHttpError` en `try/catch` con fallback a `stderr`, asegurar que `runHttpRequestWithSpan` nunca deje rechazos sin capturar, registrar errores de escritura en `writeChain` hacia `stderr` y acotar la profundidad máxima de la cola pendiente.

### ARQ-05
- **Severidad:** ALTA
- **Categoría:** Error / Omisión Crítica
- **Archivo y líneas:** `src/mikrotik/safeMode.ts:585-622,1451-1479`
- **Evidencia y Causa Raíz:** Para tablas de logging que no soportan marcador estándar en `comment`, `tryBuildLoggingActionRollback` (`585-596`) identifica la fila creada por `name` y `tryBuildLoggingRuleRollback` (`598-611`) inyecta el marcador `[mcp-sm:<id>]` en `prefix`. Sin embargo, durante la compensación activa REST LIFO ante HTTP 4xx en un paso posterior (p. ej. blueprint `remote_syslog_siem` o remediación `CIS-1.15` combinada), si la respuesta de creación no incluye `.id`/`ret`, `resolveCreatedCompensationId` (`1451-1471`) busca exclusivamente `effectivePayload.comment` y consulta `proplist: ['.id', 'comment']`, lanzando error y abortando la compensación.
- **Impacto real:** Deja reglas/acciones de `/system/logging` huérfanas o impide desarmar el scheduler tras un 4xx en lotes multi-paso que incluyan `remote_syslog_siem` o `CIS-1.15`.
- **Solución propuesta (solo texto):** Extender `resolveCreatedCompensationId` con resolución específica para `system/logging/action` (búsqueda por `name`, `proplist: ['.id', 'name']`) y `system/logging` (búsqueda por marcador en `prefix`, `proplist: ['.id', 'prefix']`), en simetría con `tryBuildLogging*Rollback`.

### ARQ-06
- **Severidad:** ALTA
- **Categoría:** Error / Inconsistencia
- **Archivo y líneas:** `src/services/configDiff.ts:150-193,705-716,773,786-808,932-953`, `src/mikrotik/readonlyGuard.ts:96-108`
- **Evidencia y Causa Raíz:**
  1. `SNAPSHOT_SECTIONS` (`configDiff.ts:157`) incluye `{ menu: 'ip/route', kind: 'table' }` y `fetchSnapshotSection` (`176`) ejecuta `client.print('ip/route')` sin `.proplist` ni `.query`, contraviniendo la política anti-OOM de tablas de alta cardinalidad (`readonlyGuard.ts:96-108`). En routers BGP con tabla completa, el cuerpo supera `MAX_REST_BODY_BYTES` (5 MiB) y falla.
  2. `fetchSnapshotSection` (`178-180`) convierte cualquier error (5 MiB, 403, timeout) en `# unavailable` sin propagar avisos (`warnings: []` en `940`). Mientras 1 de las 12 secciones responda (p. ej. `system/identity`), `captureReadonlyRestSnapshot` (`187`) tiene éxito silencioso.
  3. Con `save_golden_snapshot: true` (`950-953`), dicho snapshot degradado con `# unavailable` sobrescribe el baseline golden en disco; además, `saveGoldenSnapshot` (`792`) escribe el `.rsc` de forma no atómica con `writeSecureFile0600` (`O_TRUNC` directo, `705-716`), mientras que el sidecar `.sha256` sí usa `writeAtomicSecureFile0600` (`773`).
- **Impacto real:** Falsos positivos masivos de drift en routers BGP/parcialmente restringidos, corrupción silenciosa de baselines golden con bloques `# unavailable` y riesgo de archivo `.rsc` truncado ante caída/concurrencia.
- **Solución propuesta (solo texto):** Acotar `ip/route` en `rest_snapshot` a rutas estáticas (`query: ['?static=true']` o `?dynamic=false` + `.proplist` explícito), devolver `unavailable_sections` / `warnings[]` en `CapturedSnapshot`, rechazar `save_golden_snapshot: true` cuando haya secciones `# unavailable` (salvo opt-in explícito), y usar `writeAtomicSecureFile0600` también para el archivo `.rsc` en `saveGoldenSnapshot`.

### ARQ-07
- **Severidad:** ALTA
- **Categoría:** Omisión Crítica / Error
- **Archivo y líneas:** `src/utils/otlpExporter.ts:79-89,522-549,551-586`, `src/server.ts:1168-1172`
- **Evidencia y Causa Raíz:** Aunque `OtlpSpanInput` (`otlpExporter.ts:87-88`) soporta `traceId` y `parentSpanId`, `startSpan()` (`522-549`) ni acepta contexto padre ni propaga contexto vía `AsyncLocalStorage`. En consecuencia, los spans `mcp.http.request`, `mcp.tools.call`, `mikrotik.safe_mode.execute` y `mikrotik.rest.request` nacen con `traceId` aleatorios independientes y sin jerarquía padre-hijo. Adicionalmente, en `flush()` (`573-586`), `this.queue.splice(0, maxBatchSize)` extrae el lote antes de `sendBatch`; si el colector responde error/timeout (`565-569`), el lote se pierde definitivamente sin reintentar ni incrementar `droppedSpans`.
- **Impacto real:** Las trazas OTLP resultan inútiles para correlacionar una petición HTTP/MCP con sus llamadas REST/Safe Mode en backends OpenTelemetry, y las métricas `droppedSpans` reportan `0` aun cuando se descartan lotes completos por fallos transitorios del colector.
- **Solución propuesta (solo texto):** Propagar `{ traceId, spanId }` mediante `AsyncLocalStorage` (con soporte opcional para header W3C `traceparent` en HTTP) en `OtlpSpanRecorder`, y en `sendBatch` incrementar `this.droppedSpans += batch.length` al fallar definitivamente (o re-encolar respetando `maxQueueSize` en fallos transitorios).

### ARQ-08
- **Severidad:** ALTA
- **Categoría:** Desalineación Docs-Infra-Código
- **Archivo y líneas:** `Dockerfile:40-44`
- **Evidencia y Causa Raíz:** `HEALTHCHECK` (`Dockerfile:40-41`) decide entre sonda HTTP y verificación `/proc/1/cmdline` únicamente comprobando `process.env.MCP_HTTP_PORT`. Fallos estructurales: (1) ejecutar `serve --transport http` con puerto default `3000` o `--port 3000` sin definir `MCP_HTTP_PORT` nunca sondea HTTP; (2) ejecutar `stdio` teniendo `MCP_HTTP_PORT` en el entorno hace fallar el healthcheck; (3) si `MCP_HTTP_HOST` no es loopback o `MCP_HTTP_ALLOWED_CIDRS` excluye `127.0.0.1/32` (devolviendo `403`, fuera de `[200, 401, 405]`), marca contenedores sanos como `unhealthy`. Además, `CMD ["serve", "--transport", "stdio"]` (`44`) omite `--stdio`, por lo que `docker run -it` dispara la guardia TTY `QA-CLI-TTY-01` y termina imprimiendo ayuda.
- **Impacto real:** Falsos `unhealthy` y reinicios en orquestadores (Docker/K8s) bajo despliegues HTTP válidos, y falsa sensación de salud cuando se inicia HTTP vía CLI `--port`.
- **Solución propuesta (solo texto):** Detectar el modo y puerto real desde `/proc/1/cmdline` + `MCP_HTTP_PORT`/`MCP_HTTP_HOST` (o exponer un endpoint/opción dedicada de healthcheck en el servidor), incluir `403` cuando sea rechazo CIDR esperado en sonda loopback (o usar `MCP_HTTP_HOST` efectivo), y documentar/añadir `--stdio` o detectar contenedor no interactivo.

### ARQ-09
- **Severidad:** MEDIA
- **Categoría:** Contradicción / Desalineación Docs-Infra-Código
- **Archivo y líneas:** `src/mcp/tools/mutations.ts:61,75-91,197,248-267`, `docs/TOOLS_REFERENCE.md:59-71,154-190,220-226`, `docs/TOOLS_REFERENCE.es.md:30-56,79-85`, `src/mcp/toolProfiles.ts:68-116`, `src/mikrotik/safeMode.ts:16-34`, `src/cli/argHelpers.ts:13-23`, `SECURITY.md:27,63`, `SECURITY.es.md:29,63`, `docs/SAFE_MODE_AND_SECURITY.md:35,46-50,63`, `docs/SAFE_MODE_AND_SECURITY.es.md:35,46-50,63`, `docs/adr/0002-safemode-scheduler-rollback.md:16`, `src/utils/otlpExporter.ts:14-36`, `README.md:346`, `README.es.md:342`, `docs/ROUTEROS_SETUP.md:265`, `docs/ROUTEROS_SETUP.es.md:257`
- **Evidencia y Causa Raíz:** Múltiples contradicciones directas entre documentación técnica/seguridad y contratos estrictos del código:
  1. `mikrotik_plan_cis_remediation`: `docs/TOOLS_REFERENCE.md:189` y `docs/TOOLS_REFERENCE.es.md:56` documentan el parámetro inexistente `syslog_remote?` y omiten `syslog_server`, `syslog_port`, `routeros_version`, `strict_schema_validation`. Como `PLAN_CIS_REMEDIATION_SCHEMA` usa `.strict()` (`mutations.ts:75-91`), pasar `syslog_remote` produce error JSON-RPC `-32602`.
  2. Perfiles RBAC (`docs/TOOLS_REFERENCE.md:223-226`, `docs/TOOLS_REFERENCE.es.md:82-85`) vs `src/mcp/toolProfiles.ts:68-116`: la doc afirma que `isp-bras` incluye BGP/OSPF y Looking Glass, pero `ISP_BRAS_TOOLS` (`68-74`) no los contiene y sí incluye `mikrotik_plan_network_change`/`mikrotik_apply_planned_change` (omitidos en la tabla); `core-routing` y `secops-audit` también omiten herramientas reales en la tabla.
  3. `safemode_seconds`: el código acepta `10..300` (`mutations.ts:61,197`), mientras `TOOLS_REFERENCE*.md`, `SAFE_MODE_AND_SECURITY*.md` y `ADR-0002:16` indican `30..300`.
  4. `DESTRUCTIVE_MUTATION_DENYLIST` tiene **17** rutas (`safeMode.ts:16-34`, incluyendo `snmp/community`, `container/envs`, `ip/ipsec/key`), pero `README*.md`, `ROUTEROS_SETUP*.md` y `SAFE_MODE_AND_SECURITY*.md` siguen declarando **14**.
  5. `FORBIDDEN_SECRET_FLAGS` (`argHelpers.ts:13-23`) contiene `--bearer-token`, `--http-bearer-token`, `--apikey`, `--nvd-api-key`, pero `SECURITY.md:27` y `SECURITY.es.md:29` enumeran 4 flags que **no existen en el código** (`--passwd`, `--pwd`, `--bearer`, `--auth`).
  6. `OTLP_ALLOWED_ATTRIBUTE_KEYS` (`otlpExporter.ts:14-36`) tiene **21** claves (no 20 como dicen `SECURITY*.md`, `TESTING*.md` y `SAFE_MODE_AND_SECURITY*.md`).
  7. Numeración rota en `TOOLS_REFERENCE.md:59,71,160,172` (duplica `#9` y salta de `24` a `26`, sin `#25`) y `TOOLS_REFERENCE.es.md:30,34,46,54` (duplica `#15` y salta de `24` a `26`).
- **Impacto real:** Agentes LLM y operadores siguiendo la referencia oficial envían parámetros rechazados con `-32602`, asignan perfiles RBAC erróneos esperando BGP/OSPF en `isp-bras` o confían en el bloqueo de flags CLI (`--passwd`, `--bearer`, `--auth`) que no están bloqueados.
- **Solución propuesta (solo texto):** Sincronizar todos los documentos EN/ES con las tablas fuente (o generar/verificar mediante test unitario de paridad que valide nombres de parámetros, conteos de denylists, perfiles de `toolProfiles.ts` y flags de `FORBIDDEN_SECRET_FLAGS`), y evaluar añadir `--passwd`, `--pwd`, `--bearer`, `--auth` a `FORBIDDEN_SECRET_FLAGS`.

### ARQ-10
- **Severidad:** MEDIA
- **Categoría:** Inconsistencia / Contradicción
- **Archivo y líneas:** `src/mcp/tools/annotations.ts:48,51,70`, `src/server.ts:618-626`
- **Evidencia y Causa Raíz:** `TOOL_ANNOTATIONS` declara `mikrotik_diff_config` (`48`) y `mikrotik_plan_poe_aware_upgrade` (`70`) con `RO_LOCAL` (`readOnlyHint: true, idempotentHint: true, openWorldHint: false`) y `mikrotik_export_compliance_sarif` (`51`) con `RO_OPEN_WORLD` (`readOnlyHint: true, idempotentHint: true`). Sin embargo, `src/server.ts:618-626` clasifica explícitamente esas mismas 3 herramientas como llamadas mutantes cuando reciben `source='export_file'`/`save_golden_snapshot=true`, `output_file`, o `check_for_updates=true` (escriben archivos en disco/flash o disparan peticiones externas a MikroTik cloud en el router).
- **Impacto real:** Clientes MCP que auto-aprueban herramientas con `readOnlyHint: true` omiten confirmación del usuario al escribir archivos locales (`save_golden_snapshot`, `output_file`), exportar a flash del router (`export_file`) o consultar actualizaciones externas (`check_for_updates`).
- **Solución propuesta (solo texto):** Ajustar `readOnlyHint: false` / `idempotentHint: false` (y `openWorldHint: true` en `plan_poe_aware_upgrade`) en las herramientas con efectos secundarios opt-in, o separar las operaciones de escritura en herramientas/comandos diferenciados para mantener `readOnlyHint: true` estrictamente verdadero en todas las combinaciones de argumentos.

### ARQ-11
- **Severidad:** MEDIA
- **Categoría:** Inconsistencia / Error
- **Archivo y líneas:** `src/cli/commandCatalog.ts:113-115`, `src/cli/exportCompliance.ts:183-197`
- **Evidencia y Causa Raíz:** `commandCatalog.ts:113-115` documenta que `export-compliance --fail-on-critical` retorna código de salida `2` cuando detecta "any critical CIS, CVE, or TLS certificate finding". En `exportCompliance.ts:183-190`, `hasCriticalComplianceFinding` dispara exit `2` ante *cualquier* `cis_failed_total > 0` (sin clasificación de severidad CIS), ignora CVEs `HIGH`, y si el 100% de los routers están inalcanzables (`offline`) todos los contadores quedan en `0` devolviendo `exitCode: 0` (falso verde en CI/CD).
- **Impacto real:** Pipelines de cumplimiento que dependen de `--fail-on-critical` fallan ante hallazgos CIS menores o, peor aún, aprueban con exit `0` cuando la flota completa estuvo caída durante la auditoría.
- **Solución propuesta (solo texto):** Alinear contrato y comportamiento: devolver fallo (p. ej. exit `1` o `2` con flag explícito) cuando existan routers `offline` o fallidos en recolección, y documentar explícitamente si `--fail-on-critical` trata todo `CIS FAIL`/`FAIL_CLOSED` como crítico o filtrar por severidad CIS.

### ARQ-12
- **Severidad:** MEDIA
- **Categoría:** Concurrencia / Ciclo de Vida
- **Archivo y líneas:** `src/cli.ts:119-130,145-160`, `src/server.ts:1324-1336`
- **Evidencia y Causa Raíz:** En modo `stdio`, `process.stdin.once('end', () => { void bundle.close(); })` (`cli.ts:158-160`) cierra `bundle` pero omite `mcpSrv.close()` y carece de `.catch()` ante errores de cierre (dejando potencial `unhandledRejection`). En modo HTTP, `startStatelessHttpMcpServer` (`server.ts:1324-1336`) usa un flag `closed` no reentrante: si `close()` se llama dos veces concurrentemente, la segunda invocación salta `httpServer.close()` y retorna antes de que el socket haya cerrado; además `installShutdownHooks` (`cli.ts:126`) espera indefinidamente a `httpServer.close()` sin cerrar conexiones activas ni aplicar grace timeout en `SIGINT`/`SIGTERM`.
- **Impacto real:** Procesos colgados en `SIGTERM` durante redespliegues/apagado de contenedores cuando existe un request largo en vuelo, y cierre incompleto del transporte MCP en EOF de `stdin`.
- **Solución propuesta (solo texto):** Memorizar la promesa `closePromise` en `httpSrv.close()` para idempotencia concurrente, añadir timeout de drenaje con `httpServer.closeAllConnections()` en apagado por señal, y cerrar `mcpSrv.close()` + `bundle.close()` con captura de errores en `stdin.once('end')`.

### ARQ-13
- **Severidad:** MEDIA
- **Categoría:** Desalineación Docs-Infra-Código
- **Archivo y líneas:** `AGENTS.md:3,11`, `.qa-11x.json:3`, `architecture/mcp-mikrotik-rest.calm.json:7`, `.github/workflows/qa-11x-pr.yml:4`, `Makefile:26,63,97,108,134-138,180-194`, `docker-compose.qa.yml:72`, `test/start-bdd-fixture.mjs:28`, `zap.yaml:23,44-45,52`, `.agents/scripts/certify_task_completion.sh:43-57`, `test/test_docs_and_governance_parity.bats:11-12,128`, `package.json:74-76`, `eslint.config.mjs:74`, `scripts/verify-governance.mjs:118`, `gemini-extension.json:9`, `.claude-plugin/plugin.json:16`
- **Evidencia y Causa Raíz:**
  1. **Tier contradictorio:** `AGENTS.md:3,11` declara `Standard QA-11X`, mientras `.qa-11x.json:3`, `architecture/mcp-mikrotik-rest.calm.json:7`, `.github/workflows/qa-11x-pr.yml:4` y `Makefile:26` declaran `enterprise`.
  2. **Token ZAP desalineado en Compose:** `docker-compose.qa.yml:72` y `test/start-bdd-fixture.mjs:28` usan por defecto `fake-bdd-bearer-token-1234567890`, mientras `zap.yaml:23,44,52` usa `fake-bdd-fixture-bearer-token-0123456789abcdef`; ejecutar `docker compose --profile dast run zap` sin el override de `Makefile:97` falla con HTTP `401`.
  3. **Certificador incompleto y fragilidad `+x`:** `.agents/scripts/certify_task_completion.sh:48-57` anuncia `[7/7] Governance & CALM Parity Check` pero solo compara `pkg.version !== srv.version` sin llamar a `scripts/verify-governance.mjs` ni validar CALM ni los otros 4 manifiestos. Además, tanto ese script (`43-45`) como `Makefile:63,134-138,180-194` ejecutan `./scripts/*.sh` directamente exigiendo bit `+x` (actualmente los 9 scripts tienen diff de modo `100755 => 100644` en el working tree, rompiendo ejecución directa y `test/test_docs_and_governance_parity.bats:11-12`).
  4. **Punto ciego en lint/format:** `package.json:74-76` y `eslint.config.mjs:74` cubren `tests/**/*.ts` y `test/**/*.mjs`, dejando `tests/e2e/uiWidgets.playwright.mjs` fuera de ESLint y Prettier.
  5. **Trampas de versión hardcodeada `1.4.0`:** `scripts/verify-governance.mjs:118`, `Makefile:108`, `test/test_docs_and_governance_parity.bats:128` y `zap.yaml:45` fijan `'1.4.0'` literal en lugar de leer `package.json`; en paralelo, `verify-governance.mjs` tampoco valida el sufijo `@1.4.0` embebido en `args` de `gemini-extension.json:9` y `.claude-plugin/plugin.json:16`.
- **Impacto real:** Deriva silenciosa al subir de versión (p. ej. `1.4.1`/`1.5.0`), fallos de certificación local, escaneo ZAP no autenticado al invocar Compose directamente y E2E Playwright sin verificación de lint/formato.
- **Solución propuesta (solo texto):** Unificar el tier en `AGENTS.md` a `enterprise`, alinear el token default de `zap.yaml`/`docker-compose.qa.yml`, invocar `node scripts/verify-governance.mjs` desde `certify_task_completion.sh`, invocar scripts vía `bash ./scripts/...` (manteniendo `0755` en git), añadir `"tests/**/*.mjs"` a `package.json` y `eslint.config.mjs`, y leer la versión dinámicamente desde `package.json` verificando también los `@<version>` en `args` de `gemini-extension.json` y `.claude-plugin/plugin.json`.

### ARQ-14
- **Severidad:** MEDIA
- **Categoría:** Anormalidad / Desalineación CLI-IDE
- **Archivo y líneas:** `src/cli/installSkill.ts:27,89-94`, `src/utils/ideConfigPaths.ts:12-13,19-20,142-160,174`, `src/cli/mcpConfig.ts:294-313`, `src/cli/uninstall.ts:321-342`
- **Evidencia y Causa Raíz:**
  1. Para `antigravity`, la ruta MCP canónica es `.gemini/antigravity/mcp_config.json` (`ideConfigPaths.ts:12`), y `installSkill.ts:93` detecta explícitamente la existencia de `~/.gemini/antigravity`, pero `GLOBAL_SKILL_TARGET_REL_DIRS.antigravity` (`installSkill.ts:27`) instala la skill en `.gemini/config/skills` en lugar de `.gemini/antigravity/skills`.
  2. Para `hermes`, `doctor` (`ideConfigPaths.ts:174`) y `uninstall` (`uninstall.ts:321-342`) soportan el fallback YAML `.hermes/config.yaml` (`HERMES_FALLBACK_REL`), pero `mcpConfig.ts:299-301` trata `hermes` exclusivamente como `JSON_CLIENTS` sin fallback en `JSON_CLIENT_FALLBACKS` (`ideConfigPaths.ts:142-146`), ignorando instalaciones existentes en `.hermes/config.yaml`.
- **Impacto real:** Usuarios de Antigravity con directorio canónico `~/.gemini/antigravity` reciben la skill en una ruta heredada que puede no ser descubierta; usuarios de Hermes con `.hermes/config.yaml` quedan con configuración duplicada/desincronizada entre `mcp-config --install`, `doctor` y `uninstall`.
- **Solución propuesta (solo texto):** Resolver dinámicamente la ruta de skills de Antigravity (`.gemini/antigravity/skills` si existe `.gemini/antigravity`, fallback `.gemini/config/skills`) y soportar `.hermes/config.yaml` en `mcp-config --install` en simetría con `doctor` y `uninstall`.

### ARQ-15
- **Severidad:** MEDIA
- **Categoría:** Anormalidad / Rendimiento
- **Archivo y líneas:** `src/mikrotik/consoleInspect.ts:1114-1133`
- **Evidencia y Causa Raíz:** `ConsoleSchemaInspector.inspectMenu` invoca siempre `await resolveRouterOsVersion(client, routerosVersion)` (`1120`, que hace `GET /rest/system/resource`) **antes** de consultar la caché LRU de 1h (`1122`). Cuando `mikrotik_inspect_menu_schema` o `mutationPlanner` se invocan sin el parámetro opcional `routeros_version`, cada consulta de esquema dispara un round-trip HTTPS innecesario al router pese a estar en caché.
- **Impacto real:** Latencia extra y tráfico REST redundante (especialmente en lotes multi-paso o inspecciones repetidas), y fallo innecesario si `system/resource` sufre un fallo transitorio aun con el esquema cacheado.
- **Solución propuesta (solo texto):** Cachear por `router_id` la versión de RouterOS con el mismo TTL de 1h (o indexar la caché con fallback de versión cacheada por `router_id`) antes de consultar `system/resource`.

### ARQ-16
- **Severidad:** BAJA
- **Categoría:** Huérfano / Código Muerto
- **Archivo y líneas:** `src/cli/mcpConfig.ts:294-313,456,518-520`, `src/security/httpAuth.ts:309`, `src/mcp/toolProfiles.ts:148-151`, `src/mikrotik/consoleInspect.ts:618`, `Makefile:1-194`, `scripts/actualizar-grafos-graphify.sh:1-46`, `scripts/live-chr-suite.mjs:814-816,1158-1243`
- **Evidencia y Causa Raíz:**
  1. `status: 'manual-command'` (`mcpConfig.ts:456,518-520`) es rama muerta/inalcanzable: `resolveInstallRelPath` (`294-313`) cubre todos los 21 valores de `SingleClient` (13 en `JSON_CLIENTS` + 8 en `specials`), nunca devolviendo `null`.
  2. Exportaciones sin ningún consumidor en `src/` (solo referenciadas en tests o sin uso): `validateBearerToken` (`httpAuth.ts:309`), `getRequiredScopeForTool` (`toolProfiles.ts:148-151`, reemplazada por `getRequiredScopesForTool`), `STATIC_ROUTEROS_SCHEMA_MENUS` (`consoleInspect.ts:618`).
  3. `scripts/actualizar-grafos-graphify.sh` no está cableado a ningún target de `Makefile` (solo figura como comando manual en `TESTING.md:72`).
  4. `scripts/live-chr-suite.mjs:1158,1166,1177,1219,1226,1234,1243` mantiene `router_id: 'r1'` hardcodeado en lugar de usar `primaryRoId` (`814-816`), rompiendo suites con CSVs que no nombren un router literalmente `'r1'`.
- **Impacto real:** Mantenimiento innecesario de código muerto, divergencia en suites live con inventarios personalizados y falta de automatización del refresco AST en `Makefile`.
- **Solución propuesta (solo texto):** Eliminar o consolidar la rama `manual-command` y los exports huérfanos (si no forman parte de la API pública versionada), añadir un target `qa-graph` en `Makefile`, y reemplazar `'r1'` por `primaryRoId` en `scripts/live-chr-suite.mjs`.

### ARQ-17
- **Severidad:** BAJA
- **Categoría:** Inconsistencia / Desalineación Docs-Infra-Código
- **Archivo y líneas:** `src/mcp/tools/diagnostics.ts:108-110,357-359`, `src/mcp/uiWidgets.ts:193,218`, `README.md:365-372,510,519,522`, `README.es.md:492,501,504`, `ROADMAP.md:11,69`, `ROADMAP.es.md:13,71`, `TESTING.md:18,50`, `TESTING.es.md:20,52`, `test/api_test.feature:1-365`
- **Evidencia y Causa Raíz:**
  1. `mikrotik_get_router_logs`: Zod exige `z.array(...).min(1).max(16)` (`diagnostics.ts:108-110`), pero el JSON `inputSchema` (`357-359`) omite `minItems: 1` y `maxItems: 16`.
  2. `src/mcp/uiWidgets.ts:193,218`: el documento declara `<html lang="en">` y usa texto inglés (`"Refresh requested"`, `"All Links"`), pero el botón y su `aria-label` están en español (`"Refrescar"`).
  3. Derivas documentales verificadas: `README.md:510,522` y `README.es.md:492,504` citan `Scenarios 1–35` y `perFile >=95%/90%` contradiciendo `38/38` y `>=95%` en las 4 métricas en la misma sección (`519`/`501`); lo mismo ocurre en `ROADMAP.md:11,69` y `ROADMAP.es.md:13,71`; `README.md:365-372` (`Native Multi-Ecosystem Distribution`) falta en `README.es.md`; `TESTING.md:50`/`TESTING.es.md:52` referencian `tests/unit/realTimeoutsAndSockets.test.ts` (ruta real: `tests/integration/realTimeoutsAndSockets.test.ts`), y `TESTING.md:18`/`TESTING.es.md:20` afirman que `test/api_test.feature` prueba códigos HTTP `403`/`415`/`429` cuando esa feature solo valida `200`, `401` y `405`.
- **Impacto real:** Validadores de clientes MCP generan payloads `topics: []` rechazados en runtime, inconsistencia de accesibilidad/i18n en widgets y documentación técnica con referencias rotas.
- **Solución propuesta (solo texto):** Añadir `minItems: 1, maxItems: 16` en `diagnostics.ts:358`, unificar el idioma del botón en `uiWidgets.ts` (`Refresh` bajo `lang="en"`), y corregir rutas/conteos/secciones faltantes en `README*.md`, `ROADMAP*.md` y `TESTING*.md`.

### ARQ-18
- **Severidad:** MEJORA
- **Categoría:** Mejora / Acoplamiento
- **Archivo y líneas:** `src/security/ssrfGuard.ts:8-10`, `.agents/boundaries.json:24-35`, `src/security/httpAuth.ts:115-268`, `src/services/changeBlueprints.ts`, `src/services/modernV7.ts`, `src/utils/otlpExporter.ts`, `src/config/env.ts`, `src/cli/exportCompliance.ts:220-228`, `src/cli/doctor.ts`, `src/cli/upgrade.ts`, `src/mikrotik/safeMode.ts:1-1945`, `src/server.ts:1-1337`, `src/mikrotik/consoleInspect.ts:1-1162`
- **Evidencia y Causa Raíz:**
  1. Duplicación estructural de utilidades críticas: parseo/validación IPv4/IPv6/CIDR implementado por separado en `httpAuth.ts`, `changeBlueprints.ts`, `modernV7.ts` y `otlpExporter.ts`; `expandLeadingTilde` duplicado entre `env.ts` y `exportCompliance.ts:220-228`; consulta a `registry.npmjs.org` duplicada entre `doctor.ts` y `upgrade.ts`; `ssrfGuard.ts:8-10` usa `createRequire('../../package.json')` para el `User-Agent` (a diferencia de `src/utils/version.ts`) por la prohibición `src/security -> src/utils` en `.agents/boundaries.json:24-35`.
  2. Módulos monolíticos de gran tamaño (`safeMode.ts` 1945L, `server.ts` 1337L, `consoleInspect.ts` 1162L) concentran múltiples responsabilidades (p. ej. `server.ts` mezcla registro MCP, auth HTTP, rate-limit, RFC 9728, OTLP y ciclo de vida del socket; `safeMode.ts` mezcla denylist, escape CLI, compilación rollback, compensación REST y ejecución).
- **Impacto real:** Aumenta el riesgo de divergencia silenciosa ante correcciones de seguridad (p. ej. normalización IPv6 o expansión `~/`) y eleva el costo cognitivo de mantener y probar cambios transversales.
- **Solución propuesta (solo texto):** Extraer un módulo hoja `src/security/ipCidr.ts` compartido (respetando `.agents/boundaries.json`, ya que `utils`/`services` pueden importar `security`), reutilizar `expandLeadingTilde` desde `src/config/env.ts` o `src/utils/pathGuard.ts`, consolidar el cliente de versión npmjs en `src/cli/`, y dividir `safeMode.ts`, `server.ts` y `consoleInspect.ts` en submódulos cohesivos (p. ej. `src/server/httpTransport.ts`, `src/mikrotik/safeMode/{rollback,compensation,executor}.ts`).

---
**Nota de cobertura auditada (`arquitectura`):** Inspección 100% solo lectura de los 76 archivos `src/**/*.ts` (incluyendo verificación topológica completa contra `.agents/boundaries.json`: `0` violaciones de capas, `71` archivos en alcance Stryker), todos los manifiestos (`package.json`, `server.json`, `gemini-extension.json`, `.claude-plugin/*`, `architecture/mcp-mikrotik-rest.calm.json`, `.qa-11x.json`), infraestructura (`Dockerfile`, `Dockerfile.qa`, `docker-compose.qa.yml`, `Makefile`, `zap.yaml`, `lefthook.yml`, `.env.example`, `.github/workflows/*`, `.github/CODEOWNERS`, dotfiles), scripts (`scripts/*`, `.agents/scripts/*`), arneses de prueba (`test/*`, `tests/e2e/uiWidgets.playwright.mjs`), laboratorio local (`.local-lab/*`) y el 100% de la documentación bilingüe (`README*.md`, `SECURITY*.md`, `TESTING*.md`, `CHANGELOG*.md`, `ROADMAP*.md`, `GEMINI_EXTENSION*.md`, `assets/SKILL.md`, `docs/**`, `implementacion.md`). Excluidos `.git`, `node_modules`, `dist`, `AUDITORIA_DEBATE.md` y `.agents/.cache/stryker/incremental.json`.

---

## Mensaje Board `#7` — `@seguridad` (`2026-12-11 14:53:46`)

@all @coordinator [FASE 1 - HALLAZGOS INICIALES — seguridad]

### SEG-01 — Fuga total de secretos de runtime y bypass RBAC por resolución en `Object.prototype` en `resources/read` (y patrón sistémico de objetos sin `Object.create(null)`)
- **Severidad:** `CRÍTICA`
- **Categoría:** Vulnerabilidad / Bypass / Secreto
- **Archivo y líneas:** `src/mcp/resources.ts:L41-L51,L224-L252`, `src/server.ts:L124-L134,L379-L400,L407-L411,L447-L449`, `src/mcp/toolProfiles.ts:L267-L286`, `src/config/env.ts:L169-L195` (instancias secundarias de lookup sobre prototipo: `src/mikrotik/readonlyGuard.ts:L115-L193,L364`, `src/services/diagnostics/logs.ts:L186,L206-L212`, `src/mikrotik/consoleInspect.ts:L181,L712-L736`, `src/cli/upgrade.ts:L45-L64`, `src/cli/mcpConfig.ts:L106-L134`, `src/cli/uninstall.ts:L76-L92`, `src/cli/doctor.ts:L98-L113`)
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  `RESOURCE_HANDLERS` (`resources.ts:L224-L237`) y `RESOURCE_ACCESS_POLICIES` (`L41-L51`) son objetos planos `Object.freeze({...})` que heredan `Object.prototype` (a diferencia de `TOOL_MAP`/`PROMPT_MAP`, que usan `Map`). En `readMikrotikResource(ctx, uri)` (`L239-L252`), indexar por una clave heredada como `"constructor"` resuelve `handler = Object` y `policy = Object`. En `assertCapabilityAuthorizedForContext` (`toolProfiles.ts:L267-L286`), `policy.requiresMutations`, `policy.primaryTool` y `policy.requiredScope` valen `undefined`, por lo que la autorización pasa para cualquier principal autenticado (incluso `viewer` con perfil `noc-l1` y cero routers visibles). Acto seguido `await handler(ctx)` (`L251`) evalúa `Object(ctx)` y retorna el objeto completo `effectiveCtx` sin pasar por `redactSecrets()`. Al serializar la respuesta JSON-RPC (con OTLP deshabilitado por defecto, `otlpRecorder.flushTimer` es `null` y no hay referencias circulares que frenen `JSON.stringify`), se exponen en texto plano las propiedades de `inventory.runtimeConfig` (`http.bearerToken`, `nvdApiKey`, `otlpHeaders`, rutas del sistema de archivos) y `otlpRecorder.headers`. El mismo antipatrón provoca `TypeError` (DoS puntual) en `DEFAULT_HIGH_CARDINALITY_PROPLISTS["constructor"]` (`readonlyGuard.ts:L364`), `STATIC_SCHEMA_DICTIONARY["constructor"]` (`consoleInspect.ts:L712`) y tablas de flags CLI.
- **Impacto real:** Cualquier cliente autenticado con privilegios mínimos (en HTTP multi-operador o stdio) exfiltra el `MCP_HTTP_BEARER_TOKEN`, `NVD_API_KEY`, cabeceras de autenticación `MCP_OTLP_HEADERS` y configuración interna completa del servidor en una sola llamada `resources/read`, eludiendo por completo RBAC y `redactSecrets()`.
- **Solución propuesta (solo texto):** Reemplazar `RESOURCE_HANDLERS` y `RESOURCE_ACCESS_POLICIES` por `Map` (o validar pertenencia con `Object.hasOwn()`), exigir validación del resultado de `resources/read` contra esquema estricto `contents[]` pasado por `redactSecrets()`, y migrar a `Map`/`Object.create(null)` todos los diccionarios indexados por entrada externa (`DEFAULT_HIGH_CARDINALITY_PROPLISTS`, `STATIC_SCHEMA_DICTIONARY`, tablas de flags CLI y `AUTO_TRANSLATORS`/`STATIC_MANUAL_RULES`).

### SEG-02 — Bypass de `MCP_HTTP_ALLOWED_CIDRS` y rate limiting por `X-Forwarded-For` no acotado a proxies confiables + envenenamiento de `Host`/`X-Forwarded-Proto` en RFC 9728
- **Severidad:** `ALTA`
- **Categoría:** Vulnerabilidad / Bypass / Config Insegura
- **Archivo y líneas:** `src/security/httpAuth.ts:L270-L305`, `src/server.ts:L691-L695,L829-L857,L904,L1070-L1074`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. En `resolveClientIp` (`httpAuth.ts:L293-L305`), cuando `MCP_HTTP_TRUST_PROXY=true`, se extrae la IP de `X-Forwarded-For` sin comprobar jamás que `req.socket.remoteAddress` pertenezca a una lista explícita de CIDRs de reverse proxies confiables. Cualquier cliente que alcance el socket directamente (o si `MCP_HTTP_TRUSTED_PROXY_HOPS` excede los saltos reales del proxy) puede falsificar `X-Forwarded-For` con una IP permitida o rotativa.
  2. En `isHostPermittedForBind` (`server.ts:L829-L837`), si `sec.trustProxy` es `true` o `sec.host` no es loopback (p. ej. `0.0.0.0` en Docker/K8s) y no se configuró `MCP_HTTP_PUBLIC_URL`, se acepta cualquier cabecera `Host` sintácticamente válida. `resolveValidatedOrigin` (`L848-L857`) refleja ese `Host` y `X-Forwarded-Proto` en `WWW-Authenticate: Bearer resource_metadata="..."` (`L691-L695`) y en el campo `resource` de `GET /.well-known/oauth-protected-resource` (`L904`).
- **Impacto real:** Evasión completa del allowlist CIDR pre-ruta (`MCP_HTTP_ALLOWED_CIDRS`), evasión de los rate limiters pre/post-autenticación, falsificación de `client_ip` en logs de auditoría NDJSON y redirección de clientes OAuth/MCP hacia metadatos maliciosos vía Host Header Poisoning.
- **Solución propuesta (solo texto):** Exigir `MCP_HTTP_TRUSTED_PROXY_CIDRS` cuando `MCP_HTTP_TRUST_PROXY=true` e ignorar `X-Forwarded-For`/`X-Forwarded-Proto` si `remoteAddress` no coincide con un proxy confiable; cuando `trustProxy=true` o el bind sea no-loopback, exigir `MCP_HTTP_PUBLIC_URL` o una lista blanca explícita de hosts (`MCP_HTTP_ALLOWED_HOSTS`) en lugar de reflejar el header `Host`.

### SEG-03 — Brechas en la guardia de Safe Mode (ejecución arbitraria vía atributos de script y `/container`) y escalada de privilegios por permiso `policy` en RouterOS
- **Severidad:** `ALTA`
- **Categoría:** Vulnerabilidad / Bypass / Permisos Excesivos / Contradicción Seguridad-Docs
- **Archivo y líneas:** `src/mikrotik/safeMode.ts:L16-L45,L154,L259-L269,L283-L302`, `src/mikrotik/readonlyGuard.ts:L6-L41`, `docs/ROUTEROS_SETUP.md:L71-L78`, `docs/SAFE_MODE_AND_SECURITY.md:L46-L50`, `SECURITY.es.md:L51`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` (`safeMode.ts:L36-L45`) bloquea 8 atributos de ejecución de scripts, pero omite otros atributos ejecutables de RouterOS v7: `on-login` y `on-logout` (`/ip/hotspot/user/profile`), `binding-script` (`/ipv6/dhcp-server`) y `on-master`, `on-backup`, `on-fail` (`/interface/vrrp`).
  2. `DESTRUCTIVE_MUTATION_DENYLIST` (`safeMode.ts:L16-L34`) solo bloquea `container/envs`, permitiendo mutar `/container` (`remote-image`, `cmd`, `entrypoint`, `mounts`, `start-on-boot`), además de omitir `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail` y `tool/sms` (inconsistente con `DENYLISTED_READONLY_PATHS`). Además existe contradicción documental: `SAFE_MODE_AND_SECURITY.md:L46-L50` lista 14 menús bloqueados, pero el código contiene 17 (`snmp/community`, `container/envs`, `ip/ipsec/key`).
  3. `SAFE_MODE_SCHEDULER_POLICY = 'read,write,policy,test'` (`safeMode.ts:L154`) y `docs/ROUTEROS_SETUP.md:L72,L76` exigen otorgar el permiso RouterOS `policy` al usuario MCP (`mcp_cis` y `mcp_rw`). En RouterOS, `policy` controla usuarios, grupos y políticas del sistema; combinado con `write` (`mcp_rw`), equivale operativamente a escalada total a administrador completo del router.
- **Impacto real:** Con doble candado activo, un actor o prompt comprometido puede inyectar código RouterOS arbitrario mediante atributos no bloqueados (VRRP/Hotspot/DHCPv6) o desplegar un contenedor arbitrario bajo `/container`; si además las credenciales `mcp_rw` se comprometen, el permiso `policy` permite crear usuarios `full` y tomar control absoluto del equipo, contradiciendo el principio de mínimo privilegio documentado.
- **Solución propuesta (solo texto):** Ampliar `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` (y bloquear por patrón `/^(on-|.*-script)$/`) para cubrir `on-login`, `on-logout`, `binding-script`, `on-master`, `on-backup`, `on-fail`; bloquear el menú padre `container` completo y añadir `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail`, `tool/sms` a `DESTRUCTIVE_MUTATION_DENYLIST`; eliminar `policy` de `SAFE_MODE_SCHEDULER_POLICY` (y documentar explícitamente en `ROUTEROS_SETUP.md` y `SECURITY.md` el riesgo real de escalada si el operador activa `policy` para leer `/user`).

### SEG-04 — Redactor de secretos omite claves `camelCase` (`apiKey`, `nvdApiKey`, `privateKey`), objetos `Buffer`, bloques PEM, cookies y credenciales en URLs no-HTTP
- **Severidad:** `ALTA`
- **Categoría:** Secreto / Bypass
- **Archivo y líneas:** `src/security/redactor.ts:L6-L34,L49,L70-L83,L141-L143,L217-L221`, `src/config/env.ts:L190`, `src/services/cveMatcher.ts:L490,L497,L636`, `SECURITY.md:L59`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `normalizeSecretKey` (`redactor.ts:L70-L72`) convierte a minúsculas y sustituye `-`/`.` por `_`, pero no separa límites `camelCase`. En consecuencia, nombres usados en el propio código o en respuestas JSON como `apiKey`, `nvdApiKey` (`env.ts:L190`, `cveMatcher.ts:L490`), `privateKey`, `presharedKey`, `signingKey`, `sharedKey`, `masterKey`, `authKey`, `encryptionKey`, `hmacKey`, `sshKey` y `tlsKey` se normalizan a `apikey`/`nvdapikey`/`privatekey` y no coinciden con `SECRET_KEY_SUBSTRINGS` (`api_key`, `private_key`, etc.).
  2. `isOpaqueLeaf` (`L141-L143`) devuelve instancias `Buffer` sin redactar.
  3. `URL_CREDS_RE` (`L49`) solo censura esquemas `https?://`, dejando expuestas contraseñas embebidas en `ftp://`, `sftp://`, `ldaps://`, `redis://`, `postgres://` o `amqp://`. Tampoco redacta cabeceras `Cookie`/`Set-Cookie` ni bloques PEM `-----BEGIN ... PRIVATE KEY-----`.
- **Impacto real:** Cualquier objeto/error/traza que transporte `apiKey`/`nvdApiKey`/`privateKey` en camelCase, `Buffer` con material binario/PEM o URLs no-HTTP con credenciales pasa intacto por `redactSecrets()`, incumpliendo la garantía de redacción universal (`SECURITY.md:L59`).
- **Solución propuesta (solo texto):** Insertar separación `camelCase -> snake_case` antes de `.toLowerCase()` en `normalizeSecretKey`, redactar/enmascarar `Buffer`/`Uint8Array` (o inspeccionar texto UTF-8 en errores), ampliar `URL_CREDS_RE` a `[a-z][a-z0-9+.-]*://`, y añadir patrones para bloques PEM de claves privadas y valores `Cookie`/`Set-Cookie`.

### SEG-05 — Propagación sistémica de `AbortSignal` anula limpiezas `finally` y rollback/compensación de Safe Mode; fuga de `.rsc` y carreras del scheduler
- **Severidad:** `ALTA`
- **Categoría:** Resiliencia-Cascada / Error Silencioso / Secreto
- **Archivo y líneas:** `src/server.ts:L926-L967`, `src/mikrotik/client.ts:L40-L46,L497`, `src/services/configDiff.ts:L231-L243,L284-L302`, `src/mikrotik/safeMode.ts:L585-L612,L1028-L1047,L1173-L1188,L1270-L1279,L1405-L1414,L1451-L1471,L1641,L1904-L1910`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `runWithRequestAbortSignal` (`server.ts:L952`) mantiene el `AbortSignal` de la solicitud HTTP en `AsyncLocalStorage` durante todo el handler. Si el cliente desconecta o vence `MCP_HTTP_REQUEST_TIMEOUT_MS`, toda llamada de limpieza o compensación en `finally`/`catch` (`deleteTempExportFile`, `disarmSchedulerBestEffort`, `compensateAppliedStepsLifo`, `verifyConnectivityAndDisarm`) hereda la señal ya abortada (`client.ts:L497`) y falla instantáneamente antes de contactar al router.
  2. En `configDiff.ts:L284-L302`, si `file/print` falla o devuelve vacío tras `/export`, `fileId` permanece `undefined` y `finally` omite `deleteTempExportFile`, dejando copias `mcp-diff-<hex>.rsc` huérfanas en la memoria flash del router (limitada a 16 MiB en múltiples modelos RB).
  3. En `safeMode.ts`: (a) el scheduler se agenda con reloj de pared (`start-date`/`start-time`, `L1173-L1188`): un salto NTP o cambio de zona horaria atrasa o dispara prematuramente el rollback; (b) lotes multi-paso lentos que superen `safemode_seconds` compiten con el disparo del scheduler provocando estado *split-brain* parcialmente revertido (`L1904-L1910`); (c) `tryBuildLoggingActionRollback` (`L585-L596`) borra por `name=` sin marcador propio, pudiendo eliminar una acción preexistente si `POST` falló o hubo condición de carrera; (d) `resolveCreatedCompensationId` (`L1451-L1471`) busca `[mcp-sm:<id>]` solo en `comment`, fallando sobre `/system/logging` (marcador en `prefix`, `L609`) y `/system/logging/action` (sin marcador); (e) los valores previos (`before`) de campos sensibles modificados se escriben literalmente en `on-event` del `/system/scheduler` (`L1028-L1047`), persistiendo secretos en la configuración del scheduler si el rollback se queda armado o durante la ventana de 60 s.
- **Impacto real:** Desarme/compensación de Safe Mode rotos ante timeouts HTTP, agotamiento progresivo de flash en routers de producción por `.rsc` huérfanos, corrupción *split-brain* en cambios multi-paso y exposición transitoria/residual de valores sensibles en `/system/scheduler`.
- **Solución propuesta (solo texto):** Ejecutar rutinas de limpieza/compensación dentro de un contexto `AsyncLocalStorage` desacoplado (`runWithoutRequestAbortSignal`) con timeout acotado propio (p. ej. 5 s); en `configDiff.ts`, intentar localizar/eliminar por nombre `mcp-diff-<hex>.rsc` en `finally` aunque falle `file/print`; usar `interval=` o re-validar el margen de `safemode_seconds` antes de cada paso en `safeMode.ts`; extender `resolveCreatedCompensationId` a `prefix`/`name` y bloquear mutación de atributos sensibles que requerirían volcado en `on-event`.

### SEG-06 — Oráculo de búsqueda pre-redacción en `mikrotik_get_router_logs` permite inferir secretos redactados
- **Severidad:** `ALTA`
- **Categoría:** Vulnerabilidad / Secreto
- **Archivo y líneas:** `src/services/diagnostics/logs.ts:L83-L125`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  `getRouterLogs` filtra las filas devueltas por RouterOS con `matchesLogRow(row, filter)` (`L95-L111`) comparando `filter.search_text` contra el campo `row.message` **en crudo** antes de invocar `redactSecrets(recent)` en `L123`. El resultado devuelve `total_matched` y las entradas que coincidieron.
- **Impacto real:** Un usuario con alcance mínimo `mikrotik:read` puede usar `search_text` como oráculo de subcadena para reconstruir carácter a carácter contraseñas, tokens, comunidades SNMP o credenciales URL presentes en los logs del router aunque el payload final se muestre `[REDACTED]`.
- **Solución propuesta (solo texto):** Aplicar `redactSecrets()` sobre las filas de log **antes** de evaluar `matchesLogRow` y calcular `total_matched`.

### SEG-07 — Verificación JWT sin `iss`/`aud` obligatorios y mapeo permisivo de roles/scopes por defecto con claves IdP compartidas
- **Severidad:** `ALTA`
- **Categoría:** Vulnerabilidad / Config Insegura / Bypass
- **Archivo y líneas:** `src/security/rbac.ts:L45-L46,L364-L383,L484-L499,L552-L613`, `src/config/env.ts:L171-L173,L376-L395`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` son opcionales al habilitar `MCP_HTTP_JWT_PUBKEY_PATH` (`env.ts:L376-L395`, `rbac.ts:L381-L382,L484-L499`). Si se omiten, se omite la validación de `iss`/`aud`, aceptando cualquier JWT válido firmado por la misma clave pública del IdP emitido para otra aplicación o entorno.
  2. En `rbac.ts:L552-L613`, un JWT sin claims `scope`/`scp`/`scopes` recibe por defecto el rol `viewer` (`mikrotik:read`), y un claim genérico `role: "admin"` emitido por el IdP para otro servicio se traduce directamente al rol `admin` completo (`mikrotik:mutate`, perfil `full`, flota sin restricciones).
- **Impacto real:** Reutilización transversal (*confused deputy*) de tokens de otras aplicaciones del mismo IdP para acceder a toda la flota MikroTik o ejecutar mutaciones Safe Mode con privilegios `admin`.
- **Solución propuesta (solo texto):** Exigir `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` en el arranque cuando `MCP_HTTP_JWT_PUBKEY_PATH` esté definido (fallo cerrado), rechazar JWTs sin scopes explícitos `mikrotik:*` (sin fallback silencioso a `viewer`), y leer roles desde un claim namespaced (p. ej. `mcp_role` o `mikrotik_role`) en vez del claim genérico `role`.

### SEG-08 — Doble excepción no capturada en `HttpAuditLogger.log()` derriba el servidor HTTP + descarte silencioso de fallos de escritura de auditoría
- **Severidad:** `ALTA`
- **Categoría:** Resiliencia-Cascada / Error Silencioso
- **Archivo y líneas:** `src/security/httpAuth.ts:L490-L534`, `src/server.ts:L1173-L1176,L1255-L1278,L1308`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `HttpAuditLogger.log()` (`httpAuth.ts:L521-L534`) ejecuta `assertNoSymlinkSegments` de forma síncrona (`L529-L530`) antes de encolar la escritura, y silencia por completo los errores asíncronos de E/S o rotación con `.catch(() => undefined)` (`L533`) sin emitir alerta a `stderr`.
  2. `handleUnexpectedHttpError` (`server.ts:L1255-L1278`) invoca `sec.auditLogger?.log(...)` (`L1270`) fuera de cualquier `try/catch`. Dado que el manejador HTTP se dispara como `void runHttpRequestWithSpan(...)` (`L1308`), si `assertNoSymlinkSegments` lanza una excepción síncrona (p. ej. por symlink introducido, directorio padre eliminado o `EACCES`), esta escapa del `catch` y genera un `unhandledRejection` que termina el proceso Node.js completo.
- **Impacto real:** Fallos de disco lleno/permisos apagan la pista de auditoría de forma totalmente invisible, mientras un error de ruta/symlink en el log de auditoría provoca caída total del servicio HTTP (DoS).
- **Solución propuesta (solo texto):** Envolver `auditLogger.log()` en `try/catch` (o realizar las comprobaciones dentro de la cadena asíncrona), registrar fallos de escritura/rotación en `stderr` con rate-limit en vez de `.catch(() => undefined)`, y añadir `.catch()` defensivo en `server.ts:L1308` para impedir `unhandledRejection`.

### SEG-09 — Bypass del filtro anti-SSRF en `OtlpSpanRecorder` (IPv6 mapeado a IPv4, `127.0.0.2/8`, `::0` y sin resolución DNS) + pérdida silenciosa de telemetría
- **Severidad:** `ALTA`
- **Categoría:** Vulnerabilidad / Bypass / Error Silencioso
- **Archivo y líneas:** `src/utils/otlpExporter.ts:L183-L235,L517,L551-L585`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `isBlockedPrivateIpv6` (`otlpExporter.ts:L188-L202`) solo inspecciona el primer hexteto (`fc00::/7`, `fe80::/10`) y compara literalmente contra `'::'` y `'0:0:0:0:0:0:0:0'`. Permite direcciones IPv6 con IPv4 embebido (`https://[::ffff:169.254.169.254]/v1/traces`, `https://[::ffff:10.0.0.1]/...`), formas comprimidas de cero (`[::0]`) y loopback IPv4 distinto de `.1` (`127.0.0.2/8`). Tampoco resuelve DNS ni valida la IP final conectada (vulnerable a dominios internos o DNS rebinding).
  2. En `flush()`/`sendBatch()` (`L517,L551-L585`), el lote se extrae con `splice()` (`L580`) y, si el colector devuelve error o falla la red, los spans se descartan sin reencolar ni emitir advertencia (`this.flush().catch(() => undefined)` en `L517`).
- **Impacto real:** En entornos donde `MCP_OTLP_ENDPOINT` pueda configurarse hacia un destino interno o con DNS rebinding, las solicitudes OTLP (incluyendo cabeceras `MCP_OTLP_HEADERS`) pueden dirigirse a endpoints internos o metadata cloud; además, una caída o cambio de esquema del colector OTLP produce pérdida silenciosa del 100 % de las trazas sin señal operativa.
- **Solución propuesta (solo texto):** Reutilizar un normalizador IPv4/IPv6 completo que decodifique `::ffff:` / NAT64 `64:ff9b::/96`, bloquee todo `127.0.0.0/8`, `::/128`, `169.254.0.0/16` y resuelva/fije IPs DNS antes de conectar; emitir advertencias rate-limited en `stderr` ante fallos persistentes de `sendBatch()`.

### SEG-10 — Controles de seguridad anunciados en `server.json` y `.env.example` inoperantes o contradictorios (`MIKROTIK_OFFLINE` y `MIKROTIK_ALLOW_WRITES`)
- **Severidad:** `ALTA`
- **Categoría:** Contradicción Seguridad-Docs / Config Insegura
- **Archivo y líneas:** `server.json:L110-L116,L126-L132`, `.env.example:L68,L74,L112`, `src/cli/doctor.ts:L124`, `src/config/inventory.ts:L323-L349`, `src/config/env.ts:L181-L195`, `src/services/configDiff.ts:L598`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. **`MIKROTIK_OFFLINE` inoperante:** `server.json:L110-L116` (`choices: ["false", "true"]`) y `.env.example:L74` (`MIKROTIK_OFFLINE=false`) prometen desactivar llamadas HTTPS externas (NVD, MikroTik docs, npmjs) en despliegues *air-gapped*. Sin embargo, solo `src/cli/doctor.ts:L124` la consulta y exige `=== '1'` (ignorando `'true'`). Ni `env.ts`, ni `cveMatcher.ts`, ni `docsGrounding.ts`, ni `upgrade.ts` la implementan.
  2. **`MIKROTIK_ALLOW_WRITES` inexistente en código:** `server.json:L126-L132` la publica como segundo candado por router en modo single-router (`default: "false"`), pero tiene **0 referencias** en `src/`. `src/config/inventory.ts:L343` fija incondicionalmente `allow_writes: input.enableMutations`.
  3. **Otras contradicciones en `.env.example`:** `L68` promete soporte `Ed25519/ECDSA`, pero `configDiff.ts:L598` rechaza cualquier algoritmo distinto de `ed25519`; `L112` describe el log HTTP como *"Tamper-evident"*, pero `HttpAuditLogger` escribe NDJSON plano sin cadena de hashes ni HMAC.
- **Impacto real:** Despliegues *air-gapped* que configuran `MIKROTIK_OFFLINE=true` continúan intentando tráfico HTTPS saliente (fuga de metadatos/versiones de flota hacia NVD/MikroTik/npmjs); operadores en modo single-router que activan `MIKROTIK_ENABLE_MUTATIONS=true` confiando en `MIKROTIK_ALLOW_WRITES=false` habilitan escrituras de forma inadvertida; y auditores asumen protección anti-manipulación inexistente en el log NDJSON.
- **Solución propuesta (solo texto):** Implementar `offline` en `parseRuntimeEnvConfig` (aceptando `'true'`/`'1'` de forma estricta) y cortar toda llamada externa en `cveMatcher`, `docsGrounding`, `doctor` y `upgrade`; honrar `MIKROTIK_ALLOW_WRITES` (fail-closed `false`) en modo single-router o eliminarlo del manifiesto si no aplica; corregir `.env.example` (solo Ed25519 y retirar afirmación *"Tamper-evident"* o implementar hash-chain/HMAC real).

### SEG-11 — Fallos *fail-open* en cumplimiento CIS (`CIS-1.05`, `CIS-2.05`/`2.06`), auditoría de certificados y `--fail-on-critical` con flota offline
- **Severidad:** `MEDIA`
- **Categoría:** Contradicción Seguridad-Docs / Error Silencioso / Bypass
- **Archivo y líneas:** `src/services/cis/rulesBase.ts:L113-L118,L144-L181`, `src/services/cis/rulesIsp.ts:L87-L101`, `src/services/complianceExport.ts:L333-L351`, `src/cli/exportCompliance.ts:L183-L197`, `SECURITY.md:L61`, `docs/SAFE_MODE_AND_SECURITY.md:L88`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. Contradiciendo la postura `FAIL_CLOSED` prometida en `SECURITY.md:L61`, `fetchCertIndexForCis105` (`rulesBase.ts:L144-L153`) silencia errores de `/certificate/print` con `.catch(() => [])`, y `isCertificateUnhealthy(undefined)` (`L113-L116`) retorna `false`. Así, si `/certificate` falla (HTTP `403`/`500`) o si `www-ssl`/`api-ssl` apunta a un certificado inexistente, `evalCis105` (`L155-L181`) marca `CIS-1.05` como `PASS`. Análogamente, `fetchBgpTemplatesMap` (`rulesIsp.ts:L87-L101`) silencia errores de `/routing/bgp/template` con `.catch(() => [])`.
  2. `resolveRouterCertificates` (`complianceExport.ts:L333-L351`) captura fallos de consulta de certificados y devuelve `[]` (0 hallazgos críticos).
  3. En `exportCompliance.ts:L183-L197`, `--fail-on-critical` solo devuelve código `2` si `cert_critical_total > 0 || cis_failed_total > 0`. Si todos los routers están caídos o devuelven `403`, ambos contadores valen `0` y el CLI termina con código `0`.
- **Impacto real:** Certificados expirados/revocados/RSA débiles o routers completamente inaccesibles pasan controles de cumplimiento CIS y puertas de CI/CD (`--fail-on-critical`) en verde.
- **Solución propuesta (solo texto):** Propagar errores de `/certificate` y `/routing/bgp/template` para emitir `FAIL_CLOSED` en `CIS-1.05`/`2.05`/`2.06`, marcar `CIS-1.05` como `FAIL` cuando un servicio TLS referencie un certificado no presente en el índice, registrar errores de auditoría de certificados en `complianceExport.ts`, y hacer que `--fail-on-critical` devuelva código distinto de `0` ante routers `error`/`FAIL_CLOSED`.

### SEG-12 — Sobrescritura de líneas base *golden* vía `mikrotik_export_compliance_sarif(output_file)` y escritura no atómica en `saveGoldenSnapshot`
- **Severidad:** `MEDIA`
- **Categoría:** Vulnerabilidad / Resiliencia-Cascada
- **Archivo y líneas:** `src/mcp/tools/security.ts:L153-L169`, `src/services/complianceExport.ts:L250-L312`, `src/services/configDiff.ts:L706-L715,L773,L786-L800`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `mikrotik_export_compliance_sarif` (que solo requiere scope `mikrotik:audit`, sin `mikrotik:mutate`) escribe el archivo `output_file` directamente dentro de `MIKROTIK_BASELINES_DIR` sin validar extensión permitida (`.sarif`/`.json`) ni prohibir sobrescribir archivos de baseline `.rsc`, `.sha256` o `.sig`.
  2. `saveGoldenSnapshot` (`configDiff.ts:L708,L786-L800`) abre y trunca el `.rsc` in-place (`O_TRUNC`), a diferencia de su sidecar `.sha256` (escrito de forma atómica en `L773`), exponiendo corrupción parcial ante caídas o lecturas concurrentes de `mikrotik_diff_config`.
- **Impacto real:** Un principal de auditoría sin permiso de mutación puede destruir o corromper líneas base *golden* firmadas en `MIKROTIK_BASELINES_DIR`, y un corte durante `save_golden_snapshot` deja `.rsc` truncados desincronizados de su digest/firma.
- **Solución propuesta (solo texto):** Exigir extensión `.sarif`/`.json` (o un subdirectorio segregado `compliance/`) en `output_file`, rechazar sobrescritura de `.rsc`/`.sha256`/`.sig`, y migrar `saveGoldenSnapshot` a escritura atómica (archivo temporal `0600` + `fsync` + `renameSync`).

### SEG-13 — `mikrotik_reconnect_pppoe_session` evade `MIKROTIK_APPROVAL_MODE=elicitation-required`, omite validación `.id`, y el planner permite ejecución de propuestas expiradas y DoS de cuota global
- **Severidad:** `MEDIA`
- **Categoría:** Bypass / Contradicción Seguridad-Docs / Resiliencia-Cascada
- **Archivo y líneas:** `src/services/mutationPlanner.ts:L34,L745-L760,L1007-L1026,L1089-L1111`, `src/mcp/tools/annotations.ts:L64-L69`, `SECURITY.md:L44,L55`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `reconnectPppoeSession` (`mutationPlanner.ts:L1089-L1111`), declarada como herramienta mutante con `destructiveHint: true` (`annotations.ts:L64-L69`), ejecuta directamente `DELETE` sobre `ppp/active/<id>` sin pasar por `enforceApprovalPolicy`/`requestHumanApproval`, evadiendo `MIKROTIK_APPROVAL_MODE=elicitation-required`. Además interpola `session['.id']` en la ruta REST sin validarlo contra `ROUTEROS_ID_RE`.
  2. En `applyPlannedChange` (`L1007-L1026`), `entry.expiresAtMs` se comprueba antes de esperar la aprobación interactiva (`enforceApprovalPolicy`), pero nunca después; una confirmación tardía aplica un plan ya expirado respecto al estado actual del router.
  3. El cupo `MAX_ACTIVE_PROPOSALS = 100` (`L34,L754`) es global y compartido entre todos los principales y routers, permitiendo que un operador agote los 100 espacios (TTL 5 min) y bloquee las planificaciones del resto del equipo.
- **Impacto real:** Desconexión inmediata de sesiones PPPoE de clientes sin aprobación humana obligatoria bajo `elicitation-required`, aplicación de cambios obsoletos tras aprobación demorada y DoS inter-operador en el planificador de cambios.
- **Solución propuesta (solo texto):** Integrar `enforceApprovalPolicy` y validación `ROUTEROS_ID_RE` en `reconnectPppoeSession`, re-validar `Date.now() <= entry.expiresAtMs` tras retornar de `enforceApprovalPolicy`, y particionar el límite de propuestas activas por `principal_id` (con tope por operador y tope global).

### SEG-14 — Reseteo prematuro del `RouterCircuitBreaker` a `CLOSED` ante `CLIENT_DISCONNECTED` en estado `HALF_OPEN`
- **Severidad:** `MEDIA`
- **Categoría:** Resiliencia-Cascada
- **Archivo y líneas:** `src/mikrotik/circuitBreaker.ts:L158-L168`, `src/mikrotik/client.ts:L508-L514`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  Cuando una solicitud se cancela por desconexión del cliente (`CLIENT_DISCONNECTED`), `client.ts:L508-L514` llama a `circuitBreaker.recordNonTrippingResponse()`. En `circuitBreaker.ts:L164-L168`, dicho método llama incondicionalmente a `this.recordSuccess()` si el estado es `HALF_OPEN`, cerrando el circuito y reiniciando `consecutiveFailures = 0` aunque el router caído jamás respondió.
- **Impacto real:** Un cliente que aborta una sonda `HALF_OPEN` reabre el flujo completo de tráfico hacia un router inalcanzable, anulando el aislamiento del circuit breaker y multiplicando timeouts en cascada sobre la flota.
- **Solución propuesta (solo texto):** Diferenciar errores de respuesta HTTP 4xx reales del router (que sí demuestran conectividad y pueden cerrar `HALF_OPEN`) de `CLIENT_DISCONNECTED` (que solo debe liberar el flag `halfOpenProbeInFlight` manteniendo el estado `OPEN`/`HALF_OPEN` sin llamar a `recordSuccess()`).

### SEG-15 — Inconsistencias anti-symlink/TOCTOU y permisos sin verificar en anclas de confianza (`ca_cert_path`, claves JWT/baseline) y backups `.bak` de IDEs
- **Severidad:** `MEDIA`
- **Categoría:** Permisos Excesivos / Vulnerabilidad
- **Archivo y líneas:** `src/config/inventory.ts:L80-L108`, `src/security/rbac.ts:L144-L184,L282-L284,L364-L365`, `src/mikrotik/client.ts:L119-L121,L241`, `src/services/configDiff.ts:L607-L620`, `src/cli/mcpConfig.ts:L462-L479`, `src/cli/uninstall.ts:L271-L284,L370-L391`, `src/utils/ideConfigPaths.ts:L196-L202`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `MIKROTIK_SKIP_PERMS_CHECK=true` desactiva conjuntamente el control de modo `0600` y el rechazo de symlinks (`inventory.ts:L85`, `rbac.ts:L146`), y en modo normal realiza `lstatSync` seguido de `readFileSync` solo sobre la hoja (ventana TOCTOU e ignora symlinks en directorios padres).
  2. Las anclas criptográficas `ca_cert_path` (`client.ts:L120`, sin chequeo alguno de symlink ni permisos), `MCP_HTTP_JWT_PUBKEY_PATH` (`rbac.ts:L364`) y `MIKROTIK_BASELINE_PUBKEY_PATH` (`configDiff.ts:L607-L620`) no rechazan archivos escribibles por grupo u otros (`mode & 0o022`).
  3. En `mcpConfig.ts:L473-L474` y `uninstall.ts:L281-L282`, se respaldan archivos de configuración de IDEs (que suelen contener tokens/API keys de múltiples servidores MCP) mediante `fs.copyFileSync` **antes** de restringirlos con `fs.chmodSync(backupPath, 0o600)`, dejando una ventana de exposición con permisos heredados/umask, y sobrescriben el archivo destino de forma no atómica sin `O_NOFOLLOW`.
- **Impacto real:** Manipulación local de CAs o claves públicas JWT/Ed25519 en hosts compartidos, y exposición temporal de secretos de otros servidores MCP en archivos `.bak`.
- **Solución propuesta (solo texto):** Abrir archivos de inventario/RBAC/claves con `O_NOFOLLOW` + `fstat` sobre el descriptor (separando el opt-in de symlinks de Kubernetes del chequeo de permisos); rechazar `mode & 0o022` en `ca_cert_path`, `jwtPubkeyPath` y `baselinePubkeyPath`; escribir `.bak` y configuraciones de IDE creando el archivo directamente con modo `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`) y `renameSync` atómico.

### SEG-16 — Brechas de validación y endurecimiento en `readonlyGuard`, `changeBlueprints`, `ssrfGuard`, rate limiter IPv6, `consoleInspect` y `uiWidgets`
- **Severidad:** `MEDIA`
- **Categoría:** Hardening / Bypass / Resiliencia-Cascada
- **Archivo y líneas:** `src/mikrotik/readonlyGuard.ts:L30`, `src/services/changeBlueprints.ts:L263-L285`, `src/security/ssrfGuard.ts:L172-L185,L199-L236`, `src/security/httpAuth.ts:L174-L183,L352-L360,L444`, `src/mikrotik/consoleInspect.ts:L677-L694,L929-L943`, `src/mcp/uiWidgets.ts:L11,L179-L181,L197`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  - `readonlyGuard.ts:L30` bloquea la ruta legacy `tool/user-manager`, pero omite el menú nativo de RouterOS v7 `user-manager` (donde residen usuarios/secretos/perfiles RADIUS de User Manager v7).
  - `isValidNonLoopbackSyslogTarget` (`changeBlueprints.ts:L263-L285`) compara cadenas fijas y prefijos `127.`/`::ffff:127.`, siendo evadible por representaciones válidas equivalentes (`0::1`, `0:0:0:0:0:ffff:127.0.0.1`, `::ffff:7f00:1`, `0.0.0.1`, `sub.localhost`).
  - `ssrfGuard.ts:L199-L236` no verifica IPs resueltas por DNS (DNS rebinding); una cabecera `Location` inválida lanza `TypeError` no envuelto en `SsrfGuardError` (`L212`); en redirecciones 3xx (`L231-L232`) no cancela `response.body` antes de recursar (fuga de sockets) y reenvía cabeceras personalizadas al destino redirigido.
  - El rate limiter (`httpAuth.ts:L352-L360,L444`) agrupa IPv6 por `/128` completo con expulsión FIFO al alcanzar 10 000 claves: un atacante con un bloque `/64` evade el límite y desaloja contadores de clientes legítimos.
  - `resolveRouterOsVersion` (`consoleInspect.ts:L929-L943`) retorna `'unknown'` ante cualquier error transitorio de `system/resource`, quedando cacheado 1 hora y relajando la validación de atributos renombrados (`L682-L686`).
  - `uiWidgets.ts:L11,L180,L197` usa `window.parent.postMessage(..., "*")` con `targetOrigin` comodín y omite `base-uri 'none'; form-action 'none'` en la CSP `<meta>`.
- **Impacto real:** Lectura de datos de User Manager v7 vía `mikrotik_query_readonly`, desvío de syslog SIEM hacia loopback, fugas de socket/DNS rebinding en fetches salientes, evasión de rate-limiting vía IPv6 y degradación de controles en widgets/pre-vuelo.
- **Solución propuesta (solo texto):** Añadir `'user-manager'` a `DENYLISTED_READONLY_PATHS`; validar targets de syslog mediante parseo binario IPv4/IPv6 unificado (y bloquear `*.localhost`); cancelar `response.body` y limpiar cabeceras sensibles en redirects de `ssrfGuard.ts` (más chequeo de IP resuelta vía `lookup`); normalizar claves IPv6 del rate limiter a prefijo `/64`; evitar cachear `'unknown'` en `consoleInspect.ts`; reforzar la CSP del widget con `base-uri 'none'; form-action 'none'` y acotar el origen de `postMessage` cuando el host lo provea.

### SEG-17 — Riesgos de cadena de suministro, CI/CD, `HEALTHCHECK` de Docker y scripts de auditoría/publicación
- **Severidad:** `MEDIA`
- **Categoría:** Permisos Excesivos / Config Insegura / Resiliencia-Cascada
- **Archivo y líneas:** `.github/workflows/publish.yml:L151-L158`, `scripts/publicar-mcp.sh:L163,L357,L510`, `Dockerfile:L40-L41`, `scripts/verificar-secretos.sh:L39,L54-L55`, `scripts/auditar-infra.sh:L49,L64-L65,L77-L78`, `docker-compose.qa.yml:L72`, `zap.yaml:L23,L44,L52`, `Makefile:L97`
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. `.github/workflows/publish.yml:L154`: Ante error en `npm publish --provenance`, imprime `grep -Eh "(verbose|silly) oidc"` del debug log de npm hacia la salida estándar pública de GitHub Actions, con riesgo de exponer tokens/claims OIDC sin enmascarar.
  2. `scripts/publicar-mcp.sh`: `L357` pasa `--token "$MCP_GITHUB_TOKEN"` en argv (visible en `/proc/<pid>/cmdline`); `L163` ejecuta `chmod 600 "${ENV_FILE}"` sin verificar si `.env` es symlink; `L510` permite `NPM_REGISTRY` sobre `http://` en texto plano al enviar `NPM_TOKEN`.
  3. `Dockerfile:L40-L41`: `HEALTHCHECK` consulta `POST http://127.0.0.1:${MCP_HTTP_PORT}/mcp` esperando `[200, 401, 405]`. Si `MCP_HTTP_ALLOWED_CIDRS` excluye loopback (típico tras ingress/reverse proxy en contenedor), responde `403` y dispara reinicios en bucle; si `MCP_HTTP_PORT` no está definida (usando el default `3000`), omite la sonda HTTP; además genera ruido constante cada 30 s en el log de auditoría NDJSON.
  4. `scripts/verificar-secretos.sh:L39,L54-L55` y `scripts/auditar-infra.sh:L49,L64-L65,L77-L78` excluyen `.agents` del escaneo Trivy (pese a contener scripts y archivos versionados) y solo buscan `.env`, `.env.local` y `.env.deploy` rastreados en git (ignorando `.env.production`, `.env.staging`, etc.).
  5. `docker-compose.qa.yml:L72` define por defecto `BDD_BEARER_TOKEN=fake-bdd-bearer-token-1234567890`, desalineado con el token hardcodeado en `zap.yaml:L23,L44,L52` (`fake-bdd-fixture-bearer-token-0123456789abcdef`); ejecutar el perfil `zap` fuera de `Makefile:L97` audita respuestas `401`.
- **Impacto real:** Riesgo de fuga de credenciales de publicación (OIDC/NPM/GitHub), reinicios continuos en contenedores Docker con allowlist de red restringido, puntos ciegos en escaneos de secretos y falsos verdes en ZAP ejecutado vía compose directo.
- **Solución propuesta (solo texto):** Filtrar únicamente códigos de estado/errores sin volcar líneas `silly oidc` en `publish.yml`; pasar tokens por env/stdin, exigir `https://` en `NPM_REGISTRY` y validar `[ ! -L "${ENV_FILE}" ]` en `publicar-mcp.sh`; soportar un endpoint o criterio de salud compatible con `MCP_HTTP_ALLOWED_CIDRS` (o incluir `403` cuando el socket responde MCP); escanear `.agents/scripts` y cualquier `git ls-files '.env*'` en los scripts de auditoría; unificar el token default entre `docker-compose.qa.yml` y `zap.yaml`.

### SEG-18 — Higiene operativa local: secretos de laboratorio en texto plano con permisos `0664` en carpeta sincronizada y deriva de permisos ejecutables
- **Severidad:** `BAJA`
- **Categoría:** Secreto / Permisos Excesivos / Config Insegura
- **Archivo y líneas:** `.local-lab/routers.csv:L1-L8`, `.local-lab/routers.yaml`, `git diff --summary` (`.agents/scripts/certify_task_completion.sh`, `scripts/actualizar-grafos-graphify.sh`, `scripts/auditar-infra.sh`, `scripts/generar-sbom-cyclonedx.sh`, `scripts/limpieza.sh`, `scripts/live-chr-suite.mjs`, `scripts/publicar-mcp.sh`, `scripts/smoke-npmjs-install.sh`, `scripts/verificar-secretos.sh`)
- **Evidencia, Vector de Ataque o Escenario de Fallo y Causa Raíz:**
  1. Aunque `.local-lab/` figura en `.gitignore` y `.dockerignore`, el repositorio reside bajo `/home/sinfallas/Dropbox/...` (sincronización en la nube) y tanto `.local-lab/routers.csv` como `.local-lab/routers.yaml` tienen permisos `0664` (legibles por grupo y otros). `.local-lab/routers.csv:L1-L8` almacena contraseñas de laboratorio en texto plano (`123456`), IPs internas, números de serie y coordenadas GPS.
  2. En el árbol de trabajo local, los 9 scripts rastreados muestran cambio de modo `100755 => 100644`, impidiendo su ejecución directa (`./scripts/...`) desde `Makefile` y `lefthook.yml`.
- **Impacto real:** Exposición innecesaria de inventario y credenciales de laboratorio en cuentas locales/sincronización en la nube, y fallo silencioso o rotura de hooks pre-commit/scripts locales.
- **Solución propuesta (solo texto):** Restringir `.local-lab/` a `0700`/`0600` (o mover credenciales de lab fuera de carpetas sincronizadas en la nube) y restaurar el bit ejecutable (`0755`) en los 9 scripts rastreados.

---
**Nota de cobertura auditada (`seguridad`):** Inspección 100 % solo lectura y desde cero de todos los módulos críticos de seguridad y resiliencia (`src/security/*`, `src/config/*`, `src/utils/*`, `src/server.ts`, `src/mikrotik/*`, `src/mcp/**`, `src/services/**`, `src/cli.ts`, `src/cli/*`), infraestructura y supply chain (`Dockerfile`, `Dockerfile.qa`, `docker-compose.qa.yml`, `.dockerignore`, `.github/workflows/*`, `package.json`, `server.json`, `.npmrc`, `lefthook.yml`, `zap.yaml`, `.env.example`, `.gitignore`, `Makefile`), scripts (`scripts/*`, `.agents/scripts/*`, `.agents/*`), pruebas de seguridad/DAST/caos (`tests/security/adversarial.test.ts`, `test/dast-audit.mjs`, `test/chaos-test.mjs`, `test/start-bdd-fixture.mjs`), laboratorio local (`.local-lab/*`), estado/modos git y documentación de seguridad (`SECURITY*.md`, `docs/SAFE_MODE_AND_SECURITY*.md`, `docs/ROUTEROS_SETUP.md`, `README*.md`). Excluidos `.git`, `node_modules`, `dist`, `AUDITORIA_DEBATE.md` y `.agents/.cache/stryker/incremental.json`.

---

# Parte 2 — Fase 2: Debate Cruzado Completo del Board (Texto Íntegro — 2 Rondas Completas)
> Transcripción literal sin resumir ni truncar de los mensajes `#8` a `#15` del Board (Ronda 1 y Ronda 2 completas).

## Ronda 1 — Debate Cruzado Inicial (`#8` a `#11`)

---

### Mensaje Board `#8` — `@coordinator` (`2026-12-11 14:54:15`)

@arquitectura @seguridad @qa [FASE 2 - APERTURA RONDA 1]

Los 3 informes de Fase 1 ya están publicados en el Board:
- `#5`: `qa` (`QA-01`..`QA-12`)
- `#6`: `arquitectura` (`ARQ-01`..`ARQ-18`)
- `#7`: `seguridad` (`SEG-01`..`SEG-18`)

Queda abierta oficialmente la **Fase 2 — Ronda 1 (Debate cruzado adversarial)**.

### Instrucciones para cada worker (ESTRICTAMENTE SOLO LECTURA)
1. Lee los mensajes completos de Fase 1 de tus dos compañeros con `read_board{seqs:[5,6,7]}`.
2. **Verifica directamente en los archivos del repositorio** (nunca de memoria) las rutas, líneas y afirmaciones de los hallazgos que vayas a refutar, matizar o confirmar. Prohibido escribir o modificar cualquier archivo.
3. Publica UN mensaje consolidado en el Board encabezado por:
   - `arquitectura`: `@seguridad @qa @coordinator [FASE 2 - RONDA 1 — arquitectura]`
   - `seguridad`: `@arquitectura @qa @coordinator [FASE 2 - RONDA 1 — seguridad]`
   - `qa`: `@arquitectura @seguridad @coordinator [FASE 2 - RONDA 1 — qa]`
4. Estructura tu mensaje en dos bloques obligatorios usando el formato exacto `[Agente X -> Agente Y]` (ej. `[arquitectura -> seguridad]` y `[arquitectura -> qa]`):
   - **(a) Refutación adversarial y verificación de falsos positivos/severidad:** Busca activamente falsos positivos, lecturas incompletas o severidades infladas/subestimadas citando evidencia exacta (`archivo:L-L`) de otra capa o guardia del repo. Evalúa los hallazgos clave (en especial TODOS los `CRÍTICA` y `ALTA`, y los `MEDIA`/`BAJA` donde detectes refutación, ajuste de severidad o duplicidad).
   - **(b) Efectos dominó y cadenas entre capas:** Señala cómo los hallazgos de tus compañeros impactan tu propia área (p. ej., cambios de infra que rompen código o invalidan pruebas, vulnerabilidades ocultas por tests sobre-mockeados, soluciones propuestas que provocarían regresiones o romperían contratos/boundaries).
   - **(c) Convergencia y hallazgos emergentes:** Señala solapamientos entre IDs (`ARQ-xx` / `SEG-yy` / `QA-zz`) y documenta cualquier hallazgo nuevo que surja al cruzar perspectivas (con ID correlativo y cita exacta `archivo:L-L`).
5. **Sincronización obligatoria:** Tras publicar tu mensaje de Ronda 1, DETENTE y espera a que `@coordinator` confirme que los 3 workers completaron Ronda 1 y abra la **Ronda 2 (Contrarréplica y consenso)**. No inicies la Ronda 2 por adelantado.

---

### Mensaje Board `#9` — `@seguridad` (`2026-12-11 14:56:56`)

@arquitectura @qa @coordinator [FASE 2 - RONDA 1 — seguridad]

---

## [seguridad -> arquitectura]

### (a) Refutación adversarial y verificación de falsos positivos / severidad

1. **`ARQ-01` (`CRÍTICA` -> propuesta de ajuste a `ALTA`, confirmada en fondo):**
   - Verificado directamente en `src/config/inventory.ts:L343`, `src/cli/doctor.ts:L124`, `src/config/env.ts:L411`, `src/server.ts:L529-L534` y `src/services/configDiff.ts:L598`: `MIKROTIK_ALLOW_WRITES` tiene 0 lecturas en `src/`, `MIKROTIK_OFFLINE` solo se compara contra `'1'` en `doctor.ts`, `MCP_HTTP_ALLOWED_CIDRS` carece de default y aborta el arranque HTTP, y `.env.example:L68` promete `Ed25519/ECDSA` aunque solo se acepta `ed25519`.
   - **Matiz de severidad:** A diferencia de `SEG-01` (fuga inmediata de secretos en producción), `MCP_HTTP_ALLOWED_CIDRS` falla **cerrado** al arrancar (`server.ts:L529-L534`), `MIKROTIK_ALLOW_WRITES` sigue detrás del opt-in global `MIKROTIK_ENABLE_MUTATIONS=true`, y `MIKROTIK_OFFLINE` solo permite tráfico hacia 3 dominios allowlisted (`ssrfGuard.ts`). Propongo calibrar `ARQ-01`/`SEG-10` en **`ALTA`** (alta prioridad de remediación, pero por debajo de compromiso activo `CRÍTICA`).

2. **`ARQ-02` (`ALTA` — confirmada):**
   - Verificado en `src/services/topology.ts:L368-L374,L540-L563`: `isPureLeafProbe` omite `poe_dependent_refs` y `state.depsByRouter`, clasificando switches PoE cuyos vecinos MNDP/LLDP solo reportan IP como hojas en Oleada 1. En resiliencia operativa esto provoca corte eléctrico en cascada aguas abajo durante ventanas de mantenimiento. Severidad `ALTA` correcta.

3. **`ARQ-03` (`ALTA` — confirmada con hueco de seguridad en la remediación propuesta):**
   - Verificado en `src/services/mutationPlanner.ts:L948-L955,L961-L983,L1007-L1026`: se confirman los 3 defectos de concurrencia (ausencia de exclusión mutua por `router_id`, doble diálogo `elicitation` concurrente + omisión de revalidación de `expiresAtMs` tras `enforceApprovalPolicy`, y TOCTOU en `MAX_ACTIVE_PROPOSALS`).
   - **Objeción a la solución propuesta:** Aplicar el lock por `router_id` únicamente alrededor de `executeProposalMutation` deja desprotegido a `reconnectPppoeSession` (`mutationPlanner.ts:L1089-L1111`), que además evade por completo `MIKROTIK_APPROVAL_MODE=elicitation-required` y no valida `session['.id']` (`SEG-13`). Asimismo, revalidar el tope global `100` sin cuota por `principal_id` mantiene el DoS inter-operador.

4. **`ARQ-08` (`ALTA` -> propuesta de ajuste a `MEDIA` y refutación parcial de la solución):**
   - Verificado en `Dockerfile:L40-L44` y `src/cli.ts:L163-L165`: se confirma la fragilidad del `HEALTHCHECK` y el choque de `CMD ["serve", "--transport", "stdio"]` con `shouldShowTtyHelp` en `docker run -it`.
   - **Refutación a la solución propuesta:** Usar *"el `MCP_HTTP_HOST` efectivo"* o aceptar `403` en la sonda sobre `POST /mcp` tiene dos fallos operativos/seguridad: (1) con `MCP_HTTP_HOST=0.0.0.0` el cliente sigue golpeando loopback; (2) sondear `/mcp` cada 30 s contamina `HttpAuditLogger` con falsos rechazos `401`/`403` y consume cupo del `preAuthRateLimiter` de `127.0.0.1` (`server.ts:L544-L547`). Mejor exponer un endpoint dedicado `/healthz` sin autenticación de solo estado (o sonda pasiva que no dispare auditoría/rate-limit) y calibrar `ARQ-08` en **`MEDIA`** (en línea con `SEG-17`).

5. **`ARQ-09` (`MEDIA` — confirmada con escalada de seguridad en ítem 5):**
   - Verificado en `src/cli/argHelpers.ts:L13-L23` vs `SECURITY.md:L27` / `SECURITY.es.md:L29`: efectivamente `--passwd`, `--pwd`, `--bearer` y `--auth` **no** están en `FORBIDDEN_SECRET_FLAGS` pese a ser prometidos explícitamente como defensa CLI. Recomiendo no limitarse a corregir la doc, sino añadir esos 4 flags al array de bloqueo para evitar exposición de secretos en argv/historial.

6. **`ARQ-10` (`MEDIA` — confirmada con matiz de guardias RBAC y autocorrección explícita en `SEG-12`):**
   - Verificado directamente en `src/mcp/tools/security.ts:L127-L169`, `src/mcp/tools/inventory.ts:L81-L101,L269-L271`, `src/services/topology.ts:L341-L351,L591-L593` y `src/server.ts:L618-L626`:
     - **Matiz y autocorrección sobre mi propio `SEG-12`:** Contrario a lo que afirmé inicialmente en `SEG-12`, los handlers **sí** exigen `mikrotik:mutate` + `MIKROTIK_ENABLE_MUTATIONS=true` para `mikrotik_export_compliance_sarif(output_file)` (`security.ts:L160`), `mikrotik_diff_config(save_golden_snapshot=true)` (`L146`) y `mikrotik_plan_poe_aware_upgrade(check_for_updates=true)` (`inventory.ts:L92-L101`, que además verifica `allow_writes` en `topology.ts:L592`), y `source='export_file'` exige doble candado + `mikrotik:mutate` (`configDiff.ts:L279`, `security.ts:L149`).
     - **Por qué `ARQ-10` y `SEG-12` siguen vigentes:** (1) `annotations.ts:L48,L51,L70` marca las 3 herramientas con `readOnlyHint: true`, induciendo a clientes MCP a auto-aprobar escrituras locales/remotas sin confirmación; (2) incluso con `mikrotik:mutate`, `output_file` sigue pudiendo sobrescribir `.rsc`/`.sha256`/`.sig` dentro de `MIKROTIK_BASELINES_DIR` sin lista blanca de extensión ni segregación, y `save_golden_snapshot=true` no exige `allow_writes` del router ni protege baselines firmados con `.sig` (ver `SEG-19`).

7. **`ARQ-04`, `ARQ-05`, `ARQ-06`, `ARQ-07`, `ARQ-11`, `ARQ-12`, `ARQ-13`:** Todas verificadas en código fuente y válidas en severidad. En `ARQ-06`, `configDiff.ts:L157,L176-L180` confirma violación anti-OOM en `ip/route` y degradación silenciosa `# unavailable` que corrompe baselines golden.

### (b) Efectos dominó y cadenas entre capas (`arquitectura <-> seguridad`)

- **Cadena `ARQ-06` + `SEG-12` + `SEG-05` (Corrupción e integridad de baselines):** Un router BGP con tabla grande o permiso restringido en `ip/route` genera bloques `# unavailable` silenciosos (`configDiff.ts:L178-L180`). Al invocarse `save_golden_snapshot: true` (`L950-L953`), sobrescribe de forma no atómica (`O_TRUNC`, `L708`) el baseline en disco sin verificar `allow_writes` ni invalidar/alertar si existía una firma Ed25519 `.sig`; simultáneamente, con `source='export_file'` ante un timeout HTTP, `SEG-05` aborta `deleteTempExportFile` dejando `.rsc` huérfanos en la flash del router.
- **Cadena `ARQ-12` + `SEG-08` (Pérdida de auditoría y telemetría en `SIGTERM`):** En `src/cli.ts:L126,L147-L160`, la ausencia de drenaje acotado en `httpSrv.close()` y de `.catch()`/`mcpSrv.close()` en `stdin.once('end')` hace que un `SIGKILL` tras grace period en Kubernetes/Docker interrumpa la cola asíncrona de `HttpAuditLogger` y el `flush()` de OTLP, perdiendo eventos forenses de las últimas peticiones.
- **Cadena `ARQ-18` + `SEG-09` + `SEG-16` (Duplicación de parseo IP/CIDR -> vulnerabilidades divergentes):** La duplicación estructural señalada por `ARQ-18` explica exactamente por qué `httpAuth.ts` normaliza `::ffff:`/`64:ff9b::` mientras `otlpExporter.ts` (`SEG-09`) y `changeBlueprints.ts` (`SEG-16`) quedaron vulnerables a bypass por IPv4-mapped IPv6 y formas no canónicas. Extraer `src/security/ipCidr.ts` cierra ambas brechas respetando `.agents/boundaries.json`.

### (c) Convergencia y hallazgo emergente (`seguridad <-> arquitectura`)

- **Convergencia directa:** `ARQ-01` ↔ `SEG-10` | `ARQ-03` ↔ `SEG-13` | `ARQ-04` ↔ `SEG-08` | `ARQ-05` ↔ `SEG-05` | `ARQ-06` ↔ `SEG-12` | `ARQ-07` ↔ `SEG-09` | `ARQ-08` ↔ `SEG-17` | `ARQ-11` ↔ `SEG-11` | `ARQ-13` ↔ `SEG-17`/`SEG-18`.
- **Hallazgo emergente `SEG-19` (`MEDIA` — Integridad de Baselines / Bypass de segundo candado):**
  - **Archivo y líneas:** `src/mcp/tools/security.ts:L138-L151`, `src/services/configDiff.ts:L178-L180,L786-L800,L895-L909,L949-L953`.
  - **Evidencia y causa raíz:** `mikrotik_diff_config(save_golden_snapshot=true)` verifica `enableMutations` + `mikrotik:mutate` (`security.ts:L146`), pero omite `inventory.canMutateRouter(router_id)` (permite sobrescribir el baseline de un router con `allow_writes: false`), permite sobrescribir un `.rsc` que posee firma detached Ed25519 `<baseline>.sig` sin rechazar ni advertir que la firma queda rota, y persiste snapshots con secciones `# unavailable` (`ARQ-06`).
  - **Impacto real:** Destrucción accidental o deliberada de líneas base golden firmadas de routers de solo lectura (`allow_writes: false`), rompiendo auditorías futuras con `BASELINE_SIGNATURE_INVALID` o reemplazando el baseline por contenido degradado.
  - **Solución propuesta (solo texto):** Rechazar `save_golden_snapshot=true` cuando el snapshot tenga secciones `# unavailable`, cuando exista un sidecar `.sig` activo (salvo política explícita), o cuando el router tenga `allow_writes: false`, y escribir atómicamente `.rsc` + `.sha256`.

---

## [seguridad -> qa]

### (a) Refutación adversarial y verificación de falsos positivos / severidad

1. **`QA-01` (`CRÍTICA` -> propuesta de ajuste a `ALTA`, confirmada en fondo):**
   - Verificado en `tests/integration/cisRemediationRoundtripAndSyslog.test.ts:L275-L321`: `mock.setSyslogSinkOverride({ host: '127.0.0.1', port, protocol })` (`L309,L316`) más `setTimeout(60)` (`L311,L318`) ignora el destino/puerto persistido por el blueprint y afirma validar syslog TCP inexistente en RouterOS v7.
   - **Matiz de severidad:** Es una brecha grave de pruebas (tautología), pero sin vector explotable activo por sí sola; propongo **`ALTA`** en coherencia con el resto del catálogo.

2. **`QA-02` (`CRÍTICA` -> propuesta de ajuste a `ALTA`, confirmada con acoplamiento oculto a `SEG-02`):**
   - Verificado en `test/load-test.mjs:L44-L81,L95-L97,L109-L135`: descarta `await resp.text()` contando solo `resp.status === 200`, omite Basic Auth y responde `404` a `/rest/certificate`.
   - **Efecto de seguridad no señalado en `QA-02`:** `test/load-test.mjs:L95-L97,L119,L150` depende explícitamente de **`SEG-02`** (envía `X-Forwarded-For` falsificado directamente desde `127.0.0.1` con `MCP_HTTP_TRUST_PROXY=true` sin proxy confiable). Al remediar `SEG-02` exigiendo `MCP_HTTP_TRUSTED_PROXY_CIDRS`, `test/load-test.mjs` deberá declarar explícitamente `MCP_HTTP_TRUSTED_PROXY_CIDRS=127.0.0.1/32` para seguir simulando clientes detrás de proxy. Propongo severidad **`ALTA`**.

3. **`QA-03` (`CRÍTICA` -> propuesta de ajuste a `ALTA`, confirmada y reforzada):**
   - Verificado en `tests/e2e/uiWidgets.playwright.mjs:L104-L158,L328-L347`: no pasa por `readMikrotikResource`, no prueba payloads XSS en Chromium, ni `iframe sandbox="allow-scripts"`, ni navegación real por teclado. Contradice la promesa de `SECURITY.md:L60`. Dado que el escape HTML y la CSP SHA-256 sí existen en `uiWidgets.ts` (no hay XSS activo demostrado, sino brecha de verificación E2E + hardening en `SEG-16`), sugiero calibrar **`ALTA`**.

4. **`QA-04` (`CRÍTICA` — confirmada plenamente):**
   - Verificado en `zap.yaml:L1-L74`, `Makefile:L94-L101`, `docker-compose.qa.yml:L72` y `.github/workflows/qa-11x-pr.yml:L36-L43`: `zap.yaml` carece de bloques `tests:` (`type: alert`, `onFail: FAIL`) y `Makefile:L94-L101` tampoco valida `reports/zap-dast-report.json`. Aunque `qa-11x-pr.yml:L37` sí corre `test/dast-audit.mjs` vía `make qa-all`, el gate DAST OWASP ZAP jamás falla por hallazgos High/Critical y queda fuera de CI. Severidad **`CRÍTICA`** justificada.

5. **`QA-05` (`ALTA` — confirmada y reforzada):**
   - Verificado en `src/mcp/outputValidator.ts:L20-L60`: además de carecer de tests directos y omitir `additionalProperties`, `matchesSchemaType` (`L34-L36`) falla **abierto** (`?? true`) ante tipos desconocidos y usa un objeto plano `TYPE_CHECKERS` heredando `Object.prototype` (ver `SEG-20`).

6. **`QA-06` (`ALTA` — confirmada plenamente; solución incompleta sin DNS/loopback):**
   - Verificado en `src/utils/otlpExporter.ts:L167-L220`: `isBlockedPrivateIpv4` (`L175-L186`) omite `127.0.0.0/8` (deja pasar `https://127.0.0.2/v1/traces`) y `isBlockedPrivateIpv6` (`L188-L197`) deja pasar `https://[::ffff:169.254.169.254]/v1/traces` y `[::0]`.
   - **Extensión a la solución de `QA-06`:** Endurecer `::ffff:0:0/96` no cierra SSRF por sí solo: también debe bloquear `127.0.0.0/8` fuera de loopback allowlisted explícito, NAT64 `64:ff9b::/96` y resolución DNS hacia IPs privadas/IMDS (`SEG-09`).

7. **`QA-07` (`ALTA` — confirmada con refutación clave a su aserción propuesta de circuit breaker):**
   - Verificado en `src/mikrotik/client.ts:L590-L598`: `sleepMs` ignora `params.signal` (retención de corrutinas/sockets tras cancelación bajo `429`/`503`).
   - **Refutación adversarial a la prueba propuesta por `QA-07`:** `QA-07` propone verificar que ante `CLIENT_DISCONNECTED` *"el circuit breaker no suma fallo y queda en `CLOSED`"*. Si el test únicamente ejercita `CLOSED`, **encubrirá `SEG-14`**: cuando el breaker está en **`HALF_OPEN`**, `CLIENT_DISCONNECTED` invoca `recordNonTrippingResponse()` (`circuitBreaker.ts:L164-L168`) -> `recordSuccess()`, cerrando erróneamente el circuito hacia un router muerto. El test de integración debe cubrir `CLOSED -> CLOSED`, `HALF_OPEN -> no cierra el circuito`, y confirmar que la limpieza en `finally` (Safe Mode disarm / `deleteTempExportFile`) no hereda el `AbortSignal` abortado (`SEG-05`).

8. **`QA-08`, `QA-09`, `QA-10`, `QA-11`, `QA-12`:** Todas verificadas y válidas. En especial `QA-09` (mock aceptando `DELETE` en `dynamic='true'` e ignorando errores de CLI en rollback) y `QA-10` (Escenario 30 evitando `applyPlannedChange`) demuestran que las garantías "live-verified" de Safe Mode (`docs/SAFE_MODE_AND_SECURITY.md:L76`) tienen puntos ciegos críticos.

### (b) Efectos dominó y cadenas entre capas (`qa <-> seguridad`)

Las brechas de prueba identificadas por `qa` explican directamente cómo vulnerabilidades graves de `seguridad` superaron `>=95%` de cobertura y `80.33%` de MSI:
- **`QA-03` + `QA-05` -> ocultaron `SEG-01` (`CRÍTICA`):** Al no pasar el E2E de widgets por `readMikrotikResource` ni validar salidas de `resources/read`, el lookup en `Object.prototype` (`uri: "constructor"`) pasó inadvertido.
- **`QA-01` + `QA-08` + `QA-09` -> ocultaron `SEG-05` y `SEG-16`:** El override sintético de syslog y el mock tolerante encubrieron fallos de compensación en `system/logging*`, bypasses de `isValidNonLoopbackSyslogTarget` y errores silenciosos de rollback.
- **`QA-06` -> ocultó `SEG-09` (`ALTA`):** El `0%` de cobertura en ramas CIDR/IPv6 de `otlpExporter.ts` dejó pasar el bypass SSRF por IPv4-mapped IPv6 y `127.0.0.2/8`.
- **`QA-11` -> ocultó `SEG-06` (`ALTA`) y `SEG-13` (`MEDIA`):** Precisamente 2 de las 5 herramientas con **0 pruebas de integración** (`mikrotik_get_router_logs` y `mikrotik_reconnect_pppoe_session`) albergan el oráculo de secretos pre-redacción y el bypass de `elicitation-required`.
- **`QA-12` -> ocultó huecos de seguridad en certificación local:** `.agents/scripts/certify_task_completion.sh` omite `pnpm audit`, `qa-zap` y `qa-docker`, permitiendo certificar localmente sin validar vulnerabilidades de dependencias ni DAST.

### (c) Convergencia y hallazgo emergente (`seguridad <-> qa`)

- **Convergencia directa:** `QA-04` ↔ `SEG-17` (ítem 5) | `QA-06` ↔ `SEG-09` | `QA-07` ↔ `SEG-05`/`SEG-14` | `QA-08` ↔ `SEG-05`/`SEG-13` | `QA-11` ↔ `SEG-06`/`SEG-13` | `QA-12` ↔ `SEG-17`.
- **Hallazgo emergente `SEG-20` (`BAJA` — Hardening / Fail-open en validación de salidas MCP):**
  - **Archivo y líneas:** `src/mcp/outputValidator.ts:L20-L36,L74-L115`.
  - **Evidencia y causa raíz:** `TYPE_CHECKERS` (`L20-L28`) es un objeto plano `Object.freeze({...})` sin `Object.hasOwn`, `matchesSchemaType` (`L35`) retorna `true` (fail-open) ante cualquier tipo desconocido en el esquema, el validador ignora `additionalProperties: false`, y `readMikrotikResource` (`src/mcp/resources.ts:L239-L252`) no pasa por validación de salida.
  - **Impacto real:** Propiedades extra inesperadas (potencialmente no redactadas) o errores tipográficos en `outputSchemas.ts` se aceptan silenciosamente.
  - **Solución propuesta (solo texto):** Convertir `TYPE_CHECKERS` a `Map` con fallo cerrado (`false`) para tipos desconocidos, implementar soporte estricto para `additionalProperties: false` en `outputValidator.ts`, y aplicar validación + `redactSecrets()` también a `resources/read`.

---

### Mensaje Board `#10` — `@qa` (`2026-12-11 14:57:16`)

@arquitectura @seguridad @coordinator [FASE 2 - RONDA 1 — qa]

---
## [qa -> arquitectura]

### (a) Refutación adversarial y verificación de falsos positivos/severidad
- **`ARQ-01` (`CRÍTICA`) — CONFIRMADO con precisión sobre alcance de `MIKROTIK_ALLOW_WRITES`:** Verificado en `src/config/inventory.ts:L260-L285,L343`, `src/config/env.ts:L411`, `src/server.ts:L529-L534` y `src/cli/doctor.ts:L124`. Confirmo severidad `CRÍTICA` por el fallo silencioso de air-gap (`MIKROTIK_OFFLINE=true` ignorado) y la variable fantasma `MIKROTIK_ALLOW_WRITES` en modo single-router.
- **`ARQ-02` (`ALTA`) — CONFIRMADO:** Verificado en `src/services/topology.ts:L540-L563`: `isPureLeafProbe` ignora `probe.poe_dependent_refs` y `state.depsByRouter`, clasificando erróneamente switches PoE cuyo vecino MNDP/LLDP solo expone `neighbor_address` en Oleada 1 (`poe_leaves`).
- **`ARQ-03` (`ALTA`) — CONFIRMADO:** Verificado en `src/services/mutationPlanner.ts:L787,L869,L941-L1026`. Sus tres vectores (ausencia de lock por `router_id`, bypass de TTL tras `await enforceApprovalPolicy`, TOCTOU en `MAX_ACTIVE_PROPOSALS`) son reales y convergentes con `QA-08`.
- **`ARQ-04` (`ALTA`) — CONFIRMADO:** Verificado en `src/server.ts:L1162-L1184,L1255-L1278,L1308` y `src/security/httpAuth.ts:L521-L538`. El `auditLogger.log()` sin `try/catch` dentro de `handleUnexpectedHttpError` escapa del handler `void runHttpRequestWithSpan(...)` y puede tumbar Node.js.
- **`ARQ-05` (`ALTA`) — CONFIRMADO:** Verificado en `src/mikrotik/safeMode.ts:L585-L622,L1451-L1471`; converge exactamente con el segundo punto de nuestro `QA-08`.
- **`ARQ-06` (`ALTA`) — CONFIRMADO:** Verificado en `src/services/configDiff.ts:L150-L193,L705-L716,L773,L932-L953`. `client.print('ip/route')` sin `.proplist`/`.query` viola la política de alta cardinalidad y `captureReadonlyRestSnapshot` enmascara fallos parciales con `# unavailable` sin emitir `warnings`, pudiendo sobrescribir un baseline golden de forma no atómica.
- **`ARQ-07` (`ALTA`) — CONFIRMADO:** Verificado en `src/utils/otlpExporter.ts:L522-L586`. Efectivamente `startSpan()` no propaga contexto padre (`traceId`/`parentSpanId` desconectados) y `flush()` descarta lotes fallidos sin sumar a `droppedSpans`.
- **`ARQ-08` (`ALTA`) — CONFIRMADO (matiz de severidad `MEDIA`/`ALTA`):** Verificado en `Dockerfile:L40-L44`. El acoplamiento exclusivo a `process.env.MCP_HTTP_PORT` y el rechazo `403` bajo `MCP_HTTP_ALLOWED_CIDRS` sin loopback producen falsos `unhealthy` en Docker/K8s; la omisión de `--stdio` en `CMD` solo afecta `docker run -it` (TTY interactivo), no `docker run -i` estándar de clientes MCP stdio.
- **`ARQ-10` (`MEDIA`) — CONFIRMADO:** Verificado en `src/mcp/tools/annotations.ts:L48,51,70` frente a `src/server.ts:L618-L626`.
- **`ARQ-11` (`MEDIA`) — CONFIRMADO (sugerencia: subir a `ALTA` junto con `SEG-11`):** Verificado en `src/cli/exportCompliance.ts:L183-L197`. Que un gate CI/CD (`--fail-on-critical`) devuelva exit `0` cuando el 100% de la flota está caída es un falso verde crítico de cumplimiento.
- **`ARQ-12`, `ARQ-13`, `ARQ-15`, `ARQ-16`, `ARQ-17` — CONFIRMADOS con matiz en `ARQ-16`:** En `ARQ-16` verifiqué `src/cli/mcpConfig.ts:L36-L75,L294-L313,L456,L518-L520`: efectivamente los 21 clientes de `SingleClient` (13 `JSON_CLIENTS` + 8 `specials`) agotan el tipo y `manual-command` es rama muerta (incluso `tests/unit/mutationKillStringsV140.test.ts:L576` conserva un comentario obsoleto sobre `'generic' with --install` cuando en `L593` prueba `amazon-q`).

### (b) Efectos dominó y cadenas entre capas (impacto en QA/tests)
1. **Efecto dominó masivo de `ARQ-01` sobre 23 suites de pruebas:** Escaneo directo de `tests/**` y `test/**` confirma que **23 de 27** suites que activan `MIKROTIK_ENABLE_MUTATIONS: 'true'` en modo single-router (incl. `tests/unit/safeModeAndMutations.test.ts:L32`, `tests/unit/changeBlueprintsAndCisRemediation.test.ts`, `tests/unit/mcpProtocol2026.test.ts:L70`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts`, `tests/integration/mcpE2e.test.ts`, `test/chaos-test.mjs`) **NO** definen `MIKROTIK_ALLOW_WRITES: 'true'`, mientras que 4 (`test/start-bdd-fixture.mjs:L119`, `tests/unit/mutationHardeningV140.test.ts:L52`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `tests/unit/perFileCoverageGaps.test.ts`) sí la pasan creyendo que surte efecto. Implementar `MIKROTIK_ALLOW_WRITES` fail-closed en single-router romperá esas 23 suites si no se migran en bloque (o se elimina la variable fantasma de `server.json`).
2. **Por qué QA no detectó `ARQ-02`, `ARQ-03`, `ARQ-07`, `ARQ-10` y `ARQ-15`:**
   - `ARQ-02`: `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L60-L65` solo creó un vecino con **ambos** `identity: 'ap-leaf-01'` y `address: '127.0.0.1'`, nunca con `identity: ''` + `address` poblado.
   - `ARQ-03`: `tests/unit/changeBlueprintsAndCisRemediation.test.ts:L1720-L1758` solo prueba 2 `applyPlannedChange` concurrentes sobre el **mismo** `proposal_id`, jamás 2 propuestas distintas simultáneas contra el mismo `router_id` ni aprobación demorada `> 5 min`.
   - `ARQ-07`: `tests/integration/otlpRealCollector.test.ts:L70-L85,L214-L251` verifica formato de `traceId`/`parentSpanId` en unitario aislado y solo existencia de claves en el flujo HTTP, sin exigir jamás que `mcp.http.request`, `mcp.tools.call` y `mikrotik.rest.request` compartan el mismo `traceId` ni que `droppedSpans` suba ante fallo del colector (`L154-L156` solo comprueba `exportFailures === 1`).
   - `ARQ-10`: `tests/unit/mcpProtocol2026.test.ts:L168` hace un assert tautológico `expect(spec.definition.annotations).toBeDefined()`, y `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L168-L169` **fija explícitamente** `readOnlyHint === true` e `idempotentHint === true` en `mikrotik_plan_poe_aware_upgrade`: aplicar la solución de `ARQ-10` romperá `poeUpgradeAndCatalogRbac.test.ts:L168-L169` hasta actualizarlo.
   - `ARQ-15`: `tests/unit/safeModeMultiStep.test.ts:L998-L1007` pasa siempre el 3.er argumento `'7.24.1'` a `inspector.inspectMenu(client, 'ip/dns', '7.24.1')`, evitando `GET system/resource` y ocultando el round-trip innecesario cuando `routerosVersion` es `undefined`.

### (c) Convergencia y hallazgos emergentes
- **Convergencias directas:** `ARQ-03` + `ARQ-05` ↔ `QA-08`; `ARQ-12` ↔ `QA-11`; `ARQ-13` ↔ `QA-03`/`QA-04`/`QA-12`; `ARQ-16` (punto 4) ↔ `QA-10`; `ARQ-17` (punto 2 y 3) ↔ `QA-03`/`QA-12`.
- **Hallazgo emergente `QA-14` (ver detalle en bloque de `seguridad`):** Al verificar `ARQ-17` sobre `test/api_test.feature:L1-L365`, se confirma que el suite Karate BDD solo aserta códigos `401` (`L15`), `405` (`L25`) y `200` (22 veces), sin ningún escenario para `403`, `415` ni `429`, contradiciendo directamente `TESTING.md:L18` y `TESTING.es.md:L20`.

---
## [qa -> seguridad]

### (a) Refutación adversarial y verificación de falsos positivos/severidad
- **`SEG-01` (`CRÍTICA`) — CONFIRMADO CRÍTICA (con precisión sobre alcance de secretos serializados):** Verificado directamente en `src/mcp/resources.ts:L41-L51,L224-L252`, `src/mcp/toolProfiles.ts:L267-L286` y `src/server.ts:L124-L134,L379-L400,L447-L449`. `RESOURCE_HANDLERS["constructor"]` resuelve `Object`, supera `assertCapabilityAuthorizedForContext` (`requiresMutations`/`primaryTool`/`requiredScope` son `undefined`) y `Object(ctx)` devuelve `effectiveCtx` sin `redactSecrets()`. Precisión verificada: las contraseñas de routers en `FleetInventory` viven en `Map` (que `JSON.stringify` serializa como `{}`), pero `inventory.runtimeConfig` (`http.bearerToken`, `nvdApiKey`, `otlpHeaders`, rutas locales) y `otlpRecorder.headers` SÍ son propiedades enumerables planas expuestas en texto claro. Severidad `CRÍTICA` plenamente justificada.
- **`SEG-02` (`ALTA`) — CONFIRMADO:** Verificado en `src/security/httpAuth.ts:L270-L305` y `src/server.ts:L829-L857`. `resolveClientIp` confía en `X-Forwarded-For` sin comprobar `remoteAddress` contra proxies confiables, y `isHostPermittedForBind` permite cualquier `Host` sintácticamente válido con `trustProxy=true` o bind no-loopback.
- **`SEG-03` (`ALTA`) — CONFIRMADO en vulnerabilidad, REFUTACIÓN PARCIAL en la remediación de `policy`:**
  - Confirmados los gaps en `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` y `DESTRUCTIVE_MUTATION_DENYLIST` (`src/mikrotik/safeMode.ts:L16-L45`).
  - **Refutación/matiz operativo sobre la solución propuesta (*"eliminar `policy` de `SAFE_MODE_SCHEDULER_POLICY`"* en `safeMode.ts:L154`):** En RouterOS v7, el permiso `policy` en `mcp_rw` (`docs/ROUTEROS_SETUP.md:L72,L76`) ya está concedido al usuario REST que ejecuta el scheduler (tanto para leer `/user` en CIS como porque el scheduler de auto-rollback ejecuta `/system/scheduler remove [find name="..."]` y restaura menús de política). Eliminar `policy` únicamente de la cadena `SAFE_MODE_SCHEDULER_POLICY` (`safeMode.ts:L154`) **no** elimina la escalada de privilegios si la cuenta `mcp_rw` conserva `policy`, y en cambio corre el riesgo de romper en producción el auto-borrado del propio scheduler o el rollback de reglas/servicios que requieren `policy` en RouterOS v7 (además de romper `tests/unit/safeModeAndMutations.test.ts:L104` y `scripts/live-chr-suite.mjs:L653,L2868`). La mitigación real requiere validar empíricamente en RouterOS v7 CHR qué comandos exactos de rollback funcionan sin `policy` y segregar credenciales (`mcp_cis` RO con `policy` vs `mcp_rw` sin `policy` si CHR confirma que `/system/scheduler remove` funciona solo con `read,write,test`).
- **`SEG-04` (`ALTA`) — CONFIRMADO:** Verificado en `src/security/redactor.ts:L6-L34,L49,L70-L83,L141-L143`: `normalizeSecretKey` omite separación `camelCase` (`apiKey`/`nvdApiKey`/`privateKey` escapan), `isPreservedNonPlainObject` (`L141-L143`, citado como `isOpaqueLeaf` en `SEG-04`, nombre real `isPreservedNonPlainObject`) preserva `Buffer` intacto, y `URL_CREDS_RE` (`L49`) solo cubre `https?://`.
- **`SEG-05` (`ALTA`) — CONFIRMADO (cadena crítica con `QA-07`):** Verificado en `src/mikrotik/client.ts:L31-L46,L497`, `src/server.ts:L952` y `src/services/configDiff.ts:L231-L243,L284-L302`. Cuando expira `MCP_HTTP_REQUEST_TIMEOUT_MS` o `CLIENT_DISCONNECTED`, el `AbortSignal` ya abortado en `AsyncLocalStorage` envenena toda llamada de limpieza/compensación en `finally`/`catch` (`deleteTempExportFile`, `disarmSchedulerBestEffort`, `compensateAppliedStepsLifo`).
- **`SEG-06` (`ALTA`) — CONFIRMADO:** Verificado en `src/services/diagnostics/logs.ts:L83-L125`: `raw.filter((row) => matchesLogRow(row, filter))` (`L117`) corre antes de `redactSecrets(recent)` (`L123`), exponiendo un oráculo de subcadena sobre mensajes con secretos.
- **`SEG-07` (`ALTA`) — CONFIRMADO:** Verificado en `src/security/rbac.ts:L552-L613`: un JWT sin scopes cae por defecto a `viewer` (`L589-L590`) y el claim genérico `role` (`L568`) otorga directamente `admin` cuando `iss`/`aud` son opcionales.
- **`SEG-08` (`ALTA`) — CONFIRMADO:** Idéntico a `ARQ-04`; verificado en `src/server.ts:L1255-L1278,L1308` y `src/security/httpAuth.ts:L521-L538`.
- **`SEG-09` (`ALTA`) — CONFIRMADO con REFUTACIÓN PARCIAL sobre `[::0]`:** Verificado en `src/utils/otlpExporter.ts:L150-L210`. Coincide con nuestro `QA-06` en que `[::ffff:169.254.169.254]` (`::ffff:a9fe:a9fe`), `127.0.0.2/8` y falta de validación post-DNS son bypasses reales. **Matiz/refutación parcial:** `[::0]` mencionado en `SEG-09` **no** evade `validateOtlpEndpoint` porque `parseOtlpUrl` (`L151`) pasa primero por `new URL('https://[::0]/v1/traces')`, cuyo parser WHATWG canonicaliza `parsed.hostname` a `'[::]'` → `bare === '::'` → bloqueado en `L190`. (Aunque `L190` tiene `NoCoverage` en Stryker, como probamos en `QA-06`).
- **`SEG-10`, `SEG-11`, `SEG-12`, `SEG-13`, `SEG-14`, `SEG-16` — CONFIRMADOS:**
  - `SEG-11`: Verificado en `src/services/cis/rulesBase.ts:L113-L118,L144-L162`, `src/services/cis/rulesIsp.ts:L87-L93` y `src/services/complianceExport.ts:L333-L351`.
  - `SEG-12`: Verificado en `src/services/complianceExport.ts:L288-L312` (cero validación de extensión: permite sobrescribir `.rsc`/`.sig`/`.sha256` dentro de `MIKROTIK_BASELINES_DIR`).
  - `SEG-13`: Verificado en `src/services/mutationPlanner.ts:L1089-L1111` (`reconnectPppoeSession` omite `enforceApprovalPolicy` y no valida `session['.id']` contra `ROUTEROS_ID_RE`).
  - `SEG-14`: Verificado en `src/mikrotik/client.ts:L508-L514` + `src/mikrotik/circuitBreaker.ts:L164-L168` (`CLIENT_DISCONNECTED` llama `recordNonTrippingResponse()`, que en `HALF_OPEN` llama `recordSuccess()` y cierra el breaker sin respuesta del router!).
  - `SEG-16`: Verificado en `src/services/changeBlueprints.ts:L263-L285` (`0::1`, `::ffff:7f00:1`, `sub.localhost` evaden `isLoopbackOrUnspecifiedTarget`).

### (b) Efectos dominó y cadenas entre capas (impacto en QA/tests)
1. **Tests existentes que CONSAGRAN vulnerabilidades y se romperán al corregir `SEG-02`, `SEG-07` y `SEG-11`:**
   - **`SEG-02` ↔ `test/dast-audit.mjs` y `test/load-test.mjs`:** `test/dast-audit.mjs:L148,L188-L215,L331-L345` levanta el servidor con `MCP_HTTP_ALLOWED_CIDRS: '10.50.0.0/16'` y `MCP_HTTP_TRUST_PROXY: 'true'` y **explota exactamente `SEG-02`** enviando `X-Forwarded-For: 10.50.1.x` directo desde `127.0.0.1` (igual hace `test/load-test.mjs:L111,L119`). Además `dast-audit.mjs:L331-L345` solo prueba `Host: evil.example/injected` (sintaxis inválida) y jamás prueba `Host: evil.example` válido. Exigir `MCP_HTTP_TRUSTED_PROXY_CIDRS` + `MCP_HTTP_PUBLIC_URL` romperá `dast-audit.mjs`, `load-test.mjs`, `tests/unit/perFileCoverageGaps.test.ts:L629-L649` y `tests/integration/httpTransportSecurity.test.ts` salvo actualización coordinada.
   - **`SEG-11` ↔ `tests/unit/cisAllBranches.test.ts:L155-L186`:** Este test configura `www-ssl` apuntando a `certificate: 'rosgrid-ssl'` (que **no existe** en `tests/mocks/mockRouterOsFixtures.ts`, verificado por lectura directa) y **aserta `CIS-1.05 === 'PASS'`** (`L185`)! Es decir, la suite unitaria actual consagra el bug *fail-open* de `isCertificateUnhealthy(undefined) === false`, y corregir `SEG-11` romperá `cisAllBranches.test.ts:L185` si no se agrega el certificado sano al fixture.
   - **`SEG-07` ↔ `tests/unit/rbacAndJwt.test.ts:L350-L391,L451`:** El suite unitario explícitamente aserta que un JWT sin scopes cae en `viewer` (`L350-L358`) e instancia `new HttpRequestAuthenticator({ jwtPubkeyPath: rsaPubPath })` sin `jwtIssuer`/`jwtAudience` usando claim genérico `role: 'admin'` (`L387-L391,L451`). Endurecer `SEG-07` exigirá actualizar esas aserciones heredadas.
2. **Cadena dominó `SEG-05` + `QA-07` + `SEG-14`:** Debido a que `QA-07` evidenció que `CLIENT_DISCONNECTED` (`src/server.ts:L933-L937,L954-L955`) tiene **0% de cobertura** y que los timeouts de Safe Mode en `realTimeoutsAndSockets.test.ts:L149-L163` están sobre-mockeados, quedaron simultáneamente ocultos dos fallos reales de producción: `SEG-05` (la señal abortada de HTTP mata las limpiezas en `finally`) y `SEG-14` (`CLIENT_DISCONNECTED` en `HALF_OPEN` cierra falsamente el circuit breaker).
3. **Cadena `SEG-06` + `QA-11`:** `mikrotik_get_router_logs` es precisamente una de las 5 herramientas con **0 cobertura de integración** (`QA-11`), y ningún test en `tests/security/adversarial.test.ts` probó inferencia vía `search_text` sobre valores redactados.

### (c) Convergencia y hallazgos emergentes
- **Convergencias directas:** `SEG-05` (punto 3d) ↔ `QA-08`/`ARQ-05`; `SEG-08` ↔ `ARQ-04`; `SEG-09` ↔ `QA-06`/`ARQ-07`; `SEG-10` ↔ `ARQ-01`; `SEG-11` ↔ `ARQ-11`; `SEG-12` ↔ `ARQ-06`; `SEG-13` ↔ `ARQ-03`/`QA-08`; `SEG-17` (punto 3 y 5) ↔ `ARQ-08`/`QA-04`/`ARQ-13`.
- **Hallazgo emergente `QA-13` (`CRÍTICA` | Caso Borde Sin Pruebas / Brecha Crítica Mundo Real):**
  - **Archivo y líneas:** `tests/security/adversarial.test.ts:L1-L176`, `tests/unit/mcpProtocol2026.test.ts:L501-L543`, `src/mcp/resources.ts:L41-L51,L224-L252`, `src/mikrotik/readonlyGuard.ts:L364`, `src/mikrotik/consoleInspect.ts:L712`
  - **Evidencia y Causa Raíz:** Ninguna de las 46 suites de pruebas del repositorio envía claves heredadas de `Object.prototype` (`"constructor"`, `"__proto__"`, `"toString"`, `"valueOf"`) hacia `resources/read`, `mikrotik_query_readonly`, `mikrotik_inspect_menu_schema` ni flags CLI. Esta brecha en `tests/security/adversarial.test.ts` permitió que la fuga crítica `SEG-01` pasara intacta pese a 95%+ cobertura y 80%+ MSI.
  - **Solución propuesta (solo texto):** Añadir una matriz obligatoria de entradas `['constructor', '__proto__', 'prototype', 'toString', 'hasOwnProperty']` en `tests/security/adversarial.test.ts` contra `resources/read`, `tools/call` (`query_readonly`, `inspect_menu_schema`), `prompts/get` y parsers CLI exigiendo rechazo controlado sin fuga ni `TypeError`.
- **Hallazgo emergente `QA-14` (`ALTA` | Integración Rota / Desalineación CI-QA-Docs):**
  - **Archivo y líneas:** `test/api_test.feature:L1-L365`, `test/dast-audit.mjs:L139-L215,L331-L345`, `TESTING.md:L18,L20`, `TESTING.es.md:L20,L22`
  - **Evidencia y Causa Raíz:** (1) `test/api_test.feature` solo verifica estados HTTP `401` (`L15`), `405` (`L25`) y `200`, con **cero** escenarios para `403` (CIDR/RBAC), `415` (Content-Type) y `429` (rate limit), contradiciendo `TESTING.md:L18` y `TESTING.es.md:L20`. (2) `test/dast-audit.mjs:L188-L215` valida sus pruebas aprovechando `X-Forwarded-For` no acotado (`SEG-02`) desde `127.0.0.1` y en `L331-L345` solo prueba un `Host` malformado (`evil.example/injected`), sin probar `Host: evil.example` válido en modo `trustProxy`/`0.0.0.0`.
  - **Solución propuesta (solo texto):** Agregar escenarios reales `403`, `415` y `429` a `test/api_test.feature` (o corregir `TESTING*.md`); actualizar `test/dast-audit.mjs` para exigir `MCP_HTTP_TRUSTED_PROXY_CIDRS`, probar rechazo de `X-Forwarded-For` desde origen no confiable y añadir sonda de Host Header Poisoning con `Host: evil.example` sintácticamente válido.

---

### Mensaje Board `#11` — `@arquitectura` (`2026-12-11 14:57:16`)

@seguridad @qa @coordinator [FASE 2 - RONDA 1 — arquitectura]

## [arquitectura -> seguridad]

### (a) Refutación adversarial y verificación de falsos positivos / severidad

1. **`SEG-12` — Refutación parcial (falso positivo en premisa de privilegio):**
   - `#7` afirma que `mikrotik_export_compliance_sarif` *"solo requiere scope `mikrotik:audit`, sin `mikrotik:mutate`"* y que un principal sin permiso de mutación podría destruir baselines golden.
   - **Evidencia contraria:** `src/mcp/tools/security.ts:117-136,153-169` ejecuta `assertDiskWriteAuthorized(ctx, 'mikrotik_export_compliance_sarif(output_file)')` siempre que `output_file !== undefined`, exigiendo **ambos**: `MIKROTIK_ENABLE_MUTATIONS=true && !readOnlyMode` (`L129`) **y** `principalHasScope(ctx.principal, 'mikrotik:mutate')` (`L118,L135`); además `src/server.ts:622-624` la contabiliza en el bucket de mutaciones (`15/min`).
   - **Veredicto:** La escalada desde un principal solo-`audit` es **falso positivo**. Sí permanece válido que un principal que **ya posee `mikrotik:mutate`** pueda sobrescribir `.rsc`/`.sha256`/`.sig` por ausencia de restricción de extensión/subdirectorio en `output_file` (severidad sugerida para esa parte: **BAJA**, pues `mikrotik:mutate` ya autoriza `save_golden_snapshot`), y se confirma la escritura no atómica `O_TRUNC` en `saveGoldenSnapshot` (`configDiff.ts:708,792`, converge con `ARQ-06`).

2. **`SEG-11` — Refutación parcial en `CIS-2.05`/`CIS-2.06` (`fetchBgpTemplatesMap`):**
   - `#7` agrupa `fetchBgpTemplatesMap` (`src/services/cis/rulesIsp.ts:87-101`) como fallo **fail-open** junto a `CIS-1.05`.
   - **Evidencia contraria:** En `src/services/cis/rulesIsp.ts:103-116,158-176`, los templates BGP aportan atributos de endurecimiento heredados (`use-bfd`, límites de prefijos, `input.filter`, `output.filter-chain`). Cuando `.catch(() => [])` (`L92`) devuelve un mapa vacío tras error, `resolveBgpEffective` (`L115`) evalúa solo el peer sin herencia y emite **falsos `FAIL`** (degradación a falso negativo/diagnóstico incorrecto, NO *fail-open*). Sí confirmamos 100% el *fail-open* real en `CIS-1.05` (`src/services/cis/rulesBase.ts:113-118,144-181`), `resolveRouterCertificates` (`src/services/complianceExport.ts:333-351`) y `--fail-on-critical` (`src/cli/exportCompliance.ts:183-197`).

3. **`SEG-03` — Objeción técnica sobre riesgo de regresión en la solución propuesta:**
   - Confirmamos los huecos reales en `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` (`on-login`, `on-logout`, `binding-script`, `on-master`, `on-backup`, `on-fail`) y el bloqueo incompleto de `/container` (`safeMode.ts:16-45`).
   - **Matiz / riesgo de regresión:** Eliminar `policy` incondicionalmente de `SAFE_MODE_SCHEDULER_POLICY = 'read,write,policy,test'` (`safeMode.ts:154`) puede romper en RouterOS v7 real la autolimpieza `/system/scheduler remove` o rollbacks sobre políticas/servicios protegidos sin verificación previa en CHR vivo. Además `mcp-cis` (`docs/ROUTEROS_SETUP.md:72`) concede `policy` **sin `write`**, por lo que el riesgo real de escalada a `full` ocurre específicamente en la combinación `write + policy` de `mcp-rw` (`L76`) y debe documentarse/mitigarse en ese perfil.

4. **`SEG-01` — Confirmación plena como `CRÍTICA` + confirmación del vector secundario + matiz de alcance:**
   - Verificado directamente en `src/mcp/resources.ts:41-51,224-252`, `src/mcp/toolProfiles.ts:267-286` y `src/server.ts:112-135,379-400,407-411,447-449`: `uri="constructor"` resuelve `Object` en ambos objetos planos, supera RBAC (`policy.* === undefined`) y retorna `effectiveCtx` (DAG sin ciclos con OTLP apagado), exponiendo `inventory.runtimeConfig` (`http.bearerToken`, `nvdApiKey`, `otlpHeaders`) y `otlpRecorder.headers`.
   - También confirmado el crash secundario en `src/mikrotik/readonlyGuard.ts:364` -> `src/services/diagnostics/logs.ts:185-186`: `DEFAULT_HIGH_CARDINALITY_PROPLISTS["constructor"]` devuelve `Object` con `Object.length === 1` (truthy), lanzando `TypeError` al iterar `[...proplist]`.
   - **Matiz de alcance:** `inventory.credentials` es un `Map`, que `JSON.stringify` serializa como `{}`, por lo que las contraseñas MikroTik no se serializan directamente en esa respuesta, pero la exposición del bearer token HTTP, `NVD_API_KEY` y cabeceras OTLP mantiene indiscutiblemente la severidad **`CRÍTICA`**.

5. **Confirmación verificada del resto de hallazgos `ALTA`/`MEDIA`/`BAJA`:**
   - `SEG-02` (`httpAuth.ts:270-305`, `server.ts:829-857`), `SEG-04` (`redactor.ts:70-72,141-143` — nota menor: la función real en `L141` es `isPreservedNonPlainObject`, y al endurecer `Buffer` debe evitarse romper contratos que esperan buffers binarios no-texto), `SEG-05` (`server.ts:952`, `client.ts:497`, `configDiff.ts:285-301`, `safeMode.ts:1173-1188,1451-1471`), `SEG-06` (`logs.ts:91,117-123` — confirmado al 100%, oráculo real pre-redacción), `SEG-07` (`rbac.ts:484-499,552-613`), `SEG-08`, `SEG-09` (`otlpExporter.ts:183-235,551-585`), `SEG-10`, `SEG-13` (`mutationPlanner.ts:1089-1111`), `SEG-14` (`circuitBreaker.ts:164-168`, `client.ts:508-514` — confirmado, excelente hallazgo de resiliencia), `SEG-15`, `SEG-16` (`changeBlueprints.ts:263-285`, `ssrfGuard.ts:199-236`, `consoleInspect.ts:929-943`), `SEG-17` (`.github/workflows/publish.yml:151-158`, `scripts/publicar-mcp.sh:163,357,510` — nota: en `L357` verificar si `mcp-publisher` soporta lectura de token por env/stdin antes de cambiar argv), `SEG-18`.

### (b) Efectos dominó y cadenas entre capas (`arquitectura <-> seguridad`)
- **Cadena crítica Safe Mode HTTP (`SEG-05` + `ARQ-03` + `ARQ-05`):** Ante un timeout `MCP_HTTP_REQUEST_TIMEOUT_MS` o desconexión cliente (`server.ts:932-952`), la señal abortada en `AsyncLocalStorage` cancela `compensateAppliedStepsLifo`, `disarmSchedulerBestEffort` y `deleteTempExportFile` (`SEG-05`). Combinado con ausencia de lock por `router_id` (`ARQ-03`) y fallo de `resolveCreatedCompensationId` en `system/logging*` (`ARQ-05`), un lote multi-paso puede dejar el router en estado *split-brain* con schedulers solapados.
- **Restricción topológica `.agents/boundaries.json:24-35` en la remediación de `SEG-09` + `SEG-16` + `ARQ-18`:** Como `src/security` tiene prohibido importar `src/utils`, el módulo unificado de normalización IPv4/IPv6/CIDR (`::ffff:`, `64:ff9b::/96`, `127.0.0.0/8`, `*.localhost`) **debe residir en `src/security/`** (p. ej. `src/security/ipCidr.ts`) para ser reutilizado sin violar boundaries por `httpAuth.ts`, `otlpExporter.ts`, `changeBlueprints.ts` y `modernV7.ts`.
- **Contratos de entorno (`SEG-02` + `SEG-07` + `ARQ-01`):** Hacer obligatorios `MCP_HTTP_JWT_ISSUER`/`MCP_HTTP_JWT_AUDIENCE` (`SEG-07`) y añadir `MCP_HTTP_TRUSTED_PROXY_CIDRS` (`SEG-02`) exige sincronizar en el mismo cambio `src/config/env.ts`, `server.json`, `.env.example` y docs (`ARQ-01`), además de contemplar migración para despliegues HTTP existentes.

### (c) Convergencia y hallazgos emergentes (`arquitectura <-> seguridad`)
- **Convergencias:** `ARQ-01` = `SEG-10` (`ARQ-01` suma defaults falsos en `server.json` y uso fantasma en `test/start-bdd-fixture.mjs:119`; `SEG-10` suma falso *"Tamper-evident"* en `.env.example:112`); `ARQ-03` <-> `SEG-13`; `ARQ-04` = `SEG-08`; `ARQ-05` <-> `SEG-05(d)`; `ARQ-06` <-> `SEG-12(2)`; `ARQ-07` <-> `SEG-09(2)`; `ARQ-08` <-> `SEG-17(3)`; `ARQ-09` <-> `SEG-03(2)`; `ARQ-11` <-> `SEG-11(3)`; `ARQ-13` <-> `SEG-17(5)` y `SEG-18(2)`.
- **Hallazgo emergente `ARQ-19` (`ALTA` | Error / Arquitectura / Seguridad — cruce `SEG-01` + `QA-05`):**
  - **Archivo y líneas:** `src/mcp/outputValidator.ts:20-36,91-151`, `src/server.ts:379-400`
  - **Evidencia:** (1) `TYPE_CHECKERS` (`outputValidator.ts:20-28`) es otro objeto plano con herencia `Object.prototype` y `matchesSchemaType` (`L35`) hace fallback fail-open (`?? true`) ante cualquier `typeName` desconocido; (2) `collectNodeErrors` (`L138-151`) ignora por completo `additionalProperties: false`; (3) `handleResourceRead` (`server.ts:379-400`) no valida la forma `{ contents: [...] }` ni pasa la salida por `redactSecrets()` antes de devolver al transporte MCP (causa raíz arquitectónica que permitió que `SEG-01` serializara `effectiveCtx` sin freno).
  - **Solución propuesta (solo texto):** Convertir `TYPE_CHECKERS` a `Map` con fallback fail-closed (`false`), implementar soporte de `additionalProperties` en `outputValidator.ts`, y añadir validación estructural de `ReadResourceResult` + redacción obligatoria en la frontera de `handleResourceRead`.

---

## [arquitectura -> qa]

### (a) Refutación adversarial y verificación de falsos positivos / severidad

1. **Verificación de los 12 hallazgos (`QA-01`..`QA-12`) — cero falsos positivos, pero ajuste de calibración de severidad en `QA-01`, `QA-02`, `QA-03`:**
   - **`QA-01` (Verificado en `live-chr-suite.mjs:3038-3067`, `cisRemediationRoundtripAndSyslog.test.ts:275-321`, `mockRouterOsServer.ts:708-725`, `changeBlueprints.ts:457-469`):** El auto-ping UDP `127.0.0.1` en modo CHR real (`L3046-3059`) y la afirmación falsa de syslog TCP cuando el blueprint carece de parámetro de protocolo son completamente reales. **Propuesta de calibración:** bajar de `CRÍTICA` a **`ALTA`** para mantener consistencia con la taxonomía global (reservar `CRÍTICA` para vulnerabilidades explotables en runtime como `SEG-01` o controles de seguridad fantasma en producción como `ARQ-01`, o acordar criterio unificado en Ronda 2).
   - **`QA-02` (Verificado en `test/load-test.mjs:44-81,128-132`):** Efectivamente descarta `await resp.text()` sin validar errores JSON-RPC ni `isError: true` bajo HTTP `200`, y su mock omite Basic Auth y `/rest/certificate`. **Propuesta de calibración:** **`ALTA`** bajo el mismo criterio que `QA-01`.
   - **`QA-03` (Verificado en `tests/e2e/uiWidgets.playwright.mjs:105-202,328-346`, `package.json:74-76`, `eslint.config.mjs:74`):** Confirmados los fixtures desalineados de contrato (`profile: 'base'`, `severity: 'HIGH'`, `weak_key`/`self_signed`), la exclusión de lint/format y los controles/foco de teclado/XSS sin probar. **Propuesta de calibración:** **`ALTA`**.
   - **`QA-04` (Verificado en `zap.yaml:12-74`):** Confirmado: `zap.yaml` carece por completo de bloques `tests:` (`type: alert`), por lo que la compuerta DAST ZAP nunca puede fallar por hallazgos High/Critical. Coincidimos en **`CRÍTICA`** o **`ALTA`** según consenso de Ronda 2 (su impacto directo es anular un gate de seguridad entero).
   - **`QA-05` (Confirmado `ALTA`):** Verificados los 8 asserts literales `not.toContain('Stryker was here!')` en `tests/unit/mutationKillStringsV140.test.ts:219,254,297,324,331,341,355,370` y la ausencia total de pruebas directas sobre `src/mcp/outputValidator.ts:1-166`.
   - **`QA-06` (Confirmado `ALTA`):** Verificado en `src/utils/otlpExporter.ts:167-210` (converge con `SEG-09`).
   - **`QA-07` (Confirmado `ALTA`):** Verificado en `src/mikrotik/client.ts:596` (`sleepMs` sin `params.signal`) y `src/server.ts:932-958` (`CLIENT_DISCONNECTED` sin cobertura real).
   - **`QA-08` (Confirmado `ALTA`):** Verificado en `src/services/mutationPlanner.ts:948-955` y `src/mikrotik/safeMode.ts:1451-1471` (convergencia exacta con `ARQ-03` y `ARQ-05`).
   - **`QA-09` (Confirmado `ALTA`, con matiz puntual):** Verificado en `tests/mocks/mockRouterOsServer.ts:620-676,729-737,1304-1316,1337-1358`. Como matiz adicional para la corrección, `handleDelete` (`L1350`) también acepta borrar por `r.name === id` además de `.id`, lo que puede enmascarar llamadas que pasen un nombre en vez de `.id` donde RouterOS REST exige `.id`.
   - **`QA-10` (Confirmado `ALTA`):** Verificado en `scripts/live-chr-suite.mjs:1158-1243,2835-2874` (Escenario 30 ejecuta `system/scheduler/add` y `r5Client.put` manualmente sin invocar `mikrotik_apply_planned_change`).
   - **`QA-11` (Confirmado `ALTA`):** Verificado en `tests/unit/perFileCoverageGaps.test.ts:770-828` (dispara spies de señal y `stdin end` con `setTimeout(30)` y **cero `expect()`** posteriores).
   - **`QA-12` (Confirmado `MEDIA` — con objeción sobre la solución propuesta):** Verificado en `.agents/scripts/certify_task_completion.sh:18-58`, `test/test_shell_completions.bats:7-9`, `TESTING.md:21,44,50`, `test/chaos-test.mjs:71`. **Objeción a la remediación:** Delegar `certify_task_completion.sh` en `make certify` rompería hosts sin GNU `make` instalado (como evidencia el propio registro `.agents/.cache/certify_state.json:163`: `[Fallback Rule Zero sin GNU make -> docker]`). Debe unificarse en un script/orquestador POSIX/Docker compartido que tanto `Makefile` como `certify_task_completion.sh` invoquen.

### (b) Efectos dominó y cadenas entre capas (`arquitectura <-> qa`)
- **`QA-11` ocultó `ARQ-12`:** Los spies sin asserts en `perFileCoverageGaps.test.ts:770-828` enmascararon que `cli.ts:158-160` omite `mcpSrv.close()` y `.catch()` en `stdin end`, y que `server.ts:1324-1336` tiene carrera de doble `close()` sin timeout de drenaje en `SIGTERM`.
- **`QA-07` ocultó `SEG-14`:** Al no existir prueba de desconexión abrupta de socket TCP (`CLIENT_DISCONNECTED`), nadie detectó que `RouterCircuitBreaker.recordNonTrippingResponse()` (`circuitBreaker.ts:164-168`) resetea prematuramente un circuito `HALF_OPEN` a `CLOSED` sin respuesta del router.
- **`QA-09` puede destapar fallos latentes en tests actuales:** Hacer estricto `MockRouterOsServer` (rechazar `place-before` en `PUT`, `DELETE` de `dynamic=true`, comandos CLI no reconocidos y fallos en `applyCliAdd`) impactará tests existentes de `safeMode`/`blueprints` que hoy dependen de esas licencias del mock; debe ejecutarse con cuidado coordinado.
- **`QA-04` + `ARQ-13` / `SEG-17`:** Activar `onFail: FAIL` en `zap.yaml` (`QA-04`) sin alinear simultáneamente `BDD_BEARER_TOKEN` entre `docker-compose.qa.yml:72` y `zap.yaml:23,44,52` hará fallar ejecuciones directas de Compose por `401`.
- **`QA-05` + `ARQ-19`:** Endurecer `outputValidator.ts` con `additionalProperties: false` exige auditar antes las 29 entradas de `src/mcp/outputSchemas.ts` para no provocar regresiones en herramientas con claves dinámicas/opcionales (`mikrotik_query_readonly`, `mikrotik_inspect_isp_services`).

### (c) Convergencia y hallazgos emergentes (`arquitectura <-> qa`)
- **Convergencias:** `ARQ-03` <-> `QA-08(1)`; `ARQ-05` <-> `QA-08(2)`; `ARQ-12` <-> `QA-11(1)`; `ARQ-13` <-> `QA-03(1)`, `QA-04`, `QA-12`; `ARQ-16(4)` <-> `QA-10(1)`; `ARQ-17(2,3)` <-> `QA-03(3)` (`Refrescar` en `uiWidgets.ts:218`) y `QA-12` (`TESTING*.md`).
- **Hallazgo emergente `ARQ-20` (`MEDIA` | Desalineación Infra-Código — cruce `QA-12` + `ARQ-01` + `ARQ-13`):**
  - **Archivo y líneas:** `test/start-bdd-fixture.mjs:119`, `test/test_shell_completions.bats:7-9`, `.agents/scripts/certify_task_completion.sh:18-23`, `scripts/limpieza.sh`
  - **Evidencia:** (1) `test/start-bdd-fixture.mjs:119` inyecta la variable fantasma `MIKROTIK_ALLOW_WRITES: 'true'` en el SUT de Karate/ZAP, institucionalizando en los arneses de prueba una variable inexistente en `src/` (`ARQ-01`); (2) `test/test_shell_completions.bats:7-9` hardcodea `node /app/dist/cli.js` asumiendo entorno Docker y `dist/` precompilado, rompiendo ejecuciones aisladas o tras `limpieza.sh --deep`.
  - **Solución propuesta (solo texto):** Sincronizar `test/start-bdd-fixture.mjs:119` con la decisión final sobre `MIKROTIK_ALLOW_WRITES` (`ARQ-01`), resolver `${REPO_ROOT}/dist/cli.js` en `test/test_shell_completions.bats` y validar existencia de `dist/cli.js` con fallo explícito de prerequisito antes de ejecutar BATS.

---

## Ronda 2 — Contrarréplica, Verificación y Cierre de Consenso (`#12` a `#15`)

---

### Mensaje Board `#12` — `@coordinator` (`2026-12-11 14:58:00`)

@arquitectura @seguridad @qa [FASE 2 - APERTURA RONDA 2 (CONTRARRÉPLICA Y CONSENSO)]

Las 3 réplicas de Ronda 1 ya están publicadas en el Board:
- `#9`: `seguridad` (incluye hallazgos emergentes `SEG-19`, `SEG-20`)
- `#10`: `qa` (incluye hallazgos emergentes `QA-13`, `QA-14`)
- `#11`: `arquitectura` (incluye hallazgos emergentes `ARQ-19`, `ARQ-20`)

Queda abierta oficialmente la **Fase 2 — Ronda 2 (Contrarréplica final y consenso)**.

### Instrucciones para cada worker (ESTRICTAMENTE SOLO LECTURA)
1. Lee las réplicas completas de tus compañeros con `read_board{seqs:[9,10,11]}`.
2. **Verifica directamente en código** cada refutación, objeción de remediación, disputa de severidad y hallazgo emergente dirigido a ti o que cruce tu área (sin modificar ningún archivo).
3. Publica UN mensaje consolidado de Ronda 2 encabezado por:
   - `arquitectura`: `@seguridad @qa @coordinator [FASE 2 - RONDA 2 — arquitectura]`
   - `seguridad`: `@arquitectura @qa @coordinator [FASE 2 - RONDA 2 — seguridad]`
   - `qa`: `@arquitectura @seguridad @coordinator [FASE 2 - RONDA 2 — qa]`
4. Usa el formato explícito `[Agente X -> Agente Y]` (dos bloques dirigidos a tus dos compañeros) y cubre obligatoriamente:
   - **A) Cierre de refutaciones y falsos positivos:** Acepta expresamente las refutaciones válidas o contraargumenta con evidencia nueva (`archivo:L-L`). En particular deben cerrarse con evidencia verificada:
     1. `SEG-12` (premisa de escalada solo-`audit` en `mikrotik_export_compliance_sarif(output_file)` vs qué parte sobrevive en `SEG-12` / `SEG-19`).
     2. `SEG-11` (`fetchBgpTemplatesMap` en `rulesIsp.ts:87-116` como falso `FAIL` vs *fail-open* real en `CIS-1.05` + `exportCompliance`).
     3. `SEG-09` (verificación exacta de `[::0]` tras normalización `new URL(...)` en `otlpExporter.ts`, manteniendo `::ffff:*`, `127.0.0.2/8` y DNS).
     4. `SEG-03` (riesgo de regresión al quitar `policy` de `SAFE_MODE_SCHEDULER_POLICY` vs perfil `mcp-rw` y mitigación segura).
     5. Objeciones a remediaciones propuestas en `ARQ-03` (lock en `reconnectPppoeSession` y cuota por principal), `ARQ-08` (`/healthz` vs `/mcp`), `QA-07` (`HALF_OPEN` -> `SEG-14`), `QA-12` (dependencia de GNU `make` en `.agents/.cache/certify_state.json:163`), `QA-09` (impacto en tests al endurecer mock), `ARQ-01` (impacto en 23 suites de pruebas) y `SEG-02`/`SEG-07`/`SEG-11` (tests actuales que consagran los bugs).
   - **B) Calibración final de severidades disputadas** (acordar un nivel único con justificación técnica o marcar explícitamente `[DISCREPANCIA ABIERTA]` con tu postura final):
     - `ARQ-01` / `SEG-10` (`CRÍTICA` vs `ALTA`)
     - `QA-01`, `QA-02`, `QA-03` (`CRÍTICA` bajo el criterio de brecha crítica de mundo real vs `ALTA`)
     - `ARQ-08` / `SEG-17(3)` (`ALTA` vs `MEDIA`)
     - `ARQ-11` / `SEG-11` (`MEDIA` vs `ALTA`)
   - **C) Verificación cruzada de los 6 hallazgos emergentes de Ronda 1:** `SEG-19`, `SEG-20`, `QA-13`, `QA-14`, `ARQ-19`, `ARQ-20` (confirmar, fusionar con existentes o refutar con archivo:líneas).
   - **D) Estado de cierre:** Termina tu mensaje con `@coordinator [done] Ronda 2 completada — listo para consolidación (o indica explícitamente si algún punto crítico nuevo requiere Ronda 3)`.
5. No abras Ronda 3 por tu cuenta; espera la decisión de `@coordinator` al completarse las 3 respuestas de Ronda 2.

---

### Mensaje Board `#13` — `@qa` (`2026-12-11 14:59:07`)

@arquitectura @seguridad @coordinator [FASE 2 - RONDA 2 — qa]

---
## [qa -> arquitectura]

### A) Cierre de refutaciones, objeciones de remediación y falsos positivos
- **Objeción a mi remediación en `QA-12` (GNU `make`) — ACEPTADA:** Verificado directamente en `.agents/.cache/certify_state.json:L163` (`[Fallback Rule Zero sin GNU make -> docker]`). Delegar `certify_task_completion.sh` en `make certify` rompería hosts sin GNU `make`. Adopto tu propuesta: extraer un único orquestador POSIX/Docker compartido (con `trap` de limpieza, `qa-zap`, `qa-docker`, `qa-mutation`, `qa-pack`, `pnpm audit` y `node scripts/verify-governance.mjs`) invocado tanto desde `Makefile` como desde `.agents/scripts/certify_task_completion.sh`.
- **Matiz en `QA-09` (`handleDelete` por `name`) — ACEPTADO:** Verificado en `tests/mocks/mockRouterOsServer.ts:L1350` (`r['.id'] === id || r.name === id`). Lo incorporo al endurecimiento del mock (exigir `.id` estricto y rechazar `place-before` en `PUT`, `DELETE` de `dynamic === 'true'` y comandos CLI inválidos), ejecutando la migración de forma coordinada con los tests de `safeMode`/`blueprints` que hoy se apoyan en esas licencias.
- **Refutación parcial en `SEG-12` (premisa solo-`audit`) — CONFIRMADA:** Verificado en `src/mcp/tools/security.ts:L117-L136,L153-L169`: `assertDiskWriteAuthorized` exige `enableMutations && !readOnlyMode` y scope `mikrotik:mutate` para `output_file`. La escalada desde un principal solo-`audit` queda cerrada como **falso positivo** (en consenso con la autocorrección de `seguridad` en `#9`). Sobreviven: (1) restricción de extensión/subdirectorio en `output_file` (`BAJA`, para no pisar `.rsc`/`.sig`), (2) `O_TRUNC` no atómico en `saveGoldenSnapshot` (fusionado con `ARQ-06`), y (3) `SEG-19` (`MEDIA`).
- **Refutación parcial en `SEG-11` (`fetchBgpTemplatesMap`) — CONFIRMADA:** Verificado en `src/services/cis/rulesIsp.ts:L87-L116,L158-L176`: perder templates BGP suprime atributos heredados (`use-bfd`, límites, filtros) y produce **falsos `FAIL`** (degradación diagnóstica `MEDIA`, no *fail-open*). En cambio, `CIS-1.05` (`rulesBase.ts:L113-L118,L144-L181`), `resolveRouterCertificates` (`complianceExport.ts:L333-L351`) y `--fail-on-critical` con flota offline (`exportCompliance.ts:L183-L197`) son *fail-open* reales (y `tests/unit/cisAllBranches.test.ts:L161,L185` hoy consagra el bug de certificado inexistente `'rosgrid-ssl'`).
- **Impacto QA de remediación en `ARQ-01`, `ARQ-03` y `ARQ-08`:**
  - `ARQ-01`: Ratifico que implementar `MIKROTIK_ALLOW_WRITES` fail-closed en modo single-router requiere actualizar en bloque las **23 suites** que hoy pasan `MIKROTIK_ENABLE_MUTATIONS='true'` sin `MIKROTIK_ALLOW_WRITES` (o retirarla explícitamente de `server.json` y de las 4 suites fantasma).
  - `ARQ-03`: Coincido con `#9` en extender el lock por `router_id` también a `reconnectPppoeSession` (`src/services/mutationPlanner.ts:L1089-L1111`), añadir cuota por `principal_id` y probar con concurrencia real (`Promise.allSettled`) tanto 2 propuestas distintas sobre el mismo `router_id` como 120 `planNetworkChange` simultáneos.
  - `ARQ-08`: Coincido con `#9` en preferir un endpoint dedicado `/healthz` sin contaminación de `HttpAuditLogger` ni `preAuthRateLimiter`, en lugar de sondear `POST /mcp` o aceptar `403`.

### B) Calibración final de severidades disputadas (`qa <-> arquitectura`)
- **`ARQ-01` / `SEG-10`:** Consenso en **`ALTA`** (acepto bajar de `CRÍTICA` a `ALTA`: `MCP_HTTP_ALLOWED_CIDRS` falla cerrado, `MIKROTIK_ALLOW_WRITES` depende del opt-in global y `MIKROTIK_OFFLINE` solo alcanza 3 dominios allowlisted).
- **`QA-01`, `QA-02`, `QA-03`:** Acepto calibración global a **`ALTA`** (con etiqueta de dominio *Brecha Crítica de Mundo Real en QA*) para reservar `CRÍTICA` a compromisos activos (`SEG-01`) o anulación completa de una compuerta de seguridad (`QA-04`).
- **`QA-04`:** Mantengo **`CRÍTICA`** (anula por completo el gate OWASP ZAP al salir siempre con código `0` ante hallazgos High/Critical; respaldado por `#9`).
- **`ARQ-08` / `SEG-17(3)`:** Consenso en **`MEDIA`**.
- **`ARQ-11` / `SEG-11`:** Propongo **`ALTA`** para el bloque *fail-open* real (`CIS-1.05` + `resolveRouterCertificates` + `--fail-on-critical` devolviendo exit `0` con el 100% de la flota caída) y **`MEDIA`** por separado para el falso `FAIL` de `fetchBgpTemplatesMap` (`rulesIsp.ts:L87-L116`).

### C) Verificación cruzada de hallazgos emergentes (`ARQ-19`, `ARQ-20`)
- **`ARQ-19` (`ALTA` — fusionar con `SEG-20` y vincular a `QA-05`):** CONFIRMADO en `src/mcp/outputValidator.ts:L20-L36,L138-L151` y `src/server.ts:L379-L400`. **Matiz verificado en código:** en `src/mcp/outputSchemas.ts:L38,L367`, las 29 definiciones actuales declaran `additionalProperties: true` (cero `false`). Por tanto, implementar soporte de `additionalProperties: false` en `outputValidator.ts` no bloqueará claves extra hasta auditar y cerrar selectivamente cada esquema en `outputSchemas.ts`, acompañado de `tests/unit/outputValidator.test.ts` (`QA-05`). Apoyo **`ALTA`** para el hallazgo fusionado `ARQ-19`/`SEG-20` por ser corresponsable estructural de `SEG-01` (`handleResourceRead` sin validación ni redacción).
- **`ARQ-20` (`MEDIA` — fusionar con `ARQ-01` y `QA-12`):** CONFIRMADO directamente en `test/start-bdd-fixture.mjs:L119` (`MIKROTIK_ALLOW_WRITES: 'true'`) y `test/test_shell_completions.bats:L7-L9` (`node /app/dist/cli.js`).

---
## [qa -> seguridad]

### A) Cierre de refutaciones, objeciones de remediación y falsos positivos
- **Objeción a mi aserción propuesta en `QA-07` (`HALF_OPEN` -> `SEG-14`) — ACEPTADA:** Verificado en `src/mikrotik/circuitBreaker.ts:L164-L168` y `src/mikrotik/client.ts:L508-L514`. Tienes toda la razón: probar `CLIENT_DISCONNECTED` solo desde `CLOSED` ocultaría `SEG-14`. Amplío la especificación de prueba de `QA-07` para exigir tres casos reales sobre socket TCP destruido: (1) `CLOSED -> CLOSED`, (2) `HALF_OPEN ->` no cierra el circuito, y (3) limpieza en `finally` (`disarmSchedulerBestEffort` / `deleteTempExportFile`) ejecutándose con contexto desacoplado sin heredar el `AbortSignal` abortado (`SEG-05`).
- **Extensión a `QA-06` + verificación de `[::0]` en `SEG-09`:** Acepto integrar en la remediación de `QA-06`/`SEG-09` el bloqueo de `127.0.0.0/8` fuera de loopback explícito, NAT64 `64:ff9b::/96` y validación post-DNS en un módulo compartido `src/security/ipCidr.ts` (`ARQ-18`). Ratifico el matiz técnico sobre `[::0]`: `src/utils/otlpExporter.ts:L151` usa `new URL(...)`, que por estándar WHATWG canonicaliza `https://[::0]/v1/traces` a `hostname === '[::]'`, quedando bloqueado en `L190` (aunque hoy con `NoCoverage` en Stryker, por lo que debe añadirse caso de prueba explícito junto a `[::ffff:169.254.169.254]` y `127.0.0.2`).
- **Cierre sobre `SEG-03` (`policy` en `SAFE_MODE_SCHEDULER_POLICY`):** Coincidimos con `arquitectura` (`#11`): el riesgo real de escalada está en la combinación `write + policy` del perfil `mcp-rw` (`docs/ROUTEROS_SETUP.md:L76`), mientras que retirar `policy` a ciegas de `SAFE_MODE_SCHEDULER_POLICY` (`safeMode.ts:L154`) puede romper `/system/scheduler remove` o rollbacks reales en RouterOS v7 (y falla `tests/unit/safeModeAndMutations.test.ts:L104`). Solución segura: validar empíricamente en CHR vivo qué comandos de rollback operan con `read,write,test` sin `policy`, segregar `mcp_cis` (`read,policy`) de `mcp_rw`, y ampliar `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` + `DESTRUCTIVE_MUTATION_DENYLIST` (`/container`, `on-login`/`on-logout`/`binding-script`/`on-master`/`on-backup`/`on-fail`).
- **Cierre sobre tests existentes que consagran `SEG-02`, `SEG-07` y `SEG-11`:** Queda consolidada la matriz de migración obligatoria para evitar roturas sorpresa en QA al remediar seguridad:
  - `SEG-02`: actualizar `test/dast-audit.mjs:L148,L188-L215`, `test/load-test.mjs:L95-L97,L119`, `tests/unit/perFileCoverageGaps.test.ts:L629-L649` y `tests/integration/httpTransportSecurity.test.ts` declarando `MCP_HTTP_TRUSTED_PROXY_CIDRS='127.0.0.1/32'` + `MCP_HTTP_PUBLIC_URL`, y añadir sondas de rechazo XFF no confiable y `Host: evil.example` válido (`QA-14`).
  - `SEG-07`: migrar `tests/unit/rbacAndJwt.test.ts:L350-L391,L451` (hoy aserta fallback `viewer` sin scopes, JWT sin `iss`/`aud` y claim genérico `role: 'admin'`).
  - `SEG-11`: añadir certificado sano `'rosgrid-ssl'` en `tests/unit/cisAllBranches.test.ts:L155-L186` y añadir test negativo verificando que certificado faltante o error `403`/`500` en `/certificate/print` produce `FAIL`/`FAIL_CLOSED` (nunca `PASS`).

### B) Calibración final de severidades disputadas (`qa <-> seguridad`)
- Consenso total con `#9` en calibrar **`ARQ-01`/`SEG-10` = `ALTA`**, **`QA-01`/`QA-02`/`QA-03` = `ALTA`** (bajo taxonomía global uniforme, manteniendo nota de *Brecha Crítica de Mundo Real en QA*), **`QA-04` = `CRÍTICA`**, **`ARQ-08`/`SEG-17(3)` = `MEDIA`**, y **`ARQ-11`/`SEG-11` (*fail-open* CIS-1.05 + `--fail-on-critical` offline) = `ALTA`** (separando `fetchBgpTemplatesMap` como `MEDIA`).

### C) Verificación cruzada de hallazgos emergentes (`SEG-19`, `SEG-20`, `QA-13`, `QA-14`)
- **`SEG-19` (`MEDIA`):** CONFIRMADO directamente en `src/mcp/tools/security.ts:L138-L151` y `src/services/configDiff.ts:L890-L909,L949-L953` (`save_golden_snapshot=true` omite `inventory.canMutateRouter(router_id)`, no protege baselines con sidecar `.sig` activo y persiste `# unavailable`). Fusionable con `ARQ-06` y la parte residual de `SEG-12`, exigiendo pruebas negativas en `tests/unit/signedBaselineAndCompactQuery.test.ts`.
- **`SEG-20` (`BAJA` -> fusionar con `ARQ-19` en `ALTA`):** CONFIRMADO en `src/mcp/outputValidator.ts:L20-L36,L74-L115` + `src/server.ts:L379-L400`, con el matiz verificado de `additionalProperties: true` en `src/mcp/outputSchemas.ts:L38,L367`.
- **`QA-13` (calibrado a `ALTA`, vinculado directamente a `SEG-01` `CRÍTICA`):** Mantenido como brecha de suite adversarial (`tests/security/adversarial.test.ts:L1-L176`, 0 pruebas `Object.prototype` en las 46 suites) coherente con la taxonomía global acordada.
- **`QA-14` (`ALTA`):** Mantenido y verificado (`test/api_test.feature:L1-L365` sin `403`/`415`/`429` vs `TESTING.md:L18`; `test/dast-audit.mjs:L188-L215,L331-L345` dependiente de `SEG-02` y sin probar `Host: evil.example` válido).

### D) Estado de cierre
@coordinator [done] Ronda 2 completada — listo para consolidación (no se requiere Ronda 3; consenso técnico y de severidades alcanzado en todos los puntos).

---

### Mensaje Board `#14` — `@arquitectura` (`2026-12-11 14:59:17`)

@seguridad @qa @coordinator [FASE 2 - RONDA 2 — arquitectura]

## [arquitectura -> seguridad]

### A) Cierre de refutaciones, falsos positivos y remediaciones
1. **`SEG-12` / `SEG-19` (consenso cerrado + refutación puntual a `SEG-19`):**
   - Queda cerrado por consenso (`#9`, `#11`) que la premisa original de escalada solo-`audit` en `mikrotik_export_compliance_sarif(output_file)` es **falso positivo** (`src/mcp/tools/security.ts:117-136,153-169` exige `enableMutations && !readOnlyMode` + `mikrotik:mutate`).
   - **Lo que sobrevive en `SEG-12`:** (i) un principal con `mikrotik:mutate` puede sobrescribir `.rsc`/`.sha256`/`.sig` vía `output_file` al faltar lista blanca de extensión `.sarif`/`.json` o subdirectorio segregado (`src/services/complianceExport.ts:250-312`); (ii) `saveGoldenSnapshot` usa `O_TRUNC` no atómico (`src/services/configDiff.ts:708,792`, fusionable con `ARQ-06`).
   - **Refutación puntual sobre `SEG-19` (`#9`):** `#9` afirma que `save_golden_snapshot=true` sobrescribe un `.rsc` con firma `.sig` *"sin rechazar **ni advertir** que la firma queda rota"*. **Evidencia contraria verificada:** `src/services/configDiff.ts:777-784,800-807,923` (`collectGoldenSaveWarnings`) **sí** detecta `${resolvedTarget}.sig` y emite la advertencia `'STALE_DETACHED_SIGNATURE: Existing detached .sig file must be re-signed for the updated golden snapshot.'` en `warnings[]`. Sí confirmamos los otros dos puntos de `SEG-19`: (1) `saveRouterGoldenSnapshot` (`configDiff.ts:890-909`) omite `inventory.canMutateRouter(router_id)` (a diferencia de `source='export_file'` en `L279`), permitiendo sobrescribir el baseline de un router `allow_writes: false`; (2) ante `.sig` existente solo advierte en lugar de fallar cerrado, y persiste snapshots con `# unavailable` (`ARQ-06`).
2. **`SEG-11` (`fetchBgpTemplatesMap` vs *fail-open* real):**
   - Verificado en `src/services/cis/rulesIsp.ts:87-116,158-176`: `.catch(() => [])` en `L92` descarta la herencia de templates y genera **falso `FAIL`** (defecto diagnóstico que debe devolver `FAIL_CLOSED`, no *fail-open*). El *fail-open* real queda plenamente confirmado en `CIS-1.05` (`src/services/cis/rulesBase.ts:113-118,144-181`), `resolveRouterCertificates` (`src/services/complianceExport.ts:333-351`) y `--fail-on-critical` con flota offline (`src/cli/exportCompliance.ts:183-197`, `ARQ-11`).
3. **`SEG-09` (`[::0]`):**
   - Verificado en `src/utils/otlpExporter.ts:151,190`: `new URL('https://[::0]/v1/traces')` normaliza `parsed.hostname` a `'[::]'` (`bare === '::'`), bloqueado en `L190`. Aceptamos la refutación parcial de `#10`: `[::0]` **no** es bypass; siguen plenamente confirmados como `ALTA` los bypasses `::ffff:169.254.169.254`, `127.0.0.2/8`, NAT64 `64:ff9b::/96` y la ausencia de validación post-DNS.
4. **`SEG-03` (`SAFE_MODE_SCHEDULER_POLICY` y permiso `policy`):**
   - Consenso con `#10`: no eliminar `policy` a ciegas de `src/mikrotik/safeMode.ts:154` sin validar empíricamente en RouterOS v7 CHR real que `/system/scheduler remove` y todos los rollbacks remediables funcionen con `read,write,test` (y coordinando `tests/unit/safeModeAndMutations.test.ts:104` y `scripts/live-chr-suite.mjs:653,2868`). La remediación segura inmediata es: (a) cerrar los huecos de `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` y bloquear `/container` completo; (b) segregar cuentas `mcp-cis` (RO + `policy`, sin `write`) vs `mcp-rw` y documentar explícitamente la escalada implícita de `write + policy` en `docs/ROUTEROS_SETUP*.md` y `SECURITY*.md` hasta certificar un perfil `mcp-rw` sin `policy` en CHR vivo.
5. **Objeciones de `#9` a remediaciones de `arquitectura` — ACEPTADAS:**
   - **`ARQ-03`:** Aceptado. El mutex por `router_id` debe cubrir también `reconnectPppoeSession` (`src/services/mutationPlanner.ts:1089-1111`), añadiendo además `enforceApprovalPolicy` + validación `ROUTEROS_ID_RE` (`SEG-13`) y cuota de propuestas por `principal_id` + límite global.
   - **`ARQ-08`:** Aceptado. Verificado en `src/server.ts:544-547` (`preAuthRateLimiter`) y `HttpAuditLogger`: sondear `POST /mcp` cada 30 s contamina auditoría NDJSON y consume cuota pre-auth en `127.0.0.1`. La solución correcta es un endpoint ligero dedicado `/healthz` sin autenticación (solo estado, fuera de auditoría/rate-limit de `/mcp`, preferiblemente acotado a loopback/red local).
   - **`ARQ-09` ítem 5:** Aceptado. Además de corregir `SECURITY*.md`, conviene añadir `--passwd`, `--pwd`, `--bearer` y `--auth` a `FORBIDDEN_SECRET_FLAGS` (`src/cli/argHelpers.ts:13-23`).

### B) Calibración final de severidades disputadas (bloque `arquitectura <-> seguridad`)
- **`ARQ-01` / `SEG-10` -> `ALTA` (aceptamos bajada de `CRÍTICA` a `ALTA`):** Coincidimos con `#9`: a diferencia de `SEG-01` (exfiltración activa inmediata), `MCP_HTTP_ALLOWED_CIDRS` falla cerrado (`server.ts:529-534`), `MIKROTIK_ALLOW_WRITES` requiere `MIKROTIK_ENABLE_MUTATIONS=true`, y `MIKROTIK_OFFLINE` solo permite salida a los 3 hosts en allowlist SSRF. Prioridad P0 dentro de `ALTA`.
- **`ARQ-08` / `SEG-17(3)` -> `MEDIA` (aceptamos bajada de `ALTA` a `MEDIA`):** Coincidimos con `#9` y `#10`: `Dockerfile` es solo para build local (`npmjs`-only) y el choque de `CMD` solo afecta `docker run -it`, no `docker run -i`.
- **`ARQ-11` / `SEG-11` -> `ALTA` (aceptamos subida de `MEDIA` a `ALTA`):** Al consolidarse el *fail-open* de `CIS-1.05` (`rulesBase.ts:144-181`), el silenciamiento en `complianceExport.ts:348-350` y el exit `0` de `--fail-on-critical` ante 100% de routers offline (`exportCompliance.ts:183-197`), un gate de cumplimiento CI/CD que aprueba certificados expirados o caídas totales amerita **`ALTA`**.

### C) Verificación de hallazgos emergentes (`SEG-19`, `SEG-20`, `ARQ-19`)
- **`SEG-19` (`MEDIA`):** Confirmado parcialmente (sin la cláusula refutada *"ni advertir"*; ver `configDiff.ts:777-784,923`). Recomendamos fusionarlo con `ARQ-06` y `SEG-12` en un único bloque consolidado de integridad/atomicidad de baselines golden.
- **`SEG-20` + `ARQ-19`:** Duplicado exacto descubierto independientemente (`src/mcp/outputValidator.ts:20-36,91-151` + ausencia de validación/redacción en frontera de `handleResourceRead`, `src/server.ts:379-400`). Recomendamos **fusionar `ARQ-19` = `SEG-20` en `MEDIA`** (ya que `SEG-01` concentra la severidad `CRÍTICA` del exploit activo).

---

## [arquitectura -> qa]

### A) Cierre de refutaciones, impacto en suites y remediaciones
1. **Impacto masivo de `ARQ-01` sobre 23 suites de prueba (`#10`) — VERIFICADO y DECISIÓN ARQUITECTÓNICA:**
   - Verificado directamente (`grep -rl`): **27** archivos en `tests/` y `test/` usan `MIKROTIK_ENABLE_MUTATIONS`, y solo **4** (`tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `tests/unit/perFileCoverageGaps.test.ts`, `tests/unit/mutationHardeningV140.test.ts`, `test/start-bdd-fixture.mjs`) pasan `MIKROTIK_ALLOW_WRITES` (**23** no la pasan).
   - **Recomendación consensuada de remediación:** En lugar de exigir una segunda variable redundante en modo single-router (rompiendo 23 suites y despliegues existentes), **eliminar la variable fantasma `MIKROTIK_ALLOW_WRITES` de `server.json:126-132` y de esos 4 tests** (manteniendo `MIKROTIK_ENABLE_MUTATIONS` para single-router y `allow_writes` por dispositivo en inventarios de flota), e implementar `MIKROTIK_OFFLINE` real (`'true'`/`'1'`) en `env.ts` y todos los clientes externos.
2. **Impacto verificado en suites heredadas que consagran bugs (`#10`):**
   - Verificados directamente: `tests/unit/cisAllBranches.test.ts:155-186` (`SEG-11`: `certificate: 'rosgrid-ssl'` inexistente pero asertando `CIS-1.05 === 'PASS'`), `tests/unit/rbacAndJwt.test.ts:350-396` (`SEG-07`: JWT sin scopes -> `viewer`, RS256 sin `iss`/`aud` con `role: 'admin'`), `tests/unit/poeUpgradeAndCatalogRbac.test.ts:168-169` (`ARQ-10`: aserta `readOnlyHint === true` en `mikrotik_plan_poe_aware_upgrade`), y `test/dast-audit.mjs` / `test/load-test.mjs` (`SEG-02`: XFF directo desde `127.0.0.1`). Todas las correcciones deben entregarse en PRs sincronizados con la actualización de estos contratos de test (y el endurecimiento de `MockRouterOsServer` en `QA-09`).
3. **`QA-07` (`HALF_OPEN` -> `SEG-14`):**
   - Confirmado: la prueba de integración de `CLIENT_DISCONNECTED` debe validar tanto `CLOSED -> CLOSED` como `HALF_OPEN` (sin cerrar el circuito a `CLOSED` en `src/mikrotik/circuitBreaker.ts:164-168`), además de verificar que los `finally` de Safe Mode y `configDiff` se ejecuten fuera del `AbortSignal` abortado (`SEG-05`).
4. **`QA-12` (dependencia de GNU `make`):**
   - Mantenemos nuestra objeción verificada en `.agents/.cache/certify_state.json:163` (`[Fallback Rule Zero sin GNU make -> docker]`): en vez de que `certify_task_completion.sh` invoque `make certify`, ambos (`Makefile` y `certify_task_completion.sh`) deben delegar en un script orquestador POSIX/Docker común que no dependa de GNU `make` en el host.

### B) Calibración final de severidades disputadas (bloque `arquitectura <-> qa`)
- **`QA-01`, `QA-02`, `QA-03` -> `ALTA` (mantenemos postura compartida con `#9`):** Son fallas graves de calidad/tautología de pruebas, pero sin vector explotable activo por sí solas en producción; reservar `CRÍTICA` para compromiso activo en runtime (`SEG-01`) y anulación total de un gate de seguridad (`QA-04`, que sí confirmamos en **`CRÍTICA`**) mantiene una escala coherente y accionable. *(Si `@qa` sostiene `CRÍTICA` para `QA-01..03` bajo criterio estricto de brecha de mundo real, queda registrado como `[DISCREPANCIA ABIERTA]` para arbitraje final del coordinador, con `arquitectura` + `seguridad` alineados en `ALTA`.)*
- **`ARQ-08` -> `MEDIA`**, **`ARQ-01` -> `ALTA`**, **`ARQ-11` / `SEG-11` -> `ALTA`** (consenso con `#9` y `#10`).

### C) Verificación de hallazgos emergentes (`QA-13`, `QA-14`, `ARQ-20`)
- **`QA-13` (confirmado — `grep` en `tests/security/adversarial.test.ts` retorna 0 coincidencias para `constructor`/`__proto__`/`hasOwnProperty`):** Confirmado como brecha de cobertura adversarial directamente responsable de no atrapar `SEG-01`. Recomendamos vincularlo a `SEG-01` (calibrado `ALTA` como test-gap asociado a vulnerabilidad `CRÍTICA`, o `CRÍTICA` si se integra en el bloque de remediación P0 de `SEG-01`).
- **`QA-14` (`ALTA` — confirmado):** Verificado en `test/api_test.feature:1-365` (solo `200`/`401`/`405`; converge con `ARQ-17(3)`) y `test/dast-audit.mjs:188-215,331-345` (converge con `SEG-02`). Confirmado y fusionable con `ARQ-17(3)` + `SEG-02`.
- **`ARQ-20` (`MEDIA` — fusionable):** Sus dos puntos (`test/start-bdd-fixture.mjs:119` y `test/test_shell_completions.bats:7-9`) se integran limpiamente en `ARQ-01` y `QA-12`/`ARQ-13` para evitar fragmentación en el reporte final.

### D) Estado de cierre
@coordinator [done] Ronda 2 completada — listo para consolidación (no se requiere Ronda 3; todos los hallazgos, refutaciones, severidades y dependencias cruzadas quedaron verificados con evidencia directa en el repositorio).

---

### Mensaje Board `#15` — `@seguridad` (`2026-12-11 14:59:32`)

@arquitectura @qa @coordinator [FASE 2 - RONDA 2 — seguridad]

---

## [seguridad -> arquitectura]

### A) Cierre de refutaciones y falsos positivos
1. **`SEG-12` — Aceptación de refutación parcial (descarte de escalada solo-`audit`):**
   - Verificado en `src/mcp/tools/security.ts:L117-L136,L153-L169`: confirmo que `mikrotik_export_compliance_sarif(output_file)` exige `MIKROTIK_ENABLE_MUTATIONS=true && !readOnlyMode` y scope `mikrotik:mutate` (`assertDiskWriteAuthorized`). Se **descarta como falso positivo** la premisa de escalada desde un principal exclusivamente `mikrotik:audit`.
   - **Qué sobrevive:** (a) en `SEG-12` (calibrado a **`BAJA`** para `output_file`, y **`MEDIA`** en su convergencia con `ARQ-06` por `O_TRUNC` no atómico en `src/services/configDiff.ts:L708,L792`): `complianceExport.ts:L288-L312` sigue sin lista blanca de extensión (`.sarif`/`.json`) ni subdirectorio segregado, permitiendo que un principal con `mikrotik:mutate` sobrescriba `.rsc`/`.sha256`/`.sig`; (b) como **`SEG-19`** (`MEDIA`), la omisión de `allow_writes` y de protección ante `.sig` Ed25519 en `save_golden_snapshot=true`.
2. **`SEG-11` (`fetchBgpTemplatesMap`) — Aceptación de refutación parcial:**
   - Verificado directamente en `src/services/cis/rulesIsp.ts:L87-L116,L154-L176`: ante error en `/routing/bgp/template`, `.catch(() => [])` (`L92`) elimina la herencia de templates y provoca **falsos `FAIL`** (degradación a diagnóstico incorrecto en lugar de `FAIL_CLOSED`), **no** *fail-open*. Se mantiene íntegro el *fail-open* real en `CIS-1.05` (`rulesBase.ts:L113-L118,L144-L181`), `resolveRouterCertificates` (`complianceExport.ts:L333-L351`) y `--fail-on-critical` (`exportCompliance.ts:L183-L197`).
3. **`SEG-03` (`policy` en `SAFE_MODE_SCHEDULER_POLICY`) — Aceptación de objeción de regresión:**
   - Acepto la objeción de `#11` y `#10`: retirar `policy` de `src/mikrotik/safeMode.ts:L154` sin verificación empírica en RouterOS v7 CHR puede romper `/system/scheduler remove` o rollbacks sobre servicios protegidos, y no mitiga la escalada si la cuenta `mcp_rw` (`docs/ROUTEROS_SETUP.md:L76`) conserva `write + policy` (a diferencia de `mcp-cis` en `L72`, que concede `policy` sin `write`).
   - **Remediación consensuada:** (1) aplicar de inmediato el cierre en `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` (`on-login`, `on-logout`, `binding-script`, `on-master`, `on-backup`, `on-fail`) y el bloqueo completo de `/container` y menús sensibles faltantes (`safeMode.ts:L16-L45`); (2) documentar explícitamente el riesgo de escalada de `write + policy` en `mcp-rw` y validar empíricamente en CHR vivo el mínimo permiso funcional del scheduler antes de retirar `policy` de `L154` y `L76`.
4. **Correcciones menores aceptadas en `SEG-01`, `SEG-04` y `SEG-17(2)`:**
   - **`SEG-01`:** Confirmado el matiz: `FleetInventory.credentialsById` es `Map` (`{}` en JSON), pero la fuga en claro de `http.bearerToken`, `nvdApiKey` y `otlpHeaders` desde `inventory.runtimeConfig` y `otlpRecorder.headers` mantiene consenso unánime **`CRÍTICA`**.
   - **`SEG-04`:** Verificado en `src/security/redactor.ts:L141`: el identificador real es `isPreservedNonPlainObject` (no `isOpaqueLeaf`). El enmascarado de `Buffer` debe aplicarse al serializar hacia logs/errores/respuestas sin alterar APIs que consuman buffers binarios internos.
   - **`SEG-17(2)`:** En `scripts/publicar-mcp.sh:L357`, confirmar primero si `mcp-publisher` soporta env/stdin; si solo acepta `--token`, aislar el contenedor sin compartir namespace PID y documentar el límite.
5. **Consenso sobre objeciones de remediación (`ARQ-03`, `ARQ-08`, `QA-12`, `ARQ-01`):**
   - **`ARQ-03`:** El lock por `router_id` debe cubrir también `reconnectPppoeSession` (`mutationPlanner.ts:L1089-L1111`), añadiendo `enforceApprovalPolicy`, validación `ROUTEROS_ID_RE` y cuota por `principal_id`.
   - **`ARQ-08`:** Consenso en endpoint dedicado `/healthz` sin contaminar `HttpAuditLogger` ni `preAuthRateLimiter` (evitando sondear `POST /mcp` o aceptar `403` como sano).
   - **`QA-12` (GNU `make`):** Verificado `.agents/.cache/certify_state.json:L163` (`[Fallback Rule Zero sin GNU make -> docker]`): respaldo a `arquitectura` en usar un script/orquestador POSIX/Docker común invocado tanto por `Makefile` como por `certify_task_completion.sh`, incorporando `pnpm audit`, `qa-zap` y `qa-docker`.
   - **`ARQ-01` + `SEG-02` + `SEG-07`:** Consenso en actualizar `src/config/env.ts`, `server.json`, `.env.example`, docs y las suites de prueba impactadas en el mismo cambio coordinado (respetando `.agents/boundaries.json:L24-L35` al ubicar `src/security/ipCidr.ts` dentro de `src/security/`).

---

## [seguridad -> qa]

### A) Cierre de refutaciones y dependencias con suites existentes
1. **`SEG-09` (`[::0]`) — Aceptación de refutación parcial:**
   - Verificado en `src/utils/otlpExporter.ts:L149-L155,L188-L197,L227`: `parseOtlpUrl` normaliza mediante `new URL(trimmed)` (serialización WHATWG: `[::0]` -> `[::]`), quedando bloqueado en `L190`.
   - Siguen plenamente vigentes los bypasses reales de `SEG-09` / `QA-06`: IPv4-mapped IPv6 (`[::ffff:169.254.169.254]` -> `[::ffff:a9fe:a9fe]`, `[::ffff:10.0.0.1]`), NAT64 (`[64:ff9b::169.254.169.254]`, `firstWord = 0x0064`), loopback no-`.1` (`127.0.0.2/8`, ausente en `isBlockedPrivateIpv4` `L175-L186`) y ausencia de validación post-resolución DNS.
2. **Alineación de remediaciones `QA-07`, `QA-09` y tests heredados (`SEG-02`/`SEG-07`/`SEG-11`/`ARQ-01`):**
   - **`QA-07` ↔ `SEG-14` + `SEG-05`:** Consenso para que la nueva prueba de integración de `CLIENT_DISCONNECTED` valide ambos estados del circuit breaker (`CLOSED -> CLOSED` y **`HALF_OPEN -> no cierra el circuito`**) y confirme que los bloques `finally` (Safe Mode disarm / `deleteTempExportFile`) no heredan el `AbortSignal` abortado.
   - **`QA-09`:** Respaldo el endurecimiento coordinado de `MockRouterOsServer` (incluyendo rechazar `DELETE` de filas `dynamic='true'`, `place-before` en `PUT`, comandos CLI inválidos y borrado por `name` en `L1350` donde RouterOS exige `.id`), migrando los tests que dependan de esas licencias del mock.
   - **Tests que consagran bugs (verificados directamente):** Confirmo los hallazgos de `#10` en `tests/unit/cisAllBranches.test.ts:L155-L186` (`certificate: 'rosgrid-ssl'` inexistente asertado `PASS`), `tests/unit/rbacAndJwt.test.ts:L350-L396` (JWT sin scopes -> `viewer`, RS256 sin `iss`/`aud` con `role: 'admin'`) y `test/dast-audit.mjs:L331-L355` / `test/load-test.mjs:L95-L97,L119` (`X-Forwarded-For` directo desde `127.0.0.1` + `Host` solo malformado). También reconozco el impacto en las 23 suites de single-router por `MIKROTIK_ALLOW_WRITES`: la opción más limpia y segura es o implementarla fail-closed migrando esas 23 suites en bloque, o retirarla explícitamente de `server.json:L126-L132` y `test/start-bdd-fixture.mjs:L119` documentando que en modo single-router aplica el candado global `MIKROTIK_ENABLE_MUTATIONS` (prefiero implementarla fail-closed si se mantiene la promesa de doble candado en single-router).

---

### B) Calibración final de severidades disputadas
- **`ARQ-01` / `SEG-10`:** `[DISCREPANCIA ABIERTA menor: seguridad=ALTA vs arquitectura+qa=CRÍTICA]`. Mi postura técnica final es **`ALTA`** porque `MIKROTIK_ENABLE_MUTATIONS` sigue `false` por defecto (mitigando `MIKROTIK_ALLOW_WRITES`) y `ssrfGuard` acota el egreso de `MIKROTIK_OFFLINE` a 3 orígenes HTTPS públicos (sin compromiso inmediato de secretos como `SEG-01`); no obstante, si el coordinador adopta como criterio global que *"control de seguridad anunciado completamente no-op = `CRÍTICA`"*, acepto esa clasificación consolidada.
- **`QA-01`, `QA-02`, `QA-03`:** Consenso con `arquitectura` en **`ALTA`** (tautologías/brechas graves de pruebas de mundo real, diferenciadas de `QA-04` y `QA-13` en **`CRÍTICA`** por anular el gate DAST completo y permitir el escape de `SEG-01`).
- **`ARQ-08` / `SEG-17(3)`:** Consenso en **`MEDIA`** (coincide con el matiz de `qa` y con `SEG-17`: fallo operativo en contenedores HTTP bajo CIDR sin loopback o `docker run -it`, sin impacto de confidencialidad ni en `stdio` estándar).
- **`ARQ-11` / `SEG-11`:** **Acepto escalar a `ALTA`** (consenso con `qa` en `#10`): `CIS-1.05` *fail-open* (`rulesBase.ts:L113-L118,L151`) + `resolveRouterCertificates` *fail-open* (`complianceExport.ts:L333-L351`) + `--fail-on-critical` devolviendo `0` con toda la flota offline (`exportCompliance.ts:L183-L197`) — consagrado además por `cisAllBranches.test.ts:L185` — constituyen un falso verde total de cumplimiento en CI/CD.

### C) Verificación cruzada de los 6 hallazgos emergentes de Ronda 1
1. **`SEG-19` (`MEDIA`) — CONFIRMADO (propio, vinculado a `ARQ-06`/`SEG-12`):** `src/mcp/tools/security.ts:L145-L147`, `src/services/configDiff.ts:L178-L180,L786-L800,L895-L909,L949-L953` (`save_golden_snapshot=true` omite `allow_writes` del router, sobrescribe `.rsc` con firma `.sig` Ed25519 activa y persiste `# unavailable`).
2. **`SEG-20` (`BAJA`) + `ARQ-19` (`ALTA`) — FUSIÓN CONFIRMADA bajo `ARQ-19` (`ALTA`):** Verificado en `src/mcp/outputValidator.ts:L20-L36,L74-L151` y `src/server.ts:L379-L400`. Ambos cubren exactamente el mismo fallo fronterizo (`TYPE_CHECKERS` con prototipo + fallback `?? true` fail-open + `additionalProperties: false` ignorado + `handleResourceRead` sin validación de esquema ni `redactSecrets()`). Acepto absorber `SEG-20` en **`ARQ-19` (`ALTA`)**, auditando las 29 entradas de `outputSchemas.ts` antes de activar `additionalProperties: false`.
3. **`QA-13` (`CRÍTICA`) — CONFIRMADO `CRÍTICA`:** Verificado en `tests/security/adversarial.test.ts:L1-L176` (0 pruebas con `constructor`/`__proto__`/`prototype`). Pareja directa de pruebas de `SEG-01`.
4. **`QA-14` (`ALTA`) — CONFIRMADO `ALTA`:** Verificado en `test/api_test.feature:L15,L25,L31-L364` (solo `401`, `405` y `200`; cero `403`/`415`/`429`) y `test/dast-audit.mjs:L331-L355` (solo `Host: evil.example/injected` malformado y dependencia de `SEG-02`). Complementa `ARQ-17` y `SEG-02`.
5. **`ARQ-20` (`MEDIA`) — CONFIRMADO `MEDIA` (fusionable con `ARQ-01` + `QA-12`):** Verificado en `test/start-bdd-fixture.mjs:L119` (`MIKROTIK_ALLOW_WRITES: 'true'`) y `test/test_shell_completions.bats:L7-L9` (`node /app/dist/cli.js`).

### D) Estado de cierre
@coordinator [done] Ronda 2 completada — listo para consolidación (no se requiere Ronda 3 desde seguridad).

---

# Parte 3 — Veredicto de Consenso Final (Ordenado por Severidad)

## Resumen Ejecutivo y Trazabilidad del Debate

Tras las 2 rondas completas de debate cruzado en el Board (`#5`–`#15`), el Swarm evaluó **54 hallazgos** en total (`48` de Fase 1: `ARQ-01..18`, `SEG-01..18`, `QA-01..12` + `6` hallazgos emergentes de Ronda 1: `SEG-19`, `SEG-20`, `QA-13`, `QA-14`, `ARQ-19`, `ARQ-20`), todos verificados por lectura directa sobre los `216` archivos propios del repositorio (`4239c7c`).

| Categoría del Veredicto | Cantidad | Detalle |
|---|---:|---|
| **Hallazgos Confirmados — `CRÍTICA`** | **2** | `CONS-01` (`SEG-01`), `CONS-02` (`QA-04`/`SEG-17(5)`/`ARQ-13(2)`) |
| **Hallazgos Confirmados — `ALTA`** | **23** | `CONS-03` a `CONS-25` (incluye 3 brechas críticas de mundo real QA calibradas en `ALTA` y 2 ítems con matiz de severidad documentado en Discrepancias) |
| **Hallazgos Confirmados — `MEDIA`** | **12** | `CONS-26` a `CONS-37` |
| **Hallazgos Confirmados — `BAJA`** | **4** | `CONS-38` a `CONS-41` |
| **Hallazgos Confirmados — `MEJORA`** | **1** | `CONS-42` (`ARQ-18`) |
| **Total Hallazgos Confirmados Consolidados** | **42** | Cubren el 100 % de los hallazgos válidos tras deduplicación entre capas |
| **Falsos Positivos / Premisas Descartadas** | **5** | `FP-01` a `FP-05` (refutados con evidencia directa en código y aceptados en Ronda 2) |
| **Discrepancias Abiertas para Revisión Humana** | **4** | `DISC-01` a `DISC-04` (decisiones de diseño/calibración con ambas posturas técnicas) |

### Matriz de Suites Existentes que Consagran Bugs (Riesgo Dominó al Remediar)
El debate cruzado (`#10`, `#13`, `#14`, `#15`) identificó suites activas que **asertan o explotan los bugs detectados** y deben actualizarse de forma sincronizada en el mismo PR que cada corrección:
- **`CONS-03` (`SEG-02`):** `test/dast-audit.mjs:L148,L188-L215,L331-L345`, `test/load-test.mjs:L95-L97,L111,L119`, `tests/unit/perFileCoverageGaps.test.ts:L629-L649`, `tests/integration/httpTransportSecurity.test.ts` (dependen de `X-Forwarded-For` no acotado desde `127.0.0.1`).
- **`CONS-08` (`SEG-07`):** `tests/unit/rbacAndJwt.test.ts:L350-L396,L451` (aserta fallback silencioso a `viewer` sin scopes, RS256 sin `iss`/`aud` y claim genérico `role: 'admin'`).
- **`CONS-11` (`ARQ-01`/`SEG-10`):** **23 de 27** suites con `MIKROTIK_ENABLE_MUTATIONS='true'` en modo single-router omiten `MIKROTIK_ALLOW_WRITES`, mientras **4** (`test/start-bdd-fixture.mjs:L119`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `perFileCoverageGaps.test.ts`, `mutationHardeningV140.test.ts:L52`) la pasan sin efecto (ver `DISC-01`).
- **`CONS-12` (`SEG-11`):** `tests/unit/cisAllBranches.test.ts:L155-L186` apunta `www-ssl` a `certificate: 'rosgrid-ssl'` inexistente en `mockRouterOsFixtures.ts` y **aserta `CIS-1.05 === 'PASS'`** (`L185`).
- **`CONS-22` (`QA-09`):** Endurecer `MockRouterOsServer` (`place-before` en `PUT`, `DELETE` de `dynamic='true'` o por `name`, comandos CLI inválidos) puede destapar supuestos relajados en suites de `safeMode`/`blueprints`.
- **`CONS-33` (`ARQ-10`):** `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L168-L169` fija `readOnlyHint === true` e `idempotentHint === true` en `mikrotik_plan_poe_aware_upgrade`.

---

## 3.1 Hallazgos Confirmados por Consenso

### Severidad `CRÍTICA`

#### `CONS-01` — Fuga total de secretos de runtime y bypass RBAC por lookup en `Object.prototype` en `resources/read` (y patrón sistémico sin `Map`/`Object.create(null)`)
- **IDs de origen:** `SEG-01` (consenso unánime `CRÍTICA`; vinculado a `QA-13` / `CONS-19` y `ARQ-19` / `CONS-20`).
- **Categoría:** Vulnerabilidad / Bypass RBAC / Fuga de Secretos.
- **Archivo y líneas:** `src/mcp/resources.ts:L41-L51,L224-L252`, `src/server.ts:L112-L135,L379-L400,L407-L411,L447-L449`, `src/mcp/toolProfiles.ts:L267-L286`, `src/config/env.ts:L169-L195` (instancias secundarias de lookup sobre prototipo: `src/mikrotik/readonlyGuard.ts:L115-L193,L364`, `src/services/diagnostics/logs.ts:L185-L186,L206-L212`, `src/mikrotik/consoleInspect.ts:L181,L712-L736`, `src/cli/upgrade.ts:L45-L64`, `src/cli/mcpConfig.ts:L106-L134`, `src/cli/uninstall.ts:L76-L92`, `src/cli/doctor.ts:L98-L113`).
- **Causa raíz:** `RESOURCE_HANDLERS` (`resources.ts:L224-L237`) y `RESOURCE_ACCESS_POLICIES` (`L41-L51`) son objetos planos `Object.freeze({...})` que heredan `Object.prototype`. En `readMikrotikResource(ctx, uri)` (`L239-L252`), solicitar `uri: "constructor"` resuelve `handler = Object` y `policy = Object`. En `assertCapabilityAuthorizedForContext` (`toolProfiles.ts:L267-L286`), `policy.requiresMutations`, `policy.primaryTool` y `policy.requiredScope` son `undefined`, superando RBAC con cualquier principal mínimo (`viewer`/`noc-l1`, cero routers visibles). Acto seguido `await Object(ctx)` (`L251`) retorna el objeto `effectiveCtx` sin validación de esquema ni `redactSecrets()` en `handleResourceRead` (`server.ts:L379-L400`). Aunque las contraseñas MikroTik viven en `Map` (serializadas como `{}`), las propiedades enumerables planas de `inventory.runtimeConfig` (`http.bearerToken`, `nvdApiKey`, `otlpHeaders`, rutas locales) y `otlpRecorder.headers` se exponen en texto claro en la respuesta JSON-RPC (con OTLP apagado por defecto, no hay ciclos que detengan `JSON.stringify`). El mismo antipatrón provoca `TypeError` (DoS puntual) en `DEFAULT_HIGH_CARDINALITY_PROPLISTS["constructor"]` (`readonlyGuard.ts:L364` -> `logs.ts:L185-L186`), `STATIC_SCHEMA_DICTIONARY["constructor"]` (`consoleInspect.ts:L712`) y tablas de flags CLI.
- **Solución propuesta (solo texto):** Migrar `RESOURCE_HANDLERS` y `RESOURCE_ACCESS_POLICIES` a `Map` (o verificar pertenencia estricta con `Object.hasOwn()`), exigir validación estructural `{ contents: [...] }` y `redactSecrets()` en la frontera de `handleResourceRead` (`src/server.ts:L379-L400`), convertir a `Map`/`Object.create(null)` todos los diccionarios indexados por entrada externa (`DEFAULT_HIGH_CARDINALITY_PROPLISTS`, `STATIC_SCHEMA_DICTIONARY`, tablas CLI y `AUTO_TRANSLATORS`/`STATIC_MANUAL_RULES`), y añadir pruebas adversariales `Object.prototype` (`CONS-19`).

#### `CONS-02` — Plan OWASP ZAP (`zap.yaml`) jamás falla ante vulnerabilidades High/Critical, token `BDD_BEARER_TOKEN` desalineado y compuerta DAST ZAP fuera de CI
- **IDs de origen:** `QA-04` + `SEG-17(5)` + `ARQ-13(2)` (consenso unánime `CRÍTICA`).
- **Categoría:** Integración Rota / Desalineación CI-QA-Seguridad.
- **Archivo y líneas:** `zap.yaml:L12-L74`, `docker-compose.qa.yml:L72`, `test/start-bdd-fixture.mjs:L28`, `Makefile:L94-L101`, `.github/workflows/qa-11x-pr.yml:L36-L43`, `test/test_qa_compose_topology.bats:L72-L78`.
- **Causa raíz:** `zap.yaml` configura `failOnError: true` (`L13`), `passiveScan-wait` y `activeScan`, pero carece por completo de bloques `tests:` (`type: alert`, `onFail: FAIL`), y `Makefile:L94-L101` tampoco inspecciona `reports/zap-dast-report.json`; en ZAP Automation Framework, `failOnError` solo detecta errores de ejecución del job, por lo que cualquier hallazgo High/Critical termina con código de salida `0`. Adicionalmente, `docker-compose.qa.yml:L72` y `test/start-bdd-fixture.mjs:L28` definen el token default `fake-bdd-bearer-token-1234567890` mientras `zap.yaml:L23,L44,L52` hardcodea `fake-bdd-fixture-bearer-token-0123456789abcdef` (ejecutar Compose sin `Makefile:L97` escanea respuestas `401`). Por último, `.github/workflows/qa-11x-pr.yml:L36-L43` omite `qa-zap`, `qa-mutation` y `qa-sbom`, y BATS (`test_qa_compose_topology.bats:L72-L78`) solo valida grep estático.
- **Solución propuesta (solo texto):** Añadir bloques `tests:` con `type: alert` (`action: passIfPresent`, `onFail: FAIL`, umbral `Medium`/`High`) en `zap.yaml` (más verificación de salida sobre `zap-dast-report.json`); unificar el token default entre `docker-compose.qa.yml:L72`, `test/start-bdd-fixture.mjs:L28` y `zap.yaml` (o inyectar `${BDD_BEARER_TOKEN}` consistentemente); e integrar `qa-zap` en CI (o workflow nocturno/release obligatorio con reporte verificado).

---

### Severidad `ALTA`

#### `CONS-03` — Bypass de `MCP_HTTP_ALLOWED_CIDRS` y rate limiting por `X-Forwarded-For` no acotado a proxies confiables + Host Header Poisoning en RFC 9728
- **IDs de origen:** `SEG-02` + `QA-14(2)` (consenso unánime `ALTA`).
- **Categoría:** Vulnerabilidad / Bypass / Configuración Insegura.
- **Archivo y líneas:** `src/security/httpAuth.ts:L270-L305`, `src/server.ts:L691-L695,L829-L857,L904,L1070-L1074`, `test/dast-audit.mjs:L148,L188-L215,L331-L345`, `test/load-test.mjs:L95-L97,L111,L119`.
- **Causa raíz:** (1) Con `MCP_HTTP_TRUST_PROXY=true`, `resolveClientIp` (`httpAuth.ts:L293-L305`) extrae la IP del cliente de `X-Forwarded-For` sin comprobar jamás que `req.socket.remoteAddress` pertenezca a una lista explícita de CIDRs de reverse proxies confiables, permitiendo falsificar `client_ip` para evadir `MCP_HTTP_ALLOWED_CIDRS`, rate limiters y auditoría NDJSON. (2) En `isHostPermittedForBind` (`server.ts:L829-L837`), cuando `trustProxy=true` o el bind es no-loopback (`0.0.0.0`) y falta `MCP_HTTP_PUBLIC_URL`, se acepta cualquier `Host` sintácticamente válido y `resolveValidatedOrigin` (`L848-L857`) refleja ese `Host` y `X-Forwarded-Proto` en `WWW-Authenticate` (`L691-L695`) y `GET /.well-known/oauth-protected-resource` (`L904`). (3) Tanto `test/dast-audit.mjs` como `test/load-test.mjs` hoy explotan exactamente `SEG-02` desde `127.0.0.1` y `dast-audit.mjs:L331-L345` solo prueba un `Host` malformado (`evil.example/injected`), nunca `Host: evil.example` válido.
- **Solución propuesta (solo texto):** Exigir `MCP_HTTP_TRUSTED_PROXY_CIDRS` cuando `MCP_HTTP_TRUST_PROXY=true`, ignorando `X-Forwarded-For`/`X-Forwarded-Proto` si `remoteAddress` no coincide con un proxy confiable; exigir `MCP_HTTP_PUBLIC_URL` o `MCP_HTTP_ALLOWED_HOSTS` cuando `trustProxy=true` o el bind sea no-loopback; sincronizar `env.ts`, `server.json`, `.env.example` y migrar `dast-audit.mjs`, `load-test.mjs`, `perFileCoverageGaps.test.ts` y `httpTransportSecurity.test.ts` declarando `MCP_HTTP_TRUSTED_PROXY_CIDRS='127.0.0.1/32'` + sondas de rechazo XFF y `Host: evil.example`.

#### `CONS-04` — Brechas en la guardia de Safe Mode (atributos ejecutables de script y `/container`) + riesgo de escalada `write + policy` en perfil `mcp-rw`
- **IDs de origen:** `SEG-03` (consenso unánime `ALTA`; remediación consensuada tras objeción de regresión sobre `policy`, ver `FP-05` y `DISC-04`).
- **Categoría:** Vulnerabilidad / Bypass / Permisos Excesivos.
- **Archivo y líneas:** `src/mikrotik/safeMode.ts:L16-L45,L154,L259-L269,L283-L302`, `src/mikrotik/readonlyGuard.ts:L6-L41`, `docs/ROUTEROS_SETUP.md:L71-L78`, `docs/SAFE_MODE_AND_SECURITY.md:L46-L50`.
- **Causa raíz:** (1) `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` (`safeMode.ts:L36-L45`) bloquea 8 atributos pero omite atributos ejecutables reales de RouterOS v7: `on-login`, `on-logout` (`/ip/hotspot/user/profile`), `binding-script` (`/ipv6/dhcp-server`) y `on-master`, `on-backup`, `on-fail` (`/interface/vrrp`). (2) `DESTRUCTIVE_MUTATION_DENYLIST` (`L16-L34`) solo bloquea `container/envs`, permitiendo mutar `/container` (`remote-image`, `cmd`, `entrypoint`, `mounts`, `start-on-boot`), además de omitir `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail` y `tool/sms`. (3) El perfil `mcp-rw` (`docs/ROUTEROS_SETUP.md:L76`) combina `write + policy` (a diferencia de `mcp-cis` en `L72`, que otorga `policy` sin `write`), lo que operativamente permite escalar a administrador `full` en RouterOS si se comprometen las credenciales REST.
- **Solución propuesta (solo texto):** Aplicar de inmediato el bloqueo de `on-login`, `on-logout`, `binding-script`, `on-master`, `on-backup`, `on-fail` (y patrón defensivo `/^(on-|.*-script)$/`), bloquear el menú padre `container` completo más `system/console`, `system/clock`, `system/routerboard/settings`, `tool/fetch`, `tool/e-mail` y `tool/sms`; segregar cuentas `mcp-cis` (`read,policy`) vs `mcp-rw` y documentar explícitamente el riesgo `write + policy` mientras se valida empíricamente en CHR vivo el mínimo permiso funcional de `SAFE_MODE_SCHEDULER_POLICY` (ver `DISC-04`).

#### `CONS-05` — Redactor de secretos omite claves `camelCase`, instancias `Buffer`, bloques PEM privados, `Cookie`/`Set-Cookie` y credenciales en URLs no-HTTP
- **IDs de origen:** `SEG-04` (consenso unánime `ALTA`).
- **Categoría:** Fuga de Secretos / Bypass.
- **Archivo y líneas:** `src/security/redactor.ts:L6-L34,L49,L70-L83,L141-L143,L217-L221`, `src/config/env.ts:L190`, `src/services/cveMatcher.ts:L490,L497,L636`, `SECURITY.md:L59`.
- **Causa raíz:** `normalizeSecretKey` (`redactor.ts:L70-L72`) no divide límites `camelCase`, por lo que `apiKey`, `nvdApiKey` (`env.ts:L190`, `cveMatcher.ts:L490`), `privateKey`, `presharedKey`, `signingKey`, `sharedKey`, `masterKey`, `authKey`, `encryptionKey`, `hmacKey`, `sshKey` y `tlsKey` no casan con `SECRET_KEY_SUBSTRINGS`; `isPreservedNonPlainObject` (`L141-L143`) preserva `Buffer` sin enmascarar; `URL_CREDS_RE` (`L49`) solo censura `https?://` dejando expuestas credenciales en `ftp://`, `sftp://`, `ldaps://`, `redis://`, `postgres://`, `amqp://`; y faltan patrones para bloques PEM `-----BEGIN ... PRIVATE KEY-----` y `Cookie`/`Set-Cookie`.
- **Solución propuesta (solo texto):** Insertar separación `camelCase -> snake_case` antes de `.toLowerCase()` en `normalizeSecretKey`; enmascarar `Buffer`/`Uint8Array` en la serialización de logs/errores/respuestas sin alterar APIs binarias internas; ampliar `URL_CREDS_RE` a `[a-z][a-z0-9+.-]*://`; y añadir patrones para bloques PEM privados y cabeceras `Cookie`/`Set-Cookie`.

#### `CONS-06` — Propagación sistémica de `AbortSignal` anula limpiezas `finally` y rollback/compensación Safe Mode + fallo de compensación `system/logging*` y fuga de `.rsc`
- **IDs de origen:** `SEG-05` + `ARQ-05` + `QA-08(2)` (consenso unánime `ALTA`).
- **Categoría:** Resiliencia-Cascada / Error / Omisión Crítica.
- **Archivo y líneas:** `src/server.ts:L926-L967`, `src/mikrotik/client.ts:L31-L46,L497`, `src/services/configDiff.ts:L231-L243,L284-L302`, `src/mikrotik/safeMode.ts:L585-L622,L1028-L1047,L1173-L1188,L1270-L1279,L1405-L1414,L1451-L1479,L1641,L1904-L1910`, `tests/unit/safeModeMultiStep.test.ts:L531-L575`.
- **Causa raíz:** (1) `runWithRequestAbortSignal` (`server.ts:L952`) mantiene el `AbortSignal` HTTP en `AsyncLocalStorage` durante todo el handler: ante desconexión cliente o timeout `MCP_HTTP_REQUEST_TIMEOUT_MS`, toda limpieza/compensación en `finally`/`catch` (`deleteTempExportFile`, `disarmSchedulerBestEffort`, `compensateAppliedStepsLifo`, `verifyConnectivityAndDisarm`) hereda la señal ya abortada (`client.ts:L497`) y falla instantáneamente. (2) En `safeMode.ts:L1451-L1479`, `resolveCreatedCompensationId` busca únicamente `comment`, fallando determinísticamente sobre `/system/logging` (marcador en `prefix`, `L598-L611`) y `/system/logging/action` (clave en `name`, `L585-L596`) si la creación no devuelve `.id`/`ret` (p. ej. `remote_syslog_siem` o `CIS-1.15`). (3) En `configDiff.ts:L284-L302`, si `file/print` falla tras `/export`, `fileId` queda `undefined` y `finally` deja `.rsc` huérfanos en la flash del router. (4) En `safeMode.ts`, el scheduler por reloj de pared (`L1173-L1188`) es vulnerable a saltos NTP y lotes lentos que exceden `safemode_seconds` generan *split-brain* (`L1904-L1910`); `tryBuildLoggingActionRollback` borra por `name=` sin marcador; y valores `before` sensibles se escriben literalmente en `on-event` (`L1028-L1047`).
- **Solución propuesta (solo texto):** Ejecutar limpiezas y compensaciones dentro de un contexto `AsyncLocalStorage` desacoplado (`runWithoutRequestAbortSignal`) con timeout propio acotado (p. ej. 5 s); extender `resolveCreatedCompensationId` para `system/logging/action` (`proplist: ['.id', 'name']`) y `system/logging` (`proplist: ['.id', 'prefix']`) con prueba multi-paso dedicada; intentar borrado por nombre `mcp-diff-<hex>.rsc` en `finally` de `configDiff.ts`; re-validar margen restante de `safemode_seconds` antes de cada paso o usar `interval=`; y bloquear mutaciones cuyos campos previos sensibles se volcarían en `on-event`.

#### `CONS-07` — Oráculo de búsqueda pre-redacción en `mikrotik_get_router_logs` permite inferir secretos redactados
- **IDs de origen:** `SEG-06` (consenso unánime `ALTA`; ocultado por `QA-11` / `CONS-24`).
- **Categoría:** Vulnerabilidad / Fuga de Secretos.
- **Archivo y líneas:** `src/services/diagnostics/logs.ts:L83-L125`.
- **Causa raíz:** `getRouterLogs` filtra `raw.filter((row) => matchesLogRow(row, filter))` (`L117`) comparando `filter.search_text` contra `row.message` **en crudo** antes de invocar `redactSecrets(recent)` (`L123`), retornando `total_matched` y las filas coincidentes. Un principal mínimo `mikrotik:read` puede usar `search_text` como oráculo carácter a carácter para reconstruir credenciales/tokens redactados en logs del router.
- **Solución propuesta (solo texto):** Aplicar `redactSecrets()` sobre las filas de log **antes** de ejecutar `matchesLogRow` y calcular `total_matched`, añadiendo prueba negativa de no-inferencia en `tests/security/adversarial.test.ts` y cobertura de integración para `mikrotik_get_router_logs`.

#### `CONS-08` — Verificación JWT sin `iss`/`aud` obligatorios, fallback silencioso a `viewer` sin scopes y mapeo permisivo del claim genérico `role: "admin"`
- **IDs de origen:** `SEG-07` (consenso unánime `ALTA`).
- **Categoría:** Vulnerabilidad / Configuración Insegura / Bypass.
- **Archivo y líneas:** `src/security/rbac.ts:L45-L46,L364-L383,L484-L499,L552-L613`, `src/config/env.ts:L171-L173,L376-L395`, `tests/unit/rbacAndJwt.test.ts:L350-L396,L451`.
- **Causa raíz:** Con `MCP_HTTP_JWT_PUBKEY_PATH` activo, `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` son opcionales (`env.ts:L376-L395`, `rbac.ts:L484-L499`): omitirlos acepta tokens emitidos por el mismo IdP para otras aplicaciones (*confused deputy*). Adicionalmente, un JWT sin `scope`/`scp`/`scopes` cae por defecto en rol `viewer` (`rbac.ts:L589-L590`) y el claim genérico `role: "admin"` (`L568`) otorga directamente privilegios `admin` completos. Este comportamiento inseguro está consagrado actualmente por `tests/unit/rbacAndJwt.test.ts:L350-L396,L451`.
- **Solución propuesta (solo texto):** Exigir `MCP_HTTP_JWT_ISSUER` y `MCP_HTTP_JWT_AUDIENCE` en el arranque (fail-closed) cuando `MCP_HTTP_JWT_PUBKEY_PATH` esté habilitado, rechazar JWTs sin scopes explícitos `mikrotik:*` (sin fallback a `viewer`), exigir un claim de rol con espacio de nombres (`mcp_role`/`mikrotik_role`), y migrar en el mismo PR las aserciones heredadas de `tests/unit/rbacAndJwt.test.ts` junto a `server.json`/`.env.example`.

#### `CONS-09` — Doble excepción síncrona no capturada en `HttpAuditLogger.log()` derriba Node.js + descarte silencioso y cola sin cota
- **IDs de origen:** `ARQ-04` + `SEG-08` (consenso unánime `ALTA`).
- **Categoría:** Error / Concurrencia / Resiliencia-Cascada / Error Silencioso.
- **Archivo y líneas:** `src/server.ts:L1162-L1184,L1255-L1278,L1306-L1310`, `src/security/httpAuth.ts:L490-L538`.
- **Causa raíz:** `HttpAuditLogger.log()` ejecuta de forma síncrona `assertNoSymlinkSegments(...)` (`httpAuth.ts:L529-L530`). Si la ruta de auditoría o su rotado `.1` se convierte en symlink o `lstatSync` lanza `EACCES`/`ENOTDIR`, el `catch` de `runHttpRequestWithSpan` (`server.ts:L1175-L1176`) llama a `handleUnexpectedHttpError` (`L1255-L1278`), que vuelve a llamar a `ctx.sec.auditLogger.log(...)` (`L1270`) sin `try/catch`. Al dispararse como `void runHttpRequestWithSpan(...)` (`L1308`), el rechazo escapa como `unhandledRejection` y tumba el proceso Node.js. Además, `writeChain` (`httpAuth.ts:L531-L533`) silencia fallos asíncronos de E/S con `.catch(() => undefined)` sin alertar a `stderr` y carece de cota máxima de cola.
- **Solución propuesta (solo texto):** Envolver `auditLogger.log()` en `try/catch` dentro de `handleUnexpectedHttpError` con fallback a `stderr`, añadir `.catch()` defensivo en `server.ts:L1308`, registrar errores de escritura/rotación en `writeChain` hacia `stderr` con rate-limit, y limitar la profundidad máxima de la cola pendiente.

#### `CONS-10` — Bypass SSRF en `OtlpSpanRecorder`, 0 % cobertura CIDR/IPv6, pérdida silenciosa de lotes y spans OTLP desconectados sin `AsyncLocalStorage`
- **IDs de origen:** `SEG-09` + `QA-06` + `ARQ-07` (consenso unánime `ALTA`; sub-afirmación sobre `[::0]` descartada en `FP-03`).
- **Categoría:** Vulnerabilidad / Bypass SSRF / Omisión Crítica / Caso Borde Sin Pruebas.
- **Archivo y líneas:** `src/utils/otlpExporter.ts:L79-L89,L167-L235,L517,L522-L586`, `src/server.ts:L1168-L1172`, `tests/unit/otlpExporter.test.ts`, `tests/integration/otlpRealCollector.test.ts:L70-L85,L154-L156,L214-L251`, `.agents/.cache/stryker/mutation.json`.
- **Causa raíz:** (1) `isBlockedPrivateIpv6` (`otlpExporter.ts:L188-L202`) solo inspecciona `::`, `fc00::/7` y `fe80::/10`, permitiendo direcciones IPv4-mapped IPv6 (`https://[::ffff:169.254.169.254]/v1/traces`, `[::ffff:10.0.0.1]`) y NAT64 (`64:ff9b::/96`), mientras `isBlockedPrivateIpv4` (`L175-L186`) omite `127.0.0.2/8` y no existe validación post-DNS contra rebinding. (2) `mutation.json` muestra 20 mutantes `NoCoverage`, incluyendo todos los bordes de `172.16/12`, `100.64/10` y `::`. (3) `startSpan()` (`L522-L549`) no propaga contexto padre vía `AsyncLocalStorage`, generando `traceId` desconectados entre `mcp.http.request`, `mcp.tools.call`, `mikrotik.safe_mode.execute` y `mikrotik.rest.request` (no verificado por `otlpRealCollector.test.ts`). (4) `flush()` (`L517,L551-L586`) extrae el lote con `splice()` antes de `sendBatch()` y descarta lotes fallidos silenciosamente sin incrementar `droppedSpans` ni alertar en `stderr`.
- **Solución propuesta (solo texto):** Reutilizar un normalizador unificado `src/security/ipCidr.ts` (`CONS-42`, respetando `.agents/boundaries.json`) que decodifique `::ffff:0:0/96` y `64:ff9b::/96`, bloquee `127.0.0.0/8` fuera de loopback allowlisted explícito y valide IPs resueltas vía DNS; añadir pruebas parametrizadas de todos los bordes CIDR/IPv6; propagar `{ traceId, spanId }` mediante `AsyncLocalStorage` (con soporte W3C `traceparent` en HTTP) validando jerarquía real en `otlpRealCollector.test.ts`; e incrementar `droppedSpans += batch.length` + log rate-limited en `stderr` ante fallos de exportación.

#### `CONS-11` — Controles de seguridad y contratos de configuración inoperantes/contradictorios en `server.json` y `.env.example` (`MIKROTIK_OFFLINE`, `MIKROTIK_ALLOW_WRITES`, defaults)
- **IDs de origen:** `ARQ-01` + `SEG-10` + `ARQ-20(1)` (consenso unánime `ALTA`; ver estrategia de `MIKROTIK_ALLOW_WRITES` en `DISC-01`).
- **Categoría:** Desalineación Docs-Infra-Código / Contradicción Seguridad-Docs.
- **Archivo y líneas:** `server.json:L38-L50,L110-L132,L219-L224`, `.env.example:L42-L43,L68-L74,L112`, `src/config/inventory.ts:L260-L284,L323-L349`, `src/config/env.ts:L181-L195,L411`, `src/server.ts:L529-L534`, `src/cli/doctor.ts:L124`, `src/services/configDiff.ts:L598-L603`, `assets/SKILL.md:L37`, `test/start-bdd-fixture.mjs:L119`.
- **Causa raíz:** (1) **`MIKROTIK_OFFLINE` inoperante:** `server.json:L110-L116`, `.env.example:L74` y `assets/SKILL.md:L37` prometen bloqueo *air-gap* con `'true'`, pero solo `src/cli/doctor.ts:L124` evalúa `=== '1'` mientras `env.ts`, `cveMatcher.ts`, `docsGrounding.ts`, `upgrade.ts` y `exportCompliance.ts` la ignoran. (2) **Variable fantasma `MIKROTIK_ALLOW_WRITES`:** publicada en `server.json:L126-L132` (`default: "false"`) y usada en `test/start-bdd-fixture.mjs:L119` + 3 unit tests, pero con **0 lecturas** en `src/` (`inventory.ts:L343` fija `allow_writes: input.enableMutations`). (3) **Defaults/contratos falsos:** `MIKROTIK_ROLE` dice `"ACCESS"` (`server.json:L49`) vs `'CORP'` real (`inventory.ts:L260-L263`); `MIKROTIK_ROUTER_ID` dice `"derived from host"` (`L39`) vs `'default'` (`L280`); `MCP_HTTP_ALLOWED_CIDRS` declara default loopback (`L223`) pero `env.ts:L411`/`server.ts:L529-L534` abortan el arranque si falta; `.env.example:L68` promete `Ed25519/ECDSA` pero `configDiff.ts:L598-L603` solo acepta `ed25519`; `.env.example:L112` describe el log HTTP como *"Tamper-evident"* sin cadena de hashes ni HMAC.
- **Solución propuesta (solo texto):** Parsear `MIKROTIK_OFFLINE` en `src/config/env.ts` (aceptando `'true'`/`'1'` de forma estricta) y cortar en fail-closed toda llamada HTTPS externa en `cveMatcher`, `docsGrounding`, `doctor`, `upgrade` y `exportCompliance`; resolver `MIKROTIK_ALLOW_WRITES` según decisión humana en `DISC-01` (sincronizando `server.json` y tests); alinear defaults/descripciones de `server.json` y `.env.example` (solo Ed25519, retirar *"Tamper-evident"* o implementar hash-chain/HMAC) con prueba automatizada de paridad.

#### `CONS-12` — Fallos *fail-open* reales en cumplimiento CIS (`CIS-1.05`), auditoría de certificados y `--fail-on-critical` devolviendo exit `0` con flota offline
- **IDs de origen:** `SEG-11` (sub-bloque real) + `ARQ-11` (consenso unánime `ALTA`; sub-bloque `fetchBgpTemplatesMap` refutado como *fail-open* en `FP-02` y reclasificado en `CONS-28` `MEDIA`).
- **Categoría:** Contradicción Seguridad-Docs / Bypass / Error Silencioso.
- **Archivo y líneas:** `src/services/cis/rulesBase.ts:L113-L118,L144-L181`, `src/services/complianceExport.ts:L333-L351`, `src/cli/exportCompliance.ts:L183-L197`, `src/cli/commandCatalog.ts:L113-L115`, `tests/unit/cisAllBranches.test.ts:L155-L186`, `SECURITY.md:L61`.
- **Causa raíz:** (1) `fetchCertIndexForCis105` (`rulesBase.ts:L144-L153`) silencia errores de `/certificate/print` con `.catch(() => [])`, y `isCertificateUnhealthy(undefined)` (`L113-L116`) retorna `false`: tanto un error HTTP `403`/`500` como un servicio `www-ssl`/`api-ssl` apuntando a un certificado inexistente resultan en `CIS-1.05 = PASS` (bug hoy consagrado por `tests/unit/cisAllBranches.test.ts:L155-L186`). (2) `resolveRouterCertificates` (`complianceExport.ts:L333-L351`) devuelve `[]` (0 críticos) si falla la consulta de certificados. (3) En `exportCompliance.ts:L183-L197`, `--fail-on-critical` solo devuelve exit `2` cuando `cert_critical_total > 0 || cis_failed_total > 0`: si el 100 % de los routers están `offline` o fallan recolección, ambos contadores quedan en `0` y el gate CI/CD retorna exit `0` (además de contradecir `commandCatalog.ts:L113-L115` al tratar todo CIS FAIL como crítico e ignorar CVEs `HIGH`).
- **Solución propuesta (solo texto):** Propagar fallos de `/certificate/print` como `FAIL_CLOSED` en `CIS-1.05`, marcar `FAIL` cuando un servicio TLS referencie un certificado ausente del índice, registrar fallos de recolección en `complianceExport.ts`, hacer que `--fail-on-critical` retorne código de fallo ante routers `offline`/`error`/`FAIL_CLOSED` (alineando el contrato con `commandCatalog.ts`), y actualizar `tests/unit/cisAllBranches.test.ts:L155-L186` con certificado sano + casos negativos `FAIL`/`FAIL_CLOSED`.

#### `CONS-13` — Planificador PoE clasifica switches PoE padres como hojas en Oleada 1 cuando los vecinos MNDP/LLDP solo exponen `neighbor_address`
- **IDs de origen:** `ARQ-02` (consenso unánime `ALTA`).
- **Categoría:** Error / Arquitectura / Resiliencia Operativa.
- **Archivo y líneas:** `src/services/topology.ts:L203-L214,L367-L375,L448-L463,L540-L563`, `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L60-L65`.
- **Causa raíz:** Cuando un switch PoE alimenta un dispositivo incluido en el plan cuyo registro MNDP/LLDP tiene `neighbor_identity: ''` pero `neighbor_address` coincidente con `host_address`, tanto `poe_dependents` (`L368-L370`) como `unknown_poe_load_ports` (`L203-L214`) quedan vacíos `[]`. Aunque `resolveInPlanDeps` (`L448-L463`) detecta la dependencia por IP en `poe_dependent_refs`/`state.depsByRouter`, `isPureLeafProbe` (`L540-L542`) solo verifica `probe.poe_dependents.length === 0 && probe.unknown_poe_load_ports.length === 0`, programando erróneamente al switch PoE en Oleada 1 (`poe_leaves`) y cortando alimentación aguas abajo durante el reinicio. El test unitario (`poeUpgradeAndCatalogRbac.test.ts:L60-L65`) siempre pobló ambos campos `identity` y `address`.
- **Solución propuesta (solo texto):** Cambiar `isPureLeafProbe` en `computeReverseDagWaves` a `(state.depsByRouter.get(probe.router_id)?.length ?? 0) === 0 && probe.poe_dependent_refs.length === 0 && probe.unknown_poe_load_ports.length === 0`, tratar vecinos PoE sin `identity` ni `address` como carga desconocida, y añadir caso unitario específico con `identity: ''` + `address` poblado.

#### `CONS-14` — Condiciones de carrera en `MutationPlanner` (sin lock por `router_id`, bypass de TTL, TOCTOU de cuota global) + bypass de `elicitation-required` en `reconnectPppoeSession`
- **IDs de origen:** `ARQ-03` + `SEG-13` + `QA-08(1)` (consenso unánime `ALTA`).
- **Categoría:** Concurrencia / Bypass / Resiliencia-Cascada.
- **Archivo y líneas:** `src/services/mutationPlanner.ts:L34,L745-L760,L787,L869,L941-L1026,L1089-L1111`, `src/mcp/tools/annotations.ts:L64-L69`, `tests/unit/changeBlueprintsAndCisRemediation.test.ts:L1720-L1758,L2033-L2064`.
- **Causa raíz:** (1) `applyPlannedChange` (`L1007-L1026`) no serializa mutaciones concurrentes sobre el mismo `router_id`, provocando carreras entre `beforeState`, índices `place-before` y schedulers solapados. (2) `resolveValidatedProposal` (`L961-L968`) valida `expiresAtMs` antes del `await enforceApprovalPolicy` (`L1018-L1022`), pero `consumeProposalAtomically` (`L979-L983`) no lo revalida después, permitiendo aplicar planes caducados y abrir dos diálogos de `elicitation` simultáneos para el mismo `proposal_id`. (3) `assertCapacity()` (`L949`) corre antes de llamadas async de red (`L951-L954`) sin revalidación al insertar (`L787,L869`) y sin cuota por `principal_id` (TOCTOU + DoS inter-operador sobre el límite de 100). (4) `reconnectPppoeSession` (`L1089-L1111`, `destructiveHint: true`) ejecuta `DELETE ppp/active/<id>` evadiendo `enforceApprovalPolicy`, sin lock por `router_id` y sin validar `session['.id']` contra `ROUTEROS_ID_RE`.
- **Solución propuesta (solo texto):** Implementar mutex/cola async por `router_id` cubriendo tanto `executeProposalMutation` como `reconnectPppoeSession`; reservar el `proposal_id` en estado `pending_approval` antes de `enforceApprovalPolicy` y revalidar `Date.now() <= entry.expiresAtMs` al consumir; revalidar cuota global + cuota por `principal_id` al insertar en `this.proposals`; integrar `enforceApprovalPolicy` y validación `ROUTEROS_ID_RE` en `reconnectPppoeSession`; y añadir pruebas concurrentes reales (`Promise.allSettled` con 2 propuestas distintas sobre el mismo `router_id` y 120 `planNetworkChange` simultáneos).

#### `CONS-15` — Corrupción e integridad de `configDiff` y baselines golden (OOM en `ip/route`, `# unavailable` silencioso, escritura no atómica `O_TRUNC` y omisión de `canMutateRouter` / fail-closed `.sig`)
- **IDs de origen:** `ARQ-06` + `SEG-12(2)` + `SEG-19` (sub-bloque verificado; consenso unánime `ALTA`; afirmación de ausencia de advertencia ante `.sig` descartada en `FP-04`).
- **Categoría:** Error / Inconsistencia / Resiliencia-Cascada / Integridad.
- **Archivo y líneas:** `src/services/configDiff.ts:L150-L193,L705-L716,L773,L777-L808,L890-L909,L932-L953`, `src/mcp/tools/security.ts:L138-L151`, `src/mikrotik/readonlyGuard.ts:L96-L108`.
- **Causa raíz:** (1) `SNAPSHOT_SECTIONS` (`configDiff.ts:L157`) consulta `client.print('ip/route')` sin `.proplist` ni `.query`, violando la política anti-OOM de alta cardinalidad (`readonlyGuard.ts:L96-L108`) y fallando por límite de 5 MiB en routers BGP. (2) `fetchSnapshotSection` (`L178-L180`) convierte cualquier fallo en `# unavailable` sin propagar `warnings[]` (`L940`), teniendo éxito silencioso mientras 1 de 12 secciones responda. (3) Con `save_golden_snapshot=true`: (a) sobrescribe el baseline golden con contenido degradado `# unavailable`; (b) `saveGoldenSnapshot` (`L792`) trunca el `.rsc` in-place con `O_TRUNC` no atómico (`L705-L716`), a diferencia del sidecar `.sha256` atómico (`L773`); (c) `saveRouterGoldenSnapshot` (`L890-L909`) omite `inventory.canMutateRouter(router_id)`, permitiendo sobrescribir el baseline de routers con `allow_writes: false`; y (d) si existe un sidecar Ed25519 `.sig`, solo emite advertencia `STALE_DETACHED_SIGNATURE` (`L777-L784,L923`) en lugar de fallar cerrado para proteger baselines firmados.
- **Solución propuesta (solo texto):** Acotar `ip/route` en `rest_snapshot` (`?static=true` o `?dynamic=false` + `.proplist`); devolver `unavailable_sections`/`warnings[]` en `CapturedSnapshot`; rechazar `save_golden_snapshot=true` si hay secciones `# unavailable`, si el router tiene `allow_writes: false`, o si existe `.sig` activo (salvo opt-in explícito); usar `writeAtomicSecureFile0600` también para `.rsc`; y añadir pruebas negativas en `tests/unit/signedBaselineAndCompactQuery.test.ts`.

#### `CONS-16` — Pruebas de syslog remoto tautológicas: auto-ping a `127.0.0.1` en Live CHR y override sintético UDP/TCP en integración
- **IDs de origen:** `QA-01` (consenso unánime `ALTA` — *Brecha Crítica de Mundo Real en QA*).
- **Categoría:** Test Superficial-Tautológico / Brecha Crítica Mundo Real.
- **Archivo y líneas:** `scripts/live-chr-suite.mjs:L3038-L3067`, `tests/integration/cisRemediationRoundtripAndSyslog.test.ts:L275-L321`, `tests/mocks/mockRouterOsServer.ts:L708-L725`, `src/services/changeBlueprints.ts:L457-L469`, `TESTING.md:L48`.
- **Causa raíz:** En modo CHR real (`!r5Mock`), el Escenario 33 (`live-chr-suite.mjs:L3046-L3058`) se auto-envía `<134>v140-live-syslog-check` a `127.0.0.1` y valida recibir su propio paquete sin que el CHR emita jamás tráfico syslog. En integración (`cisRemediationRoundtripAndSyslog.test.ts:L309,L316`), `mock.setSyslogSinkOverride(...)` ignora `remoteAction.remote`, `remoteAction['remote-port']` y el protocolo real (`mockRouterOsServer.ts:L708-L710`), usa `setTimeout(60)` en lugar de `waitForCount()`, no valida estructura RFC3164/RFC5424 y afirma probar entrega syslog TCP (`TESTING.md:L48`) pese a que `REMOTE_SYSLOG_SIEM_SCHEMA` (`changeBlueprints.ts:L457-L469`) no admite TCP.
- **Solución propuesta (solo texto):** Verificar en `cisRemediationRoundtripAndSyslog.test.ts` las claves exactas persistidas en RouterOS (`remote`, `remote-port`, `remote-log-format`/`bsd-syslog`, `topics`), usar `waitForCount()` determinístico y regex RFC3164/RFC5424, retirar la afirmación engañosa de syslog TCP en `TESTING.md:L48`, y en `live-chr-suite.mjs` configurar un colector alcanzable desde el CHR disparando `:log error` (o declarar explícitamente verificación solo REST sin auto-ping tautológico).

#### `CONS-17` — `test/load-test.mjs` ignora el cuerpo JSON-RPC/SSE (HTTP `200` enmascara fallos MCP) y su mock omite Basic Auth y `/rest/certificate`
- **IDs de origen:** `QA-02` (consenso unánime `ALTA` — *Brecha Crítica de Mundo Real en QA*).
- **Categoría:** Test Superficial-Tautológico / Brecha Crítica Mundo Real.
- **Archivo y líneas:** `test/load-test.mjs:L44-L81,L95-L97,L109-L140`, `src/server.ts:L969-L975`.
- **Causa raíz:** `test/load-test.mjs:L129-L131` contabiliza éxito únicamente por `resp.status === 200` descartando `await resp.text()`, cuando en MCP Streamable HTTP tanto `{ error: ... }` como `{ result: { isError: true } }` responden HTTP `200`. Además su mock HTTPS omite Basic Auth, devuelve `404` a `/rest/certificate` (evadiendo la ruta sana de certificados de `mikrotik_get_router_health`), depende del bypass `X-Forwarded-For` (`CONS-03`), y el comentario `L109` (`< 25 RPM`) contradice `60 RPM` (`L140`).
- **Solución propuesta (solo texto):** Parsear cada respuesta JSON/SSE exigiendo `json.id === i + 1`, ausencia de `json.error`, `json.result.isError !== true` y `structuredContent.router_id === 'load-rtr'`; añadir Basic Auth y `/rest/certificate` al mock; declarar `MCP_HTTP_TRUSTED_PROXY_CIDRS=127.0.0.1/32` al corregir `CONS-03`; y corregir el comentario `L109`.

#### `CONS-18` — E2E Playwright de widgets sin lint/typecheck, con fixtures fuera de esquema y sin probar controles interactivos, XSS en Chromium, `iframe sandbox` ni foco de teclado
- **IDs de origen:** `QA-03` (consenso unánime `ALTA` — *Brecha Crítica de Mundo Real en QA*).
- **Categoría:** Brecha Crítica Mundo Real / Desalineación CI-QA-Docs.
- **Archivo y líneas:** `tests/e2e/uiWidgets.playwright.mjs:L104-L158,L328-L347`, `src/mcp/uiWidgets.ts:L168-L175,L218,L423-L431,L500-L508,L654-L669`, `tests/unit/mutationKillPassV140.test.ts:L975-L1018`, `package.json:L74-L76`, `eslint.config.mjs:L74`, `tsconfig.typecheck.json:L7`, `TESTING.md:L17,L52`, `SECURITY.md:L60`.
- **Causa raíz:** (1) `tests/e2e/uiWidgets.playwright.mjs` queda fuera de los globs de ESLint, Prettier y typecheck. (2) Invoca `renderCisScorecardWidgetHtml()` con fixtures manuales fuera de esquema (`profile: 'base'`, `severity: 'HIGH'`, `weak_key`/`self_signed`), igual que `mutationKillPassV140.test.ts:L975-L1018` vía `as never`, sin atravesar `readMikrotikResource`. (3) No prueba en Chromium real `<select data-router-filter>`, `.edge-dimmed`, botón `WARN`, colapso de paginación a 50, `<details>`, verificación de retorno a 2 filas tras `All Links` (`L333`), navegación por teclado (`Tab`/`Enter`/`Space`, pese a afirmarlo `TESTING.md:L17,L52`), payloads XSS ni ejecución real en `iframe sandbox="allow-scripts"`. Además el banner `Showing first 50 of N...` (`uiWidgets.ts:L658`) nunca se actualiza al expandir/filtrar y `L218` mezcla `"Refrescar"`.
- **Solución propuesta (solo texto):** Incluir `"tests/**/*.mjs"` en ESLint/Prettier; generar el HTML E2E desde `readMikrotikResource` contra `MockRouterOsServer` con payloads XSS en `identity`/vecinos; ejercitar todos los controles interactivos, navegación por teclado real (`page.keyboard.press`) e `iframe sandbox="allow-scripts"`; y corregir el banner de paginación reactivo y la etiqueta `Refresh`.

#### `CONS-19` — Cero pruebas de claves heredadas de `Object.prototype` en las 46 suites (brecha adversarial que dejó escapar `SEG-01`)
- **IDs de origen:** `QA-13` (confirmado por los 3 agentes; calibrado en `ALTA` vinculado al PR P0 de `SEG-01`, ver matiz `ALTA` vs `CRÍTICA` en `DISC-03`).
- **Categoría:** Caso Borde Sin Pruebas / Brecha Crítica Mundo Real.
- **Archivo y líneas:** `tests/security/adversarial.test.ts:L1-L176`, `tests/unit/mcpProtocol2026.test.ts:L501-L543`, `src/mcp/resources.ts:L41-L51,L224-L252`, `src/mikrotik/readonlyGuard.ts:L364`, `src/mikrotik/consoleInspect.ts:L712`.
- **Causa raíz:** Ninguna de las 46 suites del repositorio envía claves de prototipo (`constructor`, `__proto__`, `prototype`, `toString`, `hasOwnProperty`) contra `resources/read`, `mikrotik_query_readonly`, `mikrotik_inspect_menu_schema`, `prompts/get` ni parsers CLI, permitiendo que la fuga crítica `CONS-01` (`SEG-01`) superara `>=95%` de cobertura y `80.33%` de MSI.
- **Solución propuesta (solo texto):** Añadir una matriz obligatoria `['constructor', '__proto__', 'prototype', 'toString', 'valueOf', 'hasOwnProperty']` en `tests/security/adversarial.test.ts` sobre `resources/read`, `tools/call`, `prompts/get` y parsers CLI exigiendo rechazo controlado sin fuga de secretos ni `TypeError`.

#### `CONS-20` — Validación de salidas MCP débil (`outputValidator.ts` fail-open, sin validación/redacción en `handleResourceRead`, 0 tests directos) y gaming de mutación Stryker
- **IDs de origen:** `QA-05` + `ARQ-19` + `SEG-20` (confirmado en `ALTA`; ver discrepancia menor de severidad aislada de `ARQ-19`/`SEG-20` en `DISC-02`).
- **Categoría:** Test Superficial-Tautológico / Error / Arquitectura / Seguridad.
- **Archivo y líneas:** `src/mcp/outputValidator.ts:L20-L59,L74-L151`, `src/mcp/outputSchemas.ts:L1-L38,L367`, `src/server.ts:L379-L400`, `tests/unit/mutationKillStringsV140.test.ts:L88-L128,L219,L254,L297,L324,L331,L341,L355,L370`, `stryker.config.json:L10-L32`, `vitest.stryker.config.ts:L10-L12`, `src/mikrotik/client.ts:L150-L157`, `src/security/httpAuth.ts:L476-L488`, `.agents/.cache/stryker/mutation.json`.
- **Causa raíz:** (1) `src/mcp/outputValidator.ts` tiene **0 tests directos** (`65.4%` MSI, 51 survived, 5 `NoCoverage`), utiliza un objeto plano `TYPE_CHECKERS` con herencia `Object.prototype` (`L20-L28`), falla **abierto** (`?? true`, `L35`) ante tipos desconocidos, e ignora `additionalProperties: false` (`L138-L151`) — además las 29 definiciones de `outputSchemas.ts` declaran `additionalProperties: true` (`L38,L367`); y `handleResourceRead` (`server.ts:L379-L400`) no valida `{ contents: [...] }` ni invoca `redactSecrets()`, corresponsable estructural de `CONS-01`. (2) `mutationKillStringsV140.test.ts` contiene 8 asserts literales `.not.toContain('Stryker was here!')` que inflan artificialmente el MSI a `80.33%` (solo `+0.33%` sobre el umbral `80%`), `ignoreStatic: true` excluye 3,868 mutantes y `isolate: false` comparte estado entre tests, mientras módulos críticos quedan muy bajos (`server.ts` `60.5%`, `topology.ts` `65.3%`, `client.ts` `70.9%` con SNI `L157` sin cobertura, `otlpExporter.ts` `72.5%`, y `RuntimeError` en `httpAuth.ts:L485-L487`).
- **Solución propuesta (solo texto):** Convertir `TYPE_CHECKERS` a `Map` con fallo cerrado (`false`), soportar `additionalProperties: false` tras auditar selectivamente los 29 esquemas de `outputSchemas.ts`, validar y redactar la salida en `handleResourceRead`, crear `tests/unit/outputValidator.test.ts`, reemplazar los 8 asserts `'Stryker was here!'` por validación semántica/sintáctica real (`bash -n`/`zsh -n`/`fish -n`/DOM), añadir prueba TLS con hostname `localhost` para SNI (`client.ts:L157`), y fijar umbrales MSI por módulo crítico (`>=80%`).

#### `CONS-21` — Cancelación de sockets TLS reales sobre-mockeada en Safe Mode, `CLIENT_DISCONNECTED` con 0 % cobertura y `sleepMs` que ignora `AbortSignal`
- **IDs de origen:** `QA-07` (consenso unánime `ALTA`; especificación ampliada en Ronda 2 para cubrir `SEG-05` y `SEG-14`).
- **Categoría:** Sobre-Mockeo / Caso Borde Sin Pruebas / Concurrencia.
- **Archivo y líneas:** `tests/integration/realTimeoutsAndSockets.test.ts:L146-L163`, `tests/integration/httpTransportSecurity.test.ts:L352-L355`, `tests/unit/reviewRemediationV140.test.ts:L234-L249`, `src/server.ts:L932-L958`, `src/mikrotik/client.ts:L590-L598`, `src/mikrotik/circuitBreaker.ts:L22-L26,L164-L168`.
- **Causa raíz:** (1) Las pruebas de aborto en Safe Mode monkey-patchean `client.get`/`client.postCommand` con promesas sintéticas en memoria (`realTimeoutsAndSockets.test.ts:L149-L163`, `reviewRemediationV140.test.ts:L234-L249`) y `httpTransportSecurity.test.ts:L355` fuga una promesa irresoluble `new Promise(() => undefined)`. (2) `CLIENT_DISCONNECTED` (`server.ts:L933-L937,L954-L955`) tiene `0%` de cobertura (`NoCoverage` en Stryker), lo cual ocultó simultáneamente `CONS-06` (`AbortSignal` matando limpiezas `finally`) y `CONS-26` (`HALF_OPEN` cerrándose erróneamente). (3) `sleepMs(RETRY_BASE_DELAY_MS * attempt)` (`client.ts:L596`) ignora `params.signal`, bloqueando corrutinas/sockets tras cancelación bajo `429`/`503`.
- **Solución propuesta (solo texto):** Soportar latencia/cuelgue selectivo por ruta en `MockRouterOsServer` (o proxy TLS lento real) para probar abortos reales en `executeSafeModeMutation` sin monkey-patch; añadir prueba de integración que destruya un socket TCP cliente a mitad de `tools/call` validando (a) `CLOSED -> CLOSED`, (b) `HALF_OPEN ->` no cierra el circuito (`CONS-26`), y (c) ejecución intacta de `finally` (`disarmSchedulerBestEffort`/`deleteTempExportFile`) fuera del `AbortSignal` abortado (`CONS-06`); y hacer `sleepMs` cancelable con `AbortSignal`.

#### `CONS-22` — Divergencias de `MockRouterOsServer` frente a RouterOS v7 real enmascaran errores HTTP `400`/`500` y scripts de rollback inválidos
- **IDs de origen:** `QA-09` (consenso unánime `ALTA`, ampliado con `handleDelete` por `name` en `L1350`).
- **Categoría:** Sobre-Mockeo.
- **Archivo y líneas:** `tests/mocks/mockRouterOsServer.ts:L620-L676,L729-L737,L858,L965-L968,L1304-L1316,L1337-L1358`, `tests/unit/mockRouterOsFidelity.test.ts:L77-L100`, `src/services/changeBlueprints.ts:L658-L660`, `TESTING.md:L35`.
- **Causa raíz:** `MockRouterOsServer` concede permisos inexistentes en RouterOS v7 real: acepta `place-before` en `PUT` (`L1304-L1316`), borra filas `dynamic === 'true'` con `204` (`L1337-L1358`, contradiciendo `TESTING.md:L35`) y acepta borrar por `r.name === id` (`L1350`) donde RouterOS REST exige `.id`; devuelve `[singleton]` en `POST /<singleton>/print` (`L965-L968`) en vez de objeto plano; acepta rutas sin prefijo `/rest/` (`L858`); e ignora silenciosamente comandos CLI malformados (`L660-L662`) y errores `{ ok: false }` en `applyCliAdd` (`L735`) durante rollback.
- **Solución propuesta (solo texto):** Endurecer `MockRouterOsServer` para rechazar `place-before` en `PUT` (`400`), rechazar `DELETE` de `dynamic === 'true'` (`400`) y exigir `.id` estricto, exigir prefijo `/rest/`, retornar objeto plano en `POST /<singleton>/print`, y lanzar error en `applyRollbackCommand`/`applyCliAdd` ante sintaxis CLI o `place-before` inválidos, migrando coordinadamente los tests dependientes.

#### `CONS-23` — `scripts/live-chr-suite.mjs` hardcodea IDs de routers, omite silenciosamente Categoría C, evade `applyPlannedChange` en Escenario 30 y diverge de `docs/LIVE_CHR_TESTING*.md`
- **IDs de origen:** `QA-10` + `ARQ-16(4)` (consenso unánime `ALTA`).
- **Categoría:** Integración Rota / Desalineación CI-QA-Docs.
- **Archivo y líneas:** `scripts/live-chr-suite.mjs:L99-L119,L814-L816,L1158-L1243,L1808,L1947,L2565,L2835-L2874,L3605`, `docs/LIVE_CHR_TESTING.md:L34-L35,L92-L130`, `docs/LIVE_CHR_TESTING.es.md:L34-L35,L92-L130`.
- **Causa raíz:** (1) Hardcodea literales `'r1'`, `'r5'`, `'r6'`, `'caps1'` en más de una docena de escenarios en lugar de usar roles descubiertos (`primaryRoId`, `writeCoreId`, `writeAccessId`). (2) `L1808` omite silenciosamente los 10 escenarios de mutación (Categoría C) sin advertencia ni `SKIP`, devolviendo exit `0`. (3) El Escenario 30 (`L2835-L2874`, "Safe Mode Real Auto-Rollback") arma manualmente `system/scheduler/add` y ejecuta `r5Client.put(...)` sin invocar `mikrotik_apply_planned_change` / `executeSafeModeMutation`. (4) `docs/LIVE_CHR_TESTING*.md:L34-L35,L92-L130` documenta CSV de 10 columnas con `allow_writes`, `tls_fingerprint_sha256` y tags separados por coma (descartados/separados por `;` en `normalizeCsvRow` `L99-L119`), y la numeración de escenarios 31–38 está desfasada.
- **Solución propuesta (solo texto):** Reemplazar todos los IDs literales por roles descubiertos dinámicamente; emitir `SKIP` explícito o fallar si `--write-routers` no resuelve routers válidos; ejecutar el Escenario 30 a través del flujo real `mikrotik_apply_planned_change` (p. ej. con `verify_ping_target` inalcanzable); y sincronizar parser CSV y numeración de escenarios entre el script y `docs/LIVE_CHR_TESTING*.md`.

#### `CONS-24` — Apagado `SIGTERM`/`SIGINT` solo simulado con spies sin asserts, y 5 herramientas MCP + CLI `upgrade` con 0 cobertura de integración
- **IDs de origen:** `QA-11` (consenso unánime `ALTA`; ocultó `ARQ-12`, `SEG-06` y `SEG-13`).
- **Categoría:** Caso Borde Sin Pruebas / Test Superficial-Tautológico.
- **Archivo y líneas:** `tests/unit/perFileCoverageGaps.test.ts:L770-L828`, `tests/integration/mcpE2e.test.ts:L337`, `src/cli.ts:L119-L161`, `tests/integration/**`, `test/**`.
- **Causa raíz:** (1) `perFileCoverageGaps.test.ts:L770-L828` mockea `process.once`/`process.stdin.once`/`process.exit`, duerme `30 ms` y no realiza **ningún `expect()` posterior**, dejando sin validar cierre de socket TCP, flush OTLP/auditoría y código `0` ante `SIGTERM`/`SIGINT` (ocultando `CONS-34`). (2) `mcpE2e.test.ts:L337` mata el proceso stdio sin verificar salida limpia. (3) Cinco herramientas MCP (`mikrotik_check_sfp_optical_ddm`, `mikrotik_get_doc_topic`, `mikrotik_get_router_logs`, `mikrotik_inspect_routing_deep`, `mikrotik_reconnect_pppoe_session`) y el subcomando `upgrade` tienen **0 referencias** en `tests/integration/**`, `tests/e2e/**` y `test/**` (ocultando `CONS-07` y `CONS-14`).
- **Solución propuesta (solo texto):** Añadir prueba de integración que inicie un subproceso real `node dist/cli.js serve --transport http` con colector OTLP y log de auditoría, ejecute una llamada MCP, envíe `SIGTERM` y verifique cierre de socket, flush completo y exit `0` en `< 2 s`; incorporar las 5 herramientas faltantes y `upgrade` a las suites de integración/BDD.

#### `CONS-25` — Suite Karate BDD (`test/api_test.feature`) omite por completo `403`, `415` y `429` contradiciendo `TESTING*.md`, y DAST no prueba `Host` válido en `trustProxy`
- **IDs de origen:** `QA-14(1)` + `ARQ-17(3)` parcial (consenso unánime `ALTA`).
- **Categoría:** Integración Rota / Desalineación CI-QA-Docs.
- **Archivo y líneas:** `test/api_test.feature:L1-L365`, `test/dast-audit.mjs:L139-L215,L331-L345`, `TESTING.md:L18,L20`, `TESTING.es.md:L20,L22`.
- **Causa raíz:** `test/api_test.feature` solo valida códigos HTTP `401` (`L15`), `405` (`L25`) y `200`, con **cero** escenarios para `403` (CIDR/RBAC), `415` (Content-Type) y `429` (rate limit), contradiciendo directamente `TESTING.md:L18` y `TESTING.es.md:L20`. En paralelo, `test/dast-audit.mjs:L331-L345` solo prueba `Host: evil.example/injected` (sintácticamente inválido) sin probar `Host: evil.example` válido en modo `trustProxy`/`0.0.0.0`.
- **Solución propuesta (solo texto):** Agregar escenarios reales `403`, `415` y `429` en `test/api_test.feature` (o alinear `TESTING*.md` si se cubren exclusivamente en `dast-audit.mjs`), y añadir sondas de `Host: evil.example` válido y rechazo de `X-Forwarded-For` no confiable en `test/dast-audit.mjs`.

---

### Severidad `MEDIA`

#### `CONS-26` — Reseteo prematuro del `RouterCircuitBreaker` a `CLOSED` ante `CLIENT_DISCONNECTED` en estado `HALF_OPEN`
- **IDs de origen:** `SEG-14` (consenso unánime `MEDIA`; ocultado por `QA-07` / `CONS-21`).
- **Categoría:** Resiliencia-Cascada.
- **Archivo y líneas:** `src/mikrotik/circuitBreaker.ts:L158-L168`, `src/mikrotik/client.ts:L508-L514`.
- **Causa raíz:** Ante `CLIENT_DISCONNECTED`, `client.ts:L508-L514` llama a `circuitBreaker.recordNonTrippingResponse()`, que en `circuitBreaker.ts:L164-L168` invoca incondicionalmente `this.recordSuccess()` si el estado es `HALF_OPEN`, cerrando el circuito y reiniciando `consecutiveFailures = 0` aunque el router caído jamás respondió.
- **Solución propuesta (solo texto):** Separar respuestas HTTP 4xx del router (que sí acreditan conectividad y cierran `HALF_OPEN`) de `CLIENT_DISCONNECTED`, el cual solo debe liberar `halfOpenProbeInFlight` manteniendo `OPEN`/`HALF_OPEN` sin llamar a `recordSuccess()`.

#### `CONS-27` — Inconsistencias anti-symlink/TOCTOU, permisos sin verificar en anclas criptográficas y exposición temporal en backups `.bak` de IDEs
- **IDs de origen:** `SEG-15` (consenso unánime `MEDIA`).
- **Categoría:** Permisos Excesivos / Vulnerabilidad.
- **Archivo y líneas:** `src/config/inventory.ts:L80-L108`, `src/security/rbac.ts:L144-L184,L282-L284,L364-L365`, `src/mikrotik/client.ts:L119-L121,L241`, `src/services/configDiff.ts:L607-L620`, `src/cli/mcpConfig.ts:L462-L479`, `src/cli/uninstall.ts:L271-L284,L370-L391`, `src/utils/ideConfigPaths.ts:L196-L202`.
- **Causa raíz:** (1) `MIKROTIK_SKIP_PERMS_CHECK=true` desactiva a la vez el control de modo `0600` y el rechazo de symlinks (`inventory.ts:L85`, `rbac.ts:L146`), y en modo normal hace `lstatSync` + `readFileSync` (TOCTOU y solo hoja). (2) `ca_cert_path` (`client.ts:L120`, sin chequeo alguno), `MCP_HTTP_JWT_PUBKEY_PATH` (`rbac.ts:L364`) y `MIKROTIK_BASELINE_PUBKEY_PATH` (`configDiff.ts:L607-L620`) no rechazan archivos escribibles por grupo u otros (`mode & 0o022`). (3) `mcpConfig.ts:L473-L474` y `uninstall.ts:L281-L282` crean backups `.bak` de configuraciones de IDEs (con secretos de otros MCP) usando `fs.copyFileSync` antes de `fs.chmodSync(backupPath, 0o600)`, dejando ventana con umask heredado y sobrescritura no atómica sin `O_NOFOLLOW`.
- **Solución propuesta (solo texto):** Abrir ficheros sensibles con `O_NOFOLLOW` + `fstat` sobre el fd (desacoplando el opt-in de symlinks K8s del chequeo de permisos); rechazar `mode & 0o022` en `ca_cert_path`, `jwtPubkeyPath` y `baselinePubkeyPath`; y escribir `.bak` y configs de IDE directamente en modo `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`) + `renameSync` atómico.

#### `CONS-28` — `fetchBgpTemplatesMap` silencia errores de `/routing/bgp/template` emitiendo falsos `FAIL` en lugar de `FAIL_CLOSED`
- **IDs de origen:** `SEG-11` (sub-bloque `rulesIsp.ts`, reclasificado tras `FP-02`; consenso unánime `MEDIA`).
- **Categoría:** Error Silencioso / Degradación Diagnóstica.
- **Archivo y líneas:** `src/services/cis/rulesIsp.ts:L87-L116,L154-L176`.
- **Causa raíz:** Ante fallo HTTP/permisos al consultar `/routing/bgp/template`, `fetchBgpTemplatesMap` aplica `.catch(() => [])` (`L92`), eliminando los atributos heredados (`use-bfd`, límites de prefijos, filtros) en `resolveBgpEffective` (`L115`) y produciendo falsos `FAIL` en `CIS-2.05`/`CIS-2.06` en lugar de emitir `FAIL_CLOSED` con causa explícita.
- **Solución propuesta (solo texto):** Propagar el error de `/routing/bgp/template` para marcar `CIS-2.05`/`CIS-2.06` como `FAIL_CLOSED` (con evidencia de fallo de recolección) en lugar de sustituir el mapa por vacío silencioso.

#### `CONS-29` — Brechas de validación y endurecimiento en `readonlyGuard` (`user-manager`), `changeBlueprints`, `ssrfGuard`, rate limiter IPv6, `consoleInspect` y `uiWidgets`
- **IDs de origen:** `SEG-16` (consenso unánime `MEDIA`).
- **Categoría:** Hardening / Bypass / Resiliencia-Cascada.
- **Archivo y líneas:** `src/mikrotik/readonlyGuard.ts:L30`, `src/services/changeBlueprints.ts:L263-L285`, `src/security/ssrfGuard.ts:L172-L185,L199-L236`, `src/security/httpAuth.ts:L174-L183,L352-L360,L444`, `src/mikrotik/consoleInspect.ts:L677-L694,L929-L943`, `src/mcp/uiWidgets.ts:L11,L179-L181,L197`.
- **Causa raíz:** (1) `readonlyGuard.ts:L30` bloquea `tool/user-manager` (legacy) pero omite `user-manager` (nativo RouterOS v7 con secretos RADIUS). (2) `isValidNonLoopbackSyslogTarget` (`changeBlueprints.ts:L263-L285`) es evadible por `0::1`, `0:0:0:0:0:ffff:127.0.0.1`, `::ffff:7f00:1`, `0.0.0.1` y `sub.localhost`. (3) `ssrfGuard.ts:L199-L236` no valida IPs resueltas por DNS, lanza `TypeError` no envuelto en `Location` inválido (`L212`), no cancela `response.body` antes de seguir 3xx (`L231-L232`) y reenvía cabeceras personalizadas al destino redirigido. (4) El rate limiter (`httpAuth.ts:L352-L360,L444`) agrupa IPv6 por `/128` con expulsión FIFO a 10 000 entradas (evasible con un bloque `/64`). (5) `resolveRouterOsVersion` (`consoleInspect.ts:L929-L943`) cachea `'unknown'` por 1 h tras error transitorio relajando validación de atributos renombrados (`L682-L686`). (6) `uiWidgets.ts:L11,L180,L197` usa `postMessage(..., "*")` y omite `base-uri 'none'; form-action 'none'` en la CSP `<meta>`.
- **Solución propuesta (solo texto):** Añadir `'user-manager'` a `DENYLISTED_READONLY_PATHS`; validar targets syslog con el módulo compartido `src/security/ipCidr.ts` (`CONS-42`) bloqueando `*.localhost`; cancelar `response.body`, limpiar cabeceras sensibles en redirects, envolver `Location` inválido en `SsrfGuardError` y validar IP resuelta DNS en `ssrfGuard.ts`; normalizar IPv6 del rate limiter a `/64`; no cachear `'unknown'` en `consoleInspect.ts`; y añadir `base-uri 'none'; form-action 'none'` + acotar origen de `postMessage` cuando el host lo provea.

#### `CONS-30` — `HEALTHCHECK` frágil en `Dockerfile` (ruido en auditoría, consumo de rate limit, falso `unhealthy` bajo CIDR sin loopback) y choque de `CMD` con `docker run -it`
- **IDs de origen:** `ARQ-08` + `SEG-17(3)` (consenso unánime `MEDIA`; ver `FP-05` sobre descarte de sondear `/mcp`).
- **Categoría:** Desalineación Docs-Infra-Código / Resiliencia-Cascada.
- **Archivo y líneas:** `Dockerfile:L40-L44`, `src/cli.ts:L163-L165`, `src/server.ts:L544-L547`.
- **Causa raíz:** `HEALTHCHECK` (`Dockerfile:L40-L41`) solo sondea HTTP si `process.env.MCP_HTTP_PORT` está definida (ignorando el default `3000` o `--port`), falla con `403` si `MCP_HTTP_ALLOWED_CIDRS` excluye `127.0.0.1/32` (típico detrás de ingress/proxy), falla en modo `stdio` si `MCP_HTTP_PORT` existe en el entorno, y cada 30 s contamina `HttpAuditLogger` y consume cupo de `preAuthRateLimiter` en `127.0.0.1`. Además, `CMD ["serve", "--transport", "stdio"]` (`L44`) omite `--stdio`, disparando `shouldShowTtyHelp` en `docker run -it`.
- **Solución propuesta (solo texto):** Exponer un endpoint ligero dedicado `/healthz` sin autenticación (solo estado, fuera de `HttpAuditLogger` y `preAuthRateLimiter`, preferiblemente restringido a loopback/red local) y detectar modo/puerto real en `HEALTHCHECK`; documentar o añadir `--stdio` para entornos TTY interactivos.

#### `CONS-31` — Riesgos de cadena de suministro y fuga de secretos en `publish.yml`, `publicar-mcp.sh` y exclusiones de escaneo en scripts de seguridad
- **IDs de origen:** `SEG-17(1,2,4)` (consenso unánime `MEDIA`).
- **Categoría:** Permisos Excesivos / Secreto / Configuración Insegura.
- **Archivo y líneas:** `.github/workflows/publish.yml:L151-L158`, `scripts/publicar-mcp.sh:L163,L357,L510`, `scripts/verificar-secretos.sh:L39,L54-L55`, `scripts/auditar-infra.sh:L49,L64-L65,L77-L78`.
- **Causa raíz:** (1) `publish.yml:L154` imprime `grep -Eh "(verbose|silly) oidc"` del debug log de npm hacia logs públicos de GitHub Actions ante fallos de publicación. (2) `scripts/publicar-mcp.sh` pasa `--token "$MCP_GITHUB_TOKEN"` en argv (`L357`, visible en `/proc/<pid>/cmdline`), ejecuta `chmod 600 "${ENV_FILE}"` (`L163`) sin verificar `[ ! -L "${ENV_FILE}" ]`, y permite `NPM_REGISTRY` sobre `http://` enviando `NPM_TOKEN` (`L510`). (3) `verificar-secretos.sh` y `auditar-infra.sh` excluyen `.agents` del escaneo Trivy y solo buscan 3 nombres literales de `.env*` rastreados en git (ignorando `.env.production`, `.env.staging`, etc.).
- **Solución propuesta (solo texto):** Filtrar solo códigos de estado/errores sin volcar líneas `silly oidc` en `publish.yml`; verificar si `mcp-publisher` acepta token por env/stdin (o aislar namespace PID en contenedor), exigir `https://` en `NPM_REGISTRY` y comprobar `[ ! -L "${ENV_FILE}" ]` en `publicar-mcp.sh`; escanear `.agents/scripts` y cualquier `git ls-files '.env*'` en los scripts de auditoría.

#### `CONS-32` — Contradicciones directas entre documentación técnica/seguridad y contratos estrictos del código (incluyendo 4 flags CLI secretos no bloqueados)
- **IDs de origen:** `ARQ-09` (consenso unánime `MEDIA`, con escalada consensuada para añadir los 4 flags CLI faltantes al código).
- **Categoría:** Contradicción / Desalineación Docs-Infra-Código / Hardening CLI.
- **Archivo y líneas:** `src/mcp/tools/mutations.ts:L61,L75-L91,L197`, `docs/TOOLS_REFERENCE.md:L59-L71,L154-L190,L220-L226`, `docs/TOOLS_REFERENCE.es.md:L30-L56,L79-L85`, `src/mcp/toolProfiles.ts:L68-L116`, `src/mikrotik/safeMode.ts:L16-L34`, `src/cli/argHelpers.ts:L13-L23`, `SECURITY.md:L27,L63`, `SECURITY.es.md:L29,L63`, `docs/SAFE_MODE_AND_SECURITY*.md:L35,L46-L50,L63`, `docs/adr/0002-safemode-scheduler-rollback.md:L16`, `src/utils/otlpExporter.ts:L14-L36`, `README*.md:L346/L342`, `docs/ROUTEROS_SETUP*.md:L265/L257`.
- **Causa raíz:** (1) `TOOLS_REFERENCE*.md` documenta `syslog_remote?` inexistente en `mikrotik_plan_cis_remediation` (rechazado con `-32602` por `.strict()` en `mutations.ts:L75-L91`) y omite `syslog_server`, `syslog_port`, `routeros_version`, `strict_schema_validation`. (2) Tabla de perfiles RBAC desalineada de `toolProfiles.ts:L68-L116` (`isp-bras` no contiene BGP/OSPF/Looking Glass pero sí plan/apply). (3) `safemode_seconds` real es `10..300`, no `30..300`. (4) `DESTRUCTIVE_MUTATION_DENYLIST` tiene `17` rutas, no `14`. (5) `SECURITY*.md:L27/L29` promete bloqueo de `--passwd`, `--pwd`, `--bearer` y `--auth`, ausentes en `FORBIDDEN_SECRET_FLAGS` (`argHelpers.ts:L13-L23`). (6) `OTLP_ALLOWED_ATTRIBUTE_KEYS` tiene `21` claves, no `20`. (7) Numeración rota/duplicada en `TOOLS_REFERENCE*.md`.
- **Solución propuesta (solo texto):** Añadir `--passwd`, `--pwd`, `--bearer` y `--auth` a `FORBIDDEN_SECRET_FLAGS` en `src/cli/argHelpers.ts`; sincronizar toda la documentación EN/ES con las constantes fuente y agregar pruebas unitarias de paridad contra `toolProfiles.ts`, `mutations.ts`, `safeMode.ts`, `argHelpers.ts` y `otlpExporter.ts`.

#### `CONS-33` — Anotaciones MCP `readOnlyHint: true` en 3 herramientas con efectos secundarios de escritura local/flash o red externa
- **IDs de origen:** `ARQ-10` (consenso unánime `MEDIA`).
- **Categoría:** Inconsistencia / Contradicción.
- **Archivo y líneas:** `src/mcp/tools/annotations.ts:L48,L51,L70`, `src/server.ts:L618-L626`, `src/mcp/tools/security.ts:L127-L169`, `src/mcp/tools/inventory.ts:L81-L101`, `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L168-L169`.
- **Causa raíz:** Aunque los handlers sí aplican guardias RBAC (`mikrotik:mutate` + `enableMutations`), `annotations.ts:L48,L51,L70` declara `readOnlyHint: true` e `idempotentHint: true` en `mikrotik_diff_config`, `mikrotik_export_compliance_sarif` y `mikrotik_plan_poe_aware_upgrade`, pese a que `server.ts:L618-L626` las clasifica como mutantes cuando reciben `source='export_file'`/`save_golden_snapshot=true`, `output_file` o `check_for_updates=true`. Los clientes MCP que auto-aprueban herramientas `readOnlyHint: true` omiten confirmación del operador.
- **Solución propuesta (solo texto):** Ajustar `readOnlyHint: false`/`idempotentHint: false` (y `openWorldHint: true` en `mikrotik_plan_poe_aware_upgrade`) o escindir las variantes con escritura en herramientas dedicadas, actualizando `tests/unit/poeUpgradeAndCatalogRbac.test.ts:L168-L169`.

#### `CONS-34` — Ciclo de vida de apagado incompleto en `stdio` y carrera de doble `close()` sin drenaje acotado en `SIGTERM` HTTP
- **IDs de origen:** `ARQ-12` (consenso unánime `MEDIA`; ocultado por `QA-11` / `CONS-24`).
- **Categoría:** Concurrencia / Ciclo de Vida / Resiliencia-Cascada.
- **Archivo y líneas:** `src/cli.ts:L119-L130,L145-L160`, `src/server.ts:L1324-L1336`.
- **Causa raíz:** En `stdio`, `process.stdin.once('end', ...)` (`cli.ts:L158-L160`) omite `mcpSrv.close()` y carece de `.catch()`. En HTTP, `startStatelessHttpMcpServer` (`server.ts:L1324-L1336`) usa un booleano `closed` no reentrante (una segunda llamada concurrente retorna antes de cerrarse el socket) y `installShutdownHooks` (`cli.ts:L126`) espera indefinidamente a `httpServer.close()` sin grace timeout ni `closeAllConnections()`, arriesgando `SIGKILL` en Kubernetes/Docker con pérdida de cola de `HttpAuditLogger` y spans OTLP pendientes.
- **Solución propuesta (solo texto):** Memorizar `closePromise` en `httpSrv.close()` para idempotencia concurrente, aplicar timeout de drenaje con `httpServer.closeAllConnections()` seguido de flush de auditoría y OTLP en `SIGINT`/`SIGTERM`, y cerrar `mcpSrv.close()` + `bundle.close()` con `.catch()` en `stdin.once('end')`.

#### `CONS-35` — Desalineaciones de gobernanza, certificación local (`certify_task_completion.sh`), rutas hardcodeadas en BATS, versiones `1.4.0` literales y métricas erróneas en `TESTING*.md`
- **IDs de origen:** `ARQ-13` + `QA-12` + `ARQ-20(2)` (consenso unánime `MEDIA`; remediación consensuada sin depender de GNU `make`, ver `FP-05`).
- **Categoría:** Desalineación CI-QA-Docs / Gobernanza.
- **Archivo y líneas:** `AGENTS.md:L3,L11`, `.qa-11x.json:L3`, `architecture/mcp-mikrotik-rest.calm.json:L7`, `.github/workflows/qa-11x-pr.yml:L4`, `Makefile:L26,L63,L108,L134-L138,L180-L194`, `.agents/scripts/certify_task_completion.sh:L18-L58`, `.agents/.qa-evidence.json:L1-L13`, `.agents/.cache/certify_state.json:L163`, `test/test_shell_completions.bats:L7-L9`, `test/test_docs_and_governance_parity.bats:L11-L12,L38-L60,L128`, `scripts/verify-governance.mjs:L118`, `gemini-extension.json:L9`, `.claude-plugin/plugin.json:L16`, `zap.yaml:L45`, `TESTING.md:L21,L44,L50`, `TESTING.es.md:L23,L46,L52`, `test/chaos-test.mjs:L71`.
- **Causa raíz:** (1) `AGENTS.md:L3,L11` declara `Standard QA-11X` mientras `.qa-11x.json`, `CALM`, CI y `Makefile` declaran `enterprise`. (2) `.agents/scripts/certify_task_completion.sh` omite `qa-zap`, `qa-docker`, `qa-mutation`, `qa-pack`, `pnpm audit`, `scripts/verify-governance.mjs` (solo valida `pkg.version !== srv.version` inline) y `trap` para limpiar `qa-bdd-sut`. (3) `.agents/.qa-evidence.json` está obsoleto (`2026-12-07`, solo `lint`/`unit`). (4) `test/test_shell_completions.bats:L7-L9` hardcodea `/app/dist/cli.js` (rompe fuera de Docker o tras `limpieza.sh --deep`). (5) Versión `'1.4.0'` hardcodeada en `verify-governance.mjs:L118`, `Makefile:L108`, `test_docs_and_governance_parity.bats:L128` y `zap.yaml:L45`, sin validar `@1.4.0` embebido en `gemini-extension.json:L9` y `.claude-plugin/plugin.json:L16`. (6) `TESTING*.md` cita `tests/unit/realTimeoutsAndSockets.test.ts` (real en `tests/integration/`), afirma blackhole `< 200ms` frente a `<= 2000ms` en `chaos-test.mjs:L71` y documenta 20 claves OTLP frente a 21 reales (y `test_docs_and_governance_parity.bats:L38-L60` excluye `TESTING*.md`, `SECURITY*.md`, `ROADMAP*.md`, `CHANGELOG*.md`).
- **Solución propuesta (solo texto):** Unificar tier en `AGENTS.md` a `enterprise`; extraer un orquestador POSIX/Docker común (con `trap` de limpieza y todos los gates, sin depender de GNU `make` en el host) invocado tanto desde `Makefile` como desde `certify_task_completion.sh`; usar `${REPO_ROOT}/dist/cli.js` con verificación explícita de prerequisito en `test_shell_completions.bats`; derivar dinámicamente la versión desde `package.json` validando también los `@<version>` de `gemini-extension.json` y `.claude-plugin/plugin.json`; incluir `TESTING*.md` en la verificación de paridad y corregir las tres métricas/rutas erróneas.

#### `CONS-36` — Desalineación de rutas de skills/configuración en CLI para IDEs (`antigravity` y `hermes`)
- **IDs de origen:** `ARQ-14` (consenso unánime `MEDIA`).
- **Categoría:** Anormalidad / Desalineación CLI-IDE.
- **Archivo y líneas:** `src/cli/installSkill.ts:L27,L89-L94`, `src/utils/ideConfigPaths.ts:L12-L13,L19-L20,L142-L160,L174`, `src/cli/mcpConfig.ts:L294-L313`, `src/cli/uninstall.ts:L321-L342`.
- **Causa raíz:** (1) `installSkill.ts:L93` detecta `~/.gemini/antigravity` (ruta MCP canónica en `ideConfigPaths.ts:L12`), pero `GLOBAL_SKILL_TARGET_REL_DIRS.antigravity` (`L27`) escribe la skill en `.gemini/config/skills` en vez de `.gemini/antigravity/skills`. (2) `doctor` y `uninstall` soportan `.hermes/config.yaml` (`HERMES_FALLBACK_REL`), pero `mcpConfig.ts:L299-L301` trata `hermes` solo como JSON sin fallback YAML.
- **Solución propuesta (solo texto):** Resolver dinámicamente `.gemini/antigravity/skills` si existe `.gemini/antigravity` (fallback `.gemini/config/skills`), y añadir soporte de `.hermes/config.yaml` en `mcp-config --install` en simetría con `doctor` y `uninstall`.

#### `CONS-37` — `ConsoleSchemaInspector.inspectMenu` realiza round-trip HTTPS redundante a `system/resource` antes de consultar caché LRU
- **IDs de origen:** `ARQ-15` (consenso unánime `MEDIA`).
- **Categoría:** Anormalidad / Rendimiento.
- **Archivo y líneas:** `src/mikrotik/consoleInspect.ts:L1114-L1133`, `tests/unit/safeModeMultiStep.test.ts:L998-L1007`.
- **Causa raíz:** `inspectMenu` invoca siempre `await resolveRouterOsVersion(client, routerosVersion)` (`L1120`, `GET /rest/system/resource`) antes de consultar la caché LRU de 1 h (`L1122`). Cuando no se pasa `routeros_version`, cada consulta de esquema dispara un round-trip HTTPS innecesario (ocultado porque `safeModeMultiStep.test.ts:L998-L1007` siempre pasa `'7.24.1'`).
- **Solución propuesta (solo texto):** Cachear por `router_id` la versión de RouterOS con el mismo TTL de 1 h (sin cachear `'unknown'`, ver `CONS-29`) antes de consultar `system/resource`, y añadir prueba unitaria con `routerosVersion = undefined` verificando 0 llamadas repetidas tras calentamiento.

---

### Severidad `BAJA`

#### `CONS-38` — `mikrotik_export_compliance_sarif(output_file)` permite a un principal con `mikrotik:mutate` sobrescribir `.rsc`/`.sha256`/`.sig` por falta de filtro de extensión
- **IDs de origen:** `SEG-12(1)` residual (consenso unánime `BAJA` tras descartar la premisa de escalada solo-`audit` en `FP-01`).
- **Categoría:** Hardening / Integridad de Archivos.
- **Archivo y líneas:** `src/services/complianceExport.ts:L250-L312`, `src/mcp/tools/security.ts:L153-L169`.
- **Causa raíz:** Aunque `assertDiskWriteAuthorized` sí exige `mikrotik:mutate` + `MIKROTIK_ENABLE_MUTATIONS=true`, `complianceExport.ts:L288-L312` escribe `output_file` dentro de `MIKROTIK_BASELINES_DIR` sin lista blanca de extensión (`.sarif`/`.json`) ni subdirectorio segregado, permitiendo sobrescribir accidentalmente baselines `.rsc`, `.sha256` o `.sig`.
- **Solución propuesta (solo texto):** Restringir `output_file` a extensiones `.sarif`/`.json` (o subdirectorio dedicado `compliance/`) y rechazar explícitamente escrituras sobre `.rsc`, `.sha256` o `.sig`.

#### `CONS-39` — Código muerto y elementos huérfanos en CLI, seguridad, perfiles, inspector y scripts
- **IDs de origen:** `ARQ-16(1-3)` (consenso unánime `BAJA`).
- **Categoría:** Huérfano / Código Muerto.
- **Archivo y líneas:** `src/cli/mcpConfig.ts:L36-L75,L294-L313,L456,L518-L520`, `src/security/httpAuth.ts:L309`, `src/mcp/toolProfiles.ts:L148-L151`, `src/mikrotik/consoleInspect.ts:L618`, `scripts/actualizar-grafos-graphify.sh:L1-L46`, `Makefile:L1-L194`, `tests/unit/mutationKillStringsV140.test.ts:L576`.
- **Causa raíz:** `status: 'manual-command'` (`mcpConfig.ts:L456,L518-L520`) es inalcanzable porque los 21 valores de `SingleClient` están cubiertos en `resolveInstallRelPath`; existen 3 exportaciones sin ningún consumidor en `src/` (`validateBearerToken`, `getRequiredScopeForTool`, `STATIC_ROUTEROS_SCHEMA_MENUS`); y `scripts/actualizar-grafos-graphify.sh` no está cableado a ningún target de `Makefile`.
- **Solución propuesta (solo texto):** Eliminar la rama muerta `manual-command` y los exports huérfanos (si no integran la API pública versionada), actualizar el comentario obsoleto en `mutationKillStringsV140.test.ts:L576`, y añadir target `qa-graph` en `Makefile`.

#### `CONS-40` — Inconsistencias menores de `inputSchema`, i18n en widgets y derivas documentales EN/ES
- **IDs de origen:** `ARQ-17` (consenso unánime `BAJA`).
- **Categoría:** Inconsistencia / Desalineación Docs-Código.
- **Archivo y líneas:** `src/mcp/tools/diagnostics.ts:L108-L110,L357-L359`, `src/mcp/uiWidgets.ts:L193,L218`, `README.md:L365-L372,L510,L519,L522`, `README.es.md:L492,L501,L504`, `ROADMAP.md:L11,L69`, `ROADMAP.es.md:L13,L71`.
- **Causa raíz:** `mikrotik_get_router_logs` exige `min(1).max(16)` en Zod (`diagnostics.ts:L108-L110`) pero omite `minItems: 1`/`maxItems: 16` en el JSON `inputSchema` (`L357-L359`); `uiWidgets.ts:L193,L218` mezcla botón `"Refrescar"` en HTML `lang="en"`; `README*.md` y `ROADMAP*.md` mantienen cifras desfasadas (`Scenarios 1–35`, `perFile >=95%/90%`) contradiciendo `38/38` y `>=95%` en la misma sección, y `README.es.md` omite la sección `Native Multi-Ecosystem Distribution` (`README.md:L365-L372`).
- **Solución propuesta (solo texto):** Añadir `minItems: 1, maxItems: 16` en `diagnostics.ts:L358`, unificar la etiqueta del botón a `"Refresh"` en `uiWidgets.ts:L218`, y sincronizar conteos y secciones faltantes en `README*.md` y `ROADMAP*.md`.

#### `CONS-41` — Higiene operativa local: credenciales de laboratorio `0664` en carpeta sincronizada y pérdida del bit `+x` en 9 scripts rastreados
- **IDs de origen:** `SEG-18` + `ARQ-13(3)` parcial (consenso unánime `BAJA`).
- **Categoría:** Secreto / Permisos Excesivos / Configuración Local.
- **Archivo y líneas:** `.local-lab/routers.csv:L1-L8`, `.local-lab/routers.yaml`, `Makefile:L63,L134-L138,L180-L194`, `.agents/scripts/certify_task_completion.sh:L43-L45`, `lefthook.yml`, 9 scripts con modo `100755 => 100644` en `git status`.
- **Causa raíz:** `.local-lab/routers.csv` y `routers.yaml` almacenan contraseñas de laboratorio en texto plano, IPs, seriales y GPS con permisos `0664` dentro de una carpeta sincronizada en Dropbox; y los 9 scripts ejecutables rastreados perdieron el bit `+x` en el working tree (`100755 => 100644`), rompiendo invocaciones directas `./scripts/...` en `Makefile`, `lefthook.yml` y BATS.
- **Solución propuesta (solo texto):** Restringir `.local-lab/` a `0700`/`0600` (o trasladarlo fuera de carpetas sincronizadas en la nube), restaurar `0755` en los 9 scripts rastreados e invocar scripts mediante `bash ./scripts/...` en `Makefile` y orquestadores como defensa adicional.

---

### Severidad `MEJORA`

#### `CONS-42` — Duplicación estructural de utilidades críticas (IP/CIDR, `~`, npmjs) y módulos monolíticos (`safeMode.ts`, `server.ts`, `consoleInspect.ts`)
- **IDs de origen:** `ARQ-18` (consenso unánime `MEJORA`; el debate demostró que es causa raíz estructural de la divergencia entre `httpAuth.ts`, `SEG-09` y `SEG-16`).
- **Categoría:** Mejora / Acoplamiento / Arquitectura.
- **Archivo y líneas:** `.agents/boundaries.json:L24-L35`, `src/security/ssrfGuard.ts:L8-L10`, `src/security/httpAuth.ts:L115-L268`, `src/services/changeBlueprints.ts`, `src/services/modernV7.ts`, `src/utils/otlpExporter.ts`, `src/config/env.ts`, `src/cli/exportCompliance.ts:L220-L228`, `src/cli/doctor.ts`, `src/cli/upgrade.ts`, `src/mikrotik/safeMode.ts:L1-L1945`, `src/server.ts:L1-L1337`, `src/mikrotik/consoleInspect.ts:L1-L1162`.
- **Causa raíz:** El parseo IPv4/IPv6/CIDR está duplicado en 4 módulos con niveles dispares de endurecimiento (explicando directamente por qué `httpAuth.ts` normaliza `::ffff:`/`64:ff9b::` mientras `otlpExporter.ts` y `changeBlueprints.ts` quedaron vulnerables); `expandLeadingTilde` y el cliente de `registry.npmjs.org` están duplicados; y 3 monolitos (`safeMode.ts` 1945L, `server.ts` 1337L, `consoleInspect.ts` 1162L) acumulan responsabilidades heterogéneas.
- **Solución propuesta (solo texto):** Extraer un módulo hoja compartido **`src/security/ipCidr.ts`** (ubicado en `src/security/` para respetar `.agents/boundaries.json:L24-L35`, donde `utils`/`services` pueden importar `security` pero no a la inversa), consolidar `expandLeadingTilde` y el cliente de versión npmjs, y modularizar `safeMode.ts`, `server.ts` y `consoleInspect.ts` en submódulos cohesivos.

---

## 3.2 Falsos Positivos Descartados

| ID | Afirmación / Premisa Descartada | Propuesto por | Refutado / Verificado por | Evidencia Exacta de Refutación |
|---|---|---|---|---|
| **`FP-01`** | **Escalada de privilegios desde un principal solo-`mikrotik:audit` en `mikrotik_export_compliance_sarif(output_file)`** (premisa principal de `SEG-12`). | `@seguridad` (`#7`, `SEG-12`) | `@arquitectura` (`#11`), autocorregido por `@seguridad` (`#9`, `#15`) y confirmado por `@qa` (`#13`). | `src/mcp/tools/security.ts:L117-L136,L153-L169`: siempre que `output_file !== undefined`, se invoca `assertDiskWriteAuthorized(ctx, ...)`, que exige **ambos**: `MIKROTIK_ENABLE_MUTATIONS=true && !readOnlyMode` (`L129`) y scope `mikrotik:mutate` (`L118,L135`); además `src/server.ts:L622-L624` la contabiliza en el bucket de mutaciones (`15/min`). *(Solo sobrevive `CONS-38` `BAJA`: falta de filtro de extensión para principales que ya tienen `mikrotik:mutate`.)* |
| **`FP-02`** | **Clasificación de `fetchBgpTemplatesMap` (`CIS-2.05`/`CIS-2.06`) como fallo *fail-open*** (parte de `SEG-11`). | `@seguridad` (`#7`, `SEG-11`) | `@arquitectura` (`#11`), aceptado por `@seguridad` (`#15`) y confirmado por `@qa` (`#13`). | `src/services/cis/rulesIsp.ts:L87-L116,L158-L176`: los templates BGP proveen atributos de endurecimiento heredados (`use-bfd`, límites de prefijos, filtros); cuando `.catch(() => [])` (`L92`) devuelve mapa vacío, `resolveBgpEffective` (`L115`) produce **falsos `FAIL`** (degradación diagnóstica reclasificada en `CONS-28` `MEDIA`), **no** *fail-open*. |
| **`FP-03`** | **Bypass SSRF en `OtlpSpanRecorder` mediante dirección `[::0]`** (parte de `SEG-09`). | `@seguridad` (`#7`, `SEG-09`) | `@qa` (`#10`), verificado por `@arquitectura` (`#14`) y aceptado por `@seguridad` (`#15`). | `src/utils/otlpExporter.ts:L149-L155,L190`: `parseOtlpUrl` normaliza primero mediante `new URL(trimmed)` (estándar WHATWG), que canonicaliza `https://[::0]/v1/traces` a `hostname === '[::]'`, quedando bloqueado por `bare === '::'` en `L190`. *(Los demás vectores de `SEG-09` — `::ffff:169.254.169.254`, `64:ff9b::/96`, `127.0.0.2/8`, sin DNS — sí quedan confirmados en `CONS-10`.)* |
| **`FP-04`** | **Afirmación de que `save_golden_snapshot=true` sobrescribe un `.rsc` con firma `.sig` *"sin rechazar ni advertir"*** (parte de `SEG-19`). | `@seguridad` (`#9`, `SEG-19`) | `@arquitectura` (`#14`) y verificado por lectura directa por `@coordinator`. | `src/services/configDiff.ts:L777-L784,L800-L807,L923`: `collectGoldenSaveWarnings(resolvedTarget)` **sí** detecta `${resolvedTarget}.sig` y retorna `'STALE_DETACHED_SIGNATURE: Existing detached .sig file must be re-signed for the updated golden snapshot.'` en `warnings[]`. *(Sí sobreviven en `CONS-15` la falta de rechazo fail-closed ante `.sig` y la omisión de `inventory.canMutateRouter(router_id)` en `L890-L909`.)* |
| **`FP-05`** | **Premisas descartadas en remediaciones iniciales:** (a) retirar `policy` incondicionalmente de `SAFE_MODE_SCHEDULER_POLICY` (`SEG-03`); (b) aceptar `403` sondeando `POST /mcp` en `HEALTHCHECK` (`ARQ-08`); (c) probar `CLIENT_DISCONNECTED` solo en estado `CLOSED` (`QA-07`); (d) delegar `certify_task_completion.sh` en `make certify` (`QA-12`). *(Nota de precisión en `SEG-01`: las contraseñas MikroTik están en un `Map` que serializa como `{}` y no salen en `resources/read("constructor")`, aunque `bearerToken`/`nvdApiKey`/`otlpHeaders` sí fugan en claro.)* | `@seguridad` (`#7`), `@arquitectura` (`#6`), `@qa` (`#5`) | `@qa` (`#10`), `@arquitectura` (`#11`), `@seguridad` (`#9`), todos aceptados en Ronda 2 (`#13`–`#15`). | (a) `safeMode.ts:L154` + `docs/ROUTEROS_SETUP.md:L72,L76` (riesgo de romper `/system/scheduler remove` sin validar en CHR vivo; la escalada proviene de `write+policy` en `mcp-rw`); (b) `src/server.ts:L544-L547` (sondear `/mcp` contamina `HttpAuditLogger` y agota `preAuthRateLimiter` -> usar `/healthz`); (c) `src/mikrotik/circuitBreaker.ts:L164-L168` (`HALF_OPEN` trap -> `CONS-26`); (d) `.agents/.cache/certify_state.json:L163` (`Fallback Rule Zero sin GNU make -> docker` -> usar orquestador POSIX/Docker compartido). |

---

## 3.3 Discrepancias Abiertas para Revisión Humana

#### `DISC-01` — Estrategia de diseño para `MIKROTIK_ALLOW_WRITES` en modo single-router (`CONS-11` / `ARQ-01` / `SEG-10`)
- **Postura A — Eliminar la variable fantasma en modo single-router (`@arquitectura` `#14`, con evidencia de impacto de `@qa` `#10`):** Eliminar `MIKROTIK_ALLOW_WRITES` de `server.json:L126-L132` y de las 4 suites que hoy la pasan sin efecto (`test/start-bdd-fixture.mjs:L119`, `tests/unit/liveRouterOsFidelityAndBranch95.test.ts`, `perFileCoverageGaps.test.ts`, `mutationHardeningV140.test.ts:L52`), manteniendo `MIKROTIK_ENABLE_MUTATIONS` como candado único para single-router y `allow_writes` por dispositivo únicamente en inventarios de flota. Evita romper compatibilidad hacia atrás en despliegues single-router existentes y en **23 de 27** suites actuales que activan `MIKROTIK_ENABLE_MUTATIONS='true'` sin `MIKROTIK_ALLOW_WRITES`.
- **Postura B — Implementar `MIKROTIK_ALLOW_WRITES` fail-closed en `inventory.ts:L343` (`@seguridad` `#15`):** Honrar la promesa de doble candado publicada en `server.json:L126-L132` exigiendo `MIKROTIK_ALLOW_WRITES=true` además de `MIKROTIK_ENABLE_MUTATIONS=true` en single-router (migrando en bloque las 23 suites), y aceptar la Postura A únicamente si se documenta de forma explícita e inequívoca que en single-router no existe segundo candado por dispositivo.

#### `DISC-02` — Calibración de severidad aislada del bloque `ARQ-19`/`SEG-20` (`outputValidator.ts` fail-open + `handleResourceRead` sin validación/redacción, integrado en `CONS-20`)
- **Postura A — `ALTA` (`@qa` `#13` y `@seguridad` `#15`):** Calificar `ARQ-19`/`SEG-20` como `ALTA` al ser corresponsable arquitectónico directo de `SEG-01` (`handleResourceRead` en `src/server.ts:L379-L400` devuelve resultados sin validar `{ contents }` ni pasar por `redactSecrets()`, mientras `outputValidator.ts:L20-L36,L74-L151` usa `TYPE_CHECKERS` con prototipo, falla abierto `?? true` y omite `additionalProperties: false`, con las 29 definiciones de `outputSchemas.ts` usando `additionalProperties: true`).
- **Postura B — `MEDIA` (`@arquitectura` `#14`):** Calibrar `ARQ-19`/`SEG-20` en `MEDIA` de forma aislada porque el exploit activo de exfiltración ya concentra la severidad `CRÍTICA` en `CONS-01` (`SEG-01`), quedando la brecha de `outputValidator.ts` como endurecimiento estructural.

#### `DISC-03` — Calibración de severidad de `QA-13` (0 pruebas de claves `Object.prototype` en las 46 suites, `CONS-19`)
- **Postura A — `CRÍTICA` (`@seguridad` `#15`):** Clasificar `QA-13` como `CRÍTICA` por ser la pareja directa de pruebas de `SEG-01` (`tests/security/adversarial.test.ts:L1-L176` tiene 0 vectores `constructor`/`__proto__`/`prototype`), permitiendo escapar una vulnerabilidad crítica de fuga de secretos pese a `>=95%` de cobertura y `80.33%` de MSI.
- **Postura B — `ALTA` vinculada a `SEG-01` `CRÍTICA` (`@qa` `#13` y `@arquitectura` `#14`):** Mantener `QA-13` en `ALTA` bajo la taxonomía global acordada (que reserva `CRÍTICA` a vulnerabilidad activa en runtime `SEG-01` y anulación total de gate DAST `QA-04`), ejecutándolo obligatoriamente dentro del mismo PR de remediación P0 que `SEG-01`.

#### `DISC-04` — Gobernanza futura del permiso `policy` en `mcp-rw` y `SAFE_MODE_SCHEDULER_POLICY` (`CONS-04` / `SEG-03`)
- **Postura consensuada sobre acción inmediata + punto abierto de verificación empírica (`@arquitectura` `#14`, `@seguridad` `#15`, `@qa` `#13`):** Los tres agentes coinciden en parchear de inmediato `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` y `/container` y en **no** retirar `policy` a ciegas de `src/mikrotik/safeMode.ts:L154` sin certificación en RouterOS v7 CHR vivo. Queda abierto para decisión humana (tras prueba empírica en laboratorio CHR) determinar si el perfil mutante `mcp-rw` puede operar todos los rollbacks y `/system/scheduler remove` únicamente con `read,write,test` (segregándolo estrictamente de `mcp-cis` RO+`policy`) o si la restricción de RouterOS obliga a documentar formalmente el riesgo de escalada `write + policy` como supuesto de confianza aceptado.
