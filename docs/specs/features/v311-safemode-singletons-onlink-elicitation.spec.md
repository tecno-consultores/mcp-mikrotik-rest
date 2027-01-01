<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# EARS Specification — `mcp-mikrotik-rest` v3.1.1 Safe Mode Singletons, `on-link` Guard & Elicitation Diagnostics

- **Spec-ID:** SPEC-V311-SINGLETONS-ONLINK-ELICITATION
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED
- **Released-in:** `v3.1.1`
- **Target-Version:** `v3.1.1`
- **Origin:** FORWARD
- **Standard:** QA-11X v3.30 (Enterprise)
- **Scope:** `src/mikrotik/client.ts`, `src/mikrotik/safeMode.ts`, `src/mikrotik/consoleInspect.ts`, `src/server.ts`, `src/services/mutationPlanner.ts`, `src/cli/mcpConfig.ts`, `src/cli/doctor.ts`, `src/cli/commandCatalog.ts`, `src/cli/completion.ts`, `assets/SKILL.md`, `docs/SAFE_MODE_AND_SECURITY.md`, `docs/SAFE_MODE_AND_SECURITY.es.md`, `docs/TOOLS_REFERENCE.md`, `docs/TOOLS_REFERENCE.es.md`, `CHANGELOG.md`, `CHANGELOG.es.md`, `tests/`
- **Updated:** 2027-01-01
- **Approved-From:** Explicit user confirmation (`2027-01-01`) following 4-round `/grill-me` design alignment (`2026-12-31`)

---

## 1. EARS Requirements

- **REQ-321** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `mikrotik_plan_network_change` plans a `POST <singleton>/set` mutation targeting any of the 15 curated non-destructive RouterOS v7.13–7.25+ singletons (`ipv6/nd/prefix/default`, `interface/bridge/settings`, `ip/dhcp-server/config`, `ip/tftp/settings`, `ip/ipsec/settings`, `ip/traffic-flow`, `system/ntp/server`, `system/note`, `system/health/settings`, `routing/settings`, `mpls/settings`, `interface/detect-internet`, `interface/wifi/cap`, `interface/bridge/mlag`, `tool/graphing`) added to `CANONICAL_SINGLETON_MENUS`, THE SYSTEM SHALL fetch pre-state via `GET <menu>`, generate singleton LIFO rollback CLI (`/<menu> set ...` without `[find .id=...]`), perform active REST LIFO compensation via `POST <menu>/set`, and provide offline schema definitions in `consoleInspect.ts` for `ipv6/nd/prefix`, `ipv6/nd/prefix/default`, and all 15 newly registered singletons (explicitly excluding `system/watchdog`); IF a caller invokes `PATCH <singleton>` or `DELETE <singleton>`, THEN THE SYSTEM SHALL reject fail-closed with a structured tool error (`isError: true`, `structuredContent.code = 'SINGLETON_REQUIRES_POST_SET'` for `PATCH` and `'SINGLETON_DELETE_UNSUPPORTED'` for `DELETE`) instructing use of `http_method='POST'` with `ros_path='<menu>/set'`.
- **REQ-322** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN validating, redacting, or building Safe Mode rollback/delete plans for `ipv6/nd/prefix` or `ipv6/nd/prefix/default`, THE SYSTEM SHALL apply a frozen static `(menuPath, attr)` allowlist (`SAFE_NON_SCRIPT_MENU_ATTRS`) exempting `on-link` across all 4 call sites in `src/mikrotik/safeMode.ts` (`assertNoForbiddenScriptAttrs`, `redactScriptAttrsInBeforeState`, `isAllowedDeleteAttrKey`, and `assertNoNonEmptyScriptAttrsOnDelete`) while keeping `FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` and `FORBIDDEN_SCRIPT_ATTR_RE` fail-closed for every real script attribute (`on-event`, `on-up`, `on-down`, `on-master`, `on-backup`, `on-fail`, `on-login`, `on-logout`, `lease-script`, `up-script`, `down-script`, `script`, etc.) and for `on-link` on any other menu; IF an allowlisted `on-*` attribute receives a non-boolean payload value (anything other than JS `boolean` or exact `'yes'|'no'|'true'|'false'`), THEN THE SYSTEM SHALL reject fail-closed with `SCRIPT_ATTRIBUTE_BLOCKED` (mapped to MCP `-32602 InvalidParams`), AND `redactScriptAttrsInBeforeState` / `assertNoNonEmptyScriptAttrsOnDelete` SHALL treat `before[key]` as non-script only when its value is a valid boolean.
- **REQ-323** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `mikrotik_apply_planned_change` or `mikrotik_reconnect_pppoe_session` invokes interactive MCP form elicitation under `MIKROTIK_APPROVAL_MODE=auto` or `elicitation-required`, THE SYSTEM SHALL stay fail-closed without consuming the proposal and distinguish outcomes with structured codes: `ELICITATION_DECLINED` for explicit human `decline` or `approve !== true`; `ELICITATION_CANCELED` for `action === 'cancel'` with an operational hint recommending `MIKROTIK_APPROVAL_MODE=code-only` for headless/daemon `stdio` MCP clients without modal UI; `ELICITATION_UNAVAILABLE_ON_TRANSPORT` when the transport lacks elicitation or `elicitation/create` throws JSON-RPC `-32601` (`MethodNotFound` / unsupported) with the same operational hint; and `ELICITATION_TRANSPORT_ERROR` for timeouts or other transport errors during `elicitation/create` with redacted details and the same operational hint; `mcp-config` SHALL support optional `--approval-mode <auto|code-only|elicitation-required>` across `--print` and `--install` for all supported client formats (JSON/TOML/YAML and `claude-code`/`gemini-cli`/`vscode`), failing fast on invalid values, omitting the variable when unset, and staying synchronized in `commandCatalog.ts` and Bash/Zsh/Fish completions (`completion.ts`); `doctor` SHALL expose informational `approval_mode` (and optional `approval_hint` when `MIKROTIK_ENABLE_MUTATIONS=true` and `approval_mode === 'auto'`) in `DoctorReport` (`--json` and text output) without failing `--strict`.
- **REQ-324** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL preserve `>= 95%` per-file coverage across all modified modules, pass `CC <= 5`, TypeScript strict, ESLint (`--max-warnings 0`), Prettier, BATS shell-completion & governance checks, offline Rule Zero Docker unit + integration regression suites against `MockRouterOsServer` (covering singletons, `PATCH`/`DELETE` singleton errors, `on-link` `PUT`/`PATCH`/`DELETE` + LIFO compensation + non-boolean rejection, elicitation `decline`/`cancel`/`-32601`/timeout on both `apply_planned_change` and `reconnect_pppoe_session`, and CLI `mcp-config`/`doctor`), update bilingual docs (`assets/SKILL.md`, `docs/SAFE_MODE_AND_SECURITY.{md,es.md}`, `docs/TOOLS_REFERENCE.{md,es.md}`, `CHANGELOG.{md,es.md}`), refresh Graphify AST, pass `certify_11x_gate`, and stop at a certified local `git commit` (`QA-GIT-GATE-01`, zero `git push` or release tag).

---

## 2. Out of Scope (Anti-YAGNI)

- Registering `system/watchdog` in `CANONICAL_SINGLETON_MENUS` (excluded due to unattended reboot risk).
- Transparently normalizing `PATCH <singleton>` into `POST <singleton>/set` (canonical REST contract remains `POST <singleton>/set`).
- Silent fallback from `action === 'cancel'` or `-32601` to `confirmation_code` under `MIKROTIK_APPROVAL_MODE=auto` (would bypass HITL modal cancel).
- Querying live `/rest/console/inspect` dynamically to decide whether an `on-*` attribute is a script (guardrail stays synchronous and fail-closed).
- Live router / CHR testing, sibling-portal proposals (`docs-11x` / `ops-11x-website`), version-manifest bump/tag to `v3.1.1`, or `git push` / npm publication (`QA-GIT-GATE-01`).

---

## 3. Conformance Matrix

| REQ-ID  | Priority | Status | Implementation                                                                                                      | Verification Test                                                                                                        | Notes                                                                     |
| ------- | -------- | ------ | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------- |
| REQ-321 | MUST     | PASS   | `src/mikrotik/client.ts:L74`, `src/mikrotik/safeMode.ts:L544`, `src/mikrotik/consoleInspect.ts:L633`                | `tests/unit/v311SingletonsOnLinkAndElicitation.test.ts:L62`, `tests/integration/mcpHttpRbacAndElicitation.test.ts:L358`  | 15 curated singletons, offline schemas, `PATCH`/`DELETE` singleton errors |
| REQ-322 | MUST     | PASS   | `src/mikrotik/safeMode.ts:L74`, `src/mikrotik/safeMode.ts:L385`, `src/mikrotik/safeMode.ts:L954`                    | `tests/unit/v311SingletonsOnLinkAndElicitation.test.ts:L254`, `tests/integration/mcpHttpRbacAndElicitation.test.ts:L389` | `SAFE_NON_SCRIPT_MENU_ATTRS` (`on-link`), strict boolean, all 4 sites     |
| REQ-323 | MUST     | PASS   | `src/server.ts:L398`, `src/services/mutationPlanner.ts:L476`, `src/cli/mcpConfig.ts:L173`, `src/cli/doctor.ts:L468` | `tests/unit/v311SingletonsOnLinkAndElicitation.test.ts:L402`, `tests/integration/mcpHttpRbacAndElicitation.test.ts:L424` | `ELICITATION_CANCELED`/`UNAVAILABLE`/`TRANSPORT_ERROR`, CLI ergonomics    |
| REQ-324 | MUST     | PASS   | `assets/SKILL.md:L12`, `docs/SAFE_MODE_AND_SECURITY.md:L52`, `CHANGELOG.md:L7`                                      | `tests/unit/v311SingletonsOnLinkAndElicitation.test.ts:L402`                                                             | `99.41%` stmts / `97.40%` branches, Rule Zero Docker QA, Graphify AST     |
