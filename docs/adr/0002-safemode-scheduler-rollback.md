# ADR-0002: Deterministic Safe Mode 60s via Router-Clock Scheduler Rollback

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** Tecno Consultores Engineering

## Context

MikroTik RouterOS REST API is stateless per HTTP request and does not expose the interactive WinBox/SSH Safe Mode session toggle. Applying firewall, routing, or interface changes remotely over REST risks locking out management connectivity permanently.

## Decision

All opt-in configuration changes (`MIKROTIK_ENABLE_MUTATIONS=true` + per-router `allow_writes=true`) use a mandatory two-phase (`plan -> apply`) workflow with a router-clock-synchronized `/system/scheduler` Dead Man's Switch:

1. `mikrotik_plan_network_change` validates the mutation path against a **24**-path destructive denylist (`DESTRUCTIVE_MUTATION_DENYLIST`) and **14** explicit script-payload attributes (`FORBIDDEN_SCRIPT_PAYLOAD_ATTRS` + `/^(?:on-[a-z0-9-]{1,64}|[a-z0-9-]{1,64}-script)$/`), fetches the real `before` state, builds an escaped deterministic CLI rollback script (suppressing sensitive attribute values, handling `PATCH`, singleton `POST <menu>/set`, `PUT`/`POST <menu>/add` with anchored `[mcp-sm:<id>-sNN]` comment markers, or `DELETE` excluding `dynamic=true` rows, intersecting writable attributes via `ConsoleSchemaInspector` and failing closed with `NON_RECONSTRUCTIBLE_DELETE` when deleted rows contain non-empty script fields), binds proposals to the planning `principal_id`, and stores a single-use in-memory proposal (`TTL 5 min`, max 100 active).
2. `mikrotik_apply_planned_change` acquires the per-router async mutex and validates `safemode_seconds` (`10..300`, default `60`) and `principal_id` before consuming the proposal, captures `armedAtMs` before reading `/rest/system/clock` to avoid host/router clock skew, arms a least-privilege (`policy="read,write,policy,test"`) rollback scheduler `mcp-safemode-<shortId>` at `clock + safemode_seconds`, applies 1..10 steps (re-arming/updating the scheduler after partial active LIFO REST compensation on `4xx` to prevent duplicate entries), and verifies post-change connectivity via `GET /rest/system/identity` (plus optional `verify_ping_target`).
3. If healthy, the scheduler is removed under `runWithoutRequestAbortSignal` (`APPLIED_AND_VERIFIED`, with proportional cleanup timeout `>= 15s` or `steps * 5s` and post-disarm `PATCH` stripping temporary `[mcp-sm:...]` logging prefixes). If connectivity fails or times out, the scheduler is preserved untouched (`SAFE_MODE_ROLLBACK_TRIGGERED`) so RouterOS reverts the change automatically.

## Consequences

- Eliminates permanent management lockouts during REST-driven mutations and prevents concurrent mutation interleaving on the same `router_id`.
- Prevents privilege errors on least-privilege accounts by declaring explicit minimal scheduler policy (`policy="read,write,policy,test"`), while requiring strict account segregation between read-only CIS accounts (`mcp-cis`, `!write`) and opt-in write accounts (`mcp-rw`, `write + policy` restricted strictly to routers with `allow_writes: true`).
- Rejects control characters and escapes RouterOS CLI metacharacters (`\`, `"`, `$`, `?`) inside double-quoted string literals fail-closed to prevent script injection (leaving `[` and `]` unescaped as valid RouterOS literal brackets while neutralizing `$[...]` command substitution via `\$`).
