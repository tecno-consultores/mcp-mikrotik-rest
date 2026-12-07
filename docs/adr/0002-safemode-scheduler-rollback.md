# ADR-0002: Deterministic Safe Mode 60s via Router-Clock Scheduler Rollback

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** Tecno Consultores Engineering

## Context

MikroTik RouterOS REST API is stateless per HTTP request and does not expose the interactive WinBox/SSH Safe Mode session toggle. Applying firewall, routing, or interface changes remotely over REST risks locking out management connectivity permanently.

## Decision

All opt-in configuration changes (`MIKROTIK_ENABLE_MUTATIONS=true` + per-router `allow_writes=true`) use a mandatory two-phase (`plan -> apply`) workflow with a router-clock-synchronized `/system/scheduler` Dead Man's Switch:

1. `mikrotik_plan_network_change` validates the mutation path against a destructive denylist, fetches the real `before` state, builds an escaped deterministic CLI rollback script (`PATCH`, singleton `POST <menu>/set`, `PUT`/`POST <menu>/add` with `[mcp-sm:<id>]` comment marker, or `DELETE` excluding `dynamic=true`), and stores a single-use in-memory proposal (`TTL 5 min`, max 100 active).
2. `mikrotik_apply_planned_change` reads `/rest/system/clock` to avoid host/router clock skew, arms a least-privilege (`policy="read,write,policy,test"`) rollback scheduler `mcp-safemode-<shortId>` at `clock + safemode_seconds` (`30..300`, default `60`), applies the mutation, and verifies post-change connectivity via `GET /rest/system/identity`.
3. If healthy, the scheduler is removed (`APPLIED_AND_VERIFIED`). If connectivity fails or times out, the scheduler is preserved untouched (`SAFE_MODE_ROLLBACK_TRIGGERED`) so RouterOS reverts the change automatically.

## Consequences

- Eliminates permanent management lockouts during REST-driven mutations.
- Prevents privilege errors on least-privilege accounts by declaring explicit minimal scheduler policy instead of inheriting full default RouterOS policy masks.
- Rejects control characters and escapes RouterOS CLI metacharacters (`\`, `"`, `$`, `?`) inside double-quoted string literals fail-closed to prevent script injection (leaving `[` and `]` unescaped as valid RouterOS literal brackets while neutralizing `$[...]` command substitution via `\$`).
