# ADR-0003: Dual-Mode Configuration Diff (Read-Only REST Snapshot Default + Gated Export File)

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** Tecno Consultores Engineering

## Context

In RouterOS v7 REST API, `/rest/export` with `file=...` writes a temporary `.rsc` file to router flash storage (requiring `write` and `ftp` policies) and `/rest/file` truncates file contents read via REST at 4 KiB (`4096` bytes). In strict read-only environments, writing files to router flash violates zero-write guarantees.

## Decision

`mikrotik_diff_config` supports two explicit modes via `source?: "rest_snapshot" | "export_file"`:

1. **Default (`source: "rest_snapshot"`):** Pure read-only deterministic snapshot across core REST menus rendered in canonical `.rsc`-style sections, globally redacted, and unified-diffed against a baseline/golden file under `MIKROTIK_BASELINES_DIR` (canonical `realpath` anti-traversal guard). When no baseline is provided, returns the sanitized snapshot (`diff: null`, `baseline_compared: false`).
2. **Optional (`source: "export_file"`):** Strictly gated behind the double-lock write gate (`MIKROTIK_ENABLE_MUTATIONS=true`, no `--read-only`, and `router.allow_writes=true` in fleet mode). Invokes `/rest/export` to an ephemeral file, cleans up the temporary file inside `finally` under `runWithoutRequestAbortSignal`, strips volatile timestamp headers, redacts secrets, emits `TRUNCATED_4KIB_WARNING` if the file payload reaches `>= 4096` bytes, and refuses saving empty or `> 4 KiB` truncated exports as golden baselines (`save_golden_snapshot`, enforcing `O_NOFOLLOW`/`O_EXCL`/`lstatSync` atomic `0600` writes and `.sha256`/Ed25519 `.sig` integrity checks).

## Consequences

- Strict read-only deployments perform zero flash writes and never require `ftp`/`write` policies.
- Operators opting into native `/export` receive transparent 4 KiB truncation visibility and guaranteed temporary-file cleanup.
