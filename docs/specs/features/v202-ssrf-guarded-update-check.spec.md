<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# EARS Specification — `mcp-mikrotik-rest` SSRF-Guarded Update Check Parity

- **Spec-ID:** SPEC-V202-UPDATE-CHECK
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED
- **Released-in:** `v2.1.0` (historical filename `v202-*` preserved for traceability)
- **Origin:** FORWARD
- **Standard:** QA-11X v3.24 (Enterprise)
- **Scope:** `src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/doctor.ts`, `src/cli/upgrade.ts`, `tests/unit/updateCheck.test.ts`
- **Updated:** 2026-12-23
- **Approved-From:** User request (`2026-12-23`: _"ve por el nivel 2"_)

## EARS Requirements

- **REQ-207** `[MUST]` (`Event-Driven`): WHEN `doctor` or `upgrade` runs without offline mode (`--offline` or `MIKROTIK_OFFLINE=true`), THE SYSTEM SHALL query `https://registry.npmjs.org/@sinfallas/mcp-mikrotik-rest/latest` through `safeExternalFetch` validated by `assertAllowedNpmRegistryUrl` (HTTPS `:443`, strict host `registry.npmjs.org`, exact path `/@sinfallas/mcp-mikrotik-rest/latest`, no query/fragment/userinfo/traversal, public DNS resolution, `<= 64 KiB` streaming byte cap, `<= 5000ms` timeout, `maxRedirects <= 1` validated against `assertAllowedNpmRegistryUrl`), compare strict `major.minor.patch` SemVer numerically, and emit a structured `update_check` object (`status`, `current_version`, `latest_version`, `update_available`, `upgrade_command`) alongside legacy `npmjs_latest` / `latest_version`.
- **REQ-208** `[MUST]` (`Unwanted`): IF `--offline` or `MIKROTIK_OFFLINE=true` is active THEN the update check SHALL skip network/DNS calls and report `update_check.status: 'skipped_offline'`; IF the registry request fails SSRF/HTTPS/DNS/redirect validation, exceeds `64 KiB`, times out, returns a non-200 status, or returns malformed JSON or non-SemVer version metadata THEN THE SYSTEM SHALL degrade gracefully to `update_check.status: 'error'` with a redacted error summary (`<= 200` chars) without altering CLI exit codes.

## Conformance Matrix

| REQ-ID  | Priority | Status | Implementation                                                                                   | Verification Test                | Notes                                                              |
| ------- | -------- | ------ | ------------------------------------------------------------------------------------------------ | -------------------------------- | ------------------------------------------------------------------ |
| REQ-207 | MUST     | PASS   | `src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/doctor.ts`, `src/cli/upgrade.ts` | `tests/unit/updateCheck.test.ts` | Exact npm allowlist, 64 KiB cap, strict numeric SemVer compare     |
| REQ-208 | MUST     | PASS   | `src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/doctor.ts`, `src/cli/upgrade.ts` | `tests/unit/updateCheck.test.ts` | Zero-egress offline skip, SSRF/redirect/size-cap/non-200 soft fail |
