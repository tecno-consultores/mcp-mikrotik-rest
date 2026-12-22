# EARS Specification — `mcp-mikrotik-rest` Ola 0 Security Hardening & Offline Evals

- **Status:** APPROVED
- **Standard:** QA-11X v3.24 (Enterprise)
- **Scope:** `SEG-01`, `SEG-15`, `SEG-16`, `SEG-17`, `SEG-18`, `ARQ-07`, `QA-02`, `QA-09`

## EARS Requirements

- **REQ-201:** IF operator-supplied SOP prompt arguments contain Unicode BiDi overrides, zero-width characters, Unicode Tag characters, Variation Selectors, or shell/prompt quotes, THEN the server SHALL normalize with NFKC and strip them before rendering.
- **REQ-202:** IF DNS resolution returns non-global, private, loopback, or metadata IP addresses during external HTTPS fetches (`ssrfGuard.ts`, `otlpExporter.ts`), THEN the server SHALL abort fail-closed and pin validated DNS records into an `undici` `Agent` lookup hook to prevent DNS rebinding TOCTOU.
- **REQ-203:** IF a JWT bearer token presents an explicit `mcp_role`/`mikrotik_role` that contradicts its granted `mikrotik:*` scopes, THEN the HTTP transport SHALL reject the token fail-closed.
- **REQ-204:** IF `MCP_HTTP_PUBLIC_URL` is configured without `MCP_HTTP_ALLOWED_HOSTS` and a request arrives with a `Host` header that does not match `new URL(publicUrl).hostname`, THEN the HTTP transport SHALL reject the request with HTTP `400`.
- **REQ-205:** The repository SHALL ship a blocking Mode 1 (`$0` offline) MCP Tool-Poisoning unit gate plus a Mode 2 (`$0` offline) Promptfoo suite (`ai-evals/promptfooconfig.yaml`) validated by `run_llm_red_team`.
- **REQ-206:** The repository SHALL maintain sanitized RouterOS v7 real REST captures (`tests/fixtures/routeros-v7-captures/`), unified pinned Docker digests, and internal BDD bridge networking.

## Conformance Matrix

| REQ-ID  | Priority | Status | Implementation                     | Verification Test                                           | Notes                           |
| ------- | -------- | ------ | ---------------------------------- | ----------------------------------------------------------- | ------------------------------- |
| REQ-201 | MUST     | PASS   | `src/mcp/prompts.ts:L24`           | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L84`  | SEC-17 prompt neutralization    |
| REQ-202 | MUST     | PASS   | `src/security/ssrfGuard.ts:L223`   | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L90`  | DNS-pinned undici Agent         |
| REQ-203 | MUST     | PASS   | `src/security/rbac.ts:L563`        | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L127` | JWT role-scope cross-check      |
| REQ-204 | MUST     | PASS   | `src/server.ts:L930`               | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L169` | Public URL Host equality        |
| REQ-205 | MUST     | PASS   | `ai-evals/promptfooconfig.yaml:L1` | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L218` | Mode 1 & Mode 2 offline evals   |
| REQ-206 | MUST     | PASS   | `docker-compose.qa.yml:L6`         | `tests/security/ola0HardeningAndToolPoisoning.test.ts:L276` | Capture parity & pinned digests |
