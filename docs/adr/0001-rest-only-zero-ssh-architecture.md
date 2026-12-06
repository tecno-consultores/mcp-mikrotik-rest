# ADR-0001: RouterOS v7 REST-Only Zero-SSH Architecture

- **Status:** Accepted
- **Date:** 2026-12-06
- **Deciders:** Tecno Consultores Engineering

## Context

Legacy MikroTik automation relies on SSH screen-scraping or the binary RouterOS API (`8728`/`8729`). Both expand the attack surface on edge/core routers, complicate parsing across RouterOS releases, and risk exposing interactive shell access to autonomous AI agents.

## Decision

`@sinfallas/mcp-mikrotik-rest` communicates exclusively with MikroTik RouterOS v7.13+ native HTTPS REST API (`/rest/*`) using `undici` keep-alive pools, strict HTTPS, SHA-256 TOFU certificate pinning (or custom CA PEM), split-credential isolation (`password_env`), and a 5 MiB streaming response body cap.

SSH, Telnet, WinBox, RouterOS v6, and external database/cache infrastructure are explicitly out of scope.

## Consequences

- Zero native C++ dependencies and zero external runtime services (PostgreSQL/Redis).
- Structured JSON responses eliminate terminal scraping brittleness.
- Hardware-missing menus on CHR/virtual routers degrade gracefully (`{ supported: false, reason: "UNSUPPORTED_ON_HARDWARE" }`).
- Minimum supported firmware is RouterOS `v7.13+`.
