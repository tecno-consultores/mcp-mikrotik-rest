# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Local self-built production runtime image (distribution is exclusively via npmjs.org; no GHCR OCI publishing).

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS builder

WORKDIR /app
ENV HOME=/tmp \
    NPM_CONFIG_CACHE=/tmp/.npm \
    PNPM_HOME=/tmp/.pnpm \
    pnpm_config_store_dir=/tmp/.pnpm-store \
    pnpm_config_manage_package_manager_versions=false

COPY package.json pnpm-lock.yaml .npmrc ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY assets ./assets
RUN pnpm run build && pnpm prune --prod --ignore-scripts

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS runtime

LABEL org.opencontainers.image.title="mcp-mikrotik-rest" \
      org.opencontainers.image.description="Zero-trust standalone MCP server for MikroTik RouterOS v7.13+ HTTPS REST API" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/package.json ./
COPY --from=builder --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /app/dist ./dist
COPY --from=builder --chown=10001:10001 /app/assets ./assets

ENV NODE_ENV=production \
    HOME=/tmp \
    MIKROTIK_ENABLE_MUTATIONS=false \
    LOG_LEVEL=info

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "const fs = require('node:fs'); const cmd = fs.readFileSync('/proc/1/cmdline', 'utf8').split('\\0').filter(Boolean); const isHttp = cmd.some((a, i) => a === '--transport=http' || (a === '--transport' && cmd[i + 1] === 'http')); if (isHttp) { const pIdx = cmd.indexOf('--port'); const port = (pIdx !== -1 && cmd[pIdx + 1]) || (cmd.find((a) => a.startsWith('--port=')) || '').slice(7) || process.env.MCP_HTTP_PORT || '3000'; const hIdx = cmd.indexOf('--host'); const rawHost = (hIdx !== -1 && cmd[hIdx + 1]) || (cmd.find((a) => a.startsWith('--host=')) || '').slice(7) || process.env.MCP_HTTP_HOST || '127.0.0.1'; const cleanHost = rawHost.replace(/^\\[|\\]$/g, ''); const probeHost = cleanHost === '0.0.0.0' ? '127.0.0.1' : cleanHost === '::' || cleanHost === '::1' ? '[::1]' : cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost; fetch(`http://${probeHost}:${port}/healthz`, { method: 'GET', signal: AbortSignal.timeout(3000) }).then((r) => process.exit(r.status === 200 ? 0 : 1)).catch(() => process.exit(1)); } else { process.exit(fs.existsSync('/app/dist/cli.js') && cmd.some((a) => a.includes('cli.js')) ? 0 : 1); }"]

ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["serve", "--transport", "stdio", "--stdio"]
