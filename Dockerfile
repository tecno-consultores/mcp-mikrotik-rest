# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

FROM sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 AS builder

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

FROM sinfallas/base-node-ionic:26@sha256:4d5e0875682fc64f5063940093a24c422968662fe79a4555fb42fd4ecf1686a4 AS runtime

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
  CMD ["node", "/app/dist/cli.js", "--version"]

ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["serve", "--transport", "stdio"]
