FROM node:24-alpine

ARG INSTALL_CLAUDE=1
RUN if [ "$INSTALL_CLAUDE" = "1" ]; then npm install -g @anthropic-ai/claude-code && npm cache clean --force; fi

WORKDIR /opt/finksafe
COPY docker/agent-package.json package.json
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY mcp/finksafe-mcp.mjs docker/agent-check.mjs scripts/register-claude.sh ./

USER node
# Same flow as on the Mac: set env, then register. No secrets involved.
ENV FINKSAFE_BROKER=gateway:47123 \
    FINKSAFE_MCP_PATH=/opt/finksafe/finksafe-mcp.mjs \
    FINKSAFE_CLAUDE_SCOPE=user
RUN if [ "$INSTALL_CLAUDE" = "1" ]; then sh /opt/finksafe/register-claude.sh; fi
