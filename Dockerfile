FROM node:24-slim AS builder

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
RUN npm run build && chmod +x dist/stdio-entry.js dist/audit-verify.js && npm prune --omit=dev

FROM node:24-slim AS runtime

ENV NODE_ENV=production
WORKDIR /app

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist

RUN mkdir -p /tmp/opsguard-mcp && chown -R node:node /app /tmp/opsguard-mcp
ENV AUDIT_LOG_PATH=/tmp/opsguard-mcp/flight-recorder.jsonl

USER node

ENTRYPOINT ["node", "dist/stdio-entry.js"]
