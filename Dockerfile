FROM node:lts-alpine
RUN apk add --no-cache curl ca-certificates && \
    curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem -o /etc/ssl/certs/rds-global-bundle.pem && \
    npm install -g supergateway @modelcontextprotocol/server-postgres && \
    npm cache clean --force && \
    mv /usr/local/bin/mcp-server-postgres /usr/local/bin/mcp-server-postgres-raw
COPY src/ /usr/local/lib/mcp-postgres-masker/
RUN chmod +x /usr/local/lib/mcp-postgres-masker/cli.mjs && \
    ln -sf /usr/local/lib/mcp-postgres-masker/cli.mjs /usr/local/bin/mcp-server-postgres
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/rds-global-bundle.pem \
    PII_MASK_ENABLED=true
