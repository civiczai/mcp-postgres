FROM node:lts-alpine
RUN apk add --no-cache curl ca-certificates && \
    curl -fsSL https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem -o /etc/ssl/certs/rds-global-bundle.pem && \
    npm install -g supergateway @modelcontextprotocol/server-postgres && \
    npm cache clean --force
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/rds-global-bundle.pem
