# mcp-postgres

Automated multi-architecture (`linux/amd64`, `linux/arm64`) `node:lts-alpine` container image bundled with:
- [`supergateway`](https://www.npmjs.com/package/supergateway)
- [`@modelcontextprotocol/server-postgres`](https://www.npmjs.com/package/@modelcontextprotocol/server-postgres)
- AWS RDS global CA bundle (`NODE_EXTRA_CA_CERTS=/etc/ssl/certs/rds-global-bundle.pem`)

## Usage

```bash
docker pull ghcr.io/civiczai/mcp-postgres:latest
```

Pass any PostgreSQL connection string at runtime via environment variables / command arguments (no database credentials or hostnames are baked into the image).

## Automation

A daily GitHub Actions workflow checks the upstream `node:lts-alpine` manifest digest alongside the latest `supergateway` and `@modelcontextprotocol/server-postgres` versions, rebuilding and pushing to GHCR only when a new composite version tag is detected.
