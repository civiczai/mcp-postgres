# mcp-postgres

Automated multi-architecture (`linux/amd64`, `linux/arm64`) `node:lts-alpine` container image bundled with:
- [`supergateway`](https://www.npmjs.com/package/supergateway)
- [`@modelcontextprotocol/server-postgres`](https://www.npmjs.com/package/@modelcontextprotocol/server-postgres)
- Zero-dependency field-level PII & secret egress masker (`src/masker.mjs`, `src/cli.mjs`)
- AWS RDS global CA bundle (`NODE_EXTRA_CA_CERTS=/etc/ssl/certs/rds-global-bundle.pem`)

## Usage

```bash
docker pull ghcr.io/civiczai/mcp-postgres:latest
```

Pass any PostgreSQL connection string at runtime via environment variables / command arguments (no database credentials or hostnames are baked into the image).

## Field-Level Egress Masking

By default (`PII_MASK_ENABLED=true`), `mcp-server-postgres` runs behind a lightweight stdio JSON-RPC proxy that masks sensitive query outputs before they leave the host:

- **Hard-redacted (`[REDACTED]`)**: `password`, `password_hash`, `secret`, `client_secret`, `api_key`, `access_token`, `refresh_token`, `auth_token`, `private_key`, `authorization`, `token_a/b/c`, `cvv`, `pin`, `salt`, etc.
- **Partially masked**:
  - Emails (`alice.tan@example.com` -> `al***@ex***.com`)
  - Phones (`+60123456789` -> `+60***89`)
  - Personal/driver identifiers (`full_name`, `nric`, `passport`, `card_number`, `address`, `plate_number`, `vin`, `rfid`, `id_tag`, `id_token`, `auth_id`, `emaid`, etc.)
- **Inline credential scrubbing**: redacts `Authorization: Bearer/Basic/Token ...`, `Bearer <tok>`, `Token <tok>`, and `postgresql://user:pass@` inside error/log strings.
- **Operational EV/OCPP/OCPI fields preserved**: `evse_uid`, `location_id`, `connector_id`, `chargePointSid`, `transaction_id`, `session_id`, `cdr_id`, `status`, `error_code`, `reason`, `last_updated`, UUIDs, and timestamps remain untouched.
- **Recursive**: descends into nested JSON/JSONB objects and JSON-encoded string columns (`payload`, `request`, etc.).

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PII_MASK_ENABLED` | `true` | Set to `false` / `0` / `off` / `no` to disable masking |
| `PII_MASK_ALLOW_KEYS` | *(empty)* | Comma-separated exact key names to never mask (case-insensitive) |
| `PII_MASK_EXTRA_SECRET_KEYS` | *(empty)* | Comma-separated extra key names/suffixes to replace with `[REDACTED]` |
| `PII_MASK_EXTRA_PII_KEYS` | *(empty)* | Comma-separated extra key names/suffixes to partially mask |

## Local Tests

```bash
node --test test/masker.test.mjs
```

## Automation

A daily GitHub Actions workflow runs unit tests, checks the upstream `node:lts-alpine` manifest digest alongside the latest `supergateway` / `@modelcontextprotocol/server-postgres` versions and local `Dockerfile`+`src/` hash, and rebuilds/pushes multi-arch images to GHCR when changed.
