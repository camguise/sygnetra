# Deployment and local container environments

Sygnetra is a single application container behind Traefik. Traefik terminates
external HTTPS and routes over a dedicated Docker network. Persist the complete
`/data` directory; it contains metadata and private keys.

## Prerequisites

- Docker Engine or Docker Desktop with Compose v2.
- For the authenticated test environment, an existing Traefik instance joined
'to the external `traefik-proxy` Docker network. Its `websecure` entrypoint
must route `sygnetra.localhost` using a certificate accepted by your browser.
- No hosts-file entry is normally needed: browsers resolve `*.localhost` to
loopback. If yours does not, map `sygnetra.localhost` and `oidc.localhost` to
`127.0.0.1` in your hosts file. Keycloak is fixed to
`http://oidc.localhost:8081`; the alias on the shared Docker network makes
that same issuer reachable from Sygnetra.

## Unauthenticated development

This environment is explicitly for local development only. Compose publishes
only `127.0.0.1:8080`; do not expose it through another proxy or tunnel.

```sh
cp .env.development.example .env.development
docker compose --env-file .env.development -f compose.dev.yml up --build
```

Open <http://localhost:8080>. Stop with `docker compose -f compose.dev.yml down`.
Application data is stored in the ignored `data-development/` directory and
survives container recreation. To reset it, stop Compose and remove that
folder. The container binds its isolated Docker interface because port
publishing requires it; `DEVELOPMENT_MODE=true` is an explicit guard override
used only by this Compose file, and the host port remains loopback-only.

## Authenticated production-style test

Copy the separate test environment file and create the external network if it
does not already exist:

```sh
cp .env.test.example .env.test
docker network inspect traefik-proxy >/dev/null 2>&1 || docker network create traefik-proxy
docker compose --env-file .env.test -f compose.test.yml up --build
```

The application builds from the local source tree by default, runs as the
image's non-root user, and has no host-published application port. Traefik
routes `https://sygnetra.localhost` to port 8080 over the external network.
The network name is configurable through `TRAEFIK_NETWORK`. The Keycloak test
provider is part of this test-only Compose file, is directly available at
<http://oidc.localhost:8081>, and is not included in the Sygnetra image. Its
realm import configures the issuer, confidential client, callback and verified
email claims.

Development-only Keycloak admin credentials are `local-admin` /
`local-only-admin-password`. Sign in to Sygnetra as
`admin@sygnetra.test` / `local-only-admin-password`; this email is provisioned
as the bootstrap administrator by `BOOTSTRAP_ADMIN_EMAIL`. The verified
`unprovisioned@sygnetra.test` user (password `local-only-user-password`) lets
you check that authenticated but unprovisioned identities are rejected. These
values are test fixtures, not secrets suitable for deployment.

Test data is stored in the named volume `sygnetra-test-data` and persists
across container recreation. Stop without deleting data using:

```sh
docker compose --env-file .env.test -f compose.test.yml down
```

Reset the local identity provider and application data with:

```sh
docker compose --env-file .env.test -f compose.test.yml down -v
```

The external Traefik network remains intact. Use `docker compose ... logs`
to inspect operational errors; credentials and tokens are not logged by
Sygnetra.

## Configuration and real deployments

`internal/config` supports `LISTEN_ADDRESS` (default `127.0.0.1:8080`),
`DATA_DIR` (default `./data`), `LOG_LEVEL` (`info`, `debug`, `warn`, or
`error`), and OIDC settings. `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`,
`OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URL` must be supplied together.
`ALLOWED_OIDC_DOMAIN` is optional and empty means no domain restriction;
verified email and a pre-provisioned account remain required. Set
`BOOTSTRAP_ADMIN_EMAIL` to provision the first administrator record.
`DEVELOPMENT_MODE=true` is only for the isolated unauthenticated Compose
environment and is rejected when OIDC is configured.

For a real deployment, change all example OIDC client credentials and
administrator values, use the HTTPS issuer and public HTTPS callback for the
chosen provider, and supply secrets through the deployment platform's
protected environment configuration. Do not commit actual `.env` files.
Keep only Traefik and Sygnetra on the isolated proxy network and do not publish
the Sygnetra port. The test Compose file builds locally; `SYGNETRA_IMAGE` can
be changed to a future registry image, with the `build` section removed or
overridden for that deployment.

## Health and shutdown

The image health check runs `/sygnetra healthcheck`, a small Go command that
requests the application's `/healthz` endpoint. Docker inherits its 30-second
interval, 3-second timeout, 20-second start period and three retries. The
server handles container termination with a bounded graceful shutdown.
