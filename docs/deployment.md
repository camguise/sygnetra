# Deployment and operations

Sygnetra is designed to run as one container instance with one persistent data directory. Docker Engine or Docker Desktop with Compose v2 is required for the supplied workflows. Do not run multiple instances against the same data.

## Local unauthenticated development

Copy the development environment example and start the development Compose service:

```sh
cp .env.development.example .env.development
docker compose --env-file .env.development -f compose.dev.yml up --build
```

Open <http://localhost:8080>. The host port is bound to `127.0.0.1`; the service enables unauthenticated development mode and persists application data in `./data-development`. Stop it with:

```sh
docker compose -f compose.dev.yml down
```

The local data directory survives container recreation. To reset it, stop Compose and remove `data-development/`. Never expose this configuration through another proxy, a LAN or a tunnel.

## Authenticated production-style test

The test Compose file builds Sygnetra from the local source, starts a development Keycloak identity provider and routes Sygnetra through an existing Traefik instance. Its application port is not published to the host. Traefik must use the external Docker network named `traefik-proxy` by default and have a `websecure` entrypoint and a browser-trusted certificate for `sygnetra.localhost`.

```sh
cp .env.test.example .env.test
docker network inspect traefik-proxy >/dev/null 2>&1 || docker network create traefik-proxy
docker compose --env-file .env.test -f compose.test.yml up --build
```

Open <https://sygnetra.localhost>. Keycloak is available at <http://oidc.localhost:8081>. The test identity provider uses fixture credentials defined in `compose.test.yml` and its imported realm; these are local test values and must never be used in a real deployment. `admin@sygnetra.test` is provisioned by the example `BOOTSTRAP_ADMIN_EMAIL`. The verified `unprovisioned@sygnetra.test` fixture is intended to demonstrate that sign-in alone does not create an account.

Test data persists in the named volume `sygnetra-test-data`. Stop without deleting it:

```sh
docker compose --env-file .env.test -f compose.test.yml down
```

Reset application and identity-provider state:

```sh
docker compose --env-file .env.test -f compose.test.yml down -v
```

The external Traefik network is not removed by this command. Use `docker compose --env-file .env.test -f compose.test.yml logs` to inspect container logs.

## Real deployment

Configure an OIDC provider, provision at least one administrator, and use HTTPS issuer and callback URLs. Set secrets through the deployment platform's protected environment configuration. Put Sygnetra and Traefik on a dedicated external Docker network, let Traefik terminate HTTPS, and do not publish Sygnetra's port. Mount durable storage at `DATA_DIR` (the image default is `/data`). Back up the entire data directory, including JSON metadata and certificate/key subdirectories, as one consistent set. Protect backups as private keys are present. Restore the whole data directory together; do not edit resource files independently. No built-in backup manager is provided.

The repository Compose files are development and integration examples, not a production Compose template. `compose.test.yml` includes a test-only Keycloak service and fixture settings. A real deployment should provide its own OIDC configuration and identity provider. The test Compose `SYGNETRA_IMAGE` variable defaults to a locally built image; it is not a published registry reference.

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `LISTEN_ADDRESS` | `127.0.0.1:8080` | HTTP listen address. Without OIDC, non-loopback listening is rejected except in explicit development mode. |
| `DATA_DIR` | `./data` | Persistent application data directory; the container image sets this to `/data`. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` (also accepts `warning`) or `error`. |
| `OIDC_ISSUER_URL` | unset | OIDC provider issuer URL. |
| `OIDC_CLIENT_ID` | unset | OIDC client identifier. |
| `OIDC_CLIENT_SECRET` | unset | OIDC client secret. |
| `OIDC_REDIRECT_URL` | unset | Callback URL ending in `/auth/callback`; HTTPS is required except for loopback development. |
| `ALLOWED_OIDC_DOMAIN` | unset/empty | Optional exact email-domain restriction. Empty skips this restriction, but verified email and a provisioned account remain required. |
| `BOOTSTRAP_ADMIN_EMAIL` | unset | Create the initial Administrator account record for this email. It does not create credentials or bypass OIDC. |
| `DEVELOPMENT_MODE` | unset | Explicitly permits non-loopback unauthenticated listening for the isolated development Compose service. Do not enable when OIDC is configured. |

The four OIDC variables (`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URL`) must be configured together or omitted together.

The following variables are used by the repository Compose files rather than read as application settings: `DEV_PORT` selects the development host port; `APP_HOST` sets the test router host; `TRAEFIK_NETWORK` selects the external test network; `SYGNETRA_IMAGE` selects the test image name; and `KEYCLOAK_IMAGE` selects the test identity-provider image. Their defaults are in `.env.development.example` and `.env.test.example`.

Application settings, including CA expiry warning and critical thresholds, are stored in JSON under `DATA_DIR/config/`; the default thresholds are 90 and 30 days. The container image runs as a non-root user and has a Docker health check that invokes `/sygnetra healthcheck`, which checks `/healthz`. The Docker health check interval is 30 seconds, timeout 3 seconds, start period 20 seconds and retry count 3.
