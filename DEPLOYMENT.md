# Deployment and operations

Sygnetra is intended to run as one container behind Traefik. Traefik
terminates HTTPS; keep both containers on a dedicated Docker network and
do not publish Sygnetra's port to the host.

Build the image and create the network and persistent volume:

```sh
docker build -t sygnetra:local .
docker network create sygnetra-proxy
docker volume create sygnetra-data
```

Attach Traefik to `sygnetra-proxy`, then start Sygnetra on that network.
Configure the OIDC values from your Google Workspace OAuth client and use
the public HTTPS callback URL:

```sh
docker run -d --name sygnetra \
  --network sygnetra-proxy \
  --mount source=sygnetra-data,target=/data \
  -e LISTEN_ADDRESS=0.0.0.0:8080 \
  -e OIDC_ISSUER_URL=https://accounts.google.com \
  -e OIDC_CLIENT_ID=... \
  -e OIDC_CLIENT_SECRET=... \
  -e OIDC_REDIRECT_URL=https://sygnetra.example/auth/callback \
  -e BOOTSTRAP_ADMIN_EMAIL=admin@example.com \
  sygnetra:local
```

Configure Traefik to route to the `sygnetra` container on port `8080`.
Only Traefik and Sygnetra should join this proxy network. Sygnetra does
not consume forwarded headers; its public callback URL comes from
`OIDC_REDIRECT_URL`.

Keep the complete `/data` volume persistent across container replacements.
Back up that volume securely outside the application; it contains
metadata and private keys. Protect OIDC configuration as secrets and
restrict access to Docker and the persistent volume. The health endpoint
is `GET /healthz` and returns only `ok`.

For local development without OIDC, keep the listener on loopback. Do
not expose unauthenticated mode to a network.
