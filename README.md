# Sygnetra

Sygnetra is a self-hosted web application for managing internal root Certificate Authorities (CAs) and TLS server certificates.

## Features

- Create and import self-signed root CAs; inspect CA validity and issuance status.
- Issue and reissue TLS server certificates, manage templates, and import PEM, DER and password-protected PKCS#12 certificates.
- Export certificates, chains and password-protected PKCS#12 bundles; manage provisioned users with Administrator, Operator and Read-only roles.
- Authenticate using OpenID Connect (OIDC), with server-side authorisation.

Sygnetra is designed for one application instance and filesystem-backed data. It does not support intermediate CA management, shared multi-instance storage, offline signing or HSMs. Traefik terminates external HTTPS. This is an initial public release; review the security and deployment requirements before use.

## Technology and requirements

The backend is Go; the interface uses Go `html/template`, HTMX, Tailwind CSS and DaisyUI. Metadata is stored as JSON files. Docker Engine or Docker Desktop with Docker Compose v2 is required for the recommended workflow.

## Quick start: local development

This Compose setup deliberately runs without authentication for local development only. It publishes the application on loopback at `http://localhost:8080` and stores data in `./data-development`.

```sh
cp .env.development.example .env.development
docker compose --env-file .env.development -f compose.dev.yml up --build
```

Stop with `docker compose -f compose.dev.yml down`. Do not expose this environment through a LAN, proxy or tunnel. See [deployment and test environments](docs/deployment.md) for the authenticated test stack and deployment guidance.

## Deployment overview

Use OIDC and provision the first administrator with `BOOTSTRAP_ADMIN_EMAIL`. Place Sygnetra behind Traefik on an isolated Docker network, let Traefik terminate HTTPS, and do not publish Sygnetra's application port. Configure a persistent volume or bind mount at `DATA_DIR`; back up the complete data directory externally. Do not run concurrent instances against the same directory.

See [deployment and operations](docs/deployment.md) for Compose instructions, configuration and operational details, and [architecture and security](docs/architecture.md) for storage, identity and role behaviour.

Official container images are intended to be published through GitHub Container Registry. See the [release information](docs/RELEASING.md) for maintainer release steps and image details.

## Contributing

Bug reports, focused improvements and documentation corrections are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the Docker-first development and verification workflow.

## Licence

Sygnetra is licensed under the [MIT Licence](LICENSE).
