# Repository guidance for coding agents

Sygnetra is a self-hosted Go application for managing internal root certificate authorities and TLS server certificates. It uses server-rendered `html/template`, HTMX, Tailwind/DaisyUI, JSON metadata and filesystem storage. The application is a single instance; do not share its data directory between instances. External HTTPS terminates at Traefik.

## Working in this repository

- Read the relevant maintained documentation before changing behaviour: [README](README.md), [architecture and security](docs/architecture.md), [deployment](docs/deployment.md), and [contribution guide](CONTRIBUTING.md).
- Keep handlers thin and business logic in cohesive internal packages. Prefer the standard library and existing patterns; avoid new dependencies, databases, frontend frameworks and speculative features.
- Preserve stable, shareable resource URLs, direct GET rendering, browser history, server-side input validation and contextual escaping. Use UK English and “reissue” consistently in user-facing text.
- Run `gofmt` on changed Go files. For Go changes, run relevant focused tests and, where suitable, `go test ./...` and `go build ./...`. Report only checks actually run.
- Use the Docker-first workflow in [CONTRIBUTING.md](CONTRIBUTING.md). CSS and HTMX assets are generated during the Docker build; host Node.js is not required.
- Do not commit runtime data, keys, certificates, local environment files, secrets or generated frontend assets.

## Security and data integrity

- OIDC issuer and subject are the durable user identity. Require verified email, a valid OIDC response and a pre-provisioned account; never create accounts automatically during login. Enforce server-side roles and permissions.
- Never log tokens, secrets, session identifiers, private keys or PKCS#12 passwords. Never expose private-key material in ordinary page data or errors.
- Validate imported certificates, CA constraints and key matches before storing. SANs determine DNS/IP identity. A reissue is a new signing operation; default to a new key and retain the resource identifier. Do not retain old certificate/key versions.
- Keep metadata in JSON separate from certificate and key files. Use opaque 128-bit random resource identifiers, validate them before path use, constrain paths to the data directory and preserve safe atomic replacement behaviour.
- Traefik terminates external TLS. Do not publish the application port in a deployment. Trust forwarded headers only when their source is explicitly trusted. Unauthenticated mode is for local development only.

## Documentation maintenance

When implementation, configuration, deployment or security behaviour changes, update the relevant maintained documentation and examples. Verify environment variable names, defaults, paths and Compose commands against the code/configuration. Keep README concise and link to detailed guidance rather than duplicating it.
