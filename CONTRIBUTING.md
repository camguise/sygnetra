# Contributing

Thanks for considering a contribution to Sygnetra. Focused bug fixes, usability improvements and accurate documentation are useful. Please report bugs or suggest enhancements through the repository's GitHub issues, including enough context to reproduce a problem. Do not include credentials, private keys, tokens or other sensitive deployment data.

## Development setup

Use Docker Compose for the development workflow. Docker builds generate the frontend assets, so a host Node.js/npm installation is not needed.

```sh
cp .env.development.example .env.development
docker compose --env-file .env.development -f compose.dev.yml up --build
```

Open <http://localhost:8080>. This is an unauthenticated, loopback-only development environment. Stop it with:

```sh
docker compose -f compose.dev.yml down
```

For a clean, authenticated integration environment, use the separate [test Compose workflow](docs/deployment.md#authenticated-production-style-test). It requires an existing Traefik instance and its external Docker network. The repository's Dockerfile test stage runs `go test ./...`; to run the tests in a clean container build:

```sh
docker build --target test -t sygnetra:test .
```

The Go toolchain is only needed on the host if you choose to run Go commands directly, for example `go test ./...` and `go build ./...`. The module requires Go 1.27 or later; use a current patch release. Format changed Go files with `gofmt`.

## Contribution expectations

- Keep changes focused and follow existing Go, HTML template and HTMX patterns.
- Add or update focused tests for correctness- or security-sensitive behaviour. Do not claim checks passed unless they ran successfully.
- Validate inputs server-side, preserve contextual HTML escaping and enforce permissions on the server.
- Treat certificates, private keys, OIDC credentials, sessions and PKCS#12 passwords as sensitive. Never add real secrets or runtime certificate data to commits.
- Update the relevant documentation when behaviour, configuration, deployment or security expectations change. Verify command names, defaults and examples against the repository.
- Use UK English and the user-facing term “reissue”.

## Pull requests

Describe the problem and the change, note any user-visible or configuration impact, and list the verification commands you ran with their results. Keep the diff focused and mention any known limitations.
