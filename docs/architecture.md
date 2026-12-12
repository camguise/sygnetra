# Architecture and security

## Application design

Sygnetra is a single-instance Go web application. It renders HTML with Go `html/template`, uses HTMX for targeted interactions and Tailwind CSS/DaisyUI for styling. The Docker build compiles the frontend assets and Go binary into a small non-root runtime image. The application exposes `/healthz` and supports graceful shutdown.

Persistent records use JSON metadata alongside certificate and private-key files in `DATA_DIR`; there is no database. CA, certificate, template and user identifiers use distinct prefixes and 128 bits of cryptographically random data. Do not share a data directory between running instances. Back up the complete data directory externally.

## Certificate capabilities and limits

The application manages self-signed root CAs and TLS server certificates. It supports CA and certificate PEM/DER imports, optional matching PEM keys, PKCS#12 certificate import/export, template defaults, CA validity tracking, certificate search and reissue. Imported certificates are validated and associated only with a CA whose signature verifies. Reissue creates a new signed certificate, defaults to generating a new key, and preserves the certificate resource identifier. A replacement is not stored until generated and validated.

Certificate identity is derived from DNS/IP Subject Alternative Names (SANs). Issued certificates are for server authentication, and their expiry cannot exceed their issuing CA's expiry. CA validity status is independent from operational conditions; the default warning and critical thresholds are 90 and 30 days. Intermediate CA management, CRLs, OCSP, offline signing and HSM support are not implemented.

## Authentication and roles

OIDC login requires a verified email and a pre-provisioned user. The durable identity binding is the OIDC issuer plus subject. Email-domain checking is applied only when `ALLOWED_OIDC_DOMAIN` is non-empty. The first administrator record can be bootstrapped with `BOOTSTRAP_ADMIN_EMAIL`; this provisions an account but does not bypass OIDC login.

Built-in roles are:

- **Administrator:** user and application settings management, CA and template management, certificate operations.
- **Operator:** certificate operations; read access to CAs and templates.
- **Read-only:** read access to dashboards, CA, certificate and template information.

Permissions are enforced server-side. User administration prevents disabling or removing the last enabled administrator. There is no local password authentication or automatic account creation at sign-in.

## Security boundaries

Use OIDC for every non-development deployment. Unauthenticated mode is restricted to loopback unless the explicit development Compose configuration sets `DEVELOPMENT_MODE=true`; that configuration only publishes the port on host loopback. Traefik should be the only ingress to a real deployment, terminate external TLS, and share an isolated network with Sygnetra. The application port must not be published to the host.

The current application does not read `X-Forwarded-*` headers or provide trusted-proxy configuration. Configure the public OIDC callback URL explicitly in `OIDC_REDIRECT_URL`; do not rely on forwarded headers to establish request scheme or host. This is a deployment consideration if proxy-aware request handling is added later.

Private keys are stored separately with restrictive filesystem permissions. PKCS#12 export requires a password, which is used for the request only. The application does not log private keys, OIDC secrets, tokens, session identifiers or bundle passwords. Secure the host and persistent data directory accordingly.
