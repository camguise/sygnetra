# Sygnetra --- Implementation Tasks

Repository: https://github.com/camguise/sygnetra\
Go module: `github.com/camguise/sygnetra`

This checklist follows the implementation order agreed in `PROJECT.md`.
Keep tasks small. Mark an item complete only after implementation and
relevant verification.

## Phase 1 --- Application foundation

-   [x] Initialise Go module as `github.com/camguise/sygnetra`.
-   [x] Establish a simple, idiomatic Go project structure.
-   [x] Add HTTP server and routing.
-   [x] Add Go `html/template` rendering.
-   [x] Add HTMX.
-   [x] Implement stable, directly addressable URLs for pages and
    resource detail views.
-   [x] Ensure navigation updates browser URL/history and Back/Forward
    work (normal links and/or HTMX history support).
-   [x] Ensure direct requests, refreshes and HTMX history-cache misses
    render/fall back to complete pages.
-   [x] Add Tailwind CSS and DaisyUI build/integration.
-   [x] Create responsive application layout and navigation.
-   [x] Add Dashboard, Certificate Authorities, Certificates and
    Administration navigation placeholders.
-   [x] Add environment-based configuration for listen address, port,
    data directory and log level.
-   [x] Bind to `127.0.0.1` by default.
-   [x] Make unauthenticated operation explicitly development-only.
-   [x] Add structured logging.
-   [x] Add JSON metadata read/write primitives with safe and atomic
    writes.
-   [x] Add data-directory initialisation and restrictive filesystem
    permissions.
-   [x] Implement the shared 128-bit random Base64URL resource-ID
    generator and validator using `crypto/rand` and
    `base64.RawURLEncoding`.
-   [x] Apply the `ca_`, `cert_`, `tpl_` and `user_` prefixes to
    CA, server-certificate, template and user IDs.
-   [x] Check identifier collisions and validate IDs before filesystem
    path construction or resource lookup.
-   [x] Add health endpoint without sensitive information.
-   [x] Add graceful HTTP server shutdown.
-   [x] Add Dockerfile and basic container build.
-   [x] Document required persistent data mount in deployment
    configuration when deployment files are introduced.
-   [x] Verify unauthenticated service is not configured for production
    exposure.

## Phase 2 --- Certificate Authority

-   [x] Define CA metadata model and storage format.
-   [x] Implement CA listing and detail views.
-   [x] Implement CA creation form and validation.
-   [x] Generate RSA 4096-bit root CA by default.
-   [x] Support ECDSA P-384 CA generation.
-   [x] Set CA basic constraints, path length and key usage correctly.
-   [x] Implement CA certificate and private-key storage.
-   [x] Implement CA import for PEM and DER certificates.
-   [x] Implement optional private-key import (PKCS#8 and traditional
    RSA PEM as applicable).
-   [x] Support combined PEM CA import.
-   [x] Validate CA constraints, self-signature, validity and
    key/certificate match.
-   [x] Support imported CA without private key.
-   [x] Implement friendly-name editing.
-   [x] Implement issuance enable/disable.
-   [x] Persist expiry settings in `config/settings.json`, defaulting to
    90-day warning and 30-day critical thresholds, and validate them at
    startup.
-   [x] Calculate and display one mutually exclusive validity status
    (Active, Expiring soon, Critical expiry or Expired), using 90-day
    warning and 30-day critical defaults with configurable thresholds.
-   [x] Display Missing private key, Issuance disabled and Invalid as
    independent conditions; keep issuance eligibility separate and do
    not invent validity status when validity cannot be determined.
-   [x] Display certificates associated with each CA (once certificate
    records exist).
-   [x] Implement CA public-certificate download.
-   [x] Implement CA deletion blocked when associated certificates
    exist.
-   [x] Add focused CA generation/import/validation tests.
    Include focused coverage for mutually exclusive validity boundaries,
    independent operational conditions and issuance eligibility.
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate loading, empty, success and error states.
-   [x] Verify responsive layouts and primary user workflows.

## Phase 3 --- Certificate management

### Templates required for issuance

-   [x] Define certificate-template JSON model.
-   [x] Implement create, view, edit, duplicate and delete template
    operations.
-   [x] Support one default template.
-   [x] Add initial template/first-run setup.
-   [x] Support subject defaults, algorithm, key parameters and
    validity.
-   [x] Keep templates independent of CAs.
-   [x] Ensure template changes do not modify existing certificates.

### Issue certificates

-   [x] Define server-certificate metadata model.
-   [x] Implement certificate listing and detail views.
-   [x] Implement Common Name and DNS/IP SAN input.
-   [x] Support wildcard DNS SANs.
-   [x] Apply editable template defaults.
-   [x] Select an eligible issuing CA.
-   [x] Generate RSA or ECDSA server key according to selected settings.
-   [x] Sign server certificates with correct CA:FALSE, serverAuth and
    Key Usage extensions.
-   [x] Enforce certificate validity not exceeding CA expiry.
-   [x] Store certificate, private key and metadata safely.
-   [x] Provide certificate, key and combined PEM downloads.

### Import certificates

-   [x] Import PEM and DER server certificates.
-   [x] Import optional PEM private keys.
-   [x] Implement password-protected PKCS#12 import.
-   [x] Validate certificate/private-key match.
-   [x] Associate imported certificate with the correct CA.
-   [x] Allow CA import within the certificate-import workflow when the
    CA is not already present.
-   [x] Validate issuer/signature relationship; do not silently select
    an unrelated CA.
-   [x] Preserve available issuer/chain information without implementing
    intermediate CA management.
-   [x] Distinguish valid but inspection-only imports from certificates
    suitable for server TLS based on SAN and explicit serverAuth EKU.
-   [x] Reject ambiguous certificate/key uploads and validate imported
    certificate chains and selected CA issuer identity/signature.
-   [x] Restrict private-key, combined PEM and PKCS#12 downloads for
    inspection-only certificates while retaining public certificate and
    chain downloads.
-   [x] Allow expired certificates to be imported for inspection, with
    clear status.

### Reissue certificates

-   [x] Pre-populate reissue form from existing certificate.
-   [x] Allow SAN and subject edits.
-   [x] Allow a different template.
-   [x] Allow a different eligible issuing CA.
-   [x] Generate a new private key by default.
-   [x] Offer optional reuse of the existing private key.
-   [x] Fully generate and validate replacement before touching existing
    files.
-   [x] Replace existing certificate/key safely and atomically where
    practical.
-   [x] Update CA association and metadata.
-   [x] Do not retain historical versions.
-   [x] Test failed reissue paths to ensure existing certificate/key
    remain consistent.
-   [x] Validate issuer association and certificate/key consistency during
    interrupted replacement recovery, including keyless replacements.

### Export, delete and search

-   [x] Implement password-protected PKCS#12 export.
-   [x] Include appropriate issuing CA certificate in PKCS#12 export.
-   [x] Never log or persist PKCS#12 passwords.
-   [x] Add search by Common Name and SAN.
-   [x] Add filter by CA and certificate status.
-   [x] Implement certificate deletion with explicit confirmation.
-   [x] Delete associated private key when deleting certificate.
-   [x] Add focused signing, SAN, import, PKCS#12, reissue and
    key-replacement tests.

### UI/UX
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate loading, empty, success and error states.
-   [x] Verify primary workflows with focused HTTP integration tests.
-   [x] Visually verify responsive layouts in a browser.

## Phase 4 --- Administration

-   [x] Implement application settings UI using the existing JSON model and persistence.
-   [x] Validate expiry thresholds from 1 to 3650 days and require critical <= warning.
-   [x] Implement default certificate-template persistence (completed in Phase 3); Phase 4 still adds its administration UI.
-   [x] Add administration UI for settings and default template selection.
-   [x] Review template management failure handling, last-template protection, and default consistency.
-   [x] Define persistent user metadata and JSON filesystem storage.
-   [x] Bootstrap one unbound Administrator from `BOOTSTRAP_ADMIN_EMAIL` when configured.
-   [x] Implement user list, detail, pre-provision, role/status management, and deletion UI.
-   [x] Define Administrator, Operator, and Read-only roles for user records.
-   [x] Enforce case-insensitive email uniqueness and last enabled Administrator protection in the user service.
-   [x] Preserve identity bindings when deleting bound users.
-   [x] Ensure deployment configuration remains environment-based.
-   [x] Do not add APP_NAME.
-   [x] Verify settings persist across container restarts.
-   [x] Add focused settings, template, user, bootstrap, and administrator-protection tests.
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate empty, success and error states.
-   [x] Verify responsive layouts and primary user workflows.

## Phase 5 --- Authentication

-   [x] Add OIDC configuration through environment variables only.
-   [x] Configure Google Workspace as initial OIDC provider.
-   [x] Add optional `ALLOWED_OIDC_DOMAIN` restriction; skip the
    domain check entirely when unset or empty.
-   [x] Implement Authorization Code Flow with PKCE.
-   [x] Validate state, nonce, issuer, audience, signature and token
    times.
-   [x] Validate redirect URI.
-   [x] Require verified email for initial account binding.
-   [x] Implement secure session cookies and session expiry.
-   [x] Implement login and logout.
-   [x] Add CSRF protection for state-changing requests.
-   [x] Remove development-only unauthenticated access for production
    mode.
-   [x] Ensure secrets and tokens are never logged.
-   [x] Add focused OIDC configuration, token-claim and authorization validation tests.
-   [x] Add full HTTP OIDC integration coverage with a test-only local provider for discovery, authorization, PKCE token exchange, JWKS signature verification, identity binding, and provider/token rejection cases.
-   [x] Verify failed OIDC attempts do not bind users or establish sessions.
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate loading, empty, success and error states.
-   [ ] Verify responsive layouts and primary user workflows.

## Phase 6 --- Authorisation

-   [x] Bind verified first-login identity using OIDC issuer and subject to Phase 4 user records.
-   [x] Use issuer plus subject for all subsequent user identification.
-   [x] Fail closed on duplicate email, identity-binding conflict or
    invalid domain.
-   [x] Enforce Phase 4 user role and enabled status during authorization.
-   [x] Enforce permissions server-side for every protected operation.
-   [x] Protect private-key downloads and exports by role.
-   [x] Reuse Phase 4 service safeguards against removal or disabling of the last enabled administrator.
-   [x] Add focused identity-binding and RBAC tests.
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate loading, empty, success and error states.
-   [ ] Verify responsive layouts and primary user workflows.

## Phase 7 --- Hardening

-   [x] Review filesystem permissions and path handling.
-   [x] Review atomic metadata and certificate/key replacement.
-   [x] Review private-key and PKCS#12 password handling.
-   [x] Review OIDC and session security.
-   [x] Review CSRF and server-side permission enforcement.
-   [x] Review trusted proxy and forwarded-header configuration.
-   [x] Verify Docker networking does not expose the application port
    directly.
-   [x] Verify health endpoint reveals no sensitive data.
-   [x] Run formatting, build, lint and relevant targeted tests.
-   [x] Perform manual end-to-end checks of core CA and certificate
    workflows.
-   [x] Add concise deployment and operational instructions.
-   [x] Review deferred features to ensure none were implemented
    accidentally.
-   [x] Implement polished, consistent UI using the established
      application design and DaisyUI components.
-   [x] Implement appropriate loading, empty, success and error states.
-   [x] Verify responsive layouts and primary user workflows.

## Deferred --- do not implement in the initial release

-   [ ] SSH CA management.
-   [ ] Intermediate CA creation or management.
-   [ ] Offline CA signing.
-   [ ] HSM integration.
-   [ ] External signing services.
-   [ ] CRL generation or management.
-   [ ] OCSP.
-   [ ] Automated certificate renewal.
-   [ ] Automatic deployment to servers.
-   [ ] Email notifications.
-   [ ] Custom RBAC roles.
-   [ ] Multi-instance/shared-storage operation.
-   [ ] Application-managed backups.
-   [ ] Advanced audit logging.
-   [ ] Client certificates.
-   [ ] Additional OIDC providers.

## Docker environments and container verification

-   [x] Add localhost-only development Compose environment and example env.
-   [x] Add authenticated production-style Compose configuration with
    external Traefik network, persistent storage and local build.
-   [x] Add local Keycloak OIDC realm, verified provisioned/unprovisioned
    users, and test-only credentials.
-   [x] Add image-native Docker health check without runtime utilities.
-   [x] Document configuration, persistence, local hostnames and operations.
-   [x] Build and exercise both Compose environments; verify health,
    non-root operation, persistence, restart, shutdown and Traefik-routed
    OIDC login, protected access, logout and unprovisioned-user rejection.
-   [ ] Verify interactive browser login/logout with a locally trusted TLS
    certificate; the temporary Traefik used its default self-signed cert.
