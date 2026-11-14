# Sygnetra --- Project Specification

**Repository:** https://github.com/camguise/sygnetra\
**Go module:** `github.com/camguise/sygnetra`\
**Status:** Initial-release specification\
**Primary goal:** A self-hosted application for managing internal root
Certificate Authorities (CAs) and TLS server certificates.

## 1. Product goals

Sygnetra manages multiple independent self-signed root CAs and the TLS
server certificates issued by or imported under those CAs. It must
support migration from an existing internal PKI, including importing
existing CAs, server certificates and private keys.

The initial release prioritises straightforward certificate workflows
over advanced PKI features. CA private keys are accessible to the
application. Offline signing, external signing services and HSM support
are explicitly deferred.

### Initial-release principles

-   Keep the application simple and self-hosted.
-   Use filesystem storage; do not introduce a database.
-   Support multiple independent root CAs.
-   Support certificate import and migration.
-   Use the term **Reissue** in the UI. Reissue is a complete new
    certificate issuance using editable, pre-populated values from the
    existing certificate.
-   Permit reissuance using a different CA.
-   Use certificate templates as editable defaults.
-   Defer authentication and authorisation until after the core
    certificate workflows, but design the application so they can be
    added without architectural rework.
-   Do not add features that are not in this specification without
    approval.

## 2. Technology and deployment

  Area                    Decision
  ----------------------- -----------------------------------
  Backend                 Go
  HTML rendering          Go `html/template`
  Frontend interactions   HTMX
  UI components           DaisyUI
  Styling                 Tailwind CSS
  Persistence             Filesystem
  Structured metadata     JSON files
  Database                None
  Authentication          OIDC, Google Workspace initially
  Deployment              Single Docker container instance
  Reverse proxy           Traefik
  TLS termination         Traefik terminates external HTTPS

The Go module is `github.com/camguise/sygnetra`.

### Deployment model

-   Run one Sygnetra application instance.
-   Persist the application data directory using one Docker volume or
    bind mount.
-   Do not support concurrent multi-instance access to the same data
    directory.
-   Traefik terminates HTTPS. Sygnetra does not manage its own
    externally served TLS certificate.
-   Sygnetra is reachable through an isolated Docker network shared with
    Traefik.
-   Do not publish the Sygnetra application port directly to the host in
    the intended deployment.
-   HTTP between Traefik and Sygnetra is acceptable initially when both
    run on the same host and use an appropriately isolated Docker
    network. Backend TLS may be added later.
-   Trust forwarded headers only from explicitly trusted proxy addresses
    or configuration. Never trust arbitrary client-supplied forwarded
    headers.
-   Provide a health-check endpoint and graceful shutdown.

### Development-only unauthenticated operation

Phases 1--4 are implemented before authentication and authorisation.
During those phases:

-   Unauthenticated operation is strictly for local development.
-   Bind to loopback (`127.0.0.1`) by default.
-   Do not expose the unauthenticated application to a LAN, public
    network, Cloudflare Tunnel or production deployment.
-   Make the development-only status clear in configuration and logs.
-   Before production use, authentication and authorisation must be
    implemented and enabled. Do not provide a production mode that
    silently bypasses them.

## 3. Application structure and navigation

The initial interface has four main areas:

1.  Dashboard
2.  Certificate Authorities
3.  Certificates
4.  Administration

Use server-rendered HTML and HTMX for partial updates. Avoid introducing
a client-side JavaScript framework.

### URL routing and browser history

Navigating the application must update the browser URL and history; this
is an explicit requirement, not an assumed HTMX default.

-   Give every navigable page and resource detail view a stable,
    meaningful URL (for example, `/cas/<ca-id>` and
    `/certificates/<certificate-id>`).
-   Resource detail and information views must have unique, shareable
    URLs.
-   A direct browser request to any such URL must render the correct
    complete page, not require the user to navigate from the dashboard
    first.
-   Use normal links and/or HTMX history support (`hx-boost`,
    `hx-push-url` or equivalent) so navigation updates the address bar
    and browser history.
-   Browser Back and Forward must work correctly.
-   Refreshing a detail URL must continue to show that resource.
-   HTMX-enhanced navigation must gracefully fall back to a full-page
    response, including when a history-cache entry is unavailable.
-   Do not use URL fragments as a substitute for resource routes.

The interface should be responsive, consistent and use DaisyUI
components. Keep interactions understandable and avoid unnecessary
visual complexity.

### Visual design and user experience

UI quality is part of feature completion. A feature is not complete
merely because its backend works; its user-facing workflows must also
be clear, consistent and usable.

Use the Phase 1 interface as the initial visual baseline. New pages and
features must feel like part of the same application and follow its
established layout, typography, spacing, colours, component sizing and
interaction patterns. When improving existing pages, preserve the
established visual direction unless there is a clear usability reason
to change it.

Use DaisyUI components and Tailwind utilities deliberately:

-   Prefer suitable DaisyUI components over custom implementations of
    common interface elements.
-   Use cards and clearly structured sections to group related
    information, not as decoration around every element.
-   Use tables for comparable resource data and provide sensible
    alignment, spacing and responsive behaviour.
-   Use consistent badges for resource statuses and alerts for
    important contextual messages.
-   Use appropriate buttons, dropdowns, tabs, modals and form controls
    with consistent sizing and visual importance.
-   Establish a clear hierarchy between page titles, descriptions,
    section headings, primary actions and supporting information.
-   Use whitespace and alignment to make pages easy to scan. Avoid
    cramped layouts, excessive nesting, unnecessary borders and
    visual clutter.
-   Use colour purposefully and consistently. Do not rely on colour
    alone to communicate status or meaning.

Forms and workflows:

-   Give forms a clear title and, where useful, a short explanation of
    what the operation will do.
-   Group related fields into logical sections and use a sensible
    order that follows the user's workflow.
-   Provide visible labels, concise help text where it adds value,
    appropriate input types and clear required/optional indicators.
-   Keep advanced or infrequently changed options from overwhelming
    the primary workflow; use progressive disclosure where appropriate.
-   Show validation errors next to the relevant fields and preserve
    valid user input when a submission fails.
-   Make primary, secondary and destructive actions visually distinct.
-   Require clear confirmation for destructive or difficult-to-reverse
    actions.

Every relevant page or interaction must account for its state:

-   Provide useful empty states with a clear explanation and an
    appropriate next action where possible.
-   Provide clear success, warning and error feedback.
-   Show loading or in-progress feedback for operations that take time.
-   Prevent accidental duplicate submissions where appropriate.
-   Make disabled or unavailable actions understandable rather than
    silently omitting necessary context.

Responsive design and accessibility:

-   Ensure pages and workflows remain usable on desktop, tablet and
    narrow screens.
-   Do not rely on hover as the only way to discover or operate a
    control.
-   Use semantic HTML, associated form labels, keyboard-accessible
    controls, visible focus states and sufficient contrast.
-   Ensure dialogs and interactive controls can be operated using a
    keyboard.
-   Preserve the security properties of Go `html/template`; do not
    bypass contextual HTML escaping for presentation convenience.

### Reusable UI components and patterns

Build a small, consistent set of reusable server-rendered UI components
using Go `html/template` partials and the existing DaisyUI/Tailwind
stack. Reuse should reduce duplication and keep behaviour and styling
consistent across features.

Establish or reuse shared patterns for the following where they are
needed by more than one page or workflow:

-   Application shell and page layout, including navigation and
    responsive content containers.
-   Page headers with title, optional description, breadcrumbs where
    useful, and primary page actions.
-   Section headings and content groupings.
-   Resource tables and consistent table actions.
-   Status badges and status summaries, including consistent visual
    treatment for CA and certificate validity and operational states.
-   Form fields, field groups, help text and validation messages.
-   Alerts and operation feedback for success, warning and errors.
-   Empty states.
-   Confirmation dialogs for destructive actions.
-   Loading indicators and HTMX request feedback.
-   Search, filter and pagination controls when required by resource
    listings.

Implement these as reusable template partials, template functions or
small shared UI patterns appropriate to the existing Go architecture.
Keep component interfaces simple and pass the data they need explicitly.
Use DaisyUI components and shared Tailwind classes rather than copying
large blocks of markup and styling between pages.

Do not build an elaborate component framework or create abstractions
for one-off elements. Extract a shared component when it is already
reused or when a clearly recurring pattern is being introduced. Improve
an existing shared component when a common pattern needs to change,
rather than creating a competing variant without a clear reason.

Reusable components must support the application's server-rendered
and HTMX interaction model. Keep URLs, browser history, form semantics,
validation and server-side security behaviour correct when content is
updated dynamically.

### UI implementation and completion standard

For every phase that adds or changes user-facing functionality:

-   Inspect existing pages and shared components before designing new
    screens.
-   Include the UI, interaction states and responsive behaviour in the
    implementation plan; do not treat visual polish as optional
    follow-up work.
-   Reuse the established visual design and shared components.
-   Implement the complete user workflow, including empty, loading,
    validation, success and error states as applicable.
-   Review the changed pages alongside existing pages for consistency.
-   Verify the primary workflows, keyboard usability and responsive
    layouts as appropriate.
-   Do not consider a feature complete if its interface is functional
    but confusing, inconsistent or materially less usable than the
    rest of the application.

### Resource identifiers

Every persistent resource type that can have multiple instances must
use an opaque, immutable application identifier. This includes CAs,
server certificates and certificate templates, and applies to future
resource types such as SSH CAs and SSH certificates.

Use the following identifier format:

-   Generate 16 bytes (128 bits) using Go's `crypto/rand`.
-   Encode the bytes using unpadded Base64URL encoding
    (`base64.RawURLEncoding`).
-   The encoded random component is exactly 22 characters and uses
    only URL-safe characters.
-   Prefix the random component with a short, fixed resource-type
    prefix and an underscore.

Initial prefixes:

| Resource type | Prefix | Example format |
|---|---|---|
| Certificate Authority | `ca_` | `ca_<22-character-random-value>` |
| Server certificate | `cert_` | `cert_<22-character-random-value>` |
| Certificate template | `tpl_` | `tpl_<22-character-random-value>` |
| User account | `user_` | `user_<22-character-random-value>` |

Future resource types must define their own short, consistent prefix
(for example, `sshca_` or `sshcert_`) while retaining the same
128-bit random component and encoding rules. Do not introduce a
different identifier scheme for new resource types without approval.

Identifier requirements:

-   Generate identifiers server-side using a cryptographically secure
    random source. Do not use timestamps, counters, names, certificate
    attributes or other predictable values as identifier material.
-   Treat identifiers as opaque, immutable values. Do not derive them
    from friendly names, Common Names, SANs, subjects or other
    user-supplied or certificate data.
-   Check for an existing identifier before creating the resource and
    retry generation if a collision is detected.
-   Validate the expected resource prefix, exact random-component
    length, allowed Base64URL alphabet and canonical encoding when
    accepting an identifier from a URL or other external input.
-   Never use an unvalidated identifier directly in a filesystem path.
-   Use identifiers for resource URLs, metadata references and
    filesystem storage locations. Keep user-facing names and
    certificate details as separate, editable metadata.
-   Renaming a resource or changing its certificate attributes must not
    change its identifier.
-   Reissuing a server certificate must retain its existing resource
    identifier, even when its certificate, key or issuing CA changes.
-   Duplicating a template creates a new resource and therefore a new
    identifier. Editing a template retains its identifier.
-   Deleting and recreating a resource must generate a new identifier.

The identifier prefix identifies the resource type; the random
component provides 128 bits of entropy. These are application resource
identifiers, not cryptographic certificate serial numbers or user
identities.

## 4. Certificate Authority management

Sygnetra supports multiple independent self-signed root CAs.
Intermediate CA management is not part of the initial release.

### 4.1 Create a CA

Allow an administrator/operator workflow (during the unauthenticated
development phases, the local developer) to create a CA with:

-   Friendly name (required; application metadata only).
-   Common Name (required).
-   Organisation.
-   Organisational Unit.
-   Country.
-   State or Province.
-   Locality.
-   Validity period.
-   Key algorithm and parameters.

Defaults:

-   RSA 4096-bit.
-   3,650 days validity.
-   ECDSA P-384 is also supported as an alternative.

New root CA certificates must include appropriate CA extensions:

-   Basic Constraints: critical `CA:TRUE`.
-   `pathLenConstraint:0`.
-   Key Usage appropriate for a root CA, including `keyCertSign` and
    `cRLSign`.

Including `cRLSign` does not require CRL generation or management in the
initial release.

The CA subject is independent of certificate-template subject defaults.

### 4.2 Import a CA

Support importing:

-   PEM certificates.
-   DER certificates.
-   PEM-encoded private keys, including PKCS#8 and traditional RSA
    formats.
-   A combined PEM file containing certificate and private key.

The private key is optional. A CA imported without its private key can
be inspected and associated with certificates, but cannot issue
certificates.

Validate:

-   The certificate parses successfully.
-   It has `CA:TRUE`.
-   It is self-signed and its signature verifies.
-   Validity dates and expiry.
-   Supported public-key algorithm and parameters.
-   If a private key is provided, it parses and matches the CA
    certificate.

Allow the user to supply a friendly name. Do not assume the certificate
Common Name is a unique application identifier.

### 4.3 CA management

Provide:

-   CA list and detail views.
-   Certificate subject, issuer, validity and public-key details.
-   Associated server-certificate count and listing.
-   Download of the CA public certificate.
-   Secure private-key download for authorised roles once RBAC exists.
-   Editing the friendly name.
-   Enabling/disabling certificate issuance.
-   Deleting a CA.

A CA's issuance-enabled setting is separate from its certificate
validity and private-key availability. A user can manually disable or
re-enable issuance without deleting the CA.

A CA cannot issue certificates if it is expired, has no usable private
key, is invalid, or has issuance disabled. An expiring-but-not-expired
CA remains usable unless manually disabled.

### 4.4 CA status

Show exactly one determinable certificate validity status:

-   **Active**: more than the warning threshold remains before `NotAfter`.
-   **Expiring soon**: within the warning threshold, but outside the
    critical threshold.
-   **Critical expiry**: within the critical threshold, but not expired.
-   **Expired**: the certificate's `NotAfter` time has passed.

Use defaults of 90 days for the warning threshold and 30 days for the
critical threshold. The thresholds are configurable application
settings and must not be hard-coded into business logic. The four
validity statuses are mutually exclusive. If the certificate is invalid
so its validity cannot be reliably determined, show **Invalid** without
assigning a validity status.

Show these additional operational conditions independently of validity
status: **Missing private key**, **Issuance disabled**, and **Invalid**.
They may appear alongside a determinable validity status and must not
suppress it. Issuance eligibility is a separate calculation: issuance
requires a valid certificate, a usable matching private key, an
unexpired certificate, and issuance not manually disabled. Expiring
soon or critical expiry alone does not prevent issuance.

### 4.5 CA deletion

Block CA deletion while any server certificate is associated with it.
Deleting a CA must never implicitly delete associated server
certificates or their keys.

## 5. Certificate templates

Templates are a core feature and are centrally managed. They are not
owned by an individual CA.

A template contains:

-   Name (required).
-   Description (optional).
-   Organisation.
-   Organisational Unit.
-   Country.
-   State or Province.
-   Locality.
-   Key algorithm.
-   Key size or elliptic curve.
-   Default validity period in days.

Supported server-key algorithms:

-   RSA, with configurable supported key sizes.
-   ECDSA, with supported curves including P-384.

Templates provide editable defaults, not enforced policies. Users can
override template values during issuance or reissuance.

Common Name and SANs are certificate-specific and are not stored as
template defaults.

Template behaviour:

-   Create, edit, duplicate and delete templates.
-   Designate one template as the default.
-   Use the default template as the initial selection for issuance.
-   Changes to a template affect future operations only.
-   Existing certificates are not changed when a template is edited or
    deleted.
-   Deleting a template does not affect certificates previously issued
    using it.
-   Do not prevent template deletion merely because existing
    certificates were issued using it.

At least one template must exist before issuing a new certificate.
Provide a simple initial template or first-run setup so the application
is usable without manual metadata editing.

## 6. Certificate management

Sygnetra manages TLS server certificates only in the initial release.

### 6.1 Issue a new server certificate

Workflow:

1.  Select a certificate template.
2.  Select an eligible issuing CA.
3.  Enter certificate-specific details.
4.  Review and edit template-provided subject and cryptographic
    defaults.
5.  Generate a new private key.
6.  Create the certificate request internally and sign it using the
    selected CA.
7.  Store the certificate, private key and metadata.
8.  Offer certificate and key downloads.

Do not require users to create or upload a CSR for ordinary issuance.

Certificate subject fields:

-   Common Name (required).
-   Organisation.
-   Organisational Unit.
-   Country.
-   State or Province.
-   Locality.

SANs:

-   At least one SAN is required.
-   Support DNS names, including wildcard DNS names.
-   Support IP addresses.
-   SANs are authoritative for hostname identity; do not rely on Common
    Name as a replacement for SANs.
-   Defer email, URI and other SAN types.

New server certificates must include appropriate extensions:

-   Basic Constraints: `CA:FALSE`.
-   Extended Key Usage: `serverAuth`.
-   Key Usage appropriate to the selected public-key algorithm and
    supported TLS use.
-   DNS and IP SANs as supplied.

Do not issue client certificates.

### 6.2 Certificate validity

The user can edit the validity period pre-populated from the selected
template.

Never issue a certificate whose validity extends beyond the issuing CA's
expiry. Calculate and validate the effective `NotAfter` against the
issuer's validity. Clearly show the effective validity to the user
before issuance where it differs from the requested period.

### 6.3 Import existing server certificates

Support importing:

-   PEM and DER server certificates.
-   PEM private keys, where available.
-   Password-protected PKCS#12 (`.p12` / `.pfx`) bundles.

A private key is optional when importing a standalone certificate. A
certificate without a private key can be inspected and associated with
its issuer, but cannot be reissued using its original key.

The import workflow must associate the certificate with its issuing CA.
If the CA is not already present, allow the user to import the CA as
part of the certificate-import workflow. Do not silently associate the
certificate with an unrelated CA.

For the initial environment, imported server certificates are signed
directly by a self-signed root CA; there are no intermediates. Preserve
available issuer and chain certificate information in metadata and
imports, but do not build a full intermediate-CA management system.

Validate:

-   Certificate parsing.
-   Server-certificate suitability and extensions where possible.
-   Issuer relationship and signature against the selected CA.
-   Private-key parsing and certificate/key match, when a key is
    supplied.
-   Validity dates.
-   Supported key algorithms.

Do not reject a certificate solely because it is expired; allow
migration and inspection, while clearly marking its status.

### 6.4 Reissue

The UI and all user-facing wording must use **Reissue**, not Renew or
Renewal. Reissue is a complete new certificate issuance, not an
extension or modification of the existing X.509 certificate.

Workflow:

1.  Select an existing certificate and choose Reissue (the UI may use
    the familiar term Renew).
2.  Pre-populate the form with the existing certificate's subject
    fields, SANs and relevant cryptographic settings.
3.  Allow the user to edit SANs and other certificate values.
4.  Allow selection of a different certificate template.
5.  Allow selection of any eligible CA, including a CA different from
    the original issuer.
6.  Generate a new private key by default.
7.  Offer an explicit option to reuse the existing private key when one
    is available.
8.  Issue and validate the replacement.
9.  Replace the existing certificate and key.

The application does not retain old certificate/key versions or issuance
history. The user relies on external server backups for historical
recovery.

The certificate replacement must be performed safely: validate and fully
prepare the new certificate and key before replacing the existing files.
Use atomic filesystem operations where practical, and ensure an error
cannot leave a mismatched certificate/key pair or destroy the previous
usable pair before the replacement is ready.

Changing the issuing CA updates the certificate's CA association. A CA
migration must not require deleting and recreating the managed
certificate record.

Reissuing a certificate in Sygnetra does not deploy it to the target
server. Deployment automation is out of scope.

### 6.5 Certificate listing and details

Provide a central certificate list with:

-   Common Name.
-   SANs.
-   Issuing CA.
-   Issue/start date.
-   Expiry date.
-   Status.

Support:

-   Search by Common Name and SAN.
-   Filter by issuing CA.
-   Filter by status.

Certificate detail view should include:

-   Full subject information.
-   SANs.
-   Issuer and associated CA.
-   Validity dates.
-   Key algorithm and parameters.
-   Private-key availability.
-   Certificate download.
-   Reissue action.
-   Delete action.

Certificate deletion requires explicit confirmation and deletes its
associated private key, if present. It must not delete the issuing CA.

### 6.6 Certificate downloads and PKCS#12

Support downloads of:

-   Certificate as PEM/CRT.
-   Private key as PEM.
-   Combined PEM.
-   Password-protected PKCS#12 (`.p12` / `.pfx`).

PKCS#12 import and export are required in the initial release. Require a
password for export. Accept a password for import. Never log or persist
the supplied PKCS#12 password. Include the issuing CA certificate in a
PKCS#12 export where appropriate; do not invent or include unrelated
chain certificates.

Private-key downloads and exports must be protected by role checks once
authorisation is implemented.

## 7. Administration and application settings

### 7.1 Application settings

Persist application settings as JSON metadata.

Include:

-   Default certificate template.
-   Certificate expiry warning threshold in days.
-   Critical certificate expiry threshold in days.

Both expiry thresholds are configurable from the UI. Validate that
values are sensible and that the critical threshold is not greater than
the warning threshold.

Do not include an application-name setting or `APP_NAME` environment
variable. The product name is Sygnetra and is defined by the project.

### 7.2 Deployment configuration

Use environment variables for deployment-specific configuration,
including:

-   Application listen address and port.
-   Data directory.
-   Log level.
-   OIDC issuer URL.
-   OIDC client ID.
-   OIDC client secret.
-   OIDC redirect URL.
-   Optional allowed Google Workspace domain
    (`ALLOWED_WORKSPACE_DOMAIN`).
-   Initial administrator email for bootstrap.

Use secure secret injection (for example, Docker secrets or equivalent)
for OIDC client secrets. Do not commit secrets to the repository.

The application should not provide an OIDC configuration UI.

## 8. Authentication

Authentication is implemented in Phase 5, after core CA, certificate and
administration workflows.

OIDC is the only authentication mechanism. Google Workspace is the
initial identity provider.

Use standard OIDC protocols and libraries so another compatible provider
could be supported later, but do not implement additional providers in
the initial release.

Requirements:

-   Authorization Code Flow.
-   PKCE.
-   State and nonce validation.
-   Signature, issuer, audience and time validation of ID tokens.
-   Strict redirect URI validation.
-   Verified email claim required for first-time binding.
-   If `ALLOWED_WORKSPACE_DOMAIN` is set and non-empty, restrict sign-in
    to verified email addresses in that domain. If it is unset or empty,
    do not perform a Workspace-domain check. Verified email, successful
    OIDC validation and pre-provisioned-user matching remain mandatory.
-   No local passwords.
-   Secure session management.
-   Secure, HttpOnly and appropriately SameSite session cookies.
-   Session expiry and logout.
-   CSRF protection for state-changing requests.
-   Never log access tokens, ID tokens, refresh tokens, session
    identifiers or client secrets.

Only trust identity claims from the configured issuer after successful
OIDC validation.

## 9. Authorisation and user management

Authorisation is implemented in Phase 6, after authentication.

### 9.1 User identity and provisioning

The permanent user identity is the combination of OIDC issuer (`iss`)
and subject (`sub`). Email is not the permanent identifier.

Administrators pre-provision users using their Google Workspace email
address and assign a role before the user signs in.

On first successful authentication:

1.  Validate the OIDC response.
2.  Require a verified email claim from the configured trusted issuer.
3.  If `ALLOWED_WORKSPACE_DOMAIN` is configured, confirm the verified
    email belongs to that domain. If it is unset or empty, skip this
    domain check.
4.  Find an enabled, provisioned user whose email matches.
5.  If the user is not already bound, bind the validated issuer and
    subject to that record.
6.  For later logins, identify the user using issuer and subject only.

Never silently bind an already-bound OIDC identity to another user.
Never automatically create user accounts. A changed email address must
not break an already-bound identity.

The application must define safe behaviour for duplicate emails,
conflicting bindings and attempts to bind an identity already associated
with another account. Fail closed and require administrator
intervention.

### 9.2 Initial administrator bootstrap

Use `BOOTSTRAP_ADMIN_EMAIL` to create the initial administrator record.

-   The value is a Google Workspace email address.
-   Create the initial administrator only when no bootstrap
    administrator has already been established.
-   The record is initially unbound.
-   The first successful, verified login matching the configured email
    binds the OIDC issuer and subject. Apply the Workspace-domain check
    only when `ALLOWED_WORKSPACE_DOMAIN` is configured and non-empty.
-   Persist the bootstrap state and bound identity.
-   Do not recreate, overwrite or re-enable the administrator on
    subsequent application restarts.
-   Do not allow an environment-variable change to silently replace the
    established bootstrap administrator.

### 9.3 Built-in roles

Implement three built-in roles:

**Administrator** - View, create, import, edit and delete CAs. - Enable
and disable CA issuance. - View, issue, import, reissue and delete
certificates. - Download private keys. - Manage templates. - Manage
application settings. - Provision, enable, disable and delete users. -
Assign user roles.

**Operator** - View CAs and certificates. - Issue, import, reissue and
delete certificates. - Download private keys. - Use existing
templates. - Cannot manage CAs, users, templates or application
settings.

**Read-only** - View CAs and certificates. - View expiry information. -
Cannot issue, import, reissue or delete certificates. - Cannot download
private keys.

All permissions must be enforced server-side. Hiding controls in the UI
is not authorisation.

Additional rules:

-   Users cannot change their own roles.
-   Only administrators manage users.
-   Prevent accidental removal or disabling of the last enabled
    administrator.
-   Disabled users are denied access even if authentication succeeds.
-   Do not implement custom roles or per-user permissions in the initial
    release.

## 10. Filesystem storage and metadata

Use JSON metadata files and ordinary certificate/key files. Do not use a
database.

A possible layout (the exact layout may be refined during Phase 1,
without changing the requirements) is:

``` text
/data/
├── cas/
│   └── ca_<22-character-random-value>/
│       ├── metadata.json
│       ├── ca.crt
│       └── ca.key
├── certificates/
│   └── cert_<22-character-random-value>/
│       ├── metadata.json
│       ├── certificate.crt
│       └── private.key
├── templates/
│   └── tpl_<22-character-random-value>.json
├── users/
│   └── user_<22-character-random-value>.json
└── config/
    └── settings.json
```

Requirements:

-   Use the resource identifier format defined in Section 3 for all
    persistent resources; do not use user-supplied names as filesystem
    paths.
-   Keep metadata separate from cryptographic material.
-   Restrict directory and private-key permissions.
-   Use safe file creation, replacement and deletion.
-   Validate paths and prevent path traversal.
-   Use atomic writes for metadata and certificate/key replacement where
    practical.
-   Handle interrupted operations and partial failures safely.
-   Do not store passwords, OIDC tokens or other transient secrets in
    metadata.
-   Do not commit runtime data to Git.
-   Do not implement application-managed backups or exports of the
    complete data directory.

External backups are the operator's responsibility. Document the need to
back up the entire persistent data directory securely, including private
keys and metadata, but do not build backup management into the
application.

## 11. Security and operational requirements

-   CA and server private keys are accessible to the application in the
    initial release.
-   Offline CA signing, HSMs, encrypted-at-rest key workflows and
    external signing services are deferred.
-   Restrict filesystem permissions and avoid unnecessary copies of
    private-key material.
-   Never expose private keys in HTML, logs, diagnostics or error
    messages.
-   Never log passwords or OIDC/session secrets.
-   Protect PKCS#12 password handling.
-   Validate all imported certificates and keys.
-   Use safe filesystem operations and atomic replacement.
-   Enforce CSRF protection for state-changing browser actions.
-   Validate and escape all user-controlled values rendered in HTML.
-   Use secure session cookie settings after authentication is
    implemented.
-   Respect proxy headers only from trusted proxies.
-   Provide structured logs and configurable log level.
-   Log important operational events such as CA
    creation/import/deletion, certificate issue/import/reissue/deletion
    and authentication failures, without introducing a comprehensive
    audit subsystem.
-   Support graceful shutdown.
-   Provide a health endpoint that does not disclose sensitive
    configuration or certificate material.

### Traefik and transport security

Traefik terminates external HTTPS. The application does not need to
manage a public-facing TLS certificate.

For the initial single-host Docker deployment:

-   Place Traefik and Sygnetra on a dedicated, isolated Docker network.
-   Do not publish Sygnetra's application port directly to the host.
-   Do not attach unrelated containers to the proxy network
    unnecessarily.
-   HTTP from Traefik to Sygnetra is acceptable on this isolated
    same-host network.
-   Backend TLS or mTLS may be considered later if the network boundary
    changes or the threat model requires it.
-   Configure secure forwarded-header handling and trust only the known
    proxy.

## 12. Testing and quality

Do not generate a comprehensive test suite or extensive documentation up
front. Do not skip all validation.

Always perform, as applicable:

-   `gofmt`.
-   Go compilation/build.
-   Basic linting.
-   Manual verification of the changed workflow.

Write selective automated tests for security-critical and
correctness-critical behaviour:

-   CA creation, parsing and signature validation.
-   Certificate signing and extensions.
-   SAN handling.
-   Certificate/key matching.
-   CA validity constraints.
-   Certificate reissuance, CA switching and safe key replacement.
-   PKCS#12 import/export.
-   Import validation and failure handling.
-   OIDC identity binding.
-   Optional Workspace-domain restriction when
    `ALLOWED_WORKSPACE_DOMAIN` is configured and non-empty.
-   RBAC enforcement and last-administrator protection.

Defer broad end-to-end suites, extensive integration infrastructure and
comprehensive documentation unless later requested.

## 13. Implementation phases

Implement in this order:

1.  **Application foundation** --- Go project, routing, templates, HTMX,
    DaisyUI, layout, configuration, logging, JSON/file storage
    primitives, Docker and health endpoint.
2.  **Certificate Authority** --- multiple root CAs, creation, import,
    detail views, issuance enable/disable and deletion safeguards.
3.  **Certificate management** --- templates needed for issuance, server
    certificate issue/import/view/reissue/delete, CA switching, key
    reuse option and PKCS#12.
4.  **Administration** --- template management, default template and
    configurable expiry thresholds.
5.  **Authentication** --- Google Workspace OIDC, sessions, verified
    identity handling and development-mode removal.
6.  **Authorisation** --- bootstrap administrator, pre-provisioned
    users, identity binding and built-in RBAC roles.
7.  **Hardening** --- targeted security review and tests, deployment
    review, operational checks and concise documentation.

Do not reorder these phases without approval. Authentication and
authorisation are deliberately later, but the architecture must support
them from the beginning.

## 14. Deferred features

Explicitly out of scope for the initial release:

-   SSH CA management.
-   Intermediate CA creation or management.
-   Offline CA signing.
-   HSM integration.
-   External signing services.
-   CRL generation/management.
-   OCSP.
-   Automated certificate renewal.
-   Automated deployment of certificates to servers.
-   Email notifications.
-   Custom RBAC roles.
-   Multiple application instances or shared-storage concurrency.
-   Application-managed backups.
-   Advanced audit logging.
-   Full certificate-chain/intermediate CA management.
-   Client certificates.
-   Additional identity providers beyond Google Workspace.
