# AGENTS.md --- Sygnetra Coding Agent Instructions

## 1. Source of truth

The repository is `https://github.com/camguise/sygnetra` and the Go
module is `github.com/camguise/sygnetra`.

Treat these files as the authoritative project context:

-   `PROJECT.md` --- product requirements, architecture and security
    constraints.
-   `AGENTS.md` --- coding-agent working instructions.
-   `TASKS.md` --- implementation sequence and progress.

Read the relevant sections before beginning a task. Do not repeatedly
reread or restate the entire specification when the task only needs a
small part of it. Do not reproduce project context in every response.

If repository implementation conflicts with these documents, identify
the conflict and ask before making a consequential architectural change.
Do not silently change agreed requirements.

## 2. Operating principles

-   Implement only the task requested and the minimum necessary
    supporting changes.
-   Prefer the simplest solution that satisfies `PROJECT.md`.
-   Do not add speculative features, abstractions or configuration
    options.
-   Do not introduce a dependency unless it materially reduces
    complexity or is necessary. Explain the reason briefly.
-   Reuse existing project patterns and components.
-   Do not rewrite unrelated code or perform opportunistic refactoring.
-   Do not change the implementation phase order without approval.
-   Do not create extensive documentation, README files, broad test
    suites or example projects unless requested.
-   Do not add a database.
-   Do not add a frontend framework.
-   Do not implement deferred features from `PROJECT.md`.
-   Do not claim a task is complete unless the relevant checks have
    actually been run.

## 3. Task workflow

For each task:

1.  Read the task and the relevant requirements in `PROJECT.md`.
2.  Inspect only the files needed to understand the affected area.
3.  If the task is substantial or affects architecture/security, provide
    a short implementation plan before editing. For small, unambiguous
    changes, proceed directly.
4.  Implement the smallest complete change.
5.  Run relevant formatting, compilation, linting and targeted tests.
6.  Inspect the diff for unrelated changes, secrets and accidental
    generated files.
7.  Update `TASKS.md` only when a task or milestone is genuinely
    complete.
8.  Report a concise summary.

Do not ask for approval for routine implementation details already
determined by the specification. Ask before making decisions that affect
security, data formats, dependencies, public interfaces or architecture
and are not covered by the specification.

If a requirement is ambiguous in a way that could affect security,
certificate correctness, key handling, identity binding or data
integrity, stop and ask rather than guessing.

## 4. Response format

Keep progress reports concise. Include only:

-   What changed.
-   Important files changed.
-   Checks actually run and their result.
-   Any blocker, assumption or decision needed.

Do not provide lengthy explanations of straightforward code. Do not
repeat requirements already recorded in the project files. Do not claim
tests passed if they were not run.

## 5. Go conventions

-   Use idiomatic, readable Go.
-   Keep packages cohesive and avoid unnecessary layering.
-   Prefer the standard library when it is sufficient.
-   Handle errors explicitly; do not ignore errors.
-   Wrap errors with useful context without including secrets or
    private-key material.
-   Keep functions focused and avoid premature abstraction.
-   Use `context.Context` for request-scoped operations and cancellation
    where appropriate.
-   Avoid global mutable state.
-   Use dependency injection where it improves testability, but do not
    build an elaborate framework.
-   Run `gofmt` on changed Go files.
-   Keep module dependencies tidy; do not add packages for trivial
    functionality.

## 6. HTML, HTMX and UI conventions

-   Use Go `html/template`, not `text/template`, for HTML output.
-   Use server-rendered HTML and HTMX for interactions.
-   Every navigable page and resource detail view must have a stable,
    meaningful, directly addressable URL.
-   Direct GET requests and refreshes on detail URLs must render the
    correct complete page.
-   Navigation must update the address bar and browser history. Use
    normal links and/or HTMX `hx-boost`, `hx-push-url` or equivalent
    deliberately; do not assume arbitrary HTMX swaps update the URL
    automatically.
-   Browser Back and Forward must work, and HTMX history-cache misses
    must fall back to a full-page response.
-   Keep resource detail URLs shareable and stable.
-   Use DaisyUI components and the project's established styling
    patterns.
-   Do not introduce React, Vue, Angular or another client-side
    framework.
-   Keep JavaScript minimal and purposeful.
-   Do not place secrets or private-key contents in HTML, DOM
    attributes, browser storage or client-side scripts.
-   Validate all input on the server.
-   Rely on contextual escaping from `html/template`; do not bypass it
    for convenience.
-   Keep UI controls consistent and accessible.
-   Do not implement client-side-only permission checks.

### UI/UX implementation standards

UI quality is part of feature completion, not a separate optional task.

- Inspect existing pages and components before implementing new UI.
- Follow the established Phase 1 visual design and application layout.
- Reuse existing components and styling patterns wherever practical.
- Use DaisyUI components appropriately rather than recreating standard
  UI elements unnecessarily.
- Maintain consistent typography, spacing, alignment, colours and
  component sizing.
- Give every page a clear visual hierarchy and sensible content layout.
- Group related form fields and provide clear labels and helpful
  descriptions.
- Use consistent status badges, alerts and action button styles.
- Provide appropriate loading, empty, success, validation and error
  states.
- Make destructive actions clearly distinguishable and require
  confirmation.
- Ensure pages are responsive and accessible.
- Avoid unnecessary decorative elements, excessive cards and visual
  clutter.
- Do not treat a functional but poorly presented interface as complete.

Before marking a feature complete, review its UI against the existing
application and verify its primary workflows.

## 7. Certificate and cryptography rules

These rules are mandatory:

-   Use well-maintained Go cryptographic libraries and standard library
    primitives where suitable.
-   Do not implement cryptographic algorithms manually.
-   Validate imported certificates and keys before persisting them.
-   Verify certificate/private-key correspondence whenever both are
    supplied.
-   Verify imported CA self-signature and CA constraints.
-   Calculate CA validity status independently from operational
    conditions. Exactly one validity status applies when validity is
    determinable: Active, Expiring soon, Critical expiry, or Expired.
    Defaults are 90 days warning and 30 days critical. Missing private
    key, Issuance disabled, and Invalid are independent conditions and
    must not suppress a determinable validity status. If validity cannot
    be reliably determined, report Invalid without inventing a validity
    status. Calculate issuance eligibility separately; it requires a
    valid, unexpired certificate, a usable matching private key, and
    issuance enabled.
-   Enforce server-certificate constraints and extensions from
    `PROJECT.md`.
-   SANs are authoritative for DNS/IP identity.
-   Never issue a server certificate whose validity exceeds the issuing
    CA's expiry.
-   The user-facing term is **Reissue**; do not label this workflow
    Renew or Renewal.
-   Reissuance is a new signing operation, not modification of an
    existing X.509 certificate.
-   A new private key is the default on reissue; reuse only when
    explicitly selected.
-   A different eligible CA may be selected during reissue.
-   Do not retain historical certificate/key versions in application
    storage.
-   Do not replace existing certificate/key files until the replacement
    has been fully generated and validated.
-   Use safe, atomic replacement patterns where practical. Consider
    failure between filesystem operations and ensure certificate/key
    consistency.
-   Never log private keys, PKCS#12 passwords, OIDC secrets, tokens or
    session identifiers.
-   Never return private-key material in ordinary page data or error
    messages.
-   Do not create temporary private-key files unless necessary; if
    unavoidable, restrict permissions and remove them reliably.
-   Restrict private-key file permissions and use restrictive directory
    permissions.
-   Do not silently associate an imported certificate with an unrelated
    CA.
-   Do not implement intermediate CA management, CRLs, OCSP, offline
    signing or HSM support unless explicitly requested.

For PKCS#12: - Require a password for export. - Never log or persist the
password. - Validate the bundle and key/certificate match on import. -
Include only the appropriate issuing CA certificate when
requested/appropriate.

## 8. Filesystem and metadata rules

-   Use JSON metadata files; do not add a database.
-   Keep metadata separate from certificate and private-key files.
-   Use the resource identifier scheme in `PROJECT.md` for all
    persistent resource types: 16 cryptographically random bytes from
    `crypto/rand`, encoded with unpadded Base64URL
    (`base64.RawURLEncoding`), preceded by the resource-type prefix.
-   Initial prefixes are `ca_`, `cert_`, `tpl_` and `user_`; future
    resource types must define a distinct prefix and retain the same encoding
    and 128-bit randomness.
-   Validate prefix, length, alphabet and canonical encoding before
    accepting identifiers from URLs or other external input.
-   Check for collisions before persisting a new resource and retry
    generation if necessary.
-   Keep identifiers opaque and immutable; never derive them from
    names, CNs, SANs, timestamps or other user-supplied/resource data.
-   Preserve a certificate's identifier when reissuing it. Template
    duplication creates a new identifier.
-   Never use user-supplied names or unvalidated identifiers as
    filesystem paths.
-   Validate and constrain all paths beneath the configured data
    directory.
-   Prevent path traversal and symlink-based escapes where relevant.
-   Use restrictive permissions for private keys and sensitive metadata.
-   Use atomic writes for JSON metadata where practical.
-   Avoid partial updates that leave metadata inconsistent with files.
-   Treat reissue and deletion as multi-file operations that need
    explicit failure handling.
-   Do not implement backup management. The operator backs up the
    complete persistent data directory externally.
-   Do not commit runtime data, keys, certificates, secrets or local
    configuration to Git.

## 9. Authentication and authorisation rules

Authentication and authorisation are implemented in later phases, but
code added earlier must not make them difficult to integrate.

-   Keep request handlers thin and business logic in appropriate
    services.
-   Avoid coupling domain operations directly to a browser session or a
    specific identity provider.
-   Design a clear request context or equivalent mechanism for passing
    the authenticated principal and permissions once available.
-   Keep permission enforcement in server-side service/handler
    boundaries, not only in the UI.
-   Use OIDC issuer plus subject as the permanent user identity.
-   Email is only a verified first-login provisioning/binding attribute.
-   Fail closed on identity-binding conflicts.
-   Do not automatically create user accounts.
-   Do not trust identity claims until the OIDC response is fully
    validated.
-   Enforce the configured OIDC email-domain restriction only when
    `ALLOWED_OIDC_DOMAIN` is set and non-empty. If unset or empty,
    skip the domain check entirely; still require a verified email
    claim, valid OIDC authentication and a pre-provisioned user.
-   Never log OIDC tokens, client secrets or session identifiers.
-   Do not add local password authentication.

## 10. Development exposure and reverse proxy

-   During Phases 1--4, unauthenticated operation is development-only.
-   Bind to `127.0.0.1` by default.
-   Do not configure a production deployment that exposes the
    unauthenticated application.
-   Authentication and authorisation must be enabled before production
    use.
-   Sygnetra sits behind Traefik; Traefik terminates external HTTPS.
-   Do not publish the application port directly to the host in the
    intended Docker deployment.
-   Trust forwarded headers only from configured trusted proxy
    addresses.
-   Do not assume every `X-Forwarded-*` header is trustworthy.
-   Keep the Traefik/Sygnetra Docker network isolated.
-   Do not add backend TLS/mTLS unless requested or the deployment
    threat model changes.

## 11. Testing and validation

Do not create a comprehensive test suite by default. Do write focused
tests for security-critical and correctness-critical behaviour, as
specified in `PROJECT.md`.

At minimum, for a changed Go feature, run relevant checks such as:

``` sh
gofmt -w <changed-go-files>
go test ./...
go build ./...
```

Run only checks appropriate to the current project state. If a command
is unavailable or fails for an unrelated reason, report that accurately.

Prioritise tests for:

-   CA creation and import validation.
-   Certificate signing, extensions and SANs.
-   CA validity limits.
-   Certificate/key matching.
-   Reissue, CA switching and atomic replacement.
-   PKCS#12 import/export.
-   OIDC identity binding and domain restrictions.
-   RBAC enforcement and last-administrator safeguards.

Do not add a test merely to increase test count. Tests should protect
meaningful behaviour.

## 12. Dependency and scope control

Before adding a dependency:

1.  Check whether the Go standard library or an existing dependency
    already provides the capability.
2.  Prefer a maintained, widely used library for complex
    cryptographic/container formats rather than implementing them.
3.  Avoid large frameworks for small tasks.
4.  Add only the dependency needed for the requested feature.
5.  Explain the dependency in one sentence in the task summary.

Do not upgrade unrelated dependencies or reformat unrelated files.

## 13. Definition of done

A task is complete when:

-   The requested behaviour is implemented.
-   Relevant input validation and error handling exist.
-   Security and data-integrity requirements are respected.
-   Changed Go code is formatted.
-   Relevant tests/build/lint checks have been run where available.
-   No unrelated files or features were changed.
-   `TASKS.md` reflects the actual state.
-   The final response concisely reports changes and checks.

Do not create README or extensive developer documentation unless
explicitly requested.
