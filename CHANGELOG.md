# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.31.0] - 2026-12-23

### Changed

- Upgraded Elixir to 1.20.5 and Erlang/OTP to 29.2.1 across `.tool-versions`, CI, and the Docker build image
- Refreshed the Docker base image snapshot from `trixie-20260824-slim` to `trixie-20261218-slim`

## [0.30.3] - 2026-12-23

### Security

- Rate limiting, audit logging, and MFA trusted-device IP capture now honor `X-Forwarded-For` only when the immediate peer matches a trusted proxy IP/CIDR (`TRUSTED_PROXIES` or `:trusted_proxies`), walking forwarded chains right-to-left and failing closed on malformed entries. Defaults to RFC1918 private ranges plus loopback so same-host nginx and internal ingresses work out of the box; narrow the list or disable forwarding headers for hardened deployments (see the Security wiki)
- Hardened SAML request handling: enforce `sign_requests` for SSO AuthnRequests and SLO LogoutRequests, support HTTP-POST and HTTP-Redirect signatures bound to the processed request, implement Exclusive XML C14N with compliant namespace/attribute/PI/CR handling, bind verified assertions to the parsed element to prevent XSW, reject replayed AuthnRequests with a unique request-ID migration and constraint, bound payload/decompression sizes, escape generated SAML XML and local logout HTML, and surface malformed-XML and signing errors cleanly

## [0.30.2] - 2026-12-22

### Security

- Closed a privilege-escalation chain in user and personal access token (PAT) handling. User changesets no longer mass-assign privileged fields: `organization_id`, `role`, `active`, and `password_reset_required` are excluded from the generic changeset, so request parameters can no longer move a user between organizations or escalate their role or status. Organization placement and role are set only by trusted creation paths and the explicit role endpoint; account status only through the explicit enable/disable paths
- PAT creation is now restricted to the scopes the creator is entitled to. Organization administrators may mint the full management scope set, while other users may only mint the self-service scopes (`profile:read`, `profile:write`), closing a scope-escalation path where a low-privileged user could create a token with elevated scopes
- Fixed several broken `halt/1` guards in the web controllers that could leak private keys (certificate downloads) or allow cross-organization user operations to proceed after a failed authorization check
- The Management API now validates `active` as a strict boolean, rejecting nil or non-boolean values with a validation error instead of silently disabling an account; the global organization (`authify-global`) can no longer be disabled or re-slugged through any update path; and administrators can no longer demote themselves through the API role endpoint

## [0.30.1] - 2026-12-22

### Security

- Resolved the Guardian JWT signing secret at runtime instead of build time, removing the compile-time config fallback that could bake the public placeholder into production images. `GUARDIAN_SECRET_KEY` (with `SECRET_KEY_BASE` fallback) is now loaded in `config/runtime.exs`; production refuses to start with missing, blank, or known placeholder secrets for Guardian, `SECRET_KEY_BASE`, or `ENCRYPTION_PASSWORD`, preventing forged JWTs from a public signing key. Deployments previously running on the placeholder will invalidate existing JWTs on upgrade

## [0.30.0] - 2026-12-20

### Added

- Distributed, eventually consistent rate limiting across clustered nodes: Hammer's local ETS fixed-window counters are synchronized through Phoenix.PubSub, with origin-node filtering to prevent double-counting and broadcast resets for `clear_rate_limit`. Production defaults to the distributed backend; development and tests default to the local ETS backend. Configure with `RATE_LIMIT_BACKEND=distributed|ets` or `config :authify, :rate_limit_backend`. Limits remain approximate: propagation latency can allow brief overruns, new nodes start with empty counters, and network splits can undercount

### Changed

- Upgraded Oban from 2.22.1 to 2.24.3, including MySQL (`Dolphin`) deadlock fixes and task staging/cancellation, pruning, and acknowledgement race fixes. Updated `Oban.Testing` configuration in task tests and the scheduled-worker README to use the application's Dolphin engine and PG notifier instead of Oban 2.24's Postgres notifier default
- Dependency bumps: `phoenix` 1.8.17 → 1.8.19, `phoenix_live_view` 1.2.15 → 1.2.18, `phoenix_ecto` 4.7.0 → 4.7.1, `ecto` 3.14.3 → 3.15.0, `ecto_sql` 3.14.0 → 3.15.0, `bandit` 1.15.0 → 1.16.0, `swoosh` 1.30.0 → 1.31.1, `gettext` 1.0.2 → 1.1.0, `wax_` 0.7.1 → 0.7.2, `plug` 1.20.4 → 1.20.6, and dev-only `sobelow` 0.19.0 → 0.20.0

### Security

- Phoenix LiveView 1.2.18 includes the 1.2.17 security fixes: CVE-2026-147458, CVE-2026-144882, and CVE-2026-134907

### Fixed

- Pinned the TOTP clock across all TOTP-generating tests via `Authify.TOTPTestHelper`, eliminating intermittent 30-second window-boundary failures
- Applied Phoenix LiveView 1.2.18 HEEx formatter updates to five templates

## [0.29.0] - 2026-12-03

### Added

- Org-defined custom attributes for SAML/OIDC claims: definitions are org-scoped (`custom_attributes`), typed (string/integer/boolean/date), required/self-service configurable, and emitted as OIDC claims (userinfo and ID token) when the client holds the attribute's configured `claim_scope`. Custom attributes can also be mapped into SAML assertions via `{{name}}` templates. Admin UI at `/settings/custom-attributes`, per-user value editing in the admin user page and self-service in the profile page
- Org-defined custom scopes: an organization admin can define custom scopes (e.g. `employee_extended_info`) that OAuth applications can register and clients can request end to end — application registration, request validation, the consent screen, and OIDC discovery. Custom scopes gate custom attribute claims, so an attribute whose `claim_scope` is a custom scope now surfaces. Custom scopes are OAuth-only and do not apply to Personal Access Tokens or Management API applications. Admin UI at `/settings/custom-scopes`
- The consent screen now shows a description of each requested custom scope, plus the custom attributes it gates (names and descriptions), so users understand what data they are granting
- The application form lists org custom scopes in a datalist and in the scope help modal

### Changed

- Custom attribute `claim_scope` is now hard-validated against known scopes (built-in OAuth or org-defined custom), so an admin cannot set a scope no client can ever request
- OIDC discovery `scopes_supported` now advertises the org's custom scopes alongside the built-in OAuth scopes
- Dependency bumps: `wax` 0.7.0 → 0.7.1, `libcluster` 3.6.0 → 3.6.1, `eqrcode` 0.2.1 → 0.3.0, `bcrypt_elixir` 3.3.2 → 4.0.0, and dev-only `lazy_html` 0.1.15 → 0.1.16

## [0.28.2] - 2026-11-25

### Security

- OAuth tokens, OAuth grants, and personal access tokens are now revoked when a user resets or changes their password, so leaked credentials can no longer keep an attacker's sessions alive after rotation

### Fixed

- SAML SSO now honors the service provider's `ForceAuthn` request attribute, forcing re-authentication instead of returning a cached assertion (issue #158)
- SAML assertions are signed only when the service provider's metadata requests it via `WantAssertionsSigned`, instead of always signing (issue #158)
- SAML metadata generation no longer emits an invalid empty `X509Certificate` element when no signing certificate is configured, drops the placeholder signing certificate, and advertises an honest `NameIDFormat`
- `mix sobelow` no longer prints 69 `found quoted keyword "..." but the quotes are not required` warnings. They were never in `lib/` or `test/`: sobelow parses `mix.lock` to resolve dependency advisories, and Mix writes that file with quoted atom keys (`"plug": {...}`). Sobelow 0.16.0 parsed the lockfile without `emit_warnings: false`, so Elixir's tokenizer flagged every key. Bumping sobelow to 0.18.1 fixes it at the source and also repairs the lockfile lookup itself — 0.16.0 compared a string key against atom keys, so every dependency advisory check matched nothing and passed silently whenever `deps/` was absent
- A measured MySQL deadlock (error 1213) on `user_emails` updates has been eliminated
- Flaky MFA controller tests are now deterministic by pinning the TOTP clock, and organization fixture keys are randomized to avoid collisions under parallel execution
- Suppressed a false-positive `XSS.SendResp` sobelow finding on the pre-escaped SAML logout HTML response

### Changed

- Dependency bumps: `bandit` 1.14.1 → 1.15.0, `phoenix` 1.8.16 → 1.8.17, `phoenix_live_view` 1.2.13 → 1.2.15, `phoenix_html` 4.3.0 → 4.4.0, `swoosh` 1.29.0 → 1.30.0, `hammer` 7.5.0 → 7.6.0, `libcluster` 3.5.0 → 3.6.0, `uniq` 0.6.3 → 0.7.0, `floki` 0.38.4 → 0.38.5, `lazy_html` 0.1.13 → 0.1.14, and dev-only `sobelow` 0.16.0 → 0.19.0

## [0.28.1] - 2026-10-27

### Security

- Bump `jose` from 1.11.12 to 1.11.13 in the lock, clearing all eight open advisories — EEF-CVE-2026-65625 through -65632, including the HIGH EEF-CVE-2026-65629 (weak PBKDF2 parameters for password-encrypted private-key export). Lock-only bump (jose is transitive via joken; `~> 1.11` admits the fix)

## [0.28.0] - 2026-10-27

### Security

- Bump `bandit` from 1.13.1 to 1.14.0, clearing all eleven open advisories — EEF-CVE-2026-108525, -109584, -108529, -111103, -113436, -114216, -115269, -110499 (HIGH), -110314, -111101 (MEDIUM), and -114213 (HIGH). The constraint tightens `~> 1.5` to `~> 1.14` so dependency resolution can never fall back to a vulnerable 1.13.x
- Bump `plug_crypto` from 2.2.0 to 2.2.1, clearing EEF-CVE-2026-105963 (wrong-typed `Plug.Crypto` arguments exposed the secret key base in stack traces and `crash_reason` metadata)
- Record the accepted `cowlib` advisory (EEF-CVE-2026-43966) in AGENTS.md: no patched cowlib release exists; it enters the tree only via optional `plug_cowboy`/`cowboy` dependencies and is not in the request path (the app serves through Bandit)

### Fixed

- A personal access token can no longer revoke itself

### Changed

- Bump `phoenix_live_view` from 1.2.12 to 1.2.13

## [0.27.0] - 2026-10-23

### Added

- Every user is now guaranteed a username-shaped account name. Usernames are generated from the primary email's local part whenever a user is created without one — including blank or otherwise unusable seeds — and uniquified per organization, while a username supplied at creation is preserved exactly as given. Existing users without a username are backfilled by a data migration, and the column is now `NOT NULL` so the guarantee cannot regress
- Management API user creation accepts an optional `username` (3-50 characters, pattern-validated). Supplied values are preserved as provided; invalid or duplicate values are rejected with `422`, while omitted or blank values generate a username from the primary email. Documented in the OpenAPI specification

### Changed

- SCIM 2.0 user creation now distinguishes an invalid `userName` from a duplicate one. Previously any username error on create — a value failing length or format validation as much as a genuine duplicate — returned `409 Conflict` with `scimType: uniqueness` ("User with userName '<value>' already exists"), misreporting unusable values as conflicts. Duplicates still return `409`, while values that fail length or format validation now return `400` with `scimType: invalidValue` and the reason

### Fixed

- OIDC `/oauth/userinfo` and ID-token profile claims now emit the user's real username for `preferred_username` instead of the primary email, which broke OIDC clients that require a username-shaped account name (such as Forgejo performing first-time OAuth sign-up). A user without a usable username omits the claim rather than falling back to the email
- The username generator falls back to the default seed when a provided seed sanitizes to empty, so a blank username can never escape generation
- Documentation and UI copy referenced the OIDC discovery endpoint as `/.well-known/openid_configuration` instead of the correct path `/.well-known/openid-configuration`

## [0.26.0] - 2026-10-21

### Added

- Management API: personal access token lifecycle endpoints. `GET /{org_slug}/api/pats` lists your tokens, `POST /{org_slug}/api/pats` creates one for the authenticated user and returns the plaintext value exactly once, and `DELETE /{org_slug}/api/pats/{id}` revokes one. Personal access tokens are self-sovereign: only the owner can create one, and admin-for-user creation or application-credential minting is rejected with 403. Administrators can list (metadata only) and revoke other users' tokens with `users:read`/`users:write` and the organization administrator role; admin revocations are audited with `admin_managed: true`. Self-service operations require `profile:read`/`profile:write`, and PAT-authenticated callers cannot mint scopes they do not hold. Documented in the OpenAPI specification

### Fixed

- Scope definitions now include `groups:read` and `groups:write`, matching the Management API controllers and the OpenAPI specification. Personal access tokens and OAuth applications can now be granted group management scopes
- Session and Guardian JWT authentication now derive their API scopes from `Authify.Scopes` instead of a stale hard-coded list, so newer scopes such as profile, audit log, task, SCIM client, and group scopes are recognized
- OpenAPI profile paths now reference the existing `BadRequest`, `Unauthorized`, and `Forbidden` response components instead of nonexistent `*Error` names
- The OpenAPI security scheme now documents the `scim_clients:*` and `tasks:*` scopes and advertises bearer tokens as JWT or PAT
- Management API session authentication now verifies that the authenticated user belongs to the organization in the URL before granting API scopes

## [0.25.1] - 2026-10-18

### Fixed

- Audit Logs event-type badges for OAuth, SCIM, and SAML events rendered as white text on a transparent background because their `bg-purple`, `bg-cyan`, and `bg-indigo` CSS classes were never defined. Added the missing utilities with contrast-safe text colors, and improved contrast for yellow `bg-warning` badges

## [0.25.0] - 2026-10-17

### Added

- SCIM 2.0 `PATCH` for users (also via `/Me` and bulk operations) now supports the `add` and `remove` operations in addition to `replace`. `add` on a single-valued attribute acts as an upsert, matching the behavior of Microsoft Entra ID. The multi-valued `emails` attribute can be added, replaced, or removed, including value-selector paths such as `emails[type eq "work"].value`. `remove` clears optional scalar attributes and is rejected for required attributes such as `userName` and the last remaining email
- Per-organization SCIM email verification policy. Organizations can choose to treat email addresses provided via SCIM provisioning as unverified (`false`, the default), always verified (`true`), or verified only when they match a configurable regular expression (`regex`). This controls the `email_verified` claim advertised to OIDC clients for SCIM-provisioned users, and is configurable from the organization configuration page and the Management API

### Fixed

- SCIM 2.0 `PATCH` now coerces string boolean values for `active` (for example `"True"`/`"False"`, as sent by Microsoft Entra ID). Previously the changeset silently dropped these values, so the account state was not changed
- SCIM 2.0 `PUT` for users (also via `/Me` and bulk operations) now persists the `emails` collection instead of silently discarding it. Provided attributes replace existing values while omitted attributes are left as-is, and an email-like `userName` updates the primary email address. An explicit empty `emails` array is rejected because a user must keep at least one address

## [0.24.2] - 2026-10-16

### Added

- Admins can manually mark an unverified primary email as verified from the user edit page. The action only appears for unverified emails and asks for confirmation, giving a way to set the state that OIDC `email_verified` now reports
- Management API: `POST /{org_slug}/api/users/:id/verify_email` manually marks a user's primary email as verified. It requires the `users:write` scope and is documented in the OpenAPI specification

### Fixed

- OIDC `email_verified` now reflects the actual verification state of the user's primary email in both the `/userinfo` response and the ID token, instead of being hardcoded to `true`
- New users created via organization signup, the admin user form, or the Management API now have the email verification workflow triggered on creation, so they receive a verification link (subject to SMTP being configured for the organization)

### Security

- The OIDC `email_verified` claim no longer tells clients to trust an unverified email address

## [0.24.1] - 2026-10-16

### Fixed

- The admin "Force Password Reset" action no longer silently does nothing. It sets a `password_reset_required` flag on the user (the attribute it previously tried to write did not exist on the schema and was dropped by `cast/3`), so the user is redirected to the password-change page after their next sign-in and must change their password before using the account. The flag is cleared automatically on the next successful password change, including token-based resets

### Security

- Forcing a password reset now immediately revokes the user's active sessions. Session tokens embed a per-user session version that is bumped on reset, so previously issued tokens stop working instead of remaining valid until expiry
- Users with a pending password reset are confined to the password-change page (plus the emailed reset flow and logout); all other pages, including OAuth authorize and SAML SSO, redirect them back to the password form
- Changing a password (self-service or via a reset token) now revokes the user's other active sessions

## [0.24.0] - 2026-10-03

### Added

- Organization feature toggles are now enforced. Previously configurable but inert, disabling `allow_saml`, `allow_oauth`, `allow_invitations`, or `allow_webauthn` now actually disables the corresponding functionality:
  - SAML identity provider endpoints (`/saml/metadata`, `/saml/sso`, `/saml/continue`, `/saml/slo`) return `404`, and IdP-initiated SSO and the post-logout SLO redirect are short-circuited
  - OAuth2/OIDC `/authorize`, `/consent`, `/userinfo`, and `/.well-known` discovery/JWKS return `404`, and the `authorization_code`/`refresh_token` grants return `unauthorized_client`. The Management API `client_credentials` flow and its applications are unaffected
  - New invitations cannot be created (web or Management API), while invitations already issued remain acceptable
  - WebAuthn registration and WebAuthn MFA authentication are blocked, while existing credentials remain manageable
- Each affected section shows a warning banner when its feature is disabled, so configuration can still be prepared ahead of enabling the feature

## [0.23.0] - 2026-09-26

### Security

- Session cookie is now marked `Secure` in production so it is only ever sent over HTTPS. Configurable via `:session_secure`, since dev, test, and documented plain-HTTP deployments need it disabled to send the cookie at all
- Sensitive responses now send `Cache-Control: no-store` (with `Pragma: no-cache` for HTTP/1.0 intermediaries). Applied to the OAuth token and userinfo endpoints (as required by RFC 6749 Section 5.1), the Management API, SCIM 2.0, MFA verification, and password reset screens, so tokens, credentials, and personal data are never written to a browser's on-disk cache

### Changed

- OAuth consent and error pages now use the self-hosted `app.css` bundle instead of loading Bootstrap and Bootstrap Icons from `cdn.jsdelivr.net`, removing a third-party dependency (and a CSP/availability risk) from authentication screens

### Fixed

- Digested root-level static assets (`favicon.ico`, `favicon.svg`, `robots.txt`) are now served in production. `Plug.Static`'s `:only` matched path segments exactly, so the digested filenames emitted by `cache_static_manifest` (e.g. `/favicon-<hash>.svg?vsn=d`) all 404'd, including the favicon on every page. Added a regression test that exercises the real endpoint pipeline
- The default application layout referenced a nonexistent `/images/logo.svg`, producing a latent 404; it now uses the existing `logo-no-text.svg`

## [0.22.0] - 2026-09-20

### Added

- Post-login `return_to` destinations are now validated and honored. After signing in (including through MFA verification, WebAuthn, or mandatory MFA setup), users are returned to the same-origin path they were originally heading to, such as an OAuth authorize or SAML SSO request. Only same-origin absolute paths are stored, and the destination is used at most once

### Security

- OAuth authorize no longer places an absolute URL (including a caller-supplied `redirect_uri`) into the login `return_to` query parameter; only a local path is passed. `return_to` is validated at both store and consume time against same-origin absolute paths, rejecting absolute URLs, protocol-relative and backslash forms, encoded slashes and control characters, invalid UTF-8, and oversized values. Validation never raises, and the length bound prevents a crafted value from overflowing the session cookie (`Plug.Conn.CookieOverflowError`)

### Fixed

- `scim_rate_limit` overrides are now validated against the organization's SCIM quota. The quota-validation list in `Configurations` omitted `:scim_rate_limit`, so it bypassed the ceiling every other rate-limit override is subject to and accepted any positive integer (and even non-positive values). The list is now derived from the configuration schema, so newly added scopes are validated automatically
- Configuration audit events now tag `scim_rate_limit` and `quota_scim_rate_limit` changes as `rate_limit_changes`. The audit field list was hardcoded and had drifted behind the schema; it is now derived from the organization rate-limit settings so it cannot drift again

## [0.21.4] - 2026-09-16

### Fixed

- Group user management no longer lists users who are already members of the group in the add dropdown; the add form is hidden with a hint when no users remain to add
- Adding a user to a group now verifies the user belongs to the group's organization, rejecting cross-organization membership with a validation error instead of silently associating the user
- Submitting the group's add-user form with a blank or unknown user ID no longer crashes with an `Ecto.Query.CastError` (500); it now returns a friendly error

## [0.21.3] - 2026-09-15

### Fixed

- Group application management no longer displays raw application IDs. Group applications now show the OAuth application or SAML service provider name, falling back to `Unknown <type> application (<id>)` when the application can no longer be resolved, and SAML provider dropdowns show names instead of entity IDs
- Already-assigned applications are now filtered out of the group's add dropdowns, and the add form is hidden with a hint when nothing remains to add
- Adding an application that is already in a group now returns a validation error instead of raising `Ecto.ConstraintError` (500), because the changeset's `unique_constraint` did not specify the actual unique index name
- Adding an application that does not belong to the group's organization is now rejected with a validation error instead of silently associating another organization's application
- Submitting the group's add-application form with a blank selection no longer crashes; it now returns a validation error

## [0.21.2] - 2026-09-14

### Security

- `/oauth/authorize` and `/oauth/consent` no longer redirect OAuth errors to an unvalidated, client-supplied `redirect_uri`. Requests whose `client_id` or `redirect_uri` cannot be validated now return `400` directly (HTML for browsers, JSON for API clients), closing an open-redirect/phishing vector and bringing the endpoints in line with RFC 6749 §4.1.2.1. Errors for validated redirect URIs (e.g. `invalid_scope`, `unsupported_response_type`) still redirect as before
- OAuth error responses are now JSON for any client that explicitly asks for it (via `_format=json` or an `Accept` header containing `application/json`, including `application/json, */*`). Previously `*/*` in the `Accept` header resolved to HTML
- The OAuth consent and error pages render as standalone documents instead of being wrapped in the application root layout (which produced nested `<html>`/`<body>` elements)

### Fixed

- Flaky organization-deletion tests on CI. Cascading organization deletes race with concurrent async MySQL sandbox transactions, hold locks past DBConnection's 15s deadline, and fail with `socket closed`. The affected tests now run with `async: false`, matching Ecto's guidance that MySQL does not support concurrent transactional tests

## [0.21.1] - 2026-09-14

### Changed

- Upgraded to Elixir 1.20.4
- Docker build now installs `lksctp-tools`, providing `libsctp.so.1` and silencing the OTP `Failed open sctp dynamic library` startup warning
- Refreshed the Debian base image to the latest published `trixie` snapshot (`trixie-20260824-slim`)

## [0.21.0] - 2026-09-12

### Added

- Endpoint URL scheme and port are now environment-overridable via `URL_SCHEME` and `URL_PORT`. Defaults remain `https`/`443` for production, but `URL_SCHEME=http URL_PORT=4000` makes containerized CI and local HTTP deployments advertise correct OIDC discovery URLs and ID token `iss` claims

### Fixed

- Management API application responses (list, show, create, update, and regenerate-secret) now include the application's `scopes` as a JSON array, so clients can verify what an application may request
- Management API application create/update requests now return a `422 validation_failed` error for unexpected top-level parameters (including a misplaced top-level `scopes`) or a missing `application` envelope instead of silently ignoring them or crashing

## [0.20.1] - 2026-09-07

### Fixed

- Regenerated OAuth client secrets are now actually persisted. The `regenerate-secret` API endpoint returned a new secret in its response but never stored it, leaving the old secret active. Clients rotating credentials now receive credentials that work, and the old secret is revoked as expected
- Admin user edit form no longer requires retyping the user's email address. The email field previously rendered blank (with a `required` attribute) because it read a field that no longer exists, blocking form submission; it now displays the user's primary email read-only, and email changes go through the dedicated email management flows

## [0.20.0] - 2026-08-26

### Added

- Per-organization password complexity policy. Organization admins can now configure the password requirements (minimum/maximum length, required uppercase/lowercase/digit/special character classes, and the common-password blocklist) via the Configuration settings page. The previous strict rules remain the default so existing organizations see no change until they opt in
- Password validation (registration, admin user creation, self-service change, password reset, invitation acceptance, and SCIM provisioning) now resolves the effective policy for the organization
- SCIM-generated passwords now satisfy the organization's configured policy
- Password hint text in the UI (Add User, Accept Invitation, Change Password, Password Reset, Create Organization) reflects the organization's effective policy

## [0.19.3] - 2026-08-26

### Fixed

- Token endpoint now supports `client_secret_basic` authentication (RFC 6749 §2.3.1). Client credentials are read from the `Authorization: Basic` header in addition to the form body, fixing a 500 error for OIDC clients (e.g. Spring Security) that default to Basic auth

## [0.19.2] - 2026-08-24

### Fixed

- Fixed production deploy crash: `Mix.env/0` is not available in releases, replaced with `Application.get_env(:authify, :env)` in the tenant_base_domain seed migration

## [0.19.1] - 2026-08-24

### Fixed

- Fixed MySQL deadlock (1213) in configuration value upsert — `upsert_configuration_value/3` now uses an atomic `ON DUPLICATE KEY UPDATE` instead of a check-then-insert TOCTOU race
- Fixed MFA lockout so it can actually be disabled (`|| true` always evaluated truthy)

### Changed

- Replaced hardcoded placeholder maintenance page data with real BEAM VM stats (memory, schedulers, run queue, process count), real MySQL database/table sizes, and real Oban pending job count
- Removed placeholder backup, orphaned sessions, temp files, and maintenance logs from the maintenance page
- Seeded `tenant_base_domain` via a test-only migration to eliminate concurrent-write deadlocks in async tests

## [0.19.0] - 2026-08-23

### Changed

- Upgraded to Elixir 1.20.3 and Erlang/OTP 29.0.5
- CI now tests on both Elixir 1.20.3 and the `main` branch (dev/edge)

### Fixed

- Resolved warnings introduced by Elixir 1.20's stricter typechecker
- Fixed MFA lockout so it can actually be disabled (`|| true` always evaluated truthy)

## [0.18.0] - 2026-08-23

### Changed

- Split the monolithic `Authify.Accounts` context into focused contexts: `Authify.Groups`, `Authify.Certificates`, `Authify.Invitations`, `Authify.Stats`, and `Authify.PersonalAccessTokens`
- Extracted SCIM provisioning from Accounts into `Authify.SCIM.Provisioning`
- Extracted MFA orchestration from the controller into `Authify.MFA.Flow`
- Extracted shared controller boilerplate between the API and SCIM controllers
- Improved test performance by running previously-serial test suites asynchronously
- Parallelized the CI test suite across four partitions

### Fixed

- Fixed intermittent `could not checkout the connection` flake by adding connection pool headroom for async preloading
- Fixed flaky health cache test by using millisecond resolution for the cache TTL

### Dependencies

- Bumped `phoenix_live_view` to 1.2.9
- Bumped `phoenix_live_dashboard` to 0.9.0
- Bumped `guardian` to 2.5.0
- Bumped `phoenix` to 1.8.11
- Bumped `swoosh` to 1.27.0

## [0.12.3] - 2026-02-05

### Fixed

- Fixed logout bug where authenticated users visiting `/` would be unexpectedly logged out when their organization context was invalid or missing
- Login page now properly redirects authenticated users to their current organization's dashboard instead of clearing their session

## [0.12.2] - 2026-02-03

### Fixed

- Fixed trusted device revocation functionality in MFA profile page - "Revoke" buttons now properly send DELETE requests using Phoenix link helpers instead of unsupported data-method attributes
- Fixed redirect after revoking trusted devices to keep users on the MFA profile page instead of navigating to a non-existent devices page
- Removed dedicated trusted devices page (/profile/mfa/devices) in favor of showing all devices inline on the main MFA profile page, sorted by most recently used
- Fixed "Regenerate Codes" button to use proper Phoenix link helper with POST method

## [0.12.1] - 2026-01-25

### Changed

- Simplified user profile page by consolidating security actions into Account Security card and removing duplicate links (#27)

## [0.12.0] - 2026-01-24

### Added

- **WebAuthn/FIDO2 Multi-Factor Authentication**
  - Full WebAuthn (FIDO2) implementation for modern, phishing-resistant authentication
  - Support for hardware security keys (YubiKey, Titan Key, etc.)
  - Support for platform authenticators (Face ID, Touch ID, Windows Hello)
  - Passkey support for passwordless authentication flows
  - WebAuthn credential registration and management UI
  - Real-time credential verification during login
  - User-friendly setup wizard with device detection
  - Comprehensive credential management interface
  - Organization-level WebAuthn configuration and feature toggle
  - WebAuthn support in MFA verification flow
  - Challenge-based authentication with secure random generation
  - Attestation and assertion verification
  - Credential storage with public key and counter tracking
  - Browser compatibility detection and graceful degradation

- **WebAuthn Management UI**
  - Dedicated credential management page at `/{org_slug}/webauthn`
  - Registration flow with real-time feedback
  - Credential listing with device information
  - Credential revocation capability
  - Integration with existing MFA management interface
  - Visual indicators for credential status and last use
  - Responsive design with Bootstrap 5 styling

- **WebAuthn API Enhancements**
  - Management API endpoints for WebAuthn credential management
  - User WebAuthn status in user detail endpoints
  - Organization WebAuthn settings in organization API
  - OpenAPI documentation for WebAuthn endpoints

### Changed

- MFA verification flow enhanced to support multiple authentication methods (TOTP + WebAuthn)
- Login flow updated to offer WebAuthn as an alternative to TOTP when available
- User profile shows WebAuthn credential status alongside TOTP status
- Organization configuration UI includes WebAuthn feature toggle

### Security

- WebAuthn provides phishing-resistant authentication via public key cryptography
- Challenge-response mechanism prevents replay attacks
- Secure credential storage with public keys only (private keys never leave device)
- Origin and RP ID validation prevents cross-site attacks
- Attestation verification for hardware security key validation
- Signature counter tracking detects credential cloning attempts

### Technical

- Database migrations for webauthn_credentials and webauthn_challenges tables
- New `Authify.MFA.WebAuthn` context module with credential and challenge management
- WebAuthn controller with registration, verification, and management actions
- JavaScript WebAuthn integration using native Web Authentication API
- Complete test coverage (500+ new tests for WebAuthn functionality)
- Integration tests for full WebAuthn registration and authentication flows
- Wax library for WebAuthn protocol implementation
- CBOR library for FIDO2 data encoding/decoding

## [0.11.0] - 2026-01-21

### Added

- **SCIM 2.0 Service Provider (Inbound Provisioning)**
  - RFC 7644 compliant SCIM 2.0 Service Provider implementation
  - Full CRUD operations for Users and Groups resources
  - Advanced filtering with RFC 7644 filter expressions (logical operators, attribute paths, multi-valued attributes)
  - Bulk operations endpoint supporting up to 1000 operations per request with atomic transactions
  - ETag support for optimistic concurrency control (If-Match/If-None-Match headers)
  - Self-service `/scim/Me` endpoint for authenticated user operations
  - Discovery endpoints: ServiceProviderConfig, ResourceTypes, and Schemas
  - OAuth 2.0 authentication with granular scopes (scim:read, scim:write, scim:users:*, scim:groups:*, scim:me:*)
  - Multi-email support for users with primary email designation
  - Organization-scoped operations with multi-tenant isolation
  - Per-organization feature toggle

- **SCIM 2.0 Client (Outbound Provisioning)**
  - Automatic provisioning of users and groups to downstream applications (Slack, GitHub, AWS, etc.)
  - Multi-provider support with configurable attribute mapping per provider
  - Event-driven provisioning using Phoenix.PubSub and Task.Supervisor
  - Retry logic with exponential backoff (up to 5 attempts: 5min, 15min, 45min, 2h, 6h)
  - Detailed sync logging with status tracking and error capture
  - External ID mapping for tracking remote system IDs
  - Connection testing and manual sync capabilities
  - Web UI and Management API for SCIM client configuration
  - OAuth 2.0 scopes for client management (scim_clients:read, scim_clients:write)

- **Audit Logging Enhancements**
  - SCIM-related audit events (user/group created/updated/deleted, bulk operations)
  - Event category filtering in audit log UI (Authentication, User Management, OAuth, SAML, SCIM, etc.)
  - Server-side category filtering without JavaScript dependency

- **Dynamic Scope Selection**
  - Scope selection UIs now use `Authify.Scopes.scopes_by_category()` for dynamic generation
  - New scopes automatically appear when added to Scopes module
  - Consistent categorization across Management API and Personal Access Token UIs
  - Select All / Deselect All functionality

### Changed

- User schema enhanced to support multiple email addresses
- Audit log filtering improved with event category support
- Scope selection in all UIs now dynamically generated from central source

### Security

- SCIM endpoints protected with OAuth 2.0 token authentication
- Granular scope-based authorization for SCIM operations
- SCIM client credentials encrypted at rest using AES-256-GCM
- Rate limiting applies to all SCIM endpoints
- Multi-tenant isolation for SCIM data
- ETag support prevents concurrent modification conflicts
- Comprehensive audit trail for all SCIM operations

### Technical

- Database migrations for emails, scim_clients, scim_sync_logs, and scim_external_ids tables
- New SCIM modules: Service Provider context, Resource formatters, Filter parser, Client provisioner
- SCIM controllers for Users, Groups, Me, Bulk, and discovery endpoints
- SCIM client controllers for admin UI and Management API
- 1187 tests passing with comprehensive SCIM coverage
- Updated OpenAPI documentation with all SCIM endpoints
- README.md updated with bi-directional SCIM 2.0 capabilities

### Current Limitations

- SCIM search endpoint (`POST /.search`) not yet implemented (most clients use GET with filters)
- SCIM schema extensions not supported (only core User and Group schemas)

## [0.10.1] - 2026-01-11

### Changed

- Added the ABCSize credo check and made the CyclomaticComplexity check more strict in the CI pipeline
- Refactored functions that now violate the new ABCSize or CyclomaticComplexity thresholds to comply with the stricter checks
- Updated all dependencies to their latest versions, including Erlang/OTP 28.3 and Elixir 1.19.5.

## [0.10.0] - 2026-01-09

### Added

- **TOTP Multi-Factor Authentication (MFA) System**
  - Complete TOTP (Time-based One-Time Password) implementation for enhanced account security
  - QR code generation for easy authenticator app enrollment (Google Authenticator, Authy, etc.)
  - Manual entry option with formatted secret key display
  - Real-time verification during login with rate limiting
  - Comprehensive web UI for MFA setup, verification, and management

- **MFA Backup Codes**
  - 10 single-use backup codes generated during TOTP setup
  - Secure recovery mechanism when authenticator app is unavailable
  - Code regeneration capability with audit logging
  - Encrypted storage with automatic consumption tracking

- **Trusted Device Management**
  - "Remember this device for 30 days" option during MFA verification
  - Secure device token storage and validation
  - Per-device management UI with revocation capability
  - Bulk device revocation for security incidents
  - Device metadata tracking (name, IP, user agent, last used)

- **MFA Rate Limiting and Lockout Protection**
  - Configurable failed attempt thresholds (default: 5 attempts)
  - Automatic lockout after threshold exceeded (default: 5 minutes)
  - Per-organization lockout settings (attempts, duration, enable/disable)
  - Lockout status display with expiry countdown
  - Admin unlock capability for locked-out users
  - Complete lockout history tracking with audit trail

- **Organization-Level MFA Enforcement**
  - Optional organization-wide MFA requirement setting
  - Automatic enforcement during login for non-compliant users
  - Graceful redirect to MFA setup when required but not enabled
  - Configuration UI for admins to toggle MFA requirements
  - Proper handling of trusted devices when MFA is required

- **Admin MFA Management Interface**
  - View MFA status for any user (TOTP enabled, backup codes count, trusted devices)
  - Unlock locked-out users via web UI
  - Complete MFA reset (disables TOTP, revokes devices, clears codes)
  - Integrated into user detail pages with clear status indicators
  - Protection against self-targeting for dangerous operations

- **MFA Management API Endpoints**
  - `GET /{org_slug}/api/users/:id/mfa` - Get detailed MFA status
  - `POST /{org_slug}/api/users/:id/mfa/unlock` - Unlock MFA lockout
  - `POST /{org_slug}/api/users/:id/mfa/reset` - Reset user's MFA completely
  - Full JSON:API response format with HATEOAS links
  - Uses existing `users:read` and `users:write` OAuth scopes
  - Comprehensive OpenAPI 3.1.0 documentation with examples

- **MFA Audit Logging**
  - All MFA events logged: enabled, disabled, verified, failed attempts
  - Backup code regeneration and usage tracking
  - Trusted device creation and revocation events
  - Lockout and unlock events with admin actor tracking
  - MFA reset operations with metadata

### Changed

- Login flow now checks for TOTP enrollment and trusted devices
- Session handling extended to support MFA pending state
- Profile page enhanced with MFA status section and setup links
- User detail pages show comprehensive MFA information
- Navigation includes MFA management section under profile

### Security

- TOTP secrets encrypted at rest using Cloak encryption
- Backup codes stored as bcrypt hashes (single-use enforcement)
- Trusted device tokens are cryptographically secure random values
- Rate limiting prevents brute force attacks on TOTP verification
- Automatic lockout mechanism protects against repeated failed attempts
- Comprehensive audit trail for all MFA-related security events

### Technical

- Database migrations for TOTP fields, trusted_devices, and totp_lockouts tables
- New `Authify.MFA` context module with 25+ functions
- MFA controller with 10+ actions for setup, verification, and management
- Complete test coverage (80+ new tests, all passing)
- Integration with existing Guardian authentication
- Telemetry configuration improved to prevent test environment pollution

## [0.8.1] - 2025-12-24

### Added

- **SAML Provider Management API Documentation**
  - Comprehensive OpenAPI documentation for SAML provider endpoints (GET, POST, PUT, DELETE)
  - Detailed examples showing mustache-style attribute mapping templates
  - Request/response schemas with full field descriptions
  - Security scopes and authentication requirements documented

## [0.8.0] - 2025-12-24

### Added

- **Mustache-style template interpolation for SAML attribute mapping**
  - True regex-based `{{field_name}}` placeholder parsing for SAML attributes
  - Support for complex multi-field templates like `"{{first_name}} {{last_name}}"`
  - Smart handling of multi-valued attributes (e.g., groups) - returns list directly when `{{groups}}` is the sole template
  - Graceful handling of nil values and whitespace in placeholders
  - Updated default SAML attribute mapping to use new mustache format
  - Comprehensive test coverage with 8 new test cases for template interpolation
  - All 730 tests passing

## [0.7.1] - 2025-12-22

### Added

- **OIDC groups claim support** in OAuth2/OIDC userinfo endpoint
  - New `groups` scope returns array of user's group names
  - Matches SAML groups attribute implementation for consistency
  - Efficient group preloading when scope is requested
  - Standard OIDC claim compatible with most identity-aware applications
  - Comprehensive test coverage for groups claim scenarios

## [0.7.0] - 2025-12-22

### Added

- Username support in user creation and editing forms
  - Optional field, unique per organization
  - Displayed in user profile and user lists
  - Can be set during user creation or updated later
- Admin user editing capabilities
  - Admins can now edit other users' names, usernames, and emails
  - Full edit form with validation and error handling
  - Proper permission checks (admin or global admin required)
  - Edit buttons added to user detail and index pages
  - Audit logging for all user updates
- Email verification security enhancement
  - Email verification is automatically cleared when email address changes
  - Applies to both admin-initiated and self-service profile updates
  - Prevents security bypass via email change
  - Comprehensive test coverage for verification reset behavior
- Groups system for application access management
  - Replaces legacy ApplicationGroups with new Groups model
  - Many-to-many relationships with users via GroupMembership join table
  - Polymorphic ApplicationAssignment for both OAuth2 and SAML applications
  - Complete CRUD interface for group management
  - Member management UI for adding/removing users and applications
  - SAML group membership attributes in SAML assertions

### Changed

- Consolidated Groups system architecture
  - Removed legacy ApplicationGroups (2,522 lines of code removed)
  - Navigation updated to remove ApplicationGroups references
  - Groups now support both OAuth and SAML applications in a unified model
  - Simplified data model with clearer relationships

### Fixed

- Fixed template bugs in group views accessing nested user fields
  - Group show and manage_members templates now correctly access User objects
  - Resolved "key :user_groups not found" errors

## [0.6.4] - 2025-12-20

### Fixed

- Fixed critical configuration settings bugs that prevented organization settings from being saved
  - Fixed KeyError when accessing user.global_admin field by calling User.global_admin?/1 function instead
  - Fixed type comparison issue where string form values were compared to integer quota values
    - In Elixir's term ordering, strings are always greater than integers, causing validation to incorrectly fail
    - Added proper type casting before comparison in validate_rate_limit_with_quota/3
  - Fixed empty string handling for rate limit settings
    - Empty strings are now properly treated as nil (not set), allowing fallback to quota defaults
    - Users can now leave rate limit fields blank to use the organization's quota value

## [0.6.3] - 2025-12-18

### Fixed

- Fixed critical UX bug where personal access tokens were not displayed after creation
  - Controller now passes plaintext token instead of hashed value to flash
  - Template now uses correct string keys to access flash values
  - Removed confusing hashed token display from existing tokens list
  - Improved dark mode styling for token display box
- Fixed Management API audit logs endpoint JSON serialization errors
  - Added Jason.Encoder derivation to AuditLog.Event schema
  - Fixed pagination by converting page/per_page to limit/offset
  - Added URL pluralization rule for consistent hyphenated URLs
- Fixed FunctionClauseError in User.super_admin?/1 when called with service account maps
  - Added catch-all clause to handle non-User struct values
- Added comprehensive test suite for audit logs API endpoints (12 tests)

## [0.6.2] - 2025-12-17

### Fixed

- Static assets were not being included in the Docker image, causing 404s for images
  - Updated .dockerignore to allow `/priv/static` to make it to the final image

## [0.6.1] - 2025-12-17

### Fixed

- Corrected OpenAPI schema references for collection links in API documentation
  - Updated `links` property in collection responses to reference `CollectionLinks` schema
  - Fixed incorrect reference to `HateoasLink` schema
- Fully switched to Kubernetes DNS-based clustering for Erlang nodes
  - Removed RBAC configuration and dependencies
  - Simplified deployment manifests by eliminating `rbac.yaml` and related settings
  - Updated documentation to reflect DNS-based clustering setup

## [0.6.0] - 2025-12-17

### Added

- Initial support for Kubernetes RBAC-based clustering with libcluster
  - Uses Kubernetes API strategy for node discovery
  - Requires ServiceAccount with permissions to list/watch pods in the namespace
  - Configured via environment variables:
    - `RELEASE_NAMESPACE`: Namespace where Authify is deployed
    - `CLUSTER_SERVICE_NAME`: Headless service name for DNS resolution
    - `RELEASE_NODE`: Pod name of the current node (set via downward API)
    - `POD_NAME`: Pod name of the current node (set via downward API)
  - Updated Kubernetes manifests:
    - Renamed headless service to `authify-internal` for clustering
    - Created Role and RoleBinding for pod reading permissions
    - Set environment variables in ConfigMap and Deployment
  - Documentation updated in `k8s/README.md` with setup instructions
- Fixed usage of `Mix.env()` in production code to use `Application.get_env()` instead
- API documentation base URL is now configurable via `API_BASE_URL` environment variable

## [0.5.0] - 2025-12-17

### Added

- Health check endpoint at `/health` for Kubernetes liveness and readiness probes
  - Verifies application and database connectivity
  - Returns 200 OK when healthy, 503 Service Unavailable when unhealthy
  - 1-second response caching to prevent database connection pool exhaustion
  - ETS-based cache for high-performance and thread-safe operation
  - No authentication required (designed for infrastructure monitoring)
  - Comprehensive test coverage including cache behavior and concurrent requests

## [0.4.2] - 2025-12-16

### Fixed

- Fixed UndefinedFunctionError in production by replacing Mix.env() with Application.get_env() in prometheus_children/0
- Updated Guardian configuration to use environment variables (GUARDIAN_SECRET_KEY or SECRET_KEY_BASE)

## [0.4.1] - 2025-12-16

### Changed

- Updated Docker build action to v6 in GitHub release workflow

## [0.4.0] - 2025-12-04

### Changed
- Updated Elixir from 1.18.4 to 1.19.4
- Updated Erlang/OTP from 27.3.4.2 to 28.2
- Updated 13 dependencies to latest versions:
  - Phoenix 1.8.1 → 1.8.2
  - Phoenix LiveView 1.1.14 → 1.1.18
  - Phoenix Ecto 4.6.5 → 4.7.0
  - Ecto 3.13.3 → 3.13.5
  - And 9 other packages
- Replaced manual ASN.1 certificate generation in test fixtures with X509 library for OTP 28 compatibility
- Fixed code quality issues: replaced inefficient length/1 checks with Enum.empty?/1

### Added
- Comprehensive release process documentation in CONTRIBUTING.md
  - Step-by-step release checklist
  - Version numbering guidelines
  - Automated GitHub Actions release workflow documentation
  - Common issues and troubleshooting

## [0.3.0] - 2025-10-22

### Changed
- **BREAKING:** `SAML.Certificate.private_key` field now uses `Authify.Encrypted.Binary` type
  - Private keys are now encrypted at rest using AES-256-GCM
  - Existing plaintext private keys in `saml_certificates` table are incompatible and must be re-imported
  - Private keys are excluded from JSON serialization to prevent accidental exposure

### Security
- **SECURITY FIX:** SAML certificate private keys are now encrypted at rest
  - Previously stored as plaintext in database
  - Now encrypted using same mechanism as `Accounts.Certificate` and `OAuth.Application.client_secret`
  - Adds comprehensive test coverage for encryption/decryption functionality

### Migration Notes
- For pre-production deployments: Reset database to apply encryption changes
- For production deployments with existing SAML certificates: Manual migration required to encrypt existing private keys
- No migration provided as project is in active development with no production users

## [0.2.0] - 2025-10-15

### Added
- **Comprehensive Audit Logging System** - Complete audit trail for security and compliance
  - 36 event types covering all system operations:
    - Authentication events (login success/failure, logout, session expiry)
    - Password management (reset requested/completed, password changed)
    - Email verification (resent, confirmed)
    - OAuth flows (authorization, consent, token grants/refreshes)
    - SAML operations (SSO, assertion issued, SLO)
    - User management (created, updated, deleted, enabled/disabled)
    - Invitation lifecycle (invited, accepted, revoked)
    - Role changes (assigned, revoked)
    - OAuth client management (created, updated, deleted, secret regenerated)
    - SAML service provider management (created, updated, deleted)
    - Application group management (created, updated, deleted)
    - Organization management (created, updated, deleted)
    - Certificate lifecycle (created, activated, deactivated, deleted)
    - Personal access token management (created, deleted)
    - Settings changes, rate limit exceeded, permission/scope denied
    - API access, API key management, suspicious activity
  - Polymorphic actor support (user, API client, application, system)
  - Organization-scoped with multi-tenant isolation
  - Async event logging for high performance
  - Web UI audit logging for all user-facing operations
  - Management API audit logging with full parity
  - Audit logs API endpoint with comprehensive filtering:
    - Filter by event type, actor, resource, outcome, date range
    - Pagination support (configurable per_page, max 100)
    - New `audit_logs:read` OAuth scope
    - Organization-scoped access control
  - OpenAPI documentation for audit logs API
  - 728 passing tests with comprehensive coverage

### Changed
- Enhanced AuditHelper with additional logging functions for API operations
- Updated all Management API controllers with audit logging
- Improved email verification resend with success/failure audit tracking
- Added source metadata ("web" vs "api") to distinguish event origins

## [0.1.2] - 2025-10-09

### Fixed
- Code formatting in footer layout (HEEx formatting compliance)

## [0.1.1] - 2025-10-09

### Added
- GitHub issue templates (bug report, feature request, security, documentation)
- GitHub pull request template with comprehensive checklist
- Version badge in README.md
- Version display in application footer
- CHANGELOG.md for tracking releases

### Changed
- Updated GitHub release workflow to use `gh` CLI instead of deprecated action
- Improved CI to require credo and sobelow checks to pass

### Fixed
- Code quality improvements to satisfy `mix credo --strict`
- Resolved 101 code style issues (documentation, naming conventions, refactoring)

## [0.1.0] - 2025-10-09

Initial release of Authify - Multi-tenant Identity Provider

### Core Features

#### Multi-tenancy
- Organization-scoped data isolation with MySQL backend
- Custom domain mapping per organization
- Subdomain-based tenant resolution
- Path-based tenant fallback
- Global "authify-global" organization for system-wide settings

#### Authentication & User Management
- Organization signup flow with admin account creation
- Secure user login/logout with session management
- User invitation system with email-based onboarding
- Role-based access control (admin, user, global admin)
- Comprehensive user profile management (view, edit, password change)
- Password complexity validation and security requirements
- Password reset flow with email delivery and secure tokens

#### OAuth2/OIDC Identity Provider
- Complete OAuth2 authorization code flow implementation
- OAuth application registration and management
- Consent screen with scope selection
- JWT access token and ID token generation
- OIDC discovery endpoint (`/.well-known/openid-configuration`)
- JWKS endpoint for public key distribution
- Userinfo endpoint with claims mapping
- Organization-scoped OAuth client management
- Client credentials grant for Management API authentication
- Personal Access Tokens (PATs) for user-specific API access

#### SAML 2.0 Identity Provider
- SAML IdP metadata endpoint (`/saml/metadata`)
- SAML SSO endpoint with HTTP-Redirect and HTTP-POST bindings
- SAML assertion generation with user attributes
- SAML service provider registration and management
- Configurable attribute mapping per service provider
- SAML session management for logout tracking
- SAML Single Logout (SLO) with SP-initiated and IdP-initiated support
- XML digital signatures (RSA-SHA256 with XMLDSig)
- Certificate management with X509 library
- Auto-submit forms for seamless SP integration

#### Admin Dashboard
- Organization management interface (global admin)
- User management with role assignment
- OAuth application management
- SAML service provider management
- System analytics and dashboard
- Invitation management
- Context-sensitive navigation
- Bootstrap 5.3 responsive UI with dark mode support

#### Configuration System
- Polymorphic configuration model with code-based schemas
- Global settings:
  - Organization self-registration control (default: disabled)
  - Site name customization
  - Support email configuration
- Organization-specific settings:
  - User invitation toggle
  - SAML feature toggle
  - OAuth/OIDC feature toggle
  - SMTP configuration with encrypted credentials
  - Email link domain configuration
- Configuration UI via web dashboard
- Configuration API via Management API endpoints
- ETS-based caching with PubSub invalidation

#### Management API
- RESTful API with header-based versioning (`Accept: application/vnd.authify.v1+json`)
- HATEOAS/JSON:API compliant responses
- OAuth2 client credentials authentication
- Comprehensive API endpoints:
  - Organizations
  - Users
  - Invitations
  - OAuth Applications
  - Application Groups
  - SAML Service Providers
  - Certificates
  - Configuration
- OpenAPI 3.1.1 specification (auto-generated)
- Interactive API documentation with Scalar UI
- Scoped access control per endpoint

#### Rate Limiting & DDoS Protection
- Configurable per-organization rate limits
- Hierarchical quota system (super admin quotas + org admin limits)
- ETS-based caching for high-performance lookups
- Multi-tenant rate isolation (auth, OAuth, SAML, API scopes)
- Web UI and API for rate limit configuration
- Automatic cache invalidation on updates

#### Email System
- Organization-specific SMTP configuration
- Encrypted SMTP credentials at rest
- Email types:
  - User invitations with auto-verify
  - Password reset with secure tokens (24h expiry)
  - Email verification for directly-created users (24h expiry)
- HTML and plain text templates
- Development mailbox at `/dev/mailbox`

### Security Features
- CSRF protection (Phoenix built-in)
- Security headers configured
- Secure session management with proper cleanup
- Password complexity requirements with bcrypt hashing
- Token-based authentication (Guardian JWT)
- JWT signature verification with rotating keys
- SAML XML signature verification
- Certificate-based SAML signing
- Rate limiting for authentication endpoints

### Deployment & Infrastructure
- Production-ready Dockerfile with multi-stage build
- Kubernetes deployment manifests:
  - Deployment with health checks
  - Service (HTTP + metrics)
  - Ingress with TLS support
  - HorizontalPodAutoscaler
  - ServiceMonitor for Prometheus
  - ConfigMap and Secret templates
  - Namespace isolation
- Docker Compose for local development
- Health check endpoints
- Prometheus metrics integration (`:9568/metrics`)
- Kubernetes DNS-based clustering support
- Zero-downtime upgrade procedures

### Testing
- Comprehensive test coverage
- OAuth flow integration tests
- SAML flow integration tests
- Multi-tenant isolation tests
- Rate limiting test helpers
- All tests passing with no warnings

### Documentation
- Comprehensive README with:
  - Architecture overview
  - Installation guides (Docker, Docker Compose, Kubernetes)
  - Usage examples (OAuth, SAML, Management API)
  - Configuration reference
  - Security hardening checklist
  - Troubleshooting guide
- Kubernetes deployment documentation (`k8s/README.md`)
- OpenAPI 3.1.1 API specification
- Interactive API documentation (Scalar UI)
- Contributing guidelines
- Security policy with responsible disclosure

### Technical Stack
- Elixir 1.15+ with OTP 25+
- Phoenix 1.8.1 web framework
- MySQL 8.0+ database
- Bootstrap 5.3 with dark mode support
- Phoenix LiveView for interactive components
- Guardian for JWT authentication
- Ecto for database ORM
- Hammer for rate limiting
- X509 for certificate management
- SweetXML for SAML XML processing
- Req for HTTP client operations
- Prometheus metrics with telemetry
- Bandit web server
[Unreleased]: https://github.com/authify/authify/compare/v0.31.0...HEAD
[0.31.0]: https://github.com/authify/authify/compare/v0.30.3...v0.31.0
[0.30.3]: https://github.com/authify/authify/compare/v0.30.2...v0.30.3
[0.30.2]: https://github.com/authify/authify/compare/v0.30.1...v0.30.2
[0.30.1]: https://github.com/authify/authify/compare/v0.30.0...v0.30.1
[0.30.0]: https://github.com/authify/authify/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/authify/authify/compare/v0.28.2...v0.29.0
[0.28.2]: https://github.com/authify/authify/compare/v0.28.1...v0.28.2
[0.28.1]: https://github.com/authify/authify/compare/v0.28.0...v0.28.1
[0.28.0]: https://github.com/authify/authify/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/authify/authify/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/authify/authify/compare/v0.25.0...v0.26.0
[0.25.1]: https://github.com/authify/authify/compare/v0.25.0...v0.25.1
[0.25.0]: https://github.com/authify/authify/compare/v0.24.2...v0.25.0
[0.24.2]: https://github.com/authify/authify/compare/v0.24.1...v0.24.2
[0.24.1]: https://github.com/authify/authify/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/authify/authify/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/authify/authify/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/authify/authify/compare/v0.21.4...v0.22.0
[0.21.4]: https://github.com/authify/authify/compare/v0.21.3...v0.21.4
[0.21.3]: https://github.com/authify/authify/compare/v0.21.2...v0.21.3
[0.21.2]: https://github.com/authify/authify/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/authify/authify/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/authify/authify/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/authify/authify/compare/v0.20.0...v0.20.1

[0.20.0]: https://github.com/authify/authify/compare/v0.19.3...v0.20.0
[0.19.3]: https://github.com/authify/authify/compare/v0.19.2...v0.19.3
[0.19.2]: https://github.com/authify/authify/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/authify/authify/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/authify/authify/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/authify/authify/compare/v0.12.3...v0.18.0
[0.12.3]: https://github.com/authify/authify/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/authify/authify/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/authify/authify/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/authify/authify/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/authify/authify/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/authify/authify/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/authify/authify/compare/v0.8.1...v0.10.0
[0.8.1]: https://github.com/authify/authify/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/authify/authify/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/authify/authify/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/authify/authify/compare/v0.6.4...v0.7.0
[0.6.4]: https://github.com/authify/authify/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/authify/authify/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/authify/authify/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/authify/authify/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/authify/authify/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/authify/authify/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/authify/authify/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/authify/authify/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/authify/authify/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/authify/authify/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/authify/authify/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/authify/authify/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/authify/authify/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/authify/authify/releases/tag/v0.1.0
