# ADR-0020 · Invite-only native accounts

Implemented locally on 2026-12-20. Amends ADR-0001, ADR-0005 and ADR-0019.

Workbench owns the user interface. The broker now also authenticates invited native subjects.
The reserved identity prefix is `native|` followed by a broker-generated UUID. An OIDC issuer
cannot supply this namespace. A configured provider named native must be resolved before boot.
External providers still use their original OIDC flow.

The internal admin listener exposes GET and POST /admin/accounts. The caller generates a random
256-bit invitation, encoded as 64 hex characters. A second invitation replaces only a pending one.
A username is case-insensitive and an invitation expires in 30 minutes. Blocking an account
ends its open broker sessions (reason `admin_revoked`); offline user tokens already issued keep
their lifetime. Blocking an activated account is refused when no other activated, enabled account
would remain; a pending invitation can always be blocked. The admin caller may name the acting
administrator in an `x-admin-actor` header (visible ASCII, at most 512 bytes). The listener is
authenticated by key, so the value is recorded as given; without it the actor is `admin_api_key`.

POST /auth/native/start creates a five-minute challenge bound to an HttpOnly transaction cookie
and a nonce. POST /auth/native consumes each step. Both require the configured origin. Both
spend from the public rate limiter when a client-IP header is configured (`login` and `native`
buckets). Each source, keyed by that client key or else the transport peer, has at most four
requests in progress and 64 open sign-ins; the broker as a whole has at most 32 requests in
progress and 512 open sign-ins. Admitted requests wait their turn for the account store; others
are answered busy at once. Behind an edge without a client-IP header the edge is one source. Hosted
clients receive the normal broker session cookies. Desktop clients keep cookies inside the
Workbench sidecar and bind the new session to the original desktop attempt. Native sessions have
a custody parent for the foreign key, with no upstream grant, no scheduled renewal and an already
expired upstream access time. The broker never returns an upstream access token for them.

The private sibling file with extension accounts.sqlite3 holds Argon2id password and invitation
hashes, encrypted TOTP secrets, public WebAuthn credentials, retry state and transactional account
audit entries. Each account audit row records `actor`: the administrator for admin writes, the
account itself for its own credential changes and sign-ins, `unverified` for a refused step.
Back it up with the broker store and keyfile. Keep previous encryption keys for
existing authenticator secrets. The native write transaction serializes verification, replay
checks, credential changes and audit updates. Account-audit retention needs review before large
hosted deployments.

A refused sign-in step is also written to the broker audit as `session.sign_in_refused`
(`anonymous`, reason `native`), with the subject only when the name belongs to an account.
Changing the password, removing passkeys or removing the authenticator ends the account's open
broker sessions (reason `credentials_changed`) before the ceremony can open a new one.

The WebAuthn relying party defaults to the broker domain. BROKER_WEBAUTHN_ORIGIN can pin the
trusted app origin for a desktop relay. Never derive it from client input. A passkey requires user
verification. TOTP uses six digits, 30-second steps and rejects a previously accepted step.
An incorrect authenticator code returns `invalid_authenticator_code` while the original
cookie-bound challenge remains valid. The server retains the same expiry, counts and audits
the failure, and consumes the challenge when the account reaches its normal backoff limit.
No public signup, password-reset-by-email or account recovery bypass is provided.
ADR-0022 (2026-12-31) adds a password reset offered on the admin listener and finished behind the second factor.

The wait after failed sign-ins is at most five minutes, holds back guesses only, never a passkey, and ends when an administrator allows
the account again: a longer one would let anybody who reaches the port keep a person out.

## 2026-12-28 · Desktop passkeys

The packaged Workbench webview has no WebAuthn relying-party origin. The system browser opens
`/auth/desktop-passkey` on the broker's configured HTTP localhost origin, for a desktop attempt.
The page accepts a username for sign-in. Registration begins with the existing password and
factor checks. Both use the native nonce and transaction cookie and the existing verified
desktop handoff. The page never receives the desktop verifier or a bearer token. It serves
no third-party assets, cannot be framed, and is unavailable on hosted origins.
