# ADR-0022 · Native password reset

Implemented locally on 2026-12-31. Amends ADR-0020, which said no account recovery is provided.
Numbered 0022 because ADR-0021 is conditional grant changes. This document states only what this
service does.

## What the admin action does

`POST /admin/accounts {"action":"reset","name":…,"code":…}` on the private admin listener. `code`
is a one-time value the caller made: 64 hex characters, like an invitation. The broker stores an
Argon2id hash of it and an expiry 600 seconds ahead in two new account fields (`reset`,
`reset_expires`; absent in older rows, which still load). It writes `reset_offered` to the account
audit with the actor from `x-admin-actor`, and answers with the account listing, where the account
shows `"reset": true` while the offer can still be used. The listing never holds the value.

It is accepted only for an account that exists, is activated and is not blocked ("Unknown
account.", "That account is not active."). An account with no authenticator and no passkey is
refused: "This account has no authenticator. Ask an administrator of this installation." A second
`reset` replaces the first.

**The action never clears or changes the password.** An offer that is never finished leaves the
account exactly as it was: the old password still signs in, and nobody can lock a person out by
asking for resets.

## Where the authenticator is checked

In the sign-in ceremony (`POST /auth/native`), before the password changes:

1. `{"action":"reset","name","code","password","nonce"}` as the first step. It counts as a guess:
   the failed-try wait applies and a refusal costs one hash, as for `password`. If the stored hash
   verifies and has not expired, the new password is checked against the 15 character rule and its
   hash is held in the ceremony only. The answer is `{"step":"factor"}`.
2. `{"action":"factor","code","nonce"}` with the six-digit code. A wrong code answers
   `invalid_authenticator_code` and keeps the challenge, with the same retry and backoff as
   sign-in. A wrong code leaves the old password in place and the offer pending until its expiry.
3. Only on an accepted code: the password is set, the reset fields, failures and wait are cleared,
   `password_reset` is written with the account as actor, the account's open sessions end
   (`credentials_changed`), other open ceremonies for the name are dropped, and the ceremony signs
   in (`{"step":"done"}` with the session cookies).

The second step also requires that the offer it answered is still the stored one and unexpired, so
a replaced, used or expired offer cannot be finished from an open ceremony. The value works once.
The account keeps its subject, authenticator and passkeys.

An account with passkeys but no authenticator gets `{"step":"assert","options":…}` after step 1
and must answer `{"action":"assert","credential":…}` with a user-verified passkey before the
password changes. This path reuses the passkey sign-in calls. It has no automated test: the test
module has no WebAuthn authenticator.

If the authenticator was removed after the offer and no passkey exists, step 1 is refused with the
no-authenticator message.

## Not done here

- A reset step for a name with no usable offer is refused without counting a failure, as a
  password for a not yet activated account is.
- Changing the password in the management ceremony does not withdraw a pending offer; it expires.
- `docs/openapi.yaml` does not describe the account routes, so it is unchanged.
