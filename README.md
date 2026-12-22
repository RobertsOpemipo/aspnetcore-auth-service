# auth-service

[![Tests](https://github.com/RobertsOpemipo/aspnetcore-auth-service/actions/workflows/tests.yml/badge.svg)](https://github.com/RobertsOpemipo/aspnetcore-auth-service/actions/workflows/tests.yml)

An authentication service in ASP.NET Core (.NET 8) and Postgres, built around the parts
tutorials usually skip:
- refresh token rotation with reuse detection;
- a lockout that holds against parallel guessing and doesn't reveal which emails are registered;
- two-step login with codes that work only once;
- signing key rotation that never breaks a live token.

Fourth in a series after
[aspnetcore-payments-api](https://github.com/RobertsOpemipo/aspnetcore-payments-api),
[aspnetcore-ledger-api](https://github.com/RobertsOpemipo/aspnetcore-ledger-api) and
[aspnetcore-job-queue](https://github.com/RobertsOpemipo/aspnetcore-job-queue).

## Run

```bash
docker compose up -d --build    # API on :8080, Postgres
./demo.sh                       # walkthrough: rotation, reuse, lockout, two-step login, forged tokens
dotnet test                     # 33 tests against real Postgres (Testcontainers; needs Docker)
```

## Endpoints

| Method and path | What it does |
|---|---|
| `POST /auth/register` | Create an account (`email`, `password`) |
| `POST /auth/login` | Password sign-in. Returns tokens, or `mfa_required` and an `mfa_token` |
| `POST /auth/login/mfa` | Second step: `mfa_token` and a 6-digit `code` |
| `POST /auth/refresh` | Exchange a refresh token for a new pair; the old one is used up |
| `POST /auth/logout` | End the session a refresh token belongs to |
| `POST /auth/logout-all` | End every session of the signed-in user |
| `GET /me` | The signed-in user, and how they signed in (`pwd`, `otp`) |
| `POST /me/password` | Change password; ends every session |
| `POST /me/mfa/setup`, `/confirm`, `/disable` | Turn two-step login on (proven with a code) or off |
| `GET /.well-known/jwks.json` | Public keys for verifying access tokens |
| `GET /health` | 200, or 503 when the database is unreachable |

Errors are `application/problem+json` with a stable `code`, such as `invalid_credentials`,
`too_many_attempts` or `refresh_token_reused`.

## Decisions

| Area | Chosen | Rejected, and why |
|---|---|---|
| Password hashing | PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP 2023), from the base class library. The cost is stored in each hash, and a higher setting upgrades the hash at the next login | Argon2id is stronger against GPUs but needs a third-party package. Fast hashes (SHA-256, MD5) are guessable at billions per second |
| Password rules | 12 to 128 characters, a block list, no composition rules (NIST SP 800-63B), Unicode-normalised | "One capital, one symbol" rules, which NIST advises against: they produce `Password1!` |
| Access tokens | ES256 JWTs, 10 minutes, `amr` claim says how the user signed in | HS256: every verifying service would hold the signing secret. Long-lived tokens: they can't be revoked |
| Refresh tokens | 256 random bits, stored as SHA-256 hashes, rotated on every use, grouped in families | JWT refresh tokens: can't be revoked without a lookup anyway. Plaintext storage: a database leak would be a session leak |
| Reuse detection | A used token presented again revokes its whole family | Ignoring reuse: a stolen token works until it expires |
| Lockout | 5 attempts per email per 15 minutes, **counted before** the password is checked, for registered and unknown emails alike | Counting failures after the check: parallel guesses all pass it first. Locking only real accounts: the lockout reveals which emails are registered |
| Unknown emails | Checked against a dummy hash, so they cost the same hashing work and get the same status and body as a wrong password | An early "no such user" return, which can be timed |
| Hashing capacity | At most half the cores hash at once. Extra logins wait without holding a thread; after 10 s they get 503 | Unbounded hashing: a login burst slowed every request until the connection pool ran out (see Proof) |
| Two-step login | RFC 6238 TOTP, ±1 step of drift, each code accepted once (`totp_last_step`) | SMS codes: SIM swapping. Accepting a code for its whole window: replay |
| Secrets at rest | AES-256-GCM for TOTP seeds and private keys, with the owner bound in as associated data | ASP.NET Data Protection: needs its own key storage. No encryption: a database dump would hold every seed and signing key |
| Key rotation | Every 30 days. A new key is published 10 minutes before it signs; an old key stays published until its tokens have expired | Swapping keys in place: tokens already issued fail, and other instances reject the new key until their cache refreshes |
| Validation | The bearer handler trusts exactly the JWKS key set; `ES256` only; issuer, audience and lifetime checked | Trusting the `alg` header: `none` and HS256-with-the-public-key attacks |

## Threat model

| Attack | Defence | Test |
|---|---|---|
| Online password guessing | 5 attempts per account per 15 minutes, plus 30 requests per minute per IP | `Lockout_blocks_even_the_right_password_until_the_window_ends`, `Rate_limit_caps_requests_per_client_ip` |
| Parallel guessing to beat the counter | The attempt is reserved in one atomic upsert before the password check | `Forty_parallel_guesses_get_only_five_password_checks` |
| Finding out which emails have accounts | Identical answers for wrong password and unknown email, and identical lockouts | `Wrong_password_and_unknown_email_get_identical_answers`, `Unknown_email_locks_out_exactly_like_a_registered_one` |
| A login flood used to slow the service | A hashing limit, with fast 503s that don't count as attempts | `A_login_flood_gets_quick_503s_that_do_not_count_against_the_account` |
| Stolen refresh token | Rotation: the thief and the user collide, and the family is revoked | `Refresh_rotates_and_reusing_an_old_token_ends_the_whole_session` |
| Racing refreshes with one token | A row lock serialises them; exactly one wins | `Ten_parallel_refreshes_with_one_token_exactly_one_wins` |
| Forged or altered access tokens | Signature, algorithm allow-list, issuer, audience, expiry | `Tampered_unsigned_foreign_and_misaddressed_tokens_are_rejected` (5 forgeries) |
| Password known, second factor not | No tokens until a valid code; the challenge is not a credential | `With_two_step_login_on_a_password_alone_gets_no_tokens` |
| Code read over a shoulder | Each code is accepted once | `A_code_works_only_once` |
| Guessing the 6-digit code | 5 tries and 5 minutes per challenge | `A_challenge_dies_after_five_wrong_codes_or_five_minutes` |
| Database dump | Refresh tokens hashed; seeds and private keys encrypted and bound to their owner | `Refresh_tokens_are_stored_only_as_hashes`, `Secrets_are_encrypted_at_rest_and_bound_to_their_owner` |
| Account takeover after a leak | Changing the password ends every session | `Changing_the_password_ends_every_session` |

## Proof

**Tests: 33, against real Postgres.**
- A fake clock runs the lockout windows, token expiry, challenge expiry and the 30-day key rotation without waiting.
- The concurrency tests fire real parallel requests.
- Two tests run two app instances against one database. One proves an old password hash is upgraded after a deploy raises the cost. The other proves a key rotated on one instance is trusted by the other before it signs anything.

**The concurrency tests catch the bugs they target.** I removed each protection and reran its test:

| Protection removed | What the test then saw |
|---|---|
| The row lock on refresh | 4 of 10 parallel refreshes with the same token succeeded |
| Counting the attempt before the check (replaced with the usual check-then-count) | 18 of 40 parallel guesses reached the password check, not 5 |

**Load test.** This was on a 4-core shared VM, with k6 and Postgres on the same machine; 20 s, 8 VUs signing in and 32 VUs refreshing and calling `/me`. The rate limit was raised, because every request came from one IP:

| | Requests | Per second | p50 | p95 |
|---|---|---|---|---|
| Refresh + `/me` | 44,226 | 1,342 | 10 ms | 25 ms |
| Password login | 86 | 2.6 | 1.5 s | 4.7 s |
| Errors | 0 of 44,372 | | | |

Logins are slow on purpose: an idle login takes 0.19 s, almost all of it the hash. Under this
mixed load they queue for the hashing slots instead of competing with everything else.

The first run had no hashing limit, and login held its database connection while hashing. Refresh
p95 was then 319 ms, some requests waited up to 15.8 s, and requests failed with "connection pool
exhausted". Limiting concurrent hashes and releasing the connection before hashing fixed that:
p95 fell to 25 ms, with no errors.

```bash
AUTH_RATE_LIMIT=1000000 docker compose up -d --build
docker run --rm --network host -v "$PWD/load:/load" grafana/k6 run /load/auth.js
```

## Known limits

- **Registration reveals existing emails** (`409 email_taken`). Closing that needs an email
  verification flow ("check your inbox" for every address), which needs email delivery. Password
  reset is missing for the same reason.
- **No recovery codes.** A user who loses their authenticator needs an administrator.
- **Access tokens can't be revoked early.** Logout ends the refresh token at once, but an access
  token lives out its 10 minutes. Instant revocation needs a check per request, such as a `jti`
  denylist.
- **Strict reuse detection.** Two browser tabs refreshing with the same token at the same moment
  end the session. Some providers allow a short grace period; clients can avoid it by refreshing
  in one place.
- **The lockout can lock a victim out.** Anyone who knows an email address can make 5 wrong
  guesses. The per-IP limit slows this down; a CAPTCHA after a few failures, or locking per
  account and IP pair, are the usual next steps.
- **The rate limit is per instance**, and uses the socket's IP address. Behind a load balancer it
  needs forwarded headers from trusted proxies, and a shared store such as Redis across
  instances.
- **One encryption key**, from configuration. Production would keep it in a key vault or KMS and
  support rotating it.
- **The block list is 15 passwords.** Production would check a breached-password corpus, such as
  the Have I Been Pwned range API.
- **Tokens are returned in JSON.** Browser apps should keep the refresh token in an `HttpOnly`,
  `SameSite` cookie instead.

## Layout

```
src/Auth.Api/
  Auth/AuthService.cs      registration, login, two-step login, refresh, logout, password change
  Auth/KeyStore.cs         signing keys: create, rotate, publish, and the bearer handler's key source
  Auth/TokenIssuer.cs      access tokens; opaque token generation and hashing
  Auth/PasswordHasher.cs   PBKDF2, hashing slots, password policy
  Auth/Totp.cs             RFC 6238 codes and base32
  Auth/SecretProtector.cs  AES-GCM for secrets at rest
  Auth/Endpoints.cs        HTTP surface, JWKS
  Database/                migrations, applied at startup under an advisory lock
tests/Auth.Tests/          33 tests: login security, sessions, two-step login, key rotation
load/auth.js               k6 load test
demo.sh                    the walkthrough
```
