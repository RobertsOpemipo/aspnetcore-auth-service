CREATE TABLE users (
    id                  uuid PRIMARY KEY,
    email               text NOT NULL,
    email_normalized    text NOT NULL UNIQUE,
    password_hash       text NOT NULL,            -- pbkdf2-sha256$iterations$salt$hash
    totp_secret         bytea,                    -- AES-GCM encrypted; NULL while two-step login is off
    totp_pending_secret bytea,                    -- set up but not yet confirmed with a code
    totp_last_step      bigint,                   -- last accepted 30-second step: a code works once
    created_at          timestamptz NOT NULL,
    password_changed_at timestamptz NOT NULL
);

-- Login attempts per email address, whether or not an account exists, so the lockout itself
-- can't be used to find out which addresses are registered. An attempt is counted BEFORE the
-- password is checked, so parallel guesses can't slip past the limit.
CREATE TABLE login_attempts (
    email_normalized  text PRIMARY KEY,
    attempts          int NOT NULL,
    window_started_at timestamptz NOT NULL
);

-- Opaque refresh tokens, stored only as SHA-256 hashes. Each login starts a family; every
-- refresh uses up one token and issues the next in the same family. Presenting a used token
-- again means it was copied, so the whole family is revoked.
CREATE TABLE refresh_tokens (
    id             uuid PRIMARY KEY,
    token_hash     bytea NOT NULL UNIQUE,
    user_id        uuid NOT NULL REFERENCES users,
    family_id      uuid NOT NULL,
    amr            text[] NOT NULL,               -- how the user signed in: {pwd} or {pwd,otp}
    created_at     timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    revoked_at     timestamptz,
    revoked_reason text
);
CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_user_live ON refresh_tokens (user_id) WHERE revoked_at IS NULL;

-- Second step of a two-step login: issued after a correct password, good for a few minutes
-- and a few code attempts.
CREATE TABLE mfa_challenges (
    id_hash    bytea PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users,
    expires_at timestamptz NOT NULL,
    attempts   int NOT NULL DEFAULT 0,
    used_at    timestamptz
);

-- ES256 signing keys. A new key is published in the JWKS before it signs anything
-- (activates_at is in the future), and an old key stays published until every token it
-- signed has expired.
CREATE TABLE signing_keys (
    kid          text PRIMARY KEY,                -- RFC 7638 thumbprint
    public_key   bytea NOT NULL,                  -- SubjectPublicKeyInfo
    private_key  bytea NOT NULL,                  -- PKCS#8, AES-GCM encrypted
    created_at   timestamptz NOT NULL,
    activates_at timestamptz NOT NULL
);
