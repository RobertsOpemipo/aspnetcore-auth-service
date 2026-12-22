using System.Data;
using Dapper;
using Microsoft.Extensions.Options;
using Npgsql;

namespace Auth.Api.Auth;

public sealed record TokenResponse(string AccessToken, string TokenType, int ExpiresIn, string RefreshToken);

/// <summary>Either tokens, or a request for the second step of a two-step login.</summary>
public sealed record LoginResult(TokenResponse? Tokens, string? MfaToken);

public sealed record UserProfile(Guid Id, string Email, bool MfaEnabled, DateTime CreatedAt);

public sealed class AuthService(
    NpgsqlDataSource db, PasswordHasher hasher, SecretProtector protector, TokenIssuer tokens,
    TimeProvider clock, IOptions<AuthOptions> options, ILogger<AuthService> log)
{
    private readonly AuthOptions _o = options.Value;

    private sealed record UserRow(Guid Id, string Email, string PasswordHash, byte[]? TotpSecret, byte[]? TotpPendingSecret, DateTime CreatedAt);

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public static string? NormalizeEmail(string? email)
    {
        var e = email?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(e) || e.Length > 254) return null;
        var at = e.IndexOf('@');
        return at > 0 && at == e.LastIndexOf('@') && at < e.Length - 1 && !e.Any(char.IsWhiteSpace) ? e : null;
    }

    // ---------- registration ----------

    public async Task<UserProfile> RegisterAsync(string? email, string? password, CancellationToken ct)
    {
        var normalized = NormalizeEmail(email) ?? throw new AuthException(400, "invalid_email", "Enter a valid email address.");
        if (PasswordPolicy.Check(password ?? "", normalized) is { } problem) throw new AuthException(400, "weak_password", problem);

        string hash;
        using (await hasher.EnterAsync(ct)) hash = hasher.Hash(password!);

        var now = Now;
        var user = new UserProfile(Guid.NewGuid(), email!.Trim(), false, now);
        try
        {
            await using var conn = await db.OpenConnectionAsync(ct);
            await conn.ExecuteAsync(
                """
                INSERT INTO users (id, email, email_normalized, password_hash, created_at, password_changed_at)
                VALUES (@Id, @Email, @normalized, @hash, @now, @now)
                """,
                new { user.Id, user.Email, normalized, hash, now });
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new AuthException(409, "email_taken", "An account with that email already exists.");
        }
        return user;
    }

    // ---------- login ----------

    public async Task<LoginResult> LoginAsync(string? email, string? password, CancellationToken ct)
    {
        // Malformed addresses go through the same path as unknown ones: same work, same answer.
        var normalized = NormalizeEmail(email) ?? (email ?? "").Trim().ToLowerInvariant();

        UserRow? user;
        string? upgradedHash = null;
        // Take a hashing slot before counting the attempt: a busy server answers 503 without using one up.
        using (await hasher.EnterAsync(ct))
        {
            await using (var lookup = await db.OpenConnectionAsync(ct))   // returned to the pool before hashing
            {
                await ReserveAttemptAsync(lookup, normalized, ct);
                user = await lookup.QuerySingleOrDefaultAsync<UserRow>(
                    "SELECT id, email, password_hash, totp_secret, totp_pending_secret, created_at FROM users WHERE email_normalized = @normalized",
                    new { normalized });
            }
            var (valid, needsRehash) = hasher.Verify(password ?? "", user?.PasswordHash ?? hasher.DummyHash);
            if (user is null || !valid) throw AuthException.InvalidCredentials();
            if (needsRehash) upgradedHash = hasher.Hash(password!);
        }

        await using var conn = await db.OpenConnectionAsync(ct);
        await conn.ExecuteAsync("DELETE FROM login_attempts WHERE email_normalized = @normalized", new { normalized });
        if (upgradedHash is not null)
            await conn.ExecuteAsync("UPDATE users SET password_hash = @upgradedHash WHERE id = @Id", new { upgradedHash, user.Id });

        if (user.TotpSecret is not null)
        {
            var challenge = TokenIssuer.NewOpaqueToken();
            await conn.ExecuteAsync(
                "INSERT INTO mfa_challenges (id_hash, user_id, expires_at) VALUES (@hash, @Id, @expires)",
                new { hash = TokenIssuer.HashOpaqueToken(challenge), user.Id, expires = Now + _o.MfaChallengeLifetime });
            return new LoginResult(null, challenge);
        }

        return new LoginResult(await StartSessionAsync(conn, user.Id, user.Email, ["pwd"], ct), null);
    }

    /// <summary>
    /// Counts the attempt before the password is checked, in one atomic upsert. Checking first and
    /// counting after would let 100 parallel guesses all pass the check before any is counted.
    /// Keyed by email, existing or not, so a lockout never reveals whether an account exists.
    /// </summary>
    private async Task ReserveAttemptAsync(NpgsqlConnection conn, string normalized, CancellationToken ct)
    {
        var now = Now;
        var (attempts, windowStartedAt) = await conn.QuerySingleAsync<(int, DateTime)>(
            """
            INSERT INTO login_attempts AS a (email_normalized, attempts, window_started_at) VALUES (@normalized, 1, @now)
            ON CONFLICT (email_normalized) DO UPDATE SET
                attempts          = CASE WHEN a.window_started_at <= @cutoff THEN 1    ELSE a.attempts + 1 END,
                window_started_at = CASE WHEN a.window_started_at <= @cutoff THEN @now ELSE a.window_started_at END
            RETURNING attempts, window_started_at
            """,
            new { normalized, now, cutoff = now - _o.LoginWindow });
        if (attempts > _o.MaxLoginAttempts)
            throw new AuthException(429, "too_many_attempts", "Too many sign-in attempts for this account. Try again later.",
                windowStartedAt + _o.LoginWindow - now);
    }

    public async Task<TokenResponse> CompleteMfaLoginAsync(string? mfaToken, string? code, CancellationToken ct)
    {
        var invalid = new AuthException(401, "invalid_mfa_token", "This sign-in has expired. Start again with your password.");
        if (string.IsNullOrEmpty(mfaToken)) throw invalid;

        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var challenge = await conn.QuerySingleOrDefaultAsync<(Guid UserId, DateTime ExpiresAt, int Attempts, DateTime? UsedAt)>(
            "SELECT user_id, expires_at, attempts, used_at FROM mfa_challenges WHERE id_hash = @hash FOR UPDATE",
            new { hash = TokenIssuer.HashOpaqueToken(mfaToken) }, tx);
        if (challenge == default || challenge.UsedAt is not null || challenge.ExpiresAt <= Now || challenge.Attempts >= _o.MaxMfaAttempts)
            throw invalid;

        var user = await conn.QuerySingleAsync<UserRow>(
            "SELECT id, email, password_hash, totp_secret, totp_pending_secret, created_at FROM users WHERE id = @UserId", new { challenge.UserId }, tx);
        if (user.TotpSecret is null || !await AcceptCodeAsync(conn, tx, user.Id, user.TotpSecret, code))
        {
            await conn.ExecuteAsync("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id_hash = @hash",
                new { hash = TokenIssuer.HashOpaqueToken(mfaToken) }, tx);
            await tx.CommitAsync(ct);
            throw new AuthException(401, "invalid_code", "That code is not valid.");
        }

        await conn.ExecuteAsync("UPDATE mfa_challenges SET used_at = @now WHERE id_hash = @hash",
            new { now = Now, hash = TokenIssuer.HashOpaqueToken(mfaToken) }, tx);
        var session = await StartSessionAsync(conn, user.Id, user.Email, ["pwd", "otp"], ct, tx);
        await tx.CommitAsync(ct);
        return session;
    }

    /// <summary>
    /// A code is accepted once: the matched step must be newer than the last accepted one, recorded
    /// in the same statement. Stops a code read over someone's shoulder from being used again.
    /// </summary>
    private async Task<bool> AcceptCodeAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid userId, byte[] encryptedSecret, string? code)
    {
        var step = Totp.Match(protector.Unprotect(encryptedSecret, $"totp:{userId}"), code, clock.GetUtcNow());
        if (step is null) return false;
        return await conn.ExecuteAsync(
            "UPDATE users SET totp_last_step = @step WHERE id = @userId AND (totp_last_step IS NULL OR totp_last_step < @step)",
            new { userId, step }, tx) == 1;
    }

    // ---------- sessions ----------

    private async Task<TokenResponse> StartSessionAsync(NpgsqlConnection conn, Guid userId, string email, string[] amr, CancellationToken ct, NpgsqlTransaction? tx = null)
    {
        var refresh = await InsertRefreshTokenAsync(conn, tx, userId, Guid.NewGuid(), amr);
        return await ResponseAsync(userId, email, amr, refresh, ct);
    }

    private async Task<string> InsertRefreshTokenAsync(NpgsqlConnection conn, NpgsqlTransaction? tx, Guid userId, Guid familyId, string[] amr)
    {
        var token = TokenIssuer.NewOpaqueToken();
        var now = Now;
        await conn.ExecuteAsync(
            """
            INSERT INTO refresh_tokens (id, token_hash, user_id, family_id, amr, created_at, expires_at)
            VALUES (@id, @hash, @userId, @familyId, @amr, @now, @expires)
            """,
            new { id = Guid.NewGuid(), hash = TokenIssuer.HashOpaqueToken(token), userId, familyId, amr, now, expires = now + _o.RefreshTokenLifetime },
            tx);
        return token;
    }

    private async Task<TokenResponse> ResponseAsync(Guid userId, string email, string[] amr, string refresh, CancellationToken ct) =>
        new(await tokens.AccessTokenAsync(userId, email, amr, ct), "Bearer", (int)_o.AccessTokenLifetime.TotalSeconds, refresh);

    // A class, not a positional record: Dapper reads text[] as System.Array, which only property setters accept.
    private sealed class RefreshRow
    {
        public Guid Id { get; init; }
        public Guid UserId { get; init; }
        public Guid FamilyId { get; init; }
        public string[] Amr { get; init; } = [];
        public DateTime ExpiresAt { get; init; }
        public DateTime? UsedAt { get; init; }
        public DateTime? RevokedAt { get; init; }
        public string Email { get; init; } = "";
    }

    /// <summary>
    /// Rotation with reuse detection (OAuth 2.0 Security BCP). The row lock makes two refreshes
    /// with the same token run one after the other: the first rotates it, the second sees it used.
    /// </summary>
    public async Task<TokenResponse> RefreshAsync(string? refreshToken, CancellationToken ct)
    {
        var invalid = new AuthException(401, "invalid_refresh_token", "Sign in again.");
        if (string.IsNullOrEmpty(refreshToken)) throw invalid;

        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var row = await conn.QuerySingleOrDefaultAsync<RefreshRow>(
            """
            SELECT r.id, r.user_id, r.family_id, r.amr, r.expires_at, r.used_at, r.revoked_at, u.email
            FROM refresh_tokens r JOIN users u ON u.id = r.user_id
            WHERE r.token_hash = @hash FOR UPDATE OF r
            """,
            new { hash = TokenIssuer.HashOpaqueToken(refreshToken) }, tx);
        var now = Now;
        if (row is null || row.RevokedAt is not null || row.ExpiresAt <= now) throw invalid;

        if (row.UsedAt is not null)
        {
            // Someone holds a copy of a token that was already exchanged. We can't tell the thief
            // from the user, so end the whole session for both.
            var revoked = await RevokeAsync(conn, tx, "family_id = @FamilyId", new { row.FamilyId }, "reuse_detected");
            await tx.CommitAsync(ct);
            log.LogWarning("Refresh token reuse for user {UserId}: revoked family {FamilyId} ({Count} tokens)", row.UserId, row.FamilyId, revoked);
            throw new AuthException(401, "refresh_token_reused", "This session was ended for your security. Sign in again.");
        }

        await conn.ExecuteAsync("UPDATE refresh_tokens SET used_at = @now WHERE id = @Id", new { now, row.Id }, tx);
        var next = await InsertRefreshTokenAsync(conn, tx, row.UserId, row.FamilyId, row.Amr);
        await tx.CommitAsync(ct);
        return await ResponseAsync(row.UserId, row.Email, row.Amr, next, ct);
    }

    /// <summary>Ends the session the token belongs to. Always succeeds, so it reveals nothing about the token.</summary>
    public async Task LogoutAsync(string? refreshToken, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(refreshToken)) return;
        await using var conn = await db.OpenConnectionAsync(ct);
        await RevokeAsync(conn, null, "family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = @hash)",
            new { hash = TokenIssuer.HashOpaqueToken(refreshToken) }, "logout");
    }

    public async Task LogoutEverywhereAsync(Guid userId, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await RevokeAsync(conn, null, "user_id = @userId", new { userId }, "logout_all");
    }

    private async Task<int> RevokeAsync(NpgsqlConnection conn, NpgsqlTransaction? tx, string where, object args, string reason)
    {
        var p = new DynamicParameters(args);
        p.Add("now", Now);
        p.Add("reason", reason);
        return await conn.ExecuteAsync($"UPDATE refresh_tokens SET revoked_at = @now, revoked_reason = @reason WHERE revoked_at IS NULL AND {where}", p, tx);
    }

    // ---------- account ----------

    public async Task<UserProfile?> ProfileAsync(Guid userId, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        return await conn.QuerySingleOrDefaultAsync<UserProfile>(
            "SELECT id, email, totp_secret IS NOT NULL AS mfa_enabled, created_at FROM users WHERE id = @userId", new { userId });
    }

    /// <summary>Changing the password ends every session, including any an attacker may hold.</summary>
    public async Task ChangePasswordAsync(Guid userId, string? current, string? next, CancellationToken ct)
    {
        string normalized, hash;
        using (await hasher.EnterAsync(ct))
        {
            UserRow user;
            await using (var lookup = await db.OpenConnectionAsync(ct))
            {
                user = await LoadAsync(lookup, userId);
                normalized = NormalizeEmail(user.Email)!;
                await ReserveAttemptAsync(lookup, normalized, ct); // a stolen access token mustn't allow unlimited guesses
            }
            if (!hasher.Verify(current ?? "", user.PasswordHash).Valid) throw new AuthException(401, "invalid_credentials", "Current password is incorrect.");
            if (PasswordPolicy.Check(next ?? "", normalized) is { } problem) throw new AuthException(400, "weak_password", problem);
            hash = hasher.Hash(next!);
        }

        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await conn.ExecuteAsync("UPDATE users SET password_hash = @hash, password_changed_at = @now WHERE id = @userId",
            new { hash, now = Now, userId }, tx);
        await RevokeAsync(conn, tx, "user_id = @userId", new { userId }, "password_changed");
        await conn.ExecuteAsync("DELETE FROM login_attempts WHERE email_normalized = @normalized", new { normalized }, tx);
        await tx.CommitAsync(ct);
    }

    // ---------- two-step login setup ----------

    public async Task<(string Secret, string Uri)> BeginMfaSetupAsync(Guid userId, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        var user = await LoadAsync(conn, userId);
        if (user.TotpSecret is not null) throw new AuthException(409, "mfa_already_enabled", "Two-step login is already on.");

        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(Totp.SecretBytes);
        await conn.ExecuteAsync("UPDATE users SET totp_pending_secret = @s WHERE id = @userId",
            new { s = protector.Protect(secret, $"totp:{userId}"), userId });
        return (Base32.Encode(secret), Totp.Uri(_o.Issuer, user.Email, secret));
    }

    /// <summary>Turns two-step login on only once the user proves their app produces the right codes.</summary>
    public async Task ConfirmMfaAsync(Guid userId, string? code, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);
        var user = await LoadAsync(conn, userId, tx, forUpdate: true);
        if (user.TotpSecret is not null) throw new AuthException(409, "mfa_already_enabled", "Two-step login is already on.");
        if (user.TotpPendingSecret is null) throw new AuthException(409, "mfa_setup_not_started", "Start setup first.");
        if (!await AcceptCodeAsync(conn, tx, userId, user.TotpPendingSecret, code))
            throw new AuthException(400, "invalid_code", "That code is not valid.");

        await conn.ExecuteAsync("UPDATE users SET totp_secret = totp_pending_secret, totp_pending_secret = NULL WHERE id = @userId", new { userId }, tx);
        await tx.CommitAsync(ct);
    }

    public async Task DisableMfaAsync(Guid userId, string? code, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var user = await LoadAsync(conn, userId, tx, forUpdate: true);
        if (user.TotpSecret is null) throw new AuthException(409, "mfa_not_enabled", "Two-step login is off.");
        if (!await AcceptCodeAsync(conn, tx, userId, user.TotpSecret, code))
            throw new AuthException(400, "invalid_code", "That code is not valid.");

        await conn.ExecuteAsync("UPDATE users SET totp_secret = NULL, totp_last_step = NULL WHERE id = @userId", new { userId }, tx);
        await tx.CommitAsync(ct);
    }

    private static async Task<UserRow> LoadAsync(NpgsqlConnection conn, Guid userId, NpgsqlTransaction? tx = null, bool forUpdate = false) =>
        await conn.QuerySingleOrDefaultAsync<UserRow>(
            $"SELECT id, email, password_hash, totp_secret, totp_pending_secret, created_at FROM users WHERE id = @userId{(forUpdate ? " FOR UPDATE" : "")}",
            new { userId }, tx)
        ?? throw new AuthException(401, "unknown_user", "Sign in again.");
}
