namespace Auth.Api.Auth;

public sealed class AuthOptions
{
    public string Issuer { get; set; } = "auth-service";
    public string Audience { get; set; } = "api";

    /// <summary>Base64 of 32 random bytes. Encrypts TOTP secrets and private signing keys at rest.</summary>
    public string EncryptionKey { get; set; } = "";

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(10);
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>PBKDF2-HMAC-SHA256 iterations; OWASP's 2023 recommendation is 600,000. Raising it upgrades hashes at next login.</summary>
    public int PasswordIterations { get; set; } = 600_000;

    /// <summary>Password hashes allowed to run at once; 0 means half the CPU cores. The rest wait their turn without holding a thread.</summary>
    public int MaxConcurrentHashes { get; set; }
    /// <summary>How long a sign-in waits for a hashing slot before getting 503, so a login flood sheds logins instead of slowing every request.</summary>
    public TimeSpan HashQueueTimeout { get; set; } = TimeSpan.FromSeconds(10);

    public int MaxLoginAttempts { get; set; } = 5;
    public TimeSpan LoginWindow { get; set; } = TimeSpan.FromMinutes(15);

    public TimeSpan MfaChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public int MaxMfaAttempts { get; set; } = 5;

    public TimeSpan KeyRotationInterval { get; set; } = TimeSpan.FromDays(30);
    /// <summary>How long a new key sits in the JWKS before it signs. Must exceed KeyCacheTtl, so every instance and client has it first.</summary>
    public TimeSpan KeyPropagationDelay { get; set; } = TimeSpan.FromMinutes(10);
    public TimeSpan KeyCacheTtl { get; set; } = TimeSpan.FromMinutes(1);
    public TimeSpan KeyCheckInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Per client IP, on the /auth endpoints. In-process: each instance counts separately.</summary>
    public int RateLimitPerMinute { get; set; } = 30;
}

/// <summary>An expected failure, turned into a problem+json response with a stable code.</summary>
public sealed class AuthException(int status, string code, string title, TimeSpan? retryAfter = null) : Exception(title)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
    public TimeSpan? RetryAfter { get; } = retryAfter;

    public static AuthException InvalidCredentials() => new(401, "invalid_credentials", "Email or password is incorrect.");
}
