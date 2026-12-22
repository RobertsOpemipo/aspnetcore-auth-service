using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace Auth.Api.Auth;

/// <summary>
/// PBKDF2-HMAC-SHA256 from the base class library: no third-party crypto package. The iteration
/// count is stored in each hash, so raising it later upgrades users at their next login.
/// </summary>
public sealed class PasswordHasher
{
    private const string Scheme = "pbkdf2-sha256";
    private const int SaltBytes = 16, HashBytes = 32;
    private readonly int _iterations;
    private readonly Lazy<string> _dummy;
    private readonly SemaphoreSlim _slots;
    private readonly TimeSpan _queueTimeout;

    public PasswordHasher(IOptions<AuthOptions> options)
    {
        var o = options.Value;
        _iterations = o.PasswordIterations;
        _dummy = new(() => Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))));
        var slots = o.MaxConcurrentHashes > 0 ? o.MaxConcurrentHashes : Math.Max(1, Environment.ProcessorCount / 2);
        _slots = new SemaphoreSlim(slots, slots);
        _queueTimeout = o.HashQueueTimeout;
    }

    /// <summary>
    /// A hash costs about a third of a second of one core, on purpose. Unbounded, a burst of sign-ins
    /// occupies every thread-pool thread and every request slows down, including cheap token refreshes.
    /// Callers take a slot first; waiting is asynchronous, and a long queue answers 503 instead.
    /// </summary>
    public async Task<IDisposable> EnterAsync(CancellationToken ct)
    {
        if (!await _slots.WaitAsync(_queueTimeout, ct))
            throw new AuthException(503, "busy", "Too many sign-ins right now. Try again shortly.", TimeSpan.FromSeconds(5));
        return new Slot(_slots);
    }

    private sealed class Slot(SemaphoreSlim slots) : IDisposable
    {
        private int _released;
        public void Dispose() { if (Interlocked.Exchange(ref _released, 1) == 0) slots.Release(); }
    }

    /// <summary>Checked when the email is unknown, so that answer takes as long as a wrong password.</summary>
    public string DummyHash => _dummy.Value;

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Derive(password, salt, _iterations, HashBytes);
        return $"{Scheme}${_iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public (bool Valid, bool NeedsRehash) Verify(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != Scheme || !int.TryParse(parts[1], out var iterations)) return (false, false);
        var salt = Convert.FromBase64String(parts[2]);
        var expected = Convert.FromBase64String(parts[3]);
        var actual = Derive(password, salt, iterations, expected.Length);
        var valid = CryptographicOperations.FixedTimeEquals(actual, expected);
        return (valid, valid && iterations < _iterations);
    }

    // NFKC so the same password typed on different keyboards/OSes hashes the same (NIST SP 800-63B).
    private static byte[] Derive(string password, byte[] salt, int iterations, int length) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormKC)), salt, iterations, HashAlgorithmName.SHA256, length);
}

/// <summary>NIST SP 800-63B style: length and a block list, no composition rules.</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12, MaxLength = 128;

    // A real deployment checks a breached-password corpus (e.g. the Have I Been Pwned range API);
    // this short list keeps the demo offline.
    private static readonly HashSet<string> Common = new(StringComparer.OrdinalIgnoreCase)
    {
        "123456789012", "password1234", "passwordpassword", "qwertyuiopas", "111111111111",
        "iloveyou1234", "letmein12345", "welcome12345", "administrator", "correcthorsebatterystaple",
        "1q2w3e4r5t6y", "qwerty123456", "abcdefghijkl", "trustno1trustno1", "changeme1234",
    };

    public static string? Check(string password, string email)
    {
        if (password.Length < MinLength) return $"Use at least {MinLength} characters.";
        if (password.Length > MaxLength) return $"Use at most {MaxLength} characters.";
        if (Common.Contains(password)) return "That password is too common.";
        if (string.Equals(password, email, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(password, email.Split('@')[0], StringComparison.OrdinalIgnoreCase))
            return "Don't use your email address as your password.";
        if (password.Distinct().Count() < 4) return "That password is too repetitive.";
        return null;
    }
}
