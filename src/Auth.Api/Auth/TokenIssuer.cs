using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Api.Auth;

public sealed class TokenIssuer(KeyStore keys, TimeProvider clock, IOptions<AuthOptions> options)
{
    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly AuthOptions _o = options.Value;

    public async Task<string> AccessTokenAsync(Guid userId, string email, string[] amr, CancellationToken ct)
    {
        var key = await keys.SigningKeyAsync(ct);
        var now = clock.GetUtcNow().UtcDateTime;
        return Handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = _o.Issuer,
            Audience = _o.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + _o.AccessTokenLifetime,
            SigningCredentials = new SigningCredentials(key.PrivateKey.Value, SecurityAlgorithms.EcdsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = userId.ToString(),
                ["email"] = email,
                ["amr"] = amr,             // "pwd", plus "otp" after a two-step login (RFC 8176)
                ["jti"] = Guid.NewGuid().ToString("N"),
            },
        });
    }

    /// <summary>256 random bits, base64url. Only its SHA-256 is stored, so a database leak yields no usable tokens.</summary>
    public static string NewOpaqueToken() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public static byte[] HashOpaqueToken(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));
}
