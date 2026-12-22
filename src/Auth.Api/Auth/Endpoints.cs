using System.Security.Claims;

namespace Auth.Api.Auth;

public static class Endpoints
{
    public sealed record Credentials(string? Email, string? Password);
    public sealed record MfaLogin(string? MfaToken, string? Code);
    public sealed record RefreshRequest(string? RefreshToken);
    public sealed record CodeRequest(string? Code);
    public sealed record PasswordChange(string? CurrentPassword, string? NewPassword);

    public static void MapAuthEndpoints(this WebApplication app)
    {
        var auth = app.MapGroup("/auth").RequireRateLimiting("auth");

        auth.MapPost("/register", (Credentials c, AuthService s, CancellationToken ct) => Run(async () =>
        {
            var user = await s.RegisterAsync(c.Email, c.Password, ct);
            return Results.Created("/me", new { user.Id, user.Email });
        }));

        auth.MapPost("/login", (Credentials c, AuthService s, HttpContext http, CancellationToken ct) => Run(async () =>
        {
            var result = await s.LoginAsync(c.Email, c.Password, ct);
            NoStore(http);
            return result.Tokens is { } tokens
                ? Results.Ok(tokens)
                : Results.Ok(new { MfaRequired = true, result.MfaToken });
        }));

        auth.MapPost("/login/mfa", (MfaLogin m, AuthService s, HttpContext http, CancellationToken ct) => Run(async () =>
        {
            var tokens = await s.CompleteMfaLoginAsync(m.MfaToken, m.Code, ct);
            NoStore(http);
            return Results.Ok(tokens);
        }));

        auth.MapPost("/refresh", (RefreshRequest r, AuthService s, HttpContext http, CancellationToken ct) => Run(async () =>
        {
            var tokens = await s.RefreshAsync(r.RefreshToken, ct);
            NoStore(http);
            return Results.Ok(tokens);
        }));

        auth.MapPost("/logout", async (RefreshRequest r, AuthService s, CancellationToken ct) =>
        {
            await s.LogoutAsync(r.RefreshToken, ct);
            return Results.NoContent();
        });

        auth.MapPost("/logout-all", async (ClaimsPrincipal user, AuthService s, CancellationToken ct) =>
        {
            await s.LogoutEverywhereAsync(UserId(user), ct);
            return Results.NoContent();
        }).RequireAuthorization();

        var me = app.MapGroup("/me").RequireAuthorization();

        me.MapGet("", async (ClaimsPrincipal user, AuthService s, CancellationToken ct) =>
            await s.ProfileAsync(UserId(user), ct) is { } p
                ? Results.Ok(new { p.Id, p.Email, p.MfaEnabled, p.CreatedAt, SignedInWith = user.FindAll("amr").Select(c => c.Value) })
                : Results.Unauthorized());

        me.MapPost("/password", (PasswordChange c, ClaimsPrincipal user, AuthService s, CancellationToken ct) => Run(async () =>
        {
            await s.ChangePasswordAsync(UserId(user), c.CurrentPassword, c.NewPassword, ct);
            return Results.NoContent();
        }));

        me.MapPost("/mfa/setup", (ClaimsPrincipal user, AuthService s, HttpContext http, CancellationToken ct) => Run(async () =>
        {
            var (secret, uri) = await s.BeginMfaSetupAsync(UserId(user), ct);
            NoStore(http);
            return Results.Ok(new { Secret = secret, OtpauthUri = uri });
        }));

        me.MapPost("/mfa/confirm", (CodeRequest c, ClaimsPrincipal user, AuthService s, CancellationToken ct) => Run(async () =>
        {
            await s.ConfirmMfaAsync(UserId(user), c.Code, ct);
            return Results.NoContent();
        }));

        me.MapPost("/mfa/disable", (CodeRequest c, ClaimsPrincipal user, AuthService s, CancellationToken ct) => Run(async () =>
        {
            await s.DisableMfaAsync(UserId(user), c.Code, ct);
            return Results.NoContent();
        }));

        app.MapGet("/.well-known/jwks.json", async (KeyStore keys, HttpContext http, Microsoft.Extensions.Options.IOptions<AuthOptions> o, CancellationToken ct) =>
        {
            // Clients may cache this no longer than a new key waits before signing.
            http.Response.Headers.CacheControl = $"public, max-age={(int)o.Value.KeyCacheTtl.TotalSeconds}";
            var published = await keys.PublishedAsync(ct);
            return Results.Ok(new
            {
                Keys = published.Select(k =>
                {
                    var p = k.PublicKey.ECDsa.ExportParameters(false);
                    return new Dictionary<string, string>
                    {
                        ["kty"] = "EC", ["crv"] = "P-256", ["use"] = "sig", ["alg"] = "ES256", ["kid"] = k.Kid,
                        ["x"] = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Q.X),
                        ["y"] = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Q.Y),
                    };
                }),
            });
        });
    }

    private static Guid UserId(ClaimsPrincipal user) => Guid.Parse(user.FindFirstValue("sub")!);

    /// <summary>Token responses must not be cached by browsers or proxies (RFC 6749 §5.1).</summary>
    private static void NoStore(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
    }

    private static async Task<IResult> Run(Func<Task<IResult>> action)
    {
        try { return await action(); }
        catch (AuthException e)
        {
            var extensions = new Dictionary<string, object?> { ["code"] = e.Code };
            if (e.RetryAfter is { } wait) extensions["retry_after_seconds"] = (int)Math.Ceiling(wait.TotalSeconds);
            var problem = Results.Problem(title: e.Message, statusCode: e.Status, extensions: extensions);
            return e.RetryAfter is { } w ? new WithRetryAfter(problem, w) : problem;
        }
    }

    private sealed class WithRetryAfter(IResult inner, TimeSpan wait) : IResult
    {
        public Task ExecuteAsync(HttpContext http)
        {
            http.Response.Headers.RetryAfter = ((int)Math.Ceiling(wait.TotalSeconds)).ToString();
            return inner.ExecuteAsync(http);
        }
    }
}
