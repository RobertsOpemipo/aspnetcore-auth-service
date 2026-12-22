using System.Text.Json;
using System.Threading.RateLimiting;
using Auth.Api.Auth;
using Auth.Api.Database;
using Dapper;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

// `dotnet Auth.Api.dll --healthcheck` probes the running app; used by the container health
// check, since the runtime image has no curl or wget.
if (args.Contains("--healthcheck"))
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    try { return (await http.GetAsync("http://localhost:8080/health")).IsSuccessStatusCode ? 0 : 1; }
    catch { return 1; }
}

DefaultTypeMap.MatchNamesWithUnderscores = true;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);

var connectionString = builder.Configuration.GetConnectionString("Auth")
    ?? throw new InvalidOperationException("ConnectionStrings:Auth is not configured.");
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(connectionString));
builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Auth"));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<SecretProtector>();
builder.Services.AddSingleton<PasswordHasher>();
builder.Services.AddSingleton<KeyStore>();
builder.Services.AddSingleton<TokenIssuer>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddHostedService<KeyRotationService>();
builder.Services.AddProblemDetails();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<KeyStore, TimeProvider, IOptions<AuthOptions>>((jwt, keys, clock, auth) =>
    {
        var o = auth.Value;
        jwt.ConfigurationManager = keys;   // trust exactly the keys the JWKS publishes
        jwt.MapInboundClaims = false;      // keep "sub" and "amr" as they are in the token
        jwt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = o.Issuer,
            ValidAudience = o.Audience,
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256], // no "none", no HS256 key confusion
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ClockSkew = o.ClockSkew,
            NameClaimType = "sub",
            LifetimeValidator = (notBefore, expires, _, p) =>
            {
                var now = clock.GetUtcNow().UtcDateTime;
                return expires is { } exp && now < exp + p.ClockSkew && (notBefore is not { } nbf || nbf <= now + p.ClockSkew);
            },
        };
    });
builder.Services.AddAuthorization();

builder.Services.AddRateLimiter(limiter =>
{
    limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    limiter.AddPolicy("auth", http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = http.RequestServices.GetRequiredService<IOptions<AuthOptions>>().Value.RateLimitPerMinute,
            Window = TimeSpan.FromMinutes(1),
        }));
    limiter.OnRejected = (ctx, _) =>
    {
        ctx.HttpContext.Response.Headers.RetryAfter = "60";
        return ValueTask.CompletedTask;
    };
});

var app = builder.Build();

await Migrator.MigrateAsync(app.Services.GetRequiredService<NpgsqlDataSource>(), app.Logger);
await app.Services.GetRequiredService<KeyStore>().EnsureCurrentAsync();

app.UseExceptionHandler();
app.UseStatusCodePages();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapGet("/", () => Results.Ok(new { service = "auth-service", docs = "see README.md" }));
app.MapGet("/health", async (NpgsqlDataSource db, CancellationToken ct) =>
{
    try
    {
        await using var cmd = db.CreateCommand("SELECT 1");
        await cmd.ExecuteScalarAsync(ct);
        return Results.Ok(new { status = "healthy" });
    }
    catch (Exception e) when (e is NpgsqlException or TimeoutException)
    {
        return Results.Json(new { status = "unhealthy", reason = "database unreachable" }, statusCode: 503);
    }
});
app.MapAuthEndpoints();

await app.RunAsync();
return 0;

public partial class Program;
