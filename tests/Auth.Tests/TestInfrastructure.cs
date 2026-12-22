using System.Net.Http.Headers;
using Auth.Api.Auth;
using Dapper;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Testcontainers.PostgreSql;

namespace Auth.Tests;

/// <summary>One Postgres per run (Testcontainers, or any server named in AUTH_TEST_CONNECTION); a fresh database per test.</summary>
public sealed class PostgresFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _container;
    private string _admin = "";

    public async Task InitializeAsync()
    {
        var external = Environment.GetEnvironmentVariable("AUTH_TEST_CONNECTION");
        if (!string.IsNullOrEmpty(external)) { _admin = external; return; }
        _container = new PostgreSqlBuilder().WithImage("postgres:16-alpine").WithCommand("-c", "max_connections=300").Build();
        await _container.StartAsync();
        _admin = _container.GetConnectionString();
    }

    public async Task<string> CreateDatabaseAsync()
    {
        var name = "t_" + Guid.NewGuid().ToString("N")[..12];
        await using var conn = new NpgsqlConnection(_admin);
        await conn.OpenAsync();
        await conn.ExecuteAsync($"CREATE DATABASE {name}");
        return new NpgsqlConnectionStringBuilder(_admin) { Database = name, MaxPoolSize = 30 }.ConnectionString;
    }

    public async Task DisposeAsync()
    {
        if (_container is not null) await _container.DisposeAsync();
    }
}

[CollectionDefinition("db")]
public sealed class DbCollection : ICollectionFixture<PostgresFixture>;

public sealed class App(string connectionString, IReadOnlyDictionary<string, string> settings, FakeTimeProvider clock) : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("ConnectionStrings:Auth", connectionString);
        foreach (var (k, v) in settings) builder.UseSetting(k, v);
        builder.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(clock));
    }
}

[Collection("db")]
public abstract class AuthTest(PostgresFixture pg) : IAsyncLifetime
{
    protected const string Password = "plum-orbit-candle-42";
    private readonly List<App> _apps = [];
    protected string Db = "";

    /// <summary>Shared by every app in a test, like the wall clock shared by real instances.</summary>
    protected readonly FakeTimeProvider Clock = new(DateTimeOffset.UtcNow);

    public async Task InitializeAsync() => Db = await pg.CreateDatabaseAsync();

    public async Task DisposeAsync()
    {
        foreach (var app in _apps) await app.DisposeAsync();
    }

    protected HttpClient Start(Dictionary<string, string>? settings = null) => StartApp(settings).CreateClient();

    /// <summary>Production defaults, except cheap password hashing and no rate limit, so tests stay fast.</summary>
    protected App StartApp(Dictionary<string, string>? settings = null)
    {
        var s = new Dictionary<string, string>
        {
            ["Auth:EncryptionKey"] = "dGVzdC1vbmx5LWtleS10ZXN0LW9ubHkta2V5LTMyYiE=",
            ["Auth:PasswordIterations"] = "1000",
            ["Auth:RateLimitPerMinute"] = "100000",
        };
        foreach (var (k, v) in settings ?? []) s[k] = v;
        var app = new App(Db, s, Clock);
        _apps.Add(app);
        _ = app.Server;
        return app;
    }

    protected async Task<NpgsqlConnection> Sql()
    {
        var conn = new NpgsqlConnection(Db);
        await conn.OpenAsync();
        return conn;
    }

    protected static string NewEmail() => $"user-{Guid.NewGuid():N}@example.com";

    protected static async Task<string> Register(HttpClient client, string? email = null)
    {
        email ??= NewEmail();
        var r = await client.PostAsJsonAsync("/auth/register", new { email, password = Password });
        Assert.Equal(HttpStatusCode.Created, r.StatusCode);
        return email;
    }

    protected static Task<HttpResponseMessage> Login(HttpClient client, string email, string password = Password) =>
        client.PostAsJsonAsync("/auth/login", new { email, password });

    protected static async Task<Tokens> LoginOk(HttpClient client, string email, string password = Password)
    {
        var r = await Login(client, email, password);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        return await ReadTokens(r);
    }

    protected static async Task<Tokens> ReadTokens(HttpResponseMessage r)
    {
        var json = await r.Content.ReadFromJsonAsync<JsonElement>();
        return new Tokens(json.GetProperty("access_token").GetString()!, json.GetProperty("refresh_token").GetString()!);
    }

    protected static Task<HttpResponseMessage> Refresh(HttpClient client, string refreshToken) =>
        client.PostAsJsonAsync("/auth/refresh", new { refresh_token = refreshToken });

    protected static Task<HttpResponseMessage> Me(HttpClient client, string accessToken) =>
        Send(client, HttpMethod.Get, "/me", accessToken);

    protected static Task<HttpResponseMessage> Send(HttpClient client, HttpMethod method, string path, string accessToken, object? body = null)
    {
        var req = new HttpRequestMessage(method, path) { Content = body is null ? null : JsonContent.Create(body) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return client.SendAsync(req);
    }

    protected static async Task<string> Code(HttpResponseMessage r) =>
        (await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString()!;

    /// <summary>Turns on two-step login and returns the secret, as the user's authenticator app would hold it.</summary>
    protected async Task<byte[]> EnableMfa(HttpClient client, string accessToken)
    {
        var setup = await (await Send(client, HttpMethod.Post, "/me/mfa/setup", accessToken)).Content.ReadFromJsonAsync<JsonElement>();
        var secret = Base32.Decode(setup.GetProperty("secret").GetString()!);
        var confirm = await Send(client, HttpMethod.Post, "/me/mfa/confirm", accessToken, new { code = CurrentCode(secret) });
        Assert.Equal(HttpStatusCode.NoContent, confirm.StatusCode);
        return secret;
    }

    protected string CurrentCode(byte[] secret) => Totp.Code(secret, Totp.StepAt(Clock.GetUtcNow()));

    protected sealed record Tokens(string Access, string Refresh);
}
