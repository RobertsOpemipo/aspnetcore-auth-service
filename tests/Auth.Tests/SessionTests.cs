using System.Security.Cryptography;
using System.Text;
using Auth.Api.Auth;
using Dapper;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Tests;

public sealed class SessionTests(PostgresFixture pg) : AuthTest(pg)
{
    [Fact]
    public async Task Refresh_rotates_and_reusing_an_old_token_ends_the_whole_session()
    {
        var client = Start();
        var first = await LoginOk(client, await Register(client));

        var second = await ReadTokens(await Refresh(client, first.Refresh));
        Assert.NotEqual(first.Refresh, second.Refresh);
        Assert.Equal(HttpStatusCode.OK, (await Me(client, second.Access)).StatusCode);

        // An attacker replays the copied first token.
        var replay = await Refresh(client, first.Refresh);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Equal("refresh_token_reused", await Code(replay));

        // The legitimate holder's newer token is dead too: we can't tell which side is the thief.
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, second.Refresh)).StatusCode);

        await using var conn = await Sql();
        Assert.Equal(2, await conn.QuerySingleAsync<int>("SELECT count(*) FROM refresh_tokens WHERE revoked_reason = 'reuse_detected'"));
    }

    [Fact]
    public async Task Ten_parallel_refreshes_with_one_token_exactly_one_wins()
    {
        var client = Start();
        var tokens = await LoginOk(client, await Register(client));

        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Refresh(client, tokens.Refresh)));

        Assert.Equal(1, results.Count(r => r.StatusCode == HttpStatusCode.OK));
        Assert.Equal(9, results.Count(r => r.StatusCode == HttpStatusCode.Unauthorized));
        // Strict reuse detection: the losers count as reuse, so the winner's new token is revoked as well.
        var winner = await ReadTokens(results.Single(r => r.StatusCode == HttpStatusCode.OK));
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, winner.Refresh)).StatusCode);
    }

    [Fact]
    public async Task Access_tokens_expire_after_ten_minutes_and_refresh_tokens_after_fourteen_days()
    {
        var client = Start();
        var tokens = await LoginOk(client, await Register(client));

        Clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(HttpStatusCode.OK, (await Me(client, tokens.Access)).StatusCode);   // within the 30s skew
        Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(client, tokens.Access)).StatusCode);

        Clock.Advance(TimeSpan.FromDays(14));
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, tokens.Refresh)).StatusCode);
    }

    [Fact]
    public async Task Tampered_unsigned_foreign_and_misaddressed_tokens_are_rejected()
    {
        var app = StartApp();
        var client = app.CreateClient();
        var tokens = await LoginOk(client, await Register(client));
        var parts = tokens.Access.Split('.');

        // 1. Payload edited to another user id, signature left alone.
        var payload = JsonSerializer.Deserialize<Dictionary<string, object>>(Base64UrlEncoder.Decode(parts[1]))!;
        payload["sub"] = Guid.NewGuid().ToString();
        var tampered = $"{parts[0]}.{Base64UrlEncoder.Encode(JsonSerializer.Serialize(payload))}.{parts[2]}";

        // 2. alg "none".
        var unsigned = $"{Base64UrlEncoder.Encode("""{"alg":"none","typ":"JWT"}""")}.{parts[1]}.";

        // 3. Signed by a key we never issued, claiming our kid.
        var kid = JsonDocument.Parse(Base64UrlEncoder.Decode(parts[0])).RootElement.GetProperty("kid").GetString();
        var foreign = Sign(new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = kid }, SecurityAlgorithms.EcdsaSha256);

        // 4. HS256 with the public key as the HMAC secret: the classic algorithm-confusion attack.
        var publicKey = (await app.Services.GetRequiredService<KeyStore>().SigningKeyAsync()).PublicKey.ECDsa.ExportSubjectPublicKeyInfo();
        var confused = Sign(new SymmetricSecurityKey(SHA256.HashData(publicKey)) { KeyId = kid }, SecurityAlgorithms.HmacSha256);

        // 5. Genuinely signed by us, but for a different audience.
        var realKey = (await app.Services.GetRequiredService<KeyStore>().SigningKeyAsync()).PrivateKey.Value;
        var otherAudience = Sign(realKey, SecurityAlgorithms.EcdsaSha256, audience: "another-service");

        foreach (var token in new[] { tampered, unsigned, foreign, confused, otherAudience })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Me(client, token)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Me(client, tokens.Access)).StatusCode);

        string Sign(SecurityKey key, string alg, string audience = "api") => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "auth-service", Audience = audience,
            IssuedAt = Clock.GetUtcNow().UtcDateTime, NotBefore = Clock.GetUtcNow().UtcDateTime,
            Expires = Clock.GetUtcNow().UtcDateTime.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = payload["sub"].ToString()! },
            SigningCredentials = new SigningCredentials(key, alg),
        });
    }

    [Fact]
    public async Task Logout_ends_one_session_and_logout_all_ends_every_session()
    {
        var client = Start();
        var email = await Register(client);
        var phone = await LoginOk(client, email);
        var laptop = await LoginOk(client, email);
        var tablet = await LoginOk(client, email);

        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync("/auth/logout", new { refresh_token = phone.Refresh })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, phone.Refresh)).StatusCode);
        var laptop2 = await ReadTokens(await Refresh(client, laptop.Refresh));

        Assert.Equal(HttpStatusCode.NoContent, (await Send(client, HttpMethod.Post, "/auth/logout-all", laptop2.Access)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, laptop2.Refresh)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, tablet.Refresh)).StatusCode);

        // Logging out with garbage still says 204: the endpoint reveals nothing about tokens.
        Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync("/auth/logout", new { refresh_token = "garbage" })).StatusCode);
    }

    [Fact]
    public async Task Changing_the_password_ends_every_session()
    {
        var client = Start();
        var email = await Register(client);
        var other = await LoginOk(client, email);
        var current = await LoginOk(client, email);

        var wrong = await Send(client, HttpMethod.Post, "/me/password", current.Access, new { current_password = "not-my-password", new_password = "a-brand-new-passphrase" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);

        var change = await Send(client, HttpMethod.Post, "/me/password", current.Access, new { current_password = Password, new_password = "a-brand-new-passphrase" });
        Assert.Equal(HttpStatusCode.NoContent, change.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, other.Refresh)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, current.Refresh)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Login(client, email)).StatusCode);
        await LoginOk(client, email, "a-brand-new-passphrase");
    }

    [Fact]
    public async Task Refresh_tokens_are_stored_only_as_hashes()
    {
        var client = Start();
        var tokens = await LoginOk(client, await Register(client));

        await using var conn = await Sql();
        var stored = await conn.QuerySingleAsync<byte[]>("SELECT token_hash FROM refresh_tokens");
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes(tokens.Refresh)), stored);
    }
}
