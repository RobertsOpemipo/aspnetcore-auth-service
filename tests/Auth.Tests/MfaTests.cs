using System.Security.Cryptography;
using System.Text;
using Auth.Api.Auth;
using Dapper;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests;

public sealed class TotpTests
{
    // RFC 6238 appendix B, SHA-1 rows.
    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1111111111, "14050471")]
    [InlineData(1234567890, "89005924")]
    [InlineData(2000000000, "69279037")]
    [InlineData(20000000000, "65353130")]
    public void Matches_the_RFC_6238_test_vectors(long unixTime, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");
        Assert.Equal(expected, Totp.Code(secret, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixTime)), digits: 8));
    }

    [Fact]
    public void Accepts_one_step_of_drift_either_way_and_nothing_further()
    {
        var secret = RandomNumberGenerator.GetBytes(20);
        var now = DateTimeOffset.UtcNow;
        var step = Totp.StepAt(now);

        Assert.Equal(step - 1, Totp.Match(secret, Totp.Code(secret, step - 1), now));
        Assert.Equal(step, Totp.Match(secret, Totp.Code(secret, step), now));
        Assert.Equal(step + 1, Totp.Match(secret, Totp.Code(secret, step + 1), now));
        Assert.Null(Totp.Match(secret, Totp.Code(secret, step - 2), now));
        Assert.Null(Totp.Match(secret, Totp.Code(secret, step + 2), now));
        Assert.Null(Totp.Match(secret, "12345", now));
        Assert.Null(Totp.Match(secret, "12a456", now));
    }

    [Fact]
    public void Base32_matches_RFC_4648_and_round_trips()
    {
        Assert.Equal("MZXW6YTBOI", Base32.Encode("foobar"u8));
        Assert.Equal("foobar"u8.ToArray(), Base32.Decode("mzxw6ytboi======"));
        var bytes = RandomNumberGenerator.GetBytes(20);
        Assert.Equal(bytes, Base32.Decode(Base32.Encode(bytes)));
    }
}

public sealed class MfaTests(PostgresFixture pg) : AuthTest(pg)
{
    [Fact]
    public async Task With_two_step_login_on_a_password_alone_gets_no_tokens()
    {
        var client = Start();
        var email = await Register(client);
        var secret = await EnableMfa(client, (await LoginOk(client, email)).Access);

        var first = await (await Login(client, email)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(first.GetProperty("mfa_required").GetBoolean());
        Assert.False(first.TryGetProperty("access_token", out _));
        var mfaToken = first.GetProperty("mfa_token").GetString()!;

        // The challenge is not a credential for anything else.
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(client, mfaToken)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(client, mfaToken)).StatusCode);

        Clock.Advance(TimeSpan.FromSeconds(30));   // the setup code was used; the app shows the next one
        var done = await client.PostAsJsonAsync("/auth/login/mfa", new { mfa_token = mfaToken, code = CurrentCode(secret) });
        Assert.Equal(HttpStatusCode.OK, done.StatusCode);
        var tokens = await ReadTokens(done);

        var me = await (await Me(client, tokens.Access)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(me.GetProperty("mfa_enabled").GetBoolean());
        Assert.Equal(["pwd", "otp"], me.GetProperty("signed_in_with").EnumerateArray().Select(x => x.GetString()));

        // Refreshed sessions remember they were two-step.
        var refreshed = await ReadTokens(await Refresh(client, tokens.Refresh));
        var again = await (await Me(client, refreshed.Access)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, again.GetProperty("signed_in_with").GetArrayLength());
    }

    [Fact]
    public async Task A_code_works_only_once()
    {
        var client = Start();
        var email = await Register(client);
        var secret = await EnableMfa(client, (await LoginOk(client, email)).Access);
        Clock.Advance(TimeSpan.FromSeconds(30));
        var code = CurrentCode(secret);

        async Task<HttpResponseMessage> Complete()
        {
            var token = (await (await Login(client, email)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfa_token").GetString();
            return await client.PostAsJsonAsync("/auth/login/mfa", new { mfa_token = token, code });
        }

        Assert.Equal(HttpStatusCode.OK, (await Complete()).StatusCode);
        var replay = await Complete();   // same code, seconds later, e.g. read over a shoulder
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Equal("invalid_code", await Code(replay));
    }

    [Fact]
    public async Task A_challenge_dies_after_five_wrong_codes_or_five_minutes()
    {
        var client = Start();
        var email = await Register(client);
        var secret = await EnableMfa(client, (await LoginOk(client, email)).Access);
        Clock.Advance(TimeSpan.FromSeconds(30));

        async Task<string> Challenge() =>
            (await (await Login(client, email)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfa_token").GetString()!;
        Task<HttpResponseMessage> Submit(string token, string code) =>
            client.PostAsJsonAsync("/auth/login/mfa", new { mfa_token = token, code });

        var guessed = await Challenge();
        var right = CurrentCode(secret);
        var wrong = right == "000000" ? "111111" : "000000";
        for (var i = 0; i < 5; i++) Assert.Equal("invalid_code", await Code(await Submit(guessed, wrong)));
        Assert.Equal("invalid_mfa_token", await Code(await Submit(guessed, right)));

        var stale = await Challenge();
        Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal("invalid_mfa_token", await Code(await Submit(stale, CurrentCode(secret))));
    }

    [Fact]
    public async Task Setup_needs_a_valid_code_to_switch_on_and_disabling_needs_one_too()
    {
        var client = Start();
        var access = (await LoginOk(client, await Register(client))).Access;

        Assert.Equal("mfa_setup_not_started", await Code(await Send(client, HttpMethod.Post, "/me/mfa/confirm", access, new { code = "123456" })));
        var setup = await (await Send(client, HttpMethod.Post, "/me/mfa/setup", access)).Content.ReadFromJsonAsync<JsonElement>();
        var secret = Base32.Decode(setup.GetProperty("secret").GetString()!);
        Assert.StartsWith("otpauth://totp/auth-service:", setup.GetProperty("otpauth_uri").GetString());

        var wrong = CurrentCode(secret) == "000000" ? "111111" : "000000";
        Assert.Equal("invalid_code", await Code(await Send(client, HttpMethod.Post, "/me/mfa/confirm", access, new { code = wrong })));
        Assert.False((await (await Me(client, access)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfa_enabled").GetBoolean());

        Assert.Equal(HttpStatusCode.NoContent, (await Send(client, HttpMethod.Post, "/me/mfa/confirm", access, new { code = CurrentCode(secret) })).StatusCode);
        Assert.Equal("mfa_already_enabled", await Code(await Send(client, HttpMethod.Post, "/me/mfa/setup", access)));

        Clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal("invalid_code", await Code(await Send(client, HttpMethod.Post, "/me/mfa/disable", access, new { code = wrong })));
        Assert.Equal(HttpStatusCode.NoContent, (await Send(client, HttpMethod.Post, "/me/mfa/disable", access, new { code = CurrentCode(secret) })).StatusCode);
        Assert.False((await (await Me(client, access)).Content.ReadFromJsonAsync<JsonElement>()).GetProperty("mfa_enabled").GetBoolean());
    }

    [Fact]
    public async Task Secrets_are_encrypted_at_rest_and_bound_to_their_owner()
    {
        var app = StartApp();
        var client = app.CreateClient();
        var alice = await Register(client);
        var bob = await Register(client);
        var secret = await EnableMfa(client, (await LoginOk(client, alice)).Access);

        await using var conn = await Sql();
        var stored = await conn.QuerySingleAsync<byte[]>("SELECT totp_secret FROM users WHERE email = @alice", new { alice });
        Assert.Equal(-1, stored.AsSpan().IndexOf(secret));   // the raw seed is nowhere in the column

        // Alice's ciphertext copied into Bob's row won't decrypt as Bob's: the user id is bound in.
        var protector = app.Services.GetRequiredService<SecretProtector>();
        var aliceId = await conn.QuerySingleAsync<Guid>("SELECT id FROM users WHERE email = @alice", new { alice });
        var bobId = await conn.QuerySingleAsync<Guid>("SELECT id FROM users WHERE email = @bob", new { bob });
        Assert.Equal(secret, protector.Unprotect(stored, $"totp:{aliceId}"));
        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(stored, $"totp:{bobId}"));

        // Private signing keys likewise: the column is not a usable PKCS#8 key.
        var privateKey = await conn.QuerySingleAsync<byte[]>("SELECT private_key FROM signing_keys LIMIT 1");
        Assert.ThrowsAny<CryptographicException>(() => ECDsa.Create().ImportPkcs8PrivateKey(privateKey, out _));
    }
}
