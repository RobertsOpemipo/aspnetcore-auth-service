using Dapper;

namespace Auth.Tests;

public sealed class RegistrationAndLoginTests(PostgresFixture pg) : AuthTest(pg)
{
    [Fact]
    public async Task Register_then_login_gives_tokens_that_open_me()
    {
        var client = Start();
        var email = await Register(client);

        var login = await Login(client, email);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.True(login.Headers.CacheControl!.NoStore);   // tokens must never sit in a cache
        var tokens = await ReadTokens(login);

        var header = JsonDocument.Parse(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Decode(tokens.Access.Split('.')[0])).RootElement;
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.False(string.IsNullOrEmpty(header.GetProperty("kid").GetString()));

        var me = await (await Me(client, tokens.Access)).Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(email, me.GetProperty("email").GetString());
        Assert.False(me.GetProperty("mfa_enabled").GetBoolean());
        Assert.Equal(["pwd"], me.GetProperty("signed_in_with").EnumerateArray().Select(x => x.GetString()));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/me")).StatusCode);
    }

    [Fact]
    public async Task Registration_rejects_bad_emails_weak_passwords_and_duplicates()
    {
        var client = Start();
        async Task<(HttpStatusCode, string)> Try(string email, string password)
        {
            var r = await client.PostAsJsonAsync("/auth/register", new { email, password });
            return (r.StatusCode, await Code(r));
        }

        Assert.Equal((HttpStatusCode.BadRequest, "invalid_email"), await Try("not-an-email", Password));
        Assert.Equal((HttpStatusCode.BadRequest, "weak_password"), await Try(NewEmail(), "short"));
        Assert.Equal((HttpStatusCode.BadRequest, "weak_password"), await Try(NewEmail(), "password1234"));
        Assert.Equal((HttpStatusCode.BadRequest, "weak_password"), await Try(NewEmail(), "aaaaaaaaaaaaaaaa"));

        var email = await Register(client, "Ada.Lovelace@Example.com");
        Assert.Equal((HttpStatusCode.Conflict, "email_taken"), await Try("  ada.lovelace@example.COM ", Password));
        await LoginOk(client, "ADA.LOVELACE@example.com");   // case-insensitive sign-in
    }

    [Fact]
    public async Task Wrong_password_and_unknown_email_get_identical_answers()
    {
        var client = Start();
        var email = await Register(client);

        var wrong = await Login(client, email, "not-the-password-at-all");
        var unknown = await Login(client, NewEmail(), "not-the-password-at-all");

        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(wrong.StatusCode, unknown.StatusCode);
        Assert.Equal(await wrong.Content.ReadAsStringAsync(), await unknown.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Lockout_blocks_even_the_right_password_until_the_window_ends()
    {
        var client = Start();
        var email = await Register(client);

        for (var i = 0; i < 5; i++)
            Assert.Equal(HttpStatusCode.Unauthorized, (await Login(client, email, "wrong-password-guess")).StatusCode);

        var locked = await Login(client, email);   // the correct password
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
        Assert.Equal("too_many_attempts", await Code(locked));
        Assert.Equal(TimeSpan.FromMinutes(15), locked.Headers.RetryAfter!.Delta);

        Clock.Advance(TimeSpan.FromMinutes(14));
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Login(client, email)).StatusCode);

        Clock.Advance(TimeSpan.FromMinutes(1));
        await LoginOk(client, email);
    }

    [Fact]
    public async Task Unknown_email_locks_out_exactly_like_a_registered_one()
    {
        var client = Start();
        var real = await Register(client);
        var fake = NewEmail();

        for (var i = 0; i < 6; i++)
        {
            var a = await Login(client, real, "wrong-password-guess");
            var b = await Login(client, fake, "wrong-password-guess");
            Assert.Equal(a.StatusCode, b.StatusCode);
            Assert.Equal(await a.Content.ReadAsStringAsync(), await b.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task Forty_parallel_guesses_get_only_five_password_checks()
    {
        var client = Start();
        var email = await Register(client);

        var results = await Task.WhenAll(Enumerable.Range(0, 40).Select(i => Login(client, email, $"parallel-guess-{i:D4}")));

        // The attempt is counted before the password is checked, so the limit holds under a burst.
        Assert.Equal(5, results.Count(r => r.StatusCode == HttpStatusCode.Unauthorized));
        Assert.Equal(35, results.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests));
    }

    [Fact]
    public async Task A_login_flood_gets_quick_503s_that_do_not_count_against_the_account()
    {
        var client = Start(new()
        {
            ["Auth:PasswordIterations"] = "1000000",      // a slow hash, so requests overlap
            ["Auth:MaxConcurrentHashes"] = "1",
            ["Auth:HashQueueTimeout"] = "00:00:00.050",
        });
        var emails = new List<string>();
        for (var i = 0; i < 4; i++) emails.Add(await Register(client));

        var results = await Task.WhenAll(emails.Select(e => Login(client, e)));
        Assert.Contains(results, r => r.StatusCode == HttpStatusCode.OK);
        var busy = results.Where(r => r.StatusCode == HttpStatusCode.ServiceUnavailable).ToList();
        Assert.NotEmpty(busy);
        Assert.Equal("busy", await Code(busy[0]));
        Assert.NotNull(busy[0].Headers.RetryAfter);

        // Turned away before the attempt was counted: five wrong guesses still fit afterwards.
        var turnedAway = emails[Array.FindIndex(results, r => r.StatusCode == HttpStatusCode.ServiceUnavailable)];
        for (var i = 0; i < 5; i++) Assert.Equal(HttpStatusCode.Unauthorized, (await Login(client, turnedAway, "wrong-password-guess")).StatusCode);
    }

    [Fact]
    public async Task Old_password_hashes_are_upgraded_at_next_login()
    {
        var before = Start(new() { ["Auth:PasswordIterations"] = "1000" });
        var email = await Register(before);

        var after = Start(new() { ["Auth:PasswordIterations"] = "2000" });   // a later deploy raises the cost
        await LoginOk(after, email);

        await using var conn = await Sql();
        var hash = await conn.QuerySingleAsync<string>("SELECT password_hash FROM users WHERE email = @email", new { email });
        Assert.StartsWith("pbkdf2-sha256$2000$", hash);
        await LoginOk(after, email);
    }

    [Fact]
    public async Task Rate_limit_caps_requests_per_client_ip()
    {
        var client = Start(new() { ["Auth:RateLimitPerMinute"] = "3" });
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++) statuses.Add((await Login(client, NewEmail(), "whatever-password")).StatusCode);

        Assert.Equal([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized,
                      HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests], statuses);
    }
}
