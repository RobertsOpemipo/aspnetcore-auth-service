using Auth.Api.Auth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Tests;

public sealed class KeyRotationTests(PostgresFixture pg) : AuthTest(pg)
{
    private static string Kid(string jwt) =>
        JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[0])).RootElement.GetProperty("kid").GetString()!;

    private static async Task<string[]> Jwks(HttpClient client) =>
        (await client.GetFromJsonAsync<JsonElement>("/.well-known/jwks.json")).GetProperty("keys")
            .EnumerateArray().Select(k => k.GetProperty("kid").GetString()!).ToArray();

    [Fact]
    public async Task A_new_key_is_published_before_it_signs_and_the_old_one_stays_until_its_tokens_expire()
    {
        var app = StartApp();
        var client = app.CreateClient();
        var email = await Register(client);
        var oldKid = Kid((await LoginOk(client, email)).Access);

        await app.Services.GetRequiredService<KeyStore>().RotateAsync();
        var both = await Jwks(client);
        Assert.Equal(2, both.Length);
        var newKid = both.Single(k => k != oldKid);

        // Phase 1: published, not yet signing.
        Assert.Equal(oldKid, Kid((await LoginOk(client, email)).Access));

        // Phase 2: after the 10-minute propagation delay the new key signs everything new.
        Clock.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(newKid, Kid((await LoginOk(client, email)).Access));

        // Phase 3: the old key is still published while tokens it signed could be alive...
        Assert.Equal(2, (await Jwks(client)).Length);
        // ...and removed once the longest-lived of them has expired (10 min + 30 s skew).
        Clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(30));
        Assert.Equal([newKid], await Jwks(client));
    }

    [Fact]
    public async Task A_token_signed_just_before_activation_stays_valid_through_its_lifetime()
    {
        var app = StartApp();
        var client = app.CreateClient();
        var email = await Register(client);
        await app.Services.GetRequiredService<KeyStore>().RotateAsync();

        Clock.Advance(TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1));
        var old = (await LoginOk(client, email)).Access;            // last token from the old key
        Clock.Advance(TimeSpan.FromSeconds(1));
        var fresh = (await LoginOk(client, email)).Access;          // first token from the new key
        Assert.NotEqual(Kid(old), Kid(fresh));

        Clock.Advance(TimeSpan.FromMinutes(10));                     // the old token's last valid moment (with skew)
        Assert.Equal(HttpStatusCode.OK, (await Me(client, old)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Me(client, fresh)).StatusCode);
    }

    [Fact]
    public async Task Another_instance_trusts_a_key_rotated_elsewhere_before_it_signs_anything()
    {
        var a = StartApp();
        var b = StartApp();   // a second instance on the same database
        var clientA = a.CreateClient();
        var clientB = b.CreateClient();
        var email = await Register(clientA);
        Assert.Equal(HttpStatusCode.OK, (await Me(clientB, (await LoginOk(clientA, email)).Access)).StatusCode);   // b caches the key list now

        await a.Services.GetRequiredService<KeyStore>().RotateAsync();
        Clock.Advance(TimeSpan.FromMinutes(10));
        var token = (await LoginOk(clientA, email)).Access;   // signed by the new key

        // b's cached key list is older than the new key, but its 1-minute cache ran out long before
        // the 10-minute propagation delay did, so b already knows the key.
        Assert.Equal(HttpStatusCode.OK, (await Me(clientB, token)).StatusCode);
    }

    [Fact]
    public async Task Keys_rotate_automatically_once_the_interval_has_passed()
    {
        var app = StartApp();
        var keys = app.Services.GetRequiredService<KeyStore>();
        var client = app.CreateClient();

        await keys.EnsureCurrentAsync();
        Assert.Single(await Jwks(client));

        Clock.Advance(TimeSpan.FromDays(29));
        await keys.EnsureCurrentAsync();
        Assert.Single(await Jwks(client));

        Clock.Advance(TimeSpan.FromDays(1));
        await keys.EnsureCurrentAsync();
        Assert.Equal(2, (await Jwks(client)).Length);
        await keys.EnsureCurrentAsync();   // idempotent: a second check (or instance) adds nothing
        Assert.Equal(2, (await Jwks(client)).Length);
    }
}
