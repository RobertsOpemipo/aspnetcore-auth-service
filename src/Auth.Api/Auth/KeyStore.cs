using System.Security.Cryptography;
using Dapper;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace Auth.Api.Auth;

/// <summary>
/// ES256 signing keys, shared by every instance through Postgres.
///
/// Rotation in three phases, driven only by timestamps:
///   1. published  – a new key appears in the JWKS but signs nothing until activates_at, so every
///                   instance and every client cache has it before the first token it signs;
///   2. signing    – the newest key whose activates_at has passed signs all new tokens;
///   3. draining   – a replaced key stays published until every token it signed has expired.
///
/// Also the JWT bearer handler's configuration source, so validation trusts exactly the JWKS.
/// </summary>
public sealed class KeyStore(NpgsqlDataSource db, SecretProtector protector, TimeProvider clock, IOptions<AuthOptions> options, ILogger<KeyStore> log)
    : IConfigurationManager<OpenIdConnectConfiguration>
{
    private const long RotationLock = 72_316_005;
    private readonly AuthOptions _o = options.Value;
    private volatile Snapshot? _snapshot;

    public sealed class Key
    {
        public required string Kid { get; init; }
        public required DateTime ActivatesAt { get; init; }
        public required DateTime CreatedAt { get; init; }
        public required ECDsaSecurityKey PublicKey { get; init; }
        public required Lazy<ECDsaSecurityKey> PrivateKey { get; init; }
    }

    private sealed record Snapshot(IReadOnlyList<Key> Keys, DateTimeOffset LoadedAt);

    private sealed record Row(string Kid, byte[] PublicKey, byte[] PrivateKey, DateTime CreatedAt, DateTime ActivatesAt);

    /// <summary>Create the first key, or rotate if the newest is older than the rotation interval. Safe to run on every instance.</summary>
    public async Task EnsureCurrentAsync(CancellationToken ct = default)
    {
        await WithRotationLock(async (conn, tx, now) =>
        {
            var newest = await conn.QuerySingleOrDefaultAsync<DateTime?>("SELECT max(created_at) FROM signing_keys", transaction: tx);
            if (newest is null)
                await InsertKey(conn, tx, now, activatesAt: now); // bootstrap: nothing to propagate to yet
            else if (newest <= now - _o.KeyRotationInterval)
                await InsertKey(conn, tx, now, activatesAt: now + _o.KeyPropagationDelay);
        }, ct);
    }

    /// <summary>Start a rotation now (e.g. a suspected key compromise would call this, then shorten draining).</summary>
    public Task RotateAsync(CancellationToken ct = default) =>
        WithRotationLock((conn, tx, now) => InsertKey(conn, tx, now, now + _o.KeyPropagationDelay), ct);

    /// <summary>The key that signs new tokens.</summary>
    public async Task<Key> SigningKeyAsync(CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var keys = (await SnapshotAsync(ct)).Keys;
        return keys.Where(k => k.ActivatesAt <= now).MaxBy(k => k.ActivatesAt)
               ?? throw new InvalidOperationException("No active signing key.");
    }

    /// <summary>Keys clients should trust right now: pending, signing, and draining ones.</summary>
    public async Task<IReadOnlyList<Key>> PublishedAsync(CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var keys = (await SnapshotAsync(ct)).Keys; // ordered by activates_at
        var drain = _o.AccessTokenLifetime + _o.ClockSkew;
        return keys.Where((k, i) => i == keys.Count - 1 || now < keys[i + 1].ActivatesAt + drain).ToList();
    }

    public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(CancellationToken cancel)
    {
        var config = new OpenIdConnectConfiguration { Issuer = _o.Issuer };
        foreach (var key in await PublishedAsync(cancel)) config.SigningKeys.Add(key.PublicKey);
        return config;
    }

    /// <summary>Called by the bearer handler when a token names an unknown kid: reload on the next request.</summary>
    public void RequestRefresh() => _snapshot = null;

    private async Task<Snapshot> SnapshotAsync(CancellationToken ct)
    {
        var current = _snapshot;
        if (current is not null && clock.GetUtcNow() - current.LoadedAt < _o.KeyCacheTtl) return current;

        await using var conn = await db.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<Row>("SELECT kid, public_key, private_key, created_at, activates_at FROM signing_keys ORDER BY activates_at");
        // Reuse already-parsed keys so their private halves aren't decrypted again on every reload.
        var known = current?.Keys.ToDictionary(k => k.Kid) ?? [];
        var keys = rows.Select(r => known.TryGetValue(r.Kid, out var k) ? k : Load(r)).ToList();
        return _snapshot = new Snapshot(keys, clock.GetUtcNow());
    }

    private Key Load(Row r)
    {
        var pub = ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(r.PublicKey, out _);
        return new Key
        {
            Kid = r.Kid,
            CreatedAt = r.CreatedAt,
            ActivatesAt = r.ActivatesAt,
            PublicKey = new ECDsaSecurityKey(pub) { KeyId = r.Kid },
            PrivateKey = new(() =>
            {
                var priv = ECDsa.Create();
                priv.ImportPkcs8PrivateKey(protector.Unprotect(r.PrivateKey, $"signing-key:{r.Kid}"), out _);
                return new ECDsaSecurityKey(priv) { KeyId = r.Kid };
            }),
        };
    }

    private async Task InsertKey(NpgsqlConnection conn, NpgsqlTransaction tx, DateTime now, DateTime activatesAt)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(ec));
        var kid = Base64UrlEncoder.Encode(jwk.ComputeJwkThumbprint());
        await conn.ExecuteAsync(
            "INSERT INTO signing_keys (kid, public_key, private_key, created_at, activates_at) VALUES (@kid, @pub, @priv, @now, @activatesAt)",
            new { kid, pub = ec.ExportSubjectPublicKeyInfo(), priv = protector.Protect(ec.ExportPkcs8PrivateKey(), $"signing-key:{kid}"), now, activatesAt },
            tx);
        log.LogInformation("Created signing key {Kid}, signing from {ActivatesAt:o}", kid, activatesAt);
    }

    private async Task WithRotationLock(Func<NpgsqlConnection, NpgsqlTransaction, DateTime, Task> action, CancellationToken ct)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await conn.ExecuteAsync($"SELECT pg_advisory_xact_lock({RotationLock})", transaction: tx);
        await action(conn, tx, clock.GetUtcNow().UtcDateTime);
        await tx.CommitAsync(ct);
        _snapshot = null;
    }
}

/// <summary>Checks hourly whether the signing key is due for rotation.</summary>
public sealed class KeyRotationService(KeyStore keys, IOptions<AuthOptions> options, ILogger<KeyRotationService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(options.Value.KeyCheckInterval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { await keys.EnsureCurrentAsync(stoppingToken); }
            catch (Exception e) when (e is not OperationCanceledException) { log.LogError(e, "Signing key check failed"); }
        }
    }
}
