using System.Reflection;
using Npgsql;

namespace Auth.Api.Database;

/// <summary>
/// Applies embedded SQL files in name order, once each, recorded in schema_migrations.
/// A Postgres advisory lock makes it safe when several instances start at the same time.
/// </summary>
public static class Migrator
{
    private const long LockId = 72_316_004;

    public static async Task MigrateAsync(NpgsqlDataSource db, ILogger log, CancellationToken ct = default)
    {
        await using var conn = await db.OpenConnectionAsync(ct);
        await Exec(conn, $"SELECT pg_advisory_lock({LockId})", ct);
        try
        {
            await Exec(conn, "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())", ct);

            var asm = Assembly.GetExecutingAssembly();
            var scripts = asm.GetManifestResourceNames().Where(n => n.EndsWith(".sql")).Order();
            foreach (var resource in scripts)
            {
                var name = resource.Split('.')[^2]; // ...Migrations.001_auth.sql -> 001_auth
                await using var check = new NpgsqlCommand("SELECT 1 FROM schema_migrations WHERE name = $1", conn) { Parameters = { new() { Value = name } } };
                if (await check.ExecuteScalarAsync(ct) is not null) continue;

                using var reader = new StreamReader(asm.GetManifestResourceStream(resource)!);
                var sql = await reader.ReadToEndAsync(ct);
                await using var tx = await conn.BeginTransactionAsync(ct);
                await using (var cmd = new NpgsqlCommand(sql, conn, tx)) await cmd.ExecuteNonQueryAsync(ct);
                await using (var rec = new NpgsqlCommand("INSERT INTO schema_migrations (name) VALUES ($1)", conn, tx) { Parameters = { new() { Value = name } } })
                    await rec.ExecuteNonQueryAsync(ct);
                await tx.CommitAsync(ct);
                log.LogInformation("Applied migration {Name}", name);
            }
        }
        finally
        {
            await Exec(conn, $"SELECT pg_advisory_unlock({LockId})", CancellationToken.None);
        }
    }

    private static async Task Exec(NpgsqlConnection conn, string sql, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
