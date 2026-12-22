using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace Auth.Api.Auth;

/// <summary>
/// AES-256-GCM for secrets the service must read back (TOTP seeds, private signing keys).
/// The purpose string is bound in as associated data, so a ciphertext copied into another
/// user's row, or into another column, fails to decrypt.
/// </summary>
public sealed class SecretProtector
{
    private const int NonceBytes = 12, TagBytes = 16;
    private readonly byte[] _key;

    public SecretProtector(IOptions<AuthOptions> options)
    {
        var configured = options.Value.EncryptionKey;
        if (string.IsNullOrEmpty(configured))
            throw new InvalidOperationException("Auth:EncryptionKey is not configured (base64 of 32 random bytes).");
        _key = Convert.FromBase64String(configured);
        if (_key.Length != 32) throw new InvalidOperationException("Auth:EncryptionKey must decode to 32 bytes.");
    }

    public byte[] Protect(ReadOnlySpan<byte> plaintext, string purpose)
    {
        var output = new byte[NonceBytes + TagBytes + plaintext.Length];
        var nonce = output.AsSpan(0, NonceBytes);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_key, TagBytes);
        aes.Encrypt(nonce, plaintext, output.AsSpan(NonceBytes + TagBytes), output.AsSpan(NonceBytes, TagBytes), Encoding.UTF8.GetBytes(purpose));
        return output;
    }

    public byte[] Unprotect(ReadOnlySpan<byte> protectedData, string purpose)
    {
        var plaintext = new byte[protectedData.Length - NonceBytes - TagBytes];
        using var aes = new AesGcm(_key, TagBytes);
        aes.Decrypt(protectedData[..NonceBytes], protectedData[(NonceBytes + TagBytes)..], protectedData.Slice(NonceBytes, TagBytes), plaintext, Encoding.UTF8.GetBytes(purpose));
        return plaintext;
    }
}
