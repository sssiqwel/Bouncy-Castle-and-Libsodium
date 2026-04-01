using System.Text;
using Sodium;

namespace Bouncy_Castle_and_Libsodium.Services;

public sealed class LibsodiumSecretBoxService
{
    private const string Prefix = "ls-secretbox-v1:";
    private const int SaltSize = 32;
    private const int NonceSize = 24;
    private const int KeySize = 32;

    public string Encrypt(string plaintext, string password)
    {
        if (plaintext is null) throw new ArgumentNullException(nameof(plaintext));
        if (password is null) throw new ArgumentNullException(nameof(password));

        var salt = SodiumCore.GetRandomBytes(SaltSize);
        var nonce = SodiumCore.GetRandomBytes(NonceSize);
        var key = DeriveKey(password, salt);

        var message = Encoding.UTF8.GetBytes(plaintext);
        var cipher = SecretBox.Create(message, nonce, key);

        var payload = new byte[SaltSize + NonceSize + cipher.Length];
        Buffer.BlockCopy(salt, 0, payload, 0, SaltSize);
        Buffer.BlockCopy(nonce, 0, payload, SaltSize, NonceSize);
        Buffer.BlockCopy(cipher, 0, payload, SaltSize + NonceSize, cipher.Length);
        return Prefix + Convert.ToBase64String(payload);
    }

    public string Decrypt(string encrypted, string password)
    {
        if (encrypted is null) throw new ArgumentNullException(nameof(encrypted));
        if (password is null) throw new ArgumentNullException(nameof(password));
        if (!encrypted.StartsWith(Prefix, StringComparison.Ordinal))
            throw new FormatException("Unexpected ciphertext prefix.");

        var payload = Convert.FromBase64String(encrypted[Prefix.Length..]);
        if (payload.Length < SaltSize + NonceSize + 1)
            throw new FormatException("Ciphertext payload too short.");

        var salt = new byte[SaltSize];
        var nonce = new byte[NonceSize];
        Buffer.BlockCopy(payload, 0, salt, 0, SaltSize);
        Buffer.BlockCopy(payload, SaltSize, nonce, 0, NonceSize);

        var cipherLen = payload.Length - SaltSize - NonceSize;
        var cipher = new byte[cipherLen];
        Buffer.BlockCopy(payload, SaltSize + NonceSize, cipher, 0, cipherLen);

        var key = DeriveKey(password, salt);
        var message = SecretBox.Open(cipher, nonce, key);
        return Encoding.UTF8.GetString(message);
    }

    private static byte[] DeriveKey(string password, byte[] salt)
    {
        return PasswordHash.ScryptHashBinary(
            Encoding.UTF8.GetBytes(password),
            salt,
            PasswordHash.Strength.Medium,
            KeySize);
    }
}

