using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Bouncy_Castle_and_Libsodium.Services;

public sealed class BouncyCastleAesGcmService
{
    private const string Prefix = "bc-aesgcm-v1:";
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int KeySizeBytes = 32;
    private const int TagSizeBits = 128;
    private const int Pbkdf2Iterations = 150_000;

    public string Encrypt(string plaintext, string password)
    {
        if (plaintext is null) throw new ArgumentNullException(nameof(plaintext));
        if (password is null) throw new ArgumentNullException(nameof(password));

        var salt = new byte[SaltSize];
        var nonce = new byte[NonceSize];
        SecureRandom random = new SecureRandom();
        random.NextBytes(salt);
        random.NextBytes(nonce);

        var key = DeriveKey(password, salt);

        var cipher = new GcmBlockCipher(new Org.BouncyCastle.Crypto.Engines.AesEngine());
        var parameters = new AeadParameters(new KeyParameter(key), TagSizeBits, nonce, associatedText: null);
        cipher.Init(forEncryption: true, parameters);

        var input = Encoding.UTF8.GetBytes(plaintext);
        var output = new byte[cipher.GetOutputSize(input.Length)];
        var len = cipher.ProcessBytes(input, 0, input.Length, output, 0);
        len += cipher.DoFinal(output, len);

        var payload = new byte[SaltSize + NonceSize + len];
        Buffer.BlockCopy(salt, 0, payload, 0, SaltSize);
        Buffer.BlockCopy(nonce, 0, payload, SaltSize, NonceSize);
        Buffer.BlockCopy(output, 0, payload, SaltSize + NonceSize, len);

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

        var cipherBytesLen = payload.Length - SaltSize - NonceSize;
        var cipherBytes = new byte[cipherBytesLen];
        Buffer.BlockCopy(payload, SaltSize + NonceSize, cipherBytes, 0, cipherBytesLen);

        var key = DeriveKey(password, salt);

        var cipher = new GcmBlockCipher(new Org.BouncyCastle.Crypto.Engines.AesEngine());
        var parameters = new AeadParameters(new KeyParameter(key), TagSizeBits, nonce, associatedText: null);
        cipher.Init(forEncryption: false, parameters);

        var output = new byte[cipher.GetOutputSize(cipherBytes.Length)];
        var len = cipher.ProcessBytes(cipherBytes, 0, cipherBytes.Length, output, 0);
        len += cipher.DoFinal(output, len);

        return Encoding.UTF8.GetString(output, 0, len);
    }

    private static byte[] DeriveKey(string password, byte[] salt)
    {
        var gen = new Pkcs5S2ParametersGenerator(new Sha256Digest());
        gen.Init(PbeParametersGenerator.Pkcs5PasswordToUtf8Bytes(password.ToCharArray()), salt, Pbkdf2Iterations);
        var keyParam = (KeyParameter)gen.GenerateDerivedMacParameters(KeySizeBytes * 8);
        return keyParam.GetKey();
    }
}

