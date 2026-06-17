using System;
using System.Security.Cryptography;

namespace NetLock_RMM_Relay_App.RelayClient
{
    /// <summary>
    /// End-to-end encryption for Relay App (admin side).
    /// Generates the AES-256 session key, encrypts it with the agent's RSA public key,
    /// and uses AES-256-GCM for all data.
    /// </summary>
    public class RelayEncryption : IDisposable
    {
        private readonly RSA _adminPrivateKey;
        private readonly RSA _agentPublicKey;

        private byte[] _sessionKey;

        // Cached AesGcm instances created once at construction.
        // Two separate instances required because AesGcm is not thread-safe and
        // the encrypt and decrypt loops run as concurrent Tasks.
        private readonly AesGcm _encryptAesGcm;
        private readonly AesGcm _decryptAesGcm;

        public RelayEncryption(RSA adminPrivateKey, RSA agentPublicKey)
        {
            _adminPrivateKey = adminPrivateKey ?? throw new ArgumentNullException(nameof(adminPrivateKey));
            _agentPublicKey = agentPublicKey ?? throw new ArgumentNullException(nameof(agentPublicKey));

            // Generate AES-256 session key once
            _sessionKey = new byte[32];
            RandomNumberGenerator.Fill(_sessionKey);

            _encryptAesGcm = new AesGcm(_sessionKey, AesGcm.TagByteSizes.MaxSize);
            _decryptAesGcm = new AesGcm(_sessionKey, AesGcm.TagByteSizes.MaxSize);

            Console.WriteLine("[RELAY APP E2EE] Session Key established (AES-256-GCM)");
        }

        /// <summary>
        /// Exports the session key encrypted with the agent's RSA public key.
        /// Admin sends this as the very first packet.
        /// </summary>
        public byte[] ExportEncryptedSessionKey()
        {
            return _agentPublicKey.Encrypt(_sessionKey, RSAEncryptionPadding.OaepSHA256);
        }

        /// <summary>
        /// Encrypts plaintext and returns [length:4][nonce:12][tag:16][ciphertext:N] as a single
        /// allocation so callers can send it with one WriteAsync call (avoids split TCP packets).
        /// </summary>
        public byte[] EncryptWithLengthPrefix(ReadOnlySpan<byte> plaintext)
        {
            if (plaintext.IsEmpty)
                throw new ArgumentException("Plaintext cannot be empty", nameof(plaintext));

            const int NonceSize = 12;
            const int TagSize = 16;
            int encLen = NonceSize + TagSize + plaintext.Length;
            byte[] result = new byte[4 + encLen];
            Span<byte> span = result;

            // Little-endian length prefix
            span[0] = (byte)encLen;
            span[1] = (byte)(encLen >> 8);
            span[2] = (byte)(encLen >> 16);
            span[3] = (byte)(encLen >> 24);

            // Random nonce at offset 4
            RandomNumberGenerator.Fill(span.Slice(4, NonceSize));

            // Encrypt in-place: layout [4..15]=nonce, [16..31]=tag, [32..]=ciphertext
            _encryptAesGcm.Encrypt(
                nonce: span.Slice(4, NonceSize),
                plaintext: plaintext,
                ciphertext: span.Slice(4 + NonceSize + TagSize),
                tag: span.Slice(4 + NonceSize, TagSize)
            );

            return result;
        }

        /// <summary>
        /// Decrypts a packet in the format [nonce:12][tag:16][ciphertext:N].
        /// </summary>
        public byte[] Decrypt(byte[] encrypted)
        {
            if (encrypted == null || encrypted.Length < 28)
                throw new ArgumentException("Invalid encrypted data", nameof(encrypted));

            const int NonceSize = 12;
            const int TagSize = 16;
            ReadOnlySpan<byte> span = encrypted;

            byte[] plaintext = new byte[encrypted.Length - NonceSize - TagSize];
            _decryptAesGcm.Decrypt(
                nonce: span.Slice(0, NonceSize),
                ciphertext: span.Slice(NonceSize + TagSize),
                tag: span.Slice(NonceSize, TagSize),
                plaintext: plaintext
            );
            return plaintext;
        }

        public void Dispose()
        {
            if (_sessionKey != null && _sessionKey.Length > 0)
            {
                Array.Clear(_sessionKey, 0, _sessionKey.Length);
                _sessionKey = Array.Empty<byte>();
            }
            _encryptAesGcm?.Dispose();
            _decryptAesGcm?.Dispose();
        }
    }

    /// <summary>
    /// Helper class for RSA keypair generation and server verification
    /// </summary>
    public static class RelayKeyGenerator
    {
        public static (RSA rsa, string publicKeyPem) GenerateKeyPair()
        {
            RSA rsa = RSA.Create(4096);
            string publicKeyPem = rsa.ExportRSAPublicKeyPem();
            return (rsa, publicKeyPem);
        }

        public static RSA ImportPublicKey(string publicKeyPem)
        {
            RSA rsa = RSA.Create();
            rsa.ImportFromPem(publicKeyPem);
            return rsa;
        }

        public static string CalculateFingerprint(string publicKeyPem)
        {
            using var sha256 = SHA256.Create();
            byte[] publicKeyBytes = System.Text.Encoding.UTF8.GetBytes(publicKeyPem);
            byte[] hashBytes = sha256.ComputeHash(publicKeyBytes);
            return $"SHA256:{BitConverter.ToString(hashBytes).Replace("-", ":")}";
        }

        public static bool VerifyServerFingerprint(string publicKeyPem, string expectedFingerprint)
        {
            string calculatedFingerprint = CalculateFingerprint(publicKeyPem);
            return calculatedFingerprint.Equals(expectedFingerprint, StringComparison.OrdinalIgnoreCase);
        }
    }
}
