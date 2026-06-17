using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace NetLock_RMM_Agent_Remote.Relay
{
    /// <summary>
    /// End-to-end encryption for Relay (agent side).
    /// Hybrid encryption: RSA-4096 once for session key exchange, AES-256-GCM for all data.
    /// </summary>
    public class RelayEncryption : IDisposable
    {
        private readonly RSA _ownPrivateKey;
        private readonly RSA _peerPublicKey;

        private byte[]? _sessionKey = null;
        private bool _sessionKeyEstablished = false;
        private readonly object _sessionKeyLock = new object();

        // Zero-spin signal: released when session key is imported by the decrypt direction
        private readonly SemaphoreSlim _sessionKeyReady = new SemaphoreSlim(0, 1);

        // Cached AesGcm instances created once when the session key arrives.
        // Two separate instances are required because AesGcm is not thread-safe and
        // the encrypt and decrypt loops run as concurrent Tasks.
        private AesGcm? _encryptAesGcm;
        private AesGcm? _decryptAesGcm;

        public RelayEncryption(RSA ownPrivateKey, RSA peerPublicKey)
        {
            _ownPrivateKey = ownPrivateKey ?? throw new ArgumentNullException(nameof(ownPrivateKey));
            _peerPublicKey = peerPublicKey ?? throw new ArgumentNullException(nameof(peerPublicKey));
        }

        /// <summary>
        /// Imports the RSA-encrypted session key sent by the admin as the first relay packet.
        /// Signals any waiting encrypt direction via the semaphore.
        /// </summary>
        public void ImportEncryptedSessionKey(byte[] encryptedSessionKey)
        {
            bool signal = false;
            lock (_sessionKeyLock)
            {
                if (_sessionKeyEstablished)
                    return;

                try
                {
                    _sessionKey = _ownPrivateKey.Decrypt(encryptedSessionKey, RSAEncryptionPadding.OaepSHA256);
                    _encryptAesGcm = new AesGcm(_sessionKey, AesGcm.TagByteSizes.MaxSize);
                    _decryptAesGcm = new AesGcm(_sessionKey, AesGcm.TagByteSizes.MaxSize);
                    _sessionKeyEstablished = true;
                    signal = true;
                    Console.WriteLine($"[RELAY E2EE] Session-Key established (AES-256-GCM)");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[RELAY E2EE] Failed to import Session-Key: {ex.Message}");
                    throw;
                }
            }

            if (signal)
                _sessionKeyReady.Release();
        }

        public bool IsSessionKeyEstablished()
        {
            lock (_sessionKeyLock)
                return _sessionKeyEstablished;
        }

        /// <summary>
        /// Awaits session key establishment without polling. Times out after 30 seconds.
        /// </summary>
        public async Task WaitForSessionKeyAsync(CancellationToken cancellationToken)
        {
            if (_sessionKeyEstablished)
                return;

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            using var combined = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            try
            {
                await _sessionKeyReady.WaitAsync(combined.Token);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("Session-Key not established after 30 seconds. Admin may have disconnected or not sent the key.");
            }
        }

        /// <summary>
        /// Encrypts plaintext and returns [length:4][nonce:12][tag:16][ciphertext:N] as a single
        /// allocation so callers can send it with one WriteAsync call (avoids split TCP packets).
        /// </summary>
        public byte[] EncryptWithLengthPrefix(ReadOnlySpan<byte> plaintext)
        {
            if (!_sessionKeyEstablished)
                throw new InvalidOperationException("Session key not established");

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
            _encryptAesGcm!.Encrypt(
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
            if (!_sessionKeyEstablished)
                throw new InvalidOperationException("Session key not established");

            const int NonceSize = 12;
            const int TagSize = 16;
            ReadOnlySpan<byte> span = encrypted;

            byte[] plaintext = new byte[encrypted.Length - NonceSize - TagSize];
            _decryptAesGcm!.Decrypt(
                nonce: span.Slice(0, NonceSize),
                ciphertext: span.Slice(NonceSize + TagSize),
                tag: span.Slice(NonceSize, TagSize),
                plaintext: plaintext
            );
            return plaintext;
        }

        public void Dispose()
        {
            if (_sessionKey != null)
            {
                Array.Clear(_sessionKey, 0, _sessionKey.Length);
                _sessionKey = null;
            }
            _encryptAesGcm?.Dispose();
            _decryptAesGcm?.Dispose();
            _sessionKeyReady.Dispose();
        }
    }
}
