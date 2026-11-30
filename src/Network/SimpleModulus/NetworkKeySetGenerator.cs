// <copyright file="NetworkKeySetGenerator.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.SimpleModulus;

using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using MUnique.OpenMU.Network.Xor;

/// <summary>
/// Generates new, private <see cref="NetworkKeySet"/>s and writes them as network key set files.
/// </summary>
/// <remarks>
/// The simple modulus keys of both directions are generated independently of each other with the
/// <see cref="SimpleModulusKeyGenerator"/>, the xor32 key with a <see cref="RandomNumberGenerator"/>.
/// Keys which are equal to the publicly known default keys are rejected and generated again.
/// </remarks>
public static class NetworkKeySetGenerator
{
    /// <summary>
    /// The number of bytes of the xor32 key.
    /// </summary>
    public const int Xor32KeyLength = 32;

    private static readonly JsonSerializerOptions FileSerializerOptions = new() { WriteIndented = true };

    /// <summary>
    /// Generates a new network key set.
    /// </summary>
    /// <param name="clientVersion">The client version the keys are meant for, e.g. <c>106.3</c>.</param>
    /// <returns>The generated network key set.</returns>
    public static async Task<NetworkKeySet> GenerateAsync(string clientVersion)
    {
        ArgumentNullException.ThrowIfNull(clientVersion);

        var generator = new SimpleModulusKeyGenerator();
        var clientToServer = await GenerateKeysAsync(
            generator,
            PipelinedSimpleModulusEncryptor.DefaultClientKey,
            PipelinedSimpleModulusDecryptor.DefaultServerKey).ConfigureAwait(false);
        var serverToClient = await GenerateKeysAsync(
            generator,
            PipelinedSimpleModulusEncryptor.DefaultServerKey,
            PipelinedSimpleModulusDecryptor.DefaultClientKey).ConfigureAwait(false);

        return new NetworkKeySet
        {
            Format = NetworkKeySet.CurrentFormat,
            ClientVersion = clientVersion,
            ClientToServer = ToKeyMaterial(clientToServer),
            ServerToClient = ToKeyMaterial(serverToClient),
            Xor32 = GenerateXor32Key().Select(value => (int)value).ToArray(),
        };
    }

    /// <summary>
    /// Serializes the network key set as indented JSON (UTF-8 without byte order mark),
    /// with the default <see cref="JsonSerializer"/> options otherwise.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>The UTF-8 encoded content of a network key set file.</returns>
    public static byte[] SerializeToFileContent(NetworkKeySet keySet)
    {
        ArgumentNullException.ThrowIfNull(keySet);
        return JsonSerializer.SerializeToUtf8Bytes(keySet, FileSerializerOptions);
    }

    /// <summary>
    /// Generates a new network key set and writes it to a file.
    /// </summary>
    /// <param name="path">The path of the file.</param>
    /// <param name="clientVersion">The client version the keys are meant for, e.g. <c>106.3</c>.</param>
    /// <param name="overwrite">If set to <c>true</c>, an existing file is overwritten.</param>
    /// <returns>
    /// <c>true</c> when the file was written; <c>false</c> when the file already exists and
    /// <paramref name="overwrite"/> is <c>false</c>. In that case, nothing is written.
    /// </returns>
    /// <remarks>
    /// On systems other than Windows, a newly created file is only readable and writable by its owner.
    /// </remarks>
    public static async Task<bool> TryWriteNewKeySetFileAsync(string path, string clientVersion, bool overwrite)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!overwrite && File.Exists(path))
        {
            return false;
        }

        var keySet = await GenerateAsync(clientVersion).ConfigureAwait(false);
        var content = SerializeToFileContent(keySet);

        var options = new FileStreamOptions
        {
            Mode = overwrite ? FileMode.Create : FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var stream = new FileStream(path, options);
        await using (stream.ConfigureAwait(false))
        {
            await stream.WriteAsync(content).ConfigureAwait(false);
        }

        return true;
    }

    /// <summary>
    /// Generates simple modulus keys which work for any data.
    /// </summary>
    /// <remarks>
    /// The <see cref="SimpleModulusKeyGenerator"/> validates its keys with one sample packet only. However, the
    /// encryptor and decryptor multiply 32-bit values, so a key whose product overflows only corrupts some of the
    /// data, and a modulus below 0x10000 loses information. Therefore, only the key quadruples
    /// (modulus, encrypt, decrypt, xor) of generated sets are taken which fulfill <see cref="IsValidForAnyData"/>.
    /// The keys of each of the four positions are independent of each other, so valid quadruples of several
    /// generated sets are combined.
    /// </remarks>
    private static async Task<SimpleModulusKeys> GenerateKeysAsync(SimpleModulusKeyGenerator generator, SimpleModulusKeys defaultEncryptionKeys, SimpleModulusKeys defaultDecryptionKeys)
    {
        const int keyCount = 4;
        while (true)
        {
            var result = new SimpleModulusKeys();
            var found = 0;
            while (found < keyCount)
            {
                SimpleModulusKeys candidate;
                try
                {
                    candidate = await generator.GenerateKeysAsync().ConfigureAwait(false);
                }
                catch (ArgumentOutOfRangeException)
                {
                    // The generator occasionally picks a modulus below 2, for which it cannot pick a random key.
                    continue;
                }

                for (int i = 0; i < keyCount && found < keyCount; i++)
                {
                    var (modulus, encrypt, decrypt, xor) = (candidate.ModulusKey[i], candidate.EncryptKey[i], candidate.DecryptKey[i], candidate.XorKey[i]);
                    if (!IsValidForAnyData(modulus, encrypt, decrypt, xor))
                    {
                        // The encrypt and decrypt keys are interchangeable, maybe the other way around fits.
                        (encrypt, decrypt) = (decrypt, encrypt);
                        if (!IsValidForAnyData(modulus, encrypt, decrypt, xor))
                        {
                            continue;
                        }
                    }

                    result.ModulusKey[found] = modulus;
                    result.EncryptKey[found] = encrypt;
                    result.DecryptKey[found] = decrypt;
                    result.XorKey[found] = xor;
                    found++;
                }
            }

            if (!result.GetEncryptionKeys().SequenceEqual(defaultEncryptionKeys.GetEncryptionKeys())
                && !result.GetDecryptionKeys().SequenceEqual(defaultDecryptionKeys.GetDecryptionKeys()))
            {
                return result;
            }
        }
    }

    /// <summary>
    /// Determines whether the keys of one position encrypt and decrypt any 16-bit value correctly with the
    /// 32-bit arithmetic of <see cref="PipelinedSimpleModulusEncryptor"/> and <see cref="PipelinedSimpleModulusDecryptor"/>.
    /// </summary>
    /// <param name="modulus">The modulus key.</param>
    /// <param name="encrypt">The encrypt key.</param>
    /// <param name="decrypt">The decrypt key.</param>
    /// <param name="xor">The xor key.</param>
    /// <returns><c>true</c>, if the keys are valid for any data.</returns>
    /// <remarks>
    /// The encryptor multiplies a 16-bit value with the encrypt key; the decryptor multiplies a value below the
    /// modulus with the decrypt key. Both products must fit into 32 bits. The modulus must be greater than any
    /// 16-bit value and the encrypted value must fit into the 18 bits of an encrypted block value.
    /// </remarks>
    private static bool IsValidForAnyData(uint modulus, uint encrypt, uint decrypt, uint xor)
    {
        const ulong maximumInput = ushort.MaxValue;
        const uint maximumModulus = 1 << 18;
        return modulus > maximumInput
               && modulus <= maximumModulus
               && xor <= maximumInput
               && encrypt > 1
               && decrypt > 1
               && maximumInput * encrypt <= uint.MaxValue
               && (ulong)(modulus - 1) * decrypt <= uint.MaxValue
               && ((ulong)encrypt * decrypt) % modulus == 1;
    }

    private static byte[] GenerateXor32Key()
    {
        var key = new byte[Xor32KeyLength];
        do
        {
            RandomNumberGenerator.Fill(key);
        }
        while (key.All(value => value == 0) || key.SequenceEqual(DefaultKeys.Xor32Key));

        return key;
    }

    private static SimpleModulusKeyMaterial ToKeyMaterial(SimpleModulusKeys keys)
    {
        return new SimpleModulusKeyMaterial
        {
            Modulus = keys.ModulusKey.ToArray(),
            Encrypt = keys.EncryptKey.ToArray(),
            Decrypt = keys.DecryptKey.ToArray(),
            Xor = keys.XorKey.ToArray(),
        };
    }
}
