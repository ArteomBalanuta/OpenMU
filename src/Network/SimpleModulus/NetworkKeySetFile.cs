// <copyright file="NetworkKeySetFile.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.SimpleModulus;

using System.Buffers;
using System.IO;
using System.IO.Pipelines;
using System.Text.Json;
using MUnique.OpenMU.Network.Xor;

/// <summary>
/// Reads and validates a network key set file (see <see cref="NetworkKeySet"/>) and turns the loaded
/// set into the keys which the encryptors and decryptors of each side expect.
/// </summary>
/// <remarks>
/// Error messages name the file and the failed check, but never contain a key value.
/// </remarks>
public static class NetworkKeySetFile
{
    /// <summary>
    /// The number of values in each array of a <see cref="SimpleModulusKeyMaterial"/>.
    /// </summary>
    private const int KeyValueCount = 4;

    /// <summary>
    /// The number of values of <see cref="NetworkKeySet.Xor32"/>.
    /// </summary>
    private const int Xor32KeyLength = 32;

    /// <summary>
    /// The maximum time a round trip of the test packet may take before the key set is considered invalid.
    /// </summary>
    private static readonly TimeSpan RoundTripTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// A C3 test packet which spans several simple modulus blocks.
    /// </summary>
    private static readonly byte[] TestPacket = CreateTestPacket();

    /// <summary>
    /// Loads and validates the network key set of the specified file.
    /// </summary>
    /// <param name="path">The path of the JSON file.</param>
    /// <returns>The validated network key set.</returns>
    /// <exception cref="InvalidDataException">The file is missing, not readable or fails a validation check.</exception>
    public static NetworkKeySet Load(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        NetworkKeySet? keySet;
        try
        {
            using var stream = File.OpenRead(path);
            keySet = JsonSerializer.Deserialize<NetworkKeySet>(stream);
        }
        catch (JsonException e)
        {
            throw Invalid(path, $"the content is not a valid network key set (line {e.LineNumber}, path {e.Path})");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw Invalid(path, $"the file can't be read ({e.GetType().Name})");
        }

        if (keySet is null)
        {
            throw Invalid(path, "the file contains no key set");
        }

        Validate(keySet, path);
        return keySet;
    }

    /// <summary>
    /// Gets the keys with which the server decrypts the data which the client sends.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>The decryption keys of <see cref="NetworkKeySet.ClientToServer"/>.</returns>
    public static SimpleModulusKeys GetServerDecryptionKeys(NetworkKeySet keySet)
    {
        return SimpleModulusKeys.CreateDecryptionKeys(Combine(keySet.ClientToServer, keySet.ClientToServer.Decrypt));
    }

    /// <summary>
    /// Gets the keys with which the server encrypts the data which it sends to the client.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>The encryption keys of <see cref="NetworkKeySet.ServerToClient"/>.</returns>
    public static SimpleModulusKeys GetServerEncryptionKeys(NetworkKeySet keySet)
    {
        return SimpleModulusKeys.CreateEncryptionKeys(Combine(keySet.ServerToClient, keySet.ServerToClient.Encrypt));
    }

    /// <summary>
    /// Gets the keys with which the client encrypts the data which it sends to the server.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>The encryption keys of <see cref="NetworkKeySet.ClientToServer"/>.</returns>
    public static SimpleModulusKeys GetClientEncryptionKeys(NetworkKeySet keySet)
    {
        return SimpleModulusKeys.CreateEncryptionKeys(Combine(keySet.ClientToServer, keySet.ClientToServer.Encrypt));
    }

    /// <summary>
    /// Gets the keys with which the client decrypts the data which the server sends.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>The decryption keys of <see cref="NetworkKeySet.ServerToClient"/>.</returns>
    public static SimpleModulusKeys GetClientDecryptionKeys(NetworkKeySet keySet)
    {
        return SimpleModulusKeys.CreateDecryptionKeys(Combine(keySet.ServerToClient, keySet.ServerToClient.Decrypt));
    }

    /// <summary>
    /// Gets the xor32 key which is applied to the data which the client sends.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <returns>A new array with the 32 bytes of the xor32 key.</returns>
    public static byte[] GetXor32Key(NetworkKeySet keySet)
    {
        return keySet.Xor32.Select(value => checked((byte)value)).ToArray();
    }

    private static uint[] Combine(SimpleModulusKeyMaterial material, uint[] cryptKey)
    {
        return [.. material.Modulus, .. cryptKey, .. material.Xor];
    }

    private static void Validate(NetworkKeySet keySet, string path)
    {
        if (keySet.Format != NetworkKeySet.CurrentFormat)
        {
            throw Invalid(path, $"the format must be {NetworkKeySet.CurrentFormat}");
        }

        ValidateMaterial(keySet.ClientToServer, "clientToServer", path);
        ValidateMaterial(keySet.ServerToClient, "serverToClient", path);

        if (keySet.Xor32 is null || keySet.Xor32.Length != Xor32KeyLength)
        {
            throw Invalid(path, $"xor32 must have {Xor32KeyLength} values");
        }

        if (keySet.Xor32.Any(value => value is < byte.MinValue or > byte.MaxValue))
        {
            throw Invalid(path, $"every xor32 value must be between {byte.MinValue} and {byte.MaxValue}");
        }

        if (!RunRoundTrip(() => ClientToServerRoundTripAsync(keySet)))
        {
            throw Invalid(path, "the clientToServer keys (with xor32) fail the encrypt/decrypt round trip");
        }

        if (!RunRoundTrip(() => ServerToClientRoundTripAsync(keySet)))
        {
            throw Invalid(path, "the serverToClient keys fail the encrypt/decrypt round trip");
        }
    }

    private static void ValidateMaterial(SimpleModulusKeyMaterial? material, string name, string path)
    {
        if (material is null)
        {
            throw Invalid(path, $"{name} is missing");
        }

        ValidateArray(material.Modulus, $"{name}.modulus", path);
        ValidateArray(material.Encrypt, $"{name}.encrypt", path);
        ValidateArray(material.Decrypt, $"{name}.decrypt", path);
        ValidateArray(material.Xor, $"{name}.xor", path);

        if (material.Modulus.Any(value => value == 0))
        {
            throw Invalid(path, $"{name}.modulus must not contain zero");
        }
    }

    private static void ValidateArray(uint[]? values, string name, string path)
    {
        if (values is null || values.Length != KeyValueCount)
        {
            throw Invalid(path, $"{name} must have {KeyValueCount} values");
        }
    }

    private static InvalidDataException Invalid(string path, string failedCheck)
    {
        return new InvalidDataException($"The network key set file '{path}' is invalid: {failedCheck}.");
    }

    private static bool RunRoundTrip(Func<Task<bool>> roundTrip)
    {
        try
        {
            // Loading happens once per file at the first connection; the pipelines are asynchronous only.
            // Task.Run avoids a deadlock in case a synchronization context is present.
#pragma warning disable VSTHRD002 // Avoid problematic synchronous waits
            return Task.Run(roundTrip).WaitAsync(RoundTripTimeout).GetAwaiter().GetResult();
#pragma warning restore VSTHRD002 // Avoid problematic synchronous waits
        }
        catch (Exception)
        {
            // Wrong keys typically surface as checksum, counter or size errors of the decryptor.
            // The exception is not passed on, so that nothing about the keys leaks into a message.
            return false;
        }
    }

    private static async Task<bool> ClientToServerRoundTripAsync(NetworkKeySet keySet)
    {
        var pipe = new Pipe();
        var encryptor = new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(pipe.Writer, GetClientEncryptionKeys(keySet)).Writer, GetXor32Key(keySet));
        var decryptor = new PipelinedDecryptor(pipe.Reader, GetServerDecryptionKeys(keySet), GetXor32Key(keySet));
        return await RoundTripAsync(encryptor.Writer, decryptor.Reader).ConfigureAwait(false);
    }

    private static async Task<bool> ServerToClientRoundTripAsync(NetworkKeySet keySet)
    {
        var pipe = new Pipe();
        var encryptor = new PipelinedEncryptor(pipe.Writer, GetServerEncryptionKeys(keySet));
        var decryptor = new PipelinedSimpleModulusDecryptor(pipe.Reader, GetClientDecryptionKeys(keySet));
        return await RoundTripAsync(encryptor.Writer, decryptor.Reader).ConfigureAwait(false);
    }

    private static async Task<bool> RoundTripAsync(PipeWriter encryptorWriter, PipeReader decryptorReader)
    {
        await encryptorWriter.WriteAsync(TestPacket).ConfigureAwait(false);
        var result = await decryptorReader.ReadAsync().ConfigureAwait(false);
        var decrypted = result.Buffer.ToArray();
        decryptorReader.AdvanceTo(result.Buffer.End);
        return decrypted.AsSpan().SequenceEqual(TestPacket);
    }

    private static byte[] CreateTestPacket()
    {
        const int length = 100;
        var packet = new byte[length];
        packet[0] = 0xC3;
        packet[1] = length;
        for (var i = 2; i < length; i++)
        {
            packet[i] = (byte)((i * 37) + 11);
        }

        return packet;
    }
}
