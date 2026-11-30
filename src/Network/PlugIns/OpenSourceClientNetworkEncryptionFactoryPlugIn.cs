// <copyright file="OpenSourceClientNetworkEncryptionFactoryPlugIn.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.PlugIns;

using System.ComponentModel.DataAnnotations;
using System.IO;
using System.IO.Pipelines;
using System.Runtime.InteropServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MUnique.OpenMU.Network;
using MUnique.OpenMU.Network.SimpleModulus;
using MUnique.OpenMU.Network.Xor;
using MUnique.OpenMU.PlugIns;

/// <summary>
/// A plugin which provides network encryptors and decryptors for the english open source game clients of season 6 episode 3, version 2.04d.
/// </summary>
/// <remarks>
/// By default, it uses the default keys. When the environment variable <see cref="NetworkKeysFileEnvironmentVariable"/>
/// points to a network key set file (see <see cref="NetworkKeySetFile"/>), it uses the private keys of that file instead.
/// If the variable is set, but the file is missing or invalid, creating an encryptor or decryptor fails;
/// it never falls back to the default keys.
/// </remarks>
[PlugIn]
[Display(Name = nameof(PlugInResources.OpenSourceClientNetworkEncryptionFactoryPlugIn_Name), Description = nameof(PlugInResources.OpenSourceClientNetworkEncryptionFactoryPlugIn_Description), ResourceType = typeof(PlugInResources))]
[Guid("AB9EBD28-7A45-4FBA-A282-E2120E70FF17")]
public class OpenSourceClientNetworkEncryptionFactoryPlugIn : INetworkEncryptionFactoryPlugIn
{
    /// <summary>
    /// The name of the environment variable which holds the path of the network key set file.
    /// </summary>
    public const string NetworkKeysFileEnvironmentVariable = "OPENMU_NETWORK_KEYS_FILE";

    private static readonly object CacheLock = new();
    private static readonly Dictionary<string, NetworkKeySet> LoadedKeySets = new(StringComparer.Ordinal);

    private readonly ILogger _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="OpenSourceClientNetworkEncryptionFactoryPlugIn"/> class.
    /// </summary>
    public OpenSourceClientNetworkEncryptionFactoryPlugIn()
        : this(NullLoggerFactory.Instance)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="OpenSourceClientNetworkEncryptionFactoryPlugIn"/> class.
    /// </summary>
    /// <param name="loggerFactory">The logger factory.</param>
    [ActivatorUtilitiesConstructor]
    public OpenSourceClientNetworkEncryptionFactoryPlugIn(ILoggerFactory loggerFactory)
    {
        this._logger = loggerFactory.CreateLogger<OpenSourceClientNetworkEncryptionFactoryPlugIn>();
    }

    /// <inheritdoc />
    public ClientVersion Key { get; } = new(106, 3, ClientLanguage.English);

    /// <inheritdoc />
    public IPipelinedEncryptor CreateEncryptor(PipeWriter target, DataDirection direction)
    {
        var keySet = this.GetPrivateKeySet();
        if (direction == DataDirection.ServerToClient)
        {
            return keySet is null
                ? new PipelinedEncryptor(target)
                : new PipelinedEncryptor(target, NetworkKeySetFile.GetServerEncryptionKeys(keySet));
        }

        return keySet is null
            ? new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(target, PipelinedSimpleModulusEncryptor.DefaultClientKey).Writer)
            : new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(target, NetworkKeySetFile.GetClientEncryptionKeys(keySet)).Writer, NetworkKeySetFile.GetXor32Key(keySet));
    }

    /// <inheritdoc />
    public IPipelinedDecryptor CreateDecryptor(PipeReader source, DataDirection direction)
    {
        var keySet = this.GetPrivateKeySet();
        if (direction == DataDirection.ClientToServer)
        {
            return keySet is null
                ? new PipelinedDecryptor(source)
                : new PipelinedDecryptor(source, NetworkKeySetFile.GetServerDecryptionKeys(keySet), NetworkKeySetFile.GetXor32Key(keySet));
        }

        return keySet is null
            ? new PipelinedSimpleModulusDecryptor(source, PipelinedSimpleModulusDecryptor.DefaultClientKey)
            : new PipelinedSimpleModulusDecryptor(source, NetworkKeySetFile.GetClientDecryptionKeys(keySet));
    }

    /// <summary>
    /// Clears the cache of loaded key set files, so that the next call loads the file again.
    /// </summary>
    /// <remarks>Test support.</remarks>
    internal static void ClearKeySetCache()
    {
        lock (CacheLock)
        {
            LoadedKeySets.Clear();
        }
    }

    /// <summary>
    /// Gets the private key set of the file configured by <see cref="NetworkKeysFileEnvironmentVariable"/>.
    /// </summary>
    /// <returns>The key set, or <see langword="null"/> if the variable is not set and the default keys apply.</returns>
    /// <exception cref="InvalidDataException">The variable is set, but the file is missing or invalid.</exception>
    private NetworkKeySet? GetPrivateKeySet()
    {
        var path = Environment.GetEnvironmentVariable(NetworkKeysFileEnvironmentVariable);
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        path = Path.GetFullPath(path);
        lock (CacheLock)
        {
            if (LoadedKeySets.TryGetValue(path, out var cached))
            {
                return cached;
            }

            // A failed load is not cached, so every following attempt fails as well until the file is fixed.
            var keySet = NetworkKeySetFile.Load(path);
            LoadedKeySets.Add(path, keySet);
            this._logger.LogInformation(
                "Private network keys for client version {ClientVersion} are in use, loaded from the file {NetworkKeysFile}.",
                this.Key,
                path);
            return keySet;
        }
    }
}
