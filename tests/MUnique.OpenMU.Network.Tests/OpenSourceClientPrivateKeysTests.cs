// <copyright file="OpenSourceClientPrivateKeysTests.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.Tests;

using System.Buffers;
using System.IO;
using System.IO.Pipelines;
using MUnique.OpenMU.Network.PlugIns;
using MUnique.OpenMU.Network.SimpleModulus;
using MUnique.OpenMU.Network.Xor;

/// <summary>
/// Tests for the private network keys of the <see cref="OpenSourceClientNetworkEncryptionFactoryPlugIn"/>,
/// which are configured by the environment variable <see cref="OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable"/>.
/// </summary>
[TestFixture]
[NonParallelizable]
public class OpenSourceClientPrivateKeysTests
{
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(5);

    private static readonly byte[] C3Packet = Convert.FromBase64String("w7kxFgK8hYpGGLgdXe7ZpTZViB+r3sRI3YSqZs7/Mh5Vmh2mXqs+3dqkvURmXrL57ASs+FkJz/236Tl9ER67R+WZyMLRMkeLF6tEBiB/4X7SsXrKUznES8of73RxwMy76HZezJbvJ7m9IOGuxcjcNwe6q1+k8fOs1Hz3sULSGlbfiB6qIBXo4onADTNYFoYCQrdtthVsF/aDsvcZ93V36gaKzzyqMhby0sjV4+TAU7719W6LZWNAcnA=");

    private static readonly byte[] C1Packet = [0xC1, 0x08, 0x11, 0x01, 0x02, 0x03, 0x04, 0x05];

    private string? _previousValue;
    private string _directory = string.Empty;

    /// <summary>
    /// Remembers the environment variable, clears it and the key set cache, and creates a temporary directory.
    /// </summary>
    [SetUp]
    public void SetUp()
    {
        this._previousValue = Environment.GetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable);
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, null);
        OpenSourceClientNetworkEncryptionFactoryPlugIn.ClearKeySetCache();
        this._directory = Directory.CreateTempSubdirectory("openmu-keyset-").FullName;
    }

    /// <summary>
    /// Restores the environment variable, clears the key set cache and deletes the temporary directory.
    /// </summary>
    [TearDown]
    public void TearDown()
    {
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, this._previousValue);
        OpenSourceClientNetworkEncryptionFactoryPlugIn.ClearKeySetCache();
        Directory.Delete(this._directory, true);
    }

    /// <summary>
    /// Tests that the plug-in creates the default encryptors and decryptors when the variable is not set.
    /// </summary>
    [Test]
    public void CreatesDefaultTypesWithoutVariable()
    {
        var plugIn = new OpenSourceClientNetworkEncryptionFactoryPlugIn();
        Assert.That(plugIn.CreateEncryptor(new Pipe().Writer, DataDirection.ServerToClient), Is.TypeOf<PipelinedEncryptor>());
        Assert.That(plugIn.CreateEncryptor(new Pipe().Writer, DataDirection.ClientToServer), Is.TypeOf<PipelinedXor32Encryptor>());
        Assert.That(plugIn.CreateDecryptor(new Pipe().Reader, DataDirection.ClientToServer), Is.TypeOf<PipelinedDecryptor>());
        Assert.That(plugIn.CreateDecryptor(new Pipe().Reader, DataDirection.ServerToClient), Is.TypeOf<PipelinedSimpleModulusDecryptor>());
    }

    /// <summary>
    /// Tests that an empty variable is treated like a variable which is not set.
    /// </summary>
    /// <returns>The task.</returns>
    [Test]
    public async Task EmptyVariableUsesDefaultKeysAsync()
    {
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, " ");
        var plugIn = new OpenSourceClientNetworkEncryptionFactoryPlugIn();
        Assert.That(await IsDefaultClientPacketAcceptedAsync(plugIn).ConfigureAwait(false), Is.True);
    }

    /// <summary>
    /// Tests that the server side of the plug-in accepts a packet of a default-key client when the variable is not set.
    /// </summary>
    /// <returns>The task.</returns>
    [Test]
    public async Task DefaultKeysAcceptDefaultClientPacketAsync()
    {
        var plugIn = new OpenSourceClientNetworkEncryptionFactoryPlugIn();
        Assert.That(await IsDefaultClientPacketAcceptedAsync(plugIn).ConfigureAwait(false), Is.True);
    }

    /// <summary>
    /// Tests that a packet which is encrypted by the client side of the plug-in is decrypted by its server side,
    /// when private keys are configured.
    /// </summary>
    /// <param name="c3">If set to <c>true</c>, a C3 packet is sent; otherwise a C1 packet.</param>
    /// <returns>The task.</returns>
    [TestCase(true)]
    [TestCase(false)]
    public async Task PrivateKeysClientToServerAsync(bool c3)
    {
        var plugIn = this.CreatePlugInWithPrivateKeys();
        var packet = c3 ? C3Packet : C1Packet;
        var pipe = new Pipe();
        var encryptor = plugIn.CreateEncryptor(pipe.Writer, DataDirection.ClientToServer);
        var decryptor = plugIn.CreateDecryptor(pipe.Reader, DataDirection.ClientToServer);

        var result = await SendAndReceiveAsync(encryptor.Writer, decryptor.Reader, packet).ConfigureAwait(false);

        Assert.That(result, Is.EqualTo(packet));
    }

    /// <summary>
    /// Tests that a packet which is encrypted by the server side of the plug-in is decrypted by its client side,
    /// when private keys are configured.
    /// </summary>
    /// <param name="c3">If set to <c>true</c>, a C3 packet is sent; otherwise a C1 packet.</param>
    /// <returns>The task.</returns>
    [TestCase(true)]
    [TestCase(false)]
    public async Task PrivateKeysServerToClientAsync(bool c3)
    {
        var plugIn = this.CreatePlugInWithPrivateKeys();
        var packet = c3 ? C3Packet : C1Packet;
        var pipe = new Pipe();
        var encryptor = plugIn.CreateEncryptor(pipe.Writer, DataDirection.ServerToClient);
        var decryptor = plugIn.CreateDecryptor(pipe.Reader, DataDirection.ServerToClient);

        var result = await SendAndReceiveAsync(encryptor.Writer, decryptor.Reader, packet).ConfigureAwait(false);

        Assert.That(result, Is.EqualTo(packet));
    }

    /// <summary>
    /// Tests that the server side with private keys doesn't accept a packet of a client which uses the default keys.
    /// </summary>
    /// <returns>The task.</returns>
    [Test]
    public async Task PrivateKeysRejectDefaultClientPacketAsync()
    {
        var plugIn = this.CreatePlugInWithPrivateKeys();
        Assert.That(await IsDefaultClientPacketAcceptedAsync(plugIn).ConfigureAwait(false), Is.False);
    }

    /// <summary>
    /// Tests that a client which uses the default keys can't read a packet of the server side with private keys.
    /// </summary>
    /// <returns>The task.</returns>
    [Test]
    public async Task DefaultClientCantReadPrivateKeyServerPacketAsync()
    {
        var plugIn = this.CreatePlugInWithPrivateKeys();
        var pipe = new Pipe();
        var encryptor = plugIn.CreateEncryptor(pipe.Writer, DataDirection.ServerToClient);
        var decryptor = new PipelinedSimpleModulusDecryptor(pipe.Reader, PipelinedSimpleModulusDecryptor.DefaultClientKey);

        var result = await TrySendAndReceiveAsync(encryptor.Writer, decryptor.Reader, C3Packet).ConfigureAwait(false);

        Assert.That(result, Is.Not.EqualTo(C3Packet));
    }

    /// <summary>
    /// Tests that the loaded key set is cached, so that a later change of the file has no effect.
    /// </summary>
    /// <returns>The task.</returns>
    [Test]
    public async Task KeySetIsCachedPerPathAsync()
    {
        var plugIn = this.CreatePlugInWithPrivateKeys();
        _ = plugIn.CreateDecryptor(new Pipe().Reader, DataDirection.ClientToServer);
        File.Delete(Environment.GetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable)!);

        var pipe = new Pipe();
        var encryptor = plugIn.CreateEncryptor(pipe.Writer, DataDirection.ClientToServer);
        var decryptor = plugIn.CreateDecryptor(pipe.Reader, DataDirection.ClientToServer);
        var result = await SendAndReceiveAsync(encryptor.Writer, decryptor.Reader, C3Packet).ConfigureAwait(false);

        Assert.That(result, Is.EqualTo(C3Packet));
    }

    /// <summary>
    /// Tests that the create methods throw instead of falling back to the default keys when the file is missing.
    /// </summary>
    /// <param name="direction">The data direction.</param>
    [TestCase(DataDirection.ClientToServer)]
    [TestCase(DataDirection.ServerToClient)]
    public void MissingFileFailsClosed(DataDirection direction)
    {
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, Path.Combine(this._directory, "missing.json"));
        var plugIn = new OpenSourceClientNetworkEncryptionFactoryPlugIn();

        Assert.Throws<InvalidDataException>(() => plugIn.CreateEncryptor(new Pipe().Writer, direction));
        Assert.Throws<InvalidDataException>(() => plugIn.CreateDecryptor(new Pipe().Reader, direction));
    }

    /// <summary>
    /// Tests that the create methods throw instead of falling back to the default keys when the file is invalid.
    /// </summary>
    /// <param name="direction">The data direction.</param>
    [TestCase(DataDirection.ClientToServer)]
    [TestCase(DataDirection.ServerToClient)]
    public void InvalidFileFailsClosed(DataDirection direction)
    {
        var keySet = NetworkKeySetFileTests.CreateValidKeySet();
        keySet.Xor32 = keySet.Xor32.Take(31).ToArray();
        var path = Path.Combine(this._directory, "keys.json");
        NetworkKeySetFileTests.WriteKeySet(keySet, path);
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, path);
        var plugIn = new OpenSourceClientNetworkEncryptionFactoryPlugIn();

        Assert.Throws<InvalidDataException>(() => plugIn.CreateEncryptor(new Pipe().Writer, direction));
        Assert.Throws<InvalidDataException>(() => plugIn.CreateDecryptor(new Pipe().Reader, direction));
    }

    private static async Task<bool> IsDefaultClientPacketAcceptedAsync(OpenSourceClientNetworkEncryptionFactoryPlugIn plugIn)
    {
        var pipe = new Pipe();
        var defaultClientEncryptor = new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(pipe.Writer, PipelinedSimpleModulusEncryptor.DefaultClientKey).Writer);
        var serverDecryptor = plugIn.CreateDecryptor(pipe.Reader, DataDirection.ClientToServer);

        var result = await TrySendAndReceiveAsync(defaultClientEncryptor.Writer, serverDecryptor.Reader, C3Packet).ConfigureAwait(false);
        return result is not null && result.SequenceEqual(C3Packet);
    }

    private static async Task<byte[]> SendAndReceiveAsync(PipeWriter writer, PipeReader reader, byte[] packet)
    {
        await writer.WriteAsync(packet).ConfigureAwait(false);
        var readResult = await reader.ReadAsync().AsTask().WaitAsync(ReadTimeout).ConfigureAwait(false);
        var result = readResult.Buffer.ToArray();
        reader.AdvanceTo(readResult.Buffer.End);
        return result;
    }

    private static async Task<byte[]?> TrySendAndReceiveAsync(PipeWriter writer, PipeReader reader, byte[] packet)
    {
        try
        {
            return await SendAndReceiveAsync(writer, reader, packet).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The decryptor detects wrong keys through checksum, counter or size errors and completes with an exception.
            return null;
        }
    }

    private OpenSourceClientNetworkEncryptionFactoryPlugIn CreatePlugInWithPrivateKeys()
    {
        var path = Path.Combine(this._directory, "keys.json");
        NetworkKeySetFileTests.WriteKeySet(NetworkKeySetFileTests.CreateValidKeySet(), path);
        Environment.SetEnvironmentVariable(OpenSourceClientNetworkEncryptionFactoryPlugIn.NetworkKeysFileEnvironmentVariable, path);
        return new OpenSourceClientNetworkEncryptionFactoryPlugIn();
    }
}
