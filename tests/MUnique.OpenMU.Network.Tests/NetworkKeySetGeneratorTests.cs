// <copyright file="NetworkKeySetGeneratorTests.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.Tests;

using System.Buffers;
using System.Diagnostics;
using System.IO;
using System.IO.Pipelines;
using System.Text.Json;
using System.Threading;
using MUnique.OpenMU.Network.SimpleModulus;
using MUnique.OpenMU.Network.Xor;

/// <summary>
/// Tests for the <see cref="NetworkKeySetGenerator"/> and the <c>--write-key-set</c> command of the SimpleModulusKeyGenerator.
/// </summary>
[TestFixture]
public class NetworkKeySetGeneratorTests
{
    private const string TestClientVersion = "106.3";

    private static readonly byte[] C3Packet = Convert.FromBase64String("w7kxFgK8hYpGGLgdXe7ZpTZViB+r3sRI3YSqZs7/Mh5Vmh2mXqs+3dqkvURmXrL57ASs+FkJz/236Tl9ER67R+WZyMLRMkeLF6tEBiB/4X7SsXrKUznES8of73RxwMy76HZezJbvJ7m9IOGuxcjcNwe6q1+k8fOs1Hz3sULSGlbfiB6qIBXo4onADTNYFoYCQrdtthVsF/aDsvcZ93V36gaKzzyqMhby0sjV4+TAU7719W6LZWNAcnA=");

    private static readonly byte[] C1Packet = { 0xC1, 0x06, 0x11, 0x01, 0x02, 0x03 };

    private string _tempDirectory = string.Empty;

    /// <summary>
    /// Creates a temporary directory for the written files.
    /// </summary>
    [SetUp]
    public void SetUp()
    {
        this._tempDirectory = Path.Combine(Path.GetTempPath(), "openmu-keyset-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(this._tempDirectory);
    }

    /// <summary>
    /// Deletes the temporary directory.
    /// </summary>
    [TearDown]
    public void TearDown()
    {
        if (Directory.Exists(this._tempDirectory))
        {
            Directory.Delete(this._tempDirectory, true);
        }
    }

    /// <summary>
    /// Tests that a generated set has the expected format and that its xor32 key is neither all zero nor the default key.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task GeneratedSetHasValidShapeAndXor32Async()
    {
        var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);

        Assert.That(keySet.Format, Is.EqualTo(NetworkKeySet.CurrentFormat));
        Assert.That(keySet.ClientVersion, Is.EqualTo(TestClientVersion));
        Assert.That(keySet.Xor32, Has.Length.EqualTo(32));
        Assert.That(keySet.Xor32, Has.All.InRange(0, 255));
        Assert.That(keySet.Xor32, Has.Some.Not.EqualTo(0));
        Assert.That(keySet.Xor32, Is.Not.EqualTo(DefaultKeys.Xor32Key.Select(b => (int)b).ToArray()));
        foreach (var material in new[] { keySet.ClientToServer, keySet.ServerToClient })
        {
            Assert.That(material.Modulus, Has.Length.EqualTo(4));
            Assert.That(material.Encrypt, Has.Length.EqualTo(4));
            Assert.That(material.Decrypt, Has.Length.EqualTo(4));
            Assert.That(material.Xor, Has.Length.EqualTo(4));
        }

        Assert.That(ToEncryptionKeys(keySet.ClientToServer).GetEncryptionKeys(), Is.Not.EqualTo(PipelinedSimpleModulusEncryptor.DefaultClientKey.GetEncryptionKeys()));
        Assert.That(ToEncryptionKeys(keySet.ServerToClient).GetEncryptionKeys(), Is.Not.EqualTo(PipelinedSimpleModulusEncryptor.DefaultServerKey.GetEncryptionKeys()));
    }

    /// <summary>
    /// Tests that the client-to-server direction of a generated set, including the xor32 key, passes an encrypt/decrypt round trip.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task ClientToServerRoundTripAsync()
    {
        var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);
        var xor32 = keySet.Xor32.Select(v => (byte)v).ToArray();

        foreach (var packet in new[] { C3Packet, C1Packet })
        {
            var pipe = new Pipe();
            var encryptor = new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(pipe.Writer, ToEncryptionKeys(keySet.ClientToServer)).Writer, xor32);
            var decryptor = new PipelinedXor32Decryptor(new PipelinedSimpleModulusDecryptor(pipe.Reader, ToDecryptionKeys(keySet.ClientToServer)).Reader, xor32);
            var result = await EncryptDecryptAsync(encryptor.Writer, decryptor.Reader, packet).ConfigureAwait(false);
            Assert.That(result, Is.EqualTo(packet));
        }
    }

    /// <summary>
    /// Tests that the server-to-client direction of a generated set passes an encrypt/decrypt round trip.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task ServerToClientRoundTripAsync()
    {
        var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);

        var pipe = new Pipe();
        var encryptor = new PipelinedSimpleModulusEncryptor(pipe.Writer, ToEncryptionKeys(keySet.ServerToClient));
        var decryptor = new PipelinedSimpleModulusDecryptor(pipe.Reader, ToDecryptionKeys(keySet.ServerToClient));
        var result = await EncryptDecryptAsync(encryptor.Writer, decryptor.Reader, C3Packet).ConfigureAwait(false);
        Assert.That(result, Is.EqualTo(C3Packet));
    }

    /// <summary>
    /// Tests that the keys of generated sets work for any data, not only for one sample packet:
    /// every key position fulfills the 32-bit arithmetic constraints of the encryptor and decryptor,
    /// and random packets, including ones with maximal values, pass a round trip in both directions.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task GeneratedKeysWorkForAnyDataAsync()
    {
        var random = new Random(4711);
        for (int set = 0; set < 3; set++)
        {
            var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);
            var xor32 = keySet.Xor32.Select(v => (byte)v).ToArray();
            foreach (var material in new[] { keySet.ClientToServer, keySet.ServerToClient })
            {
                for (int i = 0; i < 4; i++)
                {
                    Assert.That(material.Modulus[i], Is.InRange(0x10000u, 0x40000u));
                    Assert.That(material.Xor[i], Is.LessThanOrEqualTo(0xFFFFu));
                    Assert.That((ulong)material.Encrypt[i] * 0xFFFF, Is.LessThanOrEqualTo((ulong)uint.MaxValue));
                    Assert.That((ulong)material.Decrypt[i] * (material.Modulus[i] - 1), Is.LessThanOrEqualTo((ulong)uint.MaxValue));
                    Assert.That(((ulong)material.Encrypt[i] * material.Decrypt[i]) % material.Modulus[i], Is.EqualTo(1UL));
                }
            }

            for (int p = 0; p < 20; p++)
            {
                // The encrypted packet (content plus the counter byte) must still fit into a C3 packet with a one byte length: ((185 - 2 + 1) / 8 * 11) + 2 = 255.
                var packet = new byte[random.Next(3, 186)];
                if (p % 4 == 0)
                {
                    Array.Fill(packet, (byte)0xFF);
                }
                else
                {
                    random.NextBytes(packet);
                }

                packet[0] = 0xC3;
                packet[1] = (byte)packet.Length;

                var clientPipe = new Pipe();
                var clientEncryptor = new PipelinedXor32Encryptor(new PipelinedSimpleModulusEncryptor(clientPipe.Writer, ToEncryptionKeys(keySet.ClientToServer)).Writer, xor32);
                var serverDecryptor = new PipelinedXor32Decryptor(new PipelinedSimpleModulusDecryptor(clientPipe.Reader, ToDecryptionKeys(keySet.ClientToServer)).Reader, xor32);
                Assert.That(await EncryptDecryptAsync(clientEncryptor.Writer, serverDecryptor.Reader, packet).ConfigureAwait(false), Is.EqualTo(packet));

                var serverPipe = new Pipe();
                var serverEncryptor = new PipelinedSimpleModulusEncryptor(serverPipe.Writer, ToEncryptionKeys(keySet.ServerToClient));
                var clientDecryptor = new PipelinedSimpleModulusDecryptor(serverPipe.Reader, ToDecryptionKeys(keySet.ServerToClient));
                Assert.That(await EncryptDecryptAsync(serverEncryptor.Writer, clientDecryptor.Reader, packet).ConfigureAwait(false), Is.EqualTo(packet));
            }
        }
    }

    /// <summary>
    /// Tests that two generated sets differ in every key.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task TwoGeneratedSetsDifferAsync()
    {
        var first = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);
        var second = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);

        Assert.That(second.Xor32, Is.Not.EqualTo(first.Xor32));
        Assert.That(ToEncryptionKeys(second.ClientToServer).GetEncryptionKeys(), Is.Not.EqualTo(ToEncryptionKeys(first.ClientToServer).GetEncryptionKeys()));
        Assert.That(ToEncryptionKeys(second.ServerToClient).GetEncryptionKeys(), Is.Not.EqualTo(ToEncryptionKeys(first.ServerToClient).GetEncryptionKeys()));
        Assert.That(ToEncryptionKeys(first.ServerToClient).GetEncryptionKeys(), Is.Not.EqualTo(ToEncryptionKeys(first.ClientToServer).GetEncryptionKeys()));
    }

    /// <summary>
    /// Tests that a set serialized with the default options is deserialized to equal values.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task SerializeAndDeserializeKeepsValuesAsync()
    {
        var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);

        foreach (var json in new[] { JsonSerializer.Serialize(keySet), Encoding.UTF8.GetString(NetworkKeySetGenerator.SerializeToFileContent(keySet)) })
        {
            var deserialized = JsonSerializer.Deserialize<NetworkKeySet>(json);
            Assert.That(deserialized, Is.Not.Null);
            AssertEqual(deserialized!, keySet);
            AssertMatchesSchema(json);
        }
    }

    /// <summary>
    /// Tests that the file content is UTF-8 without a byte order mark and indented.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task FileContentIsIndentedUtf8WithoutBomAsync()
    {
        var keySet = await NetworkKeySetGenerator.GenerateAsync(TestClientVersion).ConfigureAwait(false);
        var content = NetworkKeySetGenerator.SerializeToFileContent(keySet);

        Assert.That(content[0], Is.EqualTo((byte)'{'));
        Assert.That(Encoding.UTF8.GetString(content), Does.Contain("\n  \"format\": 1"));
    }

    /// <summary>
    /// Tests that <see cref="NetworkKeySetGenerator.TryWriteNewKeySetFileAsync"/> writes a new file,
    /// keeps an existing one without overwrite and replaces it with overwrite.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task TryWriteNewKeySetFileRespectsOverwriteAsync()
    {
        var path = Path.Combine(this._tempDirectory, "network-keys.json");

        Assert.That(await NetworkKeySetGenerator.TryWriteNewKeySetFileAsync(path, TestClientVersion, false).ConfigureAwait(false), Is.True);
        var firstContent = await File.ReadAllBytesAsync(path).ConfigureAwait(false);
        AssertMatchesSchema(Encoding.UTF8.GetString(firstContent));

        Assert.That(await NetworkKeySetGenerator.TryWriteNewKeySetFileAsync(path, TestClientVersion, false).ConfigureAwait(false), Is.False);
        Assert.That(await File.ReadAllBytesAsync(path).ConfigureAwait(false), Is.EqualTo(firstContent));

        Assert.That(await NetworkKeySetGenerator.TryWriteNewKeySetFileAsync(path, TestClientVersion, true).ConfigureAwait(false), Is.True);
        Assert.That(await File.ReadAllBytesAsync(path).ConfigureAwait(false), Is.Not.EqualTo(firstContent));
    }

    /// <summary>
    /// Tests the <c>--write-key-set</c> command of the SimpleModulusKeyGenerator:
    /// it writes the file and exits with 0, exits with 2 without writing when the file exists and <c>--force</c> is missing,
    /// overwrites it with <c>--force</c>, never waits for console input and prints no key value.
    /// </summary>
    /// <returns>The async task.</returns>
    [Test]
    public async Task WriteKeySetCommandAsync()
    {
        var path = Path.Combine(this._tempDirectory, "network-keys.json");

        var (exitCode, output) = await RunKeyGeneratorAsync("--write-key-set", path, "--client-version", "1.2.3").ConfigureAwait(false);
        Assert.That(exitCode, Is.EqualTo(0), output);
        var content = await File.ReadAllTextAsync(path).ConfigureAwait(false);
        var keySet = JsonSerializer.Deserialize<NetworkKeySet>(content)!;
        Assert.That(keySet.ClientVersion, Is.EqualTo("1.2.3"));
        AssertMatchesSchema(content);
        AssertContainsNoKeyValue(output, keySet);

        (exitCode, output) = await RunKeyGeneratorAsync("--write-key-set", path).ConfigureAwait(false);
        Assert.That(exitCode, Is.EqualTo(2), output);
        Assert.That(await File.ReadAllTextAsync(path).ConfigureAwait(false), Is.EqualTo(content));

        (exitCode, output) = await RunKeyGeneratorAsync("--write-key-set", path, "--force").ConfigureAwait(false);
        Assert.That(exitCode, Is.EqualTo(0), output);
        var newContent = await File.ReadAllTextAsync(path).ConfigureAwait(false);
        Assert.That(newContent, Is.Not.EqualTo(content));
        var newKeySet = JsonSerializer.Deserialize<NetworkKeySet>(newContent)!;
        Assert.That(newKeySet.ClientVersion, Is.EqualTo(TestClientVersion));
        AssertContainsNoKeyValue(output, newKeySet);

        var missingDirectoryPath = Path.Combine(this._tempDirectory, "missing", "network-keys.json");
        (exitCode, output) = await RunKeyGeneratorAsync("--write-key-set", missingDirectoryPath).ConfigureAwait(false);
        Assert.That(exitCode, Is.EqualTo(1), output);

        (exitCode, output) = await RunKeyGeneratorAsync("--write-key-set").ConfigureAwait(false);
        Assert.That(exitCode, Is.EqualTo(1), output);
    }

    private static SimpleModulusKeys ToEncryptionKeys(SimpleModulusKeyMaterial material)
    {
        return SimpleModulusKeys.CreateEncryptionKeys(material.Modulus.Concat(material.Encrypt).Concat(material.Xor).ToArray());
    }

    private static SimpleModulusKeys ToDecryptionKeys(SimpleModulusKeyMaterial material)
    {
        return SimpleModulusKeys.CreateDecryptionKeys(material.Modulus.Concat(material.Decrypt).Concat(material.Xor).ToArray());
    }

    private static async Task<byte[]> EncryptDecryptAsync(PipeWriter encryptor, PipeReader decryptor, byte[] packet)
    {
        encryptor.Write(packet);
        await encryptor.FlushAsync().ConfigureAwait(false);
        var readResult = await decryptor.ReadAsync().ConfigureAwait(false);
        return readResult.Buffer.ToArray();
    }

    private static void AssertEqual(NetworkKeySet actual, NetworkKeySet expected)
    {
        Assert.That(actual.Format, Is.EqualTo(expected.Format));
        Assert.That(actual.ClientVersion, Is.EqualTo(expected.ClientVersion));
        Assert.That(actual.Xor32, Is.EqualTo(expected.Xor32));
        AssertEqual(actual.ClientToServer, expected.ClientToServer);
        AssertEqual(actual.ServerToClient, expected.ServerToClient);
    }

    private static void AssertEqual(SimpleModulusKeyMaterial actual, SimpleModulusKeyMaterial expected)
    {
        Assert.That(actual.Modulus, Is.EqualTo(expected.Modulus));
        Assert.That(actual.Encrypt, Is.EqualTo(expected.Encrypt));
        Assert.That(actual.Decrypt, Is.EqualTo(expected.Decrypt));
        Assert.That(actual.Xor, Is.EqualTo(expected.Xor));
    }

    /// <summary>
    /// Checks the json against the rules of <c>deploy/production/network-keys.schema.json</c>:
    /// property names, required properties, array lengths and value ranges.
    /// </summary>
    private static void AssertMatchesSchema(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.That(root.ValueKind, Is.EqualTo(JsonValueKind.Object));
        Assert.That(root.EnumerateObject().Select(p => p.Name), Is.EquivalentTo(new[] { "format", "clientVersion", "clientToServer", "serverToClient", "xor32" }));
        Assert.That(root.GetProperty("format").GetInt32(), Is.EqualTo(1));
        Assert.That(root.GetProperty("clientVersion").ValueKind, Is.EqualTo(JsonValueKind.String));
        AssertIntegerArray(root.GetProperty("xor32"), 32, 255);
        foreach (var direction in new[] { "clientToServer", "serverToClient" })
        {
            var material = root.GetProperty(direction);
            Assert.That(material.ValueKind, Is.EqualTo(JsonValueKind.Object));
            Assert.That(material.EnumerateObject().Select(p => p.Name), Is.EquivalentTo(new[] { "modulus", "encrypt", "decrypt", "xor" }));
            foreach (var property in material.EnumerateObject())
            {
                AssertIntegerArray(property.Value, 4, uint.MaxValue);
            }
        }
    }

    private static void AssertIntegerArray(JsonElement element, int length, long maximum)
    {
        Assert.That(element.ValueKind, Is.EqualTo(JsonValueKind.Array));
        Assert.That(element.GetArrayLength(), Is.EqualTo(length));
        foreach (var item in element.EnumerateArray())
        {
            Assert.That(item.TryGetInt64(out var value), Is.True);
            Assert.That(value, Is.InRange(0, maximum));
        }
    }

    private static void AssertContainsNoKeyValue(string output, NetworkKeySet keySet)
    {
        var significantValues = new[] { keySet.ClientToServer, keySet.ServerToClient }
            .SelectMany(m => m.Modulus.Concat(m.Encrypt).Concat(m.Decrypt).Concat(m.Xor))
            .Where(v => v >= 1000)
            .Select(v => v.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var value in significantValues)
        {
            Assert.That(output, Does.Not.Contain(value));
        }

        Assert.That(output, Does.Not.Contain(string.Join(", ", keySet.Xor32)));
        Assert.That(output, Does.Not.Contain(string.Join(",", keySet.Xor32)));
    }

    private static string FindKeyGeneratorAssembly()
    {
        const string assemblyName = "MUnique.OpenMU.SimpleModulusKeyGenerator.dll";
        var configuration = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)).Name;
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            var candidate = Path.Combine(directory.FullName, "src", "SimpleModulusKeyGenerator", "bin", configuration, assemblyName);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        Assert.Fail($"{assemblyName} ({configuration}) was not found. Build the solution before running this test.");
        return string.Empty;
    }

    private static async Task<(int ExitCode, string Output)> RunKeyGeneratorAsync(params string[] arguments)
    {
        var startInfo = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host ? host : "dotnet")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        startInfo.ArgumentList.Add(FindKeyGeneratorAssembly());
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)!;

        // The command must never wait for console input, so the input is closed right away.
        process.StandardInput.Close();
        var outputTask = process.StandardOutput.ReadToEndAsync();
        var errorTask = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            process.Kill(true);
            Assert.Fail("The key generator did not exit in time.");
        }

        var output = await outputTask.ConfigureAwait(false) + await errorTask.ConfigureAwait(false);
        return (process.ExitCode, output);
    }
}
