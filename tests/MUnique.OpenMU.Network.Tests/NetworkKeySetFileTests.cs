// <copyright file="NetworkKeySetFileTests.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.Tests;

using System.IO;
using System.Text.Json;
using MUnique.OpenMU.Network.SimpleModulus;

/// <summary>
/// Tests for <see cref="NetworkKeySetFile"/>.
/// </summary>
[TestFixture]
public class NetworkKeySetFileTests
{
    /// <summary>
    /// A key value which doesn't occur in the valid test key set; used to break a key set.
    /// </summary>
    private const uint TamperedKeyValue = 54321;

    private string _directory = string.Empty;

    /// <summary>
    /// Creates a valid key set which differs from the default keys.
    /// It uses the default key pairs, but swapped between the directions, and a different xor32 key.
    /// </summary>
    /// <returns>The valid key set.</returns>
    internal static NetworkKeySet CreateValidKeySet()
    {
        return new NetworkKeySet
        {
            Format = NetworkKeySet.CurrentFormat,
            ClientVersion = "106.3",
            ClientToServer = new SimpleModulusKeyMaterial
            {
                Modulus = [73326, 109989, 98843, 171058],
                Encrypt = [13169, 19036, 35482, 29587],
                Decrypt = [18035, 30340, 24701, 11141],
                Xor = [62004, 64409, 35374, 64599],
            },
            ServerToClient = new SimpleModulusKeyMaterial
            {
                Modulus = [128079, 164742, 70235, 106898],
                Encrypt = [23489, 11911, 19816, 13647],
                Decrypt = [31544, 2047, 57011, 10183],
                Xor = [48413, 46165, 15171, 37433],
            },
            Xor32 = Enumerable.Range(0, 32).Select(i => ((i * 7) + 3) & 0xFF).ToArray(),
        };
    }

    /// <summary>
    /// Writes the key set into a JSON file with the default serializer options.
    /// </summary>
    /// <param name="keySet">The key set.</param>
    /// <param name="path">The path of the file.</param>
    internal static void WriteKeySet(NetworkKeySet keySet, string path)
    {
        File.WriteAllText(path, JsonSerializer.Serialize(keySet));
    }

    /// <summary>
    /// Creates a temporary directory for the test files.
    /// </summary>
    [SetUp]
    public void SetUp()
    {
        this._directory = Directory.CreateTempSubdirectory("openmu-keyset-").FullName;
    }

    /// <summary>
    /// Deletes the temporary directory.
    /// </summary>
    [TearDown]
    public void TearDown()
    {
        Directory.Delete(this._directory, true);
    }

    /// <summary>
    /// Tests that a valid file is loaded with all of its values.
    /// </summary>
    [Test]
    public void LoadsValidFile()
    {
        var expected = CreateValidKeySet();
        var path = this.Write(expected);

        var keySet = NetworkKeySetFile.Load(path);

        Assert.That(keySet.Format, Is.EqualTo(NetworkKeySet.CurrentFormat));
        Assert.That(keySet.ClientVersion, Is.EqualTo("106.3"));
        Assert.That(keySet.ClientToServer.Modulus, Is.EqualTo(expected.ClientToServer.Modulus));
        Assert.That(keySet.ClientToServer.Decrypt, Is.EqualTo(expected.ClientToServer.Decrypt));
        Assert.That(keySet.ServerToClient.Encrypt, Is.EqualTo(expected.ServerToClient.Encrypt));
        Assert.That(keySet.ServerToClient.Xor, Is.EqualTo(expected.ServerToClient.Xor));
        Assert.That(keySet.Xor32, Is.EqualTo(expected.Xor32));
    }

    /// <summary>
    /// Tests that the helpers put the values of the right direction into the keys of each side.
    /// </summary>
    [Test]
    public void HelpersSelectTheKeysOfEachSide()
    {
        var keySet = CreateValidKeySet();

        Assert.That(NetworkKeySetFile.GetServerDecryptionKeys(keySet).GetDecryptionKeys(), Is.EqualTo(new uint[] { 73326, 109989, 98843, 171058, 18035, 30340, 24701, 11141, 62004, 64409, 35374, 64599 }));
        Assert.That(NetworkKeySetFile.GetClientEncryptionKeys(keySet).GetEncryptionKeys(), Is.EqualTo(new uint[] { 73326, 109989, 98843, 171058, 13169, 19036, 35482, 29587, 62004, 64409, 35374, 64599 }));
        Assert.That(NetworkKeySetFile.GetServerEncryptionKeys(keySet).GetEncryptionKeys(), Is.EqualTo(new uint[] { 128079, 164742, 70235, 106898, 23489, 11911, 19816, 13647, 48413, 46165, 15171, 37433 }));
        Assert.That(NetworkKeySetFile.GetClientDecryptionKeys(keySet).GetDecryptionKeys(), Is.EqualTo(new uint[] { 128079, 164742, 70235, 106898, 31544, 2047, 57011, 10183, 48413, 46165, 15171, 37433 }));
        Assert.That(NetworkKeySetFile.GetXor32Key(keySet), Is.EqualTo(keySet.Xor32.Select(v => (byte)v).ToArray()));
    }

    /// <summary>
    /// Tests that a wrong format is rejected.
    /// </summary>
    [Test]
    public void RejectsWrongFormat()
    {
        var keySet = CreateValidKeySet();
        keySet.Format = NetworkKeySet.CurrentFormat + 1;
        this.AssertRejected(keySet, "format");
    }

    /// <summary>
    /// Tests that an array of the simple modulus key material with a wrong length is rejected.
    /// </summary>
    /// <param name="arrayName">The name of the modified array.</param>
    [TestCase("clientToServer.modulus")]
    [TestCase("clientToServer.encrypt")]
    [TestCase("clientToServer.decrypt")]
    [TestCase("clientToServer.xor")]
    [TestCase("serverToClient.modulus")]
    [TestCase("serverToClient.encrypt")]
    [TestCase("serverToClient.decrypt")]
    [TestCase("serverToClient.xor")]
    public void RejectsWrongKeyArrayLength(string arrayName)
    {
        var keySet = CreateValidKeySet();
        var material = arrayName.StartsWith("clientToServer", StringComparison.Ordinal) ? keySet.ClientToServer : keySet.ServerToClient;
        switch (arrayName.Split('.')[1])
        {
            case "modulus":
                material.Modulus = material.Modulus.Take(3).ToArray();
                break;
            case "encrypt":
                material.Encrypt = [.. material.Encrypt, TamperedKeyValue];
                break;
            case "decrypt":
                material.Decrypt = [];
                break;
            default:
                material.Xor = material.Xor.Take(3).ToArray();
                break;
        }

        this.AssertRejected(keySet, arrayName);
    }

    /// <summary>
    /// Tests that a xor32 key with a wrong length is rejected.
    /// </summary>
    /// <param name="length">The length of the xor32 key.</param>
    [TestCase(0)]
    [TestCase(31)]
    [TestCase(33)]
    public void RejectsWrongXor32Length(int length)
    {
        var keySet = CreateValidKeySet();
        keySet.Xor32 = Enumerable.Range(0, length).ToArray();
        this.AssertRejected(keySet, "xor32");
    }

    /// <summary>
    /// Tests that a xor32 value outside of 0 to 255 is rejected.
    /// </summary>
    /// <param name="value">The invalid value.</param>
    [TestCase(-1)]
    [TestCase(256)]
    [TestCase(54321)]
    public void RejectsXor32ValueOutOfRange(int value)
    {
        var keySet = CreateValidKeySet();
        keySet.Xor32[5] = value;
        var exception = this.AssertRejected(keySet, "xor32");
        Assert.That(exception.Message.Replace(this._directory, string.Empty, StringComparison.Ordinal), Does.Not.Contain(value.ToString(System.Globalization.CultureInfo.InvariantCulture)));
    }

    /// <summary>
    /// Tests that a key set is rejected when a direction fails the encrypt/decrypt round trip.
    /// </summary>
    /// <param name="clientToServer">If set to <c>true</c>, the client to server direction is broken; otherwise, the server to client direction.</param>
    [TestCase(true)]
    [TestCase(false)]
    public void RejectsKeySetFailingTheRoundTrip(bool clientToServer)
    {
        var keySet = CreateValidKeySet();
        var material = clientToServer ? keySet.ClientToServer : keySet.ServerToClient;
        material.Decrypt[0] = TamperedKeyValue;
        this.AssertRejected(keySet, clientToServer ? "clientToServer" : "serverToClient");
    }

    /// <summary>
    /// Tests that a key set with a zero modulus is rejected.
    /// </summary>
    [Test]
    public void RejectsZeroModulus()
    {
        var keySet = CreateValidKeySet();
        keySet.ServerToClient.Modulus[2] = 0;
        this.AssertRejected(keySet, "serverToClient.modulus");
    }

    /// <summary>
    /// Tests that a missing key material is rejected.
    /// </summary>
    [Test]
    public void RejectsMissingKeyMaterial()
    {
        var path = Path.Combine(this._directory, "keys.json");
        File.WriteAllText(path, """{"format":1,"clientVersion":"106.3","clientToServer":null,"serverToClient":null,"xor32":[]}""");
        var exception = Assert.Throws<InvalidDataException>(() => NetworkKeySetFile.Load(path));
        Assert.That(exception!.Message, Does.Contain("clientToServer"));
    }

    /// <summary>
    /// Tests that a file which isn't JSON is rejected.
    /// </summary>
    [Test]
    public void RejectsInvalidJson()
    {
        var path = Path.Combine(this._directory, "keys.json");
        File.WriteAllText(path, "{ \"format\": 1, \"xor32\": [ 1, 2,");
        var exception = Assert.Throws<InvalidDataException>(() => NetworkKeySetFile.Load(path));
        Assert.That(exception!.Message, Does.Contain(path));
    }

    /// <summary>
    /// Tests that a key value outside of the range of an unsigned 32 bit integer is rejected without naming the value.
    /// </summary>
    [Test]
    public void RejectsKeyValueOutOfRangeWithoutNamingIt()
    {
        var path = Path.Combine(this._directory, "keys.json");
        var json = JsonSerializer.Serialize(CreateValidKeySet()).Replace("73326", "-7332654321", StringComparison.Ordinal);
        File.WriteAllText(path, json);
        var exception = Assert.Throws<InvalidDataException>(() => NetworkKeySetFile.Load(path));
        Assert.That(exception!.Message.Replace(path, string.Empty, StringComparison.Ordinal), Does.Not.Contain("7332654321"));
        Assert.That(exception.InnerException, Is.Null);
    }

    /// <summary>
    /// Tests that a missing file is rejected.
    /// </summary>
    [Test]
    public void RejectsMissingFile()
    {
        var path = Path.Combine(this._directory, "missing.json");
        var exception = Assert.Throws<InvalidDataException>(() => NetworkKeySetFile.Load(path));
        Assert.That(exception!.Message, Does.Contain(path));
    }

    private static void AssertNoKeyValueIn(string message, NetworkKeySet keySet)
    {
        var keyValues = new[] { keySet.ClientToServer, keySet.ServerToClient }
            .SelectMany(m => m.Modulus.Concat(m.Encrypt).Concat(m.Decrypt).Concat(m.Xor))
            .Where(v => v >= 100) // small numbers (e.g. the expected array length) are part of the check descriptions
            .Select(v => v.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .Append(TamperedKeyValue.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var value in keyValues)
        {
            Assert.That(message, Does.Not.Contain(value), "The message must not contain a key value.");
        }
    }

    private string Write(NetworkKeySet keySet)
    {
        var path = Path.Combine(this._directory, "keys.json");
        WriteKeySet(keySet, path);
        return path;
    }

    private InvalidDataException AssertRejected(NetworkKeySet keySet, string expectedCheck)
    {
        var path = this.Write(keySet);
        var exception = Assert.Throws<InvalidDataException>(() => NetworkKeySetFile.Load(path))!;
        Assert.That(exception.Message, Does.Contain(path));
        Assert.That(exception.Message, Does.Contain(expectedCheck));
        Assert.That(exception.InnerException, Is.Null);
        AssertNoKeyValueIn(exception.Message.Replace(path, string.Empty, StringComparison.Ordinal), keySet);
        return exception;
    }
}
