// <copyright file="NetworkKeySet.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.SimpleModulus;

using System.Text.Json.Serialization;

/// <summary>
/// A private set of network encryption keys for the game server connection of one client version,
/// as it is stored in a network key set file (JSON).
/// </summary>
/// <remarks>
/// The file is serialized with the default <see cref="System.Text.Json.JsonSerializer"/> options;
/// the property names are fixed by the attributes. The server decrypts with
/// <see cref="ClientToServer"/> and <see cref="Xor32"/> and encrypts with <see cref="ServerToClient"/>;
/// the client does the opposite.
/// </remarks>
public sealed class NetworkKeySet
{
    /// <summary>
    /// The only supported value of <see cref="Format"/>.
    /// </summary>
    public const int CurrentFormat = 1;

    /// <summary>
    /// Gets or sets the format version of the file. Must be <see cref="CurrentFormat"/>.
    /// </summary>
    [JsonPropertyName("format")]
    public int Format { get; set; } = CurrentFormat;

    /// <summary>
    /// Gets or sets the client version the keys are meant for, e.g. <c>106.3</c>. Informational.
    /// </summary>
    [JsonPropertyName("clientVersion")]
    public string ClientVersion { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the simple modulus keys of the data which the client sends to the server.
    /// </summary>
    [JsonPropertyName("clientToServer")]
    public SimpleModulusKeyMaterial ClientToServer { get; set; } = new();

    /// <summary>
    /// Gets or sets the simple modulus keys of the data which the server sends to the client.
    /// </summary>
    [JsonPropertyName("serverToClient")]
    public SimpleModulusKeyMaterial ServerToClient { get; set; } = new();

    /// <summary>
    /// Gets or sets the 32 byte values (0 to 255) of the xor32 key, which is applied to the data which the client sends.
    /// </summary>
    [JsonPropertyName("xor32")]
    public int[] Xor32 { get; set; } = [];
}
