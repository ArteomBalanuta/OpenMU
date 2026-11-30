// <copyright file="SimpleModulusKeyMaterial.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Network.SimpleModulus;

using System.Text.Json.Serialization;

/// <summary>
/// The complete simple modulus key material of one data direction, as it is stored in a network key set file.
/// </summary>
/// <remarks>
/// Each array has exactly four values. The encrypting side of the direction uses
/// <see cref="Modulus"/>, <see cref="Encrypt"/> and <see cref="Xor"/>; the decrypting side uses
/// <see cref="Modulus"/>, <see cref="Decrypt"/> and <see cref="Xor"/>.
/// </remarks>
public sealed class SimpleModulusKeyMaterial
{
    /// <summary>
    /// Gets or sets the four modulus keys.
    /// </summary>
    [JsonPropertyName("modulus")]
    public uint[] Modulus { get; set; } = [];

    /// <summary>
    /// Gets or sets the four encryption keys.
    /// </summary>
    [JsonPropertyName("encrypt")]
    public uint[] Encrypt { get; set; } = [];

    /// <summary>
    /// Gets or sets the four decryption keys.
    /// </summary>
    [JsonPropertyName("decrypt")]
    public uint[] Decrypt { get; set; } = [];

    /// <summary>
    /// Gets or sets the four xor keys.
    /// </summary>
    [JsonPropertyName("xor")]
    public uint[] Xor { get; set; } = [];
}
