// <copyright file="WebsiteAddStatsRequest.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.API;

/// <summary>The level up points which a player adds to the stats of a character at the website.</summary>
public sealed class WebsiteAddStatsRequest : WebsiteCharacterServiceRequest
{
    /// <summary>Gets or sets the points to add to strength.</summary>
    public int Strength { get; set; }

    /// <summary>Gets or sets the points to add to agility.</summary>
    public int Agility { get; set; }

    /// <summary>Gets or sets the points to add to vitality.</summary>
    public int Vitality { get; set; }

    /// <summary>Gets or sets the points to add to energy.</summary>
    public int Energy { get; set; }

    /// <summary>Gets or sets the points to add to command; only for classes which have command.</summary>
    public int Command { get; set; }
}
