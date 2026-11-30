// <copyright file="WebsiteCharacterServiceRequest.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.API;

/// <summary>A character service of a player at the website, like clearing the player kill status.</summary>
public class WebsiteCharacterServiceRequest
{
    /// <summary>Gets or sets the price in zen which the website charges for the service; <c>0</c> for none.</summary>
    public long ZenCost { get; set; }
}
