// <copyright file="WebsiteCharacterServiceResult.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.Operations.Website;

/// <summary>
/// The result of a character service of the website.
/// </summary>
/// <param name="Status">The status of the service.</param>
/// <param name="Character">The state of the character after the service; <c>null</c>, unless it's <see cref="WebsiteCharacterServiceStatus.Done"/>.</param>
public sealed record WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus Status, WebsiteCharacterState? Character);
