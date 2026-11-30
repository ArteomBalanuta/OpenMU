// <copyright file="WebsiteCharacterServicesController.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.API;

using System.Threading;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using MUnique.OpenMU.Web.AdminPanel.Auth;
using MUnique.OpenMU.Web.AdminPanel.Operations.Website;

/// <summary>
/// The character services of the website API, with which players change their own offline characters:
/// add stat points, reset the stats, clear the player kill status and move a stuck character to a safe zone.
/// </summary>
/// <remarks>
/// Like the rest of the website API, it needs an API key with the <see cref="MUnique.OpenMU.Persistence.AdminAuth.AdminRoles.WebManager"/>
/// role and the function <c>website_character_services</c>. The login name is the one of the account which is logged in
/// at the website (see <c>POST api/website/login</c>); the website must only pass the login name of its own session.
/// Each answer is <c>200</c> with the new state of the character when the service is done; <c>404</c> when the account or
/// the character isn't found; <c>409</c> with the <c>status</c> why the service can't be done, e.g. <c>AccountOnline</c>,
/// <c>NotEnoughMoney</c> or <c>NotEnoughLevelUpPoints</c>; <c>503</c> when a game server can't be asked about offline leveling;
/// and <c>400</c> for an invalid request.
/// </remarks>
/// <param name="operations">The character service operations.</param>
[ApiController]
[Route("api/website/accounts/{loginName}/characters/{characterName}")]
[Authorize(Policy = AdminPolicies.ApiKeyWebManager)]
public sealed class WebsiteCharacterServicesController(WebsiteCharacterServiceOperations operations) : ControllerBase
{
    /// <summary>Adds level up points to the stats of an offline character.</summary>
    /// <param name="loginName">The login name of the account.</param>
    /// <param name="characterName">The name of the character.</param>
    /// <param name="request">The points per stat and the price.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result.</returns>
    [HttpPost("add-stats")]
    public async Task<IActionResult> AddStatsAsync(string loginName, string characterName, [FromBody] WebsiteAddStatsRequest request, CancellationToken cancellationToken)
        => this.ToResult(await operations.AddStatsAsync(loginName, characterName, request.Strength, request.Agility, request.Vitality, request.Energy, request.Command, request.ZenCost, cancellationToken).ConfigureAwait(false));

    /// <summary>Resets the stats of an offline character without equipped items and returns the points as level up points.</summary>
    /// <param name="loginName">The login name of the account.</param>
    /// <param name="characterName">The name of the character.</param>
    /// <param name="request">The price.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result.</returns>
    [HttpPost("reset-stats")]
    public async Task<IActionResult> ResetStatsAsync(string loginName, string characterName, [FromBody] WebsiteCharacterServiceRequest request, CancellationToken cancellationToken)
        => this.ToResult(await operations.ResetStatsAsync(loginName, characterName, request.ZenCost, cancellationToken).ConfigureAwait(false));

    /// <summary>Clears the player kill status of an offline character.</summary>
    /// <param name="loginName">The login name of the account.</param>
    /// <param name="characterName">The name of the character.</param>
    /// <param name="request">The price.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result.</returns>
    [HttpPost("clear-pk")]
    public async Task<IActionResult> ClearPlayerKillsAsync(string loginName, string characterName, [FromBody] WebsiteCharacterServiceRequest request, CancellationToken cancellationToken)
        => this.ToResult(await operations.ClearPlayerKillsAsync(loginName, characterName, request.ZenCost, cancellationToken).ConfigureAwait(false));

    /// <summary>Moves an offline character to the spawn gate of its safe zone.</summary>
    /// <param name="loginName">The login name of the account.</param>
    /// <param name="characterName">The name of the character.</param>
    /// <param name="request">The price.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result.</returns>
    [HttpPost("unstick")]
    public async Task<IActionResult> UnstickAsync(string loginName, string characterName, [FromBody] WebsiteCharacterServiceRequest request, CancellationToken cancellationToken)
        => this.ToResult(await operations.UnstickAsync(loginName, characterName, request.ZenCost, cancellationToken).ConfigureAwait(false));

    private IActionResult ToResult(WebsiteCharacterServiceResult result)
        => result.Status switch
        {
            WebsiteCharacterServiceStatus.Done => this.Ok(result.Character),
            WebsiteCharacterServiceStatus.CharacterNotFound => this.NotFound(new { status = result.Status.ToString() }),
            WebsiteCharacterServiceStatus.GameServerUnavailable => this.StatusCode(StatusCodes.Status503ServiceUnavailable, new { status = result.Status.ToString() }),
            _ => this.Conflict(new { status = result.Status.ToString() }),
        };
}
