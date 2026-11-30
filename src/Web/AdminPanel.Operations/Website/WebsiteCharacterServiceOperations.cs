// <copyright file="WebsiteCharacterServiceOperations.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.Operations.Website;

using System.Security.Cryptography;
using System.Threading;
using Microsoft.Extensions.Logging;
using MUnique.OpenMU.AttributeSystem;
using MUnique.OpenMU.DataModel;
using MUnique.OpenMU.DataModel.Configuration;
using MUnique.OpenMU.DataModel.Entities;
using MUnique.OpenMU.GameLogic;
using MUnique.OpenMU.GameLogic.Attributes;
using MUnique.OpenMU.GameLogic.PlayerActions;
using MUnique.OpenMU.Interfaces;
using MUnique.OpenMU.Persistence;
using MUnique.OpenMU.Persistence.AdminAuth;
using MUnique.OpenMU.Web.AdminPanel.API;
using MUnique.OpenMU.Web.AdminPanel.Auth;

/// <summary>
/// The character services of the website API, which players use for their own offline characters:
/// adding stat points, resetting the stats, clearing the player kill status and moving a stuck character to a safe zone.
/// </summary>
/// <remarks>
/// The website logs the player in with <see cref="WebsiteOperations.LoginAsync"/> and keeps the login in its session; it
/// passes the login name of that session, so the services don't need the password. Each service needs the
/// <see cref="WebsitePermissions.CharacterServices"/> function in the allowlist of the key and is audited with its name.
/// The account is reserved at the login server while the character is changed, so the player can't enter the game in the
/// meantime, and the services refuse while a character of the account is offline leveling. The prices are the ones of the
/// website; the server only checks that the character can pay them. The rules of the game apply as in the game:
/// the stats are added like with the stat buttons of the client, reset like with the reset fruits, the player kill status
/// is cleared like with the <c>/pkclear</c> command and a stuck character is moved to the spawn gate like after its death.
/// </remarks>
/// <param name="servers">The server provider, to ask the game servers about offline leveling.</param>
/// <param name="persistence">The persistence context provider.</param>
/// <param name="configurations">The configuration data source.</param>
/// <param name="loginServer">The login server, which reserves the offline account during the change.</param>
/// <param name="logger">The logger.</param>
/// <param name="executor">The authorization and audit service.</param>
public sealed class WebsiteCharacterServiceOperations(
    IServerProvider servers,
    IPersistenceContextProvider persistence,
    IDataSource<GameConfiguration> configurations,
    ILoginServer loginServer,
    ILogger<WebsiteCharacterServiceOperations> logger,
    AdminOperationExecutor executor)
{
    /// <summary>
    /// The longest time a service may take, well below the five minutes of the account reservation.
    /// </summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The stats which a player can add points to, in the order of the request.
    /// </summary>
    private static readonly AttributeDefinition[] IncreasableStats =
    [
        Stats.BaseStrength,
        Stats.BaseAgility,
        Stats.BaseVitality,
        Stats.BaseEnergy,
        Stats.BaseLeadership,
    ];

    /// <summary>
    /// The change of a service, which is applied to the reserved character.
    /// </summary>
    /// <param name="character">The character, loaded after the reservation.</param>
    /// <param name="configuration">The game configuration.</param>
    /// <returns><see cref="WebsiteCharacterServiceStatus.Done"/>, if the character has been changed and is to be saved; otherwise, why not.</returns>
    private delegate WebsiteCharacterServiceStatus CharacterChange(Character character, GameConfiguration configuration);

    /// <summary>Adds level up points to the stats of an offline character.</summary>
    /// <param name="loginName">The exact login name of the account which is logged in at the website.</param>
    /// <param name="characterName">The exact name of the character.</param>
    /// <param name="strength">The points to add to strength.</param>
    /// <param name="agility">The points to add to agility.</param>
    /// <param name="vitality">The points to add to vitality.</param>
    /// <param name="energy">The points to add to energy.</param>
    /// <param name="command">The points to add to command; only for classes which have command.</param>
    /// <param name="zenCost">The price in zen, which the website charges; <c>0</c> for none.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result, with the new state of the character if it's done.</returns>
    [AdminOperation("WebManager", ReadOnly = false)]
    [NotExposedToAgents("Players change their own characters on websites; agents use characters_update.")]
    public ValueTask<WebsiteCharacterServiceResult> AddStatsAsync(string loginName, string characterName, int strength, int agility, int vitality, int energy, int command, long zenCost, CancellationToken cancellationToken)
    {
        int[] points = [strength, agility, vitality, energy, command];
        if (points.Any(p => p < 0) || points.Sum(p => (long)p) is < 1 or > int.MaxValue)
        {
            throw new AdminOperationException("Add at least one point, and no negative points.", AdminOperationErrorKind.InvalidInput);
        }

        var total = points.Sum();
        return this.RunAsync(
            "add_stats",
            loginName,
            characterName,
            zenCost,
            new { strength, agility, vitality, energy, command },
            (character, _) =>
            {
                if (character.LevelUpPoints < total)
                {
                    return WebsiteCharacterServiceStatus.NotEnoughLevelUpPoints;
                }

                var targets = new List<(StatAttribute Attribute, int Points)>();
                for (var i = 0; i < IncreasableStats.Length; i++)
                {
                    if (points[i] == 0)
                    {
                        continue;
                    }

                    var definition = character.CharacterClass?.StatAttributes.FirstOrDefault(a => a.IncreasableByPlayer && a.Attribute?.Id == IncreasableStats[i].Id);
                    var attribute = character.Attributes.FirstOrDefault(a => a.Definition?.Id == IncreasableStats[i].Id);
                    if (definition?.Attribute is null || attribute is null)
                    {
                        return WebsiteCharacterServiceStatus.StatNotAvailable;
                    }

                    if (definition.Attribute.MaximumValue is { } maximum && attribute.Value + points[i] > maximum)
                    {
                        return WebsiteCharacterServiceStatus.MaximumStatValueExceeded;
                    }

                    targets.Add((attribute, points[i]));
                }

                if (!TryPay(character, zenCost))
                {
                    return WebsiteCharacterServiceStatus.NotEnoughMoney;
                }

                foreach (var (attribute, value) in targets)
                {
                    attribute.Value += value;
                }

                character.LevelUpPoints -= total;
                return WebsiteCharacterServiceStatus.Done;
            },
            cancellationToken);
    }

    /// <summary>Resets the stats of an offline character to the base values of its class and returns the points as level up points.</summary>
    /// <param name="loginName">The exact login name of the account which is logged in at the website.</param>
    /// <param name="characterName">The exact name of the character.</param>
    /// <param name="zenCost">The price in zen, which the website charges; <c>0</c> for none.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result, with the new state of the character if it's done.</returns>
    /// <remarks>Like the reset fruits of the game, it needs a character without equipped items.</remarks>
    [AdminOperation("WebManager", ReadOnly = false)]
    [NotExposedToAgents("Players change their own characters on websites; agents use characters_update.")]
    public ValueTask<WebsiteCharacterServiceResult> ResetStatsAsync(string loginName, string characterName, long zenCost, CancellationToken cancellationToken)
        => this.RunAsync(
            "reset_stats",
            loginName,
            characterName,
            zenCost,
            null,
            (character, _) =>
            {
                if (character.Inventory?.Items.Any(item => item.ItemSlot < InventoryConstants.EquippableSlotsCount) is true)
                {
                    return WebsiteCharacterServiceStatus.EquippedItems;
                }

                var resets = new List<(StatAttribute Attribute, float BaseValue)>();
                var refund = 0L;
                foreach (var definition in character.CharacterClass?.StatAttributes.Where(a => a.IncreasableByPlayer && a.Attribute is not null) ?? [])
                {
                    if (character.Attributes.FirstOrDefault(a => a.Definition?.Id == definition.Attribute!.Id) is { } attribute
                        && attribute.Value > definition.BaseValue)
                    {
                        refund += (long)(attribute.Value - definition.BaseValue);
                        resets.Add((attribute, definition.BaseValue));
                    }
                }

                if (refund == 0)
                {
                    return WebsiteCharacterServiceStatus.NothingToReset;
                }

                if (character.LevelUpPoints + refund > int.MaxValue)
                {
                    throw new AdminOperationException("The character would get more level up points than it can have.");
                }

                if (!TryPay(character, zenCost))
                {
                    return WebsiteCharacterServiceStatus.NotEnoughMoney;
                }

                foreach (var (attribute, baseValue) in resets)
                {
                    attribute.Value = baseValue;
                }

                character.LevelUpPoints += (int)refund;
                return WebsiteCharacterServiceStatus.Done;
            },
            cancellationToken);

    /// <summary>Clears the player kill status of an offline character, like the <c>/pkclear</c> command of the game.</summary>
    /// <param name="loginName">The exact login name of the account which is logged in at the website.</param>
    /// <param name="characterName">The exact name of the character.</param>
    /// <param name="zenCost">The price in zen, which the website charges; <c>0</c> for none.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result, with the new state of the character if it's done.</returns>
    [AdminOperation("WebManager", ReadOnly = false)]
    [NotExposedToAgents("Players change their own characters on websites; agents use characters_update.")]
    public ValueTask<WebsiteCharacterServiceResult> ClearPlayerKillsAsync(string loginName, string characterName, long zenCost, CancellationToken cancellationToken)
        => this.RunAsync(
            "clear_pk",
            loginName,
            characterName,
            zenCost,
            null,
            (character, _) =>
            {
                if (character.PlayerKillCount == 0 && character.State < HeroState.PlayerKillWarning)
                {
                    return WebsiteCharacterServiceStatus.NotPlayerKiller;
                }

                if (!TryPay(character, zenCost))
                {
                    return WebsiteCharacterServiceStatus.NotEnoughMoney;
                }

                character.State = HeroState.Normal;
                character.StateRemainingSeconds = 0;
                character.PlayerKillCount = 0;
                return WebsiteCharacterServiceStatus.Done;
            },
            cancellationToken);

    /// <summary>Moves an offline character to the spawn gate of the safe zone at which it would respawn after its death.</summary>
    /// <param name="loginName">The exact login name of the account which is logged in at the website.</param>
    /// <param name="characterName">The exact name of the character.</param>
    /// <param name="zenCost">The price in zen, which the website charges; <c>0</c> for none.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    /// <returns>The result, with the new state of the character if it's done.</returns>
    /// <remarks>
    /// The map is the safe zone map of the current map, the current map or the home map of the class, whichever is active
    /// and has a spawn gate first, like after a death in the game. The character is placed in the middle of the gate.
    /// </remarks>
    [AdminOperation("WebManager", ReadOnly = false)]
    [NotExposedToAgents("Players change their own characters on websites; agents use characters_update.")]
    public ValueTask<WebsiteCharacterServiceResult> UnstickAsync(string loginName, string characterName, long zenCost, CancellationToken cancellationToken)
        => this.RunAsync(
            "unstick",
            loginName,
            characterName,
            zenCost,
            null,
            (character, configuration) =>
            {
                var currentMap = character.CurrentMap;
                var spawnMap = configuration.GetActiveSpawnMap(currentMap?.SafezoneMap, currentMap, character.CharacterClass?.HomeMap)
                    ?? throw new AdminOperationException("No active map has a spawn gate.", AdminOperationErrorKind.Unavailable);
                var gate = spawnMap.GetSafezoneGate()
                    ?? throw new AdminOperationException("The map has no spawn gate.", AdminOperationErrorKind.Unavailable);
                if (!TryPay(character, zenCost))
                {
                    return WebsiteCharacterServiceStatus.NotEnoughMoney;
                }

                character.CurrentMap = spawnMap;
                character.PositionX = (byte)((gate.X1 + gate.X2) / 2);
                character.PositionY = (byte)((gate.Y1 + gate.Y2) / 2);
                return WebsiteCharacterServiceStatus.Done;
            },
            cancellationToken);

    private static bool TryPay(Character character, long zenCost)
    {
        if (zenCost == 0)
        {
            return true;
        }

        if (character.Inventory is not { } inventory || inventory.Money < zenCost)
        {
            return false;
        }

        inventory.Money -= (int)zenCost;
        return true;
    }

    private static int GetStat(Character character, AttributeDefinition definition)
        => (int)(character.Attributes.FirstOrDefault(a => a.Definition?.Id == definition.Id)?.Value ?? 0);

    private static WebsiteCharacterState GetState(Character character)
        => new(
            character.Name,
            character.LevelUpPoints,
            GetStat(character, Stats.BaseStrength),
            GetStat(character, Stats.BaseAgility),
            GetStat(character, Stats.BaseVitality),
            GetStat(character, Stats.BaseEnergy),
            character.Attributes.Any(a => a.Definition?.Id == Stats.BaseLeadership.Id) ? GetStat(character, Stats.BaseLeadership) : null,
            character.Inventory?.Money ?? 0,
            character.PlayerKillCount,
            character.State.ToString(),
            character.CurrentMap?.Number,
            character.PositionX,
            character.PositionY);

    /// <summary>
    /// Runs a service: checks the account and the character, reserves the account at the login server,
    /// loads the character again, applies the change and saves it.
    /// </summary>
    private async ValueTask<WebsiteCharacterServiceResult> RunAsync(string service, string loginName, string characterName, long zenCost, object? details, CharacterChange change, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(loginName) || loginName.Length > AccountRegistration.LoginNameMaximumLength
            || string.IsNullOrEmpty(characterName) || characterName.Length > 10)
        {
            throw new AdminOperationException("The login name or the character name is invalid.", AdminOperationErrorKind.InvalidInput);
        }

        if (zenCost is < 0 or > int.MaxValue)
        {
            throw new AdminOperationException($"The {nameof(zenCost)} must be between 0 and {int.MaxValue}.", AdminOperationErrorKind.InvalidInput);
        }

        return await executor.ExecuteAsync(
            AdminRoles.WebManager,
            WebsitePermissions.CharacterServices,
            new { service, loginName, characterName, zenCost, details },
            _ => this.ChangeAsync(loginName, characterName, change, cancellationToken),
            cancellationToken,
            result => result.Status == WebsiteCharacterServiceStatus.Done).ConfigureAwait(false);
    }

    private async ValueTask<WebsiteCharacterServiceResult> ChangeAsync(string loginName, string characterName, CharacterChange change, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        cancellationToken = timeout.Token;

        var configuration = await configurations.GetOwnerAsync(Guid.Empty, cancellationToken).ConfigureAwait(false);
        using (var lookup = persistence.CreateNewPlayerContext(configuration))
        {
            var account = await lookup.GetAccountByLoginNameAsync(loginName, cancellationToken).ConfigureAwait(false);
            if (FindCharacter(account, loginName, characterName) is null)
            {
                return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.CharacterNotFound, null);
            }
        }

        // The account of an offline leveling character is logged off at the login server, so the reservation alone doesn't cover it.
        switch (await this.IsOfflineLevelingAsync(loginName, cancellationToken).ConfigureAwait(false))
        {
            case null:
                return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.GameServerUnavailable, null);
            case true:
                return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.OfflineLeveling, null);
        }

        var reservationId = RandomNumberGenerator.GetInt32(byte.MaxValue + 1, int.MaxValue);
        try
        {
            if (!await loginServer.TryReserveAccountAsync(loginName, reservationId).ConfigureAwait(false))
            {
                return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.AccountOnline, null);
            }

            // Loaded again after the reservation: an online session may have saved the account just before it was acquired.
            using var edit = persistence.CreateNewPlayerContext(configuration);
            var account = await edit.GetAccountByLoginNameAsync(loginName, cancellationToken).ConfigureAwait(false);
            if (FindCharacter(account, loginName, characterName) is not { } character)
            {
                return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.CharacterNotFound, null);
            }

            var status = change(character, configuration);
            if (status != WebsiteCharacterServiceStatus.Done)
            {
                return new WebsiteCharacterServiceResult(status, null);
            }

            if (!await edit.SaveChangesAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new AdminOperationException("The character could not be saved.");
            }

            return new WebsiteCharacterServiceResult(WebsiteCharacterServiceStatus.Done, GetState(character));
        }
        finally
        {
            // Also released after a lost answer of the reservation; the login server only releases the reservation of this id.
            try
            {
                await loginServer.ReleaseAccountReservationAsync(loginName, reservationId).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Could not release the reservation of account {LoginName} after a website character service; it expires on its own.", loginName);
            }
        }
    }

    /// <summary>
    /// Finds a character which the website may change: of the account with exactly this login name, which is no template
    /// and no bot, and which is no game master.
    /// </summary>
    private static Character? FindCharacter(Account? account, string loginName, string characterName)
        => account is { IsTemplate: false, IsBot: false } && string.Equals(account.LoginName, loginName, StringComparison.Ordinal)
            ? account.Characters.FirstOrDefault(c => string.Equals(c.Name, characterName, StringComparison.Ordinal) && c.CharacterStatus < CharacterStatus.GameMaster)
            : null;

    /// <summary>
    /// Determines whether a character of the account is offline leveling on one of the started game servers.
    /// </summary>
    /// <returns><c>true</c> or <c>false</c>; <c>null</c>, if a game server couldn't be asked and none of the others has one.</returns>
    private async ValueTask<bool?> IsOfflineLevelingAsync(string loginName, CancellationToken cancellationToken)
    {
        var isUnknown = false;
        foreach (var server in servers.Servers.OfType<IGameServer>().Where(s => s.ServerState == ServerState.Started).OfType<IGameServerAdministration>())
        {
            try
            {
                if (await server.IsOfflineLevelingAsync(loginName, cancellationToken).ConfigureAwait(false))
                {
                    return true;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Could not check the offline leveling of account {LoginName} for a website character service.", loginName);
                isUnknown = true;
            }
        }

        return isUnknown ? null : false;
    }
}
