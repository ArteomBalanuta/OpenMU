// <copyright file="WebsiteCharacterServiceStatus.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.Operations.Website;

/// <summary>
/// The result of a character service of the website, like adding stat points or clearing the player kill status.
/// </summary>
public enum WebsiteCharacterServiceStatus
{
    /// <summary>
    /// The service has been applied to the character and saved.
    /// </summary>
    Done,

    /// <summary>
    /// The account doesn't exist, the character doesn't belong to it, or it's a character which the website can't change
    /// (of a template, a bot or a game master).
    /// </summary>
    CharacterNotFound,

    /// <summary>
    /// The account is online or reserved by another administrative change. The game server saves the characters when the
    /// player leaves, so they can only be changed while the account is offline.
    /// </summary>
    AccountOnline,

    /// <summary>
    /// A character of the account is offline leveling. The game server saves it when the offline leveling ends,
    /// so the characters can't be changed until then.
    /// </summary>
    OfflineLeveling,

    /// <summary>
    /// A game server couldn't tell whether a character of the account is offline leveling, so nothing is changed.
    /// </summary>
    GameServerUnavailable,

    /// <summary>
    /// The character has less money than the service costs.
    /// </summary>
    NotEnoughMoney,

    /// <summary>
    /// The character has fewer level up points than requested.
    /// </summary>
    NotEnoughLevelUpPoints,

    /// <summary>
    /// The class of the character can't increase a requested stat, e.g. command for a class which has no command.
    /// </summary>
    StatNotAvailable,

    /// <summary>
    /// A stat would exceed its configured maximum value.
    /// </summary>
    MaximumStatValueExceeded,

    /// <summary>
    /// The character has items equipped. Like the reset fruits of the game, the stats are only reset without equipped
    /// items, because the items may need the stats.
    /// </summary>
    EquippedItems,

    /// <summary>
    /// No stat of the character is above the base value of its class, so there is nothing to reset.
    /// </summary>
    NothingToReset,

    /// <summary>
    /// The character is not a player killer, so there is nothing to clear.
    /// </summary>
    NotPlayerKiller,
}
