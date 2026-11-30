// <copyright file="WebsiteCharacterState.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.AdminPanel.Operations.Website;

/// <summary>
/// The state of a character which a character service of the website can change, for the player who owns it.
/// </summary>
/// <param name="Name">The name of the character.</param>
/// <param name="LevelUpPoints">The free level up points.</param>
/// <param name="Strength">The base strength.</param>
/// <param name="Agility">The base agility.</param>
/// <param name="Vitality">The base vitality.</param>
/// <param name="Energy">The base energy.</param>
/// <param name="Command">The base command (leadership); <c>null</c>, if the class has no command.</param>
/// <param name="Money">The money in the inventory.</param>
/// <param name="PlayerKillCount">The number of player kills.</param>
/// <param name="HeroState">The hero state, e.g. <c>Normal</c> or <c>PlayerKiller1stStage</c>.</param>
/// <param name="MapNumber">The number of the current map.</param>
/// <param name="X">The x coordinate on the map.</param>
/// <param name="Y">The y coordinate on the map.</param>
public sealed record WebsiteCharacterState(
    string Name,
    int LevelUpPoints,
    int Strength,
    int Agility,
    int Vitality,
    int Energy,
    int? Command,
    int Money,
    int PlayerKillCount,
    string HeroState,
    int? MapNumber,
    byte X,
    byte Y);
