// <copyright file="DragonRoarSkillPlugIn.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.GameLogic.PlayerActions.Skills;

using System.Runtime.InteropServices;
using MUnique.OpenMU.GameLogic.GuildWar;
using MUnique.OpenMU.GameLogic.NPC;
using MUnique.OpenMU.GameLogic.PlugIns;
using MUnique.OpenMU.GameLogic.Views.World;
using MUnique.OpenMU.Pathfinding;
using MUnique.OpenMU.PlugIns;

/// <summary>
/// Handles the dragon roar skill of the rage fighter class. Additionally to the attacked target, it will hit up to seven additional targets.
/// </summary>
[PlugIn]
[Display(Name = nameof(PlugInResources.DragonRoarSkillPlugIn_Name), Description = nameof(PlugInResources.DragonRoarSkillPlugIn_Description), ResourceType = typeof(PlugInResources))]
[Guid("A797A6AD-AC92-4731-A0FB-D46D4C1DD0DF")]
public class DragonRoarSkillPlugIn : IAreaSkillPlugIn
{
    /// <inheritdoc />
    public virtual short Key => 264;

    /// <summary>
    /// Gets the range around the target, in which additional targets are searched.
    /// </summary>
    protected virtual short Range => 3;

    /// <summary>
    /// Gets a value indicating whether every hit target is shown with a targeted skill animation.
    /// The client spawns Dragon Roar's lava eruption (the flying magma rocks) under each target only from that
    /// animation; the area skill animation alone shows just the cast.
    /// </summary>
    protected virtual bool ShowsAnimationPerTarget => true;

    /// <inheritdoc />
    public async ValueTask AfterTargetGotAttackedAsync(IAttacker attacker, IAttackable target, SkillEntry skillEntry, Point targetAreaCenter, HitInfo? hitInfo)
    {
        bool FilterTarget(IAttackable attackable)
        {
            if (attackable == target)
            {
                return false;
            }

            if (attackable is Monster { SummonedBy: null } or Destructible)
            {
                return true;
            }

            if (attackable is Monster { SummonedBy: not null } summoned)
            {
                return FilterTarget(summoned.SummonedBy);
            }

            if (attackable is Player { DuelRoom.State: DuelState.DuelStarted } targetPlayer
                && attacker is Player { DuelRoom.State: DuelState.DuelStarted } duelPlayer
                && targetPlayer.DuelRoom == duelPlayer.DuelRoom
                && targetPlayer.DuelRoom.IsDuelist(targetPlayer) && targetPlayer.DuelRoom.IsDuelist(duelPlayer))
            {
                return true;
            }

            if (attackable is Player { GuildWarContext.State: GuildWarState.Started } guildWarTarget
                && attacker is Player { GuildWarContext.State: GuildWarState.Started } guildWarAttacker
                && guildWarTarget.GuildWarContext == guildWarAttacker.GuildWarContext)
            {
                return true;
            }

            return false;
        }

        await this.ShowHitAnimationAsync(attacker, target, skillEntry, hitInfo).ConfigureAwait(false);

        var extraTargets = target.CurrentMap?.GetAttackablesInRange(target.Position, this.Range).Where(FilterTarget).Take(7);

        if (extraTargets is null)
        {
            return;
        }

        int i = 1;
        var skill = skillEntry.Skill!;
        foreach (var extraTarget in extraTargets)
        {
            if (i <= 3 || Rand.NextRandomBool())
            {
                // first three 100% chance, others 50% chance
                var extraHitInfo = await extraTarget.AttackByAsync(attacker, skillEntry, false, 1, false).ConfigureAwait(false);
                await extraTarget.TryApplyElementalEffectsAsync(attacker, skillEntry, extraHitInfo).ConfigureAwait(false);
                await this.ShowHitAnimationAsync(attacker, extraTarget, skillEntry, extraHitInfo).ConfigureAwait(false);

                for (int hit = 2; hit <= skill.NumberOfHitsPerAttack; hit++)
                {
                    await extraTarget.AttackByAsync(attacker, skillEntry, false, 1, hit == skill.NumberOfHitsPerAttack).ConfigureAwait(false);
                }
            }

            i++;
        }
    }

    private async ValueTask ShowHitAnimationAsync(IAttacker attacker, IAttackable target, SkillEntry skillEntry, HitInfo? hitInfo)
    {
        if (!this.ShowsAnimationPerTarget || attacker is not Player player || skillEntry.Skill is not { } skill)
        {
            return;
        }

        var hit = hitInfo is { } info && info.HealthDamage + info.ShieldDamage > 0;
        await player.ForEachWorldObserverAsync<IShowSkillAnimationPlugIn>(p => p.ShowSkillAnimationAsync(player, target, skill, hit), true).ConfigureAwait(false);
    }
}
