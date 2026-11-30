// <copyright file="WebsiteCharacterServicesApiTests.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Web.Tests.Api;

using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using MUnique.OpenMU.AttributeSystem;
using MUnique.OpenMU.DataModel.Configuration;
using MUnique.OpenMU.DataModel.Entities;
using MUnique.OpenMU.GameLogic.Attributes;
using MUnique.OpenMU.Interfaces;
using MUnique.OpenMU.Persistence;
using MUnique.OpenMU.Persistence.AdminAuth;
using MUnique.OpenMU.Web.AdminPanel.Auth;
using MUnique.OpenMU.Web.AdminPanel.Services;
using MUnique.OpenMU.Web.Tests.Mcp;

/// <summary>
/// Exercises the character services of the website API (add stats, reset stats, clear player kills, unstick)
/// with real API key authentication, persistence and auditing.
/// </summary>
[TestFixture]
public sealed class WebsiteCharacterServicesApiTests : System.IDisposable
{
    private const string WebsiteKey = "omu_website-key-for-character-service-tests";
    private const string BasePath = "/api/website/accounts/tester/characters/Hero/";

    private McpIntegrationTests _host = null!;
    private HttpClient _http = null!;
    private InMemoryAdminAuditRepository _audit = null!;
    private Mock<ILoginServer> _login = null!;
    private GameConfiguration _config = null!;
    private Character _hero = null!;

    /// <summary>Starts an isolated HTTP host with an offline account and a character with a class.</summary>
    [SetUp]
    public async Task SetUpAsync()
    {
        this._host = new McpIntegrationTests();
        await this._host.SetUpAsync().ConfigureAwait(false);
        this._http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(this._host.App.Urls.Single()) };
        this._audit = (InMemoryAdminAuditRepository)this._host.App.Services.GetRequiredService<IAdminAuditRepository>();
        this._login = Mock.Get(this._host.App.Services.GetRequiredService<ILoginServer>());
        this._login.Setup(l => l.GetSnapshotAsync()).ReturnsAsync(new Dictionary<string, byte>());
        this._login.Setup(l => l.TryReserveAccountAsync(It.IsAny<string>(), It.IsAny<int>())).ReturnsAsync(true);
        this._config = await this._host.App.Services.GetRequiredService<IDataSource<GameConfiguration>>().GetOwnerAsync().ConfigureAwait(false);
        await this.PrepareHeroAsync().ConfigureAwait(false);
        await this.UseWebsiteKeyAsync(WebsitePermissions.CharacterServices).ConfigureAwait(false);
    }

    /// <summary>Stops the isolated host.</summary>
    [TearDown]
    public async Task TearDownAsync()
    {
        this.Dispose();
        await this._host.TearDownAsync().ConfigureAwait(false);
    }

    /// <summary>Disposes the HTTP client owned by this fixture.</summary>
    public void Dispose()
    {
        this._http?.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>A key without the function can't use the character services.</summary>
    [Test]
    public async Task KeyNeedsCharacterServicesFunctionAsync()
    {
        await this.UseWebsiteKeyAsync(WebsitePermissions.Login).ConfigureAwait(false);

        using var response = await this._http.PostAsJsonAsync(BasePath + "clear-pk", new { zenCost = 0 }).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    /// <summary>Stats are added like with the stat buttons of the game, the price is paid, and the change is audited.</summary>
    [Test]
    public async Task AddStatsSpendsLevelUpPointsAndMoneyAsync()
    {
        using var response = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { strength = 5, vitality = 3, zenCost = 100 }).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(35));
        Assert.That(this.Stat(Stats.BaseVitality), Is.EqualTo(23));
        Assert.That(this._hero.LevelUpPoints, Is.EqualTo(2));
        Assert.That(this._hero.Inventory!.Money, Is.EqualTo(900));
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync().ConfigureAwait(false));
        Assert.That(json.RootElement.GetProperty("strength").GetInt32(), Is.EqualTo(35));
        Assert.That(json.RootElement.GetProperty("levelUpPoints").GetInt32(), Is.EqualTo(2));
        this._login.Verify(l => l.TryReserveAccountAsync("tester", It.IsAny<int>()), Times.Once);
        this._login.Verify(l => l.ReleaseAccountReservationAsync("tester", It.IsAny<int>()), Times.Once);
        var audit = (await this._audit.ReadAsync(0, 100).ConfigureAwait(false)).Items.Where(e => e.Operation == WebsitePermissions.CharacterServices).ToList();
        Assert.That(audit.Select(e => (e.Frontend, e.PrincipalName)), Is.EqualTo(new[] { ("api", "test-website") }));
    }

    /// <summary>The services check the rules of the game and change nothing when one is broken.</summary>
    /// <param name="body">The request.</param>
    /// <returns>The status of the answer.</returns>
    [TestCase("{\"strength\":11}", ExpectedResult = "NotEnoughLevelUpPoints")]
    [TestCase("{\"command\":1}", ExpectedResult = "StatNotAvailable")]
    [TestCase("{\"strength\":1,\"zenCost\":5000}", ExpectedResult = "NotEnoughMoney")]
    public async Task<string> AddStatsRefusesAgainstTheRulesAsync(string body)
    {
        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        using var response = await this._http.PostAsync(BasePath + "add-stats", content).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(30));
        Assert.That(this._hero.LevelUpPoints, Is.EqualTo(10));
        Assert.That(this._hero.Inventory!.Money, Is.EqualTo(1000));
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync().ConfigureAwait(false));
        return json.RootElement.GetProperty("status").GetString()!;
    }

    /// <summary>A stat can't exceed the maximum value of its attribute.</summary>
    [Test]
    public async Task AddStatsRespectsMaximumValueAsync()
    {
        var strength = this._hero.CharacterClass!.StatAttributes.Single(a => a.Attribute!.Id == Stats.BaseStrength.Id);
        strength.Attribute = new AttributeDefinition(Stats.BaseStrength.Id, "Base Strength", string.Empty) { MaximumValue = 32 };

        using var response = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { strength = 3 }).ConfigureAwait(false);

        Assert.That(await response.Content.ReadAsStringAsync().ConfigureAwait(false), Does.Contain("MaximumStatValueExceeded"));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(30));
    }

    /// <summary>Invalid amounts are refused before anything is checked.</summary>
    [Test]
    public async Task AddStatsNeedsPositivePointsAsync()
    {
        using var none = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { zenCost = 0 }).ConfigureAwait(false);
        using var negative = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { strength = 3, agility = -1 }).ConfigureAwait(false);
        using var negativeCost = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { strength = 1, zenCost = -1 }).ConfigureAwait(false);

        Assert.That(none.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(negative.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(negativeCost.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        this._login.Verify(l => l.TryReserveAccountAsync(It.IsAny<string>(), It.IsAny<int>()), Times.Never);
    }

    /// <summary>An online account isn't changed, because the game server would overwrite the change.</summary>
    [Test]
    public async Task OnlineAccountIsNotChangedAsync()
    {
        this._login.Setup(l => l.TryReserveAccountAsync("tester", It.IsAny<int>())).ReturnsAsync(false);

        using var response = await this._http.PostAsJsonAsync(BasePath + "add-stats", new { strength = 1 }).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        Assert.That(await response.Content.ReadAsStringAsync().ConfigureAwait(false), Does.Contain("AccountOnline"));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(30));
    }

    /// <summary>A character of another account, a wrongly cased login name and a game master are not found.</summary>
    [Test]
    public async Task ForeignCharactersAreNotFoundAsync()
    {
        using var otherAccount = await this._http.PostAsJsonAsync("/api/website/accounts/nobody/characters/Hero/clear-pk", new { zenCost = 0 }).ConfigureAwait(false);
        using var wrongCase = await this._http.PostAsJsonAsync("/api/website/accounts/TESTER/characters/Hero/clear-pk", new { zenCost = 0 }).ConfigureAwait(false);
        using var unknown = await this._http.PostAsJsonAsync("/api/website/accounts/tester/characters/Other/clear-pk", new { zenCost = 0 }).ConfigureAwait(false);
        this._hero.CharacterStatus = CharacterStatus.GameMaster;
        using var gameMaster = await this._http.PostAsJsonAsync(BasePath + "clear-pk", new { zenCost = 0 }).ConfigureAwait(false);

        Assert.That(otherAccount.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That(wrongCase.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That(unknown.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That(gameMaster.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
    }

    /// <summary>The stats are reset to the base values of the class, like with the reset fruits, and the points are returned.</summary>
    [Test]
    public async Task ResetStatsReturnsInvestedPointsAsync()
    {
        using var response = await this._http.PostAsJsonAsync(BasePath + "reset-stats", new { zenCost = 0 }).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(25));
        Assert.That(this.Stat(Stats.BaseVitality), Is.EqualTo(15));
        Assert.That(this._hero.LevelUpPoints, Is.EqualTo(20));

        using var again = await this._http.PostAsJsonAsync(BasePath + "reset-stats", new { zenCost = 0 }).ConfigureAwait(false);
        Assert.That(await again.Content.ReadAsStringAsync().ConfigureAwait(false), Does.Contain("NothingToReset"));
    }

    /// <summary>Like the reset fruits of the game, the stats aren't reset while items are equipped.</summary>
    [Test]
    public async Task ResetStatsNeedsNoEquippedItemsAsync()
    {
        using var context = this._host.App.Services.GetRequiredService<IPersistenceContextProvider>().CreateNewContext();
        var item = context.CreateNew<Item>();
        item.Definition = this._config.Items.First();
        item.ItemSlot = 0;
        this._hero.Inventory!.Items.Add(item);

        using var response = await this._http.PostAsJsonAsync(BasePath + "reset-stats", new { zenCost = 0 }).ConfigureAwait(false);

        Assert.That(await response.Content.ReadAsStringAsync().ConfigureAwait(false), Does.Contain("EquippedItems"));
        Assert.That(this.Stat(Stats.BaseStrength), Is.EqualTo(30));
    }

    /// <summary>The player kill status is cleared like with <c>/pkclear</c>; a character which isn't a player killer is refused.</summary>
    [Test]
    public async Task ClearPlayerKillsAsync()
    {
        using var notKiller = await this._http.PostAsJsonAsync(BasePath + "clear-pk", new { zenCost = 0 }).ConfigureAwait(false);
        this._hero.State = HeroState.PlayerKiller1stStage;
        this._hero.PlayerKillCount = 3;
        this._hero.StateRemainingSeconds = 500;
        using var cleared = await this._http.PostAsJsonAsync(BasePath + "clear-pk", new { zenCost = 400 }).ConfigureAwait(false);

        Assert.That(await notKiller.Content.ReadAsStringAsync().ConfigureAwait(false), Does.Contain("NotPlayerKiller"));
        Assert.That(cleared.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That((this._hero.State, this._hero.PlayerKillCount, this._hero.StateRemainingSeconds), Is.EqualTo((HeroState.Normal, 0, 0)));
        Assert.That(this._hero.Inventory!.Money, Is.EqualTo(600));
    }

    /// <summary>A stuck character is moved to the spawn gate of the safe zone of its map.</summary>
    [Test]
    public async Task UnstickMovesToSpawnGateAsync()
    {
        using var context = this._host.App.Services.GetRequiredService<IPersistenceContextProvider>().CreateNewContext();
        var dungeon = context.CreateNew<GameMapDefinition>();
        dungeon.Number = 1;
        var town = this._config.Maps.Single(m => m.Number == 0);
        var gate = context.CreateNew<ExitGate>();
        gate.Map = town;
        gate.IsSpawnGate = true;
        (gate.X1, gate.X2, gate.Y1, gate.Y2) = (130, 140, 120, 130);
        town.ExitGates.Add(gate);
        dungeon.SafezoneMap = town;
        this._config.Maps.Add(dungeon);
        this._hero.CurrentMap = dungeon;
        this._hero.PositionX = 7;
        this._hero.PositionY = 8;

        using var response = await this._http.PostAsJsonAsync(BasePath + "unstick", new { zenCost = 0 }).ConfigureAwait(false);

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That((this._hero.CurrentMap, this._hero.PositionX, this._hero.PositionY), Is.EqualTo((town, (byte)135, (byte)125)));
    }

    private float Stat(AttributeDefinition definition) => this._hero.Attributes.Single(a => a.Definition!.Id == definition.Id).Value;

    private async Task PrepareHeroAsync()
    {
        using var context = this._host.App.Services.GetRequiredService<IPersistenceContextProvider>().CreateNewPlayerContext(this._config);
        var account = await context.GetAccountByLoginNameAsync("tester").ConfigureAwait(false);
        this._hero = account!.Characters.Single(c => c.Name == "Hero");
        var characterClass = context.CreateNew<CharacterClass>();
        characterClass.StatAttributes.Add(context.CreateNew<StatAttributeDefinition>(Stats.BaseStrength, 25f, true));
        characterClass.StatAttributes.Add(context.CreateNew<StatAttributeDefinition>(Stats.BaseAgility, 20f, true));
        characterClass.StatAttributes.Add(context.CreateNew<StatAttributeDefinition>(Stats.BaseVitality, 15f, true));
        characterClass.StatAttributes.Add(context.CreateNew<StatAttributeDefinition>(Stats.BaseEnergy, 10f, true));
        this._config.CharacterClasses.Add(characterClass);
        this._hero.CharacterClass = characterClass;
        this._hero.Attributes.Add(context.CreateNew<StatAttribute>(Stats.BaseStrength, 30f));
        this._hero.Attributes.Add(context.CreateNew<StatAttribute>(Stats.BaseAgility, 20f));
        this._hero.Attributes.Add(context.CreateNew<StatAttribute>(Stats.BaseVitality, 20f));
        this._hero.Attributes.Add(context.CreateNew<StatAttribute>(Stats.BaseEnergy, 10f));
        this._hero.LevelUpPoints = 10;
        this._hero.Inventory = context.CreateNew<ItemStorage>();
        this._hero.Inventory.Money = 1000;
        await context.SaveChangesAsync().ConfigureAwait(false);
    }

    private async Task UseWebsiteKeyAsync(string allowedFunctions)
    {
        await this._host.App.Services.GetRequiredService<IApiKeyRepository>().AddAsync(new ApiKey
        {
            Id = Guid.NewGuid(),
            Name = "test-website",
            KeyHash = ApiKeyGenerator.Hash(WebsiteKey + allowedFunctions),
            Roles = AdminRoles.WebManager,
            AllowedToolGroups = allowedFunctions,
        }).ConfigureAwait(false);
        this._http.DefaultRequestHeaders.Clear();
        this._http.DefaultRequestHeaders.Add("X-Api-Key", WebsiteKey + allowedFunctions);
    }
}
