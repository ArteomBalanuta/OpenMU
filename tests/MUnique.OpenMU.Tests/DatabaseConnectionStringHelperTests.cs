// <copyright file="DatabaseConnectionStringHelperTests.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Tests;

using MUnique.OpenMU.Persistence.EntityFramework;

/// <summary>
/// Tests for <see cref="DatabaseConnectionStringHelper"/>.
/// </summary>
[TestFixture]
[NonParallelizable]
public class DatabaseConnectionStringHelperTests
{
    private const string AdminString = "Server=localhost;Port=5432;User Id=postgres;Password=admin;Database=openmu;Command Timeout=120;";
    private const string AccountString = "Server=localhost;Port=5432;User Id=account;Password=account;Database=openmu;Command Timeout=120;";
    private const string ConfigString = "Server=localhost;Port=5432;User Id=config;Password=config;Database=openmu;Command Timeout=120;";
    private const string FriendString = "Server=localhost;Port=5432;User Id=friend;Password=friend;Database=openmu;Command Timeout=120;";
    private const string GuildString = "Server=localhost;Port=5432;User Id=guild;Password=guild;Database=openmu;Command Timeout=120;";

    private static readonly string[] VariableNames =
    [
        "DB_HOST",
        "DB_ADMIN_USER",
        "DB_ADMIN_PW",
        "DB_ACCOUNT_PW",
        "DB_CONFIG_PW",
        "DB_FRIEND_PW",
        "DB_GUILD_PW",
    ];

    private readonly Dictionary<string, string?> _savedValues = new();

    /// <summary>
    /// Saves and clears every variable the tests touch.
    /// </summary>
    [SetUp]
    public void SetUp()
    {
        this._savedValues.Clear();
        foreach (var name in VariableNames)
        {
            this._savedValues[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    /// <summary>
    /// Restores every variable the tests touched.
    /// </summary>
    [TearDown]
    public void TearDown()
    {
        foreach (var (name, value) in this._savedValues)
        {
            Environment.SetEnvironmentVariable(name, value);
        }
    }

    /// <summary>
    /// The four role variable names are exposed as public static properties.
    /// </summary>
    [Test]
    public void RoleVariableNamesAreExposed()
    {
        Assert.That(DatabaseConnectionStringHelper.DbAccountPasswordVariableName, Is.EqualTo("DB_ACCOUNT_PW"));
        Assert.That(DatabaseConnectionStringHelper.DbConfigPasswordVariableName, Is.EqualTo("DB_CONFIG_PW"));
        Assert.That(DatabaseConnectionStringHelper.DbFriendPasswordVariableName, Is.EqualTo("DB_FRIEND_PW"));
        Assert.That(DatabaseConnectionStringHelper.DbGuildPasswordVariableName, Is.EqualTo("DB_GUILD_PW"));
    }

    /// <summary>
    /// Without any variable, every connection string stays unchanged.
    /// </summary>
    /// <param name="connectionString">The connection string.</param>
    [TestCase(AdminString)]
    [TestCase(AccountString)]
    [TestCase(ConfigString)]
    [TestCase(FriendString)]
    [TestCase(GuildString)]
    public void UnsetVariablesLeaveStringUnchanged(string connectionString)
    {
        Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString), Is.EqualTo(connectionString));
    }

    /// <summary>
    /// Empty variables leave every connection string unchanged.
    /// </summary>
    /// <param name="connectionString">The connection string.</param>
    [TestCase(AdminString)]
    [TestCase(AccountString)]
    [TestCase(GuildString)]
    public void EmptyVariablesLeaveStringUnchanged(string connectionString)
    {
        foreach (var name in VariableNames)
        {
            Environment.SetEnvironmentVariable(name, string.Empty);
        }

        Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString), Is.EqualTo(connectionString));
    }

    /// <summary>
    /// DB_ADMIN_PW replaces the superuser password whatever its current value is.
    /// </summary>
    /// <param name="connectionString">The connection string.</param>
    /// <param name="expected">The expected result.</param>
    [TestCase(AdminString, "Server=localhost;Port=5432;User Id=postgres;Password=S3cret;Database=openmu;Command Timeout=120;")]
    [TestCase("Server=localhost;User Id=postgres;Password=somethingElse;Database=openmu;", "Server=localhost;User Id=postgres;Password=S3cret;Database=openmu;")]
    [TestCase("Server=localhost;User Id=postgres;Database=openmu;Password=old", "Server=localhost;User Id=postgres;Database=openmu;Password=S3cret")]
    [TestCase("Password=old;User Id=postgres;", "Password=S3cret;User Id=postgres;")]
    public void AdminPasswordReplacesAnyValue(string connectionString, string expected)
    {
        Environment.SetEnvironmentVariable("DB_ADMIN_PW", "S3cret");

        Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString), Is.EqualTo(expected));
    }

    /// <summary>
    /// DB_ADMIN_PW does not touch the role connection strings.
    /// </summary>
    /// <param name="connectionString">The connection string.</param>
    [TestCase(AccountString)]
    [TestCase(ConfigString)]
    [TestCase(FriendString)]
    [TestCase(GuildString)]
    public void AdminPasswordLeavesRolesUnchanged(string connectionString)
    {
        Environment.SetEnvironmentVariable("DB_ADMIN_PW", "S3cret");

        Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString), Is.EqualTo(connectionString));
    }

    /// <summary>
    /// DB_HOST and DB_ADMIN_USER keep working together with DB_ADMIN_PW.
    /// </summary>
    [Test]
    public void HostAndAdminUserAreApplied()
    {
        Environment.SetEnvironmentVariable("DB_HOST", "db.internal");
        Environment.SetEnvironmentVariable("DB_ADMIN_USER", "superuser");
        Environment.SetEnvironmentVariable("DB_ADMIN_PW", "S3cret");

        Assert.That(
            DatabaseConnectionStringHelper.ApplyEnvironmentVariables(AdminString),
            Is.EqualTo("Server=db.internal;Port=5432;User Id=superuser;Password=S3cret;Database=openmu;Command Timeout=120;"));
    }

    /// <summary>
    /// A superuser renamed to a role name keeps the admin password, not the role password.
    /// </summary>
    [Test]
    public void RenamedAdminUserDoesNotGetRolePassword()
    {
        Environment.SetEnvironmentVariable("DB_ADMIN_USER", "account");
        Environment.SetEnvironmentVariable("DB_ADMIN_PW", "AdminPw");
        Environment.SetEnvironmentVariable("DB_ACCOUNT_PW", "AccountPw");

        Assert.That(
            DatabaseConnectionStringHelper.ApplyEnvironmentVariables(AdminString),
            Is.EqualTo("Server=localhost;Port=5432;User Id=account;Password=AdminPw;Database=openmu;Command Timeout=120;"));
    }

    /// <summary>
    /// Each role variable only changes the connection string of its own role.
    /// </summary>
    [Test]
    public void RolePasswordsOnlyApplyToMatchingUser()
    {
        Environment.SetEnvironmentVariable("DB_ACCOUNT_PW", "AccountPw");
        Environment.SetEnvironmentVariable("DB_CONFIG_PW", "ConfigPw");
        Environment.SetEnvironmentVariable("DB_FRIEND_PW", "FriendPw");
        Environment.SetEnvironmentVariable("DB_GUILD_PW", "GuildPw");

        Assert.Multiple(() =>
        {
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(AdminString), Is.EqualTo(AdminString));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(AccountString), Is.EqualTo(AccountString.Replace("Password=account;", "Password=AccountPw;")));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(ConfigString), Is.EqualTo(ConfigString.Replace("Password=config;", "Password=ConfigPw;")));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(FriendString), Is.EqualTo(FriendString.Replace("Password=friend;", "Password=FriendPw;")));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(GuildString), Is.EqualTo(GuildString.Replace("Password=guild;", "Password=GuildPw;")));
        });
    }

    /// <summary>
    /// A role variable leaves the other roles unchanged when only it is set.
    /// </summary>
    [Test]
    public void SingleRoleVariableLeavesOtherRolesUnchanged()
    {
        Environment.SetEnvironmentVariable("DB_FRIEND_PW", "FriendPw");

        Assert.Multiple(() =>
        {
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(AccountString), Is.EqualTo(AccountString));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(ConfigString), Is.EqualTo(ConfigString));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(GuildString), Is.EqualTo(GuildString));
            Assert.That(DatabaseConnectionStringHelper.ApplyEnvironmentVariables(FriendString), Does.Contain("Password=FriendPw;"));
        });
    }

    /// <summary>
    /// A role password field at the end of the string without ';' is replaced too.
    /// </summary>
    /// <param name="role">The role name.</param>
    /// <param name="variableName">The variable name.</param>
    [TestCase("account", "DB_ACCOUNT_PW")]
    [TestCase("config", "DB_CONFIG_PW")]
    [TestCase("friend", "DB_FRIEND_PW")]
    [TestCase("guild", "DB_GUILD_PW")]
    public void RolePasswordAtEndOfStringIsReplaced(string role, string variableName)
    {
        Environment.SetEnvironmentVariable(variableName, "NewPw123");
        var connectionString = $"Server=localhost;User Id={role};Database=openmu;Password={role}";

        Assert.That(
            DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString),
            Is.EqualTo($"Server=localhost;User Id={role};Database=openmu;Password=NewPw123"));
    }

    /// <summary>
    /// The connection setting overload applies the variables in place.
    /// </summary>
    [Test]
    public void SettingOverloadAppliesInPlace()
    {
        Environment.SetEnvironmentVariable("DB_GUILD_PW", "GuildPw");
        var setting = new ConnectionSetting { ConnectionString = GuildString };

        DatabaseConnectionStringHelper.ApplyEnvironmentVariables(setting);

        Assert.That(setting.ConnectionString, Is.EqualTo(GuildString.Replace("Password=guild;", "Password=GuildPw;")));
    }

    /// <summary>
    /// A forbidden character is rejected; the message names the variable but not the value.
    /// </summary>
    /// <param name="variableName">The variable name.</param>
    /// <param name="connectionString">A connection string of the matching user.</param>
    /// <param name="value">The forbidden value.</param>
    [TestCase("DB_ADMIN_PW", AdminString, "Leak;Value")]
    [TestCase("DB_ACCOUNT_PW", AccountString, "Leak'Value")]
    [TestCase("DB_CONFIG_PW", ConfigString, "Leak\"Value")]
    [TestCase("DB_FRIEND_PW", FriendString, "Leak=Value")]
    [TestCase("DB_GUILD_PW", GuildString, "Leak Value")]
    [TestCase("DB_ACCOUNT_PW", AccountString, "Leak\tValue")]
    [TestCase("DB_CONFIG_PW", ConfigString, "Leak\u0001Value")]
    [TestCase("DB_GUILD_PW", GuildString, "LeakValue\n")]
    public void ForbiddenCharacterIsRejected(string variableName, string connectionString, string value)
    {
        Environment.SetEnvironmentVariable(variableName, value);

        var exception = Assert.Throws<InvalidOperationException>(() => DatabaseConnectionStringHelper.ApplyEnvironmentVariables(connectionString));

        Assert.That(exception!.Message, Does.Contain(variableName));
        Assert.That(exception.Message, Does.Not.Contain("Leak"));
        Assert.That(exception.Message, Does.Not.Contain("Value"));
    }
}
