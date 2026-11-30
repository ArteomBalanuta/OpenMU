// <copyright file="DatabaseConnectionStringHelper.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.Persistence.EntityFramework;

using System.Text.RegularExpressions;

/// <summary>
/// Shared helper to apply the <c>DB_HOST</c>, <c>DB_ADMIN_USER</c>, <c>DB_ADMIN_PW</c>,
/// <c>DB_ACCOUNT_PW</c>, <c>DB_CONFIG_PW</c>, <c>DB_FRIEND_PW</c> and <c>DB_GUILD_PW</c>
/// environment variables to a connection string.
/// When the variables are not set (or empty), the connection string is left unchanged,
/// so the default passwords keep working and existing databases are unaffected.
/// </summary>
/// <remarks>
/// The role passwords are read back from the connection strings to build the <c>CREATE ROLE</c>
/// statements without quoting, so a password value must not contain <c>;</c>, quotes, <c>=</c>,
/// whitespace or control characters. Such a value is rejected with an <see cref="InvalidOperationException"/>
/// which names the variable, but never the value.
/// </remarks>
public static partial class DatabaseConnectionStringHelper
{
    /// <summary>
    /// Gets the environment variable name for the database host.
    /// </summary>
    public static string DbHostVariableName { get; } = "DB_HOST";

    /// <summary>
    /// Gets the environment variable name for the admin user.
    /// </summary>
    public static string DbAdminUserVariableName { get; } = "DB_ADMIN_USER";

    /// <summary>
    /// Gets the environment variable name for the admin password.
    /// It replaces the password of every connection string with the user <c>postgres</c>.
    /// </summary>
    public static string DbAdminPasswordVariableName { get; } = "DB_ADMIN_PW";

    /// <summary>
    /// Gets the environment variable name for the password of the role <c>account</c>.
    /// </summary>
    public static string DbAccountPasswordVariableName { get; } = "DB_ACCOUNT_PW";

    /// <summary>
    /// Gets the environment variable name for the password of the role <c>config</c>.
    /// </summary>
    public static string DbConfigPasswordVariableName { get; } = "DB_CONFIG_PW";

    /// <summary>
    /// Gets the environment variable name for the password of the role <c>friend</c>.
    /// </summary>
    public static string DbFriendPasswordVariableName { get; } = "DB_FRIEND_PW";

    /// <summary>
    /// Gets the environment variable name for the password of the role <c>guild</c>.
    /// </summary>
    public static string DbGuildPasswordVariableName { get; } = "DB_GUILD_PW";

    /// <summary>
    /// Applies the environment variables to the connection string of the specified setting, in place.
    /// </summary>
    /// <param name="setting">The setting to adjust.</param>
    /// <exception cref="InvalidOperationException">A password variable holds a forbidden character.</exception>
    public static void ApplyEnvironmentVariables(ConnectionSetting setting)
    {
        if (setting.ConnectionString is null)
        {
            return;
        }

        setting.ConnectionString = ApplyEnvironmentVariables(setting.ConnectionString);
    }

    /// <summary>
    /// Applies the environment variables to the specified connection string.
    /// </summary>
    /// <param name="connectionString">The connection string.</param>
    /// <returns>The adjusted connection string.</returns>
    /// <exception cref="InvalidOperationException">A password variable holds a forbidden character.</exception>
    public static string ApplyEnvironmentVariables(string connectionString)
    {
        if (GetVariable(DbHostVariableName) is { } dbHost)
        {
            connectionString = ServerRegex().Replace(connectionString, $"Server={dbHost};");
        }

        // The user is determined before DB_ADMIN_USER renames the superuser, so a renamed
        // superuser never picks up a role password.
        var passwordVariableName = GetPasswordVariableName(connectionString);

        if (connectionString.Contains("User Id=postgres;", StringComparison.Ordinal)
            && GetVariable(DbAdminUserVariableName) is { } dbAdminUser)
        {
            connectionString = connectionString.Replace("User Id=postgres;", $"User Id={dbAdminUser};", StringComparison.Ordinal);
        }

        if (passwordVariableName is not null
            && GetVariable(passwordVariableName) is { } password)
        {
            ValidatePassword(passwordVariableName, password);
            connectionString = PasswordRegex().Replace(connectionString, match => match.Groups["key"].Value + password);
        }

        return connectionString;
    }

    private static string? GetPasswordVariableName(string connectionString)
    {
        if (connectionString.Contains("User Id=postgres;", StringComparison.Ordinal))
        {
            return DbAdminPasswordVariableName;
        }

        if (connectionString.Contains("User Id=account;", StringComparison.Ordinal))
        {
            return DbAccountPasswordVariableName;
        }

        if (connectionString.Contains("User Id=config;", StringComparison.Ordinal))
        {
            return DbConfigPasswordVariableName;
        }

        if (connectionString.Contains("User Id=friend;", StringComparison.Ordinal))
        {
            return DbFriendPasswordVariableName;
        }

        if (connectionString.Contains("User Id=guild;", StringComparison.Ordinal))
        {
            return DbGuildPasswordVariableName;
        }

        return null;
    }

    private static string? GetVariable(string name)
    {
        return Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
    }

    private static void ValidatePassword(string variableName, string password)
    {
        foreach (var character in password)
        {
            if (character is ';' or '\'' or '"' or '='
                || char.IsWhiteSpace(character)
                || char.IsControl(character))
            {
                throw new InvalidOperationException(
                    $"The environment variable {variableName} contains a character which is not allowed in a database password (';', quotes, '=', whitespace or control characters).");
            }
        }
    }

    [GeneratedRegex("Server=[^;]+;")]
    private static partial Regex ServerRegex();

    [GeneratedRegex("(?<key>(?:^|;)\\s*Password=)[^;]*")]
    private static partial Regex PasswordRegex();
}
