// <copyright file="Program.cs" company="MUnique">
// Licensed under the MIT License. See LICENSE file in the project root for full license information.
// </copyright>

namespace MUnique.OpenMU.SimpleModulusKeyGenerator;

using System.IO;
using MUnique.OpenMU.Network.SimpleModulus;

/// <summary>
/// The main entry point class.
/// </summary>
public static class Program
{
    private const string WriteKeySetOption = "--write-key-set";
    private const string ClientVersionOption = "--client-version";
    private const string ForceOption = "--force";
    private const string DefaultClientVersion = "106.3";

    private const int ExitCodeSuccess = 0;
    private const int ExitCodeError = 1;
    private const int ExitCodeFileExists = 2;

    /// <summary>
    /// Main entry point of the program.
    /// </summary>
    /// <param name="args">The arguments.</param>
    /// <returns>The exit code.</returns>
    /// <remarks>
    /// <c>--write-key-set &lt;path&gt; [--client-version &lt;text&gt;] [--force]</c> writes a new network key set file
    /// without any console interaction and without printing key values. Exit codes:
    /// 0 when the file was written, 2 when the file exists and <c>--force</c> is missing (nothing is written),
    /// 1 on any other error.
    /// Otherwise, a single argument is the path of a key file whose other key is calculated,
    /// and no argument generates a new key pair interactively.
    /// </remarks>
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains(WriteKeySetOption))
        {
            return await WriteKeySetAsync(args).ConfigureAwait(false);
        }

        if (args.Length == 1)
        {
            FindOtherKey(args[0]);
        }
        else
        {
            await GenerateNewKeyPairAsync().ConfigureAwait(false);
        }

        return ExitCodeSuccess;
    }

    private static async Task<int> WriteKeySetAsync(string[] args)
    {
        string? path = null;
        var clientVersion = DefaultClientVersion;
        var force = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case WriteKeySetOption when i + 1 < args.Length && path is null:
                    path = args[++i];
                    break;
                case ClientVersionOption when i + 1 < args.Length:
                    clientVersion = args[++i];
                    break;
                case ForceOption:
                    force = true;
                    break;
                default:
                    return PrintUsageError($"Unexpected or incomplete argument '{args[i]}'.");
            }
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            return PrintUsageError("The path of the key set file is missing.");
        }

        try
        {
            if (!await NetworkKeySetGenerator.TryWriteNewKeySetFileAsync(path, clientVersion, force).ConfigureAwait(false))
            {
                await Console.Error.WriteLineAsync($"The file '{path}' already exists. Use {ForceOption} to overwrite it.").ConfigureAwait(false);
                return ExitCodeFileExists;
            }
        }
        catch (Exception ex)
        {
            // Any failure is reported by the exit code; the message never contains key values.
            await Console.Error.WriteLineAsync($"The key set file '{path}' could not be written: {ex.Message}").ConfigureAwait(false);
            return ExitCodeError;
        }

        await Console.Out.WriteLineAsync($"A new network key set for client version '{clientVersion}' was written to '{path}'.").ConfigureAwait(false);
        return ExitCodeSuccess;
    }

    private static int PrintUsageError(string message)
    {
        Console.Error.WriteLine(message);
        Console.Error.WriteLine($"Usage: {WriteKeySetOption} <path> [{ClientVersionOption} <text>] [{ForceOption}]");
        return ExitCodeError;
    }

    private static void FindOtherKey(string keyFilePath)
    {
        var serializer = new SimpleModulusKeySerializer();

        if (serializer.TryDeserialize(keyFilePath, out var modulusKey, out var cryptKey, out var xorKey))
        {
            Console.WriteLine($"Loaded Key:");
            Console.WriteLine($"   Modulus: {string.Join(", ", modulusKey.Select(k => k.ToString()))}");
            Console.WriteLine($"     Crypt: {string.Join(", ", cryptKey.Select(k => k.ToString()))}");
            Console.WriteLine($"       XOR: {string.Join(", ", xorKey.Select(k => k.ToString()))}");
            var generator = new SimpleModulusKeyGenerator();
            var otherCryptKey = generator.FindOtherKey(modulusKey, cryptKey);
            var file = new FileInfo(keyFilePath);
            var otherFileName = GetOtherFileName(file.Name);
            var otherFilePath = file.DirectoryName is null ? otherFileName : Path.Combine(file.DirectoryName, otherFileName);

            Console.WriteLine($"Calculated Crypt Key: {string.Join(", ", otherCryptKey.Select(k => k.ToString()))}");
            Console.WriteLine($"To save the calculated key file '{otherFilePath}' press any key");
            Console.ReadKey(true);
            serializer.Serialize(otherFilePath, modulusKey, otherCryptKey, xorKey);
            Console.WriteLine("Key saved");
        }
        else
        {
            throw new ArgumentException("Keys could not be read, file too small?", nameof(keyFilePath));
        }
    }

    private static string GetOtherFileName(string fileName)
    {
        if (fileName.StartsWith("Enc", StringComparison.InvariantCultureIgnoreCase))
        {
            return fileName.Replace("Enc", "Dec", StringComparison.InvariantCultureIgnoreCase);
        }

        if (fileName.StartsWith("Dec", StringComparison.InvariantCultureIgnoreCase))
        {
            return fileName.Replace("Dec", "Enc", StringComparison.InvariantCultureIgnoreCase);
        }

        throw new ArgumentException("File name does not begin with 'Enc' or 'Dec'.", nameof(fileName));
    }

    private static async Task GenerateNewKeyPairAsync()
    {
        var generator = new SimpleModulusKeyGenerator();
        var result = await generator.GenerateKeysAsync().ConfigureAwait(false);

        Console.WriteLine("Generated key pair:");
        Console.WriteLine(result);
        Console.WriteLine(string.Empty);
        Console.WriteLine("If you want to save them, enter a number and hit enter. They will be saved as 'EncX.dat' and 'DecX.dat'.");
        if (int.TryParse(Console.ReadLine(), out int number))
        {
            var serializer = new SimpleModulusKeySerializer();
            serializer.Serialize($"Enc{number}.dat", result.ModulusKey, result.EncryptKey, result.XorKey);
            serializer.Serialize($"Dec{number}.dat", result.ModulusKey, result.DecryptKey, result.XorKey);
            Console.WriteLine("Keys saved, press any key to exit");
            Console.ReadKey(true);
        }
        else
        {
            Console.WriteLine("Not a valid number.");
        }
    }
}