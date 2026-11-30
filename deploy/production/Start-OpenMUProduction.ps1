#Requires -Version 7.0
<#
.SYNOPSIS
    Starts the OpenMU server for production, with its credentials taken from the secrets folder.

.DESCRIPTION
    Reads openmu.env from the secrets folder and starts
    'dotnet run --no-build --no-launch-profile --project <RepoRoot>\src\Startup\MUnique.OpenMU.Startup.csproj'
    in the foreground, from <RepoRoot>, and returns its exit code. The server has to be built before.

    --no-launch-profile keeps src/Startup/Properties/launchSettings.json out of the way, which would
    otherwise override the environment with ASPNETCORE_URLS=http://+:80 and
    ASPNETCORE_ENVIRONMENT=Development.

    The child process inherits these variables, which are set in the process environment of this
    script only and never printed:
      DB_ADMIN_USER, DB_ADMIN_PW, DB_ACCOUNT_PW, DB_CONFIG_PW, DB_FRIEND_PW, DB_GUILD_PW,
      OPENMU_ADMIN_USER, OPENMU_ADMIN_PASSWORD (the bootstrap administrator, which ends the setup
      mode of the admin panel), OPENMU_NETWORK_KEYS_FILE,
      ASPNETCORE_URLS (= OPENMU_ADMIN_URL), ASPNETCORE_ENVIRONMENT (= -Environment).
    It removes OPENMU_MCP_ENABLED and OPENMU_ACTOR_PORT, so neither the MCP endpoint nor the test
    actor control endpoint is enabled by a leftover variable.
    It also removes every inherited variable that could add or change a Kestrel binding: Kestrel__*
    (also with the prefix ASPNETCORE_ or DOTNET_), URLS, HTTP_PORTS, HTTPS_PORTS, ASPNETCORE_HTTP_PORTS,
    ASPNETCORE_HTTPS_PORTS, DOTNET_HTTP_PORTS, DOTNET_HTTPS_PORTS and DOTNET_URLS. On top of that it
    passes --urls=<OPENMU_ADMIN_URL> as the last argument: the command line is the last configuration
    source of WebApplication.CreateBuilder, so it wins over every environment variable and appsettings
    file. An OpenMU argument that sets urls, http_ports, https_ports or a Kestrel key through the command
    line (--urls, /urls, --Kestrel:..., ...) is refused.

    The admin panel and the website API listen only on OPENMU_ADMIN_URL. A host other than
    127.0.0.1, localhost or [::1] is refused unless -AllowRemoteAdmin is given.

    What it changes: nothing persistent. The variables are restored to their previous values when
    the server exits, so the calling session is left as it was. To undo, stop the server.

.PARAMETER SecretsDir
    The production secrets folder; defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER RepoRoot
    The root of the OpenMU repository; defaults to the repository which holds this script.

.PARAMETER Environment
    The ASP.NET Core environment; defaults to Production.

.PARAMETER AllowRemoteAdmin
    Allows an OPENMU_ADMIN_URL whose host is not a loopback address.

.PARAMETER DryRun
    Prints the checks, the names of the variables and the command, and starts nothing.

.PARAMETER OpenMUArguments
    Arguments for OpenMU, appended after '--', e.g. -autostart -resolveIP:public. An argument
    whose name starts like a parameter of this script (e.g. -e, -d, -s, -r, -a) has to be quoted,
    e.g. '-demo'.

.EXAMPLE
    .\Start-OpenMUProduction.ps1 -SecretsDir D:\openmu-secrets -autostart -resolveIP:public
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,

    [string] $RepoRoot = (Join-Path $PSScriptRoot '..\..'),

    [ValidateNotNullOrEmpty()]
    [string] $Environment = 'Production',

    [switch] $AllowRemoteAdmin,

    [switch] $DryRun,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $OpenMUArguments = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Reads an env file of the secrets folder (format: deploy/production/secrets-layout.json, envFileSyntax).
# Errors name the line number or the key, never a value.
function Read-EnvFile {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [string[]] $RequiredKeys = @()
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "The env file '$Path' does not exist."
    }

    $encoding = New-Object System.Text.UTF8Encoding($false, $true)
    try {
        $lines = [System.IO.File]::ReadAllLines($Path, $encoding)
    }
    catch {
        throw "The env file '$Path' is not valid UTF-8."
    }

    $values = @{}
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $lineNumber = $i + 1
        $line = $lines[$i]
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) {
            continue
        }

        $separator = $line.IndexOf('=')
        if ($separator -lt 0) {
            throw "Line $lineNumber of '$Path' is malformed: it is not KEY=VALUE."
        }

        $key = $line.Substring(0, $separator).Trim()
        if ($key -cnotmatch '^[A-Z][A-Z0-9_]*$') {
            throw "Line $lineNumber of '$Path' is malformed: the key is not a valid name."
        }

        if ($values.ContainsKey($key)) {
            throw "Line $lineNumber of '$Path' repeats the key $key."
        }

        $values[$key] = $line.Substring($separator + 1).Trim()
    }

    foreach ($requiredKey in $RequiredKeys) {
        if (-not $values.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($values[$requiredKey])) {
            throw "The env file '$Path' has no value for the required key $requiredKey."
        }
    }

    return $values
}

# Checks every address of an ASPNETCORE_URLS value; only loopback hosts count as local.
# The raw text is checked, not System.Uri: Kestrel parses the addresses with its own
# BindingAddress parser, which knows no user info and binds every host that is neither
# 'localhost' nor an IP address to all interfaces (e.g. 'http://x@127.0.0.1:8080'). So the host
# between '://' and the port has to be literally localhost, 127.0.0.1 or [::1], and nothing else
# than an optional port and a trailing '/' may follow.
function Test-LoopbackUrls {
    param([Parameter(Mandatory)] [string] $Urls)

    $addresses = @($Urls.Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 0 })
    if ($addresses.Count -eq 0) {
        return $false
    }

    foreach ($address in $addresses) {
        if ($address -notmatch '^(?i:https?)://(?:(?i:localhost)|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?/?\z') {
            return $false
        }
    }

    return $true
}

$credentialKeys = @(
    'DB_ADMIN_USER',
    'DB_ADMIN_PW',
    'DB_ACCOUNT_PW',
    'DB_CONFIG_PW',
    'DB_FRIEND_PW',
    'DB_GUILD_PW',
    'OPENMU_ADMIN_USER',
    'OPENMU_ADMIN_PASSWORD'
)
$removedVariables = @('OPENMU_MCP_ENABLED', 'OPENMU_ACTOR_PORT')
# Variables that bind Kestrel next to ASPNETCORE_URLS; removed from the child environment.
# Unprefixed variables are a configuration source of WebApplication.CreateBuilder as well (the keys urls,
# http_ports and https_ports).
$bindingVariables = @('URLS', 'HTTP_PORTS', 'HTTPS_PORTS', 'ASPNETCORE_HTTP_PORTS', 'ASPNETCORE_HTTPS_PORTS',
    'DOTNET_HTTP_PORTS', 'DOTNET_HTTPS_PORTS', 'DOTNET_URLS')
$bindingVariablePatterns = @('Kestrel__*', 'ASPNETCORE_Kestrel__*', 'DOTNET_Kestrel__*')

# Returns the names of the inherited variables of the process environment that bind Kestrel apart from
# ASPNETCORE_URLS (names compare case-insensitively, as on Windows and in the configuration binder).
function Get-InheritedBindingVariables {
    $names = @([System.Environment]::GetEnvironmentVariables([System.EnvironmentVariableTarget]::Process).Keys | ForEach-Object { [string] $_ })
    $found = @($names | Where-Object {
            $name = $_
            ($bindingVariables -contains $name) -or @($bindingVariablePatterns | Where-Object { $name -like $_ }).Count -gt 0
        })
    return $found | Sort-Object -Unique
}

try {
    if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
        throw 'No secrets folder: pass -SecretsDir or set the environment variable OPENMU_SECRETS_DIR.'
    }

    if (-not (Test-Path -LiteralPath $SecretsDir -PathType Container)) {
        throw "The secrets folder '$SecretsDir' does not exist."
    }

    $envFile = Join-Path $SecretsDir 'openmu.env'
    $settings = Read-EnvFile -Path $envFile -RequiredKeys ($credentialKeys + @('OPENMU_ADMIN_URL', 'OPENMU_NETWORK_KEYS_FILE'))
    Write-Output "OK: read $envFile"

    $networkKeysFile = $settings['OPENMU_NETWORK_KEYS_FILE']
    if (-not [System.IO.Path]::IsPathRooted($networkKeysFile)) {
        throw 'OPENMU_NETWORK_KEYS_FILE is not an absolute path.'
    }

    if (-not (Test-Path -LiteralPath $networkKeysFile -PathType Leaf)) {
        throw "The network keys file '$networkKeysFile' (OPENMU_NETWORK_KEYS_FILE) does not exist."
    }

    Write-Output "OK: network keys file $networkKeysFile exists"

    $adminUrl = $settings['OPENMU_ADMIN_URL']
    if (Test-LoopbackUrls -Urls $adminUrl) {
        Write-Output "OK: admin panel listens on $adminUrl only"
    }
    elseif ($AllowRemoteAdmin) {
        Write-Warning "The admin panel listens on $adminUrl, which is reachable from other hosts (-AllowRemoteAdmin)."
    }
    else {
        throw "OPENMU_ADMIN_URL '$adminUrl' is not a loopback address (127.0.0.1, localhost or [::1]); pass -AllowRemoteAdmin to allow it."
    }

    $resolvedRepoRoot = [System.IO.Path]::GetFullPath($RepoRoot)
    $project = Join-Path $resolvedRepoRoot 'src\Startup\MUnique.OpenMU.Startup.csproj'
    if (-not (Test-Path -LiteralPath $project -PathType Leaf)) {
        throw "The project '$project' does not exist; check -RepoRoot."
    }

    $variables = [ordered]@{}
    foreach ($key in $credentialKeys) {
        $variables[$key] = $settings[$key]
    }

    $variables['OPENMU_NETWORK_KEYS_FILE'] = $networkKeysFile
    $variables['ASPNETCORE_URLS'] = $adminUrl
    $variables['ASPNETCORE_ENVIRONMENT'] = $Environment

    # PowerShell splits an unbound '-name:value' into '-name:' and 'value'; join them again.
    $openMUArgumentList = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt @($OpenMUArguments).Count; $i++) {
        $argument = [string] $OpenMUArguments[$i]
        if ($argument -match '^-[^:\s]+:$' -and $i + 1 -lt @($OpenMUArguments).Count) {
            $i++
            $argument += [string] $OpenMUArguments[$i]
        }

        # The command line configuration provider reads --key, --key=value and /key; such an argument could
        # bind Kestrel next to OPENMU_ADMIN_URL.
        if ($argument -match '^(?:--|/)(?i:urls|http_ports|https_ports|kestrel)(?:[:=_]|$)') {
            throw "The OpenMU argument '$argument' would change the Kestrel bindings; set OPENMU_ADMIN_URL instead."
        }

        $openMUArgumentList.Add($argument)
    }

    # Last on the command line, so that it is the last configuration source and wins.
    $openMUArgumentList.Add("--urls=$adminUrl")

    $dotnetArguments = @('run', '--no-build', '--no-launch-profile', '--project', $project, '--') + $openMUArgumentList.ToArray()
    $commandLine = 'dotnet ' + (($dotnetArguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' ')

    $removedNames = @($removedVariables) + @(Get-InheritedBindingVariables | Where-Object { $removedVariables -notcontains $_ })

    if ($DryRun) {
        foreach ($name in $variables.Keys) {
            Write-Output "WOULD: set the environment variable $name"
        }

        foreach ($name in $removedNames) {
            Write-Output "WOULD: remove the environment variable $name"
        }

        Write-Output "WOULD: remove every inherited variable named $(($bindingVariablePatterns + $bindingVariables) -join ', ') (found: $(@($removedNames | Where-Object { $removedVariables -notcontains $_ }).Count))"

        Write-Output "WOULD: run in $resolvedRepoRoot`: $commandLine"
        exit 0
    }

    if ($null -eq (Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue)) {
        throw 'dotnet was not found on the PATH.'
    }

    $previous = @{}
    foreach ($name in @($variables.Keys) + $removedNames) {
        $previous[$name] = [System.Environment]::GetEnvironmentVariable($name, [System.EnvironmentVariableTarget]::Process)
    }

    Push-Location -LiteralPath $resolvedRepoRoot
    try {
        foreach ($name in $variables.Keys) {
            [System.Environment]::SetEnvironmentVariable($name, $variables[$name], [System.EnvironmentVariableTarget]::Process)
        }

        foreach ($name in $removedNames) {
            [System.Environment]::SetEnvironmentVariable($name, $null, [System.EnvironmentVariableTarget]::Process)
        }

        Write-Output "OK: starting in $resolvedRepoRoot`: $commandLine"
        & dotnet @dotnetArguments
        $exitCode = $LASTEXITCODE
    }
    finally {
        foreach ($name in $previous.Keys) {
            [System.Environment]::SetEnvironmentVariable($name, $previous[$name], [System.EnvironmentVariableTarget]::Process)
        }

        Pop-Location
    }

    if ($exitCode -ne 0) {
        Write-Output "ERROR: OpenMU exited with code $exitCode"
    }

    exit $exitCode
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
