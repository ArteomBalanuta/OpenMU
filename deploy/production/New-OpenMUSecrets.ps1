#Requires -Version 7.0
<#
.SYNOPSIS
    Creates or completes the OpenMU production secrets in the secrets folder.

.DESCRIPTION
    Changes:
      - Creates the secrets folder when it is missing (ACL: inheritance removed, only the current user).
      - Creates <SecretsDir>\openmu.env, or appends the keys it is missing. Every key of the "openmu.env" entry of
        secrets-layout.json is written: non-secret keys get their default, secret keys are generated from a
        cryptographic random source. Existing values are never changed. Only key names are printed, never values.
      - Runs the SimpleModulusKeyGenerator with --write-key-set when <SecretsDir>\network-keys.json is missing.
      - Every file it creates gets an ACL with inheritance removed and only the current user (full control).

    Undo:
      - Keys added by this script: remove their lines from openmu.env (or delete openmu.env if this script created it).
      - network-keys.json: delete the file if this script created it.
      A value already applied by another script (for example a PostgreSQL role password) must be rotated back with
      that script; deleting the key here does not undo it.

    A second run changes nothing and prints OK: lines. -DryRun writes nothing and runs nothing; it prints WOULD: lines.

.PARAMETER SecretsDir
    The secrets folder. Defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER RepoRoot
    The root of the OpenMU repository (holds src\SimpleModulusKeyGenerator). Defaults to two folders above this script.

.PARAMETER DryRun
    Prints the planned actions as WOULD: lines; writes nothing, runs nothing, and exits 0.
#>
[CmdletBinding()]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,
    [string] $RepoRoot,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$EnvFileName = 'openmu.env'
$NetworkKeysFileName = 'network-keys.json'
$GeneratorExitAlreadyPresent = 2

function Write-Line([string] $Prefix, [string] $Text) {
    Write-Host "${Prefix}: $Text"
}

function Read-EnvFile {
    # Reads a KEY=VALUE file (UTF-8). Errors name the line number, never the value.
    param([Parameter(Mandatory)] [string] $Path)

    $result = [ordered]@{}
    $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
    try {
        $text = [System.IO.File]::ReadAllText($Path, $strictUtf8)
    }
    catch [System.Text.DecoderFallbackException] {
        throw "$Path is not valid UTF-8."
    }

    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) {
        $text = $text.Substring(1)
    }

    $lines = $text -split "`r?`n"
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $lineNumber = $i + 1
        $line = $lines[$i].TrimStart()
        if ($line.Length -eq 0 -or $line.StartsWith('#')) {
            continue
        }

        $separator = $line.IndexOf('=')
        if ($separator -lt 1) {
            throw "${Path} line ${lineNumber}: expected KEY=VALUE."
        }

        $key = $line.Substring(0, $separator)
        if ($key -cnotmatch '^[A-Z][A-Z0-9_]*$') {
            throw "${Path} line ${lineNumber}: the key does not match ^[A-Z][A-Z0-9_]*$."
        }

        if ($result.Contains($key)) {
            throw "${Path} line ${lineNumber}: duplicate key $key."
        }

        $result[$key] = $line.Substring($separator + 1).Trim()
    }

    return $result
}

function New-RandomAlphanumeric([int] $Length) {
    # Rejection sampling keeps the distribution uniform over the 62 characters.
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    $limit = 256 - (256 % $alphabet.Length)
    $builder = [System.Text.StringBuilder]::new($Length)
    $buffer = [byte[]]::new(64)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        while ($builder.Length -lt $Length) {
            $rng.GetBytes($buffer)
            foreach ($b in $buffer) {
                if ($b -lt $limit -and $builder.Length -lt $Length) {
                    [void]$builder.Append($alphabet[$b % $alphabet.Length])
                }
            }
        }
    }
    finally {
        $rng.Dispose()
    }

    return $builder.ToString()
}

function New-WebsiteApiKey {
    # 'omu_' + base64url without padding of 32 random bytes (the format of OpenMU's ApiKeyGenerator).
    $bytes = [byte[]]::new(32)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }

    $encoded = [System.Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    return "omu_$encoded"
}

function Set-OwnerOnlyAcl {
    # Removes inheritance and grants only the current user full control.
    param([Parameter(Mandatory)] [string] $Path)

    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $isDirectory = Test-Path -LiteralPath $Path -PathType Container
    if ($isDirectory) {
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $inheritance = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    }
    else {
        $security = [System.Security.AccessControl.FileSecurity]::new()
        $inheritance = [System.Security.AccessControl.InheritanceFlags]::None
    }

    $security.SetAccessRuleProtection($true, $false)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $user,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $security.AddAccessRule($rule)

    if ($isDirectory) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]::new($Path), $security)
    }
    else {
        [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]::new($Path), $security)
    }
}

function Get-KeyDefinitions {
    # Mirrors the "openmu.env" keys of deploy/production/secrets-layout.json, in layout order.
    param([Parameter(Mandatory)] [string] $NetworkKeysPath)

    $alnum32 = { New-RandomAlphanumeric 32 }
    return @(
        [pscustomobject]@{ Name = 'PG_HOST'; Secret = $false; Value = { '127.0.0.1' } }
        [pscustomobject]@{ Name = 'PG_PORT'; Secret = $false; Value = { '5432' } }
        [pscustomobject]@{ Name = 'PG_BIN'; Secret = $false; Value = { 'C:\Program Files\PostgreSQL\17\bin' } }
        [pscustomobject]@{ Name = 'PG_DATA'; Secret = $false; Value = { 'C:\Program Files\PostgreSQL\17\data' } }
        [pscustomobject]@{ Name = 'PG_SERVICE'; Secret = $false; Value = { 'postgresql-x64-17' } }
        [pscustomobject]@{ Name = 'DB_ADMIN_USER'; Secret = $false; Value = { 'postgres' } }
        [pscustomobject]@{ Name = 'DB_ADMIN_PW'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'DB_ACCOUNT_PW'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'DB_CONFIG_PW'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'DB_FRIEND_PW'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'DB_GUILD_PW'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'OPENMU_ADMIN_USER'; Secret = $false; Value = { 'omu-admin' } }
        [pscustomobject]@{ Name = 'OPENMU_ADMIN_PASSWORD'; Secret = $true; Value = $alnum32 }
        [pscustomobject]@{ Name = 'OPENMU_ADMIN_URL'; Secret = $false; Value = { 'http://127.0.0.1:8080' } }
        [pscustomobject]@{ Name = 'OPENMU_WEBSITE_API_KEY'; Secret = $true; Value = { New-WebsiteApiKey } }
        [pscustomobject]@{ Name = 'OPENMU_NETWORK_KEYS_FILE'; Secret = $false; Value = { $NetworkKeysPath }.GetNewClosure() }
    )
}

function New-OwnerOnlyFile {
    # Creates an empty file, restricts it, then writes the content, so the content is never readable by others.
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Content)

    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllBytes($Path, [byte[]]::new(0))
    Set-OwnerOnlyAcl -Path $Path
    [System.IO.File]::WriteAllText($Path, $Content, $utf8)
}

function Invoke-Main {
    if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
        throw 'No secrets folder: pass -SecretsDir or set the environment variable OPENMU_SECRETS_DIR.'
    }

    if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
        # deploy\production\<this script> -> repository root
        $RepoRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
    }

    $secretsPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($SecretsDir)
    $repoPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($RepoRoot)
    $envPath = Join-Path $secretsPath $EnvFileName
    $networkKeysPath = Join-Path $secretsPath $NetworkKeysFileName
    $definitions = Get-KeyDefinitions -NetworkKeysPath $networkKeysPath

    # Secrets folder
    if (Test-Path -LiteralPath $secretsPath -PathType Container) {
        Write-Line 'OK' "secrets folder $secretsPath exists"
    }
    elseif (Test-Path -LiteralPath $secretsPath) {
        throw "$secretsPath exists but is not a folder."
    }
    elseif ($DryRun) {
        Write-Line 'WOULD' "create the secrets folder $secretsPath (only the current user)"
    }
    else {
        [void](New-Item -ItemType Directory -Path $secretsPath)
        Set-OwnerOnlyAcl -Path $secretsPath
        Write-Line 'CHANGED' "created the secrets folder $secretsPath (only the current user)"
    }

    # openmu.env
    $envExists = Test-Path -LiteralPath $envPath -PathType Leaf
    $existing = if ($envExists) { Read-EnvFile -Path $envPath } else { [ordered]@{} }
    $missing = @($definitions | Where-Object { -not $existing.Contains($_.Name) })
    foreach ($definition in $definitions) {
        if ($existing.Contains($definition.Name)) {
            Write-Line 'OK' "$EnvFileName has $($definition.Name)"
        }
    }

    if ($missing.Count -eq 0) {
        Write-Line 'OK' "$EnvFileName has every key"
    }
    elseif ($DryRun) {
        if (-not $envExists) {
            Write-Line 'WOULD' "create $envPath (only the current user)"
        }

        foreach ($definition in $missing) {
            $kind = if ($definition.Secret) { 'generated secret' } else { 'default value' }
            Write-Line 'WOULD' "add $($definition.Name) to $EnvFileName ($kind)"
        }
    }
    else {
        $builder = [System.Text.StringBuilder]::new()
        if (-not $envExists) {
            [void]$builder.Append("# OpenMU production secrets. Generated by New-OpenMUSecrets.ps1. Never commit this file.`r`n")
        }
        else {
            $current = [System.IO.File]::ReadAllText($envPath)
            if ($current.Length -gt 0 -and -not $current.EndsWith("`n")) {
                [void]$builder.Append("`r`n")
            }
        }

        foreach ($definition in $missing) {
            $value = & $definition.Value
            [void]$builder.Append("$($definition.Name)=$value`r`n")
        }

        if ($envExists) {
            [System.IO.File]::AppendAllText($envPath, $builder.ToString(), [System.Text.UTF8Encoding]::new($false))
        }
        else {
            New-OwnerOnlyFile -Path $envPath -Content $builder.ToString()
            Write-Line 'CHANGED' "created $envPath (only the current user)"
        }

        foreach ($definition in $missing) {
            Write-Line 'CHANGED' "added $($definition.Name) to $EnvFileName"
        }
    }

    # network-keys.json
    $projectPath = Join-Path $repoPath 'src\SimpleModulusKeyGenerator'
    $commandText = "dotnet run --project `"$projectPath`" -c Release -- --write-key-set `"$networkKeysPath`""
    if (Test-Path -LiteralPath $networkKeysPath -PathType Leaf) {
        Write-Line 'OK' "$NetworkKeysFileName exists"
    }
    elseif ($DryRun) {
        Write-Line 'WOULD' "run $commandText"
        Write-Line 'WOULD' "restrict $networkKeysPath to the current user"
    }
    else {
        if (-not (Test-Path -LiteralPath $projectPath -PathType Container)) {
            throw "The key generator project $projectPath does not exist; pass -RepoRoot."
        }

        if (-not (Get-Command -Name 'dotnet' -CommandType Application -ErrorAction SilentlyContinue)) {
            throw 'dotnet is not on the PATH.'
        }

        # The generator's output is not shown: it may describe key material.
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $null = & dotnet run --project $projectPath -c Release -- --write-key-set $networkKeysPath 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previousPreference
        }

        if ($exitCode -eq $GeneratorExitAlreadyPresent) {
            Write-Line 'OK' "$NetworkKeysFileName already exists (generator exit code 2)"
        }
        elseif ($exitCode -ne 0) {
            throw "The key generator failed with exit code $exitCode; run $commandText by hand to see its output."
        }
        elseif (-not (Test-Path -LiteralPath $networkKeysPath -PathType Leaf)) {
            throw "The key generator exited with 0 but $networkKeysPath does not exist."
        }
        else {
            Set-OwnerOnlyAcl -Path $networkKeysPath
            Write-Line 'CHANGED' "created $networkKeysPath (only the current user)"
        }
    }
}

try {
    Invoke-Main
    exit 0
}
catch {
    Write-Line 'ERROR' $_.Exception.Message
    exit 1
}
