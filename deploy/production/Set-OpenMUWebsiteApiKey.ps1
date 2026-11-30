#Requires -Version 7.0
<#
.SYNOPSIS
    Provisions the website API key OPENMU_WEBSITE_API_KEY of openmu.env in the OpenMU database.

.DESCRIPTION
    The admin panel creates API keys only interactively, so this script writes the key of the
    website (WebEngine) directly into the table admin."ApiKey" of the database openmu, connecting as
    the PostgreSQL superuser DB_ADMIN_USER with DB_ADMIN_PW (through PGPASSWORD, never on a command
    line). The key itself never reaches SQL, only its hash.

    The row is the one the admin panel would create (src/Web/AdminPanel/Services/ApiKeyManagementService.cs):
      Name              = webengine
      KeyHash           = base64 of SHA-256 of the UTF-8 key (ApiKeyGenerator.Hash in
                          src/Web/AdminPanel/Auth/ApiKeyGenerator.cs)
      KeyPrefix         = the first 12 characters of the key (ApiKeyGenerator.GetVisiblePrefix)
      Roles             = WebManager (AdminRoles.WebManager in src/Persistence/AdminAuth/AdminRoles.cs)
      AllowedToolGroups = website_status,website_register,website_ranking,website_character,website_login,website_change_password,website_character_services
      IsDisabled        = false
      CreatedAt         = now (UTC), Id = a new uuid

    The allowlist format is taken from ApiKeyManagementService.WebsitePermissionParameters.ToAllowlist
    (src/Web/AdminPanel/Services/ApiKeyManagementService.cs): the function names of
    src/Web/AdminPanel.Operations/Auth/WebsitePermissions.cs joined with ',' (no blanks) in the
    order of WebsitePermissions.All, stored in the column "AllowedToolGroups" and checked by
    AdminToolGroups.AllowsExplicitly (src/Web/AdminPanel.Operations/Auth/AdminToolGroups.cs).

    What it changes: inserts the webengine row, or updates the existing one in place when its hash,
    prefix, roles, allowlist or disabled flag differ. A row that already matches is left alone.
    A webengine key that an administrator disabled in the admin panel is enabled again (printed as
    a CHANGED line): disable or delete it there after this script if the website shall not work,
    and don't run this script again until then.
    Before an update, the old row (without its hash) is written to
    <SecretsDir>\backups\Set-OpenMUWebsiteApiKey-<yyyyMMdd-HHmmss>\webengine-row.json.

    How to undo: delete the key in the admin panel (API keys), or
      DELETE FROM admin."ApiKey" WHERE "Name" = 'webengine';
    An update can't restore the old key from the backup, because its hash isn't kept there; put the
    old key back into openmu.env and run this script again instead.

    Requires the schema of the OpenMU database, i.e. OpenMU has been started at least once.

.PARAMETER SecretsDir
    The production secrets folder; defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER DryRun
    Prints the planned actions and the queries it would run, and connects to nothing.

.EXAMPLE
    .\Set-OpenMUWebsiteApiKey.ps1 -SecretsDir D:\openmu-secrets
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,

    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptName = 'Set-OpenMUWebsiteApiKey'
$DatabaseName = 'openmu'
$KeyName = 'webengine'
$KeyRoles = 'WebManager'

# The order of WebsitePermissions.All, joined like WebsitePermissionParameters.ToAllowlist does.
$WebsiteFunctions = @(
    'website_status',
    'website_register',
    'website_ranking',
    'website_character',
    'website_login',
    'website_change_password',
    'website_character_services'
)
$AllowList = $WebsiteFunctions -join ','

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

# ApiKeyGenerator.Hash: base64 of the SHA-256 of the UTF-8 bytes of the key.
function Get-ApiKeyHash {
    param([Parameter(Mandatory)] [string] $Key)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return [System.Convert]::ToBase64String($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Key)))
    }
    finally {
        $sha.Dispose()
    }
}

# ApiKeyGenerator.GetVisiblePrefix: the first 12 characters of the key.
function Get-ApiKeyVisiblePrefix {
    param([Parameter(Mandatory)] [string] $Key)

    if ($Key.Length -le 12) {
        return $Key
    }

    return $Key.Substring(0, 12)
}

# Restricts a file or folder in the secrets folder to the current user.
function Set-OwnerOnlyAcl {
    param([Parameter(Mandatory)] [string] $Path)

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) {
        [void] $acl.RemoveAccessRule($rule)
    }

    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $inheritance = if (Test-Path -LiteralPath $Path -PathType Container) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($user, 'FullControl', $inheritance, 'None', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# Runs SQL through psql's standard input against the openmu database and returns the unaligned,
# tuples-only output lines. The password is only in PGPASSWORD, for the duration of the call.
function Invoke-Psql {
    param(
        [Parameter(Mandatory)] [hashtable] $Settings,
        [Parameter(Mandatory)] [string] $Sql
    )

    $psql = Join-Path $Settings['PG_BIN'] 'psql.exe'
    $arguments = @(
        '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-A', '-t', '-F', '|',
        '-h', $Settings['PG_HOST'], '-p', $Settings['PG_PORT'],
        '-U', $Settings['DB_ADMIN_USER'], '-d', $DatabaseName,
        '-f', '-'
    )

    $previousPassword = [System.Environment]::GetEnvironmentVariable('PGPASSWORD', [System.EnvironmentVariableTarget]::Process)
    $env:PGPASSWORD = $Settings['DB_ADMIN_PW']
    try {
        $output = "SET log_statement = 'none';`n$Sql" | & $psql @arguments
        $exitCode = $LASTEXITCODE
    }
    finally {
        # Removes the variable, or puts back a value the calling session had before.
        [System.Environment]::SetEnvironmentVariable('PGPASSWORD', $previousPassword, [System.EnvironmentVariableTarget]::Process)
    }

    if ($exitCode -ne 0) {
        throw "psql exited with code $exitCode."
    }

    # PowerShell unrolls the lines on return, so a one-line answer arrives as a plain string:
    # every caller wraps the call in @().
    return @($output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function ConvertTo-SqlLiteral {
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Value)

    return "'" + $Value.Replace("'", "''") + "'"
}

try {
    if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
        throw 'No secrets folder: pass -SecretsDir or set the environment variable OPENMU_SECRETS_DIR.'
    }

    if (-not (Test-Path -LiteralPath $SecretsDir -PathType Container)) {
        throw "The secrets folder '$SecretsDir' does not exist."
    }

    $envFile = Join-Path $SecretsDir 'openmu.env'
    $settings = Read-EnvFile -Path $envFile -RequiredKeys @('PG_HOST', 'PG_PORT', 'PG_BIN', 'DB_ADMIN_USER', 'DB_ADMIN_PW', 'OPENMU_WEBSITE_API_KEY')
    Write-Output "OK: read $envFile"

    $apiKey = $settings['OPENMU_WEBSITE_API_KEY']
    if ($apiKey -cnotmatch '^omu_[A-Za-z0-9_-]{43}$') {
        throw "OPENMU_WEBSITE_API_KEY doesn't have the format of OpenMU's ApiKeyGenerator ('omu_' and 43 characters of base64url)."
    }

    $keyHash = Get-ApiKeyHash -Key $apiKey
    $keyPrefix = Get-ApiKeyVisiblePrefix -Key $apiKey
    $apiKey = $null

    $hashLiteral = ConvertTo-SqlLiteral $keyHash
    $prefixLiteral = ConvertTo-SqlLiteral $keyPrefix
    $nameLiteral = ConvertTo-SqlLiteral $KeyName
    $rolesLiteral = ConvertTo-SqlLiteral $KeyRoles
    $allowListLiteral = ConvertTo-SqlLiteral $AllowList

    $schemaQuery = @"
SELECT (to_regclass('admin."ApiKey"') IS NOT NULL)
   AND (SELECT count(*) FROM information_schema.columns
        WHERE table_schema = 'admin' AND table_name = 'ApiKey'
          AND column_name IN ('Id', 'Name', 'KeyHash', 'KeyPrefix', 'Roles', 'AllowedToolGroups', 'IsDisabled', 'CreatedAt')) = 8;
"@

    # Rows named webengine, whether each matches and is disabled, and keys of other names with the same hash.
    $stateQueryTemplate = @"
SELECT 'row', "Id", ("KeyHash" = {0} AND "KeyPrefix" = {1} AND "Roles" = {2} AND "AllowedToolGroups" = {3}), "IsDisabled"
FROM admin."ApiKey" WHERE "Name" = {4};
SELECT 'conflict', count(*) FROM admin."ApiKey" WHERE "KeyHash" = {0} AND "Name" <> {4};
"@
    $insertTemplate = @"
INSERT INTO admin."ApiKey" ("Id", "Name", "KeyHash", "KeyPrefix", "Roles", "AllowedToolGroups", "IsDisabled", "CreatedAt")
VALUES (gen_random_uuid(), {4}, {0}, {1}, {2}, {3}, FALSE, now());
"@
    $backupQueryTemplate = @"
SELECT json_build_object('Id', "Id", 'Name', "Name", 'KeyPrefix', "KeyPrefix", 'Roles', "Roles",
       'AllowedToolGroups', "AllowedToolGroups", 'IsDisabled', "IsDisabled", 'CreatedAt', "CreatedAt")
FROM admin."ApiKey" WHERE "Id" = '{5}';
"@
    $updateTemplate = @"
UPDATE admin."ApiKey"
SET "KeyHash" = {0}, "KeyPrefix" = {1}, "Roles" = {2}, "AllowedToolGroups" = {3}, "IsDisabled" = FALSE
WHERE "Id" = '{5}';
"@

    if ($DryRun) {
        $placeholders = @("'<hash of OPENMU_WEBSITE_API_KEY>'", "'<first 12 characters of OPENMU_WEBSITE_API_KEY>'", $rolesLiteral, $allowListLiteral, $nameLiteral, '<Id>')
        $target = "$($settings['DB_ADMIN_USER'])@$($settings['PG_HOST']):$($settings['PG_PORT'])/$DatabaseName"
        Write-Output "WOULD: connect with $(Join-Path $settings['PG_BIN'] 'psql.exe') as $target (password through PGPASSWORD)"
        Write-Output "WOULD: check the schema: $($schemaQuery -replace '\s+', ' ')"
        Write-Output "WOULD: query the existing key: $(($stateQueryTemplate -f $placeholders) -replace '\s+', ' ')"
        Write-Output "WOULD: if there is no $KeyName key, insert it: $(($insertTemplate -f $placeholders) -replace '\s+', ' ')"
        Write-Output "WOULD: if the $KeyName key differs, back it up without its hash to $(Join-Path $SecretsDir "backups\$ScriptName-<yyyyMMdd-HHmmss>\webengine-row.json"): $(($backupQueryTemplate -f $placeholders) -replace '\s+', ' ')"
        Write-Output "WOULD: then update it in place: $(($updateTemplate -f $placeholders) -replace '\s+', ' ')"
        Write-Output "WOULD: if the $KeyName key matches, change nothing"
        exit 0
    }

    $psqlPath = Join-Path $settings['PG_BIN'] 'psql.exe'
    if (-not (Test-Path -LiteralPath $psqlPath -PathType Leaf)) {
        throw "psql was not found at '$psqlPath' (PG_BIN)."
    }

    $schema = @(Invoke-Psql -Settings $settings -Sql $schemaQuery)
    if ($schema.Count -ne 1 -or $schema[0] -ne 't') {
        throw "The table admin.""ApiKey"" with the expected columns doesn't exist in the database $DatabaseName. Start OpenMU once, so it creates its schema, and run this script again."
    }

    Write-Output "OK: the table admin.""ApiKey"" exists"

    $values = @($hashLiteral, $prefixLiteral, $rolesLiteral, $allowListLiteral, $nameLiteral, '')
    $state = @(Invoke-Psql -Settings $settings -Sql ($stateQueryTemplate -f $values))
    # A list, because @() would flatten a single row into its fields.
    $rows = New-Object 'System.Collections.Generic.List[string[]]'
    $conflicts = New-Object 'System.Collections.Generic.List[int]'
    foreach ($line in $state) {
        $fields = $line.Split('|')
        if ($fields[0] -eq 'row') {
            $rows.Add($fields)
        }
        elseif ($fields[0] -eq 'conflict' -and $fields.Count -eq 2 -and $fields[1] -match '^[0-9]+$') {
            $conflicts.Add([int] $fields[1])
        }
        else {
            throw 'Unexpected answer of the database to the key query.'
        }
    }

    if ($conflicts.Count -ne 1) {
        throw 'Unexpected answer of the database to the key query.'
    }

    if ($conflicts[0] -gt 0) {
        throw "Another API key than '$KeyName' has the hash of OPENMU_WEBSITE_API_KEY; remove it in the admin panel or use another key."
    }

    if ($rows.Count -gt 1) {
        throw "There are $($rows.Count) API keys named '$KeyName'; delete all but one in the admin panel and run this script again."
    }

    if ($rows.Count -eq 0) {
        [void] (Invoke-Psql -Settings $settings -Sql ($insertTemplate -f $values))
        Write-Output "CHANGED: created the API key '$KeyName' (role $KeyRoles, functions $AllowList)"
        exit 0
    }

    $id = $rows[0][1]
    if ($id -notmatch '^[0-9a-fA-F-]{36}$') {
        throw 'Unexpected answer of the database to the key query.'
    }

    if ($rows[0].Count -ne 4 -or $rows[0][2] -notin @('t', 'f') -or $rows[0][3] -notin @('t', 'f')) {
        throw 'Unexpected answer of the database to the key query.'
    }

    $keyMatches = $rows[0][2] -eq 't'
    $disabled = $rows[0][3] -eq 't'
    if ($keyMatches -and -not $disabled) {
        Write-Output "OK: the API key '$KeyName' is up to date (role $KeyRoles, functions $AllowList)"
        exit 0
    }

    $values[5] = $id
    $backupRow = @(Invoke-Psql -Settings $settings -Sql ($backupQueryTemplate -f $values))
    if ($backupRow.Count -ne 1) {
        throw "The API key '$KeyName' could not be read for the backup."
    }

    $backupRoot = Join-Path $SecretsDir 'backups'
    if (-not (Test-Path -LiteralPath $backupRoot -PathType Container)) {
        [void] (New-Item -ItemType Directory -Path $backupRoot)
        Set-OwnerOnlyAcl -Path $backupRoot
    }

    $backupDir = Join-Path $backupRoot "$ScriptName-$((Get-Date).ToString('yyyyMMdd-HHmmss'))"
    [void] (New-Item -ItemType Directory -Path $backupDir)
    Set-OwnerOnlyAcl -Path $backupDir
    $backupFile = Join-Path $backupDir 'webengine-row.json'
    [System.IO.File]::WriteAllText($backupFile, $backupRow[0] + [System.Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    Set-OwnerOnlyAcl -Path $backupFile
    Write-Output "OK: backed up the old API key '$KeyName' (without its hash) to $backupDir"

    [void] (Invoke-Psql -Settings $settings -Sql ($updateTemplate -f $values))
    if ($keyMatches) {
        Write-Output "CHANGED: re-enabled the API key '$KeyName', which was disabled (role $KeyRoles, functions $AllowList)"
    }
    else {
        Write-Output "CHANGED: updated the API key '$KeyName' (role $KeyRoles, functions $AllowList)"
    }
    exit 0
}
catch {
    Write-Output "ERROR: $($_.Exception.Message)"
    exit 1
}
