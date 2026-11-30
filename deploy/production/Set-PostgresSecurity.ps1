#Requires -Version 7.0
<#
.SYNOPSIS
    Applies the OpenMU database passwords from openmu.env and locks the PostgreSQL server down to local connections.

.DESCRIPTION
    Reads <SecretsDir>\openmu.env (written by New-OpenMUSecrets.ps1) and changes, on the PostgreSQL server at
    PG_HOST:PG_PORT:
      - The password of the roles account, config, friend, guild and DB_ADMIN_USER (the superuser, changed last), each
        only when a login with the password of openmu.env fails. The SQL is sent on psql's standard input in a session
        that first runs, each as its own statement, SET log_statement = 'none', SET log_min_duration_statement = -1,
        SET log_min_error_statement = panic, SET log_transaction_sample_rate = 0 and SET log_min_duration_sample = -1,
        so that no server log line carries the statement. Rows of the openmu database and other roles are not touched.
      - password_encryption = 'scram-sha-256' and listen_addresses = 'localhost' through ALTER SYSTEM (written to
        postgresql.auto.conf; postgresql.conf is not edited), followed by pg_reload_conf().
      - With -RestartService: restarts PG_SERVICE so that listen_addresses takes effect, then checks it.
    It reads pg_hba.conf (folder PG_DATA) and warns about every rule whose address is not local, 127.0.0.1/32 or ::1/128;
    it does not edit that file. Stop the OpenMU server before running this script: a role password change breaks its
    open connections and its connection settings must be updated to the new passwords. Before a role password changes
    it checks the processes (Win32_Process) for MUnique.OpenMU.Startup.exe and for a dotnet process with
    MUnique.OpenMU.Startup on its command line; it stops when one runs, when the query fails or when the command line of
    a dotnet process is not readable (run elevated then).

    Before a change it writes the undo data to <SecretsDir>\backups\Set-PostgresSecurity-<yyyyMMdd-HHmmss>\ and prints
    that folder:
      - undo-settings.sql: ALTER SYSTEM statements that restore the previous configured values.
      - undo-roles.sql: ALTER ROLE statements that restore the previous password hashes (SCRAM verifiers).

    Undo: run the undo files of the backup folder with psql as the superuser (psql -X -f <file> -U postgres -d postgres),
    then SELECT pg_reload_conf(); and restart the service when listen_addresses changed. After undo-roles.sql the
    superuser password is the old one again.

    A second run changes nothing and prints OK: lines. -DryRun connects to nothing and writes nothing; it prints the
    planned actions and queries as WOULD: lines.

.PARAMETER SecretsDir
    The secrets folder that holds openmu.env. Defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER RestartService
    Restarts the PostgreSQL service when listen_addresses is not yet in effect.

.PARAMETER DryRun
    Prints the planned actions as WOULD: lines; connects to nothing, writes nothing, and exits 0.
#>
[CmdletBinding()]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,
    [switch] $RestartService,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$EnvFileName = 'openmu.env'
$ScriptName = 'Set-PostgresSecurity'
# The public default superuser password of a fresh installation. Not a secret; used only after an authentication failure.
$DefaultAdminPassword = 'admin'
$AppDatabase = 'openmu'
$StartupProcessName = 'MUnique.OpenMU.Startup'
# Sent first, each as its own statement, in every session whose SQL carries a password or a password hash, so that
# neither statement logging nor error, duration or sample logging writes the statement to the server log.
$NoLogStatements = @(
    "SET log_statement = 'none';",
    'SET log_min_duration_statement = -1;',
    'SET log_min_error_statement = panic;',
    'SET log_transaction_sample_rate = 0;',
    'SET log_min_duration_sample = -1;')
$RequiredKeys = @('PG_HOST', 'PG_PORT', 'PG_BIN', 'PG_DATA', 'PG_SERVICE', 'DB_ADMIN_USER', 'DB_ADMIN_PW',
    'DB_ACCOUNT_PW', 'DB_CONFIG_PW', 'DB_FRIEND_PW', 'DB_GUILD_PW')
# Roles in the order they are changed; the superuser (DB_ADMIN_USER) is appended last.
$AppRoles = [ordered]@{ account = 'DB_ACCOUNT_PW'; config = 'DB_CONFIG_PW'; friend = 'DB_FRIEND_PW'; guild = 'DB_GUILD_PW' }
$DesiredSettings = [ordered]@{ password_encryption = 'scram-sha-256'; listen_addresses = 'localhost' }

$script:SecretValues = @()
$script:BackupDir = $null

function Write-Line([string] $Prefix, [string] $Text) {
    Write-Host "${Prefix}: $(Hide-Secrets $Text)"
}

function Hide-Secrets([string] $Text) {
    # Last line of defence: no known secret value ever reaches the output.
    foreach ($secret in $script:SecretValues) {
        if (-not [string]::IsNullOrEmpty($secret)) {
            $Text = $Text.Replace($secret, '***')
        }
    }

    return $Text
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

function New-OwnerOnlyFile {
    # Creates an empty file, restricts it, then writes the content.
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Content)

    [System.IO.File]::WriteAllBytes($Path, [byte[]]::new(0))
    Set-OwnerOnlyAcl -Path $Path
    [System.IO.File]::WriteAllText($Path, $Content, [System.Text.UTF8Encoding]::new($false))
}

function Get-BackupDir {
    # Creates the backup folder of this run on first use.
    if ($null -eq $script:BackupDir) {
        $backupsRoot = Join-Path $script:SecretsPath 'backups'
        if (-not (Test-Path -LiteralPath $backupsRoot -PathType Container)) {
            [void](New-Item -ItemType Directory -Path $backupsRoot)
            Set-OwnerOnlyAcl -Path $backupsRoot
        }

        $folder = Join-Path $backupsRoot "$ScriptName-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        [void](New-Item -ItemType Directory -Path $folder)
        Set-OwnerOnlyAcl -Path $folder
        $script:BackupDir = $folder
        Write-Line 'CHANGED' "undo data is written to $folder"
    }

    return $script:BackupDir
}

function Add-BackupContent {
    param([Parameter(Mandatory)] [string] $FileName, [Parameter(Mandatory)] [string] $Content)

    $path = Join-Path (Get-BackupDir) $FileName
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        [System.IO.File]::AppendAllText($path, $Content, [System.Text.UTF8Encoding]::new($false))
    }
    else {
        New-OwnerOnlyFile -Path $path -Content $Content
    }
}

function Invoke-Psql {
    # Runs SQL from standard input. The password goes only through PGPASSWORD, set here and removed in finally.
    param(
        [Parameter(Mandatory)] [string] $User,
        [Parameter(Mandatory)] [string] $Password,
        [Parameter(Mandatory)] [string] $Database,
        [Parameter(Mandatory)] [string] $Sql
    )

    $arguments = @('-X', '-q', '-v', 'ON_ERROR_STOP=1', '-w', '-A', '-t', '-F', '|',
        '-h', $script:PgHost, '-p', $script:PgPort, '-U', $User, '-d', $Database, '-f', '-')
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $env:PGPASSWORD = $Password
        $env:PGCONNECT_TIMEOUT = '10'
        $output = $Sql | & $script:Psql @arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        Remove-Item -Path 'Env:PGPASSWORD' -ErrorAction SilentlyContinue
        Remove-Item -Path 'Env:PGCONNECT_TIMEOUT' -ErrorAction SilentlyContinue
        $ErrorActionPreference = $previousPreference
    }

    $lines = @($output | ForEach-Object { Hide-Secrets "$_" } | Where-Object { $_ -ne '' })
    $text = $lines -join "`n"
    return [pscustomobject]@{
        Success    = ($exitCode -eq 0)
        AuthFailed = ($exitCode -ne 0 -and $text -match 'password authentication failed|authentication failed for user')
        Lines      = $lines
        Text       = $text
    }
}

function Assert-PsqlSuccess($Result, [string] $What) {
    if (-not $Result.Success) {
        throw "$What failed: $($Result.Text)"
    }
}

function Invoke-AdminSql([string] $Sql, [string] $What) {
    $result = Invoke-Psql -User $script:AdminUser -Password $script:AdminPassword -Database 'postgres' -Sql $Sql
    Assert-PsqlSuccess $result $What
    return $result.Lines
}

function Test-RoleLogin([string] $Role, [string] $Password) {
    $result = Invoke-Psql -User $Role -Password $Password -Database $AppDatabase -Sql 'SELECT 1;'
    if ($result.Success) {
        return $true
    }

    if ($result.AuthFailed) {
        return $false
    }

    throw "The login test of role $Role failed for a reason other than authentication: $($result.Text)"
}

function Get-NoLogPrefix([string] $LineEnd) {
    return ($NoLogStatements | ForEach-Object { "$_$LineEnd" }) -join ''
}

function Get-OpenMUServerProcessIds {
    # Returns the ids of running OpenMU server processes: MUnique.OpenMU.Startup.exe, or dotnet with
    # MUnique.OpenMU.Startup(.dll) on its command line. Fails closed: when the process query fails or the command line
    # of a dotnet process cannot be read, it throws instead of reporting that no server runs.
    try {
        $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$StartupProcessName.exe' OR Name = 'dotnet.exe'" -ErrorAction Stop)
    }
    catch {
        throw "The process query (Win32_Process) failed, so it is unknown whether the OpenMU server runs: $($_.Exception.Message)"
    }

    $ids = @()
    foreach ($process in $processes) {
        if ("$($process.Name)" -ieq "$StartupProcessName.exe") {
            $ids += $process.ProcessId
            continue
        }

        if ([string]::IsNullOrEmpty("$($process.CommandLine)")) {
            throw "The command line of dotnet process $($process.ProcessId) is not readable, so it is unknown whether it is the OpenMU server; run elevated."
        }

        if ("$($process.CommandLine)" -match [regex]::Escape($StartupProcessName)) {
            $ids += $process.ProcessId
        }
    }

    return , $ids
}

function Get-SettingsQuery {
    $names = ($DesiredSettings.Keys | ForEach-Object { "'$_'" }) -join ', '
    return @"
SELECT s.name, s.setting,
       coalesce(f.setting, ''), coalesce(f.sourcefile, '')
FROM pg_settings s
LEFT JOIN LATERAL (
    SELECT fs.setting, fs.sourcefile FROM pg_file_settings fs
    WHERE fs.name = s.name AND fs.error IS NULL
    ORDER BY fs.seqno DESC LIMIT 1) f ON true
WHERE s.name IN ($names)
ORDER BY s.name;
"@
}

function Get-HbaWarnings {
    # Returns a warning for every rule of pg_hba.conf whose address is not local, 127.0.0.1/32 or ::1/128.
    param([Parameter(Mandatory)] [string] $Path)

    $localAddresses = @('127.0.0.1/32', '::1/128')
    $localMasks = @{ '127.0.0.1' = '255.255.255.255'; '::1' = 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' }
    $warnings = [System.Collections.Generic.List[string]]::new()
    $lines = [System.IO.File]::ReadAllLines($Path)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $lineNumber = $i + 1
        $content = $lines[$i]
        $hash = $content.IndexOf('#')
        if ($hash -ge 0) {
            $content = $content.Substring(0, $hash)
        }

        $fields = @($content.Trim() -split '\s+' | Where-Object { $_ -ne '' })
        if ($fields.Count -eq 0) {
            continue
        }

        $type = $fields[0].ToLowerInvariant()
        if ($type -eq 'local') {
            continue
        }

        if ($type -like 'include*') {
            $warnings.Add("pg_hba.conf line ${lineNumber}: '$type' pulls in rules this script does not check")
            continue
        }

        if ($fields.Count -lt 4) {
            $warnings.Add("pg_hba.conf line ${lineNumber}: rule of type '$type' without an address")
            continue
        }

        $address = $fields[3].ToLowerInvariant()
        if ($address -in $localAddresses) {
            continue
        }

        if ($localMasks.ContainsKey($address) -and $fields.Count -ge 5 -and $fields[4].ToLowerInvariant() -eq $localMasks[$address]) {
            continue
        }

        $warnings.Add("pg_hba.conf line ${lineNumber}: type '$type' allows the non-local address '$($fields[3])'")
    }

    return $warnings
}

function Invoke-DryRun {
    $query = (Get-SettingsQuery) -replace '\s+', ' '
    Write-Line 'WOULD' "before a role password changes: check that no OpenMU server runs, with the query Get-CimInstance Win32_Process -Filter ""Name = '$StartupProcessName.exe' OR Name = 'dotnet.exe'"" (a dotnet process counts when its command line holds $StartupProcessName); stop when the query fails"
    Write-Line 'WOULD' "connect with psql ($script:Psql) as $script:AdminUser to database postgres at ${script:PgHost}:${script:PgPort} with DB_ADMIN_PW; after an authentication failure retry once with the public default password"
    Write-Line 'WOULD' "run query: $($query.Trim())"
    foreach ($name in $DesiredSettings.Keys) {
        Write-Line 'WOULD' "when the configured $name is not '$($DesiredSettings[$name])': write the previous value to <SecretsDir>\backups\$ScriptName-<yyyyMMdd-HHmmss>\undo-settings.sql, then run ALTER SYSTEM SET $name = '$($DesiredSettings[$name])'"
    }

    Write-Line 'WOULD' 'after an ALTER SYSTEM run query: SELECT pg_reload_conf();'
    Write-Line 'WOULD' "read $(Join-Path $script:PgData 'pg_hba.conf') (or query pg_hba_file_rules when it is not readable) and warn about every rule whose address is not local, 127.0.0.1/32 or ::1/128, without editing it"
    $roles = @($AppRoles.Keys) + $script:AdminUser
    foreach ($role in $roles) {
        $key = if ($role -eq $script:AdminUser) { 'DB_ADMIN_PW' } else { $AppRoles[$role] }
        Write-Line 'WOULD' "test a login as $role to database $AppDatabase with $key; when it fails with an authentication error: write the current hash to undo-roles.sql (query: SELECT rolpassword FROM pg_authid WHERE rolname = '$role';), send on psql standard input: $(Get-NoLogPrefix ' ')SET password_encryption = 'scram-sha-256'; ALTER ROLE $role WITH PASSWORD '<$key>'; then test the login again"
    }

    if ($RestartService) {
        Write-Line 'WOULD' "when listen_addresses is not yet in effect: restart service $script:PgService and check it with: SHOW listen_addresses;"
    }
    else {
        Write-Line 'WOULD' "when listen_addresses is not yet in effect: print that a restart of service $script:PgService is pending"
    }
}

function Invoke-Main {
    if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
        throw 'No secrets folder: pass -SecretsDir or set the environment variable OPENMU_SECRETS_DIR.'
    }

    $script:SecretsPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($SecretsDir)
    $envPath = Join-Path $script:SecretsPath $EnvFileName
    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        throw "$envPath does not exist; run New-OpenMUSecrets.ps1 first."
    }

    $settings = Read-EnvFile -Path $envPath
    foreach ($key in $RequiredKeys) {
        if (-not $settings.Contains($key) -or [string]::IsNullOrEmpty($settings[$key])) {
            throw "$EnvFileName is missing the required key $key."
        }
    }

    $secretKeys = @('DB_ADMIN_PW') + @($AppRoles.Values)
    $script:SecretValues = @($secretKeys | ForEach-Object { $settings[$_] })
    foreach ($key in $secretKeys) {
        # The passwords are embedded in SQL literals and in OpenMU connection strings.
        if ($settings[$key] -cnotmatch '^[A-Za-z0-9]+$') {
            throw "$EnvFileName key $key must contain only the characters [A-Za-z0-9]."
        }
    }

    if ($settings['PG_PORT'] -notmatch '^[0-9]{1,5}$') {
        throw "$EnvFileName key PG_PORT is not a port number."
    }

    if ($settings['DB_ADMIN_USER'] -cnotmatch '^[a-z_][a-z0-9_]*$') {
        throw "$EnvFileName key DB_ADMIN_USER is not a plain lower-case role name."
    }

    if ($AppRoles.Contains($settings['DB_ADMIN_USER'])) {
        throw "$EnvFileName key DB_ADMIN_USER must not name one of the OpenMU roles."
    }

    $script:PgHost = $settings['PG_HOST']
    $script:PgPort = $settings['PG_PORT']
    $script:PgData = $settings['PG_DATA']
    $script:PgService = $settings['PG_SERVICE']
    $script:AdminUser = $settings['DB_ADMIN_USER']
    $script:Psql = Join-Path $settings['PG_BIN'] 'psql.exe'

    if ($DryRun) {
        Invoke-DryRun
        return
    }

    if (-not (Test-Path -LiteralPath $script:Psql -PathType Leaf)) {
        throw "$script:Psql does not exist; check PG_BIN in $EnvFileName."
    }

    # Admin connection: the secrets password first, the public default only after an authentication failure.
    $script:AdminPassword = $settings['DB_ADMIN_PW']
    $probe = Invoke-Psql -User $script:AdminUser -Password $script:AdminPassword -Database 'postgres' -Sql 'SELECT 1;'
    if ($probe.Success) {
        Write-Line 'OK' "connected as $script:AdminUser with DB_ADMIN_PW"
    }
    elseif ($probe.AuthFailed) {
        $script:AdminPassword = $DefaultAdminPassword
        $probe = Invoke-Psql -User $script:AdminUser -Password $script:AdminPassword -Database 'postgres' -Sql 'SELECT 1;'
        Assert-PsqlSuccess $probe "The connection as $script:AdminUser (DB_ADMIN_PW and the public default password)"
        Write-Line 'OK' "connected as $script:AdminUser with the public default password"
    }
    else {
        throw "The connection as $script:AdminUser failed: $($probe.Text)"
    }

    # Server settings
    $rows = @(Invoke-AdminSql (Get-SettingsQuery) 'The settings query')
    $listenPending = $false
    $reloadNeeded = $false
    foreach ($row in $rows) {
        $parts = $row.Split('|')
        if ($parts.Count -lt 4) {
            throw "Unexpected settings row: $row"
        }

        $name, $running, $configured, $sourceFile = $parts[0], $parts[1], $parts[2], $parts[3]
        $desired = $DesiredSettings[$name]
        if ($configured -eq $desired) {
            Write-Line 'OK' "$name is configured as '$desired'"
        }
        else {
            if ($sourceFile -like '*postgresql.auto.conf') {
                $undo = "-- $name was '$configured' in postgresql.auto.conf (running value '$running')`r`nALTER SYSTEM SET $name = '$($configured.Replace("'", "''"))';`r`n"
            }
            else {
                $where = if ($sourceFile) { "'$configured' from $sourceFile" } else { 'not set in any configuration file' }
                $undo = "-- $name was $where (running value '$running')`r`nALTER SYSTEM RESET $name;`r`n"
            }

            Add-BackupContent -FileName 'undo-settings.sql' -Content $undo
            [void](Invoke-AdminSql "ALTER SYSTEM SET $name = '$desired';" "ALTER SYSTEM SET $name")
            $reloadNeeded = $true
            $previous = if ($configured) { "was '$configured'" } else { 'was not set in a configuration file' }
            Write-Line 'CHANGED' "$name set to '$desired' through ALTER SYSTEM ($previous)"
        }

        if ($name -eq 'listen_addresses' -and $running -ne $desired) {
            $listenPending = $true
        }
    }

    if ($reloadNeeded) {
        [void](Invoke-AdminSql 'SELECT pg_reload_conf();' 'pg_reload_conf()')
        Write-Line 'CHANGED' 'configuration reloaded'
    }

    # pg_hba.conf (read only)
    $hbaPath = Join-Path $script:PgData 'pg_hba.conf'
    $hbaWarnings = $null
    try {
        $hbaWarnings = @(Get-HbaWarnings -Path $hbaPath)
    }
    catch {
        $hbaRows = @(Invoke-AdminSql "SELECT line_number, type, coalesce(address, ''), coalesce(netmask, '') FROM pg_hba_file_rules WHERE type <> 'local' AND (address IS NULL OR NOT ((address = '127.0.0.1' AND netmask = '255.255.255.255') OR (address = '::1' AND netmask = 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')));" 'The pg_hba_file_rules query')
        $hbaWarnings = @($hbaRows | ForEach-Object {
                $p = $_.Split('|')
                "pg_hba.conf line $($p[0]): type '$($p[1])' allows the non-local address '$($p[2]) $($p[3])'"
            })
        Write-Line 'OK' "$hbaPath is not readable by this user; checked pg_hba_file_rules instead"
    }

    if (@($hbaWarnings).Count -eq 0) {
        Write-Line 'OK' 'pg_hba.conf allows only local, 127.0.0.1/32 and ::1/128'
    }
    else {
        foreach ($warning in $hbaWarnings) {
            Write-Line 'WARNING' "$warning (not edited)"
        }
    }

    # Role passwords, superuser last
    $roles = [ordered]@{}
    foreach ($role in $AppRoles.Keys) {
        $roles[$role] = $AppRoles[$role]
    }

    $roles[$script:AdminUser] = 'DB_ADMIN_PW'
    foreach ($role in $roles.Keys) {
        $key = $roles[$role]
        $password = $settings[$key]
        if (Test-RoleLogin $role $password) {
            Write-Line 'OK' "role $role logs in with $key"
            continue
        }

        $serverIds = Get-OpenMUServerProcessIds
        if (@($serverIds).Count -gt 0) {
            throw "Stop the OpenMU server ($StartupProcessName, process id $(@($serverIds) -join ', ')) before the password of role $role is changed."
        }

        $hashRows = @(Invoke-AdminSql "SELECT coalesce(rolpassword, '') FROM pg_authid WHERE rolname = '$role';" "The password hash query of role $role")
        if (@($hashRows).Count -eq 0) {
            throw "Role $role does not exist."
        }

        $oldHash = $hashRows[0]
        $undoRole = if ($oldHash) { "ALTER ROLE $role WITH PASSWORD '$($oldHash.Replace("'", "''"))';" } else { "ALTER ROLE $role WITH PASSWORD NULL;" }
        $prefix = Get-NoLogPrefix "`r`n"
        $backupPath = Join-Path (Get-BackupDir) 'undo-roles.sql'
        $content = if (Test-Path -LiteralPath $backupPath -PathType Leaf) { "$undoRole`r`n" } else { "$prefix$undoRole`r`n" }
        Add-BackupContent -FileName 'undo-roles.sql' -Content $content

        $sql = "$(Get-NoLogPrefix "`n")SET password_encryption = 'scram-sha-256';`nALTER ROLE $role WITH PASSWORD '$($password.Replace("'", "''"))';`n"
        [void](Invoke-AdminSql $sql "ALTER ROLE $role")
        if ($role -eq $script:AdminUser) {
            $script:AdminPassword = $password
        }

        if (-not (Test-RoleLogin $role $password)) {
            throw "Role $role still rejects $key after ALTER ROLE."
        }

        Write-Line 'CHANGED' "password of role $role set to $key; the login test passes"
    }

    # listen_addresses needs a restart
    if ($listenPending) {
        if ($RestartService) {
            Restart-Service -Name $script:PgService -Force
            $value = $null
            for ($attempt = 0; $attempt -lt 30; $attempt++) {
                $result = Invoke-Psql -User $script:AdminUser -Password $script:AdminPassword -Database 'postgres' -Sql 'SHOW listen_addresses;'
                if ($result.Success) {
                    $value = @($result.Lines)[0]
                    break
                }

                Start-Sleep -Seconds 1
            }

            if ($value -ne $DesiredSettings['listen_addresses']) {
                throw "After the restart of $script:PgService listen_addresses is '$value', not '$($DesiredSettings['listen_addresses'])'."
            }

            Write-Line 'CHANGED' "service $script:PgService restarted; listen_addresses is '$value'"
        }
        else {
            Write-Line 'WARNING' "restart pending: listen_addresses becomes '$($DesiredSettings['listen_addresses'])' after a restart of service $script:PgService (run again with -RestartService)"
        }
    }
    else {
        Write-Line 'OK' "listen_addresses is '$($DesiredSettings['listen_addresses'])' in the running server"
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
