#Requires -Version 7.0
<#
.SYNOPSIS
    Removes the connect server and game server endpoints of the original client (Season 6, Episode 3) from the OpenMU
    configuration, so that only the open-source client can connect.

.DESCRIPTION
    Changes, in the database openmu at PG_HOST:PG_PORT (connection as DB_ADMIN_USER with DB_ADMIN_PW from
    <SecretsDir>\openmu.env):
      - Selects the client definitions of config."GameClientDefinition" with Season 6 and Episode 3 (by these values,
        never by a fixed id).
      - Deletes, in one transaction, their rows of config."ConnectServerDefinition" and config."GameServerEndpoint".
        The client definition rows stay.
    Before the delete it writes every row it deletes (all columns, one JSON object per line) to
    <SecretsDir>\backups\Disable-OriginalClientEndpoints-<yyyyMMdd-HHmmss>\ and prints that folder:
      - ConnectServerDefinition.jsonl and GameServerEndpoint.jsonl: the deleted rows.
      - GameClientDefinition.jsonl: the selected client definitions (for reference; they are not changed).
    It prints the ports it removed. A second run finds nothing to delete and prints OK: lines.

    OpenMU loads this configuration at start: stop the server first. The script refuses to run while a process named
    MUnique.OpenMU.Startup, or a dotnet process with MUnique.OpenMU.Startup on its command line, is running, unless
    -Force is given. It also refuses (fails closed) when the process query fails or the command line of a dotnet process
    is not readable (run elevated then). Restart the server afterwards.

    Undo: Disable-OriginalClientEndpoints.ps1 -Restore <backup folder> re-inserts the backed-up rows in one transaction
    and skips rows whose Id exists. -Restore accepts only a folder under <SecretsDir>\backups\ whose ACL, and the ACL of
    its row files, grants access to no one but the current user, Administrators and SYSTEM, and whose owner is the
    current user or Administrators.

    -DryRun connects to nothing and writes nothing; it prints the planned actions and queries as WOULD: lines.

.PARAMETER SecretsDir
    The secrets folder that holds openmu.env. Defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER Restore
    A backup folder written by an earlier run, under <SecretsDir>\backups\ and owner-only. Re-inserts its rows instead
    of deleting.

.PARAMETER Force
    Runs even while the OpenMU server runs.

.PARAMETER DryRun
    Prints the planned actions as WOULD: lines; connects to nothing, writes nothing, and exits 0.
#>
[CmdletBinding()]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,
    [string] $Restore,
    [switch] $Force,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$EnvFileName = 'openmu.env'
$ScriptName = 'Disable-OriginalClientEndpoints'
$AppDatabase = 'openmu'
$StartupProcessName = 'MUnique.OpenMU.Startup'
$OriginalSeason = 6
$OriginalEpisode = 3
$RequiredKeys = @('PG_HOST', 'PG_PORT', 'PG_BIN', 'DB_ADMIN_USER', 'DB_ADMIN_PW')
$UuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

# The endpoint tables, in the order they are deleted and restored, with the backup file and the port column.
$Tables = @(
    [pscustomobject]@{ Tag = 'C'; Name = 'ConnectServerDefinition'; PortColumn = 'ClientListenerPort'; What = 'connect server' },
    [pscustomobject]@{ Tag = 'E'; Name = 'GameServerEndpoint'; PortColumn = 'NetworkPort'; What = 'game server endpoint' }
)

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
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Content)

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

function Invoke-Psql {
    # Runs SQL from standard input. The password goes only through PGPASSWORD, set here and removed in finally.
    param([Parameter(Mandatory)] [string] $Sql, [Parameter(Mandatory)] [string] $What)

    $arguments = @('-X', '-q', '-v', 'ON_ERROR_STOP=1', '-w', '-A', '-t',
        '-h', $script:PgHost, '-p', $script:PgPort, '-U', $script:AdminUser, '-d', $AppDatabase, '-f', '-')
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $previousPreference = $ErrorActionPreference
    $previousOutputEncoding = $OutputEncoding
    $previousConsoleEncoding = [Console]::OutputEncoding
    $ErrorActionPreference = 'Continue'
    try {
        $OutputEncoding = $utf8
        [Console]::OutputEncoding = $utf8
        $env:PGPASSWORD = $script:AdminPassword
        $env:PGCONNECT_TIMEOUT = '10'
        $env:PGCLIENTENCODING = 'UTF8'
        $output = $Sql | & $script:Psql @arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        Remove-Item -Path 'Env:PGPASSWORD' -ErrorAction SilentlyContinue
        Remove-Item -Path 'Env:PGCONNECT_TIMEOUT' -ErrorAction SilentlyContinue
        Remove-Item -Path 'Env:PGCLIENTENCODING' -ErrorAction SilentlyContinue
        $OutputEncoding = $previousOutputEncoding
        [Console]::OutputEncoding = $previousConsoleEncoding
        $ErrorActionPreference = $previousPreference
    }

    $lines = @($output | ForEach-Object { Hide-Secrets "$_" } | Where-Object { $_ -ne '' })
    if ($exitCode -ne 0) {
        throw "$What failed: $($lines -join "`n")"
    }

    return $lines
}

function Get-SelectionSql {
    return "SELECT ""Id"" FROM config.""GameClientDefinition"" WHERE ""Season"" = $OriginalSeason AND ""Episode"" = $OriginalEpisode"
}

function Get-SelectQuery {
    $selection = Get-SelectionSql
    $parts = @("SELECT 'G|' || row_to_json(g)::text FROM config.""GameClientDefinition"" g WHERE g.""Season"" = $OriginalSeason AND g.""Episode"" = $OriginalEpisode")
    foreach ($table in $Tables) {
        $parts += "SELECT '$($table.Tag)|' || row_to_json(t)::text FROM config.""$($table.Name)"" t WHERE t.""ClientId"" IN ($selection)"
    }

    return ($parts -join "`nUNION ALL ") + ';'
}

function Get-DeleteSql([hashtable] $IdsByTable) {
    $selection = Get-SelectionSql
    $sql = [System.Text.StringBuilder]::new()
    [void]$sql.Append("BEGIN;`n")
    foreach ($table in $Tables) {
        $ids = @($IdsByTable[$table.Tag])
        if ($ids.Count -gt 0) {
            $list = ($ids | ForEach-Object { "'$_'" }) -join ', '
            [void]$sql.Append("DELETE FROM config.""$($table.Name)"" WHERE ""Id"" IN ($list);`n")
        }
    }

    # Rows added after the backup query would be deleted without a backup: abort the transaction instead.
    $checks = ($Tables | ForEach-Object { "EXISTS (SELECT 1 FROM config.""$($_.Name)"" WHERE ""ClientId"" IN ($selection))" }) -join ' OR '
    [void]$sql.Append("DO `$`$ BEGIN IF $checks THEN RAISE EXCEPTION 'endpoint rows of the original client changed since the backup query'; END IF; END `$`$;`n")
    [void]$sql.Append("COMMIT;`n")
    return $sql.ToString()
}

function ConvertTo-SqlLiteral([string] $Text) {
    return "'" + $Text.Replace("'", "''") + "'"
}

function Get-RowInfo {
    # Parses one backed-up row (raw JSON text) and checks its Id.
    param([Parameter(Mandatory)] $Table, [Parameter(Mandatory)] [string] $Json, [Parameter(Mandatory)] [string] $Source)

    $row = $Json | ConvertFrom-Json
    $id = "$($row.Id)"
    if ($id -notmatch $UuidPattern) {
        throw "$Source contains a row without a valid Id."
    }

    return [pscustomobject]@{
        Table       = $Table
        Id          = $id.ToLowerInvariant()
        Port        = $row.($Table.PortColumn)
        ClientId    = "$($row.ClientId)"
        Description = if ($row.PSObject.Properties.Name -contains 'Description') { "$($row.Description)" } else { '' }
        Json        = $Json
    }
}

function Format-Row($Info) {
    if ($Info.Description) {
        return "$($Info.Table.What) '$($Info.Description)' port $($Info.Port) (Id $($Info.Id))"
    }

    return "$($Info.Table.What) port $($Info.Port) (Id $($Info.Id))"
}

function Assert-ServerStopped {
    if ($Force) {
        Write-Line 'OK' "the check for a running OpenMU server is skipped (-Force)"
        return
    }

    # Fails closed: when the process query fails or a dotnet command line is not readable, the server may run.
    try {
        $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = '$StartupProcessName.exe' OR Name = 'dotnet.exe'" -ErrorAction Stop)
    }
    catch {
        throw "The process query (Win32_Process) failed, so it is unknown whether the OpenMU server runs: $($_.Exception.Message) -Force skips this check."
    }

    $ids = @()
    foreach ($process in $processes) {
        if ("$($process.Name)" -ieq "$StartupProcessName.exe") {
            $ids += $process.ProcessId
            continue
        }

        if ([string]::IsNullOrEmpty("$($process.CommandLine)")) {
            throw "The command line of dotnet process $($process.ProcessId) is not readable, so it is unknown whether it is the OpenMU server; run elevated. -Force skips this check."
        }

        if ("$($process.CommandLine)" -match [regex]::Escape($StartupProcessName)) {
            $ids += $process.ProcessId
        }
    }

    if ($ids.Count -gt 0) {
        throw "The OpenMU server runs (process id $($ids -join ', ')). Stop it first: it loads this configuration at start. -Force skips this check."
    }

    Write-Line 'OK' 'no OpenMU server process runs'
}

function Assert-OwnerOnlyAcl {
    # Refuses a path whose ACL allows access to anyone but the current user, Administrators and SYSTEM, that inherits
    # its permissions from the parent folder, or whose owner is neither the current user nor Administrators.
    param([Parameter(Mandatory)] [string] $Path)

    $allowed = @(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value,
        'S-1-5-32-544',
        'S-1-5-18')
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($null -eq $owner -or @($allowed[0], 'S-1-5-32-544') -notcontains $owner.Value) {
        throw "The owner of $Path is $(if ($owner) { $owner.Value } else { 'unknown' }), not the current user or Administrators. Refusing to restore from it."
    }

    if (-not $acl.AreAccessRulesProtected) {
        throw "The ACL of $Path inherits from its parent; a backup written by this script is owner-only. Refusing to restore from it."
    }

    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
            $allowed -notcontains $rule.IdentityReference.Value) {
            throw "The ACL of $Path grants access to $($rule.IdentityReference.Value), not only to the current user, Administrators and SYSTEM. Refusing to restore from it."
        }
    }
}

function Assert-RestoreFolder {
    # Accepts only a folder under <SecretsDir>\backups\ (no reparse point on the way) with owner-only ACLs.
    param([Parameter(Mandatory)] [string] $Folder)

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        throw "The backup folder $Folder does not exist."
    }

    $backupsRoot = [System.IO.Path]::GetFullPath((Join-Path $script:SecretsPath 'backups')).TrimEnd('\') + '\'
    $full = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\') + '\'
    if (-not $full.StartsWith($backupsRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $full.Length -le $backupsRoot.Length) {
        throw "The backup folder $Folder is not under $backupsRoot. Refusing to restore from it."
    }

    $item = Get-Item -LiteralPath $full -Force
    while ($null -ne $item -and $item.FullName.TrimEnd('\').Length -ge $backupsRoot.TrimEnd('\').Length) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "$($item.FullName) is a link (reparse point). Refusing to restore from it."
        }

        $item = $item.Parent
    }

    Assert-OwnerOnlyAcl -Path $full
    foreach ($table in $Tables) {
        $path = Join-Path $full "$($table.Name).jsonl"
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Assert-OwnerOnlyAcl -Path $path
        }
    }
}

function Read-BackupFolder {
    # Returns the rows of a backup folder, per table, with their raw JSON.
    param([Parameter(Mandatory)] [string] $Folder)

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        throw "The backup folder $Folder does not exist."
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $found = 0
    foreach ($table in $Tables) {
        $path = Join-Path $Folder "$($table.Name).jsonl"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            continue
        }

        $found++
        $lines = [System.IO.File]::ReadAllLines($path, [System.Text.UTF8Encoding]::new($false, $true))
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i].Trim()
            if ($line.Length -gt 0) {
                $rows.Add((Get-RowInfo -Table $table -Json $line -Source "$path line $($i + 1)"))
            }
        }
    }

    if ($found -eq 0) {
        throw "The backup folder $Folder holds neither ConnectServerDefinition.jsonl nor GameServerEndpoint.jsonl."
    }

    return , $rows
}

function Get-ExistingIdsQuery($Rows) {
    $parts = @()
    foreach ($table in $Tables) {
        $ids = @($Rows | Where-Object { $_.Table.Tag -eq $table.Tag } | ForEach-Object { "'$($_.Id)'" })
        if ($ids.Count -gt 0) {
            $parts += "SELECT '$($table.Tag)|' || ""Id""::text FROM config.""$($table.Name)"" WHERE ""Id"" IN ($($ids -join ', '))"
        }
    }

    return ($parts -join "`nUNION ALL ") + ';'
}

function Get-InsertSql($Info) {
    $name = $Info.Table.Name
    return "INSERT INTO config.""$name"" SELECT r.* FROM json_populate_record(NULL::config.""$name"", $(ConvertTo-SqlLiteral $Info.Json)::json) r WHERE NOT EXISTS (SELECT 1 FROM config.""$name"" x WHERE x.""Id"" = r.""Id"");"
}

function Invoke-Restore {
    $folder = [System.IO.Path]::GetFullPath($PSCmdlet.GetUnresolvedProviderPathFromPSPath($Restore))
    Assert-RestoreFolder -Folder $folder
    $rows = Read-BackupFolder -Folder $folder
    if ($rows.Count -eq 0) {
        Write-Line 'OK' "the backup folder $folder holds no rows"
        return
    }

    $existsQuery = Get-ExistingIdsQuery $rows
    if ($DryRun) {
        Write-Line 'WOULD' "restore from $folder (checked: under the secrets folder's backups, owner-only ACL)"
        Write-Line 'WOULD' "check that no OpenMU server process runs ($StartupProcessName, or dotnet with it on the command line) with the query Get-CimInstance Win32_Process -Filter ""Name = '$StartupProcessName.exe' OR Name = 'dotnet.exe'""; stop when the query fails$(if ($Force) { ' (skipped: -Force)' })"
        Write-Line 'WOULD' "connect with psql ($script:Psql) as $script:AdminUser to database $AppDatabase at ${script:PgHost}:${script:PgPort} with DB_ADMIN_PW"
        Write-Line 'WOULD' "run query: $($existsQuery -replace '\s+', ' ')"
        foreach ($info in $rows) {
            Write-Line 'WOULD' "insert $(Format-Row $info) from $folder unless a row with its Id exists, in one transaction with the other rows: INSERT INTO config.""$($info.Table.Name)"" SELECT r.* FROM json_populate_record(NULL::config.""$($info.Table.Name)"", '<row>'::json) r WHERE NOT EXISTS (...);"
        }

        return
    }

    Assert-ServerStopped
    $existing = @{}
    foreach ($line in (Invoke-Psql -Sql $existsQuery -What 'The query of the existing rows')) {
        $existing[$line.ToLowerInvariant()] = $true
    }

    $missing = @()
    foreach ($info in $rows) {
        if ($existing.ContainsKey("$($info.Table.Tag.ToLowerInvariant())|$($info.Id)")) {
            Write-Line 'OK' "$(Format-Row $info) exists; skipped"
        }
        else {
            $missing += $info
        }
    }

    if ($missing.Count -eq 0) {
        Write-Line 'OK' "every row of $folder exists"
        return
    }

    $sql = "BEGIN;`n" + (($missing | ForEach-Object { Get-InsertSql $_ }) -join "`n") + "`nCOMMIT;`n"
    [void](Invoke-Psql -Sql $sql -What 'The restore transaction')
    foreach ($info in $missing) {
        Write-Line 'CHANGED' "restored $(Format-Row $info)"
    }

    Write-Line 'OK' 'restart the OpenMU server to load the restored endpoints'
}

function Invoke-Disable {
    $query = Get-SelectQuery
    if ($DryRun) {
        Write-Line 'WOULD' "check that no OpenMU server process runs ($StartupProcessName, or dotnet with it on the command line) with the query Get-CimInstance Win32_Process -Filter ""Name = '$StartupProcessName.exe' OR Name = 'dotnet.exe'""; stop when the query fails$(if ($Force) { ' (skipped: -Force)' })"
        Write-Line 'WOULD' "connect with psql ($script:Psql) as $script:AdminUser to database $AppDatabase at ${script:PgHost}:${script:PgPort} with DB_ADMIN_PW"
        Write-Line 'WOULD' "run query: $($query -replace '\s+', ' ')"
        Write-Line 'WOULD' "when rows are found: write them (all columns, JSON) to <SecretsDir>\backups\$ScriptName-<yyyyMMdd-HHmmss>\ConnectServerDefinition.jsonl, GameServerEndpoint.jsonl and GameClientDefinition.jsonl"
        Write-Line 'WOULD' "then delete them in one transaction: BEGIN; DELETE FROM config.""ConnectServerDefinition"" WHERE ""Id"" IN (<backed-up ids>); DELETE FROM config.""GameServerEndpoint"" WHERE ""Id"" IN (<backed-up ids>); <abort when other rows of the selection appeared>; COMMIT;"
        Write-Line 'WOULD' "keep the client definitions with Season $OriginalSeason, Episode $OriginalEpisode and print the removed ports"
        return
    }

    Assert-ServerStopped
    $lines = Invoke-Psql -Sql $query -What 'The query of the original client endpoints'
    $clients = [System.Collections.Generic.List[string]]::new()
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($line in $lines) {
        $separator = $line.IndexOf('|')
        if ($separator -ne 1) {
            throw 'Unexpected output line of the endpoint query.'
        }

        $tag = $line.Substring(0, 1)
        $json = $line.Substring(2)
        if ($tag -eq 'G') {
            $clients.Add($json)
            continue
        }

        $table = @($Tables | Where-Object { $_.Tag -eq $tag })
        if ($table.Count -ne 1) {
            throw 'Unexpected output line of the endpoint query.'
        }

        $rows.Add((Get-RowInfo -Table $table[0] -Json $json -Source 'The endpoint query'))
    }

    if ($clients.Count -eq 0) {
        Write-Line 'OK' "no client definition with Season $OriginalSeason, Episode $OriginalEpisode exists; nothing to remove"
        return
    }

    foreach ($json in $clients) {
        $client = $json | ConvertFrom-Json
        Write-Line 'OK' "client definition $($client.Id) (Season $OriginalSeason, Episode $OriginalEpisode, '$($client.Description)') is kept"
    }

    if ($rows.Count -eq 0) {
        Write-Line 'OK' "no connect server or game server endpoint of the client with Season $OriginalSeason, Episode $OriginalEpisode remains"
        return
    }

    # Backup before the delete: every row in full, one JSON object per line.
    $backupDir = Get-BackupDir
    New-OwnerOnlyFile -Path (Join-Path $backupDir 'GameClientDefinition.jsonl') -Content (($clients | ForEach-Object { "$_`n" }) -join '')
    $idsByTable = @{}
    foreach ($table in $Tables) {
        $tableRows = @($rows | Where-Object { $_.Table.Tag -eq $table.Tag })
        $idsByTable[$table.Tag] = @($tableRows | ForEach-Object { $_.Id })
        New-OwnerOnlyFile -Path (Join-Path $backupDir "$($table.Name).jsonl") -Content (($tableRows | ForEach-Object { "$($_.Json)`n" }) -join '')
    }

    Write-Line 'CHANGED' "$($rows.Count) row(s) backed up; restore with: $ScriptName.ps1 -Restore '$backupDir'"
    [void](Invoke-Psql -Sql (Get-DeleteSql $idsByTable) -What 'The delete transaction')
    foreach ($info in $rows) {
        Write-Line 'CHANGED' "removed $(Format-Row $info)"
    }

    $connectPorts = @($rows | Where-Object { $_.Table.Tag -eq 'C' } | ForEach-Object { $_.Port }) -join ', '
    $gamePorts = @($rows | Where-Object { $_.Table.Tag -eq 'E' } | ForEach-Object { $_.Port }) -join ', '
    Write-Line 'CHANGED' "removed ports: connect server [$connectPorts], game server [$gamePorts]; restart the OpenMU server to apply"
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

    $script:SecretValues = @($settings['DB_ADMIN_PW'])
    if ($settings['PG_PORT'] -notmatch '^[0-9]{1,5}$') {
        throw "$EnvFileName key PG_PORT is not a port number."
    }

    $script:PgHost = $settings['PG_HOST']
    $script:PgPort = $settings['PG_PORT']
    $script:AdminUser = $settings['DB_ADMIN_USER']
    $script:AdminPassword = $settings['DB_ADMIN_PW']
    $script:Psql = Join-Path $settings['PG_BIN'] 'psql.exe'

    if (-not $DryRun -and -not (Test-Path -LiteralPath $script:Psql -PathType Leaf)) {
        throw "$script:Psql does not exist; check PG_BIN in $EnvFileName."
    }

    if ($Restore) {
        Invoke-Restore
    }
    else {
        Invoke-Disable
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
