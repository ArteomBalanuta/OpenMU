#Requires -Version 7.0
<#
.SYNOPSIS
    Sets the inbound Windows firewall rules of the OpenMU production server: only the open-source client ports are open.

.DESCRIPTION
    Changes inbound rules of the Windows firewall (run elevated):
      - Removes the inbound rules with the name or display name MUnique.OpenMU.Startup (the program rules Windows created
        at the first start of the server).
      - Keeps exactly these rules in the rule group 'OpenMU Production', all TCP, all profiles, display name
        'OpenMU Production TCP <port> <Allow|Block>':
          Allow: the connect port (-ConnectPort, default 44406), the game ports (-GamePorts) and, unless -NoChat, the
                 chat port (-ChatPort, default 45980).
          Block: 44405 (connect server of the original client), 5432 (PostgreSQL) and 8080 (admin panel).
        A rule of the group whose properties differ is replaced; a rule of the group that is no longer wanted is removed.
    -GamePorts defaults to the NetworkPort of the game server endpoints whose client definition has Season 106,
    Episode 3, queried from the database openmu (psql as DB_ADMIN_USER with DB_ADMIN_PW from <SecretsDir>\openmu.env).
    Without that query the script does not read openmu.env.

    Before a change it writes to <SecretsDir>\backups\Set-OpenMUFirewall-<yyyyMMdd-HHmmss>\ and prints that folder:
      - removed-rules.json: every rule it removes or replaces, with its properties and filters.
      - created-rules.json: the name and display name of every rule it creates.
      - undo.ps1: a fixed script without rule values. At run time it reads created-rules.json and removed-rules.json
        next to it with ConvertFrom-Json, removes every existing rule whose Name or DisplayName is that of a created
        rule, and re-creates every removed rule unless a rule with its Name exists.
    Undo: run undo.ps1 of the backup folder in an elevated PowerShell.

    A second run changes nothing and prints OK: lines. -DryRun connects to nothing, reads no firewall rule and writes
    nothing; it prints the planned actions and queries as WOULD: lines.

.PARAMETER SecretsDir
    The secrets folder (backups and openmu.env). Defaults to the environment variable OPENMU_SECRETS_DIR.

.PARAMETER GamePorts
    The game server ports to allow. Defaults to the ports of the open-source client endpoints in the database.

.PARAMETER ConnectPort
    The connect server port of the open-source client to allow.

.PARAMETER ChatPort
    The chat server port to allow.

.PARAMETER NoChat
    Does not allow the chat port (an existing allow rule of it is removed).

.PARAMETER DryRun
    Prints the planned actions as WOULD: lines; connects to nothing, writes nothing, and exits 0.
#>
[CmdletBinding()]
param(
    [string] $SecretsDir = $env:OPENMU_SECRETS_DIR,
    [int[]] $GamePorts,
    [int] $ConnectPort = 44406,
    [int] $ChatPort = 45980,
    [switch] $NoChat,
    [switch] $DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$GamePortsGiven = $PSBoundParameters.ContainsKey('GamePorts')

$EnvFileName = 'openmu.env'
$ScriptName = 'Set-OpenMUFirewall'
$RuleGroup = 'OpenMU Production'
$StartupRuleName = 'MUnique.OpenMU.Startup'
$AppDatabase = 'openmu'
$OpenSourceSeason = 106
$OpenSourceEpisode = 3
$BlockedPorts = @(44405, 5432, 8080)
$RequiredKeys = @('PG_HOST', 'PG_PORT', 'PG_BIN', 'DB_ADMIN_USER', 'DB_ADMIN_PW')
$GamePortsQuery = "SELECT DISTINCT e.""NetworkPort"" FROM config.""GameServerEndpoint"" e JOIN config.""GameClientDefinition"" c ON c.""Id"" = e.""ClientId"" WHERE c.""Season"" = $OpenSourceSeason AND c.""Episode"" = $OpenSourceEpisode ORDER BY 1;"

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

function Read-DatabaseSettings {
    $envPath = Join-Path $script:SecretsPath $EnvFileName
    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        throw "$envPath does not exist; run New-OpenMUSecrets.ps1 first, or pass -GamePorts."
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

    return $settings
}

function Invoke-Psql {
    # Runs SQL from standard input. The password goes only through PGPASSWORD, set here and removed in finally.
    param([Parameter(Mandatory)] $Settings, [Parameter(Mandatory)] [string] $Sql, [Parameter(Mandatory)] [string] $What)

    $psql = Join-Path $Settings['PG_BIN'] 'psql.exe'
    if (-not (Test-Path -LiteralPath $psql -PathType Leaf)) {
        throw "$psql does not exist; check PG_BIN in $EnvFileName."
    }

    $arguments = @('-X', '-q', '-v', 'ON_ERROR_STOP=1', '-w', '-A', '-t',
        '-h', $Settings['PG_HOST'], '-p', $Settings['PG_PORT'], '-U', $Settings['DB_ADMIN_USER'], '-d', $AppDatabase, '-f', '-')
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $env:PGPASSWORD = $Settings['DB_ADMIN_PW']
        $env:PGCONNECT_TIMEOUT = '10'
        $output = $Sql | & $psql @arguments 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        Remove-Item -Path 'Env:PGPASSWORD' -ErrorAction SilentlyContinue
        Remove-Item -Path 'Env:PGCONNECT_TIMEOUT' -ErrorAction SilentlyContinue
        $ErrorActionPreference = $previousPreference
    }

    $lines = @($output | ForEach-Object { Hide-Secrets "$_" } | Where-Object { $_ -ne '' })
    if ($exitCode -ne 0) {
        throw "$What failed: $($lines -join "`n")"
    }

    return $lines
}

function Assert-Port([int] $Port, [string] $What) {
    if ($Port -lt 1 -or $Port -gt 65535) {
        throw "$What $Port is not a TCP port."
    }
}

function Get-RuleDisplayName([int] $Port, [string] $Action) {
    return "$RuleGroup TCP $Port $Action"
}

function Get-RuleId([int] $Port, [string] $Action) {
    return "OpenMU-Production-TCP-$Port-$Action"
}

function Get-DesiredRules([int[]] $AllowPorts) {
    $rules = [System.Collections.Generic.List[object]]::new()
    foreach ($port in ($AllowPorts | Sort-Object -Unique)) {
        $rules.Add([pscustomobject]@{ Port = $port; Action = 'Allow' })
    }

    foreach ($port in $BlockedPorts) {
        if ($AllowPorts -contains $port) {
            throw "Port $port is both allowed and blocked; it must stay blocked."
        }

        $rules.Add([pscustomobject]@{ Port = $port; Action = 'Block' })
    }

    foreach ($rule in $rules) {
        $rule | Add-Member -NotePropertyName DisplayName -NotePropertyValue (Get-RuleDisplayName $rule.Port $rule.Action)
        $rule | Add-Member -NotePropertyName Id -NotePropertyValue (Get-RuleId $rule.Port $rule.Action)
    }

    return , $rules
}

function Test-IsElevated {
    $principal = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RuleDetails {
    # Reads the properties and filters of one firewall rule into a plain object.
    param([Parameter(Mandatory)] $Rule)

    $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
    $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule
    $address = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule
    return [pscustomobject][ordered]@{
        Name          = "$($Rule.Name)"
        DisplayName   = "$($Rule.DisplayName)"
        Description   = "$($Rule.Description)"
        Group         = "$($Rule.Group)"
        Enabled       = "$($Rule.Enabled)"
        Direction     = "$($Rule.Direction)"
        Action        = "$($Rule.Action)"
        Profile       = "$($Rule.Profile)"
        Program       = "$($application.Program)"
        Protocol      = "$($port.Protocol)"
        LocalPort     = @($port.LocalPort | ForEach-Object { "$_" })
        RemotePort    = @($port.RemotePort | ForEach-Object { "$_" })
        LocalAddress  = @($address.LocalAddress | ForEach-Object { "$_" })
        RemoteAddress = @($address.RemoteAddress | ForEach-Object { "$_" })
    }
}

function Test-RuleMatches($Details, $Desired) {
    return $Details.Direction -eq 'Inbound' -and
        $Details.Action -eq $Desired.Action -and
        $Details.Enabled -eq 'True' -and
        $Details.Profile -eq 'Any' -and
        $Details.Protocol -eq 'TCP' -and
        $Details.Program -eq 'Any' -and
        ($Details.LocalPort -join ',') -eq "$($Desired.Port)" -and
        ($Details.RemotePort -join ',') -eq 'Any' -and
        ($Details.LocalAddress -join ',') -eq 'Any' -and
        ($Details.RemoteAddress -join ',') -eq 'Any'
}

# The undo script of a backup folder. It holds no rule values: it reads them at run time from the JSON files next to it,
# so no property of a rule (a description, a program path) is ever parsed as PowerShell code.
$UndoScript = @'
#Requires -RunAsAdministrator
# Undo of a Set-OpenMUFirewall.ps1 run: removes the rules it created and re-creates the rules it removed.
# The rules are read from created-rules.json and removed-rules.json in the folder of this script.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-RuleFile([string] $FileName) {
    $path = Join-Path $PSScriptRoot $FileName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return @()
    }

    $text = [System.IO.File]::ReadAllText($path, [System.Text.UTF8Encoding]::new($false))
    if ([string]::IsNullOrWhiteSpace($text)) {
        return @()
    }

    return @(ConvertFrom-Json -InputObject $text | ForEach-Object { $_ })
}

function Get-ExistingRule([string] $Name, [string] $DisplayName) {
    # An existing rule matches by its Name or by its DisplayName; a rule found both ways is returned once.
    $found = @()
    if ($Name) {
        $found += @(Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue)
    }

    if ($DisplayName) {
        $found += @(Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue)
    }

    $seen = @{}
    foreach ($rule in $found) {
        if ($null -ne $rule -and -not $seen.ContainsKey("$($rule.Name)")) {
            $seen["$($rule.Name)"] = $true
            $rule
        }
    }
}

function Get-Values($Value) {
    return , @(@($Value) | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })
}

function Test-Any([string[]] $Values) {
    return $Values.Count -eq 0 -or ($Values -join ',') -eq 'Any'
}

function Test-IsRestoredRule($Rule, $Removed) {
    # True when an existing rule is a removed rule that an earlier run of this undo already re-created: same name,
    # properties, port and program. Such a rule is kept, so that a second run of the undo changes nothing.
    if ($null -eq $Removed) {
        return $false
    }

    foreach ($property in 'DisplayName', 'Description', 'Group', 'Enabled', 'Direction', 'Action', 'Profile') {
        if ("$($Rule.$property)" -ne "$($Removed.$property)") {
            return $false
        }
    }

    $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
    $application = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule
    return "$($port.Protocol)" -eq "$($Removed.Protocol)" -and
        ((Get-Values $port.LocalPort) -join ',') -eq ((Get-Values $Removed.LocalPort) -join ',') -and
        "$($application.Program)" -eq "$($Removed.Program)"
}

$removedRules = @(Read-RuleFile 'removed-rules.json')
$removedByName = @{}
foreach ($removed in $removedRules) {
    $removedByName["$($removed.Name)"] = $removed
}

foreach ($created in (Read-RuleFile 'created-rules.json')) {
    foreach ($rule in @(Get-ExistingRule -Name "$($created.Name)" -DisplayName "$($created.DisplayName)")) {
        if (Test-IsRestoredRule $rule $removedByName["$($rule.Name)"]) {
            continue
        }

        Remove-NetFirewallRule -Name "$($rule.Name)"
        Write-Host "CHANGED: removed rule '$($rule.DisplayName)'"
    }
}

foreach ($removed in $removedRules) {
    if (@(Get-NetFirewallRule -Name "$($removed.Name)" -ErrorAction SilentlyContinue).Count -gt 0) {
        Write-Host "OK: rule '$($removed.DisplayName)' exists"
        continue
    }

    $parameters = @{
        Name        = "$($removed.Name)"
        DisplayName = "$($removed.DisplayName)"
        Enabled     = "$($removed.Enabled)"
        Direction   = "$($removed.Direction)"
        Action      = "$($removed.Action)"
        Profile     = "$($removed.Profile)"
    }
    if ("$($removed.Description)") { $parameters['Description'] = "$($removed.Description)" }
    if ("$($removed.Group)") { $parameters['Group'] = "$($removed.Group)" }
    if ("$($removed.Program)" -and "$($removed.Program)" -ne 'Any') { $parameters['Program'] = "$($removed.Program)" }
    if ("$($removed.Protocol)" -and "$($removed.Protocol)" -ne 'Any') {
        $parameters['Protocol'] = "$($removed.Protocol)"
        $localPort = Get-Values $removed.LocalPort
        $remotePort = Get-Values $removed.RemotePort
        if (-not (Test-Any $localPort)) { $parameters['LocalPort'] = $localPort }
        if (-not (Test-Any $remotePort)) { $parameters['RemotePort'] = $remotePort }
    }

    $localAddress = Get-Values $removed.LocalAddress
    $remoteAddress = Get-Values $removed.RemoteAddress
    if (-not (Test-Any $localAddress)) { $parameters['LocalAddress'] = $localAddress }
    if (-not (Test-Any $remoteAddress)) { $parameters['RemoteAddress'] = $remoteAddress }
    [void](New-NetFirewallRule @parameters)
    Write-Host "CHANGED: re-created rule '$($removed.DisplayName)'"
}
'@

function Get-AllowPorts {
    $ports = @()
    $ports += $ConnectPort
    if ($script:ResolvedGamePorts) {
        $ports += $script:ResolvedGamePorts
    }

    if (-not $NoChat) {
        $ports += $ChatPort
    }

    return , [int[]]$ports
}

function Invoke-DryRun {
    if ($null -eq $script:ResolvedGamePorts) {
        Write-Line 'WOULD' "read PG_HOST, PG_PORT, PG_BIN, DB_ADMIN_USER and DB_ADMIN_PW from <SecretsDir>\$EnvFileName"
        Write-Line 'WOULD' "connect with psql as DB_ADMIN_USER to database $AppDatabase and run query: $GamePortsQuery"
        Write-Line 'WOULD' "ensure inbound rule '$RuleGroup TCP <port> Allow' (TCP, all profiles, group '$RuleGroup') for every game port of that query"
    }

    $desired = Get-DesiredRules (Get-AllowPorts)
    Write-Line 'WOULD' "check that the script runs elevated"
    Write-Line 'WOULD' "read the rules with: Get-NetFirewallRule -Name '$StartupRuleName', Get-NetFirewallRule -DisplayName '$StartupRuleName' (inbound only) and Get-NetFirewallRule -Group '$RuleGroup', with their port, application and address filters"
    foreach ($rule in $desired) {
        Write-Line 'WOULD' "ensure inbound rule '$($rule.DisplayName)' (name $($rule.Id), $($rule.Action), TCP $($rule.Port), all profiles, group '$RuleGroup'); replace it when its properties differ"
    }

    Write-Line 'WOULD' "remove every other rule of group '$RuleGroup'"
    Write-Line 'WOULD' "remove every inbound rule whose name or display name is '$StartupRuleName'"
    Write-Line 'WOULD' "before any change: write the removed rules to <SecretsDir>\backups\$ScriptName-<yyyyMMdd-HHmmss>\removed-rules.json, the created rules to created-rules.json and an undo.ps1 that reads both with ConvertFrom-Json"
}

function Invoke-Main {
    if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
        throw 'No secrets folder: pass -SecretsDir or set the environment variable OPENMU_SECRETS_DIR.'
    }

    $script:SecretsPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($SecretsDir)
    if (-not (Test-Path -LiteralPath $script:SecretsPath -PathType Container)) {
        throw "The secrets folder $script:SecretsPath does not exist."
    }

    Assert-Port $ConnectPort 'The connect port'
    Assert-Port $ChatPort 'The chat port'
    $script:ResolvedGamePorts = $null
    if ($GamePortsGiven) {
        if (@($GamePorts).Count -eq 0) {
            throw '-GamePorts is empty.'
        }

        foreach ($port in $GamePorts) {
            Assert-Port $port 'The game port'
        }

        $script:ResolvedGamePorts = [int[]]@($GamePorts | Sort-Object -Unique)
    }

    if ($DryRun) {
        Invoke-DryRun
        return
    }

    if (-not (Test-IsElevated)) {
        throw 'Changing firewall rules needs an elevated PowerShell (Run as administrator).'
    }

    if ($null -eq $script:ResolvedGamePorts) {
        $settings = Read-DatabaseSettings
        $lines = Invoke-Psql -Settings $settings -Sql $GamePortsQuery -What 'The query of the open-source client game ports'
        $ports = @()
        foreach ($line in $lines) {
            if ($line -notmatch '^[0-9]{1,5}$') {
                throw 'Unexpected output line of the game port query.'
            }

            Assert-Port ([int]$line) 'The game port'
            $ports += [int]$line
        }

        if ($ports.Count -eq 0) {
            throw "No game server endpoint of a client with Season $OpenSourceSeason, Episode $OpenSourceEpisode exists; pass -GamePorts."
        }

        $script:ResolvedGamePorts = [int[]]$ports
        Write-Line 'OK' "game ports of the open-source client: $($ports -join ', ')"
    }

    $desired = Get-DesiredRules (Get-AllowPorts)

    # Current state
    # The program rules match by Name or DisplayName; a rule found both ways counts once.
    $startupRules = @(@(Get-NetFirewallRule -Name $StartupRuleName -ErrorAction SilentlyContinue) +
        @(Get-NetFirewallRule -DisplayName $StartupRuleName -ErrorAction SilentlyContinue) |
            Where-Object { $null -ne $_ -and "$($_.Direction)" -eq 'Inbound' } |
            Group-Object -Property { "$($_.Name)" } | ForEach-Object { $_.Group[0] })
    $groupRules = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)
    $groupDetails = @($groupRules | ForEach-Object { Get-RuleDetails $_ })
    $groupNames = @($groupDetails | ForEach-Object { $_.Name })

    # Plan: rules to remove (with their details) and rules to create
    $toRemove = [System.Collections.Generic.List[object]]::new()
    $toCreate = [System.Collections.Generic.List[object]]::new()
    $keptNames = @{}
    foreach ($rule in $desired) {
        $candidates = @($groupDetails | Where-Object { $_.DisplayName -eq $rule.DisplayName })
        $match = @($candidates | Where-Object { $_.Name -eq $rule.Id -and (Test-RuleMatches $_ $rule) })
        if ($candidates.Count -eq 1 -and $match.Count -eq 1) {
            $keptNames[$match[0].Name] = $true
            Write-Line 'OK' "rule '$($rule.DisplayName)' exists"
            continue
        }

        $toCreate.Add($rule)
        foreach ($candidate in $candidates) {
            $toRemove.Add([pscustomobject]@{ Details = $candidate; Reason = "replaced by '$($rule.DisplayName)'" })
            $keptNames[$candidate.Name] = $true
        }

        # A rule with the same name outside the group blocks New-NetFirewallRule.
        $sameName = @(Get-NetFirewallRule -Name $rule.Id -ErrorAction SilentlyContinue |
                Where-Object { $groupNames -notcontains "$($_.Name)" })
        foreach ($other in $sameName) {
            $toRemove.Add([pscustomobject]@{ Details = (Get-RuleDetails $other); Reason = "its name $($rule.Id) is needed" })
        }
    }

    foreach ($details in $groupDetails) {
        if (-not $keptNames.ContainsKey($details.Name)) {
            $toRemove.Add([pscustomobject]@{ Details = $details; Reason = "no longer wanted in group '$RuleGroup'" })
        }
    }

    foreach ($rule in $startupRules) {
        $toRemove.Add([pscustomobject]@{ Details = (Get-RuleDetails $rule); Reason = "program rule '$StartupRuleName'" })
    }

    if ($startupRules.Count -eq 0) {
        Write-Line 'OK' "no inbound rule named '$StartupRuleName' exists"
    }

    if ($toRemove.Count -eq 0 -and $toCreate.Count -eq 0) {
        Write-Line 'OK' "the firewall rules of group '$RuleGroup' are as wanted"
        return
    }

    # Undo data before any change
    $backupDir = Get-BackupDir
    $removedJson = ConvertTo-Json -InputObject @($toRemove | ForEach-Object { $_.Details }) -Depth 5
    New-OwnerOnlyFile -Path (Join-Path $backupDir 'removed-rules.json') -Content $removedJson
    $createdJson = ConvertTo-Json -InputObject @($toCreate | ForEach-Object { [pscustomobject][ordered]@{ Name = $_.Id; DisplayName = $_.DisplayName } }) -Depth 3
    New-OwnerOnlyFile -Path (Join-Path $backupDir 'created-rules.json') -Content $createdJson
    New-OwnerOnlyFile -Path (Join-Path $backupDir 'undo.ps1') -Content (($UndoScript -replace "`r?`n", "`r`n") + "`r`n")

    # Remove replaced rules first (they hold the display name), then create, then remove the program rules last,
    # so the open-source client ports stay reachable throughout.
    $replacedNames = @{}
    foreach ($entry in $toRemove) {
        if ($entry.Reason -like 'replaced by*' -or $entry.Reason -like 'its name*') {
            Remove-NetFirewallRule -Name $entry.Details.Name
            $replacedNames[$entry.Details.Name] = $true
            Write-Line 'CHANGED' "removed rule '$($entry.Details.DisplayName)' ($($entry.Reason))"
        }
    }

    foreach ($rule in $toCreate) {
        [void](New-NetFirewallRule -Name $rule.Id -DisplayName $rule.DisplayName -Group $RuleGroup `
                -Description "OpenMU production: $($rule.Action.ToLowerInvariant()) inbound TCP $($rule.Port). Created by $ScriptName.ps1." `
                -Enabled True -Direction Inbound -Action $rule.Action -Profile Any -Protocol TCP -LocalPort $rule.Port)
        Write-Line 'CHANGED' "created rule '$($rule.DisplayName)'"
    }

    foreach ($entry in $toRemove) {
        if (-not $replacedNames.ContainsKey($entry.Details.Name)) {
            Remove-NetFirewallRule -Name $entry.Details.Name
            Write-Line 'CHANGED' "removed rule '$($entry.Details.DisplayName)' ($($entry.Reason))"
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
