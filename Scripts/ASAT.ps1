#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Quick','Full','Investigation')][string]$AuditProfile = 'Full',
    [ValidateSet('ADMIN','USER')][string]$Mode = 'USER',
    [string]$OutputRoot = '',
    [switch]$CollectEventLogs,
    [switch]$ScanAvailableUpdates
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:ToolkitRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($OutputRoot)) { $OutputRoot = Join-Path $script:ToolkitRoot 'Results' }
$script:Version = (Get-Content -LiteralPath (Join-Path $script:ToolkitRoot 'VERSION') -Raw -Encoding UTF8).Trim()
if ($script:Version -notmatch '^\d+\.\d+\.\d+$') { throw 'VERSION must contain a semantic version such as 0.1.0.' }
$script:BuildId = $script:Version + '+source'
$script:SourceCommit = ''
$buildInfoPath = Join-Path $script:ToolkitRoot 'BUILD-INFO.json'
if (Test-Path -LiteralPath $buildInfoPath) {
    $buildInfo = Get-Content -LiteralPath $buildInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($buildInfo.toolkitVersion -ne $script:Version -or $buildInfo.commit -notmatch '^[0-9a-f]{40}$') { throw 'BUILD-INFO.json does not match this toolkit.' }
    $script:BuildId = [string]$buildInfo.buildId
    $script:SourceCommit = [string]$buildInfo.commit
}
$script:Started = Get-Date
$script:Results = New-Object System.Collections.ArrayList
$script:Coverage = New-Object System.Collections.ArrayList
$script:Inventory = @{}
$script:Rules = $null
$script:Cves = $null
$script:CurrentModule = ''
$script:ModuleChecks = 0
$script:ModuleErrors = 0
$script:RunId = [guid]::NewGuid().ToString('N')
$script:RunDir = Join-Path $OutputRoot ('ASAT_{0}_{1}' -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $script:RunId.Substring(0,8))

function Get-Sha256 {
    param([Parameter(Mandatory=$true)][string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','') }
    finally { $sha.Dispose(); $stream.Dispose() }
}

function Add-Finding {
    param([string]$Id,[string]$Title,[string]$Severity='Informational',[string]$Type='Information',
          [string]$Confidence='Confirmed',[string]$Evidence='', [string]$Recommendation='',
          [string]$Reference='', [string]$Cve='', [string]$Product='', [string]$Installed='',
          [string]$Fixed='', [string]$Cvss='', [string]$Kev='', [string]$Epss='')
    [void]$script:Results.Add([pscustomobject][ordered]@{
        Id=$Id; Module=$script:CurrentModule; Title=$Title; Severity=$Severity;
        Type=$Type; Confidence=$Confidence; Evidence=$Evidence; Recommendation=$Recommendation;
        Reference=$Reference; CVE=$Cve; Product=$Product; InstalledVersion=$Installed;
        FixedVersion=$Fixed; CVSS=$Cvss; KEV=$Kev; EPSS=$Epss; Status='Pending'
    })
}
function Get-ErrorDetail {
    param([System.Management.Automation.ErrorRecord]$Record)
    return ('Exception={0}; Category={1}; HResult={2}' -f $Record.Exception.GetType().Name,$Record.CategoryInfo.Category,$Record.Exception.HResult)
}
function Check {
    param([scriptblock]$Action,[string]$Label,[switch]$List)
    try {
        if ($List) { $value = @(& $Action) } else { $value = & $Action }
        $script:ModuleChecks++
        return ,$value
    }
    catch {
        $script:ModuleErrors++
        Add-Finding -Id 'ASAT-COVERAGE' -Title ('Unable to check: ' + $Label) -Severity 'Informational' -Type 'Coverage' -Confidence 'Confirmed' -Evidence (Get-ErrorDetail $_)
        return $null
    }
}
function Get-EventsOrNone {
    param([hashtable]$Filter,[int]$MaxEvents)
    try { Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
}
function Get-OptionalField {
    param([object]$Object,[string]$Name)
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return [string]$Object.$Name }
    return ''
}
function Get-FeedStatus {
    param([string]$Timestamp)
    if ([string]::IsNullOrWhiteSpace($Timestamp)) { return 'not refreshed' }
    try {
        $age = [math]::Max(0,[math]::Floor(([DateTime]::UtcNow - ([datetime]::Parse($Timestamp)).ToUniversalTime()).TotalDays))
        return ($Timestamp + ' (' + $age + ' days old)')
    }
    catch { return 'invalid update timestamp' }
}
function Get-Reg {
    param([string]$Path,[string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
}
function Rule {
    param([string]$Id,[bool]$Bad,[string]$Evidence)
    $r = @($script:Rules.rules | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
    if ($r -and $Bad) {
        Add-Finding -Id $Id -Title $r.title -Severity $r.severity -Type 'Configuration' -Evidence $Evidence -Recommendation $r.recommendation -Reference $r.reference
    }
}
function To-Version {
    param([string]$Text)
    if ($Text -match '^\d+(\.\d+){1,3}$') { try { return [version]$Text } catch {} }
    return $null
}
function Html {
    param([object]$Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}
function Save-Json {
    param([object]$Value,[string]$Path)
    $Value | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Path -Encoding UTF8
}
function Export-Partial {
    $state = [pscustomobject]@{
        schema=2; toolkitVersion=$script:Version; buildId=$script:BuildId; sourceCommit=$script:SourceCommit; runId=$script:RunId;
        computer=$env:COMPUTERNAME; profile=$AuditProfile; mode=$Mode;
        started=$script:Started.ToString('o'); updated=(Get-Date).ToString('o');
        rulesVersion=$script:Rules.version; cveVersion=$script:Cves.version;
        cveUpdated=$script:Cves.updated; kevUpdatedAtUtc=$script:KevUpdatedAt; epssUpdatedAtUtc=$script:EpssUpdatedAt; findings=@($script:Results.ToArray());
        coverage=@($script:Coverage.ToArray()); inventory=$script:Inventory
    }
    Save-Json $state (Join-Path $script:RunDir 'audit.json')
}
function Invoke-Module {
    param([string]$Name,[scriptblock]$Body,[int]$Index,[int]$Total)
    $script:CurrentModule = $Name
    $script:ModuleChecks = 0; $script:ModuleErrors = 0
    $before = $script:Results.Count
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Write-Progress -Activity ('ASAT ' + $AuditProfile) -Status ("{0}/{1}: {2} | {3:n0}s" -f $Index,$Total,$Name,((Get-Date)-$script:Started).TotalSeconds) -PercentComplete ([int](100*($Index-1)/$Total))
    try { & $Body } catch {
        $script:ModuleErrors++
        Add-Finding -Id 'ASAT-MODULE' -Title 'Module error' -Severity 'Informational' -Type 'Coverage' -Evidence (Get-ErrorDetail $_)
    }
    $clock.Stop()
    $state = if ($script:ModuleChecks -eq 0) { 'NotAssessed' } elseif ($script:ModuleErrors -gt 0) { 'Partial' } else { 'Assessed' }
    [void]$script:Coverage.Add([pscustomobject]@{Module=$Name; Status=$state; Checks=$script:ModuleChecks; Errors=$script:ModuleErrors; Findings=($script:Results.Count-$before); Seconds=[math]::Round($clock.Elapsed.TotalSeconds,2)})
    Export-Partial
}

if (-not [Environment]::OSVersion.Platform.ToString().Equals('Win32NT')) { throw 'ASAT requires Windows.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -eq 'ADMIN' -and -not $isAdmin) { throw 'The ADMIN launcher requires an elevated console. Use the USER launcher for a limited audit.' }
if ($Mode -eq 'USER' -and $isAdmin) { Write-Warning 'Elevated session: USER mode will run with effective administrator privileges.' }
if ($CollectEventLogs -and ($AuditProfile -ne 'Investigation' -or $Mode -ne 'ADMIN')) { throw 'EVTX export requires Investigation/ADMIN and the explicit -CollectEventLogs switch.' }
New-Item -ItemType Directory -Path $script:RunDir -Force | Out-Null
$script:RunDir = (Resolve-Path -LiteralPath $script:RunDir).Path
$script:Rules = Get-Content -LiteralPath (Join-Path $script:ToolkitRoot 'Data\rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$script:Cves = Get-Content -LiteralPath (Join-Path $script:ToolkitRoot 'Data\cve.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Import-Module (Join-Path $PSScriptRoot 'CveEngine.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'WindowsUpdates.psm1') -Force
[void](Test-ASATCveCatalog -Catalog $script:Cves)
$script:KevUpdatedAt = Get-OptionalField $script:Cves 'kevUpdatedAtUtc'
$script:EpssUpdatedAt = Get-OptionalField $script:Cves 'epssUpdatedAtUtc'
$script:KevFeedStatus = Get-FeedStatus $script:KevUpdatedAt
$script:EpssFeedStatus = Get-FeedStatus $script:EpssUpdatedAt

$modules = [ordered]@{}
$modules['01 Operating system'] = {
    $os = Check { Get-CimInstance Win32_OperatingSystem } 'operating system'
    if ($os) {
        $script:Inventory.os = [pscustomobject]@{Caption=$os.Caption; Version=$os.Version; Build=$os.BuildNumber; Architecture=$os.OSArchitecture; LastBoot=$os.LastBootUpTime}
        if ($os.BuildNumber -notmatch '^\d+$') { Add-Finding -Id 'OS-BUILD' -Title 'Unidentified OS build' -Type 'Coverage' }
    }
}
$modules['02 Windows updates'] = {
    $updates = Check { @(Get-HotFix -ErrorAction Stop | Select-Object HotFixID,InstalledOn) } 'update history' -List
    if ($null -ne $updates) {
        $script:Inventory.hotfixes = @($updates)
        $recent = @($updates | Where-Object { $_.InstalledOn -and $_.InstalledOn -gt (Get-Date).AddDays(-45) })
        Rule 'UPD-STALE' ($updates.Count -gt 0 -and $recent.Count -eq 0) ('Listed updates: ' + $updates.Count + '; none in the last 45 days. History may be incomplete.')
    }
    $pending = Check { Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' 'RebootRequired' } 'pending restart'
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { Rule 'UPD-REBOOT' $true 'RebootRequired registry key is present.' }
    if ($AuditProfile -ne 'Quick' -or $ScanAvailableUpdates) {
        $wua = Check { Get-ASATWindowsUpdateSnapshot -ScanAvailable:$ScanAvailableUpdates } 'Windows Update Agent local history and available updates'
        if ($null -ne $wua) {
            $script:Inventory.windowsUpdateAgent = $wua
            foreach ($update in @($wua.Available | Where-Object { @($_.CveIDs).Count -gt 0 })) {
                Add-Finding -Id 'WUA-CVE-UPDATE' -Title ('CVE-related update offered: ' + $update.Title) -Severity 'Informational' -Type 'Update available' -Confidence 'Possible' -Evidence ('Windows Update Agent lists associated CVEs: ' + (@($update.CveIDs) -join ', ') + '. This does not independently confirm each vulnerability.') -Recommendation 'Review the update in Windows Update or the organization update service and confirm its applicability.'
            }
        }
    }
}
$modules['03 Installed software'] = {
    $apps = Check {
        @(foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
            Get-ItemProperty $path -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate
        })
    } 'installed software' -List
    if ($null -ne $apps) { $script:Inventory.software = @($apps | Sort-Object DisplayName,DisplayVersion,Publisher -Unique) }
    if ($AuditProfile -ne 'Quick') {
        $appx = Check { @(Get-AppxPackage -ErrorAction Stop | Select-Object Name,Version,Publisher,PackageFullName) } 'current-user AppX packages' -List
        if ($null -ne $appx) { $script:Inventory.appxPackages = @($appx) }
    }
}
$modules['04 Reviewed CVE matches'] = {
    $entries = @($script:Cves.entries)
    if ($entries.Count -eq 0) {
        Add-Finding -Id 'CVE-DATA' -Title 'CVE catalog has no reviewed applicability entries' -Type 'Coverage' -Evidence 'No CVE alert does not mean no vulnerabilities.' -Recommendation 'Import a reviewed vendor catalog with Scripts/Update-ASAT.ps1.'
    }
    elseif (-not $script:Inventory.ContainsKey('software')) {
        Add-Finding -Id 'CVE-SOFTWARE' -Title 'Installed software inventory unavailable for CVE assessment' -Type 'Coverage' -Evidence 'Module 03 did not return a usable software inventory.'
    }
    else {
        $script:ModuleChecks++
        $age = ((Get-Date) - [datetime]::ParseExact([string]$script:Cves.updated,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)).TotalDays
        if ($age -gt 90) {
            $script:ModuleErrors++
            Add-Finding -Id 'CVE-CATALOG-STALE' -Title 'Reviewed CVE catalog is older than 90 days' -Type 'Coverage' -Evidence ('Last review: ' + $script:Cves.updated + '; age: ' + [math]::Floor($age) + ' days.') -Recommendation 'Review advisories and import an updated catalog.'
        }
        $assessments = @(Get-ASATCveMatches -Software @($script:Inventory.software) -Entries $entries)
        $script:Inventory.cveAssessments = @($assessments | ForEach-Object {
            [pscustomobject]@{
                CVE=$_.Entry.cve; Product=$_.Software.DisplayName; InstalledVersion=$_.Software.DisplayVersion;
                Status=$_.Status; Reason=$_.Reason; FixedVersion=$_.Entry.fixedVersion;
                ReviewedAt=$_.Entry.reviewedAt; Reference=$_.Entry.reference
            }
        })
        foreach ($match in $assessments) {
            $script:ModuleChecks++
            $entry = $match.Entry
            $app = $match.Software
            if ($match.Status -eq 'Possible') {
                $rangeNote = Get-OptionalField $entry 'rangeNote'
                $evidence = $match.Reason + ' Conditions: ' + $entry.conditions + ' Reviewed range: ' + $entry.minVersion + ' to before ' + $entry.fixedVersion + '. ' + $rangeNote
                Add-Finding -Id $entry.cve -Title ('Potentially affected version: ' + $app.DisplayName) -Severity $entry.severity -Type 'Known vulnerability' -Confidence 'Possible' -Evidence $evidence -Recommendation ('Confirm applicability in the vendor advisory and update to a supported release at or above ' + $entry.fixedVersion + '.') -Reference $entry.reference -Cve $entry.cve -Product $app.DisplayName -Installed $app.DisplayVersion -Fixed $entry.fixedVersion -Cvss (Get-OptionalField $entry 'cvss') -Kev (Get-OptionalField $entry 'kev') -Epss (Get-OptionalField $entry 'epss')
            }
            elseif ($match.Status -eq 'Unresolved') {
                $script:ModuleErrors++
                Add-Finding -Id 'CVE-UNRESOLVED' -Title ('CVE applicability unresolved for ' + $app.DisplayName) -Type 'Coverage' -Evidence ($entry.cve + ': ' + $match.Reason + ' Installed version: ' + $app.DisplayVersion + '.') -Recommendation 'Confirm product version and advisory applicability manually.' -Reference $entry.reference -Cve $entry.cve -Product $app.DisplayName -Installed $app.DisplayVersion -Fixed $entry.fixedVersion
            }
        }
    }
}
$modules['05 Antivirus'] = {
    $av = Check { @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState) } 'antivirus products' -List
    if ($null -ne $av) { $script:Inventory.antivirus = @($av); Rule 'AV-NONE' ($av.Count -eq 0) 'No product reported by SecurityCenter2.' }
    $defender = Check { Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated } 'Microsoft Defender status'
    if ($defender) { $script:Inventory.defender = $defender; Rule 'AV-REALTIME' ($defender.AntivirusEnabled -and -not $defender.RealTimeProtectionEnabled) 'Defender real-time protection is disabled.' }
}
$modules['06 Firewall'] = {
    $fw = Check { @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction) } 'firewall profiles' -List
    if ($null -ne $fw) { $script:Inventory.firewall = @($fw); foreach ($p in $fw) { Rule 'FW-OFF' (-not $p.Enabled) ('Profile: ' + $p.Name) } }
}
$modules['07 BitLocker'] = {
    $vols = Check { @(Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage) } 'BitLocker volumes' -List
    if ($null -ne $vols) { $script:Inventory.bitlocker = @($vols); foreach ($v in $vols) { if ($v.MountPoint -eq $env:SystemDrive) { Rule 'ENC-SYSTEM' ($v.ProtectionStatus -ne 'On') ('System volume: ' + $v.ProtectionStatus) } } }
}
$modules['08 UAC and elevation'] = {
    $uac = Check { Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' } 'UAC'
    if ($null -ne $uac) { Rule 'UAC-OFF' ([int]$uac -eq 0) ('EnableLUA=' + $uac) }
}
$modules['09 SMB'] = {
    $smb1 = Check { (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State } 'SMBv1'
    if ($smb1) { Rule 'SMB1-ON' ($smb1 -eq 'Enabled') ('SMB1Protocol=' + $smb1) }
    $server = Check { Get-SmbServerConfiguration -ErrorAction Stop | Select-Object EnableSMB1Protocol,RequireSecuritySignature } 'SMB server configuration'
    if ($server) { Rule 'SMB1-ON' ([bool]$server.EnableSMB1Protocol) 'SMBv1 server enabled.' }
}
$modules['10 Remote Desktop'] = {
    $rdp = Check { Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' } 'RDP'
    if ($null -ne $rdp) {
        $nla = Check { Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' } 'NLA'
        Rule 'RDP-NLA' ([int]$rdp -eq 0 -and $null -ne $nla -and [int]$nla -eq 0) 'RDP enabled without NLA.'
        $script:Inventory.rdp = [pscustomobject]@{Enabled=([int]$rdp -eq 0); NLA=$nla}
    }
}
$modules['11 WinRM and remote access'] = {
    $svc = Check { Get-Service WinRM -ErrorAction Stop | Select-Object Status,StartType } 'WinRM service'
    if ($svc) { $script:Inventory.winrm = $svc; Rule 'REMOTE-WINRM' ($svc.Status -eq 'Running') 'WinRM is running; confirm need and network restrictions.' }
}
$modules['12 Local administrators'] = {
    $admins = Check { @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource) } 'Administrators group' -List
    if ($null -ne $admins) { $script:Inventory.localAdministrators = @($admins | ForEach-Object { [pscustomobject]@{Type=$_.ObjectClass; Source=$_.PrincipalSource; NameHash=(([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($_.Name)))).Replace('-','').Substring(0,12)) } }); Rule 'ADMIN-MANY' ($admins.Count -gt 3) ('Member count: ' + $admins.Count + '; names omitted from the report.') }
}
$modules['13 Local accounts'] = {
    $accounts = Check { @(Get-LocalUser -ErrorAction Stop | Select-Object Enabled,PasswordRequired,PasswordExpires,LastLogon) } 'local accounts' -List
    if ($null -ne $accounts) { $script:Inventory.localAccounts = [pscustomobject]@{Total=$accounts.Count; Enabled=@($accounts | Where-Object Enabled).Count}; Rule 'ACCOUNT-NOPASS' (@($accounts | Where-Object { $_.Enabled -and -not $_.PasswordRequired }).Count -gt 0) 'An enabled account does not require a password; identity omitted.' }
}
$modules['14 Services'] = {
    $services = Check { @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,State,StartMode,PathName,StartName) } 'services' -List
    if ($null -ne $services) {
        $script:Inventory.services = @($services | Select-Object Name,State,StartMode,PathName)
        foreach ($s in $services) { if ($s.StartMode -eq 'Auto' -and $s.PathName -notmatch '^\s*"' -and $s.PathName -match '^\S+\s+[^"/]' -and $s.PathName -match 'Program Files') { Add-Finding -Id 'SVC-PATH' -Title 'Service path requires review' -Severity 'Low' -Type 'Exposure' -Confidence 'Possible' -Evidence ($s.Name + ': unquoted path; confirm folder permissions.') -Recommendation 'Review the path and permissions with the software owner.' } }
    }
}
$modules['15 Processes'] = {
    $procs = Check { @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,Name,ExecutablePath) } 'processes' -List
    if ($null -ne $procs) { $script:Inventory.processes = @($procs | Select-Object ProcessId,Name,ExecutablePath) }
}
$modules['16 Startup'] = {
    $startup = Check { @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop | Select-Object Name,Command,Location) } 'startup entries' -List
    if ($null -ne $startup) { $script:Inventory.startup = @($startup) }
}
$modules['17 Scheduled tasks'] = {
    $tasks = Check { @(Get-ScheduledTask -ErrorAction Stop | Select-Object TaskName,TaskPath,State) } 'scheduled tasks' -List
    if ($null -ne $tasks) { $script:Inventory.tasks = @($tasks) }
}
$modules['18 Listening ports'] = {
    $ports = Check { @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess) } 'listening TCP ports' -List
    if ($null -ne $ports) { $script:Inventory.listeners = @($ports) }
}
$modules['19 Network and proxy'] = {
    $adapters = Check { @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up' | Select-Object Name,InterfaceDescription,Status) } 'active network adapters' -List
    if ($null -ne $adapters) { $script:Inventory.adapters = @($adapters) }
    $proxy = Check { Get-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyEnable' } 'user proxy'
    if ($null -ne $proxy) { $script:Inventory.proxyEnabled = ([int]$proxy -eq 1) }
}
$modules['20 Hosts file'] = {
    $hosts = Check { @(Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction Stop | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }) } 'hosts file' -List
    if ($null -ne $hosts) { $script:Inventory.hostsActiveLines = $hosts.Count; Rule 'HOSTS-ENTRIES' ($hosts.Count -gt 0) ('Active entries: ' + $hosts.Count + '; content omitted for privacy.') }
}
$modules['21 Browsers'] = {
    $apps = if ($script:Inventory.ContainsKey('software')) { @($script:Inventory.software) } else { @() }
    $browsers = @($apps | Where-Object { $_.DisplayName -match '^(Google Chrome|Mozilla Firefox|Microsoft Edge|Brave)' } | Select-Object DisplayName,DisplayVersion,Publisher)
    $script:Inventory.browsers = $browsers
    $script:ModuleChecks++
}
$modules['22 Event channels'] = {
    $names = @('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Sysmon/Operational')
    $channels = @()
    foreach ($name in $names) {
        $log = Check { Get-WinEvent -ListLog $name -ErrorAction Stop | Select-Object LogName,IsEnabled,RecordCount } ('event channel ' + $name)
        if ($log) { $channels += $log }
    }
    $script:Inventory.eventChannels = $channels
}
$modules['23 Authentication events'] = {
    $events = Check { @(Get-EventsOrNone -Filter @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 500 | Select-Object TimeCreated,Id) } 'failed logons in the last 7 days' -List
    if ($null -ne $events) { $script:Inventory.failedLogons7d = $events.Count; Rule 'AUTH-FAILURES' ($events.Count -ge 25) ('At least ' + $events.Count + ' event 4625 records; read limit 500. Investigate context.') }
}
$modules['24 Permissions and executables'] = {
    $paths = @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    $sample = @()
    foreach ($path in $paths) {
        $files = Check { @(Get-ChildItem -LiteralPath $path -Filter '*.exe' -File -ErrorAction Stop | Select-Object -First 100 FullName,Length) } ('executables in ' + $path) -List
        if ($null -ne $files) { $sample += $files }
    }
    $limit = if ($AuditProfile -eq 'Investigation') { 100 } else { 30 }
    $script:Inventory.executables = @($sample | Select-Object -First $limit | ForEach-Object {
        $sig = $null
        try { $sig = (Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction Stop).Status.ToString() } catch { $sig = 'Undetermined' }
        $hash = ''
        try { $hash = Get-Sha256 -Path $_.FullName } catch { $script:ModuleErrors++ }
        [pscustomobject]@{Path=$_.FullName; Length=$_.Length; Signature=$sig; SHA256=$hash}
    })
    foreach ($file in @($sample | Select-Object -First 10)) {
        $acl = Check { Get-Acl -LiteralPath $file.FullName -ErrorAction Stop } ('ACL for ' + $file.FullName)
        if ($acl) {
            $worldWrite = @($acl.Access | Where-Object {
                $sid = try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
                $_.AccessControlType -eq 'Allow' -and $sid -eq 'S-1-1-0' -and
                (($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -ne 0)
            })
            if ($worldWrite.Count -gt 0) { Add-Finding -Id 'ACL-WORLD-WRITE' -Title 'Executable writable by Everyone' -Severity 'High' -Type 'Configuration' -Evidence $file.FullName -Recommendation 'Confirm the need and correct the ACL with the software owner.' }
        }
    }
    $script:ModuleChecks++
}
$modules['25 Indicators and timeline'] = {
    $since = if ($AuditProfile -eq 'Investigation') { (Get-Date).AddDays(-30) } else { (Get-Date).AddDays(-7) }
    $events = Check { @(Get-EventsOrNone -Filter @{LogName='System'; Id=7045; StartTime=$since} -MaxEvents 100 | Select-Object TimeCreated,Id) } 'service installation events' -List
    if ($null -ne $events) { $script:Inventory.serviceInstallEvents = @($events); Rule 'IOC-SERVICE' ($events.Count -gt 0) ($events.Count.ToString() + ' service installations in the period; verify legitimacy.') }
    if ($AuditProfile -eq 'Investigation') {
        $script:Inventory.timeline = if ($null -ne $events) { @($events | Select-Object TimeCreated,Id) } else { @() }
        if ($CollectEventLogs) {
            $dest = Join-Path $script:RunDir 'Artifacts'
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            foreach ($log in @('System','Application','Security')) {
                try { & wevtutil.exe epl $log (Join-Path $dest ($log + '.evtx')); if ($LASTEXITCODE -ne 0) { throw ('wevtutil exited with code ' + $LASTEXITCODE) }; $script:ModuleChecks++ }
                catch { $script:ModuleErrors++; Add-Finding -Id 'ARTIFACT-ERROR' -Title ('Failed to export ' + $log) -Type 'Coverage' -Evidence (Get-ErrorDetail $_) }
            }
        }
    }
}

$selected = if ($AuditProfile -eq 'Quick') { @('01 Operating system','02 Windows updates','03 Installed software','04 Reviewed CVE matches','05 Antivirus','06 Firewall','08 UAC and elevation','10 Remote Desktop','14 Services','15 Processes','16 Startup','18 Listening ports','21 Browsers','22 Event channels','25 Indicators and timeline') } else { @($modules.Keys) }
$i = 0
foreach ($name in $selected) { $i++; Invoke-Module -Name $name -Body $modules[$name] -Index $i -Total $selected.Count }
Write-Progress -Activity ('ASAT ' + $AuditProfile) -Completed

$findings = @($script:Results.ToArray())
$coverage = @($script:Coverage.ToArray())
$findings | Export-Csv -LiteralPath (Join-Path $script:RunDir 'findings.csv') -NoTypeInformation -Encoding UTF8
$coverage | Export-Csv -LiteralPath (Join-Path $script:RunDir 'coverage.csv') -NoTypeInformation -Encoding UTF8
$real = @($findings | Where-Object { $_.Type -ne 'Coverage' })
$priority = @($real | Where-Object { $_.Severity -in @('Critical','High','Medium') })
$high = @($real | Where-Object { $_.Severity -in @('Critical','High') })
$cveMatches = @($real | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.CVE) })
$coverageGaps = @($coverage | Where-Object { $_.Status -ne 'Assessed' })
$catalogEntries = @($script:Cves.entries | Where-Object { $null -ne $_ })
$cveCoverage = @($coverage | Where-Object { $_.Module -eq '04 Reviewed CVE matches' } | Select-Object -First 1)
$cveStatus = if ($catalogEntries.Count -eq 0) {
    'CVE assessment unavailable: the reviewed catalog is empty. No CVE alert does not mean no vulnerabilities.'
} elseif ($cveCoverage.Count -eq 0 -or $cveCoverage[0].Status -ne 'Assessed') {
    'CVE assessment incomplete. Check the coverage details before interpreting the matches.'
} elseif ($cveMatches.Count -eq 0) {
    'No matches in the reviewed catalog. This does not cover products or vulnerabilities absent from that catalog.'
} else {
    'CVE matches require confirmation against vendor advisory conditions, edition, architecture, and installed version.'
}
if ($script:Inventory.ContainsKey('cveAssessments')) { $cveAssessmentList = @($script:Inventory.cveAssessments) } else { $cveAssessmentList = @() }
$lines = @("ASAT $script:BuildId | $AuditProfile/$Mode", "Source commit: $script:SourceCommit", "Computer: $env:COMPUTERNAME", "Started: $($script:Started.ToString('o'))", "Modules assessed: $(@($coverage | Where-Object Status -eq 'Assessed').Count)/$($coverage.Count)", "Coverage gaps: $($coverageGaps.Count)", "High or critical findings: $($high.Count)", "Priority findings: $($priority.Count)", "CVE matches requiring review: $($cveMatches.Count)", "Reviewed product checks: $($cveAssessmentList.Count)", "CVE catalog: $($script:Cves.version), updated $($script:Cves.updated)", "KEV feed: $script:KevFeedStatus", "EPSS feed: $script:EpssFeedStatus", "CVE assessment: $cveStatus", 'No findings does not prove security.', '')
foreach ($item in $priority) { $lines += ('[{0}] {1}: {2} | {3}' -f $item.Severity,$item.Module,$item.Title,$item.Recommendation) }
$lines | Set-Content -LiteralPath (Join-Path $script:RunDir 'recommendations.txt') -Encoding UTF8
$coverageRows = ($coverage | ForEach-Object { '<tr><td>'+ (Html $_.Module) +'</td><td>'+ (Html $_.Status) +'</td><td>'+ $_.Checks +'</td><td>'+ $_.Errors +'</td></tr>' }) -join "`n"
$findingRows = ($findings | ForEach-Object { '<tr><td>'+ (Html $_.Id) +'</td><td>'+ (Html $_.Severity) +'</td><td>'+ (Html $_.Confidence) +'</td><td>'+ (Html $_.Type) +'</td><td>'+ (Html $_.Title) +'</td><td>'+ (Html $_.Evidence) +'</td><td>'+ (Html $_.Product) +'</td><td>'+ (Html $_.InstalledVersion) +'</td><td>'+ (Html $_.FixedVersion) +'</td><td>'+ (Html $_.CVE) +'</td><td>'+ (Html $_.CVSS) +'</td><td>'+ (Html $_.KEV) +'</td><td>'+ (Html $_.EPSS) +'</td><td>'+ (Html $_.Recommendation) +'</td><td>'+ (Html $_.Reference) +'</td></tr>' }) -join "`n"
$severityRank = @{ Critical=0; High=1; Medium=2; Low=3; Informational=4 }
$topFindings = @($real | Sort-Object @{Expression={ if ($severityRank.ContainsKey([string]$_.Severity)) { $severityRank[[string]$_.Severity] } else { 5 } }}, Title | Select-Object -First 10)
$topRows = ($topFindings | ForEach-Object { '<tr><td>'+ (Html $_.Severity) +'</td><td>'+ (Html $_.Title) +'</td><td>'+ (Html $_.Confidence) +'</td><td>'+ (Html $_.Recommendation) +'</td></tr>' }) -join "`n"
if (-not $topRows) { $topRows = '<tr><td colspan="4">No findings to display. Review coverage before drawing conclusions.</td></tr>' }
$cveRows = ($cveMatches | ForEach-Object { '<tr><td>'+ (Html $_.CVE) +'</td><td>'+ (Html $_.Product) +'</td><td>'+ (Html $_.InstalledVersion) +'</td><td>'+ (Html $_.FixedVersion) +'</td><td>'+ (Html $_.Confidence) +'</td><td>'+ (Html $_.KEV) +'</td><td>'+ (Html $_.EPSS) +'</td><td>'+ (Html $_.Reference) +'</td></tr>' }) -join "`n"
if (-not $cveRows) { $cveRows = '<tr><td colspan="8">No reviewed CVE matches to display.</td></tr>' }
$assessmentRows = ($cveAssessmentList | ForEach-Object {
    $result = switch ($_.Status) { 'OutsideAffectedRange' { 'At/above listed fix' } 'Possible' { 'Needs verification' } default { 'Unresolved' } }
    '<tr><td>'+ (Html $_.CVE) +'</td><td>'+ (Html $_.Product) +'</td><td>'+ (Html $_.InstalledVersion) +'</td><td>'+ (Html $result) +'</td><td>'+ (Html $_.Reason) +'</td></tr>'
}) -join "`n"
if (-not $assessmentRows) { $assessmentRows = '<tr><td colspan="5">No installed product matched the reviewed catalog identifiers.</td></tr>' }
$html = @"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASAT - Security audit</title>
<style>body{font:16px/1.5 Segoe UI,Arial,sans-serif;max-width:1200px;margin:auto;padding:2rem;color:#1b2633;background:#f6f8fb}h1,h2{color:#123c55}.card{background:white;border:1px solid #d5dfe6;border-radius:10px;padding:1.2rem;margin:1rem 0}.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1rem;margin:1rem 0}.metric{background:white;border:1px solid #d5dfe6;border-radius:10px;padding:1rem}.metric span{display:block;color:#435569}.metric strong{display:block;font-size:2rem;color:#123c55}table{border-collapse:collapse;width:100%;background:white}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #dce5eb;vertical-align:top}th{background:#e8f0f5}.note{border-left:4px solid #b45309;padding:1rem;background:#fff8e8;overflow-wrap:anywhere}td{overflow-wrap:anywhere}.wide{overflow-x:auto}</style></head>
<body><h1>AETP Security Audit Toolkit</h1>
<div class="card"><strong>$(Html $env:COMPUTERNAME)</strong> · $(Html $AuditProfile) / $(Html $Mode)<br>$(Html ($script:Started.ToString('o'))) · Build $(Html $script:BuildId)<br>Source commit: $(Html $script:SourceCommit)<br>CVE catalog: $(Html $script:Cves.version), updated $(Html $script:Cves.updated)<br>KEV feed: $(Html $script:KevFeedStatus)<br>EPSS feed: $(Html $script:EpssFeedStatus)</div>
<h2>Security overview</h2>
<div class="summary"><div class="metric"><span>High or critical</span><strong>$($high.Count)</strong></div><div class="metric"><span>CVE matches to review</span><strong>$($cveMatches.Count)</strong></div><div class="metric"><span>Catalog product checks</span><strong>$($cveAssessmentList.Count)</strong></div><div class="metric"><span>Findings</span><strong>$($real.Count)</strong></div><div class="metric"><span>Coverage gaps</span><strong>$($coverageGaps.Count)</strong></div></div>
<p class="note">$(Html $cveStatus) Coverage shows what could be queried. No alerts does not prove security.</p>
<h2>Priority findings</h2><div class="wide"><table><thead><tr><th>Severity</th><th>Finding</th><th>Confidence</th><th>Recommended next step</th></tr></thead><tbody>$topRows</tbody></table></div>
<h2>Known vulnerabilities (CVE)</h2><div class="wide"><table><thead><tr><th>CVE</th><th>Product</th><th>Installed</th><th>Fixed</th><th>Confidence</th><th>KEV</th><th>EPSS</th><th>Advisory</th></tr></thead><tbody>$cveRows</tbody></table></div>
<h2>Reviewed product checks</h2><p>These results apply only to the listed advisories; a fixed result is not a general security verdict.</p><div class="wide"><table><thead><tr><th>CVE</th><th>Product</th><th>Installed</th><th>Result</th><th>Reason</th></tr></thead><tbody>$assessmentRows</tbody></table></div>
<h2>All findings ($($findings.Count))</h2><div class="wide"><table><thead><tr><th>ID</th><th>Severity</th><th>Confidence</th><th>Type</th><th>Finding</th><th>Evidence</th><th>Product</th><th>Installed</th><th>Fixed</th><th>CVE</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Recommendation</th><th>Reference</th></tr></thead><tbody>$findingRows</tbody></table></div>
<h2>Coverage</h2><table><thead><tr><th>Module</th><th>Status</th><th>Checks</th><th>Errors</th></tr></thead><tbody>$coverageRows</tbody></table>
</body></html>
"@
$html | Set-Content -LiteralPath (Join-Path $script:RunDir 'report.html') -Encoding UTF8
$manifest = @(Get-ChildItem -LiteralPath $script:RunDir -File -Recurse | Where-Object Name -ne 'SHA256.csv' | ForEach-Object { [pscustomobject]@{Path=$_.FullName.Substring($script:RunDir.Length+1); SHA256=(Get-Sha256 -Path $_.FullName); Bytes=$_.Length} })
$manifest | Export-Csv -LiteralPath (Join-Path $script:RunDir 'SHA256.csv') -NoTypeInformation -Encoding UTF8
Write-Host ('ASAT completed. Results: ' + $script:RunDir)
