#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Add','Update')][string]$Action,
    [Parameter(Mandatory=$true)][string]$EntryFile,
    [string]$CatalogPath = '',
    [switch]$Preview
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CveEngine.psm1') -Force
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $CatalogPath) { $CatalogPath = Join-Path $root 'Data\cve.json' }
$target = (Resolve-Path -LiteralPath $CatalogPath).Path
$source = (Resolve-Path -LiteralPath $EntryFile).Path
$catalog = Get-Content -LiteralPath $target -Raw -Encoding UTF8 | ConvertFrom-Json
[void](Test-ASATCveCatalog -Catalog $catalog)
$entry = Get-Content -LiteralPath $source -Raw -Encoding UTF8 | ConvertFrom-Json
if ($entry -is [array] -or $null -eq $entry -or -not $entry.PSObject.Properties['cve']) { throw 'EntryFile must contain one CVE entry object.' }
$candidate = [pscustomobject]@{schema=1;version='candidate';updated=(Get-Date -Format 'yyyy-MM-dd');entries=@($entry)}
[void](Test-ASATCveCatalog -Catalog $candidate)
$entries = New-Object 'System.Collections.Generic.List[object]'
foreach ($item in @($catalog.entries)) { [void]$entries.Add($item) }
$indices = @(
    for ($i=0; $i -lt $entries.Count; $i++) {
        if ($entries[$i].cve -ieq $entry.cve -and $entries[$i].publisher -ieq $entry.publisher -and $entries[$i].product -ieq $entry.product) { $i }
    }
)
if ($Action -eq 'Add') {
    if ($indices.Count) { throw 'This CVE/product already exists; use -Action Update.' }
    [void]$entries.Add($entry)
} else {
    if ($indices.Count -ne 1) { throw 'Update requires exactly one existing CVE/product entry.' }
    $entries[$indices[0]] = $entry
}
$today = Get-Date -Format 'yyyy-MM-dd'
$sequence = 1
if ([string]$catalog.version -match ('^' + [regex]::Escape($today) + '\.(\d+)$')) { $sequence = [int]$Matches[1] + 1 }
$previousVersion = [string]$catalog.version
$catalog.version = $today + '.' + $sequence
$catalog.updated = $today
$catalog.entries = @($entries.ToArray())
$catalog | Add-Member -NotePropertyName lastChange -NotePropertyValue ([pscustomobject]@{
    action=$Action; cve=[string]$entry.cve; product=[string]$entry.product;
    changedAtUtc=[DateTime]::UtcNow.ToString('o'); previousVersion=$previousVersion;
    advisory=[string]$entry.reference
}) -Force
[void](Test-ASATCveCatalog -Catalog $catalog)
if ($Preview) { Write-Output ("Preview: $Action $($entry.cve) / $($entry.product); catalog $previousVersion -> $($catalog.version); $($entries.Count) entries."); return }
$catalogDirectory = Split-Path -Parent $target
$stateParent = if ((Split-Path -Leaf $catalogDirectory) -eq 'Data') { Split-Path -Parent $catalogDirectory } else { $catalogDirectory }
$backupRoot = Join-Path $stateParent 'State\CatalogBackups'
New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
$backup = Join-Path $backupRoot ('cve-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
$temporary = $target + '.' + [guid]::NewGuid().ToString('N') + '.new'
try {
    $catalog | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $temporary -Encoding UTF8
    $roundTrip = Get-Content -LiteralPath $temporary -Raw -Encoding UTF8 | ConvertFrom-Json
    [void](Test-ASATCveCatalog -Catalog $roundTrip)
    Copy-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
    Move-Item -LiteralPath $temporary -Destination $target -Force -ErrorAction Stop
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
}
Write-Output ("Catalog: $($catalog.version); $Action $($entry.cve) / $($entry.product); $($entries.Count) entries.")
Write-Output ('Backup: ' + $backup)
