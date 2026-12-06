#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$ReviewedCatalog,[switch]$RefreshKEV)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $ReviewedCatalog).Path
$catalog = Get-Content -LiteralPath $source -Raw -Encoding UTF8 | ConvertFrom-Json
if ($catalog.schema -ne 1 -or $null -eq $catalog.entries) { throw 'Incompatible catalog. Expected schema=1 and entries.' }
$ids = @{}
foreach ($e in @($catalog.entries)) {
    foreach ($field in @('cve','publisher','product','minVersion','fixedVersion','severity','reference')) {
        if (-not $e.$field) { throw ('Missing field: ' + $field) }
    }
    if ($e.cve -notmatch '^CVE-\d{4}-\d{4,}$') { throw ('Invalid CVE: ' + $e.cve) }
    if ($e.severity -notin @('Critical','High','Medium','Low')) { throw ('Invalid severity: ' + $e.severity) }
    if ($e.reference -notmatch '^https://') { throw ('HTTPS reference required: ' + $e.cve) }
    try { $min = [version]$e.minVersion; $fixed = [version]$e.fixedVersion } catch { throw ('Invalid version: ' + $e.cve) }
    if ($min -ge $fixed) { throw ('Invalid version range: ' + $e.cve) }
    $key = "$($e.cve)|$($e.publisher)|$($e.product)|$($e.minVersion)|$($e.fixedVersion)"
    if ($ids.ContainsKey($key)) { throw ('Duplicate entry: ' + $key) }
    $ids[$key] = $true
}
if ($RefreshKEV) {
    $feed = Invoke-RestMethod -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' -TimeoutSec 60
    $kev = @{}
    foreach ($v in @($feed.vulnerabilities)) { $kev[$v.cveID] = $true }
    foreach ($e in @($catalog.entries)) { $e | Add-Member -NotePropertyName kev -NotePropertyValue ([bool]$kev.ContainsKey($e.cve)) -Force }
}
$catalog.version = (Get-Date -Format 'yyyy-MM-dd.HHmmss')
$catalog.updated = (Get-Date -Format 'yyyy-MM-dd')
$target = Join-Path $PSScriptRoot 'Data\cve.json'
$temporary = $target + '.new'
$catalog | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $temporary -Encoding UTF8
Get-Content -LiteralPath $temporary -Raw -Encoding UTF8 | ConvertFrom-Json | Out-Null
Move-Item -LiteralPath $temporary -Destination $target -Force
Write-Host ('Catalog validated and updated: ' + $target + ' | ' + @($catalog.entries).Count + ' entries')
