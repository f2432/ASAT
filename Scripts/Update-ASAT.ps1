#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ReviewedCatalog,
    [switch]$RefreshKEV,
    [switch]$RefreshEPSS
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CveEngine.psm1') -Force

$source = (Resolve-Path -LiteralPath $ReviewedCatalog).Path
$catalog = Get-Content -LiteralPath $source -Raw -Encoding UTF8 | ConvertFrom-Json
[void](Test-ASATCveCatalog -Catalog $catalog)
$entries = @($catalog.entries)

if ($RefreshKEV) {
    $feed = Invoke-RestMethod -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' -TimeoutSec 60
    if ($null -eq $feed.vulnerabilities) { throw 'CISA KEV response has no vulnerabilities list.' }
    $kev = @{}
    foreach ($item in @($feed.vulnerabilities)) { if ($item.cveID -match '^CVE-\d{4}-\d{4,}$') { $kev[[string]$item.cveID] = $true } }
    foreach ($entry in $entries) { $entry | Add-Member -NotePropertyName kev -NotePropertyValue ([bool]$kev.ContainsKey([string]$entry.cve)) -Force }
    $catalog | Add-Member -NotePropertyName kevUpdatedAtUtc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
}

if ($RefreshEPSS -and $entries.Count -gt 0) {
    $ids = @($entries | Select-Object -ExpandProperty cve -Unique)
    $scores = @{}
    for ($index = 0; $index -lt $ids.Count; $index += 50) {
        $last = [math]::Min($index + 49, $ids.Count - 1)
        $query = [string]::Join(',', [string[]]$ids[$index..$last])
        $response = Invoke-RestMethod -Uri ('https://api.first.org/data/v1/epss?cve=' + [uri]::EscapeDataString($query)) -TimeoutSec 60
        if ($null -eq $response.data) { throw 'FIRST EPSS response has no data list.' }
        foreach ($row in @($response.data)) {
            if ($row.cve -notin $ids) { throw 'Unexpected CVE in FIRST EPSS response.' }
            $score = 0.0
            if (-not [double]::TryParse([string]$row.epss,[Globalization.NumberStyles]::Float,[Globalization.CultureInfo]::InvariantCulture,[ref]$score) -or $score -lt 0 -or $score -gt 1) { throw ('Invalid EPSS value for ' + $row.cve) }
            $scores[[string]$row.cve] = $score
        }
    }
    foreach ($entry in $entries) {
        $score = if ($scores.ContainsKey([string]$entry.cve)) { $scores[[string]$entry.cve] } else { $null }
        $entry | Add-Member -NotePropertyName epss -NotePropertyValue $score -Force
    }
    $catalog | Add-Member -NotePropertyName epssUpdatedAtUtc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
}

$catalog | Add-Member -NotePropertyName importedAtUtc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
$toolkitRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$target = Join-Path $toolkitRoot 'Data\cve.json'
$temporary = $target + '.' + [guid]::NewGuid().ToString('N') + '.new'
try {
    $catalog | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding UTF8
    $roundTrip = Get-Content -LiteralPath $temporary -Raw -Encoding UTF8 | ConvertFrom-Json
    [void](Test-ASATCveCatalog -Catalog $roundTrip)
    Move-Item -LiteralPath $temporary -Destination $target -Force
}
finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
}
Write-Host ('Catalog imported: ' + $target + ' | ' + $entries.Count + ' reviewed entries | version ' + $catalog.version)
