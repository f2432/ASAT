$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $source 'Scripts\CveEngine.psm1') -Force
$catalog = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures\cve-sample.json') -Raw -Encoding UTF8 | ConvertFrom-Json
[void](Test-ASATCveCatalog -Catalog $catalog)
if (@($catalog.entries).Count -ne 2) { throw 'Expected two reviewed entries.' }

$cases = @(
    @{Name='7-Zip 24.08 (x64)';Version='24.08';Publisher='Igor Pavlov';Expected='Possible'},
    @{Name='7-Zip 24.08 (x64 edition)';Version='24.08.00.0';Publisher='Igor Pavlov';Expected='Possible'},
    @{Name='7-Zip 24.09 (x64)';Version='24.09';Publisher='Igor Pavlov';Expected='OutsideAffectedRange'},
    @{Name='7-Zip 24.09 (x64)';Version='24.08';Publisher='Igor Pavlov';Expected='Unresolved'},
    @{Name='7-Zip 24.07 (x64)';Version='24.07';Publisher='Igor Pavlov';Expected='Unresolved'},
    @{Name='7-Zip 24.08 (x64)';Version='unknown';Publisher='Igor Pavlov';Expected='Unresolved'},
    @{Name='Google Chrome';Version='142.0.7444.100';Publisher='Google LLC';Expected='Possible'},
    @{Name='Google Chrome';Version='142.0.7444.134';Publisher='Google LLC';Expected='OutsideAffectedRange'},
    @{Name='Google Chrome';Version='158.0.8127.108';Publisher='Google LLC';Expected='OutsideAffectedRange'},
    @{Name='Google Chrome';Version='142.0.7444.100';Publisher='Impostor';Expected='None'}
)
foreach ($case in $cases) {
    $app = [pscustomobject]@{DisplayName=$case.Name; DisplayVersion=$case.Version; Publisher=$case.Publisher}
    $matches = @(Get-ASATCveMatches -Software @($app) -Entries $catalog.entries)
    $actual = if ($matches.Count -eq 0) { 'None' } else { $matches[0].Status }
    if ($actual -ne $case.Expected -or $matches.Count -gt 1) { throw ('Match failed: ' + $case.Name + ' ' + $case.Version + ' -> ' + $actual) }
}
Write-Output 'CVE affected/fixed/ambiguous/product identity cases: OK'

$invalid = $catalog | ConvertTo-Json -Depth 12 | ConvertFrom-Json
$invalid.entries[0].displayNameRegex = '7-Zip.*'
$rejected = $false
try { [void](Test-ASATCveCatalog -Catalog $invalid) } catch { $rejected = $true }
if (-not $rejected) { throw 'Unanchored product pattern was accepted.' }
Write-Output 'Catalog validation: OK'

$testRoot = Join-Path $env:TEMP ('ASAT-cve-test-' + [guid]::NewGuid().ToString('N'))
$resolvedTarget = [IO.Path]::GetFullPath($testRoot)
$resolvedTemp = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
if (-not $resolvedTarget.StartsWith($resolvedTemp,[StringComparison]::OrdinalIgnoreCase)) { throw 'Test directory escaped temp.' }
try {
    New-Item -ItemType Directory -Path (Join-Path $testRoot 'Scripts') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $testRoot 'Data') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $source 'Scripts\CveEngine.psm1') -Destination (Join-Path $testRoot 'Scripts\CveEngine.psm1')
    Copy-Item -LiteralPath (Join-Path $source 'Scripts\Update-ASAT.ps1') -Destination (Join-Path $testRoot 'Scripts\Update-ASAT.ps1')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'fixtures\cve-sample.json') -Destination (Join-Path $testRoot 'Data\cve.json')
    function Invoke-RestMethod {
        param([string]$Uri,[int]$TimeoutSec)
        if ($Uri -like '*cisa.gov*') { return [pscustomobject]@{vulnerabilities=@([pscustomobject]@{cveID='CVE-2025-0411'})} }
        if ($Uri -like '*first.org*') { return [pscustomobject]@{data=@([pscustomobject]@{cve='CVE-2025-0411';epss='0.14'},[pscustomobject]@{cve='CVE-2025-12725';epss='0.03'})} }
        throw ('Unexpected feed URI: ' + $Uri)
    }
    & (Join-Path $testRoot 'Scripts\Update-ASAT.ps1') -ReviewedCatalog (Join-Path $testRoot 'Data\cve.json') -RefreshKEV -RefreshEPSS
    $enriched = Get-Content -LiteralPath (Join-Path $testRoot 'Data\cve.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    [void](Test-ASATCveCatalog -Catalog $enriched)
    if ($enriched.version -ne $catalog.version -or $enriched.updated -ne $catalog.updated -or -not $enriched.importedAtUtc -or -not $enriched.kevUpdatedAtUtc -or -not $enriched.epssUpdatedAtUtc) { throw 'Catalog provenance changed incorrectly.' }
    if ($enriched.entries[0].kev -ne $true -or $enriched.entries[1].kev -ne $false -or [math]::Abs($enriched.entries[0].epss - 0.14) -gt 0.0001) { throw 'Feed enrichment failed.' }
    Write-Output 'Offline updater with mocked KEV/EPSS feeds: OK'

    $targetCatalog = Join-Path $testRoot 'Data\cve.json'
    $beforeHash = (Get-FileHash -LiteralPath $targetCatalog -Algorithm SHA256).Hash
    $invalidCatalogPath = Join-Path $testRoot 'invalid-catalog.json'
    $invalid | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $invalidCatalogPath -Encoding UTF8
    $rejectedImport = $false
    try { & (Join-Path $testRoot 'Scripts\Update-ASAT.ps1') -ReviewedCatalog $invalidCatalogPath } catch { $rejectedImport = $true }
    if (-not $rejectedImport -or (Get-FileHash -LiteralPath $targetCatalog -Algorithm SHA256).Hash -ne $beforeHash) { throw 'Invalid import changed the installed catalog.' }
    Write-Output 'Invalid import preserves catalog: OK'

}
finally {
    Remove-Item Function:\Invoke-RestMethod -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $resolvedTarget) { Remove-Item -LiteralPath $resolvedTarget -Recurse -Force }
}
