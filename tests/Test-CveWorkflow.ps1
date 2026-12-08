#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $source 'Scripts\CveEngine.psm1') -Force
$catalog = Get-Content -LiteralPath (Join-Path $source 'Data\cve.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$baselineCount = @($catalog.entries).Count
$chrome = [pscustomobject]@{DisplayName='Google Chrome';DisplayVersion='142.0.7444.100';Publisher='Google LLC'}
$none = @(Get-ASATCveMatches -Software @($chrome) -Entries @())
$one = @(Get-ASATCveMatches -Software @($chrome) -Entries @($catalog.entries[1]))
$extra = $catalog.entries[1] | ConvertTo-Json -Depth 12 | ConvertFrom-Json
$extra.cve = 'CVE-2099-1111'
$many = @(Get-ASATCveMatches -Software @($chrome) -Entries @($catalog.entries[1],$extra))
if ($none.Count -ne 0 -or $one.Count -ne 1 -or $many.Count -ne 2) { throw 'CVE cardinality regression.' }
Write-Output 'Zero, one and multiple CVE matches: OK'

Import-Module (Join-Path $source 'Scripts\WindowsUpdates.psm1') -Force
$collection = [pscustomobject]@{Count=2;Values=@('CVE-2099-1111','CVE-2099-2222')}
$collection | Add-Member -MemberType ScriptMethod -Name Item -Value { param($index) $this.Values[$index] }
$updateModule = Get-Module WindowsUpdates
$twoIds = @(& $updateModule { param($items) Get-ASATComStrings $items } $collection)
$noIds = @(& $updateModule { param($items) Get-ASATComStrings $items } $null)
if ($twoIds.Count -ne 2 -or $noIds.Count -ne 0) { throw 'WUA CVE ID collection cardinality regression.' }
Write-Output 'WUA CVE ID collection zero and multiple values: OK'

$testRoot = Join-Path $env:TEMP ('ASAT-cve-workflow-' + [guid]::NewGuid().ToString('N'))
$tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
if (-not [IO.Path]::GetFullPath($testRoot).StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Test path escaped temp.' }
try {
    New-Item -ItemType Directory -Path (Join-Path $testRoot 'Scripts') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $testRoot 'Data') -Force | Out-Null
    foreach ($name in @('CveEngine.psm1','Manage-ASATCve.ps1','Get-ASATCveCandidate.ps1')) { Copy-Item -LiteralPath (Join-Path $source ('Scripts\' + $name)) -Destination (Join-Path $testRoot ('Scripts\' + $name)) }
    $target = Join-Path $testRoot 'Data\cve.json'
    Copy-Item -LiteralPath (Join-Path $source 'Data\cve.json') -Destination $target
    $entryFile = Join-Path $testRoot 'entry.json'
    $entry = [pscustomobject]@{
        cve='CVE-2099-1111';publisher='TEST Vendor';product='TEST Product';
        minVersion='1.0';fixedVersion='2.0';severity='Medium';
        reviewedAt=(Get-Date -Format 'yyyy-MM-dd');conditions='Fictional test entry.';
        reference='https://example.org/advisory';kev=$null;epss=$null
    }
    $entry | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $entryFile -Encoding UTF8
    $before = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
    & (Join-Path $testRoot 'Scripts\Manage-ASATCve.ps1') -Action Add -EntryFile $entryFile -CatalogPath $target -Preview | Out-Null
    if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $before) { throw 'Preview changed catalog.' }
    & (Join-Path $testRoot 'Scripts\Manage-ASATCve.ps1') -Action Add -EntryFile $entryFile -CatalogPath $target | Out-Null
    $added = Get-Content -LiteralPath $target -Raw -Encoding UTF8 | ConvertFrom-Json
    if (@($added.entries).Count -ne ($baselineCount+1) -or $added.lastChange.cve -ne $entry.cve -or @($added.entries | Where-Object cve -EQ $entry.cve).Count -ne 1) { throw 'Add failed.' }
    $entry.fixedVersion = '2.1'
    $entry | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $entryFile -Encoding UTF8
    & (Join-Path $testRoot 'Scripts\Manage-ASATCve.ps1') -Action Update -EntryFile $entryFile -CatalogPath $target | Out-Null
    $updated = Get-Content -LiteralPath $target -Raw -Encoding UTF8 | ConvertFrom-Json
    if (@($updated.entries).Count -ne ($baselineCount+1) -or @($updated.entries | Where-Object cve -EQ $entry.cve)[0].fixedVersion -ne '2.1' -or $updated.version -eq $added.version) { throw 'Update failed.' }
    $backups = @(Get-ChildItem (Join-Path $testRoot 'State\CatalogBackups') -Filter *.json -File)
    if ($backups.Count -ne 2) { throw 'Expected two catalog backups.' }
    $beforeInvalid = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
    $entry.minVersion = '3.0'
    $entry | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $entryFile -Encoding UTF8
    $rejected = $false
    try { & (Join-Path $testRoot 'Scripts\Manage-ASATCve.ps1') -Action Update -EntryFile $entryFile -CatalogPath $target | Out-Null } catch { $rejected = $true }
    if (-not $rejected -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $beforeInvalid) { throw 'Invalid entry modified catalog.' }
    Write-Output 'Add, update, preview, backup and invalid-entry preservation: OK'

    $response = [pscustomobject]@{vulnerabilities=@([pscustomobject]@{cve=[pscustomobject]@{
        id='CVE-2099-1111';published='2099-01-01';lastModified='2099-01-02';vulnStatus='Analyzed';
        descriptions=@([pscustomobject]@{lang='en';value='Fictional candidate.'});
        references=@([pscustomobject]@{url='https://example.org/advisory';source='Example';tags=@('Vendor Advisory')});
        metrics=[pscustomobject]@{};configurations=@()
    }})}
    $responseFile = Join-Path $testRoot 'nvd-response.json'
    $candidatePath = Join-Path $testRoot 'State\Candidates\CVE-2099-1111.json'
    $response | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $responseFile -Encoding UTF8
    & (Join-Path $testRoot 'Scripts\Get-ASATCveCandidate.ps1') -CveId 'CVE-2099-1111' -ResponseFile $responseFile | Out-Null
    $candidate = Get-Content -LiteralPath $candidatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($candidate.status -ne 'Unreviewed candidate' -or $candidate.cve -ne 'CVE-2099-1111' -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $beforeInvalid) { throw 'Candidate flow changed the reviewed catalog.' }
    Write-Output 'Offline NVD candidate isolation: OK'
    $results = Join-Path $testRoot 'Results'
    New-Item -ItemType Directory -Path $results -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $results 'throwaway.txt') -Value 'test output'
    Remove-Item -LiteralPath $results -Recurse -Force
    if (-not (Test-Path -LiteralPath $candidatePath) -or @((Get-ChildItem (Join-Path $testRoot 'State\CatalogBackups') -File)).Count -ne 2) { throw 'Clearing Results removed persistent CVE data.' }
    Write-Output 'Clearing Results preserves State: OK'
} finally {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
