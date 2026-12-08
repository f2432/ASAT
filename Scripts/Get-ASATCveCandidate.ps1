#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^CVE-\d{4}-\d{4,}$')][string]$CveId,
    [string]$OutputPath = '',
    [string]$ResponseFile = ''
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$uri = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=' + [uri]::EscapeDataString($CveId)
$response = if ($ResponseFile) { Get-Content -LiteralPath (Resolve-Path -LiteralPath $ResponseFile).Path -Raw -Encoding UTF8 | ConvertFrom-Json } else { Invoke-RestMethod -Uri $uri -TimeoutSec 60 }
$records = @($response.vulnerabilities | Where-Object { $null -ne $_ })
if ($records.Count -ne 1 -or $records[0].cve.id -ine $CveId) { throw 'NVD did not return exactly the requested CVE.' }
$cve = $records[0].cve
$english = @($cve.descriptions | Where-Object { $_.lang -eq 'en' } | Select-Object -First 1)
$candidate = [ordered]@{
    schema=1;status='Unreviewed candidate';cve=[string]$cve.id;
    source=$uri;retrievedAtUtc=[DateTime]::UtcNow.ToString('o');
    published=$cve.published;lastModified=$cve.lastModified;vulnStatus=$cve.vulnStatus;
    description=$(if ($english.Count) { [string]$english[0].value } else { '' });
    references=@($cve.references | ForEach-Object { [pscustomobject]@{url=$_.url;source=$_.source;tags=$_.tags} });
    metrics=$cve.metrics;configurations=$cve.configurations
}
if (-not $OutputPath) { $OutputPath = Join-Path $root ('State\Candidates\' + $CveId + '.json') }
$parent = Split-Path -Parent $OutputPath
New-Item -ItemType Directory -Path $parent -Force | Out-Null
if (Test-Path -LiteralPath $OutputPath) { throw ('Candidate already exists: ' + $OutputPath) }
$candidate | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Output ('Unreviewed candidate: ' + $OutputPath)
Write-Output 'Review the vendor advisory, product identity, affected range and fix before creating a catalog entry.'
