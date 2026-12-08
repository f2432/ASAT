#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('current','stable')][string]$Channel,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$Commit,
    [string]$OutputDirectory = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $PSScriptRoot '..\dist' }
function Get-Sha256 {
    param([Parameter(Mandatory=$true)][string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','') }
    finally { $sha.Dispose(); $stream.Dispose() }
}
$sourceRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$version = (Get-Content -LiteralPath (Join-Path $sourceRoot 'VERSION') -Raw -Encoding UTF8).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'VERSION must contain a semantic version such as 0.1.0.' }
$commit = $Commit.ToLowerInvariant()
$buildId = if ($Channel -eq 'current') { $version + '+g' + $commit.Substring(0,12) } else { $version }
$assetName = if ($Channel -eq 'current') { 'ASAT-current.zip' } else { 'ASAT-portable.zip' }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$outputRoot = (Resolve-Path -LiteralPath $OutputDirectory).Path
$stage = Join-Path $outputRoot ('.stage-' + [guid]::NewGuid().ToString('N'))
$stageFull = [IO.Path]::GetFullPath($stage)
if (-not $stageFull.StartsWith(($outputRoot.TrimEnd('\') + '\'),[StringComparison]::OrdinalIgnoreCase)) { throw 'The staging path is outside the output directory.' }
$package = Join-Path $stage 'ASAT'
$zipPath = Join-Path $outputRoot $assetName
$checksumPath = $zipPath + '.sha256'
if (Test-Path -LiteralPath $zipPath) { throw ('Output already exists: ' + $zipPath) }
try {
    New-Item -ItemType Directory -Path $package -Force | Out-Null
    $files = @(& git -C $sourceRoot ls-files --cached --others --exclude-standard)
    if ($LASTEXITCODE -ne 0 -or $files.Count -eq 0) { throw 'Unable to list source files.' }
    $files = @($files | Where-Object {
        $_ -notmatch '^(\.github/|tools/|tests/)' -and $_ -ne '.gitignore' -and
        (Test-Path -LiteralPath (Join-Path $sourceRoot $_) -PathType Leaf)
    })
    foreach ($relative in $files) {
        $source = Join-Path $sourceRoot $relative
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw ('Tracked file missing: ' + $relative) }
        $target = Join-Path $package $relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        Copy-Item -LiteralPath $source -Destination $target -ErrorAction Stop
    }
    if (-not (Test-Path -LiteralPath (Join-Path $package 'Scripts\ASAT.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Scripts\Start-ASAT.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Scripts\CveEngine.psm1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Scripts\WindowsUpdates.psm1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Scripts\Manage-ASATCve.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Scripts\Get-ASATCveCandidate.ps1')) -or -not (Test-Path -LiteralPath (Join-Path $package 'Run-ASAT.cmd')) -or -not (Test-Path -LiteralPath (Join-Path $package 'VERSION')) -or -not (Test-Path -LiteralPath (Join-Path $package 'LICENSE'))) { throw 'Required runtime or license files are missing.' }
    $buildInfo = [ordered]@{
        schema=1; toolkitVersion=$version; buildId=$buildId; channel=$Channel;
        commit=$commit; builtAtUtc=[DateTime]::UtcNow.ToString('o')
    }
    $utf8 = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $package 'BUILD-INFO.json'),($buildInfo | ConvertTo-Json -Depth 4),$utf8)
    $manifest = @(Get-ChildItem -LiteralPath $package -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{Path=$_.FullName.Substring($package.Length+1); SHA256=(Get-Sha256 -Path $_.FullName); Bytes=$_.Length}
    })
    $manifest | Export-Csv -LiteralPath (Join-Path $package 'MANIFEST-SHA256.csv') -NoTypeInformation -Encoding UTF8
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($stage,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
    $zipHash = (Get-Sha256 -Path $zipPath).ToLowerInvariant()
    [IO.File]::WriteAllText($checksumPath,($zipHash + '  ' + $assetName + [Environment]::NewLine),$utf8)
    Write-Output ('Build: ' + $buildId)
    Write-Output ('Archive: ' + $zipPath)
    Write-Output ('SHA-256: ' + $zipHash)
} finally {
    if (Test-Path -LiteralPath $stageFull) { Remove-Item -LiteralPath $stageFull -Recurse -Force }
}
