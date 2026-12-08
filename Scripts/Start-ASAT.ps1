#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Quick','Full','Investigation')][string]$AuditProfile = 'Full',
    [switch]$ElevatedChild,
    [string]$DiagnosticPath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-ASATAudit {
    param([ValidateSet('ADMIN','USER')][string]$Mode)
    $engine = Join-Path $PSScriptRoot 'ASAT.ps1'
    Write-Host ('Starting ASAT ' + $AuditProfile + '/' + $Mode + '...')
    try {
        & $engine -AuditProfile $AuditProfile -Mode $Mode
        if (-not $?) { return 1 }
        return 0
    }
    catch {
        $detail = @(
            'ASAT audit failed: ' + $_.Exception.Message,
            'Position: ' + $_.InvocationInfo.PositionMessage,
            'Stack: ' + $_.ScriptStackTrace
        ) -join [Environment]::NewLine
        Write-Host $detail -ForegroundColor Red
        if (-not [string]::IsNullOrWhiteSpace($DiagnosticPath)) {
            try {
                $detail | Set-Content -LiteralPath $DiagnosticPath -Encoding UTF8 -ErrorAction Stop
                Write-Host ('Diagnostic file: ' + $DiagnosticPath) -ForegroundColor Yellow
            }
            catch { Write-Host ('Could not save diagnostic file: ' + $_.Exception.Message) -ForegroundColor Yellow }
        }
        return 1
    }
}

if ($ElevatedChild) {
    if (-not (Test-IsAdministrator)) {
        Write-Host 'The elevated process did not receive an administrator token.' -ForegroundColor Yellow
        exit 72
    }
    exit (Invoke-ASATAudit -Mode ADMIN)
}

if (Test-IsAdministrator) {
    exit (Invoke-ASATAudit -Mode ADMIN)
}

$resultsRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'Results'
New-Item -ItemType Directory -Path $resultsRoot -Force | Out-Null
$DiagnosticPath = Join-Path $resultsRoot ('ASAT-launch-error-' + [guid]::NewGuid().ToString('N') + '.txt')
$powershell = Join-Path $PSHOME 'powershell.exe'
$arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -AuditProfile {1} -ElevatedChild -DiagnosticPath "{2}"' -f $PSCommandPath,$AuditProfile,$DiagnosticPath
Write-Host 'Requesting administrator access through Windows UAC...'
try {
    $child = Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -PassThru -ErrorAction Stop
}
catch {
    Write-Host ('Administrator access could not be started: ' + $_.Exception.Message) -ForegroundColor Yellow
    Write-Host 'Continuing as USER with reduced coverage.' -ForegroundColor Yellow
    exit (Invoke-ASATAudit -Mode USER)
}
if ($null -eq $child) {
    Write-Host 'The elevation result is unknown. No second audit was started.' -ForegroundColor Red
    exit 1
}
try {
    $child.WaitForExit()
}
catch {
    Write-Host ('Unable to confirm completion of the elevated process: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
if ($child.ExitCode -eq 72) {
    Write-Host 'Administrator access was not granted; continuing as USER.' -ForegroundColor Yellow
    exit (Invoke-ASATAudit -Mode USER)
}
if ($child.ExitCode -ne 0) {
    Write-Host ('The ADMIN audit started but failed (exit code ' + $child.ExitCode + '). USER audit was not started.') -ForegroundColor Red
    if (Test-Path -LiteralPath $DiagnosticPath) {
        Write-Host ('Diagnostic file: ' + $DiagnosticPath) -ForegroundColor Yellow
        Get-Content -LiteralPath $DiagnosticPath -Encoding UTF8 | ForEach-Object { Write-Host $_ -ForegroundColor Red }
    }
} else {
    Write-Host 'The ADMIN audit completed. Open the Results folder for the report.'
}
exit ([int]$child.ExitCode)
