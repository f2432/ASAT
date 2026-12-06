#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Before,[Parameter(Mandatory=$true)][string]$After,[string]$OutputPath='')
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$a = Get-Content -LiteralPath $Before -Raw -Encoding UTF8 | ConvertFrom-Json
$b = Get-Content -LiteralPath $After -Raw -Encoding UTF8 | ConvertFrom-Json
if ($a.schema -ne 2 -or $b.schema -ne 2) { throw 'Incompatible audit schema. This version requires two English-language schema 2 reports.' }
if ($a.computer -ne $b.computer) { throw 'The reports belong to different computers.' }
function Key($f) { return ('{0}|{1}|{2}|{3}' -f $f.Id,$f.Module,$f.Product,$f.Evidence) }
$old = @{}; $new = @{}
foreach ($f in @($a.findings | Where-Object Type -ne 'Coverage')) { $old[(Key $f)] = $f }
foreach ($f in @($b.findings | Where-Object Type -ne 'Coverage')) { $new[(Key $f)] = $f }
$resolved = @($old.Keys | Where-Object { -not $new.ContainsKey($_) } | ForEach-Object { $old[$_] })
$added = @($new.Keys | Where-Object { -not $old.ContainsKey($_) } | ForEach-Object { $new[$_] })
$persistent = @($new.Keys | Where-Object { $old.ContainsKey($_) } | ForEach-Object { $new[$_] })
$oldSoftware = @{}; $newSoftware = @{}
if ($a.inventory.PSObject.Properties['software']) { foreach ($p in @($a.inventory.software)) { $oldSoftware[('{0}|{1}' -f $p.DisplayName,$p.DisplayVersion)] = $p } }
if ($b.inventory.PSObject.Properties['software']) { foreach ($p in @($b.inventory.software)) { $newSoftware[('{0}|{1}' -f $p.DisplayName,$p.DisplayVersion)] = $p } }
$oldServices = @{}; $newServices = @{}
if ($a.inventory.PSObject.Properties['services']) { foreach ($s in @($a.inventory.services)) { $oldServices[$s.Name] = $true } }
if ($b.inventory.PSObject.Properties['services']) { foreach ($s in @($b.inventory.services)) { $newServices[$s.Name] = $true } }
$oldAdmins = @{}; $newAdmins = @{}
if ($a.inventory.PSObject.Properties['localAdministrators']) { foreach ($m in @($a.inventory.localAdministrators)) { $oldAdmins[$m.NameHash] = $true } }
if ($b.inventory.PSObject.Properties['localAdministrators']) { foreach ($m in @($b.inventory.localAdministrators)) { $newAdmins[$m.NameHash] = $true } }
$comparison = [pscustomobject]@{
    schema=2; computer=$b.computer; before=$a.runId; after=$b.runId;
    beforeBuildId=$(if ($a.PSObject.Properties['buildId']) { $a.buildId } else { $a.toolkitVersion + '+unknown' });
    afterBuildId=$(if ($b.PSObject.Properties['buildId']) { $b.buildId } else { $b.toolkitVersion + '+unknown' });
    beforeSourceCommit=$(if ($a.PSObject.Properties['sourceCommit']) { $a.sourceCommit } else { '' });
    afterSourceCommit=$(if ($b.PSObject.Properties['sourceCommit']) { $b.sourceCommit } else { '' });
    beforeProfile=$a.profile; afterProfile=$b.profile;
    coverageChanged=(@($a.coverage | Where-Object Status -eq 'Assessed').Count -ne @($b.coverage | Where-Object Status -eq 'Assessed').Count);
    databaseChanged=($a.cveVersion -ne $b.cveVersion);
    resolved=$resolved; new=$added; persistent=$persistent;
    softwareAdded=@($newSoftware.Keys | Where-Object { -not $oldSoftware.ContainsKey($_) });
    softwareRemoved=@($oldSoftware.Keys | Where-Object { -not $newSoftware.ContainsKey($_) });
    servicesAdded=@($newServices.Keys | Where-Object { -not $oldServices.ContainsKey($_) });
    servicesRemoved=@($oldServices.Keys | Where-Object { -not $newServices.ContainsKey($_) });
    administratorsAdded=@($newAdmins.Keys | Where-Object { -not $oldAdmins.ContainsKey($_) });
    administratorsRemoved=@($oldAdmins.Keys | Where-Object { -not $newAdmins.ContainsKey($_) });
    note='Resolved means absent from the later report; verify coverage and CVE catalog before concluding remediation.'
}
if (-not $OutputPath) { $OutputPath = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $After).Path) 'comparison.json' }
$comparison | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host ('Resolved: {0}; persistent: {1}; new: {2}. {3}' -f $resolved.Count,$persistent.Count,$added.Count,$OutputPath)
