Set-StrictMode -Version 2.0

function Convert-ASATCveVersion {
    param([string]$Text)
    if ($Text -notmatch '^\d+(?:\.\d+){1,3}$') { return $null }
    try { return [version]$Text } catch { return $null }
}

function Test-ASATCveCatalog {
    param([Parameter(Mandatory=$true)][object]$Catalog)
    if ($Catalog.schema -ne 1 -or $null -eq $Catalog.entries) { throw 'CVE catalog requires schema 1 and entries.' }
    if ([string]::IsNullOrWhiteSpace([string]$Catalog.version)) { throw 'CVE catalog version is missing.' }
    $updated = [datetime]::MinValue
    if (-not [datetime]::TryParseExact([string]$Catalog.updated,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$updated)) { throw 'CVE catalog updated date is invalid.' }
    $seen = @{}
    foreach ($entry in @($Catalog.entries)) {
        foreach ($field in @('cve','publisher','product','minVersion','fixedVersion','severity','reference','reviewedAt','conditions')) {
            if ([string]::IsNullOrWhiteSpace([string]$entry.$field)) { throw ('CVE entry missing ' + $field) }
        }
        if ($entry.cve -notmatch '^CVE-\d{4}-\d{4,}$') { throw ('Invalid CVE ID: ' + $entry.cve) }
        if ($entry.severity -notin @('Critical','High','Medium','Low')) { throw ('Invalid severity: ' + $entry.cve) }
        $minimum = Convert-ASATCveVersion ([string]$entry.minVersion)
        $fixed = Convert-ASATCveVersion ([string]$entry.fixedVersion)
        if ($null -eq $minimum -or $null -eq $fixed -or $minimum -ge $fixed) { throw ('Invalid version range: ' + $entry.cve) }
        $uri = $null
        if (-not [uri]::TryCreate([string]$entry.reference,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https') { throw ('HTTPS advisory required: ' + $entry.cve) }
        $reviewed = [datetime]::MinValue
        if (-not [datetime]::TryParseExact([string]$entry.reviewedAt,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$reviewed)) { throw ('Invalid review date: ' + $entry.cve) }
        if ($entry.PSObject.Properties['displayNameRegex'] -and $entry.displayNameRegex) {
            $pattern = [string]$entry.displayNameRegex
            if ($pattern.Length -gt 160 -or -not $pattern.StartsWith('^') -or -not $pattern.EndsWith('$')) { throw ('Product name pattern must be short and anchored: ' + $entry.cve) }
            try { [void][regex]::IsMatch('', $pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase, [TimeSpan]::FromMilliseconds(100)) }
            catch { throw ('Invalid product name pattern: ' + $entry.cve) }
        }
        $key = ('{0}|{1}|{2}|{3}|{4}' -f $entry.cve,$entry.publisher,$entry.product,$entry.minVersion,$entry.fixedVersion).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { throw ('Duplicate CVE entry: ' + $key) }
        $seen[$key] = $true
    }
    return $true
}

function Get-ASATCveMatches {
    param([object[]]$Software,[object[]]$Entries)
    $seen = @{}
    foreach ($app in @($Software)) {
        if ($null -eq $app) { continue }
        foreach ($entry in @($Entries)) {
            if ($null -eq $entry -or [string]$app.Publisher -ine [string]$entry.publisher) { continue }
            $name = [string]$app.DisplayName
            $nameMatches = $name -ieq [string]$entry.product
            $patternMatch = $null
            if (-not $nameMatches -and $entry.PSObject.Properties['displayNameRegex'] -and $entry.displayNameRegex) {
                try {
                    $patternMatch = [regex]::Match($name,[string]$entry.displayNameRegex,[Text.RegularExpressions.RegexOptions]::IgnoreCase,[TimeSpan]::FromMilliseconds(100))
                    $nameMatches = $patternMatch.Success
                }
                catch { $nameMatches = $false }
            }
            if (-not $nameMatches) { continue }
            $key = ('{0}|{1}|{2}|{3}' -f $entry.cve,$entry.publisher,$name,$app.DisplayVersion).ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $version = Convert-ASATCveVersion ([string]$app.DisplayVersion)
            $minimum = Convert-ASATCveVersion ([string]$entry.minVersion)
            $fixed = Convert-ASATCveVersion ([string]$entry.fixedVersion)
            $status = 'Unresolved'
            $reason = 'Installed version is missing or cannot be compared numerically.'
            if ($null -ne $version) {
                $nameVersion = $null
                if ($null -ne $patternMatch -and $patternMatch.Groups['version'].Success) {
                    $nameVersion = Convert-ASATCveVersion ([string]$patternMatch.Groups['version'].Value)
                }
                if ($null -ne $nameVersion -and ($version.Major -ne $nameVersion.Major -or $version.Minor -ne $nameVersion.Minor)) { $reason = 'Product name and installed version disagree; verify the installation manually.' }
                elseif ($version -lt $minimum) { $reason = 'Installed version is older than the reviewed lower bound; this entry cannot determine applicability.' }
                elseif ($version -lt $fixed) { $status = 'Possible'; $reason = 'Publisher, product and version match the reviewed interval; advisory conditions still require confirmation.' }
                else { $status = 'OutsideAffectedRange'; $reason = 'Installed version is at or above the fixed version for this advisory.' }
            }
            [pscustomobject]@{
                Status=$status; Reason=$reason; Entry=$entry; Software=$app
            }
        }
    }
}

Export-ModuleMember -Function Convert-ASATCveVersion,Test-ASATCveCatalog,Get-ASATCveMatches
