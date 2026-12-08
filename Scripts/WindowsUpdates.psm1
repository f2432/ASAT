Set-StrictMode -Version 2.0

function Get-ASATComStrings {
    param([object]$Collection)
    $values = @()
    if ($null -eq $Collection) { return }
    for ($i=0; $i -lt [int]$Collection.Count; $i++) { $values += [string]$Collection.Item($i) }
    return $values
}

function Get-ASATWindowsUpdateSnapshot {
    param([switch]$ScanAvailable,[int]$MaxHistory=50,[int]$MaxAvailable=100)
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $total = [int]$searcher.GetTotalHistoryCount()
    $history = @()
    $count = [math]::Min($total,$MaxHistory)
    if ($count -gt 0) {
        $rows = $searcher.QueryHistory(0,$count)
        for ($i=0; $i -lt $rows.Count; $i++) {
            $item = $rows.Item($i)
            $history += [pscustomobject]@{Title=[string]$item.Title;Date=$item.Date;ResultCode=[int]$item.ResultCode;HResult=[int]$item.HResult}
        }
    }
    $available = @()
    $totalAvailable = $null
    if ($ScanAvailable) {
        $searcher.Online = $false
        $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
        $totalAvailable = [int]$result.Updates.Count
        for ($i=0; $i -lt [math]::Min($totalAvailable,$MaxAvailable); $i++) {
            $update = $result.Updates.Item($i)
            $ids = @()
            try { $ids = @(Get-ASATComStrings $update.CveIDs) } catch { $ids = @() }
            $kb = @()
            try { $kb = @(Get-ASATComStrings $update.KBArticleIDs) } catch { $kb = @() }
            $available += [pscustomobject]@{
                Title=[string]$update.Title;UpdateId=[string]$update.Identity.UpdateID;
                KBArticleIDs=@($kb);CveIDs=@($ids);MsrcSeverity=[string]$update.MsrcSeverity;
                AutoSelectOnWebSites=[bool]$update.AutoSelectOnWebSites
            }
        }
    }
    return [pscustomobject]@{
        Source='Windows Update Agent';Online=$false;TotalHistory=$total;History=@($history);
        AvailableScan=$([bool]$ScanAvailable);TotalAvailable=$totalAvailable;
        Available=@($available);HistoryTruncated=($total -gt $count);
        AvailableTruncated=($null -ne $totalAvailable -and $totalAvailable -gt $MaxAvailable)
    }
}

Export-ModuleMember -Function Get-ASATWindowsUpdateSnapshot
