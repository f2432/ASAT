# AETP Security Audit Toolkit (ASAT)

ASAT is a portable local defensive audit toolkit for Windows 10 and 11, written for PowerShell 5.1. It has 25 modules, Quick, Full and Investigation profiles, and separate ADMIN and USER launchers. It writes HTML, CSV, JSON and TXT reports with explicit coverage information and SHA-256 hashes of the output files.

ASAT does not run exploits or apply automatic fixes. Rules and CVE data are separate from the audit engine. **The distributed CVE catalog is empty** until reviewed product and version matches are imported. No CVE alert does not mean no vulnerabilities.

Read the [user guide](USER-GUIDE.md) before running ASAT on a real computer.

## Download to a chosen folder

Open **Windows PowerShell** on the target computer and paste the complete block below. By default, ASAT is placed in an `ASAT` folder under the current user's profile. To choose another location, replace the first line with an absolute path, such as `$Destination = 'D:\Tools\ASAT'`. The destination folder must not already exist. Downloading does not start an audit.

```powershell
& {
    $Destination = Join-Path $env:USERPROFILE 'ASAT'
    if (-not [IO.Path]::IsPathRooted($Destination)) { throw 'Use an absolute destination path.' }
    if (Test-Path -LiteralPath $Destination) { throw "Destination already exists: $Destination" }
    $Parent = Split-Path -Parent $Destination
    New-Item -ItemType Directory -Path $Parent -Force -ErrorAction Stop | Out-Null
    $Temporary = Join-Path $Parent ('.ASAT-download-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $Temporary -ErrorAction Stop | Out-Null
        $Archive = Join-Path $Temporary 'ASAT.zip'
        Invoke-WebRequest -Uri 'https://github.com/f2432/ASAT/archive/refs/heads/main.zip' -OutFile $Archive -UseBasicParsing -ErrorAction Stop
        Expand-Archive -LiteralPath $Archive -DestinationPath $Temporary -ErrorAction Stop
        $Source = Join-Path $Temporary 'ASAT-main'
        if (-not (Test-Path -LiteralPath (Join-Path $Source 'ASAT.ps1'))) { throw 'The downloaded archive does not contain ASAT.ps1.' }
        Move-Item -LiteralPath $Source -Destination $Destination -ErrorAction Stop
        Write-Host "ASAT is ready at $Destination"
    } finally {
        if (Test-Path -LiteralPath $Temporary) { Remove-Item -LiteralPath $Temporary -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
```

The command uses HTTPS and downloads the current `main` branch. It needs an internet connection and does not override system or organizational security controls. An existing destination is left untouched.

## Run an audit

Open one of the six `.cmd` files in the destination folder. Use **Run as administrator** for an ADMIN launcher; USER launchers can be opened normally. Reports are written to `Results/` inside the ASAT folder.

| Profile | USER launcher | ADMIN launcher |
|---|---|---|
| Quick | `01_Quick_USER.cmd` | `01_Quick_ADMIN.cmd` |
| Full | `02_Full_USER.cmd` | `02_Full_ADMIN.cmd` |
| Investigation | `03_Investigation_USER.cmd` | `03_Investigation_ADMIN.cmd` |

## Validation status

The three scripts passed the PowerShell 5.1 syntax parser. USER profiles were exercised on a Windows system with restricted access to several system APIs. ADMIN execution and EVTX export still need operational validation. See the [user guide](USER-GUIDE.md) for limitations.
