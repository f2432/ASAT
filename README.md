# AETP Security Audit Toolkit (ASAT)

ASAT is a portable local defensive audit toolkit for Windows 10 and 11, written for PowerShell 5.1. It has 25 modules, Quick, Full and Investigation profiles, and separate ADMIN and USER launchers. It writes HTML, CSV, JSON and TXT reports with explicit coverage information and SHA-256 hashes of the output files.

ASAT does not run exploits or apply automatic fixes. Rules and CVE data are separate from the audit engine. **The distributed CVE catalog is empty** until reviewed product and version matches are imported. No CVE alert does not mean no vulnerabilities.

Read the [user guide](USER-GUIDE.md) before running ASAT on a real computer.

## Get ASAT

### [⬇ Download ASAT for Windows (portable ZIP)](https://github.com/f2432/ASAT/releases/latest/download/ASAT-portable.zip)

1. Download the ZIP using the link above.
2. In Windows File Explorer, right-click the ZIP and choose **Extract All**. Select the folder or USB drive where you want ASAT.
3. Open the extracted `ASAT` folder and choose a launcher below.

There is no installer and no command to type. Downloading and extracting the ZIP do not start an audit. The [latest release page](https://github.com/f2432/ASAT/releases/latest) also provides the package checksum.

## Run an audit

Open one of the six `.cmd` files in the destination folder. Use **Run as administrator** for an ADMIN launcher; USER launchers can be opened normally. Reports are written to `Results/` inside the ASAT folder.

| Profile | USER launcher | ADMIN launcher |
|---|---|---|
| Quick | `01_Quick_USER.cmd` | `01_Quick_ADMIN.cmd` |
| Full | `02_Full_USER.cmd` | `02_Full_ADMIN.cmd` |
| Investigation | `03_Investigation_USER.cmd` | `03_Investigation_ADMIN.cmd` |

## Validation status

The three scripts passed the PowerShell 5.1 syntax parser. USER profiles were exercised on a Windows system with restricted access to several system APIs. ADMIN execution and EVTX export still need operational validation. See the [user guide](USER-GUIDE.md) for limitations.
