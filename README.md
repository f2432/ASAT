# AETP Security Audit Toolkit (ASAT)

ASAT is a portable local defensive audit toolkit for Windows 10 and 11, written for PowerShell 5.1. It has 25 modules, Quick, Full and Investigation profiles, and separate ADMIN and USER launchers. It writes HTML, CSV, JSON and TXT reports with explicit coverage information and SHA-256 hashes of the output files.

ASAT does not run exploits or apply automatic fixes. Rules and CVE data are separate from the audit engine. **The distributed CVE catalog is empty** until reviewed product and version matches are imported. No CVE alert does not mean no vulnerabilities.

Read the [user guide](USER-GUIDE.md) before running ASAT on a real computer.

## Get ASAT

Choose a download:

| Channel | Download | When it changes |
|---|---|---|
| Stable | [ASAT portable ZIP](https://github.com/f2432/ASAT/releases/latest/download/ASAT-portable.zip) | Only when a new version tag is published |
| Current | [ASAT current ZIP](https://github.com/f2432/ASAT/releases/download/current/ASAT-current.zip) | Automatically after each change merged into `main` |

Stable is the recommended choice for routine audits. Current is a preview of the latest source and may change without a version number change.

1. Download the ZIP for your chosen channel.
2. In Windows File Explorer, right-click the ZIP and choose **Extract All**. Select the folder or USB drive where you want ASAT.
3. Open the extracted `ASAT` folder and choose a launcher below.

There is no installer and no command to type. Downloading and extracting the ZIP do not start an audit. The [releases page](https://github.com/f2432/ASAT/releases) provides checksums for both channels.

## Identify the exact build

`VERSION` is the single source of the toolkit version. Every published ZIP also contains `BUILD-INFO.json` with the channel, build ID, full source commit and build time, plus `MANIFEST-SHA256.csv` with hashes of its files. The ZIP has a separate `.sha256` checksum next to it on the release page. Audit reports record the build ID and source commit.

A stable ZIP keeps its version and contents. A current ZIP is rebuilt after each `main` push and uses a build ID such as `1.2.0+g123456789abc`. Changing `VERSION` and publishing the matching `v1.2.0` tag creates a new stable ZIP. The [packaging workflow](.github/workflows/package.yml) validates and publishes both channels.

## Run an audit

Open one of the six `.cmd` files in the destination folder. Use **Run as administrator** for an ADMIN launcher; USER launchers can be opened normally. Reports are written to `Results/` inside the ASAT folder.

| Profile | USER launcher | ADMIN launcher |
|---|---|---|
| Quick | `01_Quick_USER.cmd` | `01_Quick_ADMIN.cmd` |
| Full | `02_Full_USER.cmd` | `02_Full_ADMIN.cmd` |
| Investigation | `03_Investigation_USER.cmd` | `03_Investigation_ADMIN.cmd` |

## Validation status

The three scripts passed the PowerShell 5.1 syntax parser. USER profiles were exercised on a Windows system with restricted access to several system APIs. ADMIN execution and EVTX export still need operational validation. See the [user guide](USER-GUIDE.md) for limitations.
