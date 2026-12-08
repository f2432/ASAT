# AETP Security Audit Toolkit (ASAT)

ASAT is a portable local defensive audit toolkit for Windows 10 and 11, written for PowerShell 5.1. It has 25 modules, Quick, Full and Investigation profiles, and separate ADMIN and USER launchers. It writes a security-first HTML report plus CSV, JSON and TXT reports with explicit coverage information and SHA-256 hashes of the output files.

ASAT does not run exploits or apply automatic fixes. Rules and CVE data are separate from the audit engine. The distributed CVE catalog contains **four narrowly reviewed entries** for 7-Zip, Google Chrome, Microsoft Edge and VLC. This is limited sample coverage, not a general CVE scan. No CVE alert does not mean no vulnerabilities. See the [catalog source record](Data/CVE-SOURCES.md).

Read the [user guide](USER-GUIDE.md) before running ASAT on a real computer.

## License

ASAT is released under the [MIT License](LICENSE). Copyright (c) 2026 Nuno Pereira.

## Get ASAT

Choose a download:

| Channel | Download | When it changes |
|---|---|---|
| Stable | [ASAT portable ZIP](https://github.com/f2432/ASAT/releases/latest/download/ASAT-portable.zip) | Only when a new version tag is published |
| Current | [ASAT current ZIP](https://github.com/f2432/ASAT/releases/download/current/ASAT-current.zip) | Automatically after each change merged into `main` |

Stable is the recommended choice for routine audits. Current is a preview of the latest source and may change without a version number change.

1. Download the ZIP for your chosen channel.
2. In Windows File Explorer, right-click the ZIP and choose **Extract All**. Select the folder or USB drive where you want ASAT.
3. Open the extracted `ASAT` folder and double-click `Run-ASAT.cmd`. Windows will request administrator consent or credentials. If elevation is declined or unavailable, ASAT runs in USER mode with reduced coverage.

There is no installer and no command to type. Downloading and extracting the ZIP do not start an audit. The [releases page](https://github.com/f2432/ASAT/releases) provides checksums for both channels.

## Identify the exact build

`VERSION` is the single source of the toolkit version. Every published ZIP also contains `BUILD-INFO.json` with the channel, build ID, full source commit and build time, plus `MANIFEST-SHA256.csv` with hashes of its files. The ZIP has a separate `.sha256` checksum next to it on the release page. Audit reports record the build ID and source commit.

A stable ZIP keeps its version and contents. A current ZIP is rebuilt after each `main` push and uses a build ID such as `0.1.2+g123456789abc`. Changing `VERSION` and publishing the matching `v0.1.2` tag creates a new stable ZIP. The [packaging workflow](.github/workflows/package.yml) validates and publishes both channels.

## Run an audit

Double-click `Run-ASAT.cmd`. It starts the Full audit, requests administrator elevation through the standard Windows UAC prompt, and falls back to USER only if elevation cannot be started or the elevated child lacks an administrator token. If an ADMIN audit starts but fails, ASAT reports that failure instead of silently running a second USER audit. Reports are written to `Results/` inside the ASAT folder. Everything in `Results/` is disposable; persistent CVE backups and unreviewed candidates are stored in `State/`, while the active catalog is `Data/cve.json`.

For other profiles, run `Run-ASAT.cmd -AuditProfile Quick` or `Run-ASAT.cmd -AuditProfile Investigation` from a terminal. The six explicit ADMIN/USER launchers remain available in `Launchers/` for advanced use. The audit engine, comparator and CVE management commands are in `Scripts/`. Full and Investigation audits also collect local Windows Update Agent history and current-user AppX inventory. An available-update scan is opt-in via `Scripts/ASAT.ps1 -ScanAvailableUpdates` and uses local WUA metadata only.

## Validation status

PowerShell source and test files passed the PowerShell 5.1 syntax parser. The relocated engine and an extracted package completed a Quick/USER audit. Simulated elevation cancellation, missing administrator token, ADMIN audit failure, and process-wait failure exercised the launcher fallback rules. A one-click Full/ADMIN audit completed on Windows with an elevated token, verified report hashes, and no duplicate USER run. The security-first report was smoke-tested in Quick/USER and observed in Full/ADMIN. The CVE matcher passed affected, fixed, ambiguous, zero, one and multiple-match tests; catalog add/update/backup, isolated NVD candidate handling, and offline KEV/EPSS refresh passed local tests. WUA local history and an offline available-update scan were read on this Windows PC; one live NVD candidate retrieval succeeded. Windows 10, live KEV/EPSS access, EVTX export, and detection of a genuinely vulnerable installation still require separate validation. See the [user guide](USER-GUIDE.md) for limitations.

## Product direction

The [product plan](PRODUCT-PLAN.md) records the canonical scope and staged roadmap for security-first PC auditing and future guided repair. It describes planned capabilities; the current release remains audit-only.
