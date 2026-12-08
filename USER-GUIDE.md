# AETP Security Audit Toolkit (ASAT)

ASAT performs local defensive audits on Windows 10 and 11 using PowerShell 5.1. It is portable, needs no installation, and has no external dependencies for its base collection. It does not execute exploits or apply automatic remediation.

## Running ASAT

Copy the entire folder to a local drive or USB device. The [GitHub README](README.md) provides a direct download link for the portable ZIP. Extract it to your chosen folder and double-click `Run-ASAT.cmd`. It runs the Full profile by default. Windows shows its standard UAC consent prompt or asks for administrator credentials; if elevation is cancelled or cannot start, ASAT runs as USER with reduced coverage. An ADMIN audit failure does not trigger a duplicate USER audit. The launcher sets `ExecutionPolicy Bypass` only for the PowerShell process it starts; organizational policies and application control still apply. Use `Run-ASAT.cmd -AuditProfile Quick` or `Run-ASAT.cmd -AuditProfile Investigation` for other profiles. The six explicit launchers are available in `Launchers/` for advanced use.

The README offers a fixed stable ZIP and an automatically refreshed current ZIP. Check `VERSION` for the toolkit version and `BUILD-INFO.json` for the exact build ID and source commit. `MANIFEST-SHA256.csv` lists file hashes inside the ZIP; each release also provides a checksum for the whole ZIP. Audit reports include the build ID and source commit. Source checkouts without `BUILD-INFO.json` are marked `+source` in reports.

| Profile | Purpose | Modules |
|---|---|---:|
| Quick | Triage | 15 |
| Full | Routine audit | 25 |
| Investigation | Extended triage and timeline | 25 |

Results are stored in `Results/ASAT_date_time_id/`. Everything under `Results/` is disposable output; you may clear it without deleting the reviewed catalog or CVE backups. Persistent local CVE backups and unreviewed candidates live in `State/`, and the active reviewed catalog lives in `Data/cve.json`. Preserve `State/` and `Data/` when moving or backing up the toolkit. USER mode has limited coverage in protected areas. `coverage.csv` distinguishes `Assessed`, `Partial` and `NotAssessed`. An empty query does not prove that the computer is secure. Protect the results folder: reports may include program names, process and service paths, and network information. By default, ASAT does not collect passwords, session cookies, authentication tokens, document contents, or browser history.

## Output files

- `report.html`: offline security-first overview, CVE assessment status, priority findings, full findings and coverage;
- `audit.json`: structured findings and inventory;
- `findings.csv` and `coverage.csv`: tabular data;
- `recommendations.txt`: short, accessible summary of priority findings;
- `SHA256.csv`: SHA-256 hashes of output files, excluding the manifest itself.

Partial results in `audit.json` are refreshed after each module. System-supplied text is HTML-encoded in the report. Coverage is not presented as the probability that a computer is secure.

## CVE catalog and rules

`Data/rules.json` is separate from the audit engine. `Data/cve.json` contains four narrowly reviewed Windows application entries. The [source record](Data/CVE-SOURCES.md) explains the advisory evidence and intentionally limited version ranges. ASAT does not infer a CVE from a similar-looking application name. Each imported entry must include `publisher`, `product`, `minVersion`, `fixedVersion`, `cve`, `severity`, `reviewedAt`, `conditions`, and an HTTPS `reference`. Matching requires an exact publisher plus an exact product name or a short, anchored reviewed name pattern, and a numeric version range. An older or unparseable version is unresolved, not silently cleared. A match is marked **Possible** until the edition, architecture and advisory conditions are confirmed. Hotfix history alone cannot establish the applicability of every cumulative Windows update.

To add or update one reviewed entry, prepare a JSON file containing just that entry. Use `Data/cve-example.json` for field names only: it is fictional and must never be imported as a real advisory. Validate and preview the change, then apply it:

```powershell
powershell.exe -NoProfile -File .\Scripts\Manage-ASATCve.ps1 -Action Add -EntryFile .\reviewed-entry.json -Preview
powershell.exe -NoProfile -File .\Scripts\Manage-ASATCve.ps1 -Action Add -EntryFile .\reviewed-entry.json
```

Use `-Action Update` for an existing CVE/product pair. The command keeps other entries, increments the **catalog** version, records the advisory, validates before replacing the catalog and saves the previous file in `State/CatalogBackups/`. `VERSION` is unchanged. Review source evidence yourself before applying an entry. To retrieve an **unreviewed candidate** by ID from NVD, run `powershell.exe -NoProfile -File .\Scripts\Get-ASATCveCandidate.ps1 -CveId CVE-YYYY-NNNN`. It writes to `State/Candidates/` and never imports or matches that candidate. Live retrieval needs Internet access; NVD product metadata is not proof that a local installation is affected.

For a complete catalog import, prepare a JSON file containing **all entries to retain**, then run:

```powershell
powershell.exe -NoProfile -File .\Scripts\Update-ASAT.ps1 -ReviewedCatalog .\reviewed-catalog.json -RefreshKEV -RefreshEPSS
```

`-RefreshKEV` reads CISA's public feed, and `-RefreshEPSS` reads FIRST's public EPSS data. Both annotate only CVEs **already in the reviewed catalog**. Omit both switches for an offline import. The updater validates the schema, references, review dates, version ranges, name patterns and duplicates before replacing `cve.json`. It preserves the catalog review version/date and records separate import and feed timestamps. It does not download the full NVD or claim complete CVE coverage. Unknown KEV/EPSS values remain blank; an EPSS value is a probability signal, not a complete risk score.

## Windows update and application inventory

Full and Investigation audits read up to 50 local Windows Update Agent history entries and current-user AppX packages. The registry uninstall inventory remains the source for reviewed CVE matching; AppX names are reported separately because their identities do not automatically match vendor advisories. Quick audits skip these extra queries. To ask WUA for currently offered software updates using local metadata, run the engine explicitly with `-ScanAvailableUpdates`, for example `powershell.exe -NoProfile -File .\Scripts\ASAT.ps1 -AuditProfile Full -Mode USER -ScanAvailableUpdates`. This does not install updates or initiate an online scan. Offered updates with associated CVE IDs are informational leads, not confirmed vulnerabilities. Managed update services and incomplete local metadata can change what appears. Access failures appear as coverage gaps.

## Comparing audits

```powershell
powershell.exe -NoProfile -File .\Scripts\Compare-ASAT.ps1 -Before C:\audit1\audit.json -After C:\audit2\audit.json
```

This writes `comparison.json` with both build IDs and source commits, new, persistent and absent findings, and changes in installed software. An absent finding should be considered resolved only after comparing coverage, profile and CVE catalog versions. The comparison also lists added or removed services and local Administrators when both reports contain those areas. Administrator identities appear only as short hashes; confirm names locally.

**Report format:** ASAT writes English-language audit schema 2. `Compare-ASAT.ps1` accepts two schema 2 reports. Earlier Portuguese-language schema 1 reports remain readable as JSON, but this comparator does not mix them with schema 2 reports.

## Explicit event-log collection

Investigation/ADMIN can export the System, Application and Security channels to EVTX **only with authorization to collect these data**. Run `.\Scripts\ASAT.ps1 -AuditProfile Investigation -Mode ADMIN -CollectEventLogs` manually. The launchers never use this option. EVTX files may contain personal data and should be handled under the organization's rules.

## Limitations

ASAT does not replace EDR, forensic imaging, network assessment, malware analysis, or a scanner with comprehensive feeds. It cannot detect unknown CVEs or confirm exploitation. Some Windows APIs vary by edition, Defender state and privileges; failures are reported in coverage. Executable inspection samples the top level of Program Files and is not a full disk scan. Authentication events are capped at 500 and service-installation events at 100 per query. Activity signals need context and are not, by themselves, a diagnosis of compromise. Investigation extends the time window and permits explicit EVTX export; it does not create a forensic disk image.

## Validation of this release

PowerShell source and test files (`.ps1` and `.psm1`) passed the PowerShell 5.1 syntax parser. Quick/USER and Full/USER were previously run on a Windows system with restricted access to system APIs; access failures appeared as coverage gaps. After the launcher reorganization, Quick/USER completed from the relocated source and an extracted package. Simulated elevation cancellation, missing administrator token, ADMIN audit failure, and process-wait failure exercised the launcher fallback rules. The updater was previously exercised in an isolated copy using a fictional example entry; the comparator produced JSON output. **A one-click Full/ADMIN audit completed on Windows with an elevated token, valid report hashes and no duplicate USER run. The CVE matcher passed synthetic affected, fixed and ambiguous cases plus zero/one/many cardinality tests. Local add/update/backup and offline NVD candidate tests passed; a Full/USER audit completed with the expanded catalog. Local WUA history and an offline available-update scan were read on this Windows PC, and one live NVD candidate retrieval succeeded. Windows 10, live KEV/EPSS feed access, EVTX export, and detection of a genuinely vulnerable installation have not been validated in this change.** Before operational use, test on authorized Windows 10 and 11 computers, with and without administrator privileges.
