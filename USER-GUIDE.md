# AETP Security Audit Toolkit (ASAT)

ASAT performs local defensive audits on Windows 10 and 11 using PowerShell 5.1. It is portable, needs no installation, and has no external dependencies for its base collection. It does not execute exploits or apply automatic remediation.

## Running ASAT

Copy the entire folder to a local drive or USB device. The [GitHub README](README.md) provides a direct download link for the portable ZIP. Extract it to your chosen folder, then choose one of the six `.cmd` launchers for the desired profile and permission level. Use **Run as administrator** for ADMIN launchers; USER launchers can be opened normally. There is no menu or automatic elevation. The launchers set `ExecutionPolicy Bypass` only for the PowerShell process they start; organizational policies and application control still apply.

The README offers a fixed stable ZIP and an automatically refreshed current ZIP. Check `VERSION` for the toolkit version and `BUILD-INFO.json` for the exact build ID and source commit. `MANIFEST-SHA256.csv` lists file hashes inside the ZIP; each release also provides a checksum for the whole ZIP. Audit reports include the build ID and source commit. Source checkouts without `BUILD-INFO.json` are marked `+source` in reports.

| Profile | Purpose | Modules |
|---|---|---:|
| Quick | Triage | 15 |
| Full | Routine audit | 25 |
| Investigation | Extended triage and timeline | 25 |

Results are stored in `Results/ASAT_date_time_id/`. USER mode has limited coverage in protected areas. `coverage.csv` distinguishes `Assessed`, `Partial` and `NotAssessed`. An empty query does not prove that the computer is secure. Protect the results folder: reports may include program names, process and service paths, and network information. By default, ASAT does not collect passwords, session cookies, authentication tokens, document contents, or browser history.

## Output files

- `report.html`: technical report that opens without an internet connection;
- `audit.json`: structured findings and inventory;
- `findings.csv` and `coverage.csv`: tabular data;
- `recommendations.txt`: short, accessible summary of priority findings;
- `SHA256.csv`: SHA-256 hashes of output files, excluding the manifest itself.

Partial results in `audit.json` are refreshed after each module. System-supplied text is HTML-encoded in the report. Coverage is not presented as the probability that a computer is secure.

## CVE catalog and rules

`Data/rules.json` is separate from the audit engine. `Data/cve.json` starts **without reviewed applicability entries**. ASAT does not infer a CVE from a similar-looking application name. Each entry must come from a vendor advisory and contain `publisher`, `product`, `minVersion`, `fixedVersion`, `cve`, `severity`, and an HTTPS `reference`. The matcher uses an exact publisher/product match and numeric version range. A match is marked **Possible** until the edition, architecture and advisory conditions are confirmed. Hotfix history alone cannot establish the applicability of every cumulative Windows update.

Prepare a JSON file in the format of `Data/cve-example.json`. The example is fictional and must not be used as a real vulnerability source. Then run:

```powershell
powershell.exe -NoProfile -File .\Update-ASAT.ps1 -ReviewedCatalog .\reviewed-catalog.json -RefreshKEV
```

`-RefreshKEV` reads CISA's public feed and annotates only CVEs **already in the reviewed catalog**. Omit the switch for an offline update. The updater validates the schema, version ranges and duplicates before replacing `cve.json`. It does not download the full NVD or claim complete CVE coverage. EPSS is optional; the engine does not invent an EPSS value.

## Comparing audits

```powershell
powershell.exe -NoProfile -File .\Compare-ASAT.ps1 -Before C:\audit1\audit.json -After C:\audit2\audit.json
```

This writes `comparison.json` with both build IDs and source commits, new, persistent and absent findings, and changes in installed software. An absent finding should be considered resolved only after comparing coverage, profile and CVE catalog versions. The comparison also lists added or removed services and local Administrators when both reports contain those areas. Administrator identities appear only as short hashes; confirm names locally.

**Format change:** ASAT 1.1 writes English-language audit schema 2. `Compare-ASAT.ps1` accepts two schema 2 reports. Earlier Portuguese-language schema 1 reports remain readable as JSON, but this comparator does not mix them with schema 2 reports.

## Explicit event-log collection

Investigation/ADMIN can export the System, Application and Security channels to EVTX **only with authorization to collect these data**. Run `ASAT.ps1 -AuditProfile Investigation -Mode ADMIN -CollectEventLogs` manually. The launchers never use this option. EVTX files may contain personal data and should be handled under the organization's rules.

## Limitations

ASAT does not replace EDR, forensic imaging, network assessment, malware analysis, or a scanner with comprehensive feeds. It cannot detect unknown CVEs or confirm exploitation. Some Windows APIs vary by edition, Defender state and privileges; failures are reported in coverage. Executable inspection samples the top level of Program Files and is not a full disk scan. Authentication events are capped at 500 and service-installation events at 100 per query. Activity signals need context and are not, by themselves, a diagnosis of compromise. Investigation extends the time window and permits explicit EVTX export; it does not create a forensic disk image.

## Validation of this release

All three `.ps1` files passed the PowerShell 5.1 syntax parser. Quick/USER and Full/USER were run on a Windows system with restricted access to system APIs; all 25 modules were traversed and access failures appeared as coverage gaps. Generated JSON and CSV were parsed, and the test output hashes matched their manifest. The updater was exercised in an isolated copy using the fictional example entry; the comparator produced JSON output. **ADMIN profiles, EVTX export, and real CVE detection on a target computer have not been validated.** Before operational use, test on authorized Windows 10 and 11 computers, with and without administrator privileges.
