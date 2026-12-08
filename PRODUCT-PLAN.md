# ASAT product plan

Status: canonical product direction for local development
Recorded: 2026-12-08
Applies to: the ASAT project, including audit, reporting, user interface, and future repair capabilities

## Product definition

ASAT is a portable Windows PC assessment and repair toolkit for varied contexts. It is not tailored to a school, organization, domain, or deployment model. A technician, administrator, or PC owner should be able to run it on an authorized PC, understand its security state, identify supported fixes, and retain a trustworthy record of what was observed and changed.

Security and known vulnerabilities are the primary product focus. Configuration, hardware, software, reliability, and general PC information remain important supporting areas. The interface must make security findings and CVEs prominent without hiding coverage gaps or presenting uncertain matches as confirmed vulnerabilities.

ASAT's current release is audit-only. Repair is a future opt-in capability and must not silently change the behavior of existing audit launchers. This plan does not change the `VERSION` file or authorize publication.

## Product principles

1. **Evidence before conclusions.** Every finding must name the observed state, expected state, collection method, timestamp, privileges, and source. Distinguish confirmed, probable, possible, and unknown.
2. **Coverage is explicit.** Report `Assessed`, `Partial`, `NotAssessed`, `NotApplicable`, and `Error` as appropriate. Lack of a result is never proof of safety.
3. **Vulnerability matching is conservative.** A CVE requires a defensible product, edition, version, architecture, and affected-range match. Preserve the advisory and matching evidence. Never infer a CVE from a product name alone.
4. **Risk is contextual.** Show CVSS, CISA KEV, EPSS, local exposure, available fix, and uncertainty as separate signals. A single score must not conceal how priority was assigned.
5. **Repair is deliberate.** Audit and repair are separate commands. Each repair requires a preview, eligibility check, explicit selection, record of previous state, post-change verification, and clear rollback limits.
6. **Portable and offline-capable.** Core audits and already downloaded intelligence work without network access. Online update functions are separate, explicit, and disclose their sources and data age.
7. **Privacy by default.** Do not collect passwords, tokens, document contents, browser history, or unnecessary personal data. Sensitive evidence collection requires an explicit option.
8. **Policy-aware.** Determine whether a setting is local, domain-managed, MDM-managed, or unknown before proposing a change. Do not silently fight an external management policy.
9. **Compatibility is measured.** Detect Windows edition, build, available APIs, privileges, and features. Mark unsupported checks as not applicable rather than failed.
10. **Exact provenance.** Reports identify toolkit version, build/source fingerprint, rule and vulnerability-data versions, timestamps, profile, and hashes.

## Product surfaces

### A. Security dashboard (highest priority)

- Top risks, known exploited CVEs, high-confidence vulnerable software, protection failures, and urgent actions.
- Separate panels for **Confirmed**, **Needs verification**, and **Not assessed**.
- Clear fix availability: vendor update, Windows update, configuration change, compensating measure, manual procedure, or no known fix.
- Filter by affected component, severity, exposure, confidence, and repair status.
- A before/after view that verifies a finding was resolved using equivalent coverage and current intelligence.

### B. Vulnerability intelligence and matching (highest priority)

- Inventory OS, installed applications, versions, architecture, and relevant Windows components using multiple local sources where available.
- Maintain a reviewed, independently updateable advisory catalog, separate from audit code.
- Track advisory source, publication/update dates, affected and fixed versions, product identifiers, exclusions, supersedence, and review status.
- Support CISA KEV enrichment and optional EPSS as distinct prioritization signals. Show feed age and update failures.
- Start with reliable Windows and selected widely used software matches; broaden coverage only after validation.
- Record match confidence and why a match was accepted, rejected, or left unresolved. Provide a false-positive review workflow.
- Permit offline import of validated intelligence packages, with schema and integrity checks.
- Never label an unreviewed catalog or missing feed as comprehensive CVE coverage.

### C. Security configuration audit (highest priority)

- Windows support and update state, pending reboot, failed updates, and patch history.
- Antivirus/EDR presence and effective state; signatures, real-time protection, exclusions, and recent alerts where accessible.
- Firewall profiles and material inbound rules.
- BitLocker encryption *and* protection status; TPM, Secure Boot, UAC, SmartScreen, and available platform protections.
- Local accounts, administrators, password and lockout policies, remote access, SMB, shares, and listening services.
- Application and script control: AppLocker, App Control for Business, installer restrictions, Store/App Installer, execution from user-writable locations, and policy events.
- PowerShell logging and execution configuration; security event channels, audit policy, retention, and collection limitations.
- Browser security policy, extension policy, certificates, proxy, DNS, hosts file, and suspicious persistence points.
- File, directory, registry, and share permissions that materially affect security, with bounded collection and clear sampling scope.
- Optional incident profile for deeper event and indicator collection without claiming forensic completeness.

### D. General PC and configuration audit (important, after security core)

- Hardware, firmware, drivers, storage and battery health where supported.
- Windows identity, licensing/support status, domain/Entra/MDM enrollment, and management state.
- Installed software, startup items, services, tasks, printers, network configuration, and reliability signals.
- User experience policies: desktop, Start menu, taskbar, Settings/Control Panel, Explorer, device access, power, screen lock, and account restrictions.
- Effective policy and source (local, domain, MDM, unknown) for computer and user scopes; profile-specific applicability.
- Compare a PC with optional user-defined baselines, without shipping an organization-specific baseline as a universal security standard.

### E. Guided repair (future capability, highest implementation priority after trustworthy detection)

Supported repair categories should be introduced incrementally:

1. **Guidance-only:** verified vendor instructions and update links for actions ASAT cannot safely perform.
2. **Low-risk reversible configuration fixes:** individual settings, after backup and compatibility checks.
3. **Update orchestration:** offer supported Windows or application updates through trusted mechanisms, with version and signature checks where feasible, explicit reboot handling, and post-update reassessment.
4. **Exposure reduction:** selected firewall, remote-access, account, or application-control changes only when the affected workflow is understood and recovery access is available.
5. **Advanced actions:** deployment or rollback of broader local policy sets only after dedicated testing, never by blindly copying another PC's policy folders or importing whole registry branches.

Each repair definition must include an ID, exact preconditions, scope, current and target values, expected benefit, impact, permissions, reboot/logoff requirement, supported OS/editions, backup procedure, verification, rollback procedure or explicit irreversibility, and documentation source. A CVE's repair must be tied to a validated vendor fix or documented mitigation; ASAT must not invent a registry change for a CVE.

Repair execution sequence: **select -> preview -> check eligibility and conflicts -> record prior state -> explicit confirmation -> apply -> verify -> write tamper-evident result**. Failure must be visible and must not be reported as success. Audit-only launchers remain read-only.

### F. Interface, reports, and operation

- PowerShell 5.1 text interface first: `Audit`, `Security findings`, `CVEs`, `Configuration`, `Compare`, `Reports`, and later `Review repairs`.
- Preserve non-interactive Quick, Full, and Investigation profiles and separate ADMIN/USER entry points.
- A concise terminal summary with progress, elapsed time, coverage, high-priority findings, and paths to reports.
- HTML report with a security-first overview, evidence, coverage, data freshness, and repair history; structured JSON/CSV/TXT for automation.
- Stable machine-readable schemas and explicit schema versions.
- Per-PC historical comparison, baseline comparison, and verified before/after repair comparison.
- Portable package with exact build identification and integrity manifest; no installer required for core use.

## Delivery order and acceptance gates

| Stage | Deliverable | Acceptance gate |
| --- | --- | --- |
| 0. Stabilize the existing audit | Preserve existing 25 modules and current local fixes; document known gaps and exact build provenance. | Quick/Full/Investigation parse and run in supported test environments; reports and hashes validate. |
| 1. Security-first report | Security dashboard, confidence and coverage states, action prioritization. | A reader can distinguish confirmed risk, possible risk, and unassessed areas without reading raw JSON. |
| 2. Credible CVE engine | Reviewed catalog, update/import pipeline, product matching, KEV/optional EPSS, data-age display. | Known affected/fixed/ambiguous samples produce correct and explainable outcomes; empty or stale feeds are explicit. |
| 3. Expanded security checks | Protection, policy, account, application-control, exposure, and event checks. | Windows 10/11 and ADMIN/USER applicability is tested; unsupported checks state why. |
| 4. General configuration and inventory | Broad PC inventory and optional portable baselines. | Results separate observation, expected baseline, and effective policy source. |
| 5. Text interface | Simple technician workflow without changing unattended execution. | Audit, finding review, comparison, and report access work without a graphical desktop dependency. |
| 6. Repair framework | Preview, approval, backups, logs, verification, rollback metadata. | A failed or partial repair cannot be shown as successful; audit-only paths remain read-only. |
| 7. First repair catalog | Small set of well-tested, reversible fixes plus trusted update guidance. | Each action passes compatibility, repeat-run, failure, and recovery tests on representative Windows systems. |
| 8. Broader repair catalog and optional GUI | More actions driven by real usage; GUI only if it improves the workflow. | Every new action meets the same evidence and recovery gates. |

## Decision record

| Date | Decision | Rationale |
| --- | --- | --- |
| 2026-12-08 | ASAT targets varied Windows PC contexts, not a school-specific product. | The operator may use it in a school, but deployment context must be optional. |
| 2026-12-08 | Security and CVEs are the primary focus in both audit and future repair. | The highest-value workflow is to identify, prioritize, and address defensible security risks. |
| 2026-12-08 | General PC and configuration information remains in scope. | It supplies diagnosis, context, and optional baselines. |
| 2026-12-08 | Repair is planned as explicit, controlled, separately invoked functionality. | Existing audits are read-only and repair requires safety, verification, and recovery design. |
| 2026-12-08 | The first interface is a portable PowerShell text UI; unattended launchers remain. | A functional local workflow can ship before an optional GUI. |
| 2026-12-08 | The HTML report now places security counts, CVE assessment status, and priority findings before the detailed tables. | Security and vulnerability visibility is the first product increment after the launcher. |
| 2026-12-08 | A two-entry reviewed CVE catalog and conservative matcher are implemented locally, with explicit unresolved outcomes and optional KEV/EPSS enrichment. | Validate matching and provenance before expanding to more products or enabling repair. |
| 2026-12-08 | Stage 2 follow-up added per-entry catalog changes, isolated NVD candidates, reviewed Edge and VLC entries, WUA history and optional local update scan, plus AppX inventory. | Maintain review boundaries while making CVE upkeep and PC coverage practical. |
| 2026-12-08 | `Results/` contains disposable audit output only; persistent local CVE backups and candidates live in `State/`. | Operators must be able to clear Results without losing catalog history or review work. |
| 2026-12-08 | Development stays local; `VERSION` and GitHub publication are unchanged. | Publication and version changes are separate decisions. |
| 2026-12-08 | Publish the reviewed local changes as 0.1.2. | Version and GitHub publication were explicitly requested after local validation. |
| 2026-12-08 | Add the MIT License to the public project and subsequent packages. | Permit reuse with preservation of the copyright and license notice. |
| 2026-12-08 | A single root launcher requests Windows administrator elevation and falls back to USER only when elevation cannot be started or is not granted. | One-click operation must retain coverage clarity and avoid a duplicate audit after an ADMIN run fails. |

## Open inputs for implementation

- Obtain the exact protection/configuration script currently deployed on PCs. A previous conversation describes a GPedit export/import script, but its correspondence to the deployed script has not been established.
- Select representative Windows 10/11 PCs and administrator/non-administrator accounts for validation.
- Define the first small set of software products for reviewed CVE matching and the first repair actions.
- Decide which optional organization-specific baselines, if any, the operator wants to supply.

## Reference sources

- Microsoft Security Compliance Toolkit: https://learn.microsoft.com/windows/security/threat-protection/windows-security-configuration-framework/security-compliance-toolkit-10
- Microsoft Group Policy processing: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing
- App Control for Business and AppLocker availability: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/windows-defender-application-control/feature-availability
- Microsoft Policy CSP: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-configuration-service-provider
- NVD CPE FAQs: https://nvd.nist.gov/general/faq-sections/cpe-faqs
- FIRST EPSS FAQ: https://www.first.org/epss/faq
