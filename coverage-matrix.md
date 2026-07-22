# Phishing Detection Coverage Matrix

Coverage is the headline metric. This maps each **phishing kill-chain stage** to its Sigma rule,
the data source that sees it, its SPL/YARA conversion, and whether it was **validated firing** in
the lab (Phase E).

**Legend:** ✅ done/validated · ☐ pending · 🧪 validated in-lab · ✦ optional stretch · 🌐 cloud track (needs email telemetry)

## Core (required) — endpoint detections you can validate in your lab

| # | Kill-chain stage | Detection | ATT&CK | Data source | Sigma | SPL | YARA | Validated (Phase E) |
|---|------------------|-----------|--------|-------------|:---:|:---:|:---:|:-------------------:|
| 1 | **Execution** | Office app spawns script host / LOLBin (macro run) | T1204.002 | Sysmon EID 1 | ✅ | ✅ | — | ✅ 🧪 **15 events** |
| 2 | **Click / C2** | Connection to phishing / C2 host | T1204.001 / T1071 | Sysmon EID 3 | ✅ | ✅ | — | ✅ 🧪 **15 events** |
| 3 | **Drop** | Payload written to Temp/Downloads by Office/browser | T1105 | Sysmon EID 11 | ✅ | ✅ | — | ➖ not triggered (S2 macro wrote a `.log`, not an exe) |
| 4 | **Artifact** | Malicious macro / auto-exec in Office doc | T1566.001 | file (YARA) | — | — | ✅ | ➖ `olevba` used instead (S2); YARA test optional |
| 5 | **Artifact** | Phishing-kit HTML (credential-capture markers) | T1566.002 | file (YARA) | — | — | ☐ | ☐ optional |

> **Bonus — prevention layer:** before RTP was disabled, Defender AMSI **blocked** the S2 macro on open
> ("Malicious Macros Detected"). Documented in `lab/phase-E-validation/` as a defense-in-depth win, and a
> reminder that prevention can erase detection telemetry.

## Optional stretch — cloud / email telemetry (only with an M365 tenant)

| # | Kill-chain stage | Detection | ATT&CK | Data source | Sigma | KQL | Validated |
|---|------------------|-----------|--------|-------------|:---:|:---:|:---------:|
| 6 | **Delivery** ✦ | Inbound mail: failed DMARC + malicious URL/attachment | T1566 | Defender `EmailEvents` | ☐ | ☐ | ☐ 🌐 |
| 7 | **Click** ✦ | URL click-through to a flagged domain | T1204.001 | Defender `UrlClickEvents` | ☐ | ☐ | ☐ 🌐 |
| 8 | **Harvest** ✦ | Anomalous sign-in (new country) post-click | T1078 | Entra `SigninLogs` | ☐ | ☐ | ☐ 🌐 |

> The 6 Sigma rules in `detections/sigma/` and the KQL in `detections/kql/` are all provided — rows
> 6–8 are simply not required for the advanced bar. Keep them as an enterprise-deployment reference,
> exactly like Project 2's KQL bonus track.

## Status — complete

**Headline:** 3 phishing samples analyzed (link scam, macro attachment, spoofed login) · 3 core
Sigma rules converted to Splunk · consolidated IOC list + estate sweep returning 0 exposure · the
**Office to PowerShell** and **network callback** detections both validated firing (15 events each)
against a controlled test document · Defender prevention captured as a bonus finding. The one gap
worth naming: the payload drop rule was not triggered because the test macro wrote a `.log` rather
than an executable, and the YARA rules ship as a reference rather than a tested control.

Evidence for every ✅ lives in its phase folder under [`lab/`](lab/lab-journal.md); the full write-up
is in [`report/Phishing Investigation Report.pdf`](report/Phishing%20Investigation%20Report.pdf).
