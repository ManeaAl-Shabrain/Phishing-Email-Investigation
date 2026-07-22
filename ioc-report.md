# Phishing Investigation — IOC Report

> One per corpus sample (copy this file per sample). All indicators **defanged**
> (`hxxp`, `[.]`). This is the analyst deliverable; the detection-engineering write-up
> lives in [report/](report/). Fill in as you work [RUNBOOK.md](RUNBOOK.md).

| Field | Value |
|-------|-------|
| Case ID | PHISH-2026-001 |
| Analyst | Manea Al-Shabrain |
| Date | _YYYY-MM-DD_ |
| Sample | [`samples/sample-01.eml`](samples/sample-01.eml) · SHA-256 `_____` |
| Type | credential-harvest / malware-attachment / BEC / quishing |
| Source | own spam / public corpus (cite) |

---

## 1. Executive summary
_2–3 sentences: what it impersonated, the objective (harvest / malware / wire-fraud), the verdict, and blast radius (how many recipients / any clicks / any submissions)._

**Verdict:** 🔴 Malicious / 🟠 Suspicious / 🟢 Benign — _one-line justification._

## 2. Email metadata
| Field | Value |
|-------|-------|
| From (display + addr) | |
| Return-Path / Reply-To | |
| Subject | |
| Date | |
| Originating IP | |
| Message-ID | |

## 3. Authentication (with alignment)
| Check | Result | Aligned with From? |
|-------|--------|--------------------|
| SPF | | |
| DKIM | | |
| DMARC | | |

_One line: does the auth evidence prove spoofing? (authenticated ≠ aligned ≠ trusted)._

## 4. Indicators of Compromise
| # | Type | Indicator (defanged) | Enrichment | Verdict |
|---|------|----------------------|-----------|---------|
| 1 | Sender addr | | emailrep | |
| 2 | Sender domain | | WHOIS (age) | |
| 3 | Origin IP | | AbuseIPDB/VT | |
| 4 | URL | | VT/URLScan | |
| 5 | Landing domain | | Talos/VT | |
| 6 | Attachment | `name` · SHA-256 | VT | |

## 5. Social-engineering analysis
_Levers pulled (urgency/authority/fear/reward), brand spoof, visible giveaways an end user could spot._

## 6. Kill chain & MITRE ATT&CK
| Stage | Technique | ID | Observed |
|-------|-----------|----|----|
| Delivery | Spearphishing Link/Attachment | T1566.001/.002 | |
| Click | User Execution: Malicious Link | T1204.001 | |
| Execution | User Execution: Malicious File | T1204.002 | |
| C2 / Harvest | Valid Accounts / Ingress Tool Transfer | T1078 / T1105 | |

## 7. Detection & response
- **Fired / would-fire detections:** _link the [`detections/`](detections/) rules that cover this — e.g. SPL [1] Office→PowerShell, YARA `Phishing_Kit_...`._
- **Estate sweep result:** _N other recipients / N clicks / N executions._
- **Response taken:** _per [response/playbook.md](response/playbook.md) — block, purge, reset, notify._

## 8. Timeline
| Time | Event |
|------|-------|
| | Email received |
| | Reported / detection fired |
| | Verdict reached |
| | Contained |

---
_Evidence for every claim is filed by phase in [`lab/`](lab/lab-journal.md)._
