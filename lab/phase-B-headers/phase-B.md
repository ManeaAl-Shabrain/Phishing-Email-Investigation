# Phase B — Header & Authentication Forensics

**Goal:** true origin + alignment-aware SPF/DKIM/DMARC verdict per sample. Work the tables in
[../../analysis/header-forensics.md](../../analysis/header-forensics.md). Screenshots here.

| Step | Check | Result | Screenshot | Date |
|------|-------|:------:|------------|------|
| 1 | Auto-parse (MXToolbox) | ✅ | `S1-mxtoolbox-header-analysis.pdf` | 2026-07-21 |
| 2 | Received chain → originating IP | ✅ sent via Google Workspace (`mail-pl1-x631.google.com`); legit relay, not a spoof hop | (in PDF) | 2026-07-21 |
| 3 | From vs Return-Path vs Reply-To | ✅ all = `knowledgechakra.com` — **aligned, no mismatch** | (in PDF) | 2026-07-21 |
| 4 | SPF/DKIM/DMARC + **alignment** | ✅ **all PASS + aligned**, DMARC `p=reject` → **NOT spoofed** | (in PDF) | 2026-07-21 |
| 5 | Sender-domain WHOIS age | ☐ pending Phase C | `S1-whois.png` | |

**Key finding:** Fully authenticated & aligned on `knowledgechakra.com` → the email was **genuinely
sent by that domain, NOT spoofed**. So the threat isn't spoofing — it's the **content**: a scam
"IBM / ISO 2026 Global Talent Incubation Program" lure, personalized with the student's real
name + ID, driving to a **Google Form** (`forms[.]gle/WVXNvzbGcicptQi6A`) to harvest personal data.
**Lesson: authenticated ≠ trusted.** Verdict = malicious social-engineering phish (T1566.002 /
T1598) — pending Phase C confirmation (form contents + `knowledgechakra[.]com` reputation).

---

## Sample-03 — spoofed credential-phish (`sample-03.eml`) — the contrast

Synthetic training sample. Evidence: [`S3-mxtoolbox-header-analysis.pdf`](S3-mxtoolbox-header-analysis.pdf).

| Check | Result |
|-------|--------|
| SPF | ❌ **fail** (203.0.113.66 not permitted for the envelope domain) |
| DKIM | ❌ **none** (message not signed) |
| DMARC | ❌ **fail** (`p=none`, `header.from=it-servicedesk.example`) |
| From vs Return-Path | ❌ **mismatch** — `helpdesk@it-servicedesk[.]example` vs `no-reply@sso-account-security[.]example` |
| Reply-To | redirects to `recovery@sso-account-security[.]example` (attacker-controlled) |
| Link | `hxxp://it-servicedesk-verify[.]example/sso/login` (fake credential page) |

**Key finding:** the **textbook spoof** — authentication *fails* on all three, and the visible sender
doesn't align with the sending domain. This is the **exact opposite of S1**: S1 passed every
automated check yet was malicious; S3 fails every check and is malicious. Together they teach that
**the auth result is one signal, not the verdict.** MITRE **T1566.002**; social-eng levers: urgency
("24 hours"), authority ("IT Service Desk"), fear ("account suspended").
