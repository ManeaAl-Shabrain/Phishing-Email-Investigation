# Phishing Investigation — IOC Report (sample-01)

> All indicators **defanged** (`hxxp`, `[.]`). PII redacted for publication.

| Field | Value |
|-------|-------|
| Case ID | PHISH-2026-001 |
| Analyst | Manea Al-Shabrain |
| Date investigated | 2026-07-21 |
| Sample | `samples/sample-01.eml` · SHA-256 `FD5655E0CCDC3DDCC3F686560FBF0BB1E9C14FF41DF7114F5EBF6FD92D957372` |
| Type | Link-based social-engineering lure (no attachment) |
| Source | Analyst's own UDST student mailbox |

---

## 1. Executive summary

An email impersonating an **IBM-affiliated academic program** ("2026 Global Talent Incubation
Program") was delivered to a UDST student mailbox. It was personalized with the recipient's real
name and student ID, invoked IBM/ISO and a wall of major tech brands for false credibility, and
funneled the reader to an anonymous **Google Form** to "apply." The email **passed all sender
authentication** and was flagged by **no** automated reputation engine. Analysis of the content,
context, and the operator behind the form shows it is a **deceptive lead-generation / data-harvesting
scam** (landing page "Powered by **Corizo**", an operator with public scam complaints).

**Verdict:** 🔴 **Malicious — deceptive social-engineering / data-harvesting phish (scam).**
Not spoofed, not malware — a social-engineering campaign sent from an authenticated domain.

## 2. Email metadata

| Field | Value |
|-------|-------|
| From / Sender / Return-Path | `deepthi@knowledgechakra[.]com` (all three aligned) |
| Reply-To | (none) |
| To | UDST student mailbox *(recipient ID redacted)* |
| Subject | "Academic Notice : Important IBM Training & Career Credits for All UDST Students" |
| Date | Fri, 17 Jul 2026 21:55:47 +0000 |
| Message-ID | `…@mail.gmail.com` (sent via Google Workspace) |
| Sending infrastructure | `mail-pl1-x631.google.com` (Google LLC) |

## 3. Authentication (with alignment)

| Check | Result | Aligned with `From:`? |
|-------|--------|------------------------|
| SPF | **pass** (`smtp.mailfrom=knowledgechakra.com`) | ✅ yes |
| DKIM | **pass** (`d=knowledgechakra.com`) | ✅ yes |
| DMARC | **pass** (policy `p=reject`) | ✅ yes |

**Interpretation:** authentication proves the mail was **genuinely sent by `knowledgechakra[.]com`
— it is NOT spoofed.** Critically, *authentication says who sent it, not whether they are
trustworthy.* This is the inverse of the classic spoof and the key finding of the case.

## 4. Indicators of Compromise (IOCs)

| # | Type | Indicator (defanged) | Enrichment | Verdict |
|---|------|----------------------|-----------|---------|
| 1 | Sender address | `deepthi@knowledgechakra[.]com` | authenticated sender of the campaign | 🔴 Malicious |
| 2 | Sender domain | `knowledgechakra[.]com` | VirusTotal **0/91**; WHOIS reg **2024-11-14** (GoDaddy), **privacy-protected** (Domains By Proxy); subdomain `internship.knowledgechakra.com` | 🔴 Malicious (by context) |
| 3 | Landing URL | `hxxps://forms[.]gle/WVXNvzbGcicptQi6A` → `docs.google.com/forms/d/e/1FAIpQLSdS…/viewform` | URLScan **"No classification"**, Google Safe Browsing clean (hosted on Google) | 🔴 Malicious (data-harvest form) |
| 4 | Operator | **Corizo** (`corizo.in`) — named on the form's landing page | OSINT: public "is Corizo a scam?" complaints; fits fake-internship/bootcamp pattern | 🟠 Suspicious |
| 5 | Sending IP | `2607:f8b0:4864:20::631` | Google Workspace shared infrastructure | ⚪ Benign infra — **do not block** |

> **Note:** the only *blockable* network IOCs are the **domain** and the **form URL**. The sending IP
> is Google's shared Workspace range — blocking it would break legitimate Google mail.

## 5. Social-engineering analysis

The email is a textbook manipulation stack:
- **Authority / brand abuse:** "partnership with IBM," "recognized by ISO," and a logo wall of
  IBM · Google · Amazon · Microsoft · Netflix · Disney · Deloitte · EY · KPMG · Wipro · Infosys.
- **Personalization from scraped data:** addresses the recipient by real name **and student ID**,
  implying access to a UDST student list.
- **Manufactured exclusivity + social proof:** a named "2026 Elite Cohort" of ~14 other UDST
  students *(names redacted)* with grandiose taglines — engineered FOMO.
- **Authority framing / urgency:** "Academic Notice," "High-Intensity Credentialing Cycle."
- **Tell:** a sloppy inconsistency in the cohort list ("King's Saud University UDST") and an
  anonymous **Google Form** as the only "application" channel — no IBM or university domain.

## 6. Kill chain & MITRE ATT&CK

| Stage | Technique | ID |
|-------|-----------|----|
| Delivery | Phishing: Spearphishing Link | **T1566.002** |
| Objective | Phishing for Information (data harvest via form) | **T1598** |
| Lure | Impersonation / brand abuse (IBM, ISO) | T1656 (Impersonation) |

## 7. Why every automated control missed it (the lesson)

| Automated check | Result | Why it cleared |
|-----------------|--------|----------------|
| SPF / DKIM / DMARC | ✅ pass | sent from the operator's *own* authenticated domain |
| VirusTotal (domain) | ✅ 0/91 | serves no malware — nothing for AV engines to detect |
| URLScan (link) | ✅ "No classification" | form hosted on trusted `docs.google.com` |
| Google Safe Browsing | ✅ clean | same — Google infrastructure |

The verdict required **human analysis** of content + context + operator OSINT. *Authenticated ≠
trusted; clean reputation ≠ safe.*

## 8. Detection & response

- **Recommended detections** (see [`../detections/`](../detections/)): IOC-match on the sender
  domain `knowledgechakra[.]com` and the URL `forms[.]gle/WVXNvzbGcicptQi6A` in mail/proxy/DNS logs;
  a content heuristic for authenticated-but-external senders impersonating IBM/university brands.
- **Containment / response:**
  1. **Do not** open the form, submit data, or pay any fee.
  2. **Report to UDST IT/Security** — the cohort list shows this is a **mass campaign against UDST
     students using scraped data**, not an isolated message.
  3. Block `knowledgechakra[.]com` + the `forms[.]gle` URL at the mail gateway / web proxy.
  4. Report the Google Form to **Google abuse** and the domain to **GoDaddy abuse** (`abuse@godaddy.com`).
  5. **User-awareness note:** verify any "IBM/academic program" through official channels; a passing
     DMARC and a clean VirusTotal do **not** make an offer legitimate.

## 9. Timeline

| Time (UTC) | Event |
|------------|-------|
| 2026-07-17 21:55 | Email delivered to UDST student mailbox |
| 2026-07-21 | Triaged & analyzed (headers → content → enrichment → OSINT) |
| 2026-07-21 | Verdict: **malicious scam**; recommended reporting to UDST IT |

---

*Evidence filed by phase in [`../lab/`](../lab/lab-journal.md): header analysis
(`phase-B-headers/`), URL + domain enrichment (`phase-C-analysis/`).*
