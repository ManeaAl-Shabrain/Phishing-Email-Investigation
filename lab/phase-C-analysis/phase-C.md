# Phase C — Static Analysis & Enrichment

**Goal:** every URL + attachment characterized **without executing**, then an enriched verdict. Work
[../../analysis/url-analysis.md](../../analysis/url-analysis.md) and
[../../analysis/attachment-analysis.md](../../analysis/attachment-analysis.md). Screenshots here.

| Step | Check | Result | Screenshot | Date |
|------|-------|:------:|------------|------|
| 1 | URL extracted + defanged + redirect chain (URLScan) | ✅ `forms[.]gle/WVXNvzbGcicptQi6A` → `docs.google.com/forms/...` (302). Page: "IBM Career Readiness Bootcamp \| Powered by **Corizo**". urlscan verdict **No classification** (hosted on Google) | `S1-form-urlscan.png` | 2026-07-21 |
| 2 | CyberChef deobfuscation | n/a — no obfuscation | — | — |
| 3 | Office macro / PDF | n/a — **no attachment** (link-based) | — | — |
| 4 | Hash + true type of attachment | n/a — no attachment | — | — |
| 5 | Enrichment: VirusTotal + WHOIS | ✅ `knowledgechakra[.]com` **0/91 malicious** on VT (clean); WHOIS: reg **2024-11-14**, GoDaddy, **privacy-protected** (Domains By Proxy); subdomain `internship.knowledgechakra.com` | `S1-domain-virustotal.png`, `S1-domain-whois.png` | 2026-07-21 |
| 6 | Per-IOC + overall verdict assigned | ✅ **Malicious — deceptive social-engineering / lead-gen scam** | — | 2026-07-21 |

> ✦ Stretch: detonate in an isolated VM (Procmon/Wireshark). Core path uses online sandboxes.

**Overall verdict:** 🔴 **Malicious — deceptive social-engineering / data-harvest phish (scam).** A fake
"IBM / ISO 2026 Global Talent Incubation Program" (landing page "Powered by **Corizo**", which has
public scam complaints) targeting UDST students with scraped name+ID, driving to a Google Form to
harvest data / funnel to a paid "bootcamp". **Every automated check cleared it** — SPF/DKIM/DMARC
pass, VirusTotal 0/91, URLScan "No classification", Google Safe Browsing clean — because it rides
Google infrastructure and serves **no malware**. The verdict came from **content + context + OSINT**,
not automated reputation. MITRE **T1566.002** (Spearphishing Link) + **T1598** (Phishing for Information).
IOCs: sender `deepthi@knowledgechakra[.]com`, domain `knowledgechakra[.]com`, URL `forms[.]gle/WVXNvzbGcicptQi6A`.

---

## Sample-02 — macro attachment (`sample-02-testmaldoc.docm`)

Controlled lab test doc (Route B) · SHA-256 `972F6CD81CE6DBF178963AB5F8B3AF4F6052B4639F872D19F792A537E5A0A51C`.
Static analysis with `olevba` (no execution). Command: `python -W ignore -m oletools.olevba <file>`.
Full output: [`S2-olevba-output.txt`](S2-olevba-output.txt).

| olevba category | Findings |
|-----------------|----------|
| **AutoExec** | `AutoOpen`, `Document_Open` — macro runs automatically on open |
| **Suspicious** | `Shell`, `WScript.Shell`, `run`, `CreateObject`, `powershell`, `NoProfile`, `Command` — spawns a hidden PowerShell |
| **IOC** | URL `hxxp://192.168.10.30:8080/update[.]ps1` · IP `192.168.10.30` · files `update.ps1`, `powershell.exe` |

**Verdict:** 🔴 Malicious-pattern macro dropper. The chain is **open doc → AutoOpen → WScript.Shell →
powershell → download payload** — textbook macro-phishing (T1566.001 → T1204.002 → T1105). These are
exactly the behaviours the **Office→PowerShell detection** (SPL [1]) catches; sample-02 will validate
that rule live in **Phase E**. Evidence: `S2-olevba-output.txt` (+ optional `S2-olevba.png`).
