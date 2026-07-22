# 🎣 Phishing Analysis & Detection Engineering Lab

> An **advanced** phishing project: take a small phishing **corpus**, analyze it to real forensic
> depth (headers, SPF/DKIM/DMARC **alignment**, attachments, URLs), enrich the IOCs, then
> **engineer phishing detections** (Sigma → Splunk SPL + YARA) and **prove they fire** in your SOC
> lab. A clear step up from Projects 1 & 2 in analytical breadth — without needing new heavy
> infrastructure. GoPhish, detonation, and SOAR automation are included as **optional stretch goals**.

**Author:** Manea Al-Shabrain · [GitHub](https://github.com/ManeaAl-Shabrain) · [LinkedIn](https://www.linkedin.com/in/manea-al-shabrain)
**Category:** 🛡️ Blue Team · SOC Analyst · Detection Engineering · **Level:** Advanced
**Builds on:** the SOC Home Lab (Project 1) + the Detection-Engineering pack (Project 2) — same lab, same Sigma→SPL workflow, now applied to the #1 real-world initial-access vector: phishing.

> 👉 **New here? Start with [START-HERE.md](START-HERE.md)** — the full step-by-step walkthrough
> (Phase A→F) with the *why* behind every step. This README is the overview; that file is the guide.

---

## 🎯 What makes this *advanced* (not just Tier-1)

A Tier-1 analyst reads one email and gives a verdict. This project goes two steps further, the
same way Project 2 did for endpoint detections: it turns the analysis into **durable detections**
and then **proves they work**.

```
 PHISHING KILL CHAIN         WHAT YOU ANALYZE              WHAT YOU DETECT (& validate in-lab)
 ────────────────────────────────────────────────────────────────────────────────────────────
 1. DELIVERY   email lands   headers, SPF/DKIM/DMARC       (delivery-layer rule — optional cloud track)
                             alignment, sender WHOIS age
 2. CLICK      user clicks   URL redirect chain, landing   Sysmon EID 22 DNS / EID 3 -> phishing host
 3. EXECUTION  payload runs  macro / PDF (static analysis) Sysmon EID 1 — Office spawns PowerShell (T1204.002)
 4. DROP       file written  attachment behaviour          Sysmon EID 11 — payload dropped to Temp/Downloads
 ────────────────────────────────────────────────────────────────────────────────────────────
       ↓ detections authored once in Sigma, converted to SPL; YARA for the attachment/kit ↓
       ↓ VALIDATED: generate the click+execution on WIN11-01 and confirm Splunk catches it ↓
```

## 🧱 What's inside

Full requirement checklist (Core vs Stretch) → **[REQUIREMENTS.md](REQUIREMENTS.md)**.

| Pillar | Core deliverable |
|--------|------------------|
| 📧 **Email & header forensics** | Received-chain → true origin; **SPF/DKIM/DMARC alignment** (why "spf=pass" can still be spoofed); sender WHOIS age |
| 🔬 **Static artifact analysis** | URL defang + redirect chain (URLScan) + CyberChef deobfuscation; attachment triage with **olevba** / **pdfid**; hash everything |
| 🌐 **IOC enrichment** | Free-tool enrichment (VirusTotal / URLScan / AbuseIPDB) → per-IOC + overall verdict |
| 🛠️ **Detection engineering** | **3–4 Sigma** rules → **Splunk SPL** + **1–2 YARA** rules, covering the endpoint kill-chain stages |
| ✅ **Validation** | Generate the click + macro-execution on WIN11-01 → confirm the Splunk detections fire (lightweight closed loop) |
| 📊 **Reporting** | Analyst IOC report + detection write-up (PDF) + coverage matrix |

**Optional stretch (toward expert):** GoPhish closed-loop campaign · isolated-VM detonation · the
provided Python SOAR triage tool · Defender-for-O365 KQL / cloud email telemetry. All clearly
marked as optional in [REQUIREMENTS.md](REQUIREMENTS.md) — skip them and the project is still complete.

## 🗺️ MITRE ATT&CK coverage

| Technique | ATT&CK | Stage |
|-----------|--------|-------|
| Phishing: Spearphishing Link / Attachment | T1566.001 / .002 | Delivery |
| User Execution: Malicious Link / File | T1204.001 / .002 | Click / Execution |
| Command & Scripting Interpreter (PowerShell) | T1059.001 | Execution |
| Ingress Tool Transfer | T1105 | Drop / C2 |

## 📂 Repository layout

```
Phishing-Email-Investigation/
|- README.md              you are here (the overview)
|- START-HERE.md          👉 the full step-by-step walkthrough with every step explained
|- REQUIREMENTS.md        scope contract — Core (required) vs Stretch (optional)
|- RUNBOOK.md             reproducible method, phase A->F, exact tools & commands (terse reference)
|- coverage-matrix.md     kill-chain stage -> rule -> data source -> validated
|- ioc-report.md          DELIVERABLE: analyst IOC report (per sample)
|- samples/               the phishing corpus (.eml) + manifest + safe-handling
|- analysis/              analysis notes (headers, URLs, attachments; detonation = optional)
|- detections/
|  |- sigma/              Sigma rules (source of truth) — 3 core endpoint + 3 optional cloud
|  |- spl/                Splunk SPL (validated in-lab)   <- the core detection deliverable
|  |- yara/               YARA rules for attachment / phishing-kit HTML
|  '- kql/                Defender-for-O365 KQL           <- optional cloud track
|- automation/            phish_triage.py  (OPTIONAL bonus — already built & working)
|- validation/            lightweight in-lab validation (+ GoPhish = optional stretch)
|- response/              IR playbook (optional bonus)
|- report/                detection write-up -> PDF
'- lab/                   YOUR working area (evidence by phase A->F)
   |- lab-journal.md       index + progress log
   |- save-shot.ps1        clipboard -> phase folder screenshot helper
   '- phase-A ... phase-F/  setup, headers, analysis, detection, validation, reporting
```

## 🔒 Safety rule

> ⚠️ **A phishing email is live malware.** Never click a link or open an attachment on your host.
> Work from the raw `.eml` as text, **defang every IOC** (`hxxp://`, `bad[.]com`, `1.2.3[.]4`), and
> do any hands-on analysis in a **snapshotted VM**. Prefer online sandboxes (VirusTotal / URLScan)
> over opening anything locally. See [RUNBOOK.md](RUNBOOK.md).

## 📈 Results

Full write up: **[report/Phishing Investigation Report.pdf](report/Phishing%20Investigation%20Report.pdf)** (classic style, 7 pages).

- **Corpus analyzed:** 3 samples. Sample one was a real IBM and Corizo scam from my own university inbox, sample two a controlled macro attachment, sample three a spoofed credential phish. All three verdicts: malicious.
- **The headline finding:** sample one passed every automated control (SPF, DKIM, DMARC, VirusTotal, URLScan, Google Safe Browsing) and was still a scam. The verdict came from reading the content plus OSINT on the operator, not from any tool.
- **Detections built:** 3 core Sigma rules converted to Splunk, plus a consolidated IOC list. Estate sweep for the campaign domains returned 0 hits, meaning no other exposure.
- **Validated firing:** the Office to PowerShell rule and the network callback rule both returned 15 events against the controlled test document. Defender also blocked the macro on open, a prevention win.
- **Real troubleshooting:** the detection came back empty at first. I traced it through the data to a duplicate IP address that had broken log forwarding, then fixed it.
- Evidence organized A to F in [`lab/`](lab/lab-journal.md).

## 🧠 What I learned

- Sender authentication tells you who sent a message, not whether to trust them. Sample one passed every check and was malicious. Sample three failed every check and was malicious.
- A clean reputation is not the same as safe. A scam hosted on Google Forms inherits Google's good reputation, so the URL tools stay quiet.
- Prevention and detection are separate layers that interact. Defender stopping the macro erased the telemetry my detection needed, which is exactly why you keep both.
- A detection that does not fire is often a data problem, not a logic problem. Checking the age of the newest event caught a dead forwarding pipeline in seconds.

---

Author: **Manea Al-Shabrain** · Part of the [Master Cybersecurity Portfolio](../../my%20files/CyberSecurityProjects/README.md) · Blue Team / Detection Engineering
