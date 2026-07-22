# Requirements & Acceptance Criteria (Advanced)

The **scope contract** for the project. This is an **advanced** project — a clear step above
Projects 1 & 2 in analytical breadth (it adds email/authentication forensics, malicious-attachment
analysis, and IOC enrichment on top of your existing detection-engineering skills) — but it is
**achievable in your current lab without new heavy infrastructure**.

Everything under **Core** is required and doable on the SOC lab you already have. Everything under
**Stretch** is optional and moves the project toward expert — do it only if you have the time and
appetite; skipping it does not make the project incomplete.

**Legend:** ☐ required (Core) · ✦ stretch (optional) · 🧪 needs evidence (screenshot/output), not just prose.

Maps to phases in [RUNBOOK.md](RUNBOOK.md) and rows in [coverage-matrix.md](coverage-matrix.md).

---

## Core (required) — the advanced project

### C-A · Setup & corpus (Phase A)
- ☐ **A.1** A **safe place to analyze**: a snapshotted VM (your WIN11-01 snapshot or any throwaway VM). No analysis on your daily host.
- ☐ **A.2** A phishing corpus of **2–3 samples** of different types: (a) **credential-harvest link**, (b) **malicious attachment** (macro doc or PDF), and ideally (c) **BEC / payment-fraud** (text-only, no payload).
- ☐ **A.3** `samples/manifest.md` records each sample's source, date, type, and SHA-256.
- 🧪 **A.4** Tooling proven working: `oletools` (olevba), a PDF tool (`pdfid`), `yara`, and CyberChef (offline). Screenshot each.

### C-B · Header & authentication forensics (Phase B)
- ☐ **B.1** Reconstruct the **`Received:` chain** and identify the true **originating IP**.
- ☐ **B.2** Record **From vs Return-Path vs Reply-To** and flag mismatches.
- 🧪 **B.3** **SPF/DKIM/DMARC with alignment** — not just pass/fail. Explain how a mail can be `spf=pass` yet still spoofed (unaligned) and `dmarc=fail`. Capture the `Authentication-Results` header.
- ☐ **B.4** Note the **sender-domain WHOIS age** (newly-registered = red flag).

### C-C · Static analysis & enrichment (Phase C)
- 🧪 **C.1** **URLs**: extract every link (defanged), spot shorteners / punycode-lookalikes / raw-IP hosts, and deobfuscate any encoded payload with **CyberChef**. Map the redirect chain safely with **URLScan** (don't visit from the host).
- 🧪 **C.2** **Attachment** (static, no detonation): run `olevba`/`oleid` on an Office doc (flag `AutoOpen`/`Shell`/`powershell`) **or** `pdfid`/`pdf-parser` on a PDF (flag `/OpenAction`/`/JS`/`/Launch`). **Hash** it (SHA-256) and note its true type.
- ☐ **C.3** **Enrich** each IOC with **free** services: URLs/domains → VirusTotal + URLScan; IP → AbuseIPDB; hash → VirusTotal. Assign a **per-IOC verdict** and an **overall case verdict**.

### C-D · Detection engineering (Phase D) — the core skill
- 🧪 **D.1** Author **3–4 Sigma rules** (canonical) covering the **endpoint** stages you can actually see: Office spawns a script host (T1204.002), DNS/connection to the phishing domain (T1204.001), payload dropped by Office/browser (T1105).
- 🧪 **D.2** Convert them to **Splunk SPL** (`sigma convert -t splunk`) and hand-verify against your lab's field names — exactly the workflow from Project 2.
- 🧪 **D.3** Write **1–2 YARA rules** (malicious macro and/or phishing-kit HTML); prove they match the sample and **not** a benign control.

### C-E · Validation (Phase E)
- 🧪 **E.1** **Prove the endpoint detections fire** by generating the telemetry on WIN11-01 (the lightweight method — see RUNBOOK Phase E): open a **test macro doc that just launches PowerShell**, and browse to the (defanged) phishing host's IP from the victim. Confirm Splunk catches the Office→PowerShell and the network/DNS event.
- ☐ **E.2** Confirm **no false positive** on normal activity (a quick benign baseline, like Project 2).
- 🧪 **E.3** Screenshot each detection firing; flip the [coverage-matrix.md](coverage-matrix.md) rows to ✅.

### C-F · Reporting (Phase F)
- ☐ **F.1** **Analyst IOC report** per sample ([ioc-report.md](ioc-report.md)) — summary, IOC table, verdict, MITRE, timeline, recommendations.
- ☐ **F.2** **Detection write-up** ([report/](report/)) → exported to **PDF** (same as Project 2).
- ☐ **F.3** **Coverage matrix** completed with a headline metric (e.g. "4 kill-chain stages, 4 Sigma→SPL, 2 YARA, 3/3 detections validated").
- ☐ **F.4** README **Results** + **What I learned** filled; **LinkedIn** post drafted.

---

## Stretch (optional) — toward expert, only if you want

- ✦ **S.1 GoPhish closed-loop validation.** Stand up GoPhish + a lab mailbox and deliver a *real*
  controlled phish end-to-end, instead of hand-generating the telemetry (see `validation/README.md`).
  This is the coolest addition but the biggest infrastructure lift — leave it for a v2.
- ✦ **S.2 Dynamic detonation.** Detonate the payload in an isolated REMnux/analysis VM with
  Procmon + Wireshark for behavioral IOCs. The Core path uses **online sandboxes** (VirusTotal /
  URLScan / Any.Run) instead, which is safer and enough for the report.
- ✦ **S.3 SOAR automation.** A working Python triage tool (`automation/phish_triage.py`) is
  **already provided** — running it and showing its verdict matches yours is an easy bonus; extending it is stretch.
- ✦ **S.4 Cloud / email-telemetry track.** KQL rules for Defender-for-O365 `EmailEvents` /
  `UrlClickEvents` are provided as a "how you'd deploy in an enterprise" reference; validate them
  only if you have an M365 tenant.
- ✦ **S.5** A 4th sample type (quishing / OAuth-consent), MISP/STIX IOC export, or an IR response playbook run-through.

---

## Definition of Done (advanced bar)

> A reviewer opens the repo and sees **2–3 phishing samples** analyzed to real forensic depth
> (headers + auth alignment, attachment/URL analysis, enriched IOCs, a verdict), **3–4 phishing
> detections** in Sigma→SPL + YARA that are **proven to fire** in the lab, and a **PDF report +
> coverage matrix** that quantify it — all reproducible from [RUNBOOK.md](RUNBOOK.md). The GoPhish
> / detonation / SOAR pieces are present as clearly-marked optional stretch goals.
