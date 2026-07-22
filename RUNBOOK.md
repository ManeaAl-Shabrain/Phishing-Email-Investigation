# Runbook — Phishing Analysis & Detection Engineering, Phase A → F

The hands-on half. Take a small phishing **corpus**, analyze it to forensic depth, engineer
**phishing detections**, **prove they fire** in your SOC lab, and report. Fill
[ioc-report.md](ioc-report.md) and the phase docs in `lab/` as you go. Requirements traced from
[REQUIREMENTS.md](REQUIREMENTS.md).

> ⚠️ **Safety — read once, apply always.**
> - Treat every sample as **live malware**. No clicking / opening on the host. **Defang** every IOC (`hxxp://`, `evil[.]com`, `1.2.3[.]4`).
> - Do hands-on analysis in a **snapshotted VM**. Prefer **online sandboxes** (VirusTotal / URLScan) over opening anything locally.
> - Don't upload an `.eml`/attachment with **your own PII** to public sandboxes — enrich the **IOCs** (hashes, URLs) instead.

**Environment (reuses Projects 1–2):** DC01 (Splunk), WIN11-01 (Sysmon + UF — your analysis/victim
box), KALI-01 (available). Domain `soclab.local`, isolated host-only network. **No new
infrastructure needed for the Core path.**

---

## Phase A — Setup & corpus  → `lab/phase-A-setup/`

**Goal:** a safe place to work, a small real corpus, and tools proven working.

1. **Snapshot** a VM to analyze in (your existing WIN11-01, or any throwaway VM). Name it `Pre-Phish`.
2. **Build the corpus** (`samples/`, 2–3 types — see REQUIREMENTS A.2):
   - Your own **Spam/Junk** (Gmail: *Show original → Download Original*; Outlook: *Save As → .eml*) — the most authentic.
   - A public corpus for variety (e.g. the *phishing-pot* `.eml` collection). Cite it.
   - Record each in `samples/manifest.md` with type, source, date, and `Get-FileHash -Algorithm SHA256`.
3. **Install tooling** (on the analysis VM):
   ```bash
   pip install oletools        # olevba, oleid  (Office macro analysis)
   pip install yara-python     # yara engine
   # pdfid / pdf-parser: pip install pdfid  (or use REMnux, which bundles them)
   # CyberChef: download the offline single-file build (runs with no internet)
   ```
4. **Splunk check** (same as Project 2): confirm WIN11-01 Sysmon → Splunk flows with clean fields:
   ```spl
   index=main source="*Sysmon/Operational" EventCode=1 | table _time host Image CommandLine ParentImage | head 5
   ```

**Evidence:** tool versions + corpus manifest → `lab/phase-A-setup/`.

---

## Phase B — Header & authentication forensics  → `lab/phase-B-headers/`

**Goal:** who really sent it, and did it pass **aligned** authentication? Work the tables in
[`analysis/header-forensics.md`](analysis/header-forensics.md).

1. **Auto-parse** for a fast map: paste the full header block into **MXToolbox Email Header
   Analyzer** or **Google Messageheader**. Screenshot the hop timeline + auth line.
2. **Reconstruct the `Received:` chain by hand** (read **bottom → top**) — the first external hop is
   the real origin. Extract the **originating IP**.
3. **From / Return-Path / Reply-To** — tabulate and flag mismatches (display-name spoof, reply-redirect).
4. **SPF / DKIM / DMARC — with alignment (the key skill):**

   | Mechanism | Authenticates | Aligns when… |
   |-----------|---------------|--------------|
   | SPF | envelope `MAIL FROM` (Return-Path) | its domain == `From:` domain |
   | DKIM | signing `d=` domain | `d=` == `From:` domain |
   | DMARC | passes if SPF **or** DKIM passes **and aligns** | — |

   > Document the insight: a mail can be **`spf=pass`** (the attacker's *own* domain passes SPF) while
   > the visible `From:` is spoofed → **authenticated ≠ aligned ≠ trusted**. `dmarc=fail` is the tell.
5. **Sender WHOIS age:** `whois <domain>` — a **newly-registered** domain is a strong phishing signal.

**Record** into [ioc-report.md](ioc-report.md) §2–3 and `lab/phase-B-headers/`.

---

## Phase C — Static analysis & enrichment  → `lab/phase-C-analysis/`

**Goal:** extract every URL/artifact **without executing**, then reach a verdict via enrichment.
Work [`analysis/url-analysis.md`](analysis/url-analysis.md) + [`analysis/attachment-analysis.md`](analysis/attachment-analysis.md).

### URLs
- Pull every `href` from the raw source (View Source — **not** a rendering client). Flag shorteners,
  `@`-tricks, **punycode/lookalike** domains, raw-IP hosts. **Defang** immediately.
- Deobfuscate encoded payloads with **CyberChef** (Magic / From Base64 / URL Decode / From Charcode).
- Map the **redirect chain** with **URLScan** (renders it safely — don't curl from the host).

### Attachment (static — no detonation)
```bash
# Office doc
olevba sample.docm      # macros: AutoOpen / Document_Open / Shell / powershell / DownloadString
oleid  sample.docm      # risk summary
# PDF
pdfid sample.pdf        # flag /OpenAction /JS /Launch /URI /EmbeddedFile
```
- **Hash + true type:** `sha256sum sample.*` and `file sample.*` (magic bytes, not the extension).
- ⛔ Never enable macros / open the file on the host. Static only.
- ✦ *Stretch:* detonate in an isolated VM (Procmon + Wireshark) — otherwise use an **online sandbox** (VirusTotal / URLScan / Any.Run) for behaviour.

### Enrich → verdict
- URLs/domains → **VirusTotal + URLScan**; IP → **AbuseIPDB**; attachment hash → **VirusTotal** (hash only).
- Assign a **per-IOC verdict** (malicious/suspicious/benign) + an **overall case verdict**, into [ioc-report.md](ioc-report.md) §4.

**Evidence:** olevba/pdfid output, URLScan, VT/AbuseIPDB screenshots → `lab/phase-C-analysis/`.

---

## Phase D — Detection engineering  → `lab/phase-D-detection/`

**Goal:** durable phishing detections for the stages your lab can see. Seed rules are already in
[`detections/`](detections/).

1. **Author Sigma** (`detections/sigma/`, 3–4 core rules — the endpoint stages):
   - **Execution:** Office app spawns `cmd/powershell/mshta/…` → `T1204.002` (Sysmon EID 1). *The one you'll validate.*
   - **Click/C2:** Sysmon **EID 22** DNS (or **EID 3** connection) to the phishing/landing host → `T1204.001`.
   - **Drop:** Office/browser writes an executable to Temp/Downloads → `T1105` (Sysmon EID 11).
2. **Convert to SPL** (`detections/spl/`) — like Project 2 — and hand-verify field names:
   ```bash
   sigma convert -t splunk detections/sigma/
   ```
3. **YARA** (`detections/yara/`, 1–2): one for the malicious **macro**, one for **phishing-kit HTML**. Test:
   ```bash
   olevba --decode samples/sample.docm > macro.vba
   yara detections/yara/malicious_office_macro.yar macro.vba     # should match
   yara detections/yara/phishing_html.yar        benign_login.html # should NOT match
   ```
4. Document each rule's **data source + false-positive tuning** (the expert signal from Project 2).

> ✦ *Stretch (cloud track):* `detections/kql/` has Defender-for-O365 rules for the **delivery** stage
> (email telemetry). Validate only if you have an M365 tenant; otherwise keep as a "prod" reference.

---

## Phase E — Validation  → `lab/phase-E-validation/`

**Goal:** *prove* the endpoint detections fire — the closed loop, done the lightweight way (no
GoPhish needed).

1. **Generate the execution telemetry** on WIN11-01 (safe, no real malware): create a tiny test
   macro doc whose VBA just launches PowerShell —
   ```vba
   Sub AutoOpen()
       Shell "powershell.exe -NoProfile -Command Write-Host phish-test", vbHide
   End Sub
   ```
   Open it and Enable Content. → Sysmon **EID 1**: `winword.exe` → `powershell.exe`.
2. **Generate the click/network telemetry:** from WIN11-01, browse to the phishing host's IP (use the
   **defanged** IOC refanged only in the browser bar, in the isolated lab) — or to any lab IP standing
   in for it. → Sysmon **EID 22 / EID 3**.
3. **Confirm each detection fires** — run the matching search from [`detections/spl/detections.spl`](detections/spl/detections.spl):
   | Stage | Telemetry generated | SPL | Fired? | Screenshot |
   |-------|---------------------|:---:|:------:|-----------|
   | Execution | test macro → powershell | [1] | ☐ | `macro-exec-detected.png` |
   | Click/C2 | browse to phishing IP | [2]/[2b] | ☐ | `click-detected.png` |
   | Drop | (if you drop a test file) | [3] | ☐ | `payload-drop-detected.png` |
4. **Benign baseline (Project-2 style):** run a few minutes of normal activity, re-run the searches → confirm **0 false positives**.
5. Screenshot each firing; flip the [coverage-matrix.md](coverage-matrix.md) rows to ✅.

> ✦ *Stretch:* replace steps 1–2 with a real **GoPhish** campaign (`validation/README.md`) — deliver a
> genuine phish to a lab mailbox and drive the click+execution for real. Bigger lift, best story.

---

## Phase F — Reporting  → `lab/phase-F-reporting/`

1. **[ioc-report.md](ioc-report.md)** — finalize one per corpus sample.
2. **[report/](report/)** — write the detection write-up (objective → analysis highlights → rules →
   validation evidence → tuning → lessons) and **export to PDF** (same pipeline as Project 2).
3. **[coverage-matrix.md](coverage-matrix.md)** — complete; headline metric (stages, rules, validated).
4. **README** — fill **Results** + **What I learned**; draft the **LinkedIn** post.
5. ✦ *Bonus:* run the provided [`automation/phish_triage.py`](automation/phish_triage.py) on a sample and
   show its verdict matches yours; walk the [`response/playbook.md`](response/playbook.md) for the case.
6. **Check:** every ✅ in the matrix has a screenshot in its `lab/phase-*/` folder.

---

### Phase → evidence quick map

| Phase | Output | Lands in |
|-------|--------|----------|
| A | corpus + tooling | `samples/`, `lab/phase-A-setup/` |
| B | SPF/DKIM/DMARC alignment verdict, origin IP | `analysis/header-forensics.md`, `lab/phase-B-headers/` |
| C | defanged URLs, macro/PDF findings, enriched IOC verdict | `analysis/*`, `lab/phase-C-analysis/` |
| D | Sigma + SPL + YARA rules | `detections/*`, `lab/phase-D-detection/` |
| E | detections proven firing + benign baseline | `lab/phase-E-validation/` |
| F | IOC report + PDF + coverage matrix | `ioc-report.md`, `report/`, `coverage-matrix.md` |
