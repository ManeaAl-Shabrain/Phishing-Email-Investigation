# 🧭 START HERE — Full Step-by-Step Walkthrough

This is the **complete road from empty folder to finished portfolio project**, with the *why*
behind every step explained. Read it top to bottom and do it in order. When you want the terse
command-only version, use [RUNBOOK.md](RUNBOOK.md); when you want the "am I done?" checklist, use
[REQUIREMENTS.md](REQUIREMENTS.md). This file is the teacher; those two are the reference cards.

**Who this is for:** you've finished Projects 1 (SOC Home Lab) and 2 (Detection Engineering), so you
already have a Splunk + Sysmon + Windows lab and you've written Sigma→SPL rules once. This project
reuses all of that and adds three new skills: **email forensics**, **malicious-attachment analysis**,
and **phishing detection engineering**.

---

## 0. The big picture (read this first — 5 min)

### What you are actually building
You will take **2–3 real phishing emails**, take them apart like a SOC analyst, then do the thing
that makes this a *detection-engineering* project and not just an "I looked at an email" project:
you'll **write detections that catch the phish** and **prove they fire** in your lab.

### The mental model: the phishing kill chain
Every phishing attack moves through the same stages. You analyze each stage, then detect it:

```
 STAGE          WHAT HAPPENS                     YOU ANALYZE IT IN...   YOU DETECT IT WITH...
 ─────────────────────────────────────────────────────────────────────────────────────────
 1 Delivery     the email arrives                Phase B (headers)      (cloud email logs — optional)
 2 Lure         you're tricked into acting       Phase B/C (content)    (human + content rules)
 3 Click        you open the link                Phase C (URLs)         Sysmon DNS/network (Phase D)
 4 Execution    the payload runs                 Phase C (attachment)   Sysmon process events (Phase D)
 5 Harvest/C2   creds stolen / malware beacons   Phase C (detonation)   endpoint/identity logs
```

### The arc of the project (6 phases)
```
 A Setup  →  B Headers  →  C Analysis  →  D Detection  →  E Validation  →  F Report
 (get      (who really    (what's in     (write rules   (PROVE the      (write it up,
  ready)    sent it?)      the email?)    to catch it)   rules fire)     publish)
```
Phases **B and C are "analysis"** (understand the threat). Phase **D is "engineering"** (turn
understanding into detections). Phase **E is "validation"** (prove it works) — this is the part
most people skip and the part that makes your project stand out, exactly like the Atomic Red Team
validation did in Project 2.

### Time & effort
Roughly **8–15 hours** spread over a week: A ≈ 1h, B ≈ 2h, C ≈ 3h, D ≈ 3h, E ≈ 2h, F ≈ 2h. It's a
weekend project if you focus, or an evening-a-day for a week.

### The one rule that keeps you safe
> ⚠️ **A phishing email is live malware.** Never click its links or open its attachments on your
> normal computer. You will always: (1) work from the raw `.eml` as *text*, (2) **defang** every
> indicator so you can't click it by accident (`http`→`hxxp`, `evil.com`→`evil[.]com`), and (3) do
> any hands-on file work inside a **snapshotted VM** you can throw away. When in doubt, upload the
> *hash* or *URL* to an online sandbox instead of touching the file.

---

## Phase A — Setup & corpus (get ready) · ~1 hour

**Goal:** a safe place to work, 2–3 real phishing emails to analyze, and your tools installed.
**Evidence folder:** `lab/phase-A-setup/`

### Step A1 — Snapshot a VM to work in
**Why:** if you accidentally detonate something, you want to roll back in one click. You already
have WIN11-01 from Project 1 — use it, or any throwaway VM.
**Do:** in VirtualBox, select the VM → **Snapshots → Take** → name it `Pre-Phish`.
**Capture:** screenshot the snapshot list → `save-shot.ps1 -Phase A -Name vm-snapshot`.

### Step A2 — Get your phishing corpus (the raw emails)
**Why a real `.eml` and not a screenshot:** the `.eml` file contains the full **headers** — the
routing and authentication data that a screenshot throws away. Headers are 50% of the investigation.

**Where to get samples (aim for 2–3 different *types*):**
- **Your own Spam/Junk folder** — the most authentic, and safe to call a "real case."
  - *Gmail:* open the email → **⋮ (top right) → Show original → Download Original** → saves a `.eml`.
  - *Outlook desktop:* drag the email onto your desktop, or **File → Save As → .eml**.
  - *Outlook web:* **⋯ → View → View message source** → paste into a text file, save as `.eml`.
- **A public phishing corpus** if your spam is thin — e.g. the *phishing-pot* collection of `.eml`
  files on GitHub. Just **cite the source** in your manifest.

**Aim for variety** — this shows range in your portfolio:
1. a **credential-harvest link** phish ("verify your account"),
2. a **malicious attachment** phish (a `.docm`, `.xlsm`, or PDF),
3. a **BEC / payment-fraud** phish (plain text, "please update the wire details" — no payload, pure social engineering).

**Do:** save them into `samples/` as `sample-01.eml`, `sample-02.eml`, … Then record each one in
[`samples/manifest.md`](samples/manifest.md), including a hash:
```powershell
Get-FileHash -Algorithm SHA256 .\samples\sample-01.eml
```
**Why the hash:** it's the file's fingerprint. It proves the sample didn't change, and lets you look
it up in VirusTotal later without uploading anything.

### Step A3 — Install your tools
**Why each one:**
- **oletools** (`olevba`, `oleid`) — reads macros *out of* Office documents without opening them.
- **pdfid / pdf-parser** — flags the dangerous bits of a PDF (auto-run actions, JavaScript).
- **yara** — pattern-matches files to spot known-bad macros / phishing kits.
- **CyberChef** — the "Swiss-army knife" for decoding obfuscated text (base64, URL-encoding).

**Do (in the analysis VM):**
```bash
pip install oletools
pip install yara-python
pip install pdfid            # or use REMnux, which bundles pdf tools
# CyberChef: download the offline "CyberChef_vX.html" single file from the GitHub releases
```
**Capture:** run `olevba -h`, `yara --version` and screenshot them → proof the toolchain works.

### Step A4 — Confirm your SIEM still works
**Why:** Phase E depends on Splunk seeing Sysmon events from WIN11-01. Check it now so there are no
surprises later (this is the exact prerequisite that bit you in Project 2).
**Do (in Splunk):**
```spl
index=main source="*Sysmon/Operational" EventCode=1 | table _time host Image CommandLine ParentImage | head 5
```
**What you should see:** recent process-creation events with real `Image`/`CommandLine` values. If
`Image`/`CommandLine` are blank, re-check the *Splunk Add-on for Sysmon* is installed on DC01 (the
Project 2 fix).

✅ **Phase A done when:** VM snapshotted, 2–3 samples in `samples/` + hashed in the manifest, tools
respond to `-h`, and Splunk returns Sysmon events.

---

## Phase B — Header & authentication forensics (who *really* sent it?) · ~2 hours

**Goal:** find the true origin of the email and decide whether the sender is **spoofed**.
**Evidence folder:** `lab/phase-B-headers/` · **Work in:** [`analysis/header-forensics.md`](analysis/header-forensics.md)

> 📖 **Concept — email headers.** Every email carries a stack of headers above the message body.
> The most important for us: `From` (what you *see*), `Return-Path` (where bounces go — the "envelope
> sender"), `Reply-To` (where a reply goes), `Received:` (one line added by *each* mail server the
> message passed through), and `Authentication-Results` (the receiving server's verdict on SPF/DKIM/DMARC).

### Step B1 — Get a fast automated read
**Why:** a parser instantly lays out the hops and auth results so you know where to look.
**Do:** copy the email's full header block (in Gmail's "Show original", it's all there) and paste it
into the **MXToolbox Email Header Analyzer** or **Google Admin Toolbox Messageheader**.
**Capture:** screenshot the hop timeline and the SPF/DKIM/DMARC line.

### Step B2 — Reconstruct the Received chain by hand
**Why:** the automated tool can be fooled by forged headers; reading it yourself is the skill.
> 📖 **Concept — the Received chain.** Read it **bottom to top**. The *bottom-most* `Received:` line
> is the *first* server that handled the mail — i.e. the sender's own server, the **true origin**.
> Each server *above* it added its line as the mail moved toward you. Attackers can forge lines at
> the bottom, but the first line added by a server *you trust* (your mail provider) is reliable.
**Do:** in the raw source, find every `Received:` line, read from the bottom up, and pull out the
**originating IP address** (the public IP in the earliest hop). Write it down — it's an IOC.

### Step B3 — Compare From / Return-Path / Reply-To
**Why:** legit mail almost always has these aligned. Phishing frequently doesn't.
**Look for:**
- `From: "PayPal" <no-reply@paypal.com>` but `Return-Path: <billing@paypa1-secure.ru>` → **the visible brand is a mask; the real sender is the .ru domain.**
- `Reply-To:` pointing to a *different* attacker address → replies get redirected (classic BEC).
- **Display-name spoof:** the name says "Microsoft" but the address is `random@gmail.com`.

### Step B4 — The core skill: SPF / DKIM / DMARC *with alignment*
> 📖 **Concept — the three email-auth checks.**
> - **SPF** (Sender Policy Framework): does the sending server's IP appear in the DNS record of the
>   **Return-Path** domain? Answers "is this server allowed to send for that envelope domain?"
> - **DKIM** (DomainKeys Identified Mail): is there a valid cryptographic **signature**, and which
>   domain (`d=`) signed it? Answers "was this really signed by that domain, un-tampered?"
> - **DMARC**: passes **only if** SPF *or* DKIM passes **AND** the passing domain **aligns with the
>   visible `From:` domain**. Answers "does the authentication actually cover the brand you *see*?"
>
> **The trap that catches everyone:** an email can show **`spf=pass`** and still be phishing! The
> attacker sends from *their own* domain (`attacker.ru`), which legitimately passes *its own* SPF.
> But the `From:` you see says `paypal.com`. Since the authenticated domain (`attacker.ru`) does
> **not align** with the From domain (`paypal.com`), **`dmarc=fail`**. So the tell is not "did SPF
> pass" — it's **"did authentication align with the From I see?"** `dmarc=fail` on a brand email = spoof.

**Do:** find the `Authentication-Results:` header, record `spf=`, `dkim=`, `dmarc=`, then judge
alignment: does the SPF/DKIM domain match the `From:` domain? Fill the alignment table in
`analysis/header-forensics.md` and write a one-line verdict, e.g.:
> *"spf=pass (on attacker-owned paypa1-secure.ru) but dmarc=fail because the visible From is
> paypal.com and doesn't align → sender is spoofed."*

### Step B5 — Check the sender domain's age
**Why:** phishing domains are often **registered days before** the campaign. A legit brand's domain
is decades old. Newly-registered = strong red flag.
**Do:** `whois paypa1-secure.ru` (or an online WHOIS) → look at the **creation date**.

✅ **Phase B done when:** for each sample you have the origin IP, a From/Return-Path verdict, an
alignment-aware SPF/DKIM/DMARC verdict, and the domain age — all in `analysis/header-forensics.md`,
with screenshots in `lab/phase-B-headers/`.

---

## Phase C — Static analysis & enrichment (what's *in* the email?) · ~3 hours

**Goal:** safely pull out every link and attachment, understand what they do, and reach an evidence-
based verdict. **Evidence folder:** `lab/phase-C-analysis/`
**Work in:** [`analysis/url-analysis.md`](analysis/url-analysis.md) and [`analysis/attachment-analysis.md`](analysis/attachment-analysis.md)

> 📖 **"Static" means you never run it.** You read the file's contents and structure, but you do not
> open, execute, or render it. This is how analysts safely characterize malware.

### Step C1 — Extract and analyze the URLs
**Why:** the link is usually where the attack lives (credential-harvest page or a drive-by download).
**Do:**
1. Open the raw `.eml` as **text** and find every `href="..."`. Do **not** view it in a mail client.
2. For each URL, **defang it immediately** as you write it down: `http://evil.com/login` → `hxxp://evil[.]com/login`. (Defanging = making it un-clickable so nobody, including you, opens it by reflex.)
3. Look for the tricks:
   - **display text ≠ real target** ("click here" pointing somewhere else),
   - **URL shorteners** (hide the real destination),
   - **`@` in the URL** (`http://paypal.com@evil.com` actually goes to evil.com),
   - **lookalike / punycode domains** (`paypa1.com`, `xn--pypal-...`),
   - **raw IP address** instead of a domain.
4. If part of the URL or body is **obfuscated** (a long base64 string, `%2e` encoding, char codes),
   paste it into **CyberChef** and try the **"Magic"** operation, or **From Base64 / URL Decode /
   From Charcode** to reveal what it hides.
5. To see the **landing page safely**, submit the URL to **URLScan.io** — it visits the page *for*
   you in a sandbox and shows you a screenshot + the redirect chain. Never visit it from your host.

### Step C2 — Analyze the attachment (without opening it)
**Why:** macro-enabled Office docs and booby-trapped PDFs are the two most common malware carriers.
> 📖 **Concept — what a malicious macro is.** A `.docm`/`.xlsm` can contain **VBA code** (a macro).
> Attackers write a macro that runs **automatically when you open the file** (`AutoOpen` /
> `Document_Open`) and then **launches PowerShell** to download the real malware. `olevba` extracts
> that code so you can read the attacker's plan without triggering it.

**For an Office document:**
```bash
olevba sample-02.docm      # dumps the macro source + flags suspicious keywords
oleid  sample-02.docm      # quick risk summary
```
**What to look for in the output** (`olevba` literally flags these):
- **Auto-exec:** `AutoOpen`, `Document_Open`, `Workbook_Open` → runs on open.
- **Execution:** `Shell`, `WScript.Shell`, `powershell`, `cmd` → launches a program.
- **Download:** `URLDownloadToFile`, `MSXML2.XMLHTTP`, `ADODB.Stream` → fetches the payload.
- Any **URL** hiding in the macro → that's an IOC; defang and enrich it.

**For a PDF:**
```bash
pdfid sample-02.pdf                              # counts dangerous elements
pdf-parser --search JavaScript sample-02.pdf     # pulls out embedded scripts
```
**Red flags:** `/OpenAction` or `/AA` (auto-run on open), `/JS` or `/JavaScript` (embedded code),
`/Launch` (runs a program), `/URI` (links out to a site).

**Always:** hash the attachment (`Get-FileHash -Algorithm SHA256`) and check its **true type** with
`file sample-02.docm` (attackers rename `.exe`→`.pdf`; magic bytes don't lie).

### Step C3 — Enrich every IOC and reach a verdict
**Why:** you've collected indicators; now you consult threat intelligence to judge them.
> 📖 **Concept — enrichment.** Take each indicator (URL, domain, IP, file hash) and look it up in a
> reputation service to see if the world already knows it's bad.

**Do — use the free tiers:**
| Indicator | Look it up in | What it tells you |
|-----------|---------------|-------------------|
| URL / domain | **VirusTotal**, **URLScan.io** | how many engines flag it; live screenshot of the page |
| IP address | **AbuseIPDB**, VirusTotal | an abuse-confidence score, past reports |
| Sender domain | **WHOIS** | registration age (from Phase B) |
| Attachment **hash** | **VirusTotal** (paste the SHA-256 — never upload your file) | AV detection ratio, first-seen date |

For each IOC write **source → finding → verdict** (malicious / suspicious / benign). Then write the
**overall case verdict** by tying the evidence together, e.g. *"failed DMARC + domain registered 3
days ago + landing URL flagged by 18/90 engines on VirusTotal = confirmed credential-phishing."*

**Do:** fill sections 1–5 of a copy of [`ioc-report.md`](ioc-report.md) for this sample.

> ✦ **Optional stretch (skip for the advanced bar):** detonate the attachment/link in an isolated
> REMnux VM with Procmon + Wireshark to watch its live behavior. The verdict above is already solid
> from static + online-sandbox analysis; see [`analysis/detonation.md`](analysis/detonation.md).

✅ **Phase C done when:** all URLs and attachments are characterized (defanged, hashed, olevba/pdfid
output saved), every IOC is enriched with a verdict, and the IOC report has an overall verdict.

---

## Phase D — Detection engineering (turn the threat into detections) · ~3 hours

**Goal:** write 3–4 phishing detections and convert them to Splunk, plus 1–2 YARA rules. This is the
same Sigma→SPL workflow you did in Project 2 — now for phishing. **Evidence folder:** `lab/phase-D-detection/`
**Rules live in:** [`detections/`](detections/) (seed rules are already there — you'll adapt them).

> 📖 **Concept — where can you even see a phish?** You can't see the email being *delivered* unless
> you own the mail server's logs (you don't, on-prem). But once the victim **clicks or opens** the
> attachment, the action happens **on the Windows endpoint**, and **Sysmon** (from Project 1) sees it.
> So your detections target the **endpoint** stages — the stages your lab can actually observe:
> | Sysmon Event | What it records | Phishing behavior it catches |
> |---|---|---|
> | **EID 1** (process creation) | every program that starts, + its parent | Word/Excel launching PowerShell (a macro ran) |
> | **EID 22** (DNS query) | every domain a host looks up | the victim resolving the phishing/landing domain |
> | **EID 3** (network connection) | outbound connections | the victim's PC connecting to the attacker host |
> | **EID 11** (file create) | files written to disk | a payload dropped into Temp/Downloads |

### Step D1 — Understand and adapt the Sigma rules
**Why Sigma:** it's the vendor-neutral "source of truth" rule format (Project 2). You write once,
convert to any SIEM. The three **core** rules for phishing (already seeded in `detections/sigma/`):
1. **`phish_office_spawns_script_host.yml`** — Word/Excel/Outlook spawns PowerShell/cmd/mshta. *This
   is the single highest-value phishing detection* — it fires the moment a malicious macro executes.
2. **`phish_callout_to_campaign_domain.yml`** — the endpoint queries/reaches the phishing domain.
   You'll paste your Phase C domains into the `QueryName` list.
3. **`phish_payload_written_by_office_or_browser.yml`** — Office/browser drops an `.exe`/`.dll`/script.

**Do:** open each `.yml`, read it, and edit rule #2 to include the actual domains you found in Phase
C. Notice each rule's `falsepositives:` section — that's you thinking like an engineer about what
*legitimately* looks similar.

### Step D2 — Convert Sigma → Splunk SPL
**Why:** your SIEM is Splunk, which speaks SPL, not Sigma.
**Do:** either use the seeded, hand-verified queries in [`detections/spl/detections.spl`](detections/spl/detections.spl),
or regenerate them like Project 2:
```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk detections/sigma/
```
Then **hand-check the field names** against your lab (e.g. classic WinEventLog uses `Account_Name`,
not `TargetUserName` — the exact gotcha from Project 2).

### Step D3 — Write 1–2 YARA rules
**Why:** Sigma/SPL detect *behavior* in logs; YARA detects *content* in files. A YARA rule catches
the malicious macro or the phishing-kit HTML by its text patterns — useful for scanning mail
gateways or a folder of samples.
**Do:** the seeds are in [`detections/yara/`](detections/yara/). Test them:
```bash
olevba --decode samples/sample-02.docm > macro.vba
yara detections/yara/malicious_office_macro.yar macro.vba          # should MATCH your phish
yara detections/yara/phishing_html.yar  a_known_good_login_page.html # should NOT match (proves low false-positives)
```
**Why test against a benign file too:** a rule that matches everything is useless. Showing it fires
on the phish but *not* on a legit page is what proves the rule is good.

✅ **Phase D done when:** 3–4 Sigma rules adapted to your case, converted to SPL and field-checked,
and 1–2 YARA rules that match the sample but not a benign control.

---

## Phase E — Validation (PROVE the detections fire) · ~2 hours

**Goal:** generate the phishing execution *safely* in your lab and watch your Splunk detections catch
it. This is the closed loop — the Project-2 "Atomic Red Team fired the rule" moment. **Evidence:** `lab/phase-E-validation/`

> 📖 **Why this matters more than anything else.** Anyone can *write* a detection. Proving it fires
> against the real behavior is what separates a detection *engineer* from someone who copied a rule
> off the internet. You don't need GoPhish for this — you just need to reproduce the *endpoint
> behavior* a phish causes, using a harmless stand-in.

### Step E1 — Set up a harmless "phishing server" stand-in
**Why:** to generate the click/network telemetry (EID 22/3) you need something for the victim to
connect to. A one-line web server is perfect and completely benign.
**Do (on Kali or any lab host, e.g. 192.168.10.30):**
```bash
python3 -m http.server 8080
```

### Step E2 — Build a *safe* test macro document
**Why:** to generate the execution telemetry (EID 1: Word→PowerShell) you reproduce exactly what a
malicious macro does — *launch PowerShell* — but your macro does something harmless (just fetches the
stand-in page). Same telemetry, zero risk.
**Do (on the snapshotted WIN11-01):**
1. Open Word → press **Alt+F11** (the VBA editor) → double-click **ThisDocument** → paste:
   ```vba
   Sub AutoOpen()
       Shell "powershell.exe -NoProfile -Command ""Invoke-WebRequest http://192.168.10.30:8080/login -UseBasicParsing""", vbHide
   End Sub
   ```
2. Save the file as **Word Macro-Enabled Document (`.docm`)**, e.g. `phish-test.docm`.
> This macro is safe: it only fetches your own lab web page. But to Windows/Sysmon it looks exactly
> like a malicious macro — `winword.exe` launching `powershell.exe` that makes a network call.

### Step E3 — Trigger it and watch the detections fire
**Do:**
1. On WIN11-01, **open `phish-test.docm`** and click **Enable Content**. The macro runs.
2. In Splunk, run detection **[1]** from `detections/spl/detections.spl`:
   ```spl
   index=main source="*Sysmon/Operational" EventCode=1
     (ParentImage="*\\winword.exe") (Image="*\\powershell.exe")
   | table _time host User ParentImage Image CommandLine
   ```
   **What you should see:** one event — `winword.exe` as the parent, `powershell.exe` as the child,
   with your `Invoke-WebRequest` command line. **That is your detection firing on a phish.** ✅
3. Run detection **[2b]** (the network callout):
   ```spl
   index=main source="*Sysmon/Operational" EventCode=3 DestinationIp="192.168.10.30"
   | table _time host Image DestinationIp DestinationPort
   ```
   **What you should see:** `powershell.exe` connecting to `192.168.10.30:8080`. ✅
4. **Screenshot each** firing → `lab/phase-E-validation/macro-exec-detected.png` and `click-detected.png`.

### Step E4 — Prove no false positives (benign baseline)
**Why:** a detection that also fires on normal activity is noise. You confirm it's clean — exactly
like Project 2's benign baseline.
**Do:** on WIN11-01, do normal things for a few minutes (open Word normally *without* a macro, browse,
run `Get-Process`). Re-run detection [1]. **What you should see:** *no* results from the normal
activity → **0 false positives.** Screenshot it.

### Step E5 — Record the win
**Do:** flip the matching rows in [`coverage-matrix.md`](coverage-matrix.md) to ✅, and note your
**MTTD** (how long from opening the doc to the detection returning the event). **Revert** WIN11-01 to
the `Pre-Phish` snapshot when done.

> ✦ **Optional stretch:** replace the test macro with a real **GoPhish** campaign that emails a
> genuine (lab-only) phish to a victim mailbox and captures submitted credentials — the full
> end-to-end story. See [`validation/README.md`](validation/README.md). Bigger setup; save it for a v2.

✅ **Phase E done when:** detection [1] and [2b] have screenshots proving they fired on the test
execution, the benign baseline shows 0 false positives, and the coverage matrix rows are ✅.

---

## Phase F — Reporting & publishing (make it count) · ~2 hours

**Goal:** turn your work into the deliverables an employer will actually look at. **Evidence:** `lab/phase-F-reporting/`

### Step F1 — Finish the IOC report(s)
Complete [`ioc-report.md`](ioc-report.md) for each sample: executive summary (2–3 sentences a manager
could read), the IOC table, the verdict, the MITRE mapping, a timeline, and recommendations.

### Step F2 — Write the detection report and export a PDF
Fill [`report/Phishing-Analysis-Report.md`](report/Phishing-Analysis-Report.md): objective → your
analysis highlights → the rules you wrote → the validation screenshots → tuning notes → lessons
learned. Then **export it to PDF** (the same way you produced Project 2's report PDF) so it's a clean,
linkable artifact.

### Step F3 — Complete the coverage matrix
Make sure [`coverage-matrix.md`](coverage-matrix.md) has your headline number, e.g.
*"4 kill-chain stages · 4 Sigma→SPL · 2 YARA · 3/3 endpoint detections validated · 0 FP."*

### Step F4 — Fill the README and write your LinkedIn post
In [`README.md`](README.md), complete the **Results** and **What I learned** sections (3 honest
bullets — the spoof you caught, the macro you read, the detection that fired). Then draft a short
**LinkedIn** post: what the phish pretended to be, how you caught it, and the detection you shipped.
This is what turns a repo into a *portfolio*.

### Step F5 — (Optional bonus) demo the automation
Run the provided tool to show you can automate the triage:
```bash
python automation/phish_triage.py samples/sample-01.eml -o triage.md
```
Show that its verdict matches your manual analysis. It's a strong "I can also automate this" bullet.

✅ **Project done when:** every sample has an IOC report, the detection report is a PDF, the coverage
matrix has a headline metric, the README Results/What-I-learned are filled, and every ✅ in the matrix
has a screenshot behind it.

---

## Definition of done (the portfolio bar)
A reviewer opening your repo sees: **2–3 phishing emails** analyzed to real depth (headers + auth
alignment, attachment/URL analysis, enriched IOCs, a verdict), **3–4 phishing detections** in
Sigma→SPL + YARA that are **proven to fire** in the lab, and a **PDF report + coverage matrix** that
quantify it — all reproducible from this guide. (GoPhish, detonation, SOAR, and cloud KQL are visible
as clearly-marked optional stretch goals — a bonus, not a gap.)

## If you get stuck
- **Splunk shows no events in Phase E:** re-check Sysmon→Splunk (Step A4); confirm the macro actually ran (did you click *Enable Content*?).
- **olevba says "no VBA macros found":** the sample may be a link-phish with no macro — analyze its URL instead (Phase C1), or pick a different sample for the attachment type.
- **Not sure a URL is safe to enrich:** you only ever submit the URL/hash *string* to VirusTotal/URLScan — you never visit it. That's safe.
- **Overwhelmed:** do just **one** sample end-to-end (A→F) first. The second and third go 3× faster.

---

## One-page command reference
```bash
# Phase A
Get-FileHash -Algorithm SHA256 .\samples\sample-01.eml
# Phase B
whois <sender-domain>
# Phase C
olevba sample.docm ; oleid sample.docm
pdfid sample.pdf ; pdf-parser --search JavaScript sample.pdf
file sample.* ; Get-FileHash -Algorithm SHA256 sample.docm
# Phase D
sigma convert -t splunk detections/sigma/
yara detections/yara/malicious_office_macro.yar macro.vba
# Phase E
python3 -m http.server 8080                       # on the lab "server" host
# (open phish-test.docm on WIN11-01, Enable Content)
#   Splunk: EventCode=1 ParentImage=*winword.exe Image=*powershell.exe
# Phase F
python automation/phish_triage.py samples/sample-01.eml -o triage.md
```

Now go do **Phase A, Step 1**. 🎯
