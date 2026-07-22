# validation/ — Closed-loop validation with GoPhish (✦ optional stretch)

> **This is an OPTIONAL stretch goal.** The advanced **core** validation is the lightweight method
> in [../RUNBOOK.md](../RUNBOOK.md) **Phase E** — you generate the click + macro-execution telemetry
> on WIN11-01 by hand and confirm Splunk catches it, with **no GoPhish or mail server needed**. Do
> the GoPhish version below only if you want the bigger, more impressive end-to-end story for a v2.

Instead of hand-generating the telemetry, you deliver a **real, controlled phishing email** into the
lab and prove each detection fires — the phishing analogue of Project 2's Atomic Red Team loop.

> ⚠️ **Lab only.** GoPhish sends genuine phishing emails. Run it **exclusively** inside the
> isolated host-only lab, targeting a **mailbox you own** on WIN11-01. Never target a real
> person, a real inbox, or anything outside the lab. Snapshot WIN11-01 first (`Pre-Phish`).

## Topology

```
[ KALI-01 192.168.10.30 ]                 [ WIN11-01 192.168.10.20 ]
  GoPhish server + landing page   --mail-->  victim mailbox + browser + Office
  (admin UI :3333, phish :80/443)            Sysmon -> Splunk UF -> DC01 (SIEM)
                                                                       |
                                              detections in ../detections/spl fire here
```

## Setup (once)

1. **Install GoPhish** on KALI-01: download the release, `unzip`, `./gophish`. Admin UI at
   `https://127.0.0.1:3333` (creds printed on first run).
2. **Sending Profile** → point at the lab's mail path (a local mail server such as a small
   Postfix/Mailcow VM, or GoPhish's SMTP to that server). No external mail ever.
3. **Landing Page** → *Import Site* a login page (e.g. a generic webmail/O365 clone), enable
   **Capture Submitted Data** + **Capture Passwords** (test creds only), set a redirect.
4. **Email Template** → the lure. Insert the tracking link `{{.URL}}`. Optional: attach a
   **benign macro doc** whose VBA does nothing but `Shell "powershell.exe -NoProfile -Command Write-Host phish-test"`
   — this generates the Office→PowerShell telemetry **without any real malware**.
5. **Users & Groups** → the single lab victim (your WIN11-01 mailbox).
6. **Campaign** → tie profile + page + template + group; **Launch**.

## Drive the attack (on WIN11-01, as the victim)

1. Open the phishing email in the victim mailbox.
2. **Click** the link → browser resolves/loads the GoPhish landing page on 192.168.10.30.
3. **Submit** test credentials on the landing page (GoPhish captures them).
4. If using the attachment: **open it and Enable Content** → macro launches `powershell.exe`.

## Prove the detections fired (in Splunk on DC01)

Run each search from [`../detections/spl/detections.spl`](../detections/spl/detections.spl) and
screenshot the hit into `../lab/phase-E-validation/`:

| # | Kill-chain stage | GoPhish action that triggers it | SPL | Expect | Screenshot |
|---|------------------|--------------------------------|:---:|--------|-----------|
| 1 | **Click / C2** | click the link | [2] DNS EID 22 / [2b] EID 3 to `192.168.10.30` | ≥1 event to GoPhish host | `click-detected.png` |
| 2 | **Execution** | Enable Content on the doc | [1] Office→powershell EID 1 | `winword.exe`→`powershell.exe` | `macro-exec-detected.png` |
| 3 | **Drop** | payload written (if used) | [3] EID 11 in Temp/Downloads | dropped file event | `payload-drop-detected.png` |
| 4 | **Correlation** | click **then** exec | [4] transaction click→exec ≤5m | 1 correlated row | `correlated-phish-success.png` |
| 5 | **Harvest reuse** | logon from Kali w/ captured creds | [5] 4624/4625 from .30 | logon events | `cred-reuse-detected.png` |

## Record

- Flip the matching rows in [`../coverage-matrix.md`](../coverage-matrix.md) to ✅.
- Note **MTTD** = time from campaign **Launch** to the first detection hit.
- GoPhish's own dashboard (sent / opened / clicked / submitted) is a second evidence source —
  screenshot it too; it demonstrates the *attacker's* view alongside the *defender's* detections.
- **Revert** WIN11-01 to `Pre-Phish` when done.
