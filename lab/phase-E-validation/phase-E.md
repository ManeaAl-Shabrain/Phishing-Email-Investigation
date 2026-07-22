# Phase E — Validation (prove the detections fire)

**Goal:** generate the click + macro-execution telemetry on WIN11-01 and confirm Splunk catches it
— the closed loop, lightweight (no GoPhish). See [../../RUNBOOK.md](../../RUNBOOK.md) Phase E. Screenshots here.

| Step | Telemetry generated | SPL | Result | Screenshot | Date |
|------|---------------------|:---:|:------:|------------|------|
| 0 | Open S2 macro (RTP **on**) | — | 🛡️ **PREVENTED** — Defender AMSI flagged "Malicious Macros Detected", Word closed before the macro ran | `S2-macro-prevented-by-defender.png` | 2026-07-22 |
| 1 | Re-open S2 macro (RTP **off**, isolated VM) → `powershell.exe` | [1] | ✅ **FIRED — 15 events** `WINWORD.EXE → powershell.exe` w/ the `Invoke-WebRequest …/update.ps1` cmdline | `macro-exec-detected.png` | 2026-07-22 |
| 2 | Callback to 192.168.10.30 | [2b] | ✅ **FIRED — 15 events** `powershell.exe → 192.168.10.30:8080` | `callback-detected.png` | 2026-07-22 |
| 3 | Kali listener confirms callback source | — | ✅ requests now from **192.168.10.20** (WIN11-01, post-IP-fix) | `kali-callback-from-win11.png` | 2026-07-22 |

### Troubleshooting that made it fire (the real detection-engineering story)
Between step 0 and step 1, detection [1] returned **0** even though the macro ran and Kali logged the
callback. Root-caused through the data, not guesswork:
1. `EventCode=1 | stats count by host` → only WIN11-01 has Sysmon (10,878 events).
2. `… CommandLine="*update.ps1*"` → 0 → the event wasn't reaching Splunk.
3. `… | table _time host Image … | head 10` → **newest event was 2026-07-18** (Project 2) → nothing forwarding.
4. `ipconfig`: WIN11-01 held **both `.10` and `.20`**; DC01 `ipconfig /all` showed `192.168.10.10 (Duplicate)` + APIPA → **IP conflict**: the UF was shipping to WIN11 itself, not DC01.
5. **Fix:** removed the stray `.10` from WIN11-01 (`Remove-NetIPAddress`), recovered clean `.10` on DC01, `Stop/Start-Service SplunkForwarder`. Pipeline restored → detections fired.

**Lesson:** a detection that "doesn't fire" is often a **telemetry pipeline** problem, not a rule problem —
verify the data is arriving before doubting the logic. (Same theme as Project 2's telemetry-gap findings.)

**Finding — prevention vs detection (mirrors Project 2's LSASS/ASR case):** On first open, Defender's
**AMSI** scanned the VBA at runtime, matched the malicious pattern (`AutoOpen`+`WScript.Shell`+`powershell`+download),
and **blocked execution** — a defense-in-depth WIN. But prevention **erased the telemetry** the
detection relies on: no `powershell.exe` spawned, so rule [1] had nothing to catch. To *validate the
detection layer*, real-time protection is temporarily disabled in the isolated snapshotted VM so the
macro executes and `winword→powershell` is generated. Both outcomes are documented.

Flip matching rows in [../../coverage-matrix.md](../../coverage-matrix.md) to ✅. Revert the snapshot.

> ✦ Stretch: replace steps 1–2 with a real **GoPhish** campaign — see [../../validation/README.md](../../validation/README.md).

**Notes:**
-
