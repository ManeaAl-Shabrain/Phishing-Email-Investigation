# Phase D — Detection Engineering

**Goal:** 3–4 phishing detections for the endpoint stages, in Sigma → SPL, + 1–2 YARA. Rules live in
[../../detections/](../../detections/). Screenshots here.

| Step | Check | Result | Screenshot | Date |
|------|-------|:------:|------------|------|
| 1 | Sigma rules authored + populated with corpus IOCs (Office→PS, IOC-callout, payload-drop) | ✅ | — | 2026-07-22 |
| 2 | Converted to SPL (`detections/spl/detections.spl`, IOC-populated) | ✅ | — | 2026-07-22 |
| 3 | Consolidated IOC list built | ✅ `detections/iocs-corpus.md` | — | 2026-07-22 |
| 4 | **IOC sweep** run in Splunk → **0 exposure** (post-phish hunt) | ✅ | `ioc-sweep-no-exposure.png` | 2026-07-22 |
| 5 | Behavioural rules ([1] Office→PS, [2b] callback, [3] drop) | ⏳ validate in **Phase E** | — | |
| 6 | YARA (macro/HTML) test match vs benign | ☐ optional | `yara-validated.png` | |

> ✦ Stretch: the Defender-for-O365 KQL delivery rules in `detections/kql/` (needs an M365 tenant).

**Notes:**
- IOC sweep (SPL [2]) over all Sysmon DNS (EID 22) returned **0 events** → no other host in the estate contacted the campaign domains. Valid "no lateral exposure" finding, filed as `ioc-sweep-no-exposure.png`.
- Next: Phase E generates the endpoint telemetry (open S2's macro) to prove rules [1]/[2b]/[3] fire.
