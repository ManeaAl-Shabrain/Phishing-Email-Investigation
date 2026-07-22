# Corpus Manifest

Provenance + integrity for every sample. Hash with `Get-FileHash -Algorithm SHA256 file.eml`.

| ID | File | Type | Source | Date received | SHA-256 | Notes |
|----|------|------|--------|---------------|---------|-------|
| S1 | `sample-01.eml` | Link-based lure — "IBM Training & Career Credits" → Google Form | Own UDST student mailbox | 2026-07-17 | `FD5655E0CCDC3DDCC3F686560FBF0BB1E9C14FF41DF7114F5EBF6FD92D957372` | From `deepthi@knowledgechakra[.]com`; **SPF/DKIM/DMARC all PASS + aligned → genuinely sent by that domain, NOT spoofed.** CTA = `forms[.]gle` (Google Form). Verdict **pending** Phase C (sender reputation + form contents). Teaching point: authenticated ≠ trusted. |
| S2 | `sample-02-testmaldoc.docm` | Malicious attachment — **macro dropper** (controlled lab test doc, Route B) | Lab-created (models a macro-dropper) | 2026-07-21 | `972F6CD81CE6DBF178963AB5F8B3AF4F6052B4639F872D19F792A537E5A0A51C` | Benign: macro only contacts lab web server. `olevba` flagged AutoOpen/Shell/powershell + IOCs (Phase C ✅). Validates Office→PowerShell detection in Phase E. |
| S3 | `sample-03.eml` | **Spoofed credential-phish** (link) — **auth FAILS** | Synthetic training sample (`.example` / reserved IPs) | 2026-07-21 | `59FCFB0E13BC4C1E0ED91A40206D9C7CE1A8495EA003DD9AB010137D40588942` | The **contrast to S1**: SPF=fail, DKIM=none, DMARC=fail; From/Return-Path mismatch; fake IT "verify your account" link. |

> Keep this list curated; it's the index the IOC reports and detections trace back to.
