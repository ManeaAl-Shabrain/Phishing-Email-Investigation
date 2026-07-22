# Consolidated IOC Set — Phishing Corpus (S1–S3)

All indicators **defanged**. Extracted during Phases B–C; these feed the detection rules in this
folder and the Splunk sweep in Phase D. `.example` domains and reserved IPs belong to the synthetic
training sample (S3) and the lab test doc (S2).

## Network / email indicators
| IOC (defanged) | Type | Sample | Verdict | Notes |
|----------------|------|:------:|---------|-------|
| `knowledgechakra[.]com` | domain | S1 | 🔴 malicious | Scam sender domain; VT 0/91 (clean *reputation*, not clean *intent*) |
| `deepthi@knowledgechakra[.]com` | sender | S1 | 🔴 malicious | Authenticated (SPF/DKIM/DMARC pass) |
| `forms[.]gle/WVXNvzbGcicptQi6A` | url | S1 | 🔴 malicious | Google Form data-harvest ("Powered by Corizo") |
| `it-servicedesk[.]example` | domain | S3 | 🔴 malicious* | Spoofed `From` domain |
| `sso-account-security[.]example` | domain | S3 | 🔴 malicious* | Return-Path / Reply-To (attacker) |
| `hxxp://it-servicedesk-verify[.]example/sso/login` | url | S3 | 🔴 malicious* | Fake credential page |
| `203.0.113.66` | ip | S3 | 🔴 malicious* | Origin hop (reserved doc range) |
| `hxxp://192.168.10.30:8080/update[.]ps1` | url | S2 | 🧪 lab C2 | Macro's `Invoke-WebRequest` target |
| `192.168.10.30` | ip | S2 | 🧪 lab C2 | Macro callback host (Phase E validation) |
| `update.ps1` | filename | S2 | 🧪 payload | Dropped by the macro |

<sub>* synthetic training indicator · 🧪 lab-controlled (used to validate detections in Phase E)</sub>

## Host / behavioural indicators (from S2's macro)
- **`winword.exe` → `powershell.exe`** — Office spawns a script host (**T1204.002**). *Primary in-lab detection.*
- Command line: `powershell.exe -NoProfile -WindowStyle Hidden Invoke-WebRequest … -OutFile %TEMP%\u.log`
- File dropped to `%TEMP%` (**T1105**).
- S2 document SHA-256: `972F6CD81CE6DBF178963AB5F8B3AF4F6052B4639F872D19F792A537E5A0A51C`

## How these map to the detections
| Detection (this folder) | Fires on | Validated where |
|-------------------------|----------|-----------------|
| `phish_office_spawns_script_host` / SPL [1] | S2 macro → PowerShell | 🧪 Phase E (run S2) |
| `phish_callout_to_campaign_domain` / SPL [2b] | connection to `192.168.10.30` | 🧪 Phase E (run S2) |
| `phish_payload_written_by_office_or_browser` / SPL [3] | payload dropped to `%TEMP%` | 🧪 Phase E (run S2) |
| DNS/proxy IOC sweep (SPL [2]) | S1/S3 domains + URLs | 🌐 prod hunt (0 hits = no exposure in lab) |
