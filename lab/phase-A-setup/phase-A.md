# Phase A — Setup & Corpus

**Goal:** a safe VM to work in, a 2–3 sample corpus, tools proven. Save screenshots **here** via
`..\save-shot.ps1 -Phase A -Name <name>`.

| Step | Check | Result | Screenshot | Date |
|------|-------|:------:|------------|------|
| 1 | Analysis VM snapshot `Pre-Phish` taken | ✅ | `vm-snapshot.png` | 2026-07-21 |
| 2 | Corpus in `samples/` + `manifest.md` hashed (S1 logged; +2nd type optional) | ✅ | `corpus-manifest.png` | 2026-07-21 |
| 3 | oletools works (`olevba -h`) | ☐ | `tooling-olevba.png` | |
| 4 | pdfid works | ☐ | `tooling-pdfid.png` | |
| 5 | yara works (`yara --version`) | ☐ | `tooling-yara.png` | |
| 6 | Splunk sees Sysmon w/ clean fields | ☐ | `splunk-sysmon-fields.png` | |

**Notes** _(versions, anything fixed):_
-
