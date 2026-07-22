# Attachment Analysis (Phase C — static, no detonation)

One block per attachment. **Never open / enable / mount on the host.** See
[../RUNBOOK.md](../RUNBOOK.md) Phase C for the exact commands.

## Attachment: `<filename>`

| Field | Value |
|-------|-------|
| Filename (as delivered) | |
| True type (magic bytes, `file`) | |
| Size | |
| SHA-256 | |
| Delivery method | direct / inside ISO / ZIP / HTML-smuggled |

### Office (olevba / oleid / rtfobj)
| Check | Finding |
|-------|---------|
| Auto-exec (`AutoOpen`/`Document_Open`/`Workbook_Open`) | |
| Suspicious calls (`Shell`, `WScript`, `powershell`, `URLDownloadToFile`, `MSXML2.XMLHTTP`) | |
| Deobfuscated payload / URL | |
| olevba risk summary | |

### PDF (pdfid / pdf-parser)
| Marker | Present? | Detail |
|--------|:--------:|--------|
| `/OpenAction` · `/AA` | | auto-run |
| `/JS` · `/JavaScript` | | |
| `/Launch` | | |
| `/URI` | | link-out |
| `/EmbeddedFile` | | |

### HTML smuggling
- base64 blob present? `new Blob(` / `msSaveOrOpenBlob` / `download=` auto-trigger? reconstructed file type?

### Container / LNK / QR
- ISO/ZIP contents (`7z l`, no mount): `_____`
- LNK target + args (`exiftool`): `_____` (often `powershell -enc ...`)
- QR decoded URL (`zbarimg`, static): `hxxp[://]...`

### YARA
```bash
olevba --decode <file> > macro.vba
yara ../detections/yara/malicious_office_macro.yar macro.vba
yara ../detections/yara/phishing_html.yar <file>.html
```
**Result:** matched rule(s) `_____`; benign control did NOT match ✅.

**Evidence:** tool outputs + YARA hits → `../lab/phase-C-analysis/`.
