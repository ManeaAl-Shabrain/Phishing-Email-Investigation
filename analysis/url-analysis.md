# URL Analysis (Phase C)

Extract every link, map redirects, deobfuscate — **without visiting from the host**. All URLs
**defanged**. See [../RUNBOOK.md](../RUNBOOK.md) Phase C.

## Sample: `sample-01.eml`

### Extracted URLs (defanged)
| # | Display text | Real target (defanged) | Trick | Final landing (URLScan) |
|---|--------------|------------------------|-------|-------------------------|
| 1 | "Restore my account" | `hxxp[://]...` | shortener / punycode / `@` / raw-IP / display≠target | |

### Redirect chain (map via URLScan — don't curl from host)
```
hxxp[://]shortener[.]xx/abc  →  hxxp[://]redirector[.]yy  →  hxxp[://]kit[.]zz/login[.]php
```

### Obfuscation / deobfuscation (CyberChef)
| Encoded blob (trimmed) | CyberChef recipe | Decoded |
|------------------------|------------------|---------|
| | Magic / From Base64 / URL Decode / From Charcode | |

### Lookalike / homoglyph check
- Domain: `_____` vs legit `_____` — punycode `xn--...`? typo-squat? (note the exact substitution.)

**Evidence:** URLScan result + CyberChef screenshot → `../lab/phase-C-analysis/`.
