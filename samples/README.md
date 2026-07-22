# samples/ — the phishing corpus

The raw phishing emails under analysis. Aim for **≥ 3 types** (credential-harvest link,
malicious attachment, BEC/payment-fraud) + a stretch 4th (quishing / OAuth consent).

> ⚠️ **Every file here is live malware.** Keep them as `.eml` text — never double-click into a
> mail client where links/images load. Handle per [../RUNBOOK.md](../RUNBOOK.md). `.eml`/payload
> files are **git-ignored** by default (see `../.gitignore`) so you don't publish live samples;
> commit the analysis and defanged IOCs instead, not the raw malware.

## How to get a raw `.eml`
- **Gmail:** open → ⋮ → **Show original** → **Download Original**.
- **Outlook desktop:** drag to a folder, or **File → Save As → .eml**.
- **Outlook web:** ⋯ → **View** → **View message source** → save as `.eml`.

## Sourcing the corpus
- **Your own Spam/Junk** = the strongest, most authentic story. Prefer it.
- **Public corpora** for type variety (e.g. the *phishing-pot* collection of `.eml` files) — cite the source in the manifest.

Record every sample in [`manifest.md`](manifest.md).
