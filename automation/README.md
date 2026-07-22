# automation/ — SOAR phishing triage tool

`phish_triage.py` reproduces the manual Phase B–D triage automatically: it parses a phishing
`.eml`, extracts and **defangs** every IOC, optionally enriches via threat-intel APIs, **scores**
the message, and writes a Markdown/JSON report. It's the "analyst-in-a-script" that a SOAR
platform (Shuffle/n8n/Cortex) would call.

## Run

```bash
python phish_triage.py ../samples/sample-01.eml            # print report to stdout
python phish_triage.py ../samples/sample-01.eml -o out.md  # write Markdown
python phish_triage.py ../samples/sample-01.eml --json case.json --no-enrich
```

Optional enrichment (VirusTotal / AbuseIPDB / URLScan):

```bash
pip install -r requirements.txt
cp .env.example .env      # add your API keys
python phish_triage.py ../samples/sample-01.eml -o out.md
```

## What it does

| Stage | Detail |
|-------|--------|
| Parse | headers, `Authentication-Results` (SPF/DKIM/DMARC), Received chain, body URLs, attachments (SHA-256) |
| Align | compares `From` vs `Return-Path` domain (catches "SPF=pass but spoofed") |
| Extract | URLs, domains, IPs, sender, attachment hashes — all **defanged** in output |
| Enrich | VT (URLs/domains/hashes), AbuseIPDB (IPs) — **key-gated, degrades gracefully** |
| Score | weighted: DMARC/SPF fail, unaligned sender, malicious IOCs, risky attachment types → 0–100 verdict |
| Report | Markdown (human) + JSON (machine / SIEM ingest) |

## Safety

- **Never fetches or opens** the phishing URLs — reputation lookups use the URL/hash/IP string only.
- Runs **fully offline** (parse + score) if no keys or `requests` are installed.
- All indicators are **defanged** in every output.

## Extend (stretch)

- Add URLScan submit+result, Cisco Talos, and `emailrep.io` sender reputation.
- Emit the JSON to a Splunk HEC endpoint so triage verdicts land in the SIEM.
- Wrap as a Shuffle/n8n node for a fully visual SOAR playbook (see [../response/playbook.md](../response/playbook.md)).
