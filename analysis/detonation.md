# Dynamic Detonation (✦ optional stretch)

> **Optional.** The advanced core path uses **online sandboxes** (VirusTotal / URLScan / Any.Run)
> for behaviour and does IOC enrichment in **Phase C**. Only use this local-detonation sheet if you
> want the extra depth. Behavioral IOCs from an **isolated** VM, then revert the snapshot after.

## Detonation

**Environment:** analysis VM `_____`, snapshot `Pre-Detonation`, host-only. Capture with
Sysmon + Procmon + Wireshark. (Or: submitted hash/URL to Any.Run / Joe / CAPE — link the report.)

| Behavior | Observed (Sysmon EID) | Value |
|----------|-----------------------|-------|
| Child processes | EID 1 | |
| DNS queries | EID 22 | |
| Network connections | EID 3 | |
| Dropped files | EID 11 | |
| Persistence set | EID 13 / 12 | |

## Consolidated IOC set + enrichment

| # | Type | Indicator (defanged) | VT | URLScan | AbuseIPDB | WHOIS age | Verdict |
|---|------|----------------------|----|---------|-----------|-----------|---------|
| 1 | url | | /90 | | | | |
| 2 | domain | | | | | | |
| 3 | ip | | | | %score | | |
| 4 | attachment sha256 | | AV /70 | — | — | — | |

**Overall case verdict:** _malicious / suspicious / benign_ — one-line justification tying
auth failure + infra age + VT/URLScan verdicts together.

## Shareable IOC package (R3.4)
- Exported to: `iocs.json` / `iocs.csv` / MISP event `_____` / STIX 2.1 bundle `_____`.

**Evidence:** detonation captures → `../lab/phase-C-analysis/` (filed with the rest of the analysis).
