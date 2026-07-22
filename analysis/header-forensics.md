# Header & Authentication Forensics (Phase B)

One block per sample. Goal: the true origin + an **alignment**-aware auth verdict. See
[../RUNBOOK.md](../RUNBOOK.md) Phase B.

## Sample: `sample-01.eml`

### Received chain (bottom-up = earliest first)
| Hop | From (host / IP) | By | Timestamp | Notes |
|-----|------------------|----|-----------|-------|
| 1 (origin) | | | | true originating server/IP |
| 2 | | | | |

**Originating IP:** `_____` → carry to enrichment (Phase D).

### Sender identity
| Header | Value | Flag |
|--------|-------|------|
| From (display + addr) | | display-name spoof? |
| Return-Path | | ≠ From? |
| Reply-To | | redirect to attacker? |
| Message-ID domain | | matches sending domain? |

### SPF / DKIM / DMARC — with alignment (the expert bit)
| Mechanism | Result | Authenticated domain | Aligns with `From:`? |
|-----------|--------|----------------------|----------------------|
| SPF | pass/fail/softfail/none | (Return-Path domain) | |
| DKIM | pass/fail/none | (`d=` domain) | |
| DMARC | pass/fail/none | — | |

**Verdict:** _e.g. "SPF=pass on the attacker's own domain, but DMARC=fail because the visible
From (brand.com) is unaligned → spoofed sender confirmed."_ Paste the raw `Authentication-Results:` header as evidence.

### Sender infrastructure
| Item | Value | Red flag? |
|------|-------|-----------|
| Sending domain WHOIS reg date | | days-old = 🚩 |
| Landing domain WHOIS reg date | | |
| ASN / hosting provider | | bulletproof/VPS? |
| Passive DNS notes | | |

**Evidence:** analyzer screenshot + this table → `../lab/phase-B-headers/`.
