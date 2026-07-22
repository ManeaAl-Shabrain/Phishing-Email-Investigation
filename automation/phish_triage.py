#!/usr/bin/env python3
"""
phish_triage.py - automated first-pass triage for a phishing .eml

    .eml  ->  parse headers/body/attachments  ->  extract & DEFANG IOCs
          ->  (optional) enrich via VirusTotal / AbuseIPDB / URLScan
          ->  score  ->  write a Markdown + JSON triage report

Safety:
  * Never fetches or opens the phishing URLs. Enrichment is done via reputation
    APIs using the URL/hash/IP only. Runs fully offline if no API keys are set.
  * All indicators are DEFANGED in output (hxxp://, evil[.]com, 1.2.3[.]4).

Usage:
    cp .env.example .env      # add API keys (optional)
    python phish_triage.py ../samples/sample-01.eml -o report.md

Part of: Phishing Threat Analysis & Detection-Engineering Lab (Project 3).
Author : Manea Al-Shabrain
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

# Optional deps: requests (enrichment), dotenv (keys). Degrade gracefully.
try:
    import requests
except ImportError:
    requests = None
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

VT_KEY = os.getenv("VT_API_KEY", "")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
URLSCAN_KEY = os.getenv("URLSCAN_API_KEY", "")

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.IGNORECASE)


# --------------------------------------------------------------------------- #
#  Helpers
# --------------------------------------------------------------------------- #
def defang(value: str) -> str:
    """Render an indicator inert for safe display."""
    return (value.replace("http", "hxxp")
                 .replace("://", "[://]")
                 .replace(".", "[.]"))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class IOC:
    type: str          # url | domain | ip | email | attachment_sha256
    value: str         # real (refanged) value, used for enrichment
    context: str = ""
    verdict: str = "unknown"     # malicious | suspicious | benign | unknown
    source: str = ""             # what tool produced the verdict
    detail: str = ""

    def defanged(self) -> str:
        if self.type in ("url", "domain", "ip"):
            return defang(self.value)
        return self.value


@dataclass
class Case:
    sample: str
    parsed_at: str
    headers: dict = field(default_factory=dict)
    auth: dict = field(default_factory=dict)
    received_chain: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    iocs: list = field(default_factory=list)
    score: int = 0
    verdict: str = "unknown"
    reasons: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
#  Parsing
# --------------------------------------------------------------------------- #
def parse_eml(path: str) -> Case:
    with open(path, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    case = Case(sample=os.path.basename(path),
                parsed_at=datetime.now(timezone.utc).isoformat())

    hdr = case.headers
    for key in ("From", "Return-Path", "Reply-To", "To", "Subject", "Date", "Message-ID"):
        hdr[key] = str(msg.get(key, "")).strip()

    # Authentication-Results -> spf/dkim/dmarc
    authres = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mech}=(\w+)", authres, re.IGNORECASE)
        case.auth[mech] = m.group(1).lower() if m else "none"

    # Received chain (bottom-up = earliest first)
    case.received_chain = [str(r).replace("\n", " ").strip()
                           for r in reversed(msg.get_all("Received", []))]

    # Alignment check: does From domain match Return-Path domain?
    from_dom = domain_of(parseaddr(hdr["From"])[1])
    rp_dom = domain_of(parseaddr(hdr["Return-Path"])[1])
    case.auth["from_domain"] = from_dom
    case.auth["returnpath_domain"] = rp_dom
    case.auth["aligned"] = bool(from_dom and rp_dom and from_dom == rp_dom)

    # Body text/html -> URLs
    body_parts = []
    for part in msg.walk():
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        if disp == "attachment" or part.get_filename():
            payload = part.get_payload(decode=True) or b""
            case.attachments.append({
                "filename": part.get_filename() or "(unnamed)",
                "content_type": ctype,
                "size": len(payload),
                "sha256": sha256(payload) if payload else "",
            })
        elif ctype in ("text/plain", "text/html"):
            try:
                body_parts.append(part.get_content())
            except Exception:
                pass

    body = "\n".join(body_parts)
    add_iocs_from_text(case, body)
    add_iocs_from_headers(case)
    for att in case.attachments:
        if att["sha256"]:
            case.iocs.append(IOC(type="attachment_sha256", value=att["sha256"],
                                 context=f"attachment {att['filename']}"))
    return case


def domain_of(addr: str) -> str:
    return addr.split("@")[-1].lower().strip(">") if "@" in addr else ""


def add_iocs_from_text(case: Case, body: str) -> None:
    seen = set()
    for url in URL_RE.findall(body):
        url = url.rstrip(".,);>\"'")
        if url in seen:
            continue
        seen.add(url)
        case.iocs.append(IOC(type="url", value=url, context="email body"))
        host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        if host and host not in seen:
            seen.add(host)
            host_type = "ip" if IPV4_RE.fullmatch(host) else "domain"
            case.iocs.append(IOC(type=host_type, value=host, context="from body URL"))


def add_iocs_from_headers(case: Case) -> None:
    # originating IP = first public IP in the earliest Received hop
    for hop in case.received_chain:
        for ip in IPV4_RE.findall(hop):
            if not ip.startswith(("10.", "192.168.", "127.")):
                case.iocs.append(IOC(type="ip", value=ip, context="originating Received hop"))
                return
    sender = parseaddr(case.headers.get("From", ""))[1]
    if sender:
        case.iocs.append(IOC(type="email", value=sender, context="From header"))


# --------------------------------------------------------------------------- #
#  Enrichment (optional, API-key gated)
# --------------------------------------------------------------------------- #
def enrich(case: Case) -> None:
    if requests is None:
        case.reasons.append("enrichment skipped: `requests` not installed")
        return
    for ioc in case.iocs:
        try:
            if ioc.type in ("url", "domain") and VT_KEY:
                vt_lookup(ioc)
            elif ioc.type == "ip" and ABUSEIPDB_KEY:
                abuseipdb_lookup(ioc)
            elif ioc.type == "attachment_sha256" and VT_KEY:
                vt_hash_lookup(ioc)
        except Exception as exc:  # never let one API error kill the run
            ioc.detail = f"enrichment error: {exc}"


def vt_lookup(ioc: IOC) -> None:
    import base64
    ident = ioc.value if ioc.type == "domain" else base64.urlsafe_b64encode(
        ioc.value.encode()).decode().strip("=")
    kind = "domains" if ioc.type == "domain" else "urls"
    r = requests.get(f"https://www.virustotal.com/api/v3/{kind}/{ident}",
                     headers={"x-apikey": VT_KEY}, timeout=20)
    if r.status_code == 200:
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        mal = stats.get("malicious", 0) + stats.get("suspicious", 0)
        ioc.source = "VirusTotal"
        ioc.detail = f"{mal} engines flagged"
        ioc.verdict = "malicious" if mal >= 3 else "suspicious" if mal else "benign"


def vt_hash_lookup(ioc: IOC) -> None:
    r = requests.get(f"https://www.virustotal.com/api/v3/files/{ioc.value}",
                     headers={"x-apikey": VT_KEY}, timeout=20)
    if r.status_code == 200:
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        mal = stats.get("malicious", 0)
        ioc.source, ioc.detail = "VirusTotal", f"{mal} AV detections"
        ioc.verdict = "malicious" if mal >= 3 else "suspicious" if mal else "benign"


def abuseipdb_lookup(ioc: IOC) -> None:
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                     params={"ipAddress": ioc.value, "maxAgeInDays": 90}, timeout=20)
    if r.status_code == 200:
        score = r.json()["data"]["abuseConfidenceScore"]
        ioc.source, ioc.detail = "AbuseIPDB", f"abuse score {score}%"
        ioc.verdict = "malicious" if score >= 50 else "suspicious" if score >= 15 else "benign"


# --------------------------------------------------------------------------- #
#  Scoring
# --------------------------------------------------------------------------- #
def score_case(case: Case) -> None:
    score, reasons = 0, []
    if case.auth.get("dmarc") == "fail":
        score += 30; reasons.append("DMARC failed")
    if case.auth.get("spf") == "fail":
        score += 15; reasons.append("SPF failed")
    if not case.auth.get("aligned", True):
        score += 20; reasons.append("From/Return-Path domain mismatch (unaligned)")
    mal = sum(1 for i in case.iocs if i.verdict == "malicious")
    susp = sum(1 for i in case.iocs if i.verdict == "suspicious")
    score += mal * 25 + susp * 10
    if mal:
        reasons.append(f"{mal} IOC(s) flagged malicious by threat intel")
    if any(a["content_type"] in ("application/x-msdownload",) or
           a["filename"].lower().endswith((".docm", ".xlsm", ".iso", ".lnk", ".hta", ".js"))
           for a in case.attachments):
        score += 20; reasons.append("high-risk attachment type present")
    case.score = min(score, 100)
    case.reasons.extend(reasons)
    case.verdict = ("malicious" if case.score >= 60 else
                    "suspicious" if case.score >= 30 else "likely benign")


# --------------------------------------------------------------------------- #
#  Reporting
# --------------------------------------------------------------------------- #
def to_markdown(case: Case) -> str:
    a = case.auth
    lines = [
        f"# Phishing Triage Report — `{case.sample}`",
        f"_Generated {case.parsed_at} by phish_triage.py_\n",
        f"## Verdict: **{case.verdict.upper()}**  (score {case.score}/100)",
        "**Why:** " + ("; ".join(case.reasons) if case.reasons else "no strong signals") + "\n",
        "## Email metadata",
        f"- **From:** {case.headers.get('From','')}",
        f"- **Return-Path:** {case.headers.get('Return-Path','')}",
        f"- **Reply-To:** {case.headers.get('Reply-To','')}",
        f"- **Subject:** {case.headers.get('Subject','')}",
        f"- **Date:** {case.headers.get('Date','')}\n",
        "## Authentication",
        f"- SPF: `{a.get('spf')}` · DKIM: `{a.get('dkim')}` · DMARC: `{a.get('dmarc')}`",
        f"- From domain `{a.get('from_domain')}` vs Return-Path `{a.get('returnpath_domain')}` "
        f"→ **{'aligned' if a.get('aligned') else 'NOT aligned'}**\n",
        "## Indicators of Compromise (defanged)",
        "| Type | Indicator | Verdict | Source | Detail |",
        "|------|-----------|---------|--------|--------|",
    ]
    for i in case.iocs:
        lines.append(f"| {i.type} | `{i.defanged()}` | {i.verdict} | {i.source} | {i.detail} |")
    if case.attachments:
        lines += ["\n## Attachments", "| File | Type | Size | SHA-256 |", "|------|------|------|---------|"]
        for att in case.attachments:
            lines.append(f"| {att['filename']} | {att['content_type']} | {att['size']} | `{att['sha256']}` |")
    lines += ["\n## Originating path (Received, earliest first)"]
    lines += [f"{n+1}. {hop[:160]}" for n, hop in enumerate(case.received_chain)]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Automated phishing .eml triage")
    ap.add_argument("eml", help="path to the .eml file")
    ap.add_argument("-o", "--out", help="write Markdown report here (else stdout)")
    ap.add_argument("--json", help="also write the raw case as JSON here")
    ap.add_argument("--no-enrich", action="store_true", help="skip API enrichment")
    args = ap.parse_args()

    if not os.path.isfile(args.eml):
        print(f"[!] no such file: {args.eml}", file=sys.stderr)
        return 2

    case = parse_eml(args.eml)
    if not args.no_enrich:
        enrich(case)
    score_case(case)

    report = to_markdown(case)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"[+] report -> {args.out}  (verdict: {case.verdict}, score {case.score})")
    else:
        print(report)

    if args.json:
        payload = asdict(case)
        payload["iocs"] = [asdict(i) for i in case.iocs]
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
