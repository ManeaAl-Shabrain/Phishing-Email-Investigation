# Incident Response Playbook — Phishing

A repeatable response for a confirmed/suspected phishing report, structured on **NIST SP 800-61**
(Preparation → Detection & Analysis → Containment → Eradication → Recovery → Post-Incident) and
mapped to **MITRE D3FEND** defensive techniques. Each detection in this project links to the
response step it should trigger — detection and response are one loop, not two projects.

---

## 0. Preparation (standing)
- Phishing report button / shared mailbox; analysts trained on the [RUNBOOK](../RUNBOOK.md).
- The [triage tool](../automation/phish_triage.py) wired to auto-parse reported `.eml`.
- Blocklist/TI destinations ready (mail gateway, proxy/DNS, EDR custom IOCs).

## 1. Detection & Analysis
- **Intake:** user report or a fired detection (see mapping below).
- **Triage:** run `phish_triage.py` for a scored first pass, then the manual RUNBOOK phases B–D to
  confirm. Produce the [IOC report](../ioc-report.md). **Decide verdict + scope** (how many
  recipients? anyone clicked? anyone submitted creds / ran the attachment?).
- **Scope with the SIEM:** sweep for the IOCs across all hosts/users (SPL [2]/[3]/[4]; delivery
  via KQL `EmailEvents` if available) — who else got it, who clicked, who executed.

## 2. Containment (fast, reversible)
| Action | D3FEND | How |
|--------|--------|-----|
| Block sender + landing domains/URLs | Outbound Traffic Filtering | mail gateway rule + proxy/DNS sinkhole |
| Quarantine the message org-wide | Email Removal | soft-delete/purge from all mailboxes |
| Isolate any host that executed the payload | Host Isolation | EDR network-contain WIN11-01 |
| Disable/step-up any account that submitted creds | Credential Revocation | see Eradication |

## 3. Eradication
- **Reset harvested credentials** and **revoke active sessions / refresh tokens** (an attacker
  with a live token doesn't need the password). Re-issue MFA if phished via AiTM.
- **Remove** dropped payloads / persistence on affected hosts (scheduled tasks, run keys — reuse
  Project 2's persistence detections to hunt them).
- **Purge** all copies of the phish; confirm gateway/proxy blocks are effective.

## 4. Recovery
- Restore isolated hosts after they're clean; monitor the previously-affected accounts closely.
- Confirm mail flow/auth back to normal; verify no residual forwarding rules were added
  (attackers often set inbox rules — check and remove).

## 5. Post-Incident (lessons)
- Add the IOCs to threat intel / blocklists permanently; ship a **detection** for the TTP if one
  was missing (feed it back into [../detections/](../detections/)).
- **User awareness:** targeted note on the specific lure + a follow-up simulation.
- Update this playbook and record MTTD/MTTR for the case.

---

## Detection → response linkage

| Detection (this project) | Immediate response |
|--------------------------|--------------------|
| Delivery: inbound phish (KQL `EmailEvents`) | Quarantine org-wide; block sender/URL |
| Click: URL click-through / DNS to campaign host (KQL / SPL [2]) | Warn+scope the user; sinkhole the domain |
| Execution: Office→PowerShell (SPL [1]) | **Isolate host**; hunt persistence; begin eradication |
| Drop: payload written (SPL [3]) | Isolate host; capture the artifact for analysis |
| Harvest: anomalous sign-in (KQL SigninLogs) | Reset creds + revoke sessions immediately |

> **Golden rule:** if creds were submitted, assume compromise and **revoke sessions now** —
> containment speed beats forensic completeness in phishing.
