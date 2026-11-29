# Phishing Triage Automation

A SOAR-style triage tool for the most common job in a SOC: **a user reports a suspicious email**.

Give it the `.eml` (or a pasted list of IOCs) and it will:

1. **Extract** the sender, auth results, Reply-To/Return-Path, URLs (unwrapping Microsoft Safe Links and Proofpoint), public relay IPs, and attachment hashes.
2. **Enrich** them with **VirusTotal**, **AbuseIPDB** and **URLhaus**, with caching, free-tier rate limiting and errors that never crash the run.
3. **Score** with an explainable model where every point comes with its evidence.
4. **Write the ticket**: verdict, evidence table, defanged IOCs, threat-intel results, MITRE ATT&CK, and response steps, as Markdown for the ticket or JSON for a SIEM/SOAR.

[![ci](https://github.com/Khanu123/phishing-triage-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/Khanu123/phishing-triage-automation/actions/workflows/ci.yml)

It builds on my [phishing-email-analyzer](https://github.com/Khanu123/phishing-email-analyzer), which checks a single email. This project adds threat-intel enrichment and the analyst workflow around it.

## Example tickets

| Sample | What it is | Verdict |
|---|---|---|
| [`credential-phish.eml`](samples/credential-phish.eml) | Fake "Microsoft 365 unusual sign-in" from `rnicrosoft-secure-login.top`, link hidden behind Safe Links | [🔴 Malicious 100](docs/example-tickets/credential-phish.md) |
| [`invoice-attachment.eml`](samples/invoice-attachment.eml) | Invoice fraud from lookalike `acme-1ogistics.co.uk` with `INV-4471.pdf.html` (HTML smuggling) and "our bank details have changed" | [🔴 Malicious 100](docs/example-tickets/invoice-attachment.md) |
| [`internal-benign.eml`](samples/internal-benign.eml) | Real HR email saying "Action required" — the false-positive check | [🟢 Likely benign 0](docs/example-tickets/internal-benign.md) |

An excerpt from the invoice ticket:

| Points | Evidence |
|---:|---|
| +40 | VirusTotal: hash 27fe95ed… is malicious (9/62 engines; label trojan.htmlsmuggling/phish) |
| +30 | Sender domain acme-1ogistics.co.uk imitates acme-logistics.co.uk |
| +25 | Attachment 'INV-4471.pdf.html' uses a double extension to hide its real type |
| +15 | Payment-diversion (BEC) wording: "bank details have changed" |
| +15 | acme-1ogistics.co.uk was registered only 5 days before the email was sent |
| +0 | SPF, DKIM and DMARC pass, but acme-1ogistics.co.uk is a lookalike the attacker controls, so no credit given |

## Run it

```bash
pip install -e ".[dev]"

# Demo with recorded API responses (no keys needed)
python -m triage email samples/credential-phish.eml --fixtures tests/fixtures/responses.json

# Real lookups
export VT_API_KEY=...          # https://www.virustotal.com/gui/join-us   (free: 4/min, 500/day)
export ABUSEIPDB_API_KEY=...   # https://www.abuseipdb.com/register      (free: 1,000/day)
export URLHAUS_AUTH_KEY=...    # https://auth.abuse.ch/                  (free)
python -m triage email reported.eml --protect yourcompany.co.uk --md ticket.md --json ticket.json

# A pasted list of IOCs (defanged is fine: hxxps, [.], [at])
python -m triage iocs iocs.txt

pytest -v   # 27 tests, fully offline
```

`--protect` adds your own domain, so lookalikes of *your* company are caught as well as the built-in brands (Microsoft, PayPal, HMRC, Royal Mail, DHL, banks…).

## Design decisions

- **Explainable over clever.** A SOC analyst has to defend a verdict. Every point in the score has a sentence of evidence, so a reviewer can disagree with a specific line rather than with a black box.
- **Passing SPF/DKIM/DMARC isn't trust.** All-pass earns −15, *unless* the sender is a lookalike domain. Attackers set up authentication on their own domains, so it then earns 0 and the ticket explains why.
- **Lookalike detection** normalises homoglyphs (`rn→m`, `0→o`, `1→l`…), allows one typo, and catches brand names inside other domains (`hmrc-refund.co.uk`). A known-good list stops Microsoft's own `microsoftonline.com` and `office365.com` being flagged.
- **Don't leak internal data.** Private, loopback and link-local relay IPs (your own Exchange hops) are never sent to third-party services.
- **Quota-aware.** Lookups are cached for 24 hours, VirusTotal is spaced to 4 a minute, and each indicator type is capped at 10, so one link-stuffed email can't use up a day's quota.
- **Fails soft.** Missing key → "skipped"; HTTP 429 → "rate limited"; timeout → "error". The triage still finishes and the ticket says what wasn't checked.
- **Safe output.** Every IOC in the ticket is defanged (`hxxps://evil[.]top`), so nobody clicks it from the ticket.

## Testing

Tests run **offline**. API calls are replayed from [`tests/fixtures/responses.json`](tests/fixtures/responses.json) by a small fixture session, so CI never needs keys or network. They cover extraction (Safe Links and Proofpoint unwrapping, link text vs real target, attachments, IOC refanging), 9 lookalike cases including real Microsoft domains that must *not* match, all three end-to-end verdicts, provider error handling, cache reuse and rate-limit spacing.

## Honest scope

- The sample emails and every indicator in them are **fictional**. IPs are from documentation ranges (203.0.113.0/24, 198.51.100.0/24), and the attachment is a harmless HTML stub. The fixture responses follow the documented VirusTotal v3, AbuseIPDB v2 and URLhaus v1 response formats, but they are made up for these samples, not real lookups.
- Run it once with your own free keys against a real reported email to see live results. The code paths are the same; only the HTTP session changes.
- The score thresholds (70 Malicious / 40 Suspicious) are a starting point to tune against your own reported-phish history.
- Opening the email file is safe (nothing is executed), but don't visit the extracted URLs outside a sandbox.

MIT licence © Umar Khan
