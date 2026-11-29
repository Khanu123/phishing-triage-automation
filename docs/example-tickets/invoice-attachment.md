# 🔴 Phishing triage: Malicious (100/100)

*Source:* `samples/invoice-attachment.eml` · *Triaged:* (example)

## Email

| | |
|---|---|
| From | Accounts Payable &lt;accounts@acme-1ogistics[.]co[.]uk&gt; |
| Reply-To | - |
| Return-Path | accounts@acme-1ogistics[.]co[.]uk |
| Subject | Overdue invoice INV-4471 - payment details updated |
| SPF / DKIM / DMARC | pass / pass / pass |

## Why this verdict

| Points | Evidence |
|---:|---|
| +40 | VirusTotal: hash 27fe95ed8dc6b535728f9ebf1db8a0e1caef14d7b89219ef0f8f453df7a7885e is malicious (9/62 engines malicious, 0 suspicious; label trojan.htmlsmuggling/phish) |
| +30 | Sender domain acme-1ogistics.co.uk imitates acme-logistics.co.uk |
| +25 | Attachment 'INV-4471.pdf.html' uses a double extension to hide its real type |
| +15 | Payment-diversion (BEC) wording: "bank details have changed" |
| +15 | acme-1ogistics.co.uk was registered only 5 days before the email was sent |
| +15 | VirusTotal: domain acme-1ogistics.co.uk is suspicious (2/94 engines malicious, 1 suspicious; registered 2026-11-20) |
| +10 | Pressure / urgency wording: "Overdue" |
| +0 | SPF, DKIM and DMARC pass, but acme-1ogistics.co.uk is a lookalike the attacker controls - passing authentication only proves they own it, so no credit given |

## Indicators (defanged)

- **Domain:** `acme-1ogistics[.]co[.]uk`
- **IP:** `198[.]51[.]100[.]23`
- **Attachment:** `INV-4471.pdf.html` (text/html, 187 bytes) SHA256 `27fe95ed8dc6b535728f9ebf1db8a0e1caef14d7b89219ef0f8f453df7a7885e`

## Threat intelligence

| Provider | Indicator | Result | Detail |
|---|---|---|---|
| VirusTotal | `acme-1ogistics[.]co[.]uk` | suspicious | 2/94 engines malicious, 1 suspicious; registered 2026-11-20 |
| URLhaus | `acme-1ogistics[.]co[.]uk` | unknown | not in URLhaus |
| VirusTotal | `198[.]51[.]100[.]23` | clean | 0/94 engines malicious, 0 suspicious |
| AbuseIPDB | `198[.]51[.]100[.]23` | clean | confidence 0%, 0 reports in 90 days (GB, Example Cloud Ltd, Data Center/Web Hosting/Transit) |
| VirusTotal | `27fe95ed8dc6b535728f9ebf1db8a0e1caef14d7b89219ef0f8f453df7a7885e` | malicious | 9/62 engines malicious, 0 suspicious; label trojan.htmlsmuggling/phish |
| URLhaus | `27fe95ed8dc6b535728f9ebf1db8a0e1caef14d7b89219ef0f8f453df7a7885e` | unknown | not in URLhaus |

## MITRE ATT&CK

- T1566.001 Phishing: Spearphishing Attachment
- T1656 Impersonation

## Recommended actions

1. Search all mailboxes for the same sender, subject or URLs and purge matching messages (e.g. Defender Threat Explorer / Content Search).
2. Block the sender domain acme-1ogistics.co.uk and the URLs/domains in the Indicators section at the mail gateway and web proxy.
3. Block the attachment SHA256 hashes in EDR and check whether anyone opened them.
4. Check proxy/DNS logs for anyone who visited the URLs. For each visitor: reset their password, revoke sessions/MFA tokens, and review sign-ins for the next 24 hours.
5. Ask the reporter (and anyone who received it) whether they clicked, opened or replied.
