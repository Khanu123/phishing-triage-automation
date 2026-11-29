# 🔴 Phishing triage: Malicious (100/100)

*Source:* `samples/credential-phish.eml` · *Triaged:* (example)

## Email

| | |
|---|---|
| From | Microsoft 365 Security &lt;no-reply@rnicrosoft-secure-login[.]top&gt; |
| Reply-To | it-helpdesk@mail-recovery[.]xyz |
| Return-Path | bounce@mail-recovery[.]xyz |
| Subject | Action required: Unusual sign-in activity on your account |
| SPF / DKIM / DMARC | softfail / none / fail |

## Why this verdict

| Points | Evidence |
|---:|---|
| +40 | VirusTotal: url https://rnicrosoft-secure-login.top/owa/verify?user=amy.jones is malicious (14/94 engines malicious, 3 suspicious) |
| +40 | VirusTotal: domain rnicrosoft-secure-login.top is malicious (11/94 engines malicious, 2 suspicious; registered 2026-11-19) |
| +40 | VirusTotal: domain mail-recovery.xyz is malicious (4/94 engines malicious, 1 suspicious) |
| +40 | VirusTotal: ip 203.0.113.45 is malicious (6/94 engines malicious, 2 suspicious) |
| +30 | Sender domain rnicrosoft-secure-login.top imitates microsoft.com |
| +25 | DMARC failed for rnicrosoft-secure-login.top - the sender domain did not authorise this message |
| +20 | Link text says 'https://login.microsoftonline.com' but actually goes to rnicrosoft-secure-login.top |
| +15 | Reply-To goes to mail-recovery.xyz, not the sender's domain rnicrosoft-secure-login.top - replies are diverted |
| +15 | Display name 'Microsoft 365 Security' suggests microsoft.com but the address is no-reply@rnicrosoft-secure-login.top |
| +15 | rnicrosoft-secure-login.top was registered only 4 days before the email was sent |
| +10 | SPF softfail: the sending server is not allowed to send for rnicrosoft-secure-login.top |
| +10 | Credential-harvesting wording: "Unusual sign-in" |
| +10 | Pressure / urgency wording: "Action required" |
| +5 | Link uses a TLD often abused for phishing: .top |

## Indicators (defanged)

- **URL:** `hxxps://rnicrosoft-secure-login[.]top/owa/verify?user=amy[.]jones`
- **Domain:** `rnicrosoft-secure-login[.]top`
- **Domain:** `mail-recovery[.]xyz`
- **IP:** `203[.]0[.]113[.]45`

## Threat intelligence

| Provider | Indicator | Result | Detail |
|---|---|---|---|
| VirusTotal | `hxxps://rnicrosoft-secure-login[.]top/owa/verify?user=amy[.]jones` | malicious | 14/94 engines malicious, 3 suspicious |
| URLhaus | `hxxps://rnicrosoft-secure-login[.]top/owa/verify?user=amy[.]jones` | unknown | not in URLhaus |
| VirusTotal | `rnicrosoft-secure-login[.]top` | malicious | 11/94 engines malicious, 2 suspicious; registered 2026-11-19 |
| URLhaus | `rnicrosoft-secure-login[.]top` | unknown | not in URLhaus |
| VirusTotal | `mail-recovery[.]xyz` | malicious | 4/94 engines malicious, 1 suspicious |
| URLhaus | `mail-recovery[.]xyz` | unknown | not in URLhaus |
| VirusTotal | `203[.]0[.]113[.]45` | malicious | 6/94 engines malicious, 2 suspicious |
| AbuseIPDB | `203[.]0[.]113[.]45` | malicious | confidence 87%, 143 reports in 90 days (NL, Example Hosting BV, Data Center/Web Hosting/Transit) |

## MITRE ATT&CK

- T1566.002 Phishing: Spearphishing Link
- T1598.003 Phishing for Information: Spearphishing Link
- T1656 Impersonation

## Recommended actions

1. Search all mailboxes for the same sender, subject or URLs and purge matching messages (e.g. Defender Threat Explorer / Content Search).
2. Block the sender domain rnicrosoft-secure-login.top and the URLs/domains in the Indicators section at the mail gateway and web proxy.
3. Check proxy/DNS logs for anyone who visited the URLs. For each visitor: reset their password, revoke sessions/MFA tokens, and review sign-ins for the next 24 hours.
4. Ask the reporter (and anyone who received it) whether they clicked, opened or replied.
