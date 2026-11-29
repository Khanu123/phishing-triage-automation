# 🟢 Phishing triage: Likely benign (0/100)

*Source:* `samples/internal-benign.eml` · *Triaged:* (example)

## Email

| | |
|---|---|
| From | HR Team &lt;hr@acme-logistics[.]co[.]uk&gt; |
| Reply-To | - |
| Return-Path | hr@acme-logistics[.]co[.]uk |
| Subject | Action required: choose your 2027 benefits by Friday |
| SPF / DKIM / DMARC | pass / pass / pass |

## Why this verdict

| Points | Evidence |
|---:|---|
| +10 | Pressure / urgency wording: "Action required" |
| -15 | SPF, DKIM and DMARC all pass for acme-logistics.co.uk |

## Indicators (defanged)

- **URL:** `hxxps://intranet[.]acme-logistics[.]co[.]uk/hr/benefits`
- **Domain:** `intranet[.]acme-logistics[.]co[.]uk`
- **Domain:** `acme-logistics[.]co[.]uk`

## Threat intelligence

| Provider | Indicator | Result | Detail |
|---|---|---|---|
| VirusTotal | `hxxps://intranet[.]acme-logistics[.]co[.]uk/hr/benefits` | unknown | not seen by VirusTotal |
| URLhaus | `hxxps://intranet[.]acme-logistics[.]co[.]uk/hr/benefits` | unknown | not in URLhaus |
| VirusTotal | `intranet[.]acme-logistics[.]co[.]uk` | clean | 0/94 engines malicious, 0 suspicious |
| URLhaus | `intranet[.]acme-logistics[.]co[.]uk` | unknown | not in URLhaus |
| VirusTotal | `acme-logistics[.]co[.]uk` | clean | 0/94 engines malicious, 0 suspicious; registered 2009-03-02 |
| URLhaus | `acme-logistics[.]co[.]uk` | unknown | not in URLhaus |

## Recommended actions

1. Reply to the reporter: thank them, explain why it looks legitimate, and remind them to keep reporting.
2. No blocking needed. Close the ticket as a false positive after a quick manual look at the links.
