"""Render a triage as a ticket (Markdown) or as JSON for a SOAR / SIEM."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .enrich.base import Result
from .extract import Indicators, defang
from .score import Assessment

ICON = {"Malicious": "🔴", "Suspicious": "🟠", "Likely benign": "🟢"}


def markdown(source: str, ind: Indicators, a: Assessment, intel: list[Result]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# {ICON[a.verdict]} Phishing triage: {a.verdict} ({a.score}/100)", "",
           f"*Source:* `{source}` · *Triaged:* {now}", ""]
    if ind.from_addr or ind.subject:
        out += ["## Email", "", "| | |", "|---|---|",
                f"| From | {ind.display_name} &lt;{defang(ind.from_addr)}&gt; |",
                f"| Reply-To | {defang(ind.reply_to) or '-'} |",
                f"| Return-Path | {defang(ind.return_path) or '-'} |",
                f"| Subject | {ind.subject} |",
                f"| SPF / DKIM / DMARC | {ind.spf} / {ind.dkim} / {ind.dmarc} |", ""]
    out += ["## Why this verdict", "", "| Points | Evidence |", "|---:|---|"]
    for sig in sorted(a.signals, key=lambda x: -x.points):
        out.append(f"| {sig.points:+d} | {sig.reason.replace('|', '/')} |")
    if not a.signals:
        out.append("| 0 | No risk indicators found |")
    out += ["", "## Indicators (defanged)", ""]
    for label, values in (("URL", ind.urls), ("Domain", ind.domains), ("IP", ind.ips)):
        out += [f"- **{label}:** `{defang(v)}`" for v in values]
    for att in ind.attachments:
        out.append(f"- **Attachment:** `{att.filename}` ({att.content_type}, {att.size} bytes) SHA256 `{att.sha256}`")
    out += [f"- **Hash:** `{h}`" for h in ind.hashes if h not in {x.sha256 for x in ind.attachments}]
    looked_up = [r for r in intel if r.verdict != "skipped"]
    if looked_up:
        out += ["", "## Threat intelligence", "", "| Provider | Indicator | Result | Detail |", "|---|---|---|---|"]
        for r in looked_up:
            out.append(f"| {r.provider} | `{defang(r.value)}` | {r.verdict} | {r.summary.replace('|', '/')} |")
    skipped = sorted({r.provider for r in intel if r.verdict == "skipped"})
    if skipped:
        out += ["", f"_Not checked (no API key): {', '.join(skipped)}._"]
    if a.attack:
        out += ["", "## MITRE ATT&CK", ""] + [f"- {t}" for t in a.attack]
    out += ["", "## Recommended actions", ""] + [f"{i}. {x}" for i, x in enumerate(a.actions, 1)]
    return "\n".join(out) + "\n"


def as_json(source: str, ind: Indicators, a: Assessment, intel: list[Result]) -> str:
    return json.dumps({
        "source": source,
        "verdict": a.verdict,
        "score": a.score,
        "signals": [{"points": s.points, "reason": s.reason} for s in a.signals],
        "email": {k: getattr(ind, k) for k in ("from_addr", "display_name", "reply_to", "return_path", "subject",
                                                "spf", "dkim", "dmarc")},
        "iocs": {"urls": ind.urls, "domains": ind.domains, "ips": ind.ips, "hashes": ind.hashes,
                 "attachments": [vars(x) for x in ind.attachments]},
        "intel": [r.to_dict() for r in intel],
        "attack": a.attack,
        "actions": a.actions,
    }, indent=2)
