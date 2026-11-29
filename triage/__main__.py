"""Command line.

    python -m triage email samples/credential-phish.eml
    python -m triage email report.eml --protect acme-logistics.co.uk --md ticket.md --json ticket.json
    python -m triage iocs samples/iocs.txt
    python -m triage email samples/credential-phish.eml --fixtures tests/fixtures/responses.json   # demo, no keys

API keys are read from VT_API_KEY, ABUSEIPDB_API_KEY and URLHAUS_AUTH_KEY.
Without keys the triage still runs; threat-intel checks are listed as skipped.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .extract import from_eml, from_text
from .run import FixtureSession, build_providers, enrich
from .score import DEFAULT_PROTECTED, assess
from .ticket import as_json, markdown


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="triage", description="Triage a reported phishing email or a list of IOCs.")
    ap.add_argument("mode", choices=["email", "iocs"])
    ap.add_argument("path", type=Path)
    ap.add_argument("--protect", action="append", default=[], metavar="DOMAIN",
                    help="your organisation's domain(s), so lookalikes of it are caught (repeatable)")
    ap.add_argument("--offline", action="store_true", help="skip all threat-intel lookups")
    ap.add_argument("--fixtures", type=Path, help="replay recorded API responses (demo / testing)")
    ap.add_argument("--cache", type=Path, default=Path(".triage-cache.json"), help="lookup cache file")
    ap.add_argument("--md", type=Path, help="write the Markdown ticket here")
    ap.add_argument("--json", type=Path, help="write JSON output here")
    args = ap.parse_args(argv)

    ind = from_eml(args.path) if args.mode == "email" else from_text(args.path.read_text(encoding="utf-8"))
    if args.offline:
        intel = []
    elif args.fixtures:
        keys = {"VirusTotal": "demo", "AbuseIPDB": "demo", "URLhaus": "demo"}
        intel = enrich(ind, build_providers(FixtureSession(args.fixtures), keys=keys, rate_limit=False))
    else:
        intel = enrich(ind, build_providers(cache_path=args.cache))

    result = assess(ind, intel, DEFAULT_PROTECTED + tuple(args.protect))
    md = markdown(str(args.path), ind, result, intel)
    if args.md:
        args.md.write_text(md, encoding="utf-8")
    if args.json:
        args.json.write_text(as_json(str(args.path), ind, result, intel), encoding="utf-8")
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
