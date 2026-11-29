"""Explainable risk scoring. Every point added comes with the evidence behind it."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .enrich.base import Result
from .extract import IPV4_RE, Indicators, domain_of

DEFAULT_PROTECTED = (
    "microsoft.com", "office.com", "outlook.com", "live.com", "docusign.net", "paypal.com", "apple.com",
    "amazon.co.uk", "hmrc.gov.uk", "gov.uk", "royalmail.com", "dhl.com", "barclays.co.uk", "hsbc.co.uk",
)
# Real domains those brands also use, so they are not reported as lookalikes of each other.
KNOWN_GOOD = {
    "microsoftonline.com", "office365.com", "office.net", "sharepoint.com", "onedrive.com", "live.com", "outlook.com",
    "microsoft365.com", "windows.net", "azure.com", "docusign.com", "paypal.co.uk", "paypalobjects.com",
    "amazon.com", "amazon.co.uk", "icloud.com", "apple.com", "service.gov.uk", "tax.service.gov.uk",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at"}
RISKY_TLDS = {"top", "xyz", "zip", "mov", "click", "country", "gq", "tk", "ml", "cf", "work", "support", "rest", "icu"}
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "gov.uk", "ac.uk", "ltd.uk", "plc.uk", "com.au", "co.nz", "co.jp", "com.br"}
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]

CRED_WORDS = re.compile(r"verify your (account|identity)|password (will )?expir|confirm your (details|credentials)|"
                        r"sign[- ]?in to (keep|avoid)|unusual sign-?in|mailbox (is )?(full|quota)|re-?activate", re.IGNORECASE)
URGENT_WORDS = re.compile(r"\burgent\b|overdue|immediately|within 24 hours|final (notice|warning)|suspend|"
                          r"account (will be )?(locked|closed)|action required", re.IGNORECASE)
BEC_WORDS = re.compile(r"bank (account |details? )(have |has )?(changed|been updated|updated)|new bank (account|details)|"
                       r"updated? (our )?(payment|bank) details|change (of|to) (our )?bank", re.IGNORECASE)
MONEY_WORDS = re.compile(r"invoice|payment (details|overdue)|bank details|wire transfer|gift cards?", re.IGNORECASE)


@dataclass
class Signal:
    points: int
    reason: str


@dataclass
class Assessment:
    score: int
    verdict: str
    signals: list[Signal] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)


def registrable(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    n = 3 if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES else 2
    return ".".join(parts[-n:])


def _label(domain: str) -> str:
    return registrable(domain).split(".")[0]


def _normalise(label: str) -> str:
    out = label.lower()
    for fake, real in HOMOGLYPHS:
        out = out.replace(fake, real)
    return out


def _distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_of(domain: str, protected: tuple[str, ...]) -> str | None:
    """Return the protected domain this one imitates, or None.

    Checks every hyphen/dot-separated part of the domain, so these are all caught for
    'microsoft': rnicrosoft-login.top (homoglyph), micros0ft.com, microsft.com (one typo),
    microsoft-secure.top (brand name inside someone else's domain).
    """
    if registrable(domain) in {registrable(p) for p in protected} | KNOWN_GOOD:
        return None
    tokens = [t for t in re.split(r"[-.]", domain.lower()) if t]
    for p in protected:
        plabel = _label(p)
        if len(plabel) < 4:
            continue
        for t in tokens:
            if t == plabel or _normalise(t) == plabel or (len(t) > 5 and _distance(t, plabel) == 1):
                return p
        if _normalise("".join(tokens[:-1])).startswith(_normalise(plabel.replace("-", ""))):
            return p
    return None


def assess(ind: Indicators, intel: list[Result], protected: tuple[str, ...] = DEFAULT_PROTECTED) -> Assessment:
    s: list[Signal] = []
    add = lambda pts, why: s.append(Signal(pts, why))

    # --- Sender authentication and identity -------------------------------------------------
    if ind.from_addr:
        if ind.dmarc == "fail":
            add(25, f"DMARC failed for {ind.from_domain} - the sender domain did not authorise this message")
        if ind.spf in {"fail", "softfail"}:
            add(10, f"SPF {ind.spf}: the sending server is not allowed to send for {ind.from_domain}")
        if ind.dkim == "fail":
            add(10, "DKIM signature failed - the message may have been altered or forged")
        sender_lookalike = lookalike_of(ind.from_domain, protected)
        if ind.spf == ind.dkim == ind.dmarc == "pass":
            if sender_lookalike:
                add(0, f"SPF, DKIM and DMARC pass, but {ind.from_domain} is a lookalike the attacker controls - "
                       "passing authentication only proves they own it, so no credit given")
            else:
                add(-15, f"SPF, DKIM and DMARC all pass for {ind.from_domain}")
        rt_domain = registrable(ind.reply_to.split("@")[-1].strip("> ")) if "@" in ind.reply_to else ""
        if rt_domain and rt_domain != registrable(ind.from_domain):
            add(15, f"Reply-To goes to {rt_domain}, not the sender's domain {registrable(ind.from_domain)} - replies are diverted")
        if sender_lookalike:
            add(30, f"Sender domain {ind.from_domain} imitates {sender_lookalike}")
        name = ind.display_name.lower()
        for p in protected:
            if _label(p) in re.sub(r"[^a-z]", "", name) and registrable(ind.from_domain) != registrable(p):
                add(15, f"Display name '{ind.display_name}' suggests {p} but the address is {ind.from_addr}")
                break

    # --- Links ------------------------------------------------------------------------------
    seen_look = {lookalike_of(ind.from_domain, protected)} if ind.from_domain else set()
    for url in ind.urls:
        host = domain_of(url)
        if IPV4_RE.fullmatch(host):
            add(15, f"Link points straight at an IP address: {url}")
        if host.startswith("xn--") or ".xn--" in host:
            add(15, f"Link uses a punycode (internationalised) domain: {host}")
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            add(15, f"Link hides its real host with '@': {url}")
        if registrable(host) in SHORTENERS:
            add(5, f"Link uses a URL shortener ({host}), hiding the destination")
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add(5, f"Link uses a TLD often abused for phishing: .{host.rsplit('.', 1)[-1]}")
        look = lookalike_of(host, protected)
        if look and look not in seen_look:
            add(25, f"Link domain {host} imitates {look}")
            seen_look.add(look)
    for shown, real in ind.link_text_mismatch[:3]:
        add(20, f"Link text says '{shown}' but actually goes to {domain_of(real)}")

    # --- Content ----------------------------------------------------------------------------
    text = f"{ind.subject}\n{ind.body_text}"
    if CRED_WORDS.search(text):
        add(10, f"Credential-harvesting wording: \"{CRED_WORDS.search(text).group(0)}\"")
    if URGENT_WORDS.search(text):
        add(10, f"Pressure / urgency wording: \"{URGENT_WORDS.search(text).group(0)}\"")
    if BEC_WORDS.search(text):
        add(15, f"Payment-diversion (BEC) wording: \"{BEC_WORDS.search(text).group(0)}\"")
    elif MONEY_WORDS.search(text):
        add(5, f"Payment-related wording: \"{MONEY_WORDS.search(text).group(0)}\"")

    # --- Attachments ------------------------------------------------------------------------
    for a in ind.attachments:
        if a.double_extension:
            add(25, f"Attachment '{a.filename}' uses a double extension to hide its real type")
        elif a.risky:
            add(20, f"Risky attachment type: '{a.filename}' ({a.content_type})")

    # --- Threat intelligence ----------------------------------------------------------------
    flagged: dict[str, Result] = {}
    for r in intel:
        if r.verdict in {"malicious", "suspicious"}:
            best = flagged.get(r.value)
            if best is None or (r.verdict == "malicious" and best.verdict != "malicious"):
                flagged[r.value] = r
    for r in intel:
        created = r.raw.get("data", {}).get("attributes", {}).get("creation_date") if r.kind == "domain" else None
        if created and ind.date:
            age_days = (ind.date - int(created)) / 86400
            if 0 <= age_days <= 30:
                add(15, f"{r.value} was registered only {age_days:.0f} days before the email was sent")
    for value, r in flagged.items():
        add(40 if r.verdict == "malicious" else 15, f"{r.provider}: {r.kind} {value} is {r.verdict} ({r.summary})")

    score = max(0, min(100, sum(x.points for x in s)))
    intel_malicious = any(r.verdict == "malicious" for r in flagged.values())
    if score >= 70 or intel_malicious:
        verdict = "Malicious"
    elif score >= 40:
        verdict = "Suspicious"
    else:
        verdict = "Likely benign"

    attack = []
    if verdict == "Likely benign":
        pass
    elif ind.urls:
        attack.append("T1566.002 Phishing: Spearphishing Link")
    if verdict != "Likely benign" and any(a.risky for a in ind.attachments):
        attack.append("T1566.001 Phishing: Spearphishing Attachment")
    if verdict != "Likely benign" and CRED_WORDS.search(text):
        attack.append("T1598.003 Phishing for Information: Spearphishing Link")
    if verdict != "Likely benign" and any("imitates" in x.reason or "Display name" in x.reason for x in s):
        attack.append("T1656 Impersonation")

    return Assessment(score, verdict, s, attack, _actions(verdict, ind))


def _actions(verdict: str, ind: Indicators) -> list[str]:
    if verdict == "Likely benign":
        return ["Reply to the reporter: thank them, explain why it looks legitimate, and remind them to keep reporting.",
                "No blocking needed. Close the ticket as a false positive after a quick manual look at the links."]
    acts = [("Search all mailboxes for the same sender, subject or URLs and purge matching messages (e.g. Defender "
            "Threat Explorer / Content Search)."),
            f"Block the sender domain {ind.from_domain or '(see IOCs)'} and the URLs/domains in the Indicators section at the mail gateway and web proxy."]
    if ind.attachments:
        acts.append("Block the attachment SHA256 hashes in EDR and check whether anyone opened them.")
    acts += [("Check proxy/DNS logs for anyone who visited the URLs. For each visitor: reset their password, "
             "revoke sessions/MFA tokens, and review sign-ins for the next 24 hours."),
             "Ask the reporter (and anyone who received it) whether they clicked, opened or replied."]
    if verdict == "Suspicious":
        acts.insert(0, "Analyst review needed before purging: open the URLs in a sandbox (e.g. urlscan.io) to confirm.")
    return acts
