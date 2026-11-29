"""Pull indicators out of a reported email (.eml) or a pasted list of IOCs."""

from __future__ import annotations

import email
import email.utils
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

# Internal hops (RFC 1918, loopback, link-local, ULA) are never sent to threat-intel services.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
)]

URL_RE = re.compile(r"""\bhttps?://[^\s<>"'()\]]+""", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+\.)+[\w-]{2,}")

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1", ".lnk", ".iso",
    ".img", ".vhd", ".msi", ".dll", ".cpl", ".jar", ".xlsm", ".docm", ".pptm", ".xlam", ".one", ".html", ".htm",
    ".svg",
}


def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), [:], [at]."""
    t = re.sub(r"\bhxxp", "http", text, flags=re.IGNORECASE)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}", ".", t)
    t = re.sub(r"\[\s*:\s*\]", ":", t)
    return re.sub(r"\[\s*at\s*\]|\(\s*at\s*\)", "@", t, flags=re.IGNORECASE)


def defang(value: str) -> str:
    """Make an indicator safe to paste into a ticket or chat (not clickable)."""
    return re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE).replace(".", "[.]")


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in INTERNAL_NETS)


def domain_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def unwrap(url: str) -> str:
    """Unwrap Microsoft Safe Links and Proofpoint URL Defense v2 so the real target is analysed."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host.endswith("safelinks.protection.outlook.com"):
        target = parse_qs(parts.query).get("url", [""])[0]
        return unquote(target) or url
    if host == "urldefense.proofpoint.com" and "/v2/url" in parts.path:
        u = parse_qs(parts.query).get("u", [""])[0]
        return unquote(u.replace("-", "%").replace("_", "/")) or url
    return url


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    risky: bool
    double_extension: bool


@dataclass
class Indicators:
    subject: str = ""
    date: float | None = None  # sent time, epoch seconds
    from_addr: str = ""
    from_domain: str = ""
    reply_to: str = ""
    return_path: str = ""
    display_name: str = ""
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    body_text: str = ""
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    received_hops: list[str] = field(default_factory=list)
    link_text_mismatch: list[tuple[str, str]] = field(default_factory=list)  # (shown text, real href)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(("".join(self._text).strip(), self._href))
            self._href = None


def _addr_domain(addr: str) -> str:
    m = re.search(r"@([^>\s]+)", addr or "")
    return m.group(1).lower().rstrip(">") if m else ""


def _auth_result(header: str, mech: str) -> str:
    m = re.search(rf"\b{mech}\s*=\s*(\w+)", header or "", re.IGNORECASE)
    return m.group(1).lower() if m else "none"


def _shown_domain(link_text: str) -> str:
    """The domain a link *claims* to go to, if its visible text looks like a URL or domain."""
    m = URL_RE.search(link_text)
    if m:
        return domain_of(m.group(0))
    text = link_text.strip().lower()
    return text if DOMAIN_RE.fullmatch(text) else ""


def _bare(domain: str) -> str:
    return domain.removeprefix("www.")


def _dedupe(items) -> list:
    return list(dict.fromkeys(items))


def from_eml(path: Path) -> Indicators:
    msg: EmailMessage = email.message_from_bytes(path.read_bytes(), policy=policy.default)
    ind = Indicators()
    ind.subject = str(msg.get("Subject", ""))
    if msg.get("Date"):
        try:
            ind.date = email.utils.parsedate_to_datetime(str(msg["Date"])).timestamp()
        except (TypeError, ValueError):
            ind.date = None
    from_header = msg.get("From")
    if from_header is not None and getattr(from_header, "addresses", None):
        a = from_header.addresses[0]
        ind.display_name, ind.from_addr = a.display_name, a.addr_spec.lower()
    ind.from_domain = _addr_domain(ind.from_addr)
    ind.reply_to = str(msg.get("Reply-To", "")).lower()
    ind.return_path = str(msg.get("Return-Path", "")).strip("<> ").lower()

    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    ind.spf, ind.dkim, ind.dmarc = (_auth_result(auth, m) for m in ("spf", "dkim", "dmarc"))

    for hop in msg.get_all("Received", []):
        ind.received_hops.append(" ".join(str(hop).split()))
        ind.ips += [ip for ip in IPV4_RE.findall(str(hop)) if not is_internal(ip)]

    texts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            name = filename or "unnamed"
            suffixes = [s.lower() for s in Path(name).suffixes]
            ind.attachments.append(Attachment(
                filename=name,
                content_type=part.get_content_type(),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                risky=bool(suffixes) and suffixes[-1] in RISKY_EXTENSIONS,
                double_extension=len(suffixes) >= 2 and suffixes[-1] in RISKY_EXTENSIONS,
            ))
            continue
        ctype = part.get_content_type()
        content = part.get_content() if ctype.startswith("text/") else ""
        if ctype == "text/html":
            p = _LinkParser()
            p.feed(content)
            texts.append(" ".join(p.text_parts))
            for shown, href in p.links:
                real = unwrap(href)
                ind.urls.append(real)
                shown_dom = _shown_domain(shown)
                if shown_dom and _bare(shown_dom) != _bare(domain_of(real)):
                    ind.link_text_mismatch.append((shown, real))
        elif ctype == "text/plain":
            texts.append(content)
            ind.urls += [unwrap(u.rstrip(".,;")) for u in URL_RE.findall(content)]

    ind.body_text = "\n".join(texts)
    ind.urls = _dedupe(ind.urls)
    sender_domains = [ind.from_domain, _addr_domain(ind.reply_to), _addr_domain("@" + ind.return_path.split("@")[-1])
                      if "@" in ind.return_path else ""]
    ind.domains = _dedupe([d for d in (domain_of(u) for u in ind.urls) if d] + [d for d in sender_domains if d])
    ind.ips = _dedupe(ind.ips + [d for d in ind.domains if IPV4_RE.fullmatch(d) and not is_internal(d)])
    ind.domains = [d for d in ind.domains if not IPV4_RE.fullmatch(d)]
    ind.hashes = [a.sha256 for a in ind.attachments]
    return ind


def from_text(text: str) -> Indicators:
    """IOC-list mode: any mix of (possibly defanged) URLs, domains, IPs and hashes."""
    text = refang(text)
    ind = Indicators()
    ind.urls = _dedupe(unwrap(u.rstrip(".,;")) for u in URL_RE.findall(text))
    stripped = URL_RE.sub(" ", text)
    stripped = EMAIL_RE.sub(lambda m: " " + m.group(0).split("@", 1)[1] + " ", stripped)
    ind.ips = _dedupe(ip for ip in IPV4_RE.findall(stripped) if not is_internal(ip))
    ind.hashes = _dedupe(h.lower() for h in HASH_RE.findall(stripped))
    no_hashes = HASH_RE.sub(" ", stripped)
    ind.domains = _dedupe([d for d in (domain_of(u) for u in ind.urls) if d] +
                          [d.lower() for d in DOMAIN_RE.findall(no_hashes) if not IPV4_RE.fullmatch(d)])
    return ind
