"""All tests run offline. Threat-intel calls are replayed from tests/fixtures/responses.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from triage.__main__ import main
from triage.enrich.base import Cache, RateLimiter
from triage.enrich.providers import URLhaus, VirusTotal
from triage.extract import defang, from_eml, from_text, refang, unwrap
from triage.run import FixtureSession, build_providers, enrich
from triage.score import DEFAULT_PROTECTED, assess, lookalike_of

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
FIXTURES = ROOT / "tests" / "fixtures" / "responses.json"
PROTECT = DEFAULT_PROTECTED + ("acme-logistics.co.uk",)
KEYS = {"VirusTotal": "k", "AbuseIPDB": "k", "URLhaus": "k"}


def triage(name: str, offline: bool = False):
    ind = from_eml(SAMPLES / name)
    intel = [] if offline else enrich(ind, build_providers(FixtureSession(FIXTURES), keys=KEYS, rate_limit=False))
    return ind, intel, assess(ind, intel, PROTECT)


# --- extraction -------------------------------------------------------------------------

def test_safelinks_are_unwrapped_and_link_text_mismatch_found():
    ind = from_eml(SAMPLES / "credential-phish.eml")
    assert ind.urls == ["https://rnicrosoft-secure-login.top/owa/verify?user=amy.jones"]
    assert ind.link_text_mismatch == [("https://login.microsoftonline.com", ind.urls[0])]


def test_headers_and_auth_results():
    ind = from_eml(SAMPLES / "credential-phish.eml")
    assert (ind.spf, ind.dkim, ind.dmarc) == ("softfail", "none", "fail")
    assert ind.display_name == "Microsoft 365 Security"
    assert "mail-recovery.xyz" in ind.domains  # Reply-To / Return-Path domains are indicators too


def test_internal_relay_ips_are_not_indicators():
    ind = from_eml(SAMPLES / "credential-phish.eml")
    assert ind.ips == ["203.0.113.45"]  # 10.20.0.x Exchange hops dropped


def test_attachment_hash_and_double_extension():
    ind = from_eml(SAMPLES / "invoice-attachment.eml")
    (att,) = ind.attachments
    assert att.filename == "INV-4471.pdf.html" and att.double_extension and att.risky
    assert len(att.sha256) == 64 and ind.hashes == [att.sha256]


def test_ioc_list_mode_refangs_and_ignores_internal():
    ind = from_text((SAMPLES / "iocs.txt").read_text())
    assert ind.urls == ["https://rnicrosoft-secure-login.top/owa/verify"]
    assert ind.ips == ["203.0.113.45"]
    assert set(ind.domains) == {"rnicrosoft-secure-login.top", "mail-recovery.xyz"}


def test_defang_round_trip():
    assert defang("https://evil.example/x") == "hxxps://evil[.]example/x"
    assert refang("hxxps://evil[.]example/x") == "https://evil.example/x"


def test_proofpoint_unwrap():
    wrapped = "https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_login&d=DwMF"
    assert unwrap(wrapped) == "https://evil.example/login"


# --- lookalikes -------------------------------------------------------------------------

@pytest.mark.parametrize("domain,expected", [
    ("rnicrosoft-secure-login.top", "microsoft.com"),   # rn -> m
    ("micros0ft.com", "microsoft.com"),                  # 0 -> o
    ("paypa1.com", "paypal.com"),                        # 1 -> l
    ("acme-1ogistics.co.uk", "acme-logistics.co.uk"),    # our own domain
    ("hmrc-refund.co.uk", "hmrc.gov.uk"),                # brand inside another domain
    ("login.microsoftonline.com", None),                 # real Microsoft
    ("outlook.office365.com", None),
    ("intranet.acme-logistics.co.uk", None),             # our own subdomain
    ("docs.github.com", None),
])
def test_lookalikes(domain, expected):
    assert lookalike_of(domain, PROTECT) == expected


# --- end-to-end verdicts ----------------------------------------------------------------

def test_credential_phish_is_malicious():
    _, intel, a = triage("credential-phish.eml")
    assert a.verdict == "Malicious" and a.score == 100
    reasons = " ".join(s.reason for s in a.signals)
    assert "imitates microsoft.com" in reasons and "registered only 4 days" in reasons
    assert any(r.provider == "AbuseIPDB" and r.verdict == "malicious" for r in intel)


def test_invoice_lookalike_gets_no_credit_for_passing_auth():
    _, _, a = triage("invoice-attachment.eml", offline=True)
    assert a.verdict == "Malicious"
    auth = [s for s in a.signals if "SPF, DKIM and DMARC" in s.reason]
    assert auth and auth[0].points == 0
    assert any("bank details have changed" in s.reason for s in a.signals)


def test_internal_email_is_not_a_false_positive():
    _, intel, a = triage("internal-benign.eml")
    assert a.verdict == "Likely benign" and a.score < 40
    assert a.attack == []
    assert not any(r.verdict in {"malicious", "suspicious"} for r in intel)


def test_offline_still_catches_the_phish():
    _, _, a = triage("credential-phish.eml", offline=True)
    assert a.verdict == "Malicious"


# --- providers --------------------------------------------------------------------------

class _Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        return self._b


class _Session:
    def __init__(self, status=200, body=None, exc=None):
        self.status, self.body, self.exc, self.calls = status, body or {}, exc, 0

    def get(self, *a, **k):
        self.calls += 1
        if self.exc:
            raise self.exc
        return _Resp(self.status, self.body)

    post = get


def test_missing_key_is_skipped_not_called():
    s = _Session()
    r = VirusTotal(None, s).lookup("domain", "x.example")
    assert r.verdict == "skipped" and s.calls == 0


def test_rate_limit_and_network_errors_never_crash():
    assert VirusTotal("k", _Session(status=429), limiter=RateLimiter(0)).lookup("ip", "1.2.3.4").verdict == "error"
    r = VirusTotal("k", _Session(exc=TimeoutError("timed out")), limiter=RateLimiter(0)).lookup("ip", "1.2.3.4")
    assert r.verdict == "error" and "TimeoutError" in r.summary


def test_virustotal_not_found_is_unknown():
    assert VirusTotal("k", _Session(status=404), limiter=RateLimiter(0)).lookup("hash", "a" * 64).verdict == "unknown"


def test_urlhaus_online_url_is_malicious():
    body = {"query_status": "ok", "url_status": "online", "threat": "malware_download", "tags": ["exe"]}
    r = URLhaus("k", _Session(body=body), limiter=RateLimiter(0)).lookup("url", "http://x.example/a.exe")
    assert r.verdict == "malicious" and r.score == 100


def test_cache_prevents_repeat_calls(tmp_path):
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}
    s = _Session(body=body)
    cache = Cache(tmp_path / "c.json")
    vt = VirusTotal("k", s, cache=cache, limiter=RateLimiter(0))
    vt.lookup("domain", "x.example")
    VirusTotal("k", s, cache=Cache(tmp_path / "c.json"), limiter=RateLimiter(0)).lookup("domain", "x.example")
    assert s.calls == 1


def test_rate_limiter_spaces_calls():
    t = [0.0]
    slept = []
    lim = RateLimiter(4, sleep=lambda x: (slept.append(x), t.__setitem__(0, t[0] + x)), clock=lambda: t[0])
    lim.wait()
    lim.wait()
    assert slept == [15.0]  # 4/minute = one call every 15 s


# --- CLI --------------------------------------------------------------------------------

def test_cli_writes_ticket_and_json(tmp_path, capsys):
    md, js = tmp_path / "t.md", tmp_path / "t.json"
    rc = main(["email", str(SAMPLES / "invoice-attachment.eml"), "--fixtures", str(FIXTURES),
               "--protect", "acme-logistics.co.uk", "--md", str(md), "--json", str(js)])
    assert rc == 0
    out = json.loads(js.read_text())
    assert out["verdict"] == "Malicious"
    assert "trojan.htmlsmuggling" in md.read_text()
    assert "INV-4471.pdf.html" in capsys.readouterr().out
