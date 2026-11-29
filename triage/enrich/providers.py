"""VirusTotal v3, AbuseIPDB v2 and URLhaus v1 lookups.

Free API keys:
  VirusTotal  https://www.virustotal.com/gui/join-us      (4 requests/minute, 500/day)
  AbuseIPDB   https://www.abuseipdb.com/register          (1,000 checks/day)
  URLhaus     https://auth.abuse.ch/                      (free Auth-Key)
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import ClassVar

from .base import Provider, Result


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotal(Provider):
    name = "VirusTotal"
    kinds = ("url", "domain", "ip", "hash")
    per_minute = 4
    BASE = "https://www.virustotal.com/api/v3"
    _paths: ClassVar[dict[str, str]] = {"url": "urls", "domain": "domains", "ip": "ip_addresses", "hash": "files"}
    _gui: ClassVar[dict[str, str]] = {"url": "url", "domain": "domain", "ip": "ip-address", "hash": "file"}

    def _fetch(self, kind, value):
        ident = _vt_url_id(value) if kind == "url" else value
        r = self.session.get(f"{self.BASE}/{self._paths[kind]}/{ident}",
                             headers={"x-apikey": self.api_key}, timeout=self.timeout)
        return r.status_code, (r.json() if r.status_code < 400 or r.status_code == 404 else {})

    def _parse(self, kind, value, body):
        ident = _vt_url_id(value) if kind == "url" else value
        link = f"https://www.virustotal.com/gui/{self._gui[kind]}/{ident}"
        if body.get("_not_found"):
            return Result(self.name, kind, value, "unknown", summary="not seen by VirusTotal", link=link, raw=body)
        attrs = body.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        if mal >= 3:
            verdict = "malicious"
        elif mal or sus:
            verdict = "suspicious"
        else:
            verdict = "clean"
        score = min(100, round(100 * (mal + 0.5 * sus) / total * 3))  # 1/3 of engines flagging = 100
        extra = ""
        if kind == "hash" and attrs.get("popular_threat_classification", {}).get("suggested_threat_label"):
            extra = f"; label {attrs['popular_threat_classification']['suggested_threat_label']}"
        if kind == "domain" and attrs.get("creation_date"):
            created = datetime.fromtimestamp(int(attrs["creation_date"]), tz=timezone.utc).date().isoformat()
            extra = f"; registered {created}"
        return Result(self.name, kind, value, verdict, score,
                      f"{mal}/{total} engines malicious, {sus} suspicious{extra}", link, raw=body)


class AbuseIPDB(Provider):
    name = "AbuseIPDB"
    kinds = ("ip",)
    per_minute = 30
    BASE = "https://api.abuseipdb.com/api/v2/check"

    def _fetch(self, kind, value):
        r = self.session.get(self.BASE, params={"ipAddress": value, "maxAgeInDays": 90},
                             headers={"Key": self.api_key, "Accept": "application/json"}, timeout=self.timeout)
        return r.status_code, (r.json() if r.status_code < 400 else {})

    def _parse(self, kind, value, body):
        d = body.get("data", {})
        conf = int(d.get("abuseConfidenceScore", 0))
        reports = int(d.get("totalReports", 0))
        verdict = "malicious" if conf >= 75 else "suspicious" if conf >= 25 else "clean"
        where = ", ".join(x for x in (d.get("countryCode"), d.get("isp"), d.get("usageType")) if x)
        return Result(self.name, kind, value, verdict, conf,
                      f"confidence {conf}%, {reports} reports in 90 days ({where})",
                      f"https://www.abuseipdb.com/check/{value}", raw=body)


class URLhaus(Provider):
    name = "URLhaus"
    kinds = ("url", "domain", "hash")
    per_minute = 60
    BASE = "https://urlhaus-api.abuse.ch/v1"

    def _fetch(self, kind, value):
        endpoint, form = {"url": ("url", {"url": value}),
                          "domain": ("host", {"host": value}),
                          "hash": ("payload", {"sha256_hash": value})}[kind]
        r = self.session.post(f"{self.BASE}/{endpoint}/", data=form, headers={"Auth-Key": self.api_key}, timeout=self.timeout)
        return r.status_code, (r.json() if r.status_code < 400 else {})

    def _parse(self, kind, value, body):
        status = body.get("query_status")
        if status == "no_results" or body.get("_not_found"):
            return Result(self.name, kind, value, "unknown", summary="not in URLhaus", raw=body)
        if status != "ok":
            return Result(self.name, kind, value, "error", summary=f"query_status={status}", raw=body)
        ref = body.get("urlhaus_reference", "")
        if kind == "url":
            online = body.get("url_status") == "online"
            tags = ", ".join(body.get("tags") or [])
            return Result(self.name, kind, value, "malicious", 100 if online else 80,
                          f"{body.get('threat', 'listed')} ({body.get('url_status')}){'; tags ' + tags if tags else ''}", ref, raw=body)
        if kind == "domain":
            urls = body.get("urls") or []
            online = sum(1 for u in urls if u.get("url_status") == "online")
            return Result(self.name, kind, value, "malicious" if online else "suspicious", 90 if online else 50,
                          f"{len(urls)} malware URLs on this host, {online} online", ref, raw=body)
        sig = body.get("signature") or "unknown family"
        return Result(self.name, kind, value, "malicious", 100, f"known malware payload: {sig}", ref, raw=body)


ALL = (VirusTotal, AbuseIPDB, URLhaus)
ENV_KEYS = {"VirusTotal": "VT_API_KEY", "AbuseIPDB": "ABUSEIPDB_API_KEY", "URLhaus": "URLHAUS_AUTH_KEY"}
