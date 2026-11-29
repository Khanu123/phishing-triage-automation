"""Orchestrate a triage: extract -> enrich -> score."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlencode

from .enrich.base import Cache, Provider, RateLimiter, Result
from .enrich.providers import ALL, ENV_KEYS
from .extract import Indicators

MAX_PER_KIND = 10  # protect free-tier quotas on emails stuffed with links


class FixtureResponse:
    def __init__(self, status: int, body: dict) -> None:
        self.status_code, self._body = status, body

    def json(self) -> dict:
        return self._body


class FixtureSession:
    """Replays recorded API responses from a JSON file instead of calling the internet.

    Used by the tests and by `--fixtures` demo mode. Requests with no recording get a 404.
    """

    def __init__(self, path: Path) -> None:
        self.calls: list[str] = []
        self._map = {}
        for item in json.loads(path.read_text(encoding="utf-8")):
            if "method" not in item:
                continue
            self._map[self._key(item["method"], item["url"], item.get("params") or item.get("data"))] = item

    @staticmethod
    def _key(method: str, url: str, fields: dict | None) -> str:
        return f"{method.upper()} {url}?{urlencode(sorted((fields or {}).items()))}"

    def _respond(self, method: str, url: str, fields: dict | None) -> FixtureResponse:
        key = self._key(method, url, fields)
        self.calls.append(key)
        item = self._map.get(key)
        return FixtureResponse(item["status"], item["body"]) if item else FixtureResponse(404, {})

    def get(self, url, params=None, **_):
        return self._respond("GET", url, params)

    def post(self, url, data=None, **_):
        return self._respond("POST", url, data)


def build_providers(session=None, cache_path: Path | None = None, keys: dict[str, str] | None = None,
                    rate_limit: bool = True) -> list[Provider]:
    if session is None:
        import requests  # imported lazily so offline use needs no network stack

        session = requests.Session()
        session.headers["User-Agent"] = "phishing-triage-automation/1.0"
    cache = Cache(cache_path) if cache_path else None
    keys = keys if keys is not None else {name: os.environ.get(env, "") for name, env in ENV_KEYS.items()}
    providers = [cls(keys.get(cls.name), session, cache) for cls in ALL]
    if not rate_limit:  # replaying fixtures - no real quota to protect
        for p in providers:
            p.limiter = RateLimiter(0)
    return providers


def enrich(ind: Indicators, providers: list[Provider]) -> list[Result]:
    work = [("url", v) for v in ind.urls[:MAX_PER_KIND]] + [("domain", v) for v in ind.domains[:MAX_PER_KIND]] + \
           [("ip", v) for v in ind.ips[:MAX_PER_KIND]] + [("hash", v) for v in ind.hashes[:MAX_PER_KIND]]
    results = []
    for kind, value in work:
        for p in providers:
            if kind in p.kinds:
                results.append(p.lookup(kind, value))
    return results
