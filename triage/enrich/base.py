"""Shared plumbing for threat-intel lookups: results, caching, HTTP, rate limits."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Protocol


@dataclass
class Result:
    provider: str
    kind: str            # url | domain | ip | hash
    value: str
    verdict: str         # malicious | suspicious | clean | unknown | error | skipped
    score: int = 0       # 0-100, provider-specific confidence mapped to one scale
    summary: str = ""
    link: str = ""
    raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("raw")
        return d


class HttpSession(Protocol):
    def get(self, url: str, **kwargs): ...
    def post(self, url: str, **kwargs): ...


class Cache:
    """Tiny JSON file cache so re-running a triage doesn't burn API quota."""

    def __init__(self, path: Path | None, ttl_seconds: int = 24 * 3600) -> None:
        self.path, self.ttl = path, ttl_seconds
        self._data: dict = {}
        if path and path.exists():
            try:
                self._data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                self._data = {}

    @staticmethod
    def key(provider: str, kind: str, value: str) -> str:
        return hashlib.sha256(f"{provider}|{kind}|{value}".encode()).hexdigest()

    def get(self, key: str) -> dict | None:
        hit = self._data.get(key)
        if hit and time.time() - hit["at"] < self.ttl:
            return hit["body"]
        return None

    def put(self, key: str, body: dict) -> None:
        self._data[key] = {"at": time.time(), "body": body}
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._data), encoding="utf-8")


class RateLimiter:
    """Spaces calls out to stay inside a free-tier quota (e.g. VirusTotal: 4/minute)."""

    def __init__(self, per_minute: int, sleep=time.sleep, clock=time.monotonic) -> None:
        self.interval = 60.0 / per_minute if per_minute else 0.0
        self._sleep, self._clock = sleep, clock
        self._last: float | None = None

    def wait(self) -> None:
        if self._last is not None and self.interval:
            remaining = self.interval - (self._clock() - self._last)
            if remaining > 0:
                self._sleep(remaining)
        self._last = self._clock()


class Provider:
    name = "base"
    kinds: tuple[str, ...] = ()
    per_minute = 0

    def __init__(self, api_key: str | None, session: HttpSession, cache: Cache | None = None,
                 limiter: RateLimiter | None = None, timeout: float = 15.0) -> None:
        self.api_key, self.session, self.cache, self.timeout = api_key, session, cache, timeout
        self.limiter = limiter or RateLimiter(self.per_minute)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def lookup(self, kind: str, value: str) -> Result:
        if kind not in self.kinds:
            raise ValueError(f"{self.name} does not support {kind}")
        if not self.enabled:
            return Result(self.name, kind, value, "skipped", summary="no API key configured")
        key = Cache.key(self.name, kind, value)
        body = self.cache.get(key) if self.cache else None
        if body is None:
            self.limiter.wait()
            try:
                status, body = self._fetch(kind, value)
            except (OSError, ValueError) as exc:  # requests errors are OSError; bad JSON is ValueError
                return Result(self.name, kind, value, "error", summary=f"{type(exc).__name__}: {exc}"[:200])
            if status == 404:
                body = {"_not_found": True}
            elif status == 429:
                return Result(self.name, kind, value, "error", summary="rate limited (HTTP 429) - try again later")
            elif status >= 400:
                return Result(self.name, kind, value, "error", summary=f"HTTP {status}")
            if self.cache:
                self.cache.put(key, body)
        return self._parse(kind, value, body)

    # subclasses implement these
    def _fetch(self, kind: str, value: str) -> tuple[int, dict]:
        raise NotImplementedError

    def _parse(self, kind: str, value: str, body: dict) -> Result:
        raise NotImplementedError
