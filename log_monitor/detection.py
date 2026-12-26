"""Rules that turn records into alerts.

The same detector serves stored logs and live ones: feed it records in time order.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Callable, Iterable

from .parser import FAILED_LOGIN

PROBE_STATUSES = {400, 403, 404, 405}


@dataclass(frozen=True)
class Settings:
    """Alert thresholds. Windows are in minutes."""

    failed_logins: int = 5
    login_window: float = 10
    probes: int = 10
    probe_window: float = 10
    requests: int = 100
    request_window: float = 1
    error_percent: float = 20
    error_window: float = 5
    error_min_requests: int = 20


@dataclass
class Alert:
    """One incident. It keeps growing until its rule goes quiet."""

    type: str
    source: str  # an IP address, or "all web traffic"
    count: int
    start: datetime
    end: datetime
    detail: str = ""

    def as_dict(self) -> dict:
        return {**asdict(self), "start": self.start.isoformat(), "end": self.end.isoformat()}


class PerIpRule:
    """Alerts when one IP has too many matching records within a time window."""

    MAX_TRACKED = 10_000

    def __init__(self, name: str, matches: Callable[[dict], bool], threshold: int, minutes: float):
        self.name = name
        self.matches = matches
        self.threshold = threshold
        self.window = timedelta(minutes=minutes)
        self.times: dict[str, deque[datetime]] = {}
        self.active: dict[str, Alert] = {}

    def feed(self, record: dict) -> Alert | None:
        ip, now, count = record["ip"], record["time"], record["count"]
        if not ip or not self.matches(record):
            return None
        if ip not in self.times and len(self.times) >= self.MAX_TRACKED:
            self._forget_idle(now)

        times = self.times.setdefault(ip, deque())
        while times and now - times[0] > self.window:
            times.popleft()
        earlier = len(times)
        # Copies beyond the threshold cannot change the outcome, so don't store them.
        times.extend([now] * min(count, self.threshold))

        if len(times) < self.threshold:
            self.active.pop(ip, None)
            return None
        alert = self.active.get(ip)
        if alert:
            alert.count += count
            alert.end = now
            return None
        self.active[ip] = Alert(self.name, ip, earlier + count, times[0], now)
        return self.active[ip]

    def _forget_idle(self, now: datetime) -> None:
        for ip in [ip for ip, times in self.times.items() if now - times[-1] > self.window]:
            del self.times[ip]
            self.active.pop(ip, None)


class ErrorRateRule:
    """Alerts when too many web requests fail with a server error (5xx)."""

    def __init__(self, percent: float, minutes: float, min_requests: int):
        self.percent = percent
        self.window = timedelta(minutes=minutes)
        self.min_requests = min_requests
        self.recent: deque[tuple[datetime, bool]] = deque()
        self.errors = 0
        self.active: Alert | None = None

    def feed(self, record: dict) -> Alert | None:
        if record["status"] is None:
            return None
        now, failed = record["time"], record["status"] >= 500
        self.recent.append((now, failed))
        self.errors += failed
        while now - self.recent[0][0] > self.window:
            self.errors -= self.recent.popleft()[1]

        rate = 100 * self.errors / len(self.recent)
        if len(self.recent) < self.min_requests or rate < self.percent:
            self.active = None
            return None
        if self.active:
            if failed:
                self.active.count += 1
                self.active.end = now
            return None
        start = next(time for time, was_error in self.recent if was_error)
        self.active = Alert(
            "high_error_rate", "all web traffic", self.errors, start, now,
            f"{rate:.0f}% of {len(self.recent)} requests had failed when this started",
        )
        return self.active


class Detector:
    def __init__(self, settings: Settings = Settings()):
        s = settings
        self.rules = [
            PerIpRule("failed_logins", lambda r: r["event"] == FAILED_LOGIN, s.failed_logins, s.login_window),
            PerIpRule("probing", lambda r: r["status"] in PROBE_STATUSES, s.probes, s.probe_window),
            PerIpRule("high_volume", lambda r: r["status"] is not None, s.requests, s.request_window),
            ErrorRateRule(s.error_percent, s.error_window, s.error_min_requests),
        ]

    def feed(self, record: dict) -> list[Alert]:
        """Return alerts that started with this record."""
        return [alert for rule in self.rules if (alert := rule.feed(record))]


def detect(records: Iterable[dict], settings: Settings = Settings()) -> list[Alert]:
    """Return every incident in the records, with its final count and end time."""
    detector = Detector(settings)
    return [alert for record in records for alert in detector.feed(record)]
