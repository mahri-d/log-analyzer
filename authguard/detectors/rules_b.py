"""Rule-based detectors: password spraying and breach-after-failures."""
from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timedelta

from authguard.detectors.base import Detector
from authguard.models import Alert, AttackType, LogEvent, Severity, Status


class PasswordSprayDetector(Detector):
    """Flags an IP that fails logins for many different usernames in a short window."""

    name = "password_spray"

    def __init__(self, window: timedelta = timedelta(minutes=30), min_usernames: int = 5) -> None:
        self.window = window
        self.min_usernames = min_usernames

    def detect(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for ip, ip_events in self.group_by_ip(events).items():
            failures = [e for e in ip_events if e.status == Status.FAILED]
            alert = self._scan_ip(ip, failures)
            if alert is not None:
                alerts.append(alert)
        return alerts

    def _scan_ip(self, ip: str, failures: list[LogEvent]) -> Alert | None:
        window: deque[LogEvent] = deque()
        counts: Counter[str] = Counter()
        first: datetime | None = None
        last: datetime | None = None
        peak = 0
        for event in failures:
            window.append(event)
            counts[event.username] += 1
            while event.timestamp - window[0].timestamp > self.window:
                old = window.popleft()
                counts[old.username] -= 1
                if counts[old.username] == 0:
                    del counts[old.username]
            distinct = len(counts)
            if distinct >= self.min_usernames:
                if first is None:
                    first = window[0].timestamp
                last = event.timestamp
                peak = max(peak, distinct)
        if first is None or last is None:
            return None
        return Alert(
            ip=ip,
            attack_type=AttackType.PASSWORD_SPRAY,
            severity=Severity.HIGH if peak >= 10 else Severity.MEDIUM,
            risk_score=float(min(100, 50 + 5 * peak)),
            first_seen=first,
            last_seen=last,
            reason=f"{peak} different usernames failed within {self.window}",
        )


class BreachSequenceDetector(Detector):
    """Flags an IP whose repeated failures are followed by a successful login."""

    name = "breach_sequence"

    def __init__(self, window: timedelta = timedelta(minutes=10), min_failures: int = 5) -> None:
        self.window = window
        self.min_failures = min_failures

    def detect(self, events: list[LogEvent]) -> list[Alert]:
        alerts: list[Alert] = []
        for ip, ip_events in self.group_by_ip(events).items():
            recent: deque[LogEvent] = deque()
            for event in ip_events:
                if event.status == Status.FAILED:
                    recent.append(event)
                while recent and event.timestamp - recent[0].timestamp > self.window:
                    recent.popleft()
                if event.status == Status.ACCEPTED:
                    if len(recent) >= self.min_failures:
                        alerts.append(
                            Alert(
                                ip=ip,
                                attack_type=AttackType.BREACH_AFTER_FAILURES,
                                severity=Severity.CRITICAL,
                                risk_score=95.0,
                                first_seen=recent[0].timestamp,
                                last_seen=event.timestamp,
                                reason=(
                                    f"{len(recent)} failed logins, then ACCEPTED "
                                    f"for user '{event.username}'"
                                ),
                            )
                        )
                    recent.clear()
        return alerts
    