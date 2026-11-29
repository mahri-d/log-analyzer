"""Rule-based detector: brute-force login attempts"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta

from authguard.detectors.base import Detector
from authguard.models import Alert, AttackType, LogEvent, Severity, Status


class BruteForceDetector(Detector):
    """Flags an IP that racks up many failed logins in a short window"""

    name = "brute_force"

    def __init__(self, window: timedelta = timedelta(seconds=60), threshold: int = 5) -> None:
        self.window = window
        self.threshold = threshold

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
        first: datetime | None = None
        last: datetime | None = None
        peak = 0
        for event in failures:
            window.append(event)
            while event.timestamp - window[0].timestamp > self.window:
                window.popleft()
            count = len(window)
            if count >= self.threshold:
                if first is None:
                    first = window[0].timestamp
                last = event.timestamp
                peak = max(peak, count)
        if first is None or last is None:
            return None
        return Alert(
            ip=ip,
            attack_type=AttackType.BRUTE_FORCE,
            severity=self._severity_for(peak),
            risk_score=float(min(100, 40 + 4 * peak)),
            first_seen=first,
            last_seen=last,
            reason=f"{peak} failed logins within {self.window}",
        )

    @staticmethod
    def _severity_for(peak: int) -> Severity:
        if peak >= 20:
            return Severity.CRITICAL
        if peak >= 10:
            return Severity.HIGH
        return Severity.MEDIUM
