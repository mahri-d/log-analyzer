"""Machine-learning detector: Isolation Forest over per-IP behaviour features."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from authguard.detectors.base import Detector
from authguard.models import Alert, AttackType, LogEvent, Severity, Status

NIGHT_HOURS = range(0, 6)


class MLDetector(Detector):
    """Flags IPs whose behaviour looks odd compared to the rest of the traffic."""

    name = "anomaly"

    def __init__(self, contamination: float = 0.3, min_ips: int = 5) -> None:
        self.contamination = contamination
        self.min_ips = min_ips

    def detect(self, events: list[LogEvent]) -> list[Alert]:
        groups = self.group_by_ip(events)
        if len(groups) < self.min_ips:
            return []

        ips = list(groups)
        event_lists = [groups[ip] for ip in ips]
        features = pd.DataFrame([self._features(ev) for ev in event_lists])

        model = IsolationForest(
            contamination=self.contamination, random_state=42)
        model.fit(features)
        scores = model.decision_function(features)
        predictions = model.predict(features)

        alerts: list[Alert] = []
        for ip, ip_events, score, prediction in zip(ips, event_lists, scores, predictions):
            if prediction == -1:
                alerts.append(self._alert_for(ip, ip_events, score))
        return alerts

    @staticmethod
    def _features(ip_events: list[LogEvent]) -> dict[str, float]:
        hours = [e.timestamp.hour for e in ip_events]
        failed = sum(1 for e in ip_events if e.status == Status.FAILED)
        night = sum(1 for h in hours if h in NIGHT_HOURS)
        return {
            "attempts": float(len(ip_events)),
            "distinct_usernames": float(len({e.username for e in ip_events})),
            "failure_ratio": failed / len(ip_events),
            "mean_hour": float(np.mean(hours)),
            "std_hour": float(np.std(hours)),
            "night_ratio": night / len(ip_events),
        }

    @staticmethod
    def _alert_for(ip: str, ip_events: list[LogEvent], score: float) -> Alert:
        severity = Severity.HIGH if score < -0.1 else Severity.MEDIUM
        risk = float(np.clip(60 - score * 100, 0, 100))
        return Alert(
            ip=ip,
            attack_type=AttackType.ANOMALY,
            severity=severity,
            risk_score=risk,
            first_seen=ip_events[0].timestamp,
            last_seen=ip_events[-1].timestamp,
            reason=f"unusual login pattern (isolation score {score:.3f})",
        )
