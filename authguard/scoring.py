"""Combine detector alerts and per-IP history into one ranked risk score."""
from __future__ import annotations

import heapq
from dataclasses import dataclass
from datetime import datetime

from authguard.models import Alert, AttackType, Severity

HISTORY_WEIGHT = 5.0
HISTORY_CAP = 25.0
SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1,
                 Severity.HIGH: 2, Severity.CRITICAL: 3}


@dataclass
class RankedAlert:
    """One IP's combined result: merged alerts plus history, ready to rank."""

    ip: str
    attack_type: AttackType
    all_attack_types: set[AttackType]
    severity: Severity
    risk_score: float
    first_seen: datetime
    last_seen: datetime
    reason: str
    offence_count: int = 0

    def __lt__(self, other: "RankedAlert") -> bool:
        return self.risk_score < other.risk_score

    @property
    def is_repeat_offender(self) -> bool:
        return self.offence_count > 0

    def as_alert(self) -> Alert:
        """Collapse back into a plain Alert, e.g. for Database.save_alerts()."""
        return Alert(
            ip=self.ip,
            attack_type=self.attack_type,
            severity=self.severity,
            risk_score=self.risk_score,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            reason=self.reason,
        )


def _merge(ip: str, alerts: list[Alert], offence_count: int) -> RankedAlert:
    primary = max(alerts, key=lambda a: a.risk_score)
    bonus = min(offence_count * HISTORY_WEIGHT, HISTORY_CAP)
    combined_score = float(min(100.0, primary.risk_score + bonus))

    severity = max((a.severity for a in alerts),
                   key=lambda s: SEVERITY_RANK[s])
    reason = "; ".join(a.reason for a in alerts)
    if offence_count:
        reason += f"; flagged in {offence_count} earlier scan(s)"

    return RankedAlert(
        ip=ip,
        attack_type=primary.attack_type,
        all_attack_types={a.attack_type for a in alerts},
        severity=severity,
        risk_score=combined_score,
        first_seen=min(a.first_seen for a in alerts),
        last_seen=max(a.last_seen for a in alerts),
        reason=reason,
        offence_count=offence_count,
    )


def score_and_rank(
    alerts: list[Alert], history: dict[str, int], top_n: int | None = None
) -> list[RankedAlert]:
    """Merge alerts per IP, factor in repeat-offender history, rank by risk score.

    history maps ip -> number of earlier scans that IP was flagged in
    (see Database.get_ip_history). top_n limits the result to the N riskiest IPs.
    """
    by_ip: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_ip.setdefault(alert.ip, []).append(alert)

    ranked = [_merge(ip, ip_alerts, history.get(ip, 0))
              for ip, ip_alerts in by_ip.items()]

    if top_n is None:
        return sorted(ranked, reverse=True)
    return heapq.nlargest(top_n, ranked)
