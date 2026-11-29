"""Data models shared between both of us: LogEvent, Alert, and the enums they use.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Status(str, Enum):
    """Whether a login attempt failed or succeeded."""

    FAILED = "FAILED"
    ACCEPTED = "ACCEPTED"


class AttackType(str, Enum):
    """The attack types our detectors can flag."""

    BRUTE_FORCE = "brute_force"
    PASSWORD_SPRAY = "password_spray"
    BREACH_AFTER_FAILURES = "breach_after_failures"
    ANOMALY = "anomaly"


class Severity(str, Enum):
    """Alert severity, from least to most serious."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class LogEvent:
    """One line from the auth log, parsed into an object.
    """

    timestamp: datetime
    ip: str
    username: str
    status: Status
    service: str = "sshd"


@dataclass
class Alert:
    """One alert about a suspicious IP, produced by a detector."""

    ip: str
    attack_type: AttackType
    severity: Severity
    risk_score: float
    first_seen: datetime
    last_seen: datetime
    reason: str
