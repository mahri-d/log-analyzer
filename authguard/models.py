"""Shared data model for AuthGuard: LogEvent, Alert and the enums they use.

Both team members import from this file, so its fields do not change
without telling the other person first.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Status(str, Enum):
    """Result of one login attempt."""

    FAILED = "FAILED"
    ACCEPTED = "ACCEPTED"


class AttackType(str, Enum):
    """Kinds of attack the detectors can report."""

    BRUTE_FORCE = "brute_force"
    PASSWORD_SPRAY = "password_spray"
    BREACH_AFTER_FAILURES = "breach_after_failures"
    ANOMALY = "anomaly"


class Severity(str, Enum):
    """How serious an alert is, from least to most."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class LogEvent:
    """One parsed line of an authentication log.

    Example line:
    2026-11-20 03:14:07 sshd FAILED password for admin from 185.220.101.4
    """

    timestamp: datetime
    ip: str
    username: str
    status: Status
    service: str = "sshd"


@dataclass
class Alert:
    """A suspicious finding about one IP, produced by a detector."""

    ip: str
    attack_type: AttackType
    severity: Severity
    risk_score: float
    first_seen: datetime
    last_seen: datetime
    reason: str
