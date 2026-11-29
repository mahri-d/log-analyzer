from datetime import datetime, timedelta

from authguard.detectors.rules_b import BreachSequenceDetector, PasswordSprayDetector
from authguard.models import AttackType, LogEvent, Severity, Status

START = datetime(2026, 11, 20, 3, 0, 0)


def event(seconds, ip, username, status=Status.FAILED):
    return LogEvent(START + timedelta(seconds=seconds), ip, username, status)


def test_spray_detected():
    events = [event(i * 30, "1.1.1.1", f"user{i}") for i in range(6)]
    alerts = PasswordSprayDetector().detect(events)
    assert len(alerts) == 1
    assert alerts[0].attack_type == AttackType.PASSWORD_SPRAY


def test_spray_ignores_single_account():
    events = [event(i, "2.2.2.2", "root") for i in range(30)]
    assert PasswordSprayDetector().detect(events) == []


def test_breach_detected():
    events = [event(i, "3.3.3.3", "admin") for i in range(6)]
    events.append(event(10, "3.3.3.3", "admin", Status.ACCEPTED))
    alerts = BreachSequenceDetector().detect(events)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.CRITICAL


def test_normal_login_is_not_breach():
    events = [event(0, "4.4.4.4", "alice", Status.ACCEPTED)]
    assert BreachSequenceDetector().detect(events) == []