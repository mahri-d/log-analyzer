from datetime import datetime, timedelta

from authguard.detectors.rules_a import BruteForceDetector
from authguard.models import AttackType, LogEvent, Status

START = datetime(2026, 11, 20, 3, 0, 0)


def event(seconds, ip, username, status=Status.FAILED):
    return LogEvent(START + timedelta(seconds=seconds), ip, username, status)


def test_brute_force_detected():
    events = [event(i, "1.1.1.1", "root") for i in range(10)]
    alerts = BruteForceDetector().detect(events)
    assert len(alerts) == 1
    assert alerts[0].attack_type == AttackType.BRUTE_FORCE


def test_slow_failures_not_flagged():
    events = [event(i * 120, "2.2.2.2", "root") for i in range(10)]
    assert BruteForceDetector().detect(events) == []


def test_accepted_logins_ignored():
    events = [event(i, "3.3.3.3", "alice", Status.ACCEPTED) for i in range(10)]
    assert BruteForceDetector().detect(events) == []
