from datetime import datetime, timedelta

from authguard.ml_detector import MLDetector
from authguard.models import AttackType, LogEvent, Status

START = datetime(2026, 11, 20, 3, 0, 0)


def event(seconds, ip, username, status=Status.ACCEPTED):
    return LogEvent(START + timedelta(seconds=seconds), ip, username, status)


def test_too_few_ips_returns_no_alerts():
    events = [event(i, f"1.1.1.{i}", "alice") for i in range(3)]
    assert MLDetector(min_ips=5).detect(events) == []


def test_features_shape():
    events = [event(i, "1.1.1.1", f"user{i}") for i in range(4)]
    features = MLDetector._features(events)
    assert features["attempts"] == 4.0
    assert features["distinct_usernames"] == 4.0
    assert features["failure_ratio"] == 0.0


def test_obvious_outlier_is_flagged():
    normal = [
        event(i, f"192.168.1.{n}", "alice")
        for n in range(10)
        for i in range(5)
    ]
    outlier = [event(i, "6.6.6.6", f"stranger{i}") for i in range(40)]
    alerts = MLDetector(contamination=0.3).detect(normal + outlier)
    flagged_ips = {a.ip for a in alerts}
    assert "6.6.6.6" in flagged_ips
