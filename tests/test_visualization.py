from datetime import datetime, timedelta

from authguard.models import Alert, AttackType, LogEvent, Severity, Status
from authguard.visualization import generate_all_charts, plot_top_attackers

NOW = datetime(2026, 11, 20, 3, 0, 0)


def make_alert(ip, attack_type, score):
    return Alert(ip, attack_type, Severity.HIGH, score, NOW, NOW, "test")


def test_all_charts_are_written(tmp_path):
    alerts = [
        make_alert("1.1.1.1", AttackType.BRUTE_FORCE, 90.0),
        make_alert("2.2.2.2", AttackType.PASSWORD_SPRAY, 60.0),
    ]
    events = [
        LogEvent(NOW, "1.1.1.1", "root", Status.FAILED),
        LogEvent(NOW + timedelta(minutes=15), "1.1.1.1", "root", Status.FAILED),
    ]
    paths = generate_all_charts(alerts, events, tmp_path)
    assert len(paths) == 4
    assert all(p.exists() and p.stat().st_size > 0 for p in paths)


def test_empty_alerts_do_not_crash(tmp_path):
    assert plot_top_attackers([], tmp_path / "top.png").exists()
    