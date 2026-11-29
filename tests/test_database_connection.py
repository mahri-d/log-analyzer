from datetime import datetime

from authguard.database import Database
from authguard.models import Alert, AttackType, Severity


def test_connection_works():
    db = Database()
    with db.connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1")
        assert cursor.fetchone() == (1,)


def test_alerts_update_ip_history():
    db = Database()
    db.initialize_schema()
    ip = "203.0.113.250"
    before = db.get_ip_history(ip)
    now = datetime.now().replace(microsecond=0)
    alert = Alert(
        ip=ip,
        attack_type=AttackType.BRUTE_FORCE,
        severity=Severity.HIGH,
        risk_score=80.0,
        first_seen=now,
        last_seen=now,
        reason="test alert",
    )
    scan_id = db.save_alerts([alert])
    assert db.get_ip_history(ip) == before + 1
    stored = db.get_alerts(scan_id)
    assert stored[0].ip == ip
    assert stored[0].attack_type == AttackType.BRUTE_FORCE