from datetime import datetime

from authguard.models import Alert, AttackType, Severity
from authguard.scoring import score_and_rank

NOW = datetime(2026, 11, 20, 3, 0, 0)


def make_alert(ip, attack_type, score):
    return Alert(ip, attack_type, Severity.HIGH, score, NOW, NOW, "test")


def test_merges_alerts_for_the_same_ip():
    alerts = [
        make_alert("1.1.1.1", AttackType.BRUTE_FORCE, 70.0),
        make_alert("1.1.1.1", AttackType.ANOMALY, 50.0),
    ]
    ranked = score_and_rank(alerts, history={})
    assert len(ranked) == 1
    assert ranked[0].attack_type == AttackType.BRUTE_FORCE
    assert AttackType.ANOMALY in ranked[0].all_attack_types


def test_history_boosts_risk_score():
    alerts = [make_alert("2.2.2.2", AttackType.BRUTE_FORCE, 50.0)]
    plain = score_and_rank(alerts, history={})[0]
    repeat = score_and_rank(alerts, history={"2.2.2.2": 3})[0]
    assert repeat.risk_score > plain.risk_score
    assert repeat.is_repeat_offender
    assert not plain.is_repeat_offender


def test_top_n_limits_and_ranks_results():
    alerts = [
        make_alert("1.1.1.1", AttackType.BRUTE_FORCE, 30.0),
        make_alert("2.2.2.2", AttackType.BRUTE_FORCE, 90.0),
        make_alert("3.3.3.3", AttackType.BRUTE_FORCE, 60.0),
    ]
    top = score_and_rank(alerts, history={}, top_n=2)
    assert [r.ip for r in top] == ["2.2.2.2", "3.3.3.3"]


def test_as_alert_round_trip():
    alerts = [make_alert("4.4.4.4", AttackType.PASSWORD_SPRAY, 40.0)]
    ranked = score_and_rank(alerts, history={})[0]
    alert = ranked.as_alert()
    assert alert.ip == "4.4.4.4"
    assert alert.attack_type == AttackType.PASSWORD_SPRAY
