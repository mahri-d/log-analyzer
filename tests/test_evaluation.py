import xml.etree.ElementTree as ET
from datetime import datetime

from authguard.evaluation import evaluate, export_xml
from authguard.models import Alert, AttackType, Severity

NOW = datetime(2026, 11, 20, 3, 0, 0)
LABELS = [
    {"ip": "1.1.1.1", "attack_type": "brute_force"},
    {"ip": "3.3.3.3", "attack_type": "password_spray"},
]


def make_alert(ip):
    return Alert(ip, AttackType.BRUTE_FORCE, Severity.HIGH, 80.0, NOW, NOW, "test")


def test_precision_and_recall():
    alerts = [make_alert("1.1.1.1"), make_alert("2.2.2.2")]
    metrics = evaluate(alerts, LABELS, ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"])
    assert metrics["true_positives"] == 1
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["per_type_recall"] == {"brute_force": 1.0, "password_spray": 0.0}


def test_export_xml(tmp_path):
    path = tmp_path / "report.xml"
    alerts = [make_alert("1.1.1.1")]
    export_xml(evaluate(alerts, LABELS, ["1.1.1.1"]), alerts, path)
    root = ET.parse(path).getroot()
    assert root.tag == "authguard_report"
    assert len(root.findall("./alerts/alert")) == 1
    