"""Evaluate detector output against the generator's ground-truth labels."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from typing import Iterable

import pandas as pd
from sklearn.metrics import precision_recall_fscore_support

from authguard.models import Alert


def load_labels(path: str | Path) -> list[dict]:
    """Read labels.json: a list of {ip, attack_type, first_seen, last_seen}."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def evaluate(alerts: list[Alert], labels: list[dict], all_ips: Iterable[str]) -> dict:
    """Score detection at IP level, plus recall for each attack type."""
    flagged = {a.ip for a in alerts}
    truth = {label["ip"] for label in labels}
    ips = sorted(set(all_ips) | flagged | truth)
    y_true = [ip in truth for ip in ips]
    y_pred = [ip in flagged for ip in ips]
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )

    detected_types: dict[str, set[str]] = defaultdict(set)
    for alert in alerts:
        detected_types[alert.ip].add(alert.attack_type.value)

    per_type_recall: dict[str, float] = {}
    for attack_type in sorted({label["attack_type"] for label in labels}):
        type_ips = {l["ip"] for l in labels if l["attack_type"] == attack_type}
        hits = sum(1 for ip in type_ips if attack_type in detected_types[ip])
        per_type_recall[attack_type] = hits / len(type_ips)

    return {
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "true_positives": len(flagged & truth),
        "false_positives": len(flagged - truth),
        "false_negatives": len(truth - flagged),
        "per_type_recall": per_type_recall,
    }


def compare(runs: dict[str, list[Alert]], labels: list[dict], all_ips: Iterable[str]) -> pd.DataFrame:
    """Compare several runs (for example rules-only vs hybrid) in one table."""
    ips = list(all_ips)
    rows = []
    for name, alerts in runs.items():
        metrics = evaluate(alerts, labels, ips)
        rows.append({
            "run": name,
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
        })
    return pd.DataFrame(rows).set_index("run")


def export_xml(metrics: dict, alerts: list[Alert], path: str | Path) -> None:
    """Write metrics and alerts to an XML report."""
    root = ET.Element("authguard_report")
    metrics_node = ET.SubElement(root, "metrics")
    for key, value in metrics.items():
        if isinstance(value, dict):
            group = ET.SubElement(metrics_node, key)
            for sub_key, sub_value in value.items():
                ET.SubElement(group, sub_key).text = str(sub_value)
        else:
            ET.SubElement(metrics_node, key).text = str(value)
    alerts_node = ET.SubElement(root, "alerts")
    for a in alerts:
        ET.SubElement(
            alerts_node,
            "alert",
            ip=a.ip,
            attack_type=a.attack_type.value,
            severity=a.severity.value,
            risk_score=f"{a.risk_score:.1f}",
            first_seen=a.first_seen.isoformat(sep=" "),
            last_seen=a.last_seen.isoformat(sep=" "),
            reason=a.reason,
        )
    ET.indent(root)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)
