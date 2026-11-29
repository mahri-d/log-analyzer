"""Command-line entry point: generate, analyze, report, history."""
from __future__ import annotations

import argparse
import json
import logging
import time
from functools import wraps
from typing import Callable

from authguard.database import Database
from authguard.detectors.base import Detector
from authguard.detectors.rules_a import BruteForceDetector
from authguard.detectors.rules_b import BreachSequenceDetector, PasswordSprayDetector
from authguard.evaluation import evaluate, export_xml, load_labels
from authguard.generator import DEFAULT_CONFIG, generate_logs
from authguard.ml_detector import MLDetector
from authguard.parser import parse_logs
from authguard.scoring import score_and_rank
from authguard.visualization import generate_all_charts

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("authguard")

DETECTORS: list[Detector] = [
    BruteForceDetector(),
    PasswordSprayDetector(),
    BreachSequenceDetector(),
    MLDetector(),
]


def timed(func: Callable) -> Callable:
    """Log how long a command took to run."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.perf_counter()
        result = func(*args, **kwargs)
        logger.info("%s finished in %.2fs", func.__name__,
                    time.perf_counter() - start)
        return result

    return wrapper


def logged(func: Callable) -> Callable:
    """Log every command invocation with its arguments."""

    @wraps(func)
    def wrapper(args: argparse.Namespace):
        logger.info("running %s with %s", func.__name__, vars(args))
        return func(args)

    return wrapper


def load_config(path: str | None) -> dict:
    if path is None:
        return dict(DEFAULT_CONFIG)
    with open(path, encoding="utf-8") as handle:
        overrides = json.load(handle)
    return {**DEFAULT_CONFIG, **overrides}


@logged
@timed
def cmd_generate(args: argparse.Namespace) -> None:
    config = load_config(args.config)
    log_path, labels_path = generate_logs(config)
    print(f"wrote {log_path} and {labels_path}")


@logged
@timed
def cmd_analyze(args: argparse.Namespace) -> None:
    events = parse_logs(args.logs)
    alerts = [
        alert for detector in DETECTORS for alert in detector.detect(events)]

    db = Database()
    db.initialize_schema()
    flagged_ips = {a.ip for a in alerts}
    history = {ip: db.get_ip_history(ip) for ip in flagged_ips}

    ranked = score_and_rank(alerts, history, top_n=args.top_n)
    db.save_alerts([r.as_alert() for r in ranked])

    for rank, r in enumerate(ranked, start=1):
        print(
            f"{rank:>2}. {r.ip:<16} {r.severity.value:<8} risk={r.risk_score:.1f}  {r.reason}")


@logged
@timed
def cmd_report(args: argparse.Namespace) -> None:
    events = parse_logs(args.logs)
    alerts = [
        alert for detector in DETECTORS for alert in detector.detect(events)]
    labels = load_labels(args.labels)
    all_ips = {e.ip for e in events}

    metrics = evaluate(alerts, labels, all_ips)
    print(json.dumps(metrics, indent=2))

    if args.xml:
        export_xml(metrics, alerts, args.xml)
        print(f"wrote {args.xml}")

    charts = generate_all_charts(alerts, events, args.charts_dir)
    print("charts: " + ", ".join(str(c) for c in charts))


@logged
@timed
def cmd_history(args: argparse.Namespace) -> None:
    db = Database()
    count = db.get_ip_history(args.ip)
    print(f"{args.ip}: flagged in {count} earlier scan(s)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authguard")
    sub = parser.add_subparsers(dest="command", required=True)

    p_generate = sub.add_parser(
        "generate", help="create a synthetic log + labels file")
    p_generate.add_argument(
        "--config", help="JSON config file, merged over the defaults")
    p_generate.set_defaults(func=cmd_generate)

    p_analyze = sub.add_parser(
        "analyze", help="parse, detect, score and store alerts")
    p_analyze.add_argument("logs", nargs="+", help="log file path(s)")
    p_analyze.add_argument("--top-n", type=int, default=10, dest="top_n")
    p_analyze.set_defaults(func=cmd_analyze)

    p_report = sub.add_parser(
        "report", help="evaluate against labels and draw charts")
    p_report.add_argument("logs", nargs="+")
    p_report.add_argument("--labels", default="data/labels.json")
    p_report.add_argument("--xml", help="optional path to write an XML report")
    p_report.add_argument("--charts-dir", default="charts", dest="charts_dir")
    p_report.set_defaults(func=cmd_report)

    p_history = sub.add_parser(
        "history", help="look up how often an IP was flagged before")
    p_history.add_argument("--ip", required=True)
    p_history.set_defaults(func=cmd_history)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
