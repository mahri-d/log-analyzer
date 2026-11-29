"""Charts for AuthGuard results, saved as PNG files."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

import matplotlib

matplotlib.use("Agg")  # draw straight to files, no window needed

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
import seaborn as sns  # noqa: E402

from authguard.models import Alert, LogEvent, Status  # noqa: E402

sns.set_theme(style="whitegrid")


def _save(fig, path: str | Path) -> Path:
    """Save a figure to disk, creating the folder if needed, and close it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def _message_chart(title: str, path: str | Path, message: str = "No data to show") -> Path:
    """Save a placeholder chart so empty results do not crash the program."""
    fig, ax = plt.subplots(figsize=(8, 3))
    ax.text(0.5, 0.5, message, ha="center", va="center", fontsize=12)
    ax.set_title(title)
    ax.set_axis_off()
    return _save(fig, path)


def _alerts_frame(alerts: Iterable[Alert]) -> pd.DataFrame:
    """Turn Alert objects into a DataFrame for plotting."""
    return pd.DataFrame(
        [
            {
                "ip": a.ip,
                "attack_type": a.attack_type.value,
                "severity": a.severity.value,
                "risk_score": a.risk_score,
                "first_seen": pd.Timestamp(a.first_seen),
            }
            for a in alerts
        ]
    )


def plot_attacks_over_time(alerts: Iterable[Alert], path: str | Path, freq: str = "1h") -> Path:
    """Line chart: how many attacks started in each time bucket, per attack type."""
    frame = _alerts_frame(alerts)
    if frame.empty:
        return _message_chart("Attacks over time", path, "No alerts")
    frame["bucket"] = frame["first_seen"].dt.floor(freq)
    counts = frame.groupby(["bucket", "attack_type"]).size().reset_index(name="attacks")
    fig, ax = plt.subplots(figsize=(9, 4.5))
    sns.lineplot(data=counts, x="bucket", y="attacks", hue="attack_type", marker="o", ax=ax)
    ax.set_title("Attacks over time (by first seen)")
    ax.set_xlabel("Time")
    ax.set_ylabel("Attacks started")
    fig.autofmt_xdate()
    return _save(fig, path)


def plot_top_attackers(alerts: Iterable[Alert], path: str | Path, n: int = 10) -> Path:
    """Horizontal bar chart of the n IPs with the highest risk score."""
    frame = _alerts_frame(alerts)
    if frame.empty:
        return _message_chart("Top attackers", path, "No alerts")
    top = frame.groupby("ip", as_index=False)["risk_score"].max().nlargest(n, "risk_score")
    fig, ax = plt.subplots(figsize=(8, 0.5 * len(top) + 2))
    sns.barplot(data=top, x="risk_score", y="ip", hue="ip", legend=False, ax=ax)
    ax.set_title(f"Top {len(top)} attackers by risk score")
    ax.set_xlabel("Risk score")
    ax.set_ylabel("IP address")
    return _save(fig, path)


def plot_attack_type_breakdown(alerts: Iterable[Alert], path: str | Path) -> Path:
    """Bar chart: number of alerts for each attack type."""
    frame = _alerts_frame(alerts)
    if frame.empty:
        return _message_chart("Attack type breakdown", path, "No alerts")
    counts = frame["attack_type"].value_counts().reset_index()
    counts.columns = ["attack_type", "alerts"]
    fig, ax = plt.subplots(figsize=(7, 4.5))
    sns.barplot(data=counts, x="attack_type", y="alerts", hue="attack_type", legend=False, ax=ax)
    ax.set_title("Alerts by attack type")
    ax.set_xlabel("Attack type")
    ax.set_ylabel("Alerts")
    return _save(fig, path)


def plot_failed_logins(events: Iterable[LogEvent], path: str | Path, freq: str = "10min") -> Path:
    """Line chart of failed login attempts over time; attacks show up as spikes."""
    failed = [e.timestamp for e in events if e.status == Status.FAILED]
    if not failed:
        return _message_chart("Failed logins over time", path, "No failed logins")
    series = pd.Series(1, index=pd.DatetimeIndex(failed)).resample(freq).sum()
    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.plot(series.index, series.values)
    ax.fill_between(series.index, series.values, alpha=0.2)
    ax.set_title("Failed logins over time")
    ax.set_xlabel("Time")
    ax.set_ylabel(f"Failed logins per {freq}")
    fig.autofmt_xdate()
    return _save(fig, path)


def generate_all_charts(
    alerts: list[Alert], events: list[LogEvent], output_dir: str | Path
) -> list[Path]:
    """Create every chart in output_dir and return the file paths."""
    out = Path(output_dir)
    return [
        plot_failed_logins(events, out / "failed_logins.png"),
        plot_attacks_over_time(alerts, out / "attacks_over_time.png"),
        plot_top_attackers(alerts, out / "top_attackers.png"),
        plot_attack_type_breakdown(alerts, out / "attack_types.png"),
    ]
