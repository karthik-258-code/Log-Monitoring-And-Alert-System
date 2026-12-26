"""Summaries, terminal output and the error chart."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from .detection import Alert
from .parser import FAILED_LOGIN

TITLES = {
    "failed_logins": "Repeated failed logins",
    "probing": "Probing for weaknesses",
    "high_volume": "Very high request volume",
    "high_error_rate": "High server error rate",
}
STEPS = [timedelta(minutes=m) for m in (1, 5, 15, 60, 360, 1440)]


def printable(text: object) -> str:
    """Make log text safe to print. Attackers can put terminal control codes in a log."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in str(text))


def summarize(records: Iterable[dict]) -> dict:
    summary = {"total": 0, "failed_logins": 0, "sources": Counter(), "statuses": Counter(), "ips": Counter()}
    errors = []
    for r in records:
        summary["total"] += r["count"]
        summary["sources"][r["source"]] += r["count"]
        if r["ip"]:
            summary["ips"][r["ip"]] += r["count"]
        if r["event"] == FAILED_LOGIN:
            summary["failed_logins"] += r["count"]
        if r["status"] is not None:
            summary["statuses"][f"{r['status'] // 100}xx"] += 1
            if r["status"] >= 400:
                errors.append(r["time"])
    summary["error_trend"] = error_trend(errors)
    return summary


def error_trend(times: list[datetime], max_bars: int = 25) -> list[tuple[datetime, int]]:
    """Count errors per time step, including steps with none. The step grows with the time span."""
    if not times:
        return []
    first, last = min(times), max(times)
    span = last - first
    step = next((s for s in STEPS if span / s <= max_bars - 1), None)
    if step is None:
        step = timedelta(days=span.days // (max_bars - 1) + 1)
    midnight = first.replace(hour=0, minute=0, second=0, microsecond=0)
    start = midnight + (first - midnight) // step * step
    counts = Counter((t - start) // step for t in times)
    return [(start + i * step, counts[i]) for i in range(max(counts) + 1)]


def format_alert(alert: Alert) -> str:
    detail = f" ({alert.detail})" if alert.detail else ""
    return (
        f"[{alert.start:%Y-%m-%d %H:%M:%S} to {alert.end:%H:%M:%S}] {TITLES[alert.type]}: "
        f"{printable(alert.source)}, {alert.count} events{detail}"
    )


def print_summary(summary: dict) -> None:
    print(f"Log entries  : {summary['total']:,}")
    for source, count in sorted(summary["sources"].items()):
        print(f"  {source:<11}: {count:,}")
    print(f"Failed logins: {summary['failed_logins']:,}")
    if summary["statuses"]:
        print("Web responses: " + ", ".join(f"{k} {v:,}" for k, v in sorted(summary["statuses"].items())))

    if summary["ips"]:
        print("\nMost active IP addresses")
        for ip, count in summary["ips"].most_common(10):
            print(f"  {printable(ip):<20} {count:>7,}")

    trend = summary["error_trend"]
    if trend:
        print("\nWeb errors (status 400 and up) over time, UTC")
        peak = max(count for _, count in trend)
        for start, count in trend:
            print(f"  {start:%Y-%m-%d %H:%M} {'#' * -(-count * 40 // peak):<40} {count}")


def save_error_chart(trend: list[tuple[datetime, int]], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")  # no window, so it works on a server
    import matplotlib.dates as mdates
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator

    starts = [start for start, _ in trend]
    step = starts[1] - starts[0] if len(starts) > 1 else timedelta(minutes=1)
    figure, ax = plt.subplots(figsize=(8, 3.5), layout="constrained")
    ax.bar(starts, [count for _, count in trend], width=step * 0.8, align="edge", color="#257de0")
    ax.set_title("Web errors over time", loc="left", color="#191919", fontweight="bold")
    ax.set_ylabel("Errors", color="#666666")
    ax.set_xlabel("Time (UTC)", color="#666666")
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(ax.xaxis.get_major_locator()))
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.grid(axis="y", color="#e6e6e6")
    ax.set_axisbelow(True)
    ax.tick_params(colors="#666666", length=0)
    ax.spines[:].set_visible(False)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=150)
    plt.close(figure)
