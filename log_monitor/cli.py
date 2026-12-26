"""Command line for the Server Log Monitoring and Alert System."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path

from .database import DEFAULT_PATH, LogStore
from .detection import Detector, Settings, detect
from .follow import follow
from .parser import parse_line
from .report import format_alert, print_summary, printable, save_error_chart, summarize


def ingest(args: argparse.Namespace) -> None:
    with LogStore(args.db) as store:
        for path in args.log_file:
            records, unknown = [], []
            with path.open(encoding="utf-8", errors="replace") as file:
                for number, line in enumerate(file, 1):
                    if not line.strip():
                        continue
                    record = parse_line(line, local_tz=args.utc_offset)
                    if record:
                        records.append(record)
                    else:
                        unknown.append((number, line.strip()))
            added = store.add_file(records)
            print(f"{path}: {added} new, {len(records) - added} already loaded, {len(unknown)} not recognised")
            for number, line in unknown[:3]:
                print(f"  line {number}: {printable(line[:100])}")


def stats(args: argparse.Namespace) -> None:
    with LogStore(args.db) as store:
        summary = summarize(store.query())
    print_summary(summary)
    if args.chart:
        if summary["error_trend"]:
            save_error_chart(summary["error_trend"], args.chart)
            print(f"\nSaved chart: {args.chart}")
        else:
            print("\nNo web errors, so there is nothing to chart.")


def alerts(args: argparse.Namespace) -> None:
    with LogStore(args.db) as store:
        found = detect(store.query(), read_settings(args))
    if args.json:
        print(json.dumps([alert.as_dict() for alert in found], indent=2))
    elif found:
        for alert in found:
            print(format_alert(alert))
    else:
        print("No alerts.")


def query(args: argparse.Namespace) -> None:
    with LogStore(args.db) as store:
        rows = list(store.query(ip=args.ip, status=args.status, source=args.source, contains=args.contains,
                                since=args.since, limit=args.limit))
    if args.json:
        print(json.dumps([{**row, "time": row["time"].isoformat()} for row in rows], indent=2))
        return
    for row in rows:
        print(printable(row["raw"]))
    print(f"-- {len(rows)} entries", file=sys.stderr)


def watch(args: argparse.Namespace) -> None:
    detector = Detector(read_settings(args))
    print(f"Watching {args.log_file}. Press Ctrl+C to stop.", file=sys.stderr)
    for line in follow(args.log_file, from_start=args.from_start):
        record = parse_line(line, local_tz=args.utc_offset)
        for alert in detector.feed(record) if record else []:
            print(json.dumps(alert.as_dict()) if args.json else format_alert(alert), flush=True)


def read_settings(args: argparse.Namespace) -> Settings:
    return Settings(**{field.name: getattr(args, field.name) for field in fields(Settings)})


def utc_offset(text: str):
    try:
        return datetime.strptime(text, "%z").tzinfo
    except ValueError:
        raise argparse.ArgumentTypeError("use a form like +05:30") from None


def when(text: str) -> datetime:
    try:
        time = datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("use a form like 2026-03-11T08:00") from None
    return (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def positive(kind):
    def convert(text: str):
        value = kind(text)
        if not 0 < value < 1_000_000:
            raise argparse.ArgumentTypeError("must be between 0 and 1,000,000")
        return value

    convert.__name__ = kind.__name__
    return convert


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="log_monitor", description="Server Log Monitoring and Alert System")
    parser.add_argument("--db", type=Path, default=DEFAULT_PATH, help="database file (default: data/logs.db)")
    commands = parser.add_subparsers(required=True)

    offset = argparse.ArgumentParser(add_help=False)
    offset.add_argument("--utc-offset", type=utc_offset, default=timezone.utc, metavar="+HH:MM",
                        help="timezone of timestamps that have none, such as classic syslog (default: UTC)")

    rules = argparse.ArgumentParser(add_help=False)
    group = rules.add_argument_group("alert thresholds (windows are in minutes)")
    for field in fields(Settings):
        group.add_argument("--" + field.name.replace("_", "-"), type=positive(type(field.default)),
                           default=field.default, metavar="N", help=f"default: {field.default}")
    rules.add_argument("--json", action="store_true", help="print alerts as JSON")

    command = commands.add_parser("ingest", parents=[offset], help="load log files into the database")
    command.add_argument("--log-file", required=True, type=Path, nargs="+")
    command.set_defaults(run=ingest)

    command = commands.add_parser("stats", help="show a summary of stored logs")
    command.add_argument("--chart", type=Path, help="also save the error trend as an image")
    command.set_defaults(run=stats)

    command = commands.add_parser("alerts", parents=[rules], help="find suspicious activity in stored logs")
    command.set_defaults(run=alerts)

    command = commands.add_parser("query", help="search stored logs")
    command.add_argument("--ip")
    command.add_argument("--status", type=int)
    command.add_argument("--source", choices=["web", "syslog"])
    command.add_argument("--contains", help="text to look for, ignoring case")
    command.add_argument("--since", type=when, help="UTC unless it has an offset, such as 2026-03-11T08:00")
    command.add_argument("--limit", type=positive(int), default=50, help="newest entries to show (default: 50)")
    command.add_argument("--json", action="store_true")
    command.set_defaults(run=query)

    command = commands.add_parser("watch", parents=[offset, rules], help="follow a live log and print alerts")
    command.add_argument("log_file", type=Path)
    command.add_argument("--from-start", action="store_true", help="check existing lines first")
    command.set_defaults(run=watch)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (OSError, sqlite3.Error, ImportError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
