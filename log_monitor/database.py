"""SQLite storage for parsed records."""

from __future__ import annotations

import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "data" / "logs.db"

FIELDS = ("source", "time", "ip", "host", "process", "request", "status", "size", "message", "event", "count", "raw")


class LogStore:
    def __init__(self, path: Path = DEFAULT_PATH):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        # "copy" numbers identical lines within a file. Real logs do repeat lines, so the text
        # alone is not unique, but the 2nd copy in a file that is loaded again is still the 2nd copy.
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY,
                source TEXT NOT NULL, time TEXT NOT NULL, ip TEXT, host TEXT, process TEXT,
                request TEXT, status INTEGER, size INTEGER, message TEXT, event TEXT,
                count INTEGER NOT NULL, raw TEXT NOT NULL, copy INTEGER NOT NULL,
                UNIQUE (raw, copy)
            )"""
        )

    def __enter__(self) -> LogStore:
        return self

    def __exit__(self, *_) -> None:
        self.conn.close()

    def add_file(self, records: Iterable[dict]) -> int:
        """Store the records of one file, skipping those already stored. Returns how many were new."""
        copies: Counter[str] = Counter()
        before = self.conn.total_changes
        with self.conn:
            for record in records:
                copies[record["raw"]] += 1
                row = {**record, "time": _to_text(record["time"]), "copy": copies[record["raw"]]}
                self.conn.execute(
                    f"INSERT OR IGNORE INTO entries ({', '.join(FIELDS)}, copy) "
                    f"VALUES ({', '.join(':' + f for f in FIELDS)}, :copy)",
                    row,
                )
        return self.conn.total_changes - before

    def query(
        self, *, ip: str | None = None, status: int | None = None, source: str | None = None,
        contains: str | None = None, since: datetime | None = None, limit: int | None = None,
    ) -> Iterator[dict]:
        """Yield matching records, oldest first. ``limit`` keeps the newest ones."""
        filters = {
            "ip = ?": ip,
            "status = ?": status,
            "source = ?": source,
            "instr(lower(raw), lower(?)) > 0": contains,
            "time >= ?": since and _to_text(since),
        }
        used = {sql: value for sql, value in filters.items() if value is not None}
        where = f"WHERE {' AND '.join(used)}" if used else ""
        rows = self.conn.execute(
            f"SELECT * FROM (SELECT * FROM entries {where} ORDER BY time DESC, id DESC LIMIT ?) ORDER BY time, id",
            (*used.values(), -1 if limit is None else limit),
        )
        for row in rows:
            yield {**{f: row[f] for f in FIELDS}, "time": datetime.fromisoformat(row["time"])}


def _to_text(time: datetime) -> str:
    # Records are always UTC, and a fixed number of digits makes text order the same as time order.
    return time.isoformat(timespec="microseconds")
