"""Turns log lines into records.

Supports Apache/Nginx access logs (common and combined) and syslog, both the classic
"Mar 11 08:00:00" style and the ISO-dated style used by newer Linux systems.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone, tzinfo

FAILED_LOGIN = "failed_login"

# The request is whatever is inside the quotes. Scanners often send something that is not HTTP.
ACCESS = re.compile(
    r'(?P<ip>\S+) \S+ .*?\[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
)
SYSLOG = re.compile(
    r"(?:<\d+>)?(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"(?P<host>\S+) (?P<process>[^\s:\[]+)(?:\[\d+\])?: ?(?P<message>.*)"
)
# rsyslog can fold identical lines into "message repeated 5 times: [ ... ]".
REPEATED = re.compile(r"message repeated (\d{1,9}) times: \[ ?(.*)\]$")
SSH_FAILURE = re.compile(r"Failed (?:password|keyboard-interactive/pam) for ")
FROM_IP = re.compile(r"\bfrom (\S+)")


def parse_line(line: str, now: datetime | None = None, local_tz: tzinfo = timezone.utc) -> dict | None:
    """Parse one line, or return None if the format is not recognised.

    ``local_tz`` is used for timestamps that carry no timezone of their own.
    """
    line = line.strip()
    now = now or datetime.now(timezone.utc)
    try:
        return _parse_access(line, local_tz) or _parse_syslog(line, now, local_tz)
    except ValueError:  # impossible date
        return None


def _record(source: str, raw: str, time: datetime, local_tz: tzinfo, **fields) -> dict:
    if time.tzinfo is None:
        time = time.replace(tzinfo=local_tz)
    empty = dict.fromkeys(("ip", "host", "process", "request", "status", "size", "message", "event"))
    return {**empty, "source": source, "raw": raw, "time": time.astimezone(timezone.utc), "count": 1, **fields}


def _parse_access(line: str, local_tz: tzinfo) -> dict | None:
    match = ACCESS.match(line)
    if not match:
        return None
    text = match["time"]
    time = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z" if " " in text else "%d/%b/%Y:%H:%M:%S")
    status = int(match["status"])
    return _record(
        "web", line, time, local_tz,
        ip=match["ip"],
        request=match["request"],
        status=status,
        size=None if match["size"] == "-" else int(match["size"]),
        event=FAILED_LOGIN if status == 401 else None,
    )


def _parse_syslog(line: str, now: datetime, local_tz: tzinfo) -> dict | None:
    match = SYSLOG.match(line)
    if not match:
        return None
    text, message = match["time"], match["message"]
    time = datetime.fromisoformat(text) if text[0].isdigit() else _add_year(text, now, local_tz)

    count = 1
    repeated = REPEATED.match(message)
    if repeated:
        count, message = int(repeated[1]), repeated[2]

    return _record(
        "syslog", line, time, local_tz,
        host=match["host"],
        process=match["process"],
        message=message,
        ip=_source_ip(message),
        event=FAILED_LOGIN if SSH_FAILURE.match(message) else None,
        count=count,
    )


def _add_year(text: str, now: datetime, local_tz: tzinfo) -> datetime:
    """Classic syslog has no year, so use the latest one that is not in the future."""
    latest = now + timedelta(days=1)  # allow for clock differences
    for year in range(latest.year, latest.year - 9, -1):  # leap days can be 8 years apart
        try:
            time = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=local_tz)
        except ValueError:
            continue
        if time <= latest:
            return time
    raise ValueError(f"Not a date: {text}")


def _source_ip(message: str) -> str | None:
    # sshd writes the last "from". An earlier one could be part of a made-up username.
    for candidate in reversed(FROM_IP.findall(message)):
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None
