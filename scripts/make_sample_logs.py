"""Rebuilds logs/sample_*.log: a normal morning with five known incidents mixed in.

All addresses come from ranges reserved for documentation.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

DAY = datetime(2026, 3, 11)
LOGS = Path(__file__).resolve().parents[1] / "logs"
rng = random.Random(7)


def at(hour: int, minute: int = 0, second: float = 0) -> datetime:
    return DAY + timedelta(hours=hour, minutes=minute, seconds=second)


def web(time, ip, request, status, size=None):
    size = rng.randint(200, 9000) if size is None else size
    return time, f'{ip} - - [{time:%d/%b/%Y:%H:%M:%S} +0000] "{request}" {status} {size} "-" "Mozilla/5.0"'


def access_log():
    visitors = [f"192.0.2.{n}" for n in range(10, 40)]
    pages = ["/", "/index.html", "/products", "/about", "/cart", "/static/app.css", "/api/items"]
    lines = []
    for _ in range(700):
        time = at(8, 0, rng.uniform(0, 7200))
        status = rng.choices([200, 304, 404], [90, 7, 3])[0]
        # Incident 1: the server fails for four minutes
        if at(9, 30) <= time < at(9, 34) and rng.random() < 0.7:
            status = 503
        lines.append(web(time, rng.choice(visitors), f"GET {rng.choice(pages)} HTTP/1.1", status))

    # Not an incident: someone mistypes their password twice
    lines += [web(at(8, 20, s), "192.0.2.15", "POST /login HTTP/1.1", c) for s, c in ((0, 401), (9, 401), (20, 200))]

    # Incident 2: password guessing on the web login
    lines += [web(at(8, 40, i * 3), "203.0.113.50", "POST /login HTTP/1.1", 401, 512) for i in range(14)]

    # Incident 3: a scanner looks for known weak spots, and sends bytes that are not HTTP
    paths = ["/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/", "/admin", "/backup.zip", "/server-status",
             "/cgi-bin/test", "/config.json", "/xmlrpc.php", "/actuator/env"]
    lines += [web(at(9, 5, i * 2), "203.0.113.77", f"GET {p} HTTP/1.1", 403 if p == "/admin" else 404, 196)
              for i, p in enumerate(paths)]
    lines.append(web(at(9, 5, 30), "203.0.113.77", r"\x16\x03\x01\x02", 400, 226))

    # Incident 4: a flood of requests from one address
    lines += [web(at(9, 50, i / 4), "198.51.100.200", "GET /api/items HTTP/1.1", 200) for i in range(160)]
    return lines


def syslog():
    def entry(time, process, message):
        return time, f"{time:%b} {time.day:>2} {time:%H:%M:%S} myserver {process}: {message}"

    lines = [entry(at(8, m), f"CRON[{900 + m}]", "(root) CMD (/usr/local/bin/backup.sh)") for m in range(0, 60, 10)]
    for minute, user, results in ((3, "bob", "FA"), (17, "alice", "A"), (41, "carol", "FFA")):
        for i, result in enumerate(results):
            word = "Failed" if result == "F" else "Accepted"
            lines.append(entry(at(8, minute, i * 6), f"sshd[{2000 + minute}]",
                               f"{word} password for {user} from 192.0.2.17 port 60{minute:03} ssh2"))

    # Incident 5: password guessing over SSH, partly folded by rsyslog
    for i, user in enumerate(["admin", "root", "test", "oracle", "ubuntu", "git", "postgres", "pi"]):
        who = "root" if user == "root" else f"invalid user {user}"
        lines.append(entry(at(8, 30, i * 2), "sshd[1234]",
                           f"Failed password for {who} from 198.51.100.23 port 60234 ssh2"))
    lines.append(entry(at(8, 30, 20), "sshd[1234]", "message repeated 12 times: "
                       "[ Failed password for root from 198.51.100.23 port 60234 ssh2]"))
    return lines


for name, entries in (("sample_apache.log", access_log()), ("sample_syslog.log", syslog())):
    text = "".join(f"{line}\n" for _, line in sorted(entries, key=lambda e: e[0]))
    (LOGS / name).write_text(text, encoding="utf-8", newline="\n")
