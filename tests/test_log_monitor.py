import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from log_monitor.cli import main
from log_monitor.database import LogStore
from log_monitor.detection import Detector, PerIpRule, Settings, detect
from log_monitor.follow import follow
from log_monitor.parser import parse_line
from log_monitor.report import error_trend, printable

LOGS = Path(__file__).resolve().parents[1] / "logs"
WEB, SYSLOG = LOGS / "sample_apache.log", LOGS / "sample_syslog.log"
NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
T0 = datetime(2026, 3, 11, 8, tzinfo=timezone.utc)


def web(seconds=0, ip="203.0.113.1", status=200, request="GET / HTTP/1.1"):
    time = T0 + timedelta(seconds=seconds)
    return f'{ip} - - [{time:%d/%b/%Y:%H:%M:%S} +0000] "{request}" {status} 10'


def ssh(message, time="Mar 11 08:00:00"):
    return parse_line(f"{time} srv sshd[1]: {message}", NOW)


def alerts_for(*lines, settings=Settings()):
    return [(a.type, a.source, a.count) for a in detect((parse_line(line, NOW) for line in lines), settings)]


def incidents(path):
    return alerts_for(*path.read_text().splitlines())


# Parsing


def test_access_log_fields():
    r = parse_line('::1 - bob smith [11/Mar/2026:13:30:00 +0530] "GET /a HTTP/1.1" 304 - "-" "Mozilla"')
    assert (r["ip"], r["request"], r["status"], r["size"]) == ("::1", "GET /a HTTP/1.1", 304, None)
    assert r["time"] == T0


@pytest.mark.parametrize("request_text", ["-", r"\x16\x03\x01", "GET /a b HTTP/1.1", r"GET /\"x\" HTTP/1.1", ""])
def test_malformed_requests_are_kept(request_text):
    assert parse_line(web(status=400, request=request_text))["request"] == request_text


def test_iso_syslog():
    r = parse_line("2026-03-11T13:30:00.000000+05:30 srv sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2")
    assert (r["time"], r["ip"], r["event"], r["host"]) == (T0, "203.0.113.9", "failed_login", "srv")


@pytest.mark.parametrize("line", [
    "", "hello", '1.1.1.1 - - [99/Foo/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 1', "Foo 11 08:00:00 s p: m",
    "2026-99-99T00:00:00 s p: m",
])
def test_unusable_lines_return_none(line):
    assert parse_line(line) is None


@pytest.mark.parametrize("text,now,year", [
    ("Dec 31 23:59:59", datetime(2027, 1, 2), 2026),
    ("Jan  1 00:00:01", datetime(2026, 12, 31, 23, 59), 2027),  # server clock slightly ahead
    ("Feb 29 10:00:00", datetime(2026, 6, 1), 2024),
])
def test_syslog_year(text, now, year):
    r = parse_line(f"{text} srv app: hi", now.replace(tzinfo=timezone.utc))
    assert r["time"].year == year


def test_offset_applies_only_to_times_without_one():
    ist = timezone(timedelta(hours=5, minutes=30))
    assert parse_line("Mar 11 13:30:00 srv app: hi", NOW, ist)["time"] == T0
    assert parse_line(web(), NOW, ist)["time"] == T0


def test_username_cannot_fake_the_source_ip():
    r = ssh("Failed password for invalid user x from 192.0.2.1 from 203.0.113.9 port 1 ssh2")
    assert r["ip"] == "203.0.113.9"


def test_only_password_failures_are_failed_logins():
    assert ssh("Accepted password for bob from 192.0.2.1 port 1 ssh2")["event"] is None
    assert ssh("Failed publickey for bob from 192.0.2.1 port 1 ssh2")["event"] is None
    assert parse_line(web(status=403))["event"] is None
    assert parse_line(web(status=401))["event"] == "failed_login"


# Detection


def test_every_web_incident_in_the_sample_is_found_and_nothing_else():
    found = incidents(WEB)
    assert sorted((kind, source) for kind, source, _ in found) == [
        ("failed_logins", "203.0.113.50"),
        ("high_error_rate", "all web traffic"),
        ("high_volume", "198.51.100.200"),
        ("probing", "203.0.113.77"),
    ]
    assert ("failed_logins", "203.0.113.50", 14) in found
    assert ("probing", "203.0.113.77", 12) in found


def test_ssh_attack_in_the_sample_is_found_and_nothing_else():
    assert incidents(SYSLOG) == [("failed_logins", "198.51.100.23", 20)]


def test_threshold_and_window_edges():
    login = [web(s, status=401) for s in (0, 150, 300, 450, 600)]
    assert alerts_for(*login[:4]) == []
    assert alerts_for(*login) == [("failed_logins", "203.0.113.1", 5)]
    assert alerts_for(*login[:4], web(601, status=401)) == []
    assert alerts_for(*login[:3], settings=Settings(failed_logins=3)) == [("failed_logins", "203.0.113.1", 3)]


def test_failures_from_different_addresses_are_not_added_up():
    assert alerts_for(*(web(i, f"203.0.113.{i}", 401) for i in range(9))) == []


def test_a_second_burst_is_a_second_alert():
    burst = [web(i, status=401) for i in range(6)]
    later = [web(7200 + i, status=401) for i in range(7)]
    assert [count for *_, count in alerts_for(*burst, *later)] == [6, 7]


def test_error_rate_needs_enough_requests_and_server_errors():
    assert alerts_for(*(web(i, f"203.0.113.{i}", 500) for i in range(19))) == []
    assert alerts_for(*(web(i, f"203.0.113.{i}", 404) for i in range(40))) == []
    assert [a[0] for a in alerts_for(*(web(i, f"203.0.113.{i}", 500) for i in range(20)))] == ["high_error_rate"]


def test_idle_addresses_are_forgotten():
    rule = PerIpRule("x", lambda r: True, threshold=5, minutes=1)
    rule.MAX_TRACKED = 3
    for i in range(3):
        rule.feed(parse_line(web(0, f"203.0.113.{i}")))
    rule.feed(parse_line(web(300, "203.0.113.99")))
    assert list(rule.times) == ["203.0.113.99"]


# Storage and reports


def test_loading_again_adds_only_new_lines(tmp_path):
    lines = [web(0, status=401)] * 3  # identical lines are separate events
    with LogStore(tmp_path / "a" / "x.db") as store:
        assert store.add_file(map(parse_line, lines)) == 3
        assert store.add_file(map(parse_line, lines)) == 0
        assert store.add_file(map(parse_line, [*lines, lines[0], web(5)])) == 2
        assert len(list(store.query())) == 5


def test_query_filters(tmp_path):
    with LogStore(tmp_path / "x.db") as store:
        store.add_file(map(parse_line, [web(0), web(10, "192.0.2.5", 404, "GET /100% HTTP/1.1"), web(20)]))
        assert [r["ip"] for r in store.query(status=404)] == ["192.0.2.5"]
        assert len(list(store.query(contains="/100% http"))) == 1
        assert len(list(store.query(since=T0 + timedelta(seconds=10)))) == 2
        assert [r["time"] for r in store.query(limit=1)] == [T0 + timedelta(seconds=20)]
        assert list(store.query(ip="x' OR '1'='1")) == []


@pytest.mark.parametrize("span", [0, 1, 600, 7200, 86400, 40 * 86400, 4000 * 86400])
def test_trend_covers_any_time_span(span):
    trend = error_trend([T0, T0 + timedelta(seconds=span)])
    assert len(trend) <= 26
    assert sum(count for _, count in trend) == 2


def test_control_codes_are_not_printed():
    assert printable("a\x1b[2Jb\nc") == r"a\x1b[2Jb\nc"


# Live logs


def test_follow_handles_partial_lines_and_rotation(tmp_path):
    log = tmp_path / "live.log"
    log.write_bytes(b"old\n")

    def append(data):
        with log.open("ab") as file:
            file.write(data)

    def rotate():
        log.rename(tmp_path / "live.log.1")
        log.write_bytes(b"new file, first line\n")

    steps = iter([lambda: append(b"one\nhal"), lambda: append(b"f\n"), rotate, log.unlink,
                  lambda: log.write_bytes(b"back\n"), lambda: log.write_bytes(b"cut\n"[:0]), lambda: append(b"end\n")])

    def keep_going():
        step = next(steps, None)
        if step:
            step()
        return step is not None

    assert list(follow(log, interval=0, keep_going=keep_going)) == [
        "one", "half", "new file, first line", "back", "end"]


def test_watch_alerts_once_at_the_moment_it_starts():
    detector = Detector()
    raised = [i for i in range(12) if detector.feed(parse_line(web(i, status=401)))]
    assert raised == [4]


# Command line


def test_command_line(tmp_path, capsys):
    db = ["--db", str(tmp_path / "x.db")]
    bad = tmp_path / "bad.log"
    bad.write_text("what is this\x1b[2J\n" + web() + "\n")

    assert main([*db, "alerts"]) == 0
    assert "No alerts." in capsys.readouterr().out

    assert main([*db, "ingest", "--log-file", str(WEB), str(SYSLOG), str(bad)]) == 0
    output = capsys.readouterr().out
    assert "1 new, 0 already loaded, 1 not recognised" in output
    assert "\x1b" not in output

    assert main([*db, "alerts", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 5

    assert main([*db, "stats", "--chart", str(tmp_path / "c" / "errors.png")]) == 0
    assert "Failed logins: 39" in capsys.readouterr().out
    assert (tmp_path / "c" / "errors.png").stat().st_size > 0

    assert main([*db, "query", "--ip", "203.0.113.77", "--status", "403"]) == 0
    assert "/admin" in capsys.readouterr().out

    assert main([*db, "ingest", "--log-file", "missing.log"]) == 1
    assert "Error:" in capsys.readouterr().err
