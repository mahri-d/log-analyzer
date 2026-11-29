from datetime import datetime

from authguard.models import Status
from authguard.parser import SSHLogParser, parse_logs

FAILED = "2026-11-20 03:14:07 sshd FAILED password for admin from 185.220.101.4"
ACCEPTED = "2026-11-20 09:02:15 sshd ACCEPTED password for alice from 192.168.1.20"


def test_parses_failed_line():
    event = SSHLogParser().parse_line(FAILED)
    assert event.ip == "185.220.101.4"
    assert event.username == "admin"
    assert event.status == Status.FAILED
    assert event.timestamp == datetime(2026, 11, 20, 3, 14, 7)


def test_bad_lines_are_skipped():
    parser = SSHLogParser()
    assert parser.parse_line("garbage line") is None
    assert parser.parse_line(FAILED.replace("185.220.101.4", "999.1.1.1")) is None


def test_parse_logs_merges_files_in_time_order(tmp_path):
    first = tmp_path / "a.log"
    second = tmp_path / "b.log"
    first.write_text(ACCEPTED + "\n", encoding="utf-8")
    second.write_text(FAILED + "\nnot a log line\n", encoding="utf-8")
    events = parse_logs([first, second])
    assert [e.status for e in events] == [Status.FAILED, Status.ACCEPTED]
    