"""Regex parsers that turn raw authentication log lines into LogEvent objects."""
from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

from authguard.models import LogEvent, Status


class BaseParser(ABC):
    """Common interface: turn one raw line into a LogEvent, or None."""

    @abstractmethod
    def parse_line(self, line: str) -> LogEvent | None:
        """Return the event for a line, or None if the line does not match."""

    def parse_file(self, path: str | Path) -> Iterator[LogEvent]:
        """Lazily yield events from a log file, skipping lines that do not match."""
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                event = self.parse_line(line)
                if event is not None:
                    yield event


class SSHLogParser(BaseParser):
    """Parses lines such as:
    2026-11-20 03:14:07 sshd FAILED password for admin from 185.220.101.4
    """

    PATTERN = re.compile(
        r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
        r"(?P<service>\w+)\s+"
        r"(?P<status>FAILED|ACCEPTED)\s+password for\s+"
        r"(?P<username>\S+)\s+from\s+"
        r"(?P<ip>\S+)\s*$",
        re.IGNORECASE,
    )
    TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

    def parse_line(self, line: str) -> LogEvent | None:
        match = self.PATTERN.match(line.strip())
        if match is None:
            return None
        try:
            ipaddress.ip_address(match["ip"])
            timestamp = datetime.strptime(match["timestamp"], self.TIME_FORMAT)
        except ValueError:
            return None
        return LogEvent(
            timestamp=timestamp,
            ip=match["ip"],
            username=match["username"],
            status=Status(match["status"].upper()),
            service=match["service"],
        )


def parse_logs(
    paths: Iterable[str | Path],
    parser: BaseParser | None = None,
    max_workers: int = 4,
) -> list[LogEvent]:
    """Parse several log files in parallel and return all events sorted by time."""
    parser = parser or SSHLogParser()
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        batches = list(pool.map(lambda p: list(parser.parse_file(p)), list(paths)))
    events = [event for batch in batches for event in batch]
    events.sort(key=lambda e: e.timestamp)
    return events
