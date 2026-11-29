"""Abstract base class for all AuthGuard detectors."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict

from authguard.models import Alert, LogEvent


class Detector(ABC):
    """Every detector takes a list of LogEvent objects and returns a list of Alert objects."""

    name: str = "detector"

    @abstractmethod
    def detect(self, events: list[LogEvent]) -> list[Alert]:
        """Analyse the events and return the alerts found."""

    @staticmethod
    def group_by_ip(events: list[LogEvent]) -> dict[str, list[LogEvent]]:
        """Group events by IP, each group sorted by time."""
        groups: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            groups[event.ip].append(event)
        for ip_events in groups.values():
            ip_events.sort(key=lambda e: e.timestamp)
        return dict(groups)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"
