"""Abstract base class that every AuthGuard detector inherits from."""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict

from authguard.models import Alert, LogEvent


class Detector(ABC):
    """Common interface for all detectors.

    Every detector receives the same list of LogEvent objects and returns a
    list of Alert objects. Because they all share detect(), the rest of the
    program can run any detector without knowing how it works inside
    (polymorphism).
    """

    name: str = "detector"

    @abstractmethod
    def detect(self, events: list[LogEvent]) -> list[Alert]:
        """Analyse the events and return the alerts this detector found."""

    @staticmethod
    def group_by_ip(events: list[LogEvent]) -> dict[str, list[LogEvent]]:
        """Group events by IP address, each group sorted by time."""
        groups: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            groups[event.ip].append(event)
        for ip_events in groups.values():
            ip_events.sort(key=lambda e: e.timestamp)
        return dict(groups)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(name={self.name!r})"
