"""MySQL storage layer for AuthGuard.

Tables: scans, events, alerts, ip_history.
ip_history is the repeat-offender memory: one row per IP, counting in how many
earlier scans that IP produced at least one alert.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable, Iterator

import mysql.connector
from dotenv import load_dotenv

from authguard.models import Alert, AttackType, LogEvent, Severity

load_dotenv()

SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS scans (
        id INT AUTO_INCREMENT PRIMARY KEY,
        created_at DATETIME NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS events (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_id INT NOT NULL,
        event_time DATETIME NOT NULL,
        ip VARCHAR(45) NOT NULL,
        username VARCHAR(64) NOT NULL,
        status VARCHAR(16) NOT NULL,
        service VARCHAR(32) NOT NULL,
        INDEX idx_events_ip (ip),
        FOREIGN KEY (scan_id) REFERENCES scans(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_id INT NOT NULL,
        ip VARCHAR(45) NOT NULL,
        attack_type VARCHAR(32) NOT NULL,
        severity VARCHAR(16) NOT NULL,
        risk_score DOUBLE NOT NULL,
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        reason TEXT NOT NULL,
        INDEX idx_alerts_ip (ip),
        FOREIGN KEY (scan_id) REFERENCES scans(id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ip_history (
        ip VARCHAR(45) PRIMARY KEY,
        offence_count INT NOT NULL DEFAULT 0,
        last_seen DATETIME NOT NULL
    )
    """,
)


@dataclass(frozen=True)
class DatabaseConfig:
    """Connection settings, read from environment variables (.env file)."""

    host: str
    port: int
    user: str
    password: str
    database: str

    @classmethod
    def from_env(cls) -> DatabaseConfig:
        """Build a config from the AUTHGUARD_DB_* environment variables."""
        return cls(
            host=os.getenv("AUTHGUARD_DB_HOST", "localhost"),
            port=int(os.getenv("AUTHGUARD_DB_PORT", "3306")),
            user=os.getenv("AUTHGUARD_DB_USER", "root"),
            password=os.getenv("AUTHGUARD_DB_PASSWORD", ""),
            database=os.getenv("AUTHGUARD_DB_NAME", "authguard"),
        )


class Database:
    """Opens connections and exposes the storage operations AuthGuard needs."""

    def __init__(self, config: DatabaseConfig | None = None) -> None:
        self._config = config or DatabaseConfig.from_env()
        self._events = EventRepository(self)
        self._alerts = AlertRepository(self)
        self._history = IPHistoryRepository(self)

    @contextmanager
    def connection(self) -> Iterator[Any]:
        """Yield an open connection, then commit, roll back, and close it."""
        conn = mysql.connector.connect(
            host=self._config.host,
            port=self._config.port,
            user=self._config.user,
            password=self._config.password,
            database=self._config.database,
        )
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize_schema(self) -> None:
        """Create all tables if they do not exist yet."""
        with self.connection() as conn:
            cursor = conn.cursor()
            for statement in SCHEMA_STATEMENTS:
                cursor.execute(statement)

    def new_scan(self) -> int:
        """Register a new scan run and return its id."""
        with self.connection() as conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO scans (created_at) VALUES (%s)", (datetime.now(),))
            return cursor.lastrowid

    def save_events(self, events: Iterable[LogEvent], scan_id: int) -> int:
        """Store parsed log events for a scan; return how many were saved."""
        return self._events.save_many(events, scan_id)

    def save_alerts(self, alerts: list[Alert], scan_id: int | None = None) -> int:
        """Store alerts and update the repeat-offender history; return the scan id.

        Call get_ip_history() BEFORE save_alerts() for the same scan, so the
        count reflects earlier scans only.
        """
        if scan_id is None:
            scan_id = self.new_scan()
        self._alerts.save_many(alerts, scan_id)
        self._history.record({alert.ip for alert in alerts}, datetime.now())
        return scan_id

    def get_ip_history(self, ip: str) -> int:
        """Return in how many earlier scans this IP produced alerts."""
        return self._history.get_count(ip)

    def get_alerts(self, scan_id: int | None = None) -> list[Alert]:
        """Return stored alerts (all, or one scan), highest risk first."""
        return self._alerts.fetch(scan_id)


class EventRepository:
    """Reads and writes rows of the events table."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save_many(self, events: Iterable[LogEvent], scan_id: int) -> int:
        rows = [
            (scan_id, e.timestamp, e.ip, e.username, e.status.value, e.service)
            for e in events
        ]
        if not rows:
            return 0
        with self._db.connection() as conn:
            cursor = conn.cursor()
            cursor.executemany(
                "INSERT INTO events (scan_id, event_time, ip, username, status, service) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                rows,
            )
        return len(rows)


class AlertRepository:
    """Reads and writes rows of the alerts table."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def save_many(self, alerts: Iterable[Alert], scan_id: int) -> int:
        rows = [
            (
                scan_id, a.ip, a.attack_type.value, a.severity.value,
                a.risk_score, a.first_seen, a.last_seen, a.reason,
            )
            for a in alerts
        ]
        if not rows:
            return 0
        with self._db.connection() as conn:
            cursor = conn.cursor()
            cursor.executemany(
                "INSERT INTO alerts (scan_id, ip, attack_type, severity, risk_score, "
                "first_seen, last_seen, reason) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                rows,
            )
        return len(rows)

    def fetch(self, scan_id: int | None = None) -> list[Alert]:
        query = (
            "SELECT ip, attack_type, severity, risk_score, first_seen, last_seen, reason "
            "FROM alerts"
        )
        params: tuple = ()
        if scan_id is not None:
            query += " WHERE scan_id = %s"
            params = (scan_id,)
        query += " ORDER BY risk_score DESC"
        with self._db.connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
        return [
            Alert(
                ip=row[0],
                attack_type=AttackType(row[1]),
                severity=Severity(row[2]),
                risk_score=float(row[3]),
                first_seen=row[4],
                last_seen=row[5],
                reason=row[6],
            )
            for row in rows
        ]


class IPHistoryRepository:
    """Repeat-offender memory: how often each IP has been flagged before."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def get_count(self, ip: str) -> int:
        with self._db.connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT offence_count FROM ip_history WHERE ip = %s", (ip,))
            row = cursor.fetchone()
        return int(row[0]) if row else 0

    def record(self, ips: Iterable[str], seen: datetime) -> None:
        with self._db.connection() as conn:
            cursor = conn.cursor()
            for ip in ips:
                cursor.execute(
                    "INSERT INTO ip_history (ip, offence_count, last_seen) "
                    "VALUES (%s, 1, %s) "
                    "ON DUPLICATE KEY UPDATE offence_count = offence_count + 1, last_seen = %s",
                    (ip, seen, seen),
                )
                
