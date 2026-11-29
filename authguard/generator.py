"""Synthetic SSH authentication log generator.

Writes a log file with normal logins and injected attacks, plus labels.json
(the ground truth used for evaluation).
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterator

import numpy as np

from authguard.models import AttackType, Status

# (time, ip, username, status)
LogRecord = tuple[datetime, str, str, Status]

DEFAULT_CONFIG: dict = {
    "log_path": "data/auth.log",
    "labels_path": "data/labels.json",
    "start": "2026-11-20 00:00:00",
    "days": 1,
    "num_users": 20,
    "logins_per_user_per_day": 6,
    "typo_rate": 0.05,
    "attacks": {
        "brute_force": 3,
        "password_spray": 2,
        "breach_after_failures": 2,
        "anomaly": 2,
    },
    "seed": 42,
}

USER_POOL = [
    "alice", "bob", "carol", "dave", "emre", "fatma", "george", "hana",
    "ivan", "julia", "kemal", "leyla", "mehmet", "nina", "omar", "pinar",
    "rida", "selin", "tom", "umut", "vera", "will", "yusuf", "zeynep",
]
COMMON_TARGETS = ["root", "admin", "test", "user",
                  "oracle", "ubuntu", "guest", "postgres"]


class LogGenerator:
    """Creates synthetic SSH login traffic with labelled attacks."""

    def __init__(self, config: dict | None = None) -> None:
        self.config = {**DEFAULT_CONFIG, **(config or {})}
        seed = self.config["seed"]
        self.rng = np.random.default_rng(seed)
        random.seed(seed)

        self.start = datetime.fromisoformat(self.config["start"])
        self.end = self.start + timedelta(days=self.config["days"])

        names = USER_POOL[: self.config["num_users"]]
        names += [f"user{i}" for i in range(len(names),
                                            self.config["num_users"])]
        # each normal user logs in from a fixed office IP
        self.users: dict[str, str] = {
            name: f"192.168.1.{i + 10}" for i, name in enumerate(names)
        }

        self.labels: list[dict] = []
        self._used_ips: set[str] = set(self.users.values())

    def normal_traffic(self) -> Iterator[LogRecord]:
        """Ordinary logins during working hours, with occasional typos."""
        for day in range(self.config["days"]):
            day_start = self.start + timedelta(days=day)
            for name, ip in self.users.items():
                for _ in range(self.rng.poisson(self.config["logins_per_user_per_day"])):
                    hour = float(np.clip(self.rng.normal(13, 2.5), 7, 20))
                    t = day_start + timedelta(hours=hour)
                    if self.rng.random() < self.config["typo_rate"]:
                        yield (t, ip, name, Status.FAILED)
                        t += timedelta(seconds=int(self.rng.integers(3, 20)))
                    yield (t, ip, name, Status.ACCEPTED)

    def brute_force(self, ip: str) -> Iterator[LogRecord]:
        """Many fast guesses against root or admin."""
        t = self._random_time()
        target = random.choice(["root", "admin"])
        for _ in range(int(self.rng.integers(20, 60))):
            t += timedelta(seconds=float(self.rng.uniform(0.5, 3)))
            yield (t, ip, target, Status.FAILED)

    def password_spray(self, ip: str) -> Iterator[LogRecord]:
        """One slow guess each against many usernames."""
        t = self._random_time()
        candidates = list(self.users) + COMMON_TARGETS
        for username in random.sample(candidates, k=min(len(candidates), 15)):
            t += timedelta(seconds=float(self.rng.uniform(5, 30)))
            yield (t, ip, username, Status.FAILED)

    def breach_after_failures(self, ip: str) -> Iterator[LogRecord]:
        """Repeated failures on a real user, then a successful login."""
        t = self._random_time()
        victim = random.choice(list(self.users))
        for _ in range(int(self.rng.integers(10, 30))):
            t += timedelta(seconds=float(self.rng.uniform(1, 4)))
            yield (t, ip, victim, Status.FAILED)
        t += timedelta(seconds=float(self.rng.uniform(1, 4)))
        yield (t, ip, victim, Status.ACCEPTED)

    def anomaly(self, ip: str) -> Iterator[LogRecord]:
        """Stolen credentials: night-time logins as several users, no failures."""
        day = int(self.rng.integers(0, self.config["days"]))
        t = self.start + \
            timedelta(days=day, hours=float(self.rng.uniform(1, 4)))
        for username in random.sample(list(self.users), k=4):
            t += timedelta(minutes=float(self.rng.uniform(1, 10)))
            yield (t, ip, username, Status.ACCEPTED)

    def _random_time(self) -> datetime:
        # leave one hour at the end so the attack fits in the period
        total_seconds = int((self.end - self.start).total_seconds()) - 3600
        return self.start + timedelta(seconds=int(self.rng.integers(0, total_seconds)))

    def _new_attacker_ip(self) -> str:
        """Random external IP that has not been used yet."""
        while True:
            ip = ".".join(str(int(x))
                          for x in self.rng.integers(1, 255, size=4))
            if not ip.startswith(("10.", "127.", "192.168.")) and ip not in self._used_ips:
                self._used_ips.add(ip)
                return ip

    def _labelled(
        self, ip: str, attack_type: AttackType, records: Iterator[LogRecord]
    ) -> Iterator[LogRecord]:
        """Pass attack events through and save a ground-truth label for them."""
        first = last = None
        for record in records:
            first = first or record[0]
            last = record[0]
            yield record
        self.labels.append({
            "ip": ip,
            "attack_type": attack_type.value,
            "first_seen": f"{first:%Y-%m-%d %H:%M:%S}",
            "last_seen": f"{last:%Y-%m-%d %H:%M:%S}",
        })

    @staticmethod
    def format_line(record: LogRecord) -> str:
        t, ip, username, status = record
        return f"{t:%Y-%m-%d %H:%M:%S} sshd {status.value} password for {username} from {ip}"

    def generate(self) -> tuple[Path, Path]:
        """Build all traffic, write the log and labels, return both paths."""
        attack_makers: dict[AttackType, Callable[[str], Iterator[LogRecord]]] = {
            AttackType.BRUTE_FORCE: self.brute_force,
            AttackType.PASSWORD_SPRAY: self.password_spray,
            AttackType.BREACH_AFTER_FAILURES: self.breach_after_failures,
            AttackType.ANOMALY: self.anomaly,
        }

        records = list(self.normal_traffic())
        for attack_type, make_attack in attack_makers.items():
            for _ in range(self.config["attacks"].get(attack_type.value, 0)):
                ip = self._new_attacker_ip()
                records.extend(self._labelled(
                    ip, attack_type, make_attack(ip)))
        records.sort(key=lambda r: r[0])

        log_path = Path(self.config["log_path"])
        labels_path = Path(self.config["labels_path"])
        log_path.parent.mkdir(parents=True, exist_ok=True)

        with log_path.open("w", encoding="utf-8") as f:
            for record in records:
                f.write(self.format_line(record) + "\n")
        with labels_path.open("w", encoding="utf-8") as f:
            json.dump(self.labels, f, indent=2)

        return log_path, labels_path


def generate_logs(config: dict | None = None) -> tuple[Path, Path]:
    """Write a log file and labels.json, return their paths."""
    return LogGenerator(config).generate()


if __name__ == "__main__":
    log_file, labels_file = generate_logs()
    print(f"Wrote {log_file} and {labels_file}")
