from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Optional


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    event: str  # "FAILED" or "ACCEPTED"
    user: str
    ip: str
    port: int
    auth_method: str
    raw_line: str


FAILED_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)

ACCEPTED_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)


def parse_timestamp(mon: str, day: str, time_str: str, year: int = 2026) -> datetime:
    return datetime.strptime(f"{year} {mon} {int(day):02d} {time_str}", "%Y %b %d %H:%M:%S")


def parse_line(line: str, year: int = 2026) -> Optional[AuthEvent]:
    cleaned = line.strip()
    if not cleaned:
        return None

    for event_type, pattern in (("FAILED", FAILED_RE), ("ACCEPTED", ACCEPTED_RE)):
        match = pattern.match(cleaned)
        if match:
            data = match.groupdict()
            return AuthEvent(
                timestamp=parse_timestamp(data["mon"], data["day"], data["time"], year=year),
                host=data["host"],
                event=event_type,
                user=data["user"],
                ip=data["ip"],
                port=int(data["port"]),
                auth_method=data["method"],
                raw_line=cleaned,
            )
    return None


def parse_log_file(path: str, year: int = 2026) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            parsed = parse_line(line, year=year)
            if parsed is not None:
                events.append(parsed)
    return events


if __name__ == "__main__":
    parsed_events = parse_log_file("samples/auth.log")
    print(f"Parsed {len(parsed_events)} authentication events:")
    for item in parsed_events:
        print(f"  [{item.timestamp}] {item.event:8s} user={item.user:10s} ip={item.ip:15s} ({item.auth_method})")
