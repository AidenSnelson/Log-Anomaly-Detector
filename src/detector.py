from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

from parser import AuthEvent, parse_log_file


@dataclass(frozen=True)
class SecurityAlert:
    rule_id: str
    rule_name: str
    mitre_technique: str
    severity: str  # "LOW", "MEDIUM", "HIGH"
    source_ip: str
    affected_users: list[str]
    event_count: int
    first_seen: datetime
    last_seen: datetime
    summary: str

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["first_seen"] = self.first_seen.isoformat()
        payload["last_seen"] = self.last_seen.isoformat()
        return payload


def detect_brute_force(
    events: list[AuthEvent],
    threshold: int = 5,
    window_seconds: int = 120,
) -> list[SecurityAlert]:
    window = timedelta(seconds=window_seconds)
    failures_by_ip: dict[str, deque[AuthEvent]] = defaultdict(deque)
    alerts: list[SecurityAlert] = []
    emitted_ips: set[str] = set()

    for event in events:
        if event.event != "FAILED":
            continue

        dq = failures_by_ip[event.ip]
        dq.append(event)

        while dq and (event.timestamp - dq[0].timestamp) > window:
            dq.popleft()

        if len(dq) >= threshold and event.ip not in emitted_ips:
            users = sorted({item.user for item in dq})
            alerts.append(
                SecurityAlert(
                    rule_id="RULE-001",
                    rule_name="SSH Brute-Force Burst",
                    mitre_technique="T1110.001 (Brute Force: Password Guessing)",
                    severity="HIGH",
                    source_ip=event.ip,
                    affected_users=users,
                    event_count=len(dq),
                    first_seen=dq[0].timestamp,
                    last_seen=dq[-1].timestamp,
                    summary=(
                        f"{len(dq)} failed SSH attempts from {event.ip} within "
                        f"{int((dq[-1].timestamp - dq[0].timestamp).total_seconds())}s "
                        f"targeting users: {', '.join(users)}"
                    ),
                )
            )
            emitted_ips.add(event.ip)

    return alerts


def detect_failure_then_success(
    events: list[AuthEvent],
    lookback_seconds: int = 300,
) -> list[SecurityAlert]:
    lookback = timedelta(seconds=lookback_seconds)
    recent_failures: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
    alerts: list[SecurityAlert] = []

    for event in events:
        key = (event.ip, event.user)
        if event.event == "FAILED":
            recent_failures[key].append(event)
            continue

        if event.event == "ACCEPTED":
            dq = recent_failures[key]
            while dq and (event.timestamp - dq[0].timestamp) > lookback:
                dq.popleft()

            if dq:
                first_fail = dq[0].timestamp
                fail_count = len(dq)
                alerts.append(
                    SecurityAlert(
                        rule_id="RULE-002",
                        rule_name="Failed Auth Followed by Successful Login",
                        mitre_technique="T1078 (Valid Accounts)",
                        severity="MEDIUM",
                        source_ip=event.ip,
                        affected_users=[event.user],
                        event_count=fail_count + 1,
                        first_seen=first_fail,
                        last_seen=event.timestamp,
                        summary=(
                            f"User '{event.user}' logged in from {event.ip} after "
                            f"{fail_count} failed attempt(s) within {lookback_seconds}s"
                        ),
                    )
                )
                dq.clear()

    return alerts


def run_detections(
    events: list[AuthEvent],
    brute_force_threshold: int = 5,
    window_seconds: int = 120,
    lookback_seconds: int = 300,
) -> list[SecurityAlert]:
    sorted_events = sorted(events, key=lambda item: item.timestamp)
    alerts: list[SecurityAlert] = []
    alerts.extend(
        detect_brute_force(
            sorted_events,
            threshold=brute_force_threshold,
            window_seconds=window_seconds,
        )
    )
    alerts.extend(
        detect_failure_then_success(
            sorted_events,
            lookback_seconds=lookback_seconds,
        )
    )
    return alerts


if __name__ == "__main__":
    events = parse_log_file("samples/auth.log")
    findings = run_detections(events)
    print(f"Generated {len(findings)} alert(s):")
    for alert in findings:
        print(f"  [{alert.severity}] {alert.rule_id} | {alert.mitre_technique} | {alert.summary}")
