"""
Detection engine — applies rules to parsed log events and produces alerts.
All detections are purely defensive (read-only log analysis).
"""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from app.services.log_parser import LogEvent
from app.schemas import AlertCreate
from app.config import get_settings

settings = get_settings()


def _alert(
    title: str,
    description: str,
    level: str,
    event_type: str,
    timestamp: datetime,
    source_ip: Optional[str] = None,
    raw_line: Optional[str] = None,
) -> AlertCreate:
    return AlertCreate(
        title=title,
        description=description,
        level=level,
        event_type=event_type,
        source_ip=source_ip,
        timestamp=timestamp,
        raw_line=raw_line,
    )


def detect(events: list[LogEvent]) -> list[AlertCreate]:
    alerts: list[AlertCreate] = []

    # --- Rule 1: SSH brute-force (N failures from same IP) ---
    ssh_fails: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if "ssh_fail" in ev.tags and ev.source_ip:
            ssh_fails[ev.source_ip].append(ev)

    alerted_ips: set[str] = set()
    for ip, fails in ssh_fails.items():
        if len(fails) >= settings.ssh_fail_threshold and ip not in alerted_ips:
            alerted_ips.add(ip)
            last = fails[-1]
            alerts.append(_alert(
                title=f"SSH Brute-Force detected from {ip}",
                description=(
                    f"{len(fails)} failed SSH login attempts from {ip}. "
                    "Possible brute-force attack."
                ),
                level="high",
                event_type="ssh_bruteforce",
                timestamp=last.timestamp or datetime.utcnow(),
                source_ip=ip,
                raw_line=last.raw,
            ))

    # --- Rule 2: Invalid/unknown user login attempt ---
    seen_invalid: set[tuple] = set()
    for ev in events:
        if "invalid_user" in ev.tags:
            key = (ev.source_ip, ev.username)
            if key not in seen_invalid:
                seen_invalid.add(key)
                alerts.append(_alert(
                    title=f"Login attempt with unknown user '{ev.username}'",
                    description=(
                        f"SSH login attempt for non-existent user '{ev.username}' "
                        f"from {ev.source_ip}."
                    ),
                    level="medium",
                    event_type="invalid_user",
                    timestamp=ev.timestamp or datetime.utcnow(),
                    source_ip=ev.source_ip,
                    raw_line=ev.raw,
                ))

    # --- Rule 3: Suspicious sudo usage ---
    for ev in events:
        if "sudo_fail" in ev.tags:
            alerts.append(_alert(
                title="Failed sudo attempt",
                description=(
                    f"A sudo command failed: {ev.message[:200]}. "
                    "Could indicate privilege escalation attempt."
                ),
                level="high",
                event_type="sudo_fail",
                timestamp=ev.timestamp or datetime.utcnow(),
                source_ip=ev.source_ip,
                raw_line=ev.raw,
            ))
        elif "sudo" in ev.tags and "sudo_fail" not in ev.tags:
            alerts.append(_alert(
                title="Sudo command executed",
                description=f"Privileged command via sudo: {ev.message[:200]}",
                level="low",
                event_type="sudo_exec",
                timestamp=ev.timestamp or datetime.utcnow(),
                source_ip=ev.source_ip,
                raw_line=ev.raw,
            ))

    # --- Rule 4: Password change detected ---
    for ev in events:
        if "passwd_change" in ev.tags:
            alerts.append(_alert(
                title="Password change detected",
                description=f"A password was changed: {ev.message[:200]}",
                level="medium",
                event_type="passwd_change",
                timestamp=ev.timestamp or datetime.utcnow(),
                source_ip=ev.source_ip,
                raw_line=ev.raw,
            ))

    # --- Rule 5: Event spike detection ---
    if events:
        window = timedelta(seconds=settings.event_spike_window_seconds)
        timed = [ev for ev in events if ev.timestamp]
        timed.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type]

        for i, ev in enumerate(timed):
            count = sum(
                1 for other in timed
                if ev.timestamp <= other.timestamp <= ev.timestamp + window  # type: ignore[operator]
            )
            if count >= settings.event_spike_threshold:
                alerts.append(_alert(
                    title=f"Event spike: {count} events in {settings.event_spike_window_seconds}s",
                    description=(
                        f"Abnormal activity: {count} log events in "
                        f"{settings.event_spike_window_seconds} seconds window."
                    ),
                    level="critical",
                    event_type="event_spike",
                    timestamp=ev.timestamp,
                    raw_line=ev.raw,
                ))
                break  # one alert per analysis run

    return alerts
