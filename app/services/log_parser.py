"""
Parse Linux auth.log lines into structured events.
Handles SSH, sudo, PAM, and generic syslog patterns.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class LogEvent:
    raw: str
    timestamp: Optional[datetime]
    hostname: str
    process: str
    message: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    tags: list[str] = field(default_factory=list)


# auth.log line: "May 17 10:23:01 hostname sshd[1234]: message"
_LINE_RE = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>\S+?)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_RE = re.compile(r"(?:user|invalid user|for)\s+(\S+)", re.IGNORECASE)
_YEAR = datetime.utcnow().year


def parse_line(line: str) -> Optional[LogEvent]:
    line = line.strip()
    if not line:
        return None
    m = _LINE_RE.match(line)
    if not m:
        return None

    try:
        ts = datetime.strptime(
            f"{_YEAR} {m['month']} {m['day']} {m['time']}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        ts = None

    msg = m["msg"]
    ip_match = _IP_RE.search(msg)
    user_match = _USER_RE.search(msg)

    event = LogEvent(
        raw=line,
        timestamp=ts,
        hostname=m["host"],
        process=m["proc"],
        message=msg,
        source_ip=ip_match.group() if ip_match else None,
        username=user_match.group(1) if user_match else None,
    )

    # Tag classification
    proc_lower = m["proc"].lower()
    msg_lower = msg.lower()

    if "sshd" in proc_lower:
        event.tags.append("ssh")
        if "failed" in msg_lower or "failure" in msg_lower:
            event.tags.append("ssh_fail")
        if "invalid user" in msg_lower:
            event.tags.append("invalid_user")
        if "accepted" in msg_lower:
            event.tags.append("ssh_success")
    if "sudo" in proc_lower:
        event.tags.append("sudo")
        if "command not allowed" in msg_lower or "incorrect password" in msg_lower:
            event.tags.append("sudo_fail")
    if "passwd" in msg_lower or "password changed" in msg_lower:
        event.tags.append("passwd_change")
    if "session opened" in msg_lower:
        event.tags.append("session_open")
    if "session closed" in msg_lower:
        event.tags.append("session_close")

    return event


def parse_file(path: str) -> list[LogEvent]:
    events: list[LogEvent] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                ev = parse_line(line)
                if ev:
                    events.append(ev)
    except FileNotFoundError:
        pass
    return events
