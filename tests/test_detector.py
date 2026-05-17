from datetime import datetime
from app.services.log_parser import LogEvent
from app.services.detector import detect


def _make_event(tags, ip=None, username=None, msg="test"):
    return LogEvent(
        raw="raw line",
        timestamp=datetime.utcnow(),
        hostname="host",
        process="sshd",
        message=msg,
        source_ip=ip,
        username=username,
        tags=tags,
    )


def test_detect_ssh_bruteforce():
    events = [_make_event(["ssh", "ssh_fail"], ip="1.2.3.4") for _ in range(6)]
    alerts = detect(events)
    types = [a.event_type for a in alerts]
    assert "ssh_bruteforce" in types
    brute = next(a for a in alerts if a.event_type == "ssh_bruteforce")
    assert brute.level == "high"
    assert brute.source_ip == "1.2.3.4"


def test_detect_invalid_user():
    events = [_make_event(["ssh", "invalid_user"], ip="5.5.5.5", username="ghost")]
    alerts = detect(events)
    types = [a.event_type for a in alerts]
    assert "invalid_user" in types


def test_detect_sudo_fail():
    events = [_make_event(["sudo", "sudo_fail"], msg="command not allowed")]
    alerts = detect(events)
    types = [a.event_type for a in alerts]
    assert "sudo_fail" in types
    fail_alert = next(a for a in alerts if a.event_type == "sudo_fail")
    assert fail_alert.level == "high"


def test_no_bruteforce_below_threshold():
    events = [_make_event(["ssh", "ssh_fail"], ip="9.9.9.9") for _ in range(3)]
    alerts = detect(events)
    types = [a.event_type for a in alerts]
    assert "ssh_bruteforce" not in types


def test_detect_from_sample_logs():
    from app.services.log_parser import parse_file
    events = parse_file("sample_logs/auth.log")
    alerts = detect(events)
    assert len(alerts) > 0
    levels = {a.level for a in alerts}
    assert "high" in levels or "critical" in levels
