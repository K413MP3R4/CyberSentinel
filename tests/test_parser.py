from app.services.log_parser import parse_line, parse_file


def test_parse_valid_ssh_fail():
    line = "May 17 08:01:01 webserver sshd[3021]: Failed password for root from 192.168.1.1 port 22 ssh2"
    ev = parse_line(line)
    assert ev is not None
    assert "ssh_fail" in ev.tags
    assert ev.source_ip == "192.168.1.1"


def test_parse_invalid_user():
    line = "May 17 08:01:16 webserver sshd[3029]: Invalid user admin from 10.0.0.50 port 54321"
    ev = parse_line(line)
    assert ev is not None
    assert "invalid_user" in ev.tags
    assert ev.username == "admin"
    assert ev.source_ip == "10.0.0.50"


def test_parse_sudo():
    line = "May 17 08:05:00 webserver sudo[3100]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/ls"
    ev = parse_line(line)
    assert ev is not None
    assert "sudo" in ev.tags


def test_parse_empty_line():
    assert parse_line("") is None


def test_parse_malformed_line():
    assert parse_line("this is not a valid log line") is None


def test_parse_file_demo():
    events = parse_file("sample_logs/auth.log")
    assert len(events) > 10
