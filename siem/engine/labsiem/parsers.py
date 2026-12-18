"""Turn raw log lines into Events.

Each parser is a function that takes one line and returns an Event, or None
if the line isn't something it understands. To support a new log source, write
a new parser and register it in PARSERS at the bottom of this file.
"""

import re
from datetime import datetime, timezone

from .events import Event

# Linux syslog lines come in two timestamp styles:
#   classic:  "Dec 18 14:02:01 host sshd[123]: message"
#   RFC 3339: "2026-12-18T14:02:01.123456+00:00 host sshd[123]: message"
#             (the default on Debian 12+ and Ubuntu 24.04+)
SYSLOG_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
SYSLOG_RFC3339 = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2})) (?P<host>\S+) "
    r"(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

# sshd messages we care about. (?P<name>...) captures a named field.
SSH_FAILED = re.compile(
    r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_ACCEPTED = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
USERADD = re.compile(r"^new user: name=(?P<user>[^,]+),")


def _parse_syslog_time(ts: str, now: datetime | None = None) -> datetime:
    if ts[0].isdigit():
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    # Classic syslog has no year, so assume the current one.
    now = now or datetime.now(timezone.utc)
    parsed = datetime.strptime(f"{now.year} {ts}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=timezone.utc)


def parse_linux_auth(line: str, source: str = "auth.log") -> Event | None:
    """Parse a line from /var/log/auth.log (or /var/log/secure)."""
    m = SYSLOG_RFC3339.match(line) or SYSLOG_CLASSIC.match(line)
    if not m:
        return None

    prog, msg = m["prog"], m["msg"]
    event_type, user, ip = None, None, None

    if prog == "sshd":
        if hit := SSH_FAILED.match(msg):
            event_type, user, ip = "ssh_login_failed", hit["user"], hit["ip"]
        elif hit := SSH_ACCEPTED.match(msg):
            event_type, user, ip = "ssh_login_success", hit["user"], hit["ip"]
        elif hit := SSH_INVALID_USER.match(msg):
            event_type, user, ip = "ssh_invalid_user", hit["user"], hit["ip"]
    elif prog == "useradd":
        if hit := USERADD.match(msg):
            event_type, user = "user_created", hit["user"]

    # TODO (Phase 1 exercise): parse sudo lines, e.g.
    #   "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
    # into event_type "sudo_command" with the command in extra.

    if event_type is None:
        return None

    return Event(
        timestamp=_parse_syslog_time(m["ts"]),
        host=m["host"],
        source=source,
        event_type=event_type,
        message=line,
        user=user,
        src_ip=ip,
        extra={"program": prog},
    )


# source name -> parser. The agent tells the engine which source each line is from.
PARSERS = {
    "auth.log": parse_linux_auth,
    "secure": parse_linux_auth,
}


def parse_line(line: str, source: str) -> Event | None:
    parser = PARSERS.get(source)
    if parser is None:
        return None
    return parser(line.rstrip("\n"), source)
