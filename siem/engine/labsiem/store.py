"""SQLite storage for events and alerts.

SQLite is one file on disk and needs no server, which is plenty for a lab.
(Phase 6 idea: swap this for PostgreSQL or OpenSearch and compare.)
"""

import json
import sqlite3

from .events import Event
from .rules import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    host TEXT, source TEXT, event_type TEXT,
    user TEXT, src_ip TEXT, message TEXT, extra TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    rule_id TEXT, title TEXT, severity TEXT, mitre TEXT,
    timestamp TEXT, host TEXT, summary TEXT, event_count INTEGER
);
"""


class Store:
    def __init__(self, path: str = "labsiem.db"):
        # check_same_thread=False: the HTTP server handles requests on threads;
        # every write goes through one lock in server.py.
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)

    def add_event(self, e: Event) -> None:
        self.db.execute(
            "INSERT INTO events (timestamp, host, source, event_type, user, src_ip, message, extra)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (e.timestamp.isoformat(), e.host, e.source, e.event_type,
             e.user, e.src_ip, e.message, json.dumps(e.extra)),
        )

    def add_alert(self, a: Alert) -> None:
        self.db.execute(
            "INSERT INTO alerts (rule_id, title, severity, mitre, timestamp, host, summary, event_count)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (a.rule_id, a.title, a.severity, a.mitre, a.timestamp, a.host, a.summary, a.event_count),
        )

    def commit(self) -> None:
        self.db.commit()

    def recent_alerts(self, limit: int = 50) -> list[dict]:
        cur = self.db.execute(
            "SELECT rule_id, title, severity, mitre, timestamp, host, summary, event_count"
            " FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def count_events(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
