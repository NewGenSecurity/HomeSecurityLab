"""The common event format every parser produces.

A SIEM is only as good as its normalization: once every log source is turned
into the same shape, one detection rule can work across all of them.
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime


@dataclass
class Event:
    timestamp: datetime          # when it happened, timezone-aware (UTC)
    host: str                    # which machine logged it
    source: str                  # which log it came from, e.g. "auth.log"
    event_type: str              # normalized action, e.g. "ssh_login_failed"
    message: str                 # the original line, for analysts
    user: str | None = None
    src_ip: str | None = None
    extra: dict = field(default_factory=dict)

    def get(self, name: str):
        """Look up a field by name. Rules use this, so they can name any field."""
        if hasattr(self, name):
            return getattr(self, name)
        return self.extra.get(name)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d
