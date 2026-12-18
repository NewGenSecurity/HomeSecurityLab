"""Detection rules, loaded from YAML files in the rules/ folder.

Two kinds of rule are supported:

  match      fires on every event whose fields match the filter
  threshold  fires when `count` matching events share the same `group_by`
             value within `window_seconds` (for example, brute force)

Each rule carries a MITRE ATT&CK technique ID so alerts can be mapped.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import yaml

from .events import Event


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    mitre: str
    timestamp: str
    host: str
    summary: str
    event_count: int

    def to_dict(self) -> dict:
        return self.__dict__.copy()


class Rule:
    def __init__(self, spec: dict):
        self.id = spec["id"]
        self.title = spec["title"]
        self.kind = spec.get("type", "match")
        self.severity = spec.get("severity", "medium")
        self.mitre = spec.get("mitre", "")
        self.filter = spec.get("filter", {})
        self.group_by = spec.get("group_by")
        self.count = int(spec.get("count", 1))
        self.window = timedelta(seconds=int(spec.get("window_seconds", 60)))
        if self.kind not in ("match", "threshold"):
            raise ValueError(f"rule {self.id}: unknown type {self.kind!r}")
        if self.kind == "threshold" and not self.group_by:
            raise ValueError(f"rule {self.id}: threshold rules need group_by")

        # Threshold state: group value -> timestamps of recent matching events
        self._seen: dict[str, deque] = defaultdict(deque)
        # group value -> time of the last alert, so one attack isn't 100 alerts
        self._last_alert: dict[str, object] = {}

    def matches(self, event: Event) -> bool:
        for field, wanted in self.filter.items():
            value = event.get(field)
            if isinstance(wanted, list):
                if value not in wanted:
                    return False
            elif value != wanted:
                return False
        return True

    def evaluate(self, event: Event) -> Alert | None:
        if not self.matches(event):
            return None
        if self.kind == "match":
            return self._alert(event, 1, f"{event.event_type} on {event.host}"
                               + (f" (user {event.user})" if event.user else ""))

        key = str(event.get(self.group_by))
        times = self._seen[key]
        times.append(event.timestamp)
        while times and event.timestamp - times[0] > self.window:
            times.popleft()

        if len(times) < self.count:
            return None
        last = self._last_alert.get(key)
        if last is not None and event.timestamp - last <= self.window:
            return None  # already alerted on this burst
        self._last_alert[key] = event.timestamp
        return self._alert(
            event, len(times),
            f"{len(times)} events from {self.group_by}={key} "
            f"within {int(self.window.total_seconds())}s",
        )

    def _alert(self, event: Event, n: int, summary: str) -> Alert:
        return Alert(self.id, self.title, self.severity, self.mitre,
                     event.timestamp.isoformat(), event.host, summary, n)


def load_rules(folder: str | Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(folder).glob("*.yml")):
        with open(path) as f:
            rules.append(Rule(yaml.safe_load(f)))
    return rules


class Detector:
    def __init__(self, rules: list[Rule]):
        self.rules = rules

    def process(self, event: Event) -> list[Alert]:
        return [a for r in self.rules if (a := r.evaluate(event)) is not None]
