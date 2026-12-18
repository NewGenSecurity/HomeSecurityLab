"""Parse -> store -> detect. Both the CLI and the HTTP server use this."""

import threading

from .parsers import parse_line
from .rules import Alert, Detector
from .store import Store


class Pipeline:
    def __init__(self, store: Store, detector: Detector):
        self.store = store
        self.detector = detector
        self.lock = threading.Lock()

    def ingest(self, lines: list[str], source: str) -> tuple[int, list[Alert]]:
        """Returns (events parsed, alerts raised)."""
        parsed, alerts = 0, []
        with self.lock:
            for line in lines:
                event = parse_line(line, source)
                if event is None:
                    continue
                parsed += 1
                self.store.add_event(event)
                for alert in self.detector.process(event):
                    self.store.add_alert(alert)
                    alerts.append(alert)
            self.store.commit()
        return parsed, alerts
